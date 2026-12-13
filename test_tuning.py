"""Deterministic correctness tests. No pool credentials or Internet needed."""

import os
import random
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, patch

from engine import U32, Engine, HeatBudget, dsha, nonce_bytes, temperatures
from mainnet import Mainnet
from payout import verify_coinbase
from stratum import Session
from telemetry import Meter, read_record
from work import BLOCK1_NOTIFY


class Cooling(unittest.TestCase):
    def test_startup_ramp_across_jobs(self):
        budget = HeatBudget()
        cold = {"cpul": 62, "cpub": 60}
        self.assertAlmostEqual(budget.duty(cold, 100), 0.32)
        self.assertAlmostEqual(budget.duty(cold, 110), 0.46)
        self.assertGreater(budget.duty(cold, 160), 0.75)
        self.assertEqual(budget.duty({"cpul": 72, "cpub": 66}, 161), 0)

    def test_soft_pause_and_hysteresis(self):
        budget = HeatBudget()
        for i, (a, b, should_run) in enumerate(
            [
                (65, 65, True),
                (70, 72.6, False),
                (69, 71, False),
                (69, 69, True),
                (72.7, 68, False),
                (69, 69, True),
            ]
        ):
            d = budget.duty({"cpul": a, "cpub": b}, i * 0.5)
            self.assertEqual(d > 0, should_run)
            self.assertLessEqual(d, 1)

    def test_sensor_values_are_never_cached(self):
        sensors = {"cpul": Mock(), "cpub": Mock()}
        sensors["cpul"].read_text.return_value = "61000"
        sensors["cpub"].read_text.side_effect = ["63000", "75000", FileNotFoundError()]
        self.assertEqual(temperatures(sensors), {"cpul": 61.0, "cpub": 63.0})
        with self.assertRaises(RuntimeError):
            temperatures(sensors)
        with self.assertRaises(FileNotFoundError):
            temperatures(sensors)


class LiveStats(unittest.TestCase):
    def test_network_rate_outage_preserves_fresh_block_and_backs_off(self):
        network = Mainnet()
        block = dict(
            height=875001, timestamp=1736000000, difficulty=123456, tx_count=2025
        )

        def fetch(path):
            if path == "blocks":
                return [block]
            self.assertEqual(network.current()["height"], 875001)
            raise TimeoutError

        with (
            patch("mainnet.get", side_effect=fetch) as requests,
            patch("mainnet.time.monotonic", return_value=101) as clock,
        ):
            network.refresh()
            self.assertNotIn("network_rate", network.current())
            block["height"] += 1
            clock.return_value = 161
            network.refresh()
            self.assertEqual(network.current()["height"], 875002)
            self.assertEqual(requests.call_count, 3)
            clock.return_value = 302
            self.assertEqual(network.current(), {})

    def test_elapsed_time_includes_handoffs(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch("telemetry.time.monotonic") as clock,
        ):
            clock.return_value = 100.0
            with Meter("POOL", Path(root)) as meter:
                meter.height = 800000
                clock.return_value = 104
                meter.report(40000000, 3.5, 6)
                live = read_record(Path(root))
                self.assertEqual(live["height"], 800000)
                self.assertEqual(live["avg_mh_s"], 10.0)
                self.assertEqual(live["mh_s"], 10.0)
                clock.return_value = 109
                self.assertIsNone(read_record(Path(root)))
            self.assertFalse(read_record(Path(root))["active"])


class Jobs(unittest.TestCase):
    def setup_client(self):
        s = Session(None, [], 2, "worker")
        s.pool = Mock()
        s.sock = Mock()
        s.receive(dict(id=1, result=[[], "ffff", 1]))
        s.receive(dict(id=2, result=True))
        s.receive(dict(method="mining.notify", params=BLOCK1_NOTIFY))
        return s

    def test_nonclean_then_clean(self):
        s = self.setup_client()
        old, token = s.latest, s.job_cancel
        s.receive(
            dict(
                method="mining.notify",
                params=["smooth"] + BLOCK1_NOTIFY[1:-1] + [False],
            )
        )
        self.assertTrue(token.is_set())
        self.assertFalse(s.submit(old, bytes(1), 2573394689, token))
        self.assertEqual(s.sent, 1)
        s.receive(dict(method="mining.notify", params=["hard"] + BLOCK1_NOTIFY[1:]))
        self.assertTrue(s.submit(old, bytes(1), 2573394689, token))
        self.assertEqual(s.sent, 1)

    def test_submit_failure_is_transport_error(self):
        s = self.setup_client()
        s.sock.sendall.side_effect = BrokenPipeError()
        with self.assertRaises(ConnectionError):
            s.submit(s.latest, bytes(1), 2573394689, s.job_cancel)
        self.assertEqual(s.sent, 0)

    def test_stalled_write_releases_on_timeout_and_allows_job_change(self):
        s = self.setup_client()
        writing, closed = Event(), Event()

        def stall(_):
            writing.set()
            if not closed.wait(5):
                raise AssertionError("share write never interrupted")
            raise BrokenPipeError

        s.sock.sendall.side_effect = stall
        s.sock.shutdown.side_effect = lambda _: closed.set()
        old = s.job_cancel
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(s.submit, s.latest, bytes(1), 7, old)
            self.assertTrue(writing.wait(1))
            self.assertFalse(s.lock.locked())
            s.receive(
                dict(method="mining.notify", params=["fresh"] + BLOCK1_NOTIFY[1:])
            )
            self.assertTrue(old.is_set())
            self.assertFalse(closed.is_set())
            with self.assertRaises(ConnectionError):
                pending.result(timeout=5)
        s.sock.shutdown.assert_called_once()
        self.assertEqual((s.sent, s.accepted, s.rejected), (0, 0, 0))

    def test_unacknowledged_submit_is_never_counted(self):
        s = self.setup_client()
        self.assertFalse(s.submit(s.latest, bytes(1), 7, s.job_cancel))
        s.disconnect()
        self.assertEqual((s.sent, s.accepted, s.rejected), (1, 0, 0))
        self.assertEqual(len(s.pending), 1)

    def test_extranonce_increment_and_wrap(self):
        s = self.setup_client()
        with patch("stratum.secrets.randbits", return_value=255):
            self.assertEqual(s.next_nonce2(1), bytes([255]))
            self.assertEqual(s.next_nonce2(1), bytes([0]))
            self.assertEqual(s.next_nonce2(1), bytes([1]))

    def test_coinbase_layout(self):
        expected = bytes([0x51, 32]) + bytes(range(32))

        def tx(height, values, split=None):
            body = height + b"xx"
            data = (
                bytes([1, 0, 0, 0, 1])
                + bytes(32)
                + bytes([255]) * 4
                + bytes([len(body)])
                + body
            )
            data += bytes([255]) * 4 + bytes([len(values)])
            for value in values:
                data += value.to_bytes(8, "little") + bytes([len(expected)]) + expected
            data += bytes(4)
            off = 42 + len(height) if split is None else split
            return verify_coinbase(
                SimpleNamespace(
                    cb1=data[:off], cb2=data[off + 2 :], enonce1=data[off : off + 1]
                ),
                data[off + 1 : off + 2],
                expected,
            )

        h = bytes([3, 1, 2, 3])
        self.assertEqual(tx(h, [1000]), (0x030201, 1000))
        with self.assertRaises(ValueError):
            tx(h, [0, 1000])
        with self.assertRaises(ValueError):
            tx(h, [1000], 44)
        with self.assertRaises(ValueError):
            tx(bytes([3, 1, 2, 0]), [1000])
        with self.assertRaises(ValueError):
            tx(bytes([3, 1, 2, 128]), [1000])


@unittest.skipUnless(
    os.uname().machine == "aarch64" and os.uname().sysname == "Linux",
    "AArch64 Linux only",
)
class NativeBoundaries(unittest.TestCase):
    def test_highword_ties_and_lane_order(self):
        e = Engine()
        rng = random.Random(803)
        for i in range(150):
            prefix = rng.getrandbits(608).to_bytes(76, "big")
            count = 2 + i % 13
            start = U32 - count if i % 3 == 0 else rng.randrange(U32 - count)
            vals = [
                int.from_bytes(dsha(prefix + nonce_bytes(n)), "little")
                for n in range(start, start + count)
            ]
            for target in (
                vals[0] - 1,
                vals[1],
                min(vals),
                min(vals) - 1,
                vals[-1],
                vals[0] & (~((1 << 224) - 1)),
            ):
                hit = next((start + j for j, v in enumerate(vals) if v <= target), None)
                self.assertEqual(e.scan(prefix, start, count, target, 2), hit)
