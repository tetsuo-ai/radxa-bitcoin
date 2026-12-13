"""No Internet access. Native tests need the Radxa and a compiled engine."""

import os
import random
import socket
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from unittest.mock import Mock, patch

from coste import estimate
from engine import (
    CHUNK,
    DIFF1,
    GENESIS,
    GENESIS_ID,
    MAX,
    U32,
    Engine,
    compact_target,
    cores,
    dsha,
    nonce_bytes,
    run,
    temperatures,
)
from replay import receive, validate
from stratum import PoolError, Session, encode, endpoint
from work import BLOCK1_HEADER, BLOCK1_ID, BLOCK1_NOTIFY, Job, share_target

NATIVE = sys.platform.startswith("linux") and os.uname().machine == "aarch64"
EXTRA = b"\xff\xff"


class Economics(unittest.TestCase):
    def test_units(self):
        r = estimate(1e9, 1000, 0.2, 1, 1e-8)
        self.assertAlmostEqual(r["gross_sats"], 365)
        self.assertAlmostEqual(r["kwh"], 8760)
        self.assertAlmostEqual(r["net_usd"], 365 - 1752)
        self.assertIsNone(estimate(1, 0, 0, 1, 1)["break_even_usd_kwh"])
        with self.assertRaises(ValueError):
            estimate(1, 1, -1, 1, 1)


class Protocol(unittest.TestCase):
    def test_targets(self):
        self.assertEqual(compact_target(0x1D00FFFF), DIFF1)
        self.assertEqual(compact_target(0x02123456), 0x1234)
        self.assertEqual(share_target(Decimal("0.3")), DIFF1 * 10 // 3)
        self.assertEqual(share_target(1000), DIFF1 // 1000)
        self.assertEqual(share_target("1e-12"), MAX)
        for bad in [0, -1, "NaN", "1e999999999", "1/0"]:
            with self.assertRaises(ValueError):
                share_target(bad)
        for bad in [0, 0x1D80FFFF, 0xFF00FFFF]:
            with self.assertRaises(ValueError):
                compact_target(bad)

    def test_genesis(self):
        self.assertEqual(dsha(GENESIS)[::-1].hex(), GENESIS_ID)

    def test_height_one(self):
        job = Job.parse(BLOCK1_NOTIFY, EXTRA, 1, DIFF1)
        header = job.prefix(bytes(1)) + nonce_bytes(2573394689)
        self.assertEqual(header, BLOCK1_HEADER)
        self.assertEqual(dsha(header)[::-1].hex(), BLOCK1_ID)
        self.assertTrue(validate(job.submit("loopback", bytes(1), 162638583)))
        self.assertTrue(validate(job.submit("loopback", bytes(1), 2573394689)))
        self.assertFalse(validate(job.submit("loopback", bytes(1), 2573394690)))
        with self.assertRaises(ValueError):
            job.prefix(bytes(2))

    def test_merkle_branches(self):
        p = BLOCK1_NOTIFY.copy()
        a, b = bytes(range(32)), bytes(range(32, 64))
        p[4] = [a.hex(), b.hex()]
        header = Job.parse(p, EXTRA, 1, DIFF1).prefix(bytes(1))
        self.assertEqual(header[36:68], dsha(dsha(BLOCK1_HEADER[36:68] + a) + b))

    def test_invalid_job(self):
        for i, v in [
            (1, "12"),
            (2, "no"),
            (3, "123"),
            (4, ["f0"]),
            (5, "0000"),
            (6, "00000000"),
            (7, ""),
            (8, 1),
        ]:
            p = BLOCK1_NOTIFY.copy()
            p[i] = v
            with self.assertRaises(ValueError):
                Job.parse(p, EXTRA, 1, DIFF1)
        for size in [False, 0, -1, 17]:
            with self.assertRaises(ValueError):
                Job.parse(BLOCK1_NOTIFY, EXTRA, size, DIFF1)

    def test_endpoint(self):
        self.assertEqual(endpoint("stratum+tls://localhost:5432").port, 5432)
        for bad in [
            "http://localhost:1",
            "stratum+tcp://localhost",
            "stratum+tcp://x:y@localhost:1234",
            "stratum+tls://localhost:1234/redirect",
        ]:
            with self.assertRaises(ValueError):
                endpoint(bad)

    def test_rejected_authorization(self):
        s = Session(None, [], 2, "loopback")
        s.sock = Mock()
        s.receive(dict(id=1, result=[[], "ffff", 1]))
        s.receive(dict(method="mining.notify", params=BLOCK1_NOTIFY))
        with self.assertRaises(PoolError):
            s.receive(dict(id=2, result=False))
        self.assertIsNone(s.future)
        self.assertFalse(s.authorized)
        with self.assertRaises(PoolError):
            s.receive(dict(id=1, result=[[], "ffff", 1]))

    def test_replacement_and_cancel(self):
        s = Session(None, [], 2, "loopback")
        s.pool = Mock()
        s.sock = Mock()
        s.receive(dict(id=1, result=[[], "ffff", 1]))
        s.receive(dict(method="mining.notify", params=BLOCK1_NOTIFY))
        s.receive(dict(method="mining.set_difficulty", params=[17]))
        s.receive(dict(id=2, result=True))
        self.assertEqual(s.latest.target, DIFF1)
        old = s.job_cancel
        job = s.latest
        s.receive(dict(method="mining.notify", params=["next"] + BLOCK1_NOTIFY[1:]))
        self.assertTrue(old.is_set())
        self.assertEqual(s.latest.target, DIFF1 // 17)
        self.assertTrue(s.submit(job, bytes(1), 0, old))
        self.assertEqual(s.sent, 0)
        s.receive(dict(method="mining.notify", params=["next"] + BLOCK1_NOTIFY[1:]))
        self.assertEqual(s.pool.submit.call_count, 2)
        prior = s.job_cancel
        s.receive(dict(method="mining.set_extranonce", params=["01", 2]))
        self.assertFalse(prior.is_set())
        self.assertEqual(s.latest.enonce1, EXTRA)
        s.receive(
            dict(method="mining.notify", params=["new-extra"] + BLOCK1_NOTIFY[1:])
        )
        self.assertTrue(prior.is_set())
        self.assertEqual((s.latest.enonce1, s.latest.size), (bytes([1]), 2))

    def test_reject_counts_once(self):
        s = Session(None, [], 2, "loopback")
        s.pending.add(3)
        s.receive(dict(id=3, result=False, error=[23, "low difficulty", None]))
        s.receive(dict(id=3, result=True))
        self.assertEqual((s.rejected, s.accepted), (1, 0))

    def test_live_protocol_over_private_socket(self):
        # Use a deterministic fake scanner to exercise the normal client's
        # extranonce handling, repeated submissions and disconnect path.
        client = Session(None, [0], 3, "local.worker")

        def simulated(
            engine, cpus, lanes, prefix, target, *, cancel, callback, progress
        ):
            self.assertEqual(
                prefix, Job.parse(BLOCK1_NOTIFY, EXTRA, 1, MAX).prefix(b"\x3a")
            )
            self.assertEqual(target, MAX)
            self.assertFalse(callback(11))
            self.assertFalse(callback(24))
            if not cancel.wait(4):
                raise RuntimeError("cancel never arrived")
            return {"hashes": 25, "first_hit": 11}

        left, right = socket.socketpair()
        right.settimeout(5)
        with (
            patch("stratum.run", side_effect=simulated),
            patch("stratum.secrets.randbits", return_value=58),
            ThreadPoolExecutor(max_workers=1) as pool,
            left,
            right,
            right.makefile("rb") as stream,
        ):
            future = pool.submit(client.serve, left)
            rid, _ = receive(stream, "mining.subscribe")
            right.sendall(encode(dict(id=rid, result=[[], "ffff", 1])))
            rid, auth = receive(stream, "mining.authorize")
            self.assertEqual(auth, ["local.worker", "x"])
            right.sendall(
                encode(dict(id=rid, result=True))
                + encode(dict(method="mining.set_difficulty", params=[1e-12]))
                + encode(dict(method="mining.notify", params=BLOCK1_NOTIFY))
            )
            for n, accepted in [(11, True), (24, False)]:
                rid, params = receive(stream, "mining.submit")
                self.assertEqual(
                    params, ["local.worker", "height-1", "3a", "4966bc61", f"{n:08x}"]
                )
                right.sendall(encode(dict(id=rid, result=accepted)))
            right.shutdown(socket.SHUT_WR)
            with self.assertRaises(ConnectionError):
                future.result(timeout=5)
        self.assertEqual((client.sent, client.accepted, client.rejected), (2, 1, 1))
        self.assertTrue(client.job_cancel.is_set())

    def test_missing_sensor_or_hot(self):
        with patch("engine.Path.glob", return_value=[]):
            with self.assertRaises(RuntimeError):
                temperatures()
        zones = [Mock(), Mock()]
        for name, temp, zone in zip(("cpul", "cpub"), ("64000", "75000"), zones):
            zone.__truediv__ = Mock(
                side_effect=lambda key, n=name, t=temp: Mock(
                    read_text=Mock(
                        return_value=n + "_thermal_zone" if key == "type" else t
                    )
                )
            )
        with patch("engine.Path.glob", return_value=zones):
            with self.assertRaises(RuntimeError):
                temperatures()


@unittest.skipUnless(NATIVE, "requires A7Z")
class Native(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e = Engine()

    def test_random_hashes(self):
        rng = random.Random(42)
        for _ in range(256):
            h = rng.getrandbits(640).to_bytes(80, "little")
            self.assertEqual(self.e.hash(h), dsha(h))

    def test_minimum_and_boundary(self):
        rng = random.Random(19)
        for count in range(1, 65):
            prefix = rng.getrandbits(608).to_bytes(76, "little")
            start = U32 - count if count % 2 else 0
            best, nonce = min(
                (int.from_bytes(dsha(prefix + nonce_bytes(i)), "little"), i)
                for i in range(start, start + count)
            )
            for lane in (1, 2, 3):
                self.assertEqual(self.e.scan(prefix, start, count, best, lane), nonce)
                self.assertIsNone(self.e.scan(prefix, start, count, best - 1, lane))
                self.assertEqual(self.e.scan(prefix, start, count, MAX, lane), start)

    def test_invalid_range(self):
        for start, count, target in [
            (0, 0, 0),
            (-1, 1, 0),
            (U32 - 1, 2, 0),
            (0, U32, 1),
            (0, 1, MAX + 1),
        ]:
            with self.assertRaises(ValueError):
                self.e.scan(GENESIS[:76], start, count, target)

    def test_recheck_false_positive(self):
        with patch.dict(self.e.scans, {2: lambda *a: 0}):
            with self.assertRaises(RuntimeError):
                self.e.scan(GENESIS[:76], 0, 1, 0)

    def test_exact_partition(self):
        stop = 3 * CHUNK + 47
        result = run(self.e, cores(4), 2, GENESIS[:76], 0, start=7, end=stop)
        self.assertEqual(result["hashes"], stop - 7)
        self.assertIsNone(result["first_hit"])
        cancelled = threading.Event()
        cancelled.set()
        self.assertEqual(
            run(self.e, cores(2), 2, GENESIS[:76], 0, cancel=cancelled)["hashes"], 0
        )

    def test_local_handshake(self):
        # Easy synthetic share, so automated tests finish quickly.
        client = Session(self.e, cores(1), 2, "loopback", replay=True)
        left, right = socket.socketpair()
        right.settimeout(5)
        with (
            ThreadPoolExecutor(max_workers=1) as pool,
            left,
            right,
            right.makefile("rb") as stream,
        ):
            future = pool.submit(client.serve, left)
            rid, _ = receive(stream, "mining.subscribe")
            right.sendall(encode(dict(id=rid, result=[[], "ffff", 1])))
            rid, auth = receive(stream, "mining.authorize")
            self.assertEqual(auth, ["loopback", "x"])
            right.sendall(
                encode(dict(id=rid, result=True))
                + encode(dict(method="mining.set_difficulty", params=[1e-12]))
                + encode(dict(method="mining.notify", params=BLOCK1_NOTIFY))
            )
            rid, params = receive(stream, "mining.submit")
            self.assertEqual(
                params, ["loopback", "height-1", "00", "4966bc61", "00000000"]
            )
            right.sendall(encode(dict(id=rid, result=True)))
            future.result(timeout=5)
        self.assertEqual((client.accepted, client.sent), (1, 1))


if __name__ == "__main__":
    unittest.main()
