"""Block-level results over private, deterministic Stratum fixtures."""

import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

from engine import DIFF1
from stratum import Session
from work import BLOCK1_HEADER, BLOCK1_ID, BLOCK1_NOTIFY, Job

NONCE = int.from_bytes(BLOCK1_HEADER[-4:], "little")
EXTRA = b"\xff\xff"


class Candidates(unittest.TestCase):
    def setUp(self):
        self.log = io.StringIO()
        capture = redirect_stdout(self.log)
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)
        self.s = s = Session(None, [0], 2, "private-worker")
        s.pool, s.sock = Mock(), Mock()
        s.receive({"id": 1, "result": [[], EXTRA.hex(), 1]})
        s.receive({"id": 2, "result": True})
        self.job, self.token = self.notify("A", True)
        s.sock.sendall.reset_mock()

    def notify(self, name, clean=False):
        params = [name] + BLOCK1_NOTIFY[1:-1] + [clean]
        self.s.receive({"method": "mining.notify", "params": params})
        return self.s.latest, self.s.job_cancel

    def hit(self):
        return self.s.submit(self.job, bytes(1), NONCE, self.token)

    def test_candidate_reserved_slot_and_ack(self):
        s = self.s
        s.pending.update(range(3, 67))
        s.last_request = 66
        self.assertFalse(self.hit())
        self.assertEqual(s.block_requests, {67: BLOCK1_ID})
        self.assertEqual(s.accepted, 0)
        self.assertFalse(s.submit(self.job, bytes(1), 0, self.token))
        self.assertEqual(s.sent, 1)
        s.receive({"id": 67, "result": True})
        s.receive({"id": 67, "result": True})
        self.assertEqual((s.accepted, s.rejected), (1, 0))
        self.assertEqual(s.block_requests, {})
        log = self.log.getvalue()
        self.assertIn(BLOCK1_ID, log)
        self.assertIn(BLOCK1_HEADER.hex(), log)
        self.assertIn("chain confirmation required", log)
        self.assertNotIn(s.worker, log)

    def test_reuse_invalidates_only_old_generation(self):
        second, token = self.notify("B")
        self.notify("A")
        self.notify("C")
        self.assertTrue(self.hit())
        self.assertIn("work invalidated", self.log.getvalue())
        self.s.sock.sendall.assert_not_called()
        self.assertFalse(self.s.submit(second, bytes(1), NONCE, token))
        self.s.receive({"id": 3, "result": False})
        self.assertIn("pool rejected", self.log.getvalue())
        self.assertEqual(self.s.rejected, 1)
        self.assertFalse(self.s.block_requests)

    def test_changed_subscription_or_clean_job(self):
        self.s.receive({"method": "mining.set_extranonce", "params": [EXTRA.hex(), 1]})
        previous, old = self.job, self.token
        self.job, self.token = self.notify("B")
        self.assertTrue(self.s.submit(previous, bytes(1), NONCE, old))
        self.notify("C", True)
        self.assertTrue(self.hit())
        self.assertEqual(self.log.getvalue().count("work invalidated"), 2)
        self.s.sock.sendall.assert_not_called()

    def test_write_lost(self):
        self.s.sock.sendall.side_effect = BrokenPipeError
        with self.assertRaises(ConnectionError):
            self.hit()
        self.assertEqual((self.s.sent, self.s.accepted), (0, 0))
        self.assertIn(BLOCK1_ID, self.log.getvalue())
        self.assertEqual(self.s.block_requests, {3: BLOCK1_ID})

    def test_disconnect_before_ack(self):
        # Run through the actual reader cleanup without touching a public pool.
        s = self.s
        self.assertFalse(self.hit())
        sock = Mock()
        sock.makefile.return_value = io.BytesIO()
        with self.assertRaisesRegex(ConnectionError, "pool disconnected"):
            s.serve(sock)
        self.assertIn("no pool ACK, delivery unknown", self.log.getvalue())
        self.assertEqual((s.accepted, s.rejected), (0, 0))

    def test_share_or_replay_has_no_candidate_alert(self):
        s = self.s
        self.assertFalse(s.submit(self.job, bytes(1), 0, self.token))
        s.replay = True
        self.assertTrue(self.hit())
        self.assertNotIn("Network candidate", self.log.getvalue())
        self.assertFalse(s.block_requests)

    def test_network_target_wins_over_harder_pool_target(self):
        s = self.s
        s.receive({"method": "mining.set_difficulty", "params": [4]})
        job, token = self.notify("harder")
        self.assertLess(job.target, int(BLOCK1_ID, 16))

        def scan(engine, cpus, lanes, prefix, target, *, callback, cancel, progress):
            self.assertEqual(prefix, BLOCK1_HEADER[:76])
            self.assertEqual(target, DIFF1)
            self.assertFalse(callback(NONCE))
            cancel.set()
            return {"hashes": 1}

        with (
            patch("stratum.run", side_effect=scan),
            patch("stratum.secrets.randbits", return_value=0),
        ):
            s.compute(job, token)
        self.assertIsNone(s.problem)
        self.assertEqual(s.block_requests, {3: BLOCK1_ID})

    def test_reject_witness_and_above_mainnet_limit(self):
        bad = BLOCK1_NOTIFY.copy()
        bad[2] = bad[2][:8] + "0001" + bad[2][8:]
        with self.assertRaisesRegex(ValueError, "stripped"):
            Job.parse(bad, EXTRA, 1, DIFF1).prefix(bytes(1))
        bad = BLOCK1_NOTIFY.copy()
        bad[6] = "207fffff"
        with self.assertRaisesRegex(ValueError, "mainnet"):
            Job.parse(bad, EXTRA, 1, DIFF1)
