"""Restart, replay protection and thermal startup checks. No external traffic."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engine import wait_for_cooling
from stratum import Session
from telemetry import Meter, read_record
from totals import CHECKPOINT, Totals, load_totals


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / "state"
        self.runtime = Path(tmp.name) / "runtime"

    def test_share_saved_before_any_rate_sample_and_duplicate_ignored(self):
        with Meter("POOL", self.runtime, totals=Totals(self.state)) as meter:
            s = Session(None, [0], 2, "worker", meter=meter)
            s.pending.update({3, 4})
            s.receive({"id": 3, "result": True})
            s.receive({"id": 3, "result": True})
            self.assertEqual(load_totals(self.state)["accepted"], 1)
            s.receive({"id": 4, "result": False})
            meter.report(50, 1, 1, 0, 0)  # older sample
            self.assertEqual(load_totals(self.state)["rejected"], 1)
            self.assertEqual(read_record(self.runtime)["totals"]["accepted"], 1)
        self.assertEqual(
            load_totals(self.state), {"accepted": 1, "rejected": 1, "hashes": 50}
        )

    def test_session_average_does_not_use_previous_hashes(self):
        Totals(self.state).update(20_000_000, 2, 1)
        with patch("telemetry.time.monotonic", return_value=100) as clock:
            with Meter("POOL", self.runtime, totals=Totals(self.state)) as meter:
                clock.return_value = 102
                meter.report(4_000_000, 2.0, 6, 1)
                meter.report(4_000_000, 2.0, 6, 1)
                record = read_record(self.runtime)
                self.assertEqual(record["avg_mh_s"], 2)
                self.assertEqual(record["mh_s"], 2)
                self.assertEqual(
                    record["totals"],
                    {"accepted": 3, "rejected": 1, "hashes": 24_000_000},
                )
        self.assertEqual(Totals(self.state).base, record["totals"])

    def test_periodic_commit_and_shutdown(self):
        with patch("totals.time.monotonic", return_value=20) as clock:
            t = Totals(self.state)
            t.update(100)
            self.assertEqual(load_totals(self.state)["hashes"], 0)
            clock.return_value += CHECKPOINT
            t.update(200)
            self.assertEqual(load_totals(self.state)["hashes"], 200)
            t.update(300, flush=True)
            self.assertEqual(load_totals(self.state)["hashes"], 300)
        self.assertEqual((self.state / "totals.json").stat().st_mode & 0o777, 0o600)

    def test_interrupted_replace_preserves_previous_checkpoint(self):
        t = Totals(self.state)
        t.update(100, 1)
        with patch("totals.Path.replace", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                t.update(200, 2)
        self.assertEqual(load_totals(self.state)["accepted"], 1)
        t.update(flush=True)
        self.assertEqual(load_totals(self.state)["accepted"], 2)

    def test_corruption_fails_closed(self):
        Totals(self.state).update(1, 1)
        path = self.state / "totals.json"
        path.write_text('{"hashes":1,"accepted":-1,"rejected":0}')
        with self.assertRaises(ValueError):
            Totals(self.state)
        self.assertIn("-1", path.read_text())

    def test_wait_for_both_sensors(self):
        readings = [
            OSError(),
            RuntimeError(),
            {"cpul": 65, "cpub": 69},
            {"cpul": 68, "cpub": 65},
        ]
        with (
            patch("engine.temperatures", side_effect=readings),
            patch("engine.time.sleep") as sleep,
        ):
            wait_for_cooling()
        self.assertEqual(sleep.call_count, 3)
