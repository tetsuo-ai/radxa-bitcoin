"""Live display telemetry in RAM with optional durable aggregate counters."""

import json
import math
import os
import stat
import tempfile
import time
from collections import deque
from pathlib import Path

ROOT = Path("/dev/shm") / ("radxa-btc-" + str(os.getuid()))
MODES = ("POOL",)
TIMEOUT = 4.0


def private_dir(root):
    root.mkdir(mode=0o700, exist_ok=True)
    s = root.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077:
        raise PermissionError("unsafe lcd runtime directory")


def write_record(root, record):
    private_dir(root)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile("w", dir=root, delete=False) as f:
            tmp = Path(f.name)
            json.dump(record, f, allow_nan=False)
        tmp.replace(root / "status.json")
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def read_record(root=ROOT):
    try:
        private_dir(root)
        record = json.loads((root / "status.json").read_text())
        if record["mode"] not in MODES or not isinstance(record["active"], bool):
            return None
        for k in (
            "stamp",
            "seconds",
            "hashes",
            "mh_s",
            "threads",
            "accepted",
            "rejected",
        ):
            n = record[k]
            if type(n) not in (int, float) or not math.isfinite(n) or n < 0:
                return None
        if record["active"] and not 0 <= time.monotonic() - record["stamp"] <= TIMEOUT:
            return None
        return record
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return None


class Meter:
    def __init__(self, mode, root=ROOT, *, totals=None):
        if mode not in MODES:
            raise ValueError("invalid mode")
        self.mode = mode
        self.root = root
        self.totals = totals
        self.latest = None
        self.height = None
        self.started = time.monotonic()
        self.samples = deque([(0.0, 0)])

    def report(self, hashes, elapsed, threads, accepted=0, rejected=0, active=True):
        if elapsed <= 0:
            return
        # Use wall time across job switches, including pool waits and cooling.
        now = time.monotonic()
        compute_seconds = elapsed
        elapsed = now - self.started
        if elapsed <= 0:
            return
        if elapsed < self.samples[-1][0] or hashes < self.samples[-1][1]:
            self.samples.clear()
            self.samples.append((0.0, 0))
        self.samples.append((elapsed, hashes))
        while len(self.samples) > 2 and self.samples[1][0] <= elapsed - 5:
            self.samples.popleft()
        start, count = self.samples[0]
        if elapsed <= start:
            return
        self.latest = dict(
            mode=self.mode,
            hashes=hashes,
            stamp=now,
            height=self.height,
            compute_seconds=round(compute_seconds, 3),
            avg_mh_s=round(hashes / elapsed / 1e6, 3),
            seconds=round(elapsed, 3),
            mh_s=round((hashes - count) / (elapsed - start) / 1e6, 3),
            threads=threads,
            accepted=accepted,
            rejected=rejected,
            active=active,
        )
        if self.totals is not None:
            self.latest["totals"] = self.totals.update(hashes, accepted, rejected)
        self.publish()

    def publish(self):
        try:
            write_record(self.root, self.latest)
        except OSError:
            # A missing display or full tmpfs must never stop the miner.
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.totals is not None:
            final = self.totals.update(flush=True)
            if self.latest is not None:
                self.latest["totals"] = final
        if self.latest is not None:
            self.latest.update(active=False, stamp=time.monotonic())
            self.publish()
