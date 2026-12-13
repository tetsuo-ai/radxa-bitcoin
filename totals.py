"""Crash-safe aggregate counts for one configured miner. No worker identifiers."""

import json
import os
import stat
import tempfile
import threading
import time
from pathlib import Path

STATE = Path.home() / ".local" / "state" / "radxa-btc"
FIELDS = ("hashes", "accepted", "rejected")
CHECKPOINT = 300


def load_totals(root=STATE):
    path = root / "totals.json"
    try:
        info = path.lstat()
    except FileNotFoundError:
        return dict.fromkeys(FIELDS, 0)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise PermissionError("unsafe miner totals file")
    data = json.loads(path.read_text())
    if (
        not isinstance(data, dict)
        or set(data) != set(FIELDS)
        or any(type(n) is not int or n < 0 for n in data.values())
    ):
        raise ValueError("invalid miner totals, refusing to overwrite")
    return data


def save_totals(root, counts):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile("w", dir=root, delete=False) as f:
            tmp = Path(f.name)
            json.dump(counts, f)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(root / "totals.json")
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


class Totals:
    """One instance per connection, serialized by the service's process lock."""

    def __init__(self, root=STATE):
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = root.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise PermissionError("unsafe miner state directory")
        self.root = root
        self.lock = threading.Lock()
        self.base = load_totals(root)
        self.current = self.base.copy()
        self.saved = self.base.copy()
        self.last = time.monotonic()

    def update(self, hashes=0, accepted=0, rejected=0, *, flush=False):
        # The pool reader may persist an ACK while a slightly older progress
        # sample arrives from the hashing thread. Counts can only go up.
        with self.lock:
            for field, value in zip(FIELDS, (hashes, accepted, rejected)):
                self.current[field] = max(self.current[field], self.base[field] + value)
            now = time.monotonic()
            ack = any(
                self.saved[k] != self.current[k] for k in ("accepted", "rejected")
            )
            if self.current != self.saved and (
                ack or flush or now - self.last >= CHECKPOINT
            ):
                save_totals(self.root, self.current)
                self.saved = self.current.copy()
                self.last = now
            return self.current.copy()
