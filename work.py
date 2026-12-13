"""Bitcoin Stratum v1 template construction. Independent of sockets and hardware."""

import re
import struct
from dataclasses import dataclass
from fractions import Fraction

from engine import DIFF1, MAX, compact_target, dsha


def octets(value, size=None):
    if (
        not isinstance(value, str)
        or not re.fullmatch("[a-fA-F0-9]*", value)
        or len(value) % 2
    ):
        raise ValueError("invalid hexadecimal data")
    out = bytes.fromhex(value)
    if size is not None and len(out) != size:
        raise ValueError("incorrect field length")
    return out


def word(s):
    return int.from_bytes(octets(s, 4), "big")


def share_target(diff):
    # Use the exact decimal from the pool. Never round a target upward.
    s = str(diff)
    if len(s) > 40 or not re.fullmatch(
        r"[0-9]+(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]{1,2})?", s
    ):
        raise ValueError("invalid difficulty")
    d = Fraction(s)
    if d <= 0:
        raise ValueError("nonpositive difficulty")
    return min(MAX, (DIFF1 * d.denominator) // d.numerator)


@dataclass(frozen=True)
class Job:
    name: str
    version: int
    previous: bytes
    cb1: bytes
    cb2: bytes
    branches: tuple
    ntime: str
    bits: int
    clean: bool
    enonce1: bytes
    size: int
    target: int

    @classmethod
    def parse(cls, p, extra, size, target):
        jid, prev, cb1, cb2, branches, version, bits, ntime, clean = p
        if not (
            isinstance(jid, str)
            and isinstance(clean, bool)
            and isinstance(branches, list)
            and len(branches) <= 32
            and type(size) is int
            and 1 <= size <= 16
            and 0 < len(extra) <= 32
        ):
            raise ValueError("invalid job")
        # Stratum previous block hash uses reversed bytes in EACH 32-bit word.
        raw = octets(prev, 32)
        raw = b"".join(raw[k : k + 4][::-1] for k in range(0, 32, 4))
        word(ntime)
        if compact_target(word(bits)) > DIFF1:
            raise ValueError("nBits exceeds Bitcoin mainnet proof-of-work limit")
        return cls(
            jid,
            word(version),
            raw,
            octets(cb1),
            octets(cb2),
            tuple(octets(x, 32) for x in branches),
            ntime,
            word(bits),
            clean,
            extra,
            size,
            target,
        )

    def prefix(self, extra2):
        if len(extra2) != self.size:
            raise ValueError("bad extranonce2 size")
        coinbase = self.cb1 + self.enonce1 + extra2 + self.cb2
        # Merkle branches use the txid. Accept a stripped, single-input
        # coinbase only, so a witness marker cannot produce a wtxid here.
        if coinbase[4:5] != b"\x01":
            raise ValueError("expected stripped single-input coinbase")
        root = dsha(coinbase)
        for branch in self.branches:
            root = dsha(root + branch)
        return (
            struct.pack("<I", self.version)
            + self.previous
            + root
            + struct.pack("<II", word(self.ntime), self.bits)
        )

    def submit(self, worker, extra2, n):
        return [worker, self.name, extra2.hex(), self.ntime, f"{n:08x}"]


# Historical public data, not an address for live mining.
# Block 1, independently verifiable at https://blockstream.info/block/00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048
BLOCK1_ID = "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"
BLOCK1_HEADER = bytes.fromhex(
    "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"
    "982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e"
    "61bc6649ffff001d01e36299"
)
BLOCK1_NOTIFY = [
    "height-1",
    "0a8ce26f72b3f1b646a2a6c14ff763ae65831e939c085ae10019d66800000000",
    "0100000001" + "00" * 32 + "ffffffff0704",
    "1d0104ffffffff0100f2052a0100000043410496b538e853519c726a2c91e61ec11600ae1390813a"
    "627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac00000000",
    [],
    "00000001",
    "1d00ffff",
    "4966bc61",
    True,
]
