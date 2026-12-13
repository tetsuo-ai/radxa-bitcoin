"""Differential checks for the two ARM SHA2 schedules, with no pool connection."""

import os
import random
import re
import sys
import unittest
from pathlib import Path

from engine import Engine, compact_target, dsha, nonce_bytes

# Public Bitcoin block 980023. Scan only a short window around its known nonce.
HEADER = bytes.fromhex(
    "00c032225a1e6ec2ac620fb460c9afc5561074af389a9f44febc01000000000000000000"
    "eaea0c3a1d2e19cac4ba9b361607f934876d58874cfdb3aa875e5e9ed3406d81"
    "aef71e6b0917021752964252"
)
BLOCK = "0000000000000000000148ad3f0ad40487772c2547d826fd10e7ff8e55e85530"


class Schedule(unittest.TestCase):
    def test_inverse_columns(self):
        src = Path(__file__).with_name("sha256d.c").read_text()
        cols = src.split("cols[32] = {", 1)[1].split("};", 1)[0]
        columns = [int(x, 16) for x in re.findall("0x[0-9a-f]+", cols)]
        self.assertEqual(len(columns), 32)
        for i, x in enumerate(columns):
            s = ((x >> 7) | (x << 25)) ^ ((x >> 18) | (x << 14)) ^ (x >> 3)
            self.assertEqual(s & 0xFFFFFFFF, 1 << i)

    def test_header(self):
        self.assertEqual(dsha(HEADER)[::-1].hex(), BLOCK)
        self.assertLessEqual(
            int(BLOCK, 16), compact_target(int.from_bytes(HEADER[72:76], "little"))
        )


@unittest.skipUnless(
    sys.platform == "linux" and os.uname().machine == "aarch64", "A7Z only"
)
class PairProof(unittest.TestCase):
    def test_both_clusters(self):
        before = os.sched_getaffinity(0)
        try:
            for cluster in (before & set(range(6)), before - set(range(6))):
                if not cluster:
                    continue
                cpu = min(cluster)
                os.sched_setaffinity(0, {cpu})
                with self.subTest(cpu=cpu):
                    self.check_block(Engine())
        finally:
            os.sched_setaffinity(0, before)

    def check_block(self, engine):
        prefix = HEADER[:76]
        n = int.from_bytes(HEADER[76:], "little")
        net = compact_target(int.from_bytes(HEADER[72:76], "little"))
        exact = int(BLOCK, 16)
        # Both lanes, a padded odd tail, and a high word tie that fails on a lower word.
        for back in (0, 1, 2, 7, 32, 63):
            for threshold in (net, exact):
                self.assertEqual(
                    engine.scan(prefix, n - back, back + 1, threshold, 2), n
                )
            self.assertIsNone(engine.scan(prefix, n - back, back + 1, exact - 1, 2))
        self.assertIsNone(engine.scan(prefix, n - 1, 1, net, 2))
        rng = random.Random(3109)
        for high in (0, 0x100, 0x10000, 0x1000000, 0x80000000, 0x100000000):
            lo = max(0, high - 7)
            length = min(17, 2**32 - lo)
            for _ in range(32):
                data = rng.getrandbits(608).to_bytes(76, "little")
                values = [
                    int.from_bytes(dsha(data + nonce_bytes(i)), "little")
                    for i in range(lo, lo + length)
                ]
                for limit in (min(values), min(values) - 1, values[1], values[0], net):
                    expected = next(
                        (lo + j for j, x in enumerate(values) if x <= limit), None
                    )
                    self.assertEqual(engine.scan(data, lo, length, limit, 2), expected)
