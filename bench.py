"""Offline benchmark. No wallet, service, or external pool required."""

import argparse
import datetime
import json
import os
import statistics
import time
from pathlib import Path

from engine import (
    DIFF1,
    GENESIS,
    GENESIS_ID,
    Engine,
    cores,
    dsha,
    nonce_bytes,
    run,
    temperatures,
)


def benchmark(duration, repeats, output):
    e = Engine()
    rows = []

    def record(kind, result):
        rows.append(dict(test=kind, **result))
        print(
            f"{kind:10} {result['threads']} cores x{result['lanes']}  {result['mh_s']:.3f} MH/s  peak {result['peak_c']:.1f} C",
            flush=True,
        )

    def cool():
        limit = time.monotonic() + 55
        while max(temperatures().values()) > 59 and time.monotonic() < limit:
            time.sleep(1)

    # Same work for all variants. A target of zero prevents early stops.
    for i in range(repeats):
        for lane in (1, 2, 3) if i % 2 == 0 else (3, 2, 1):
            cool()
            record(
                "hashrate", run(e, cores(8), lane, GENESIS[:76], 0, seconds=duration)
            )
    rates = {
        n: statistics.median(r["mh_s"] for r in rows if r["lanes"] == n)
        for n in (1, 2, 3)
    }
    lane = max(rates, key=rates.get)
    for count in [2, 4, 6]:
        cool()
        record("scaling", run(e, cores(count), lane, GENESIS[:76], 0, seconds=duration))
    # Start at nonce 0; use the known hash only to verify the result after the search.
    cool()
    result = run(e, cores(8), lane, GENESIS[:76], DIFF1)
    hit = result["first_hit"]
    if hit is None or dsha(GENESIS[:76] + nonce_bytes(hit))[::-1].hex() != GENESIS_ID:
        raise RuntimeError("genesis replay failed")
    record("genesis", result)
    print("Genesis nonce", hit, "block", GENESIS_ID, "verified", flush=True)
    report = dict(
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        platform=[os.uname().sysname, os.uname().release, os.uname().machine],
        median_mh_s=rates,
        best_lanes=lane,
        genesis_block=GENESIS_ID,
        measurements=rows,
    )
    if output:
        Path(output).write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--seconds", type=int, choices=range(1, 31), default=4, metavar="1..30"
    )
    p.add_argument("--repeats", type=int, choices=range(1, 8), default=3)
    p.add_argument("--output")
    a = p.parse_args()
    os.nice(10)
    benchmark(a.seconds, a.repeats, a.output)
