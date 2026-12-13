"""Radxa A7Z: bounded, CPU-pinned SHA256d worker pool. No networking here."""

import ctypes as ct
import hashlib
import os
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path

U32 = 1 << 32
MAX = (1 << 256) - 1
DIFF1 = 0xFFFF << 208
CHUNK = 16384
THERMAL_LIMIT = 75.0  # Conservative stop chosen for this device.
GENESIS = bytes.fromhex(
    "01000000"
    + "00" * 32
    + "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
    "29ab5f49ffff001d1dac2b7c"
)
GENESIS_ID = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"


def dsha(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def nonce_bytes(n):
    return struct.pack("<I", n)


def compact_target(bits):
    exponent, coefficient = bits >> 24, bits & 0x7FFFFF
    shift = (exponent - 3) * 8
    value = coefficient << shift if shift >= 0 else coefficient >> -shift
    if bits & 0x800000 or not 0 < value <= MAX:
        raise ValueError("invalid nBits")
    return value


def cpu_sensors():
    sensors = {}
    for zone in Path("/sys/class/thermal").glob("thermal_zone*"):
        name = (zone / "type").read_text().strip()
        if name in ("cpul_thermal_zone", "cpub_thermal_zone"):
            sensors[name.split("_")[0]] = zone / "temp"
    return sensors


def temperatures(sensors=None):
    if sensors is None:
        sensors = cpu_sensors()
    values = {key: int(path.read_text()) / 1000 for key, path in sensors.items()}
    if len(values) != 2 or any(not 0 < x < THERMAL_LIMIT for x in values.values()):
        raise RuntimeError(f"CPU sensor missing or thermal limit reached: {values}")
    return values


def wait_for_cooling():
    """Never start a new mining session while hot or without both sensors."""
    while True:
        try:
            if max(temperatures().values()) <= 68.0:
                return
        except (OSError, ValueError, RuntimeError):
            pass
        print("Waiting for both CPU sensors to read at most 68 C", flush=True)
        time.sleep(15)


class HeatBudget:
    """Carry duty across Stratum jobs. Only the coordinator updates this."""

    def __init__(self):
        self.limit = 0.36
        self.started = None
        self.last = None
        self.cooling = False

    def duty(self, temps, now):
        hot = max(temps.values())
        if self.started is None:
            self.started = now
        # Ease into work even if the sensors still look cold after a restart.
        ramp = min(1.0, 0.32 + 0.014 * (now - self.started))
        dt = 0 if self.last is None else min(0.5, max(0, now - self.last))
        self.last = now
        # Pause the whole team above the soft limit and wait for hysteresis.
        # temperatures() still fails closed if either sensor hits 75 C.
        if hot >= 71.0:
            self.cooling = True
            self.limit = min(self.limit, 0.4)
        if self.cooling:
            if hot > 69.0:
                return 0.0
            self.cooling = False
        error = 68.5 - hot
        self.limit = max(
            0.14, min(0.90, self.limit + max(-0.06, min(0.035, error * 0.009)) * dt)
        )
        return max(0.10, min(ramp, self.limit + 0.056 * error, (71.0 - hot) * 0.40))


class Engine:
    def __init__(self):
        if (
            os.uname().machine != "aarch64"
            or "sha2" not in Path("/proc/cpuinfo").read_text().split()
        ):
            raise RuntimeError("Linux AArch64 with SHA2 required")
        self.heat = HeatBudget()
        lib = ct.CDLL(str(Path(__file__).resolve().with_name("sha256d.so")))
        self.scans = {}
        for lane in (1, 2, 3):
            fn = getattr(lib, "scan" + str(lane))
            fn.argtypes = [ct.c_char_p, ct.c_uint32, ct.c_uint32, ct.c_char_p]
            fn.restype = ct.c_uint32
            self.scans[lane] = fn
        self.digest = lib.digest80
        self.digest.argtypes = [ct.c_char_p, ct.c_void_p]
        self.digest.restype = None
        if self.hash(GENESIS)[::-1].hex() != GENESIS_ID:
            raise RuntimeError("SHA256d self-test failed")
        for n in self.scans:
            if self.scan(GENESIS[:76], 2083236890, 12, DIFF1, n) != 2083236893:
                raise RuntimeError("nonce self-test failed")

    def hash(self, header):
        if len(header) != 80:
            raise ValueError("header must be 80 bytes")
        buf = ct.create_string_buffer(32)
        self.digest(header, buf)
        return buf.raw

    def scan(self, prefix, start, count, target, lane=2):
        if (
            len(prefix) != 76
            or not 0 <= start < U32
            or not 0 < count < U32
            or start + count > U32
        ):
            raise ValueError("invalid nonce range or prefix")
        if not 0 <= target <= MAX:
            raise ValueError("target outside uint256")
        offset = self.scans[lane](
            prefix + bytes(4), start, count, target.to_bytes(32, "little")
        )
        if offset == count:
            return None
        hit = start + offset
        if (
            offset > count
            or int.from_bytes(dsha(prefix + nonce_bytes(hit)), "little") > target
        ):
            raise RuntimeError("independent share verification failed")
        return hit


def cores(num):
    avail = os.sched_getaffinity(0)
    order = [i for i in (6, 7, 0, 1, 2, 3, 4, 5) if i in avail]
    if not 1 <= num <= len(order):
        raise ValueError("insufficient available cores")
    return order[:num]


def run(
    engine,
    cpus,
    lane,
    prefix,
    target,
    end=U32,
    seconds=None,
    cancel=None,
    callback=None,
    start=0,
    progress=None,
):
    """Assign distinct batches dynamically. A callback returning True stops the job."""
    if not 0 <= start < end <= U32 or not cpus or len(set(cpus)) != len(cpus):
        raise ValueError("invalid search")
    lock, stop = threading.Lock(), threading.Event()
    next_nonce, first_hit = start, None
    counts = {cpu: 0 for cpu in cpus}
    sensors = cpu_sensors()
    temp = temperatures(sensors)
    peak = max(temp.values())
    t0 = time.monotonic()
    heat = getattr(engine, "heat", None) or HeatBudget()
    duty = heat.duty(temp, t0)
    max_backoff = 1 - duty
    deadline = t0 + seconds if seconds is not None else float("inf")

    def worker(cpu):
        nonlocal next_nonce, first_hit
        try:
            os.sched_setaffinity(0, {cpu})
            # Keep compute bursts short on both ARM clusters. Long 20-50 ms
            # bursts made the ondemand governor repeatedly boost to peak clocks.
            chunk = CHUNK * 2 if cpu >= 6 else CHUNK
            weight = 0.82 if cpu >= 6 and len(cpus) > 2 else 1.0
            while (
                not stop.is_set()
                and time.monotonic() < deadline
                and not (cancel and cancel.is_set())
            ):
                if duty <= 0:
                    stop.wait(0.025)
                    continue
                with lock:
                    if next_nonce >= end:
                        break
                    low = next_nonce
                    high = next_nonce = min(low + chunk, end)
                chunk_begin = time.monotonic()
                while (
                    low < high
                    and not stop.is_set()
                    and not (cancel and cancel.is_set())
                ):
                    n = engine.scan(prefix, low, high - low, target, lane)
                    counts[cpu] += high - low if n is None else n - low + 1
                    if n is None:
                        break
                    with lock:
                        if first_hit is None:
                            first_hit = n
                    # A slow pool must not hold the nonce-allocation lock.
                    if callback is None or callback(n):
                        stop.set()
                    low = n + 1
                fraction = duty * weight
                if 0 < fraction < 1 and not stop.is_set():
                    # Use the observed duration of this chunk, including DVFS.
                    pause = (time.monotonic() - chunk_begin) * (1 / fraction - 1)
                    until = time.monotonic() + pause
                    while pause > 0 and not (cancel and cancel.is_set()):
                        if stop.wait(min(pause, 0.025)):
                            break
                        pause = until - time.monotonic()
        except BaseException:
            stop.set()
            raise

    with ThreadPoolExecutor(max_workers=len(cpus)) as pool:
        jobs = [pool.submit(worker, c) for c in cpus]
        try:
            last = t0
            while not all(x.done() for x in jobs):
                if not wait(jobs, timeout=0.06).not_done:
                    break
                now = time.monotonic()
                temp = temperatures(sensors)
                peak = max(peak, max(temp.values()))
                duty = heat.duty(temp, now)
                max_backoff = max(max_backoff, 1 - duty)
                if progress and now - last >= 0.48:
                    progress(sum(counts.values()), now - t0, temp)
                    last = now
            for job in jobs:
                job.result()
        finally:
            stop.set()
    elapsed = time.monotonic() - t0
    temp = temperatures(sensors)
    total = sum(counts.values())
    return dict(
        hashes=total,
        seconds=round(elapsed, 5),
        mh_s=round(total / elapsed / 1e6, 4),
        by_cpu_mh_s={c: round(n / elapsed / 1e6, 3) for c, n in counts.items()},
        peak_c=round(max(peak, max(temp.values())), 2),
        end_temp=temp,
        max_backoff=round(max_backoff, 3),
        first_hit=first_hit,
        lanes=lane,
        threads=len(cpus),
    )
