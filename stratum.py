"""Minimal Stratum v1 SHA256d client. Never connects to a public pool by default."""

import argparse
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from urllib.parse import urlsplit
from weakref import WeakValueDictionary

from engine import (
    DIFF1,
    Engine,
    compact_target,
    cores,
    dsha,
    nonce_bytes,
    run,
    wait_for_cooling,
)
from payout import taproot_script, verify_coinbase
from telemetry import Meter
from totals import Totals
from work import Job, octets, share_target

MAX_LINE = 1024 * 1024


class PoolError(Exception):
    pass


def encode(msg):
    return (json.dumps(msg, separators=(",", ":")) + "\n").encode()


def endpoint(url):
    u = urlsplit(url)
    if (
        u.scheme not in ("stratum+tcp", "stratum+ssl", "stratum+tls")
        or not u.hostname
        or not u.port
        or u.username is not None
        or u.path not in ("", "/")
        or u.query
        or u.fragment
    ):
        raise ValueError("use stratum+tcp://host:port or stratum+tls://host:port")
    return u


class Session:
    def __init__(
        self,
        engine,
        cpus,
        lanes,
        worker,
        password="x",
        *,
        replay=False,
        replay_hash=None,
        meter=None,
    ):
        self.engine, self.cpus, self.lanes = engine, cpus, lanes
        self.worker, self.password = worker, password
        self.payout_script = None
        self.meter = meter
        self.compute_seconds = 0.0
        self.replay = replay
        self.replay_hash = replay_hash
        self.final_request = None
        self.lock = threading.Lock()
        self.write_lock = threading.Lock()
        # Only the newest generation of each job ID may submit. Workers
        # keep their token alive during the last scan even after cancellation.
        self.eligible = WeakValueDictionary()
        self.block_requests = {}
        self.next_extra = None
        self.counters = {}
        self.stop = threading.Event()
        self.job_cancel = threading.Event()
        self.target = DIFF1
        self.extra = None
        self.size = None
        self.subscribed = False
        self.authorized = False
        self.last_request = 2
        self.pending = set()
        self.accepted = self.rejected = self.sent = self.hashes = 0
        self.early = None
        self.latest = None
        self.problem = None
        self.future = None
        self.records = deque(maxlen=10)
        self.started = time.monotonic()
        self.height = None

    def disconnect(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def write(self, message):
        # A blocked send must not inherit the 180s timeout used for reads.
        timer = threading.Timer(3.0, self.disconnect)
        timer.daemon = True
        timer.start()
        try:
            self.sock.sendall(encode(message))
        except OSError as exc:
            raise ConnectionError("pool write failed") from exc
        finally:
            timer.cancel()

    def send(self, request, method, params):
        with self.write_lock:
            self.write(dict(id=request, method=method, params=params))

    def submit(self, job, extra2, nonce, cancel):
        # Classify even a hit that raced a clean job or a disconnect.
        # Log only the header and hash, never worker or pool credentials.
        header = job.prefix(extra2) + nonce_bytes(nonce)
        digest = dsha(header)
        block_id = None
        if not self.replay and int.from_bytes(digest, "little") <= compact_target(
            job.bits
        ):
            block_id = digest[::-1].hex()
            print(f"Network candidate {block_id} | header {header.hex()}", flush=True)

        with self.write_lock:
            with self.lock:
                if self.stop.is_set() or self.eligible.get(job.name) is not cancel:
                    if block_id:
                        print(
                            f"Network candidate {block_id} | work invalidated before submission",
                            flush=True,
                        )
                    return True
                # One reserved slot. A backlog of ordinary shares must not
                # tear down a connection while a candidate awaits its ACK.
                if len(self.pending) >= 64 and not block_id and self.block_requests:
                    return False
                if len(self.pending) >= (65 if block_id else 64):
                    if block_id:
                        print(
                            f"Network candidate {block_id} | submission queue full",
                            flush=True,
                        )
                    raise ConnectionError("too many unacknowledged submissions")
                self.last_request += 1
                rid = self.last_request
                final = self.replay and (
                    self.replay_hash is None or digest[::-1].hex() == self.replay_hash
                )
                if block_id:
                    self.block_requests[rid] = block_id
                if final:
                    self.final_request = rid
                self.pending.add(rid)
            self.write(
                dict(
                    id=rid,
                    method="mining.submit",
                    params=job.submit(self.worker, extra2, nonce),
                )
            )
            self.sent += 1
        return final

    def next_nonce2(self, size):
        if size not in self.counters:
            self.counters[size] = 0 if self.replay else secrets.randbits(size * 8)
        n = self.counters[size]
        self.counters[size] = (n + 1) % (1 << (size * 8))
        return n.to_bytes(size, "big")

    def compute(self, job, cancel):
        network = compact_target(job.bits)
        try:
            for index in range(1 << (8 * job.size)):
                if cancel.is_set() or self.stop.is_set():
                    return
                extra2 = self.next_nonce2(job.size)
                if self.payout_script is not None:
                    height, amount = verify_coinbase(job, extra2, self.payout_script)
                    if index == 0 and self.height != height:
                        self.height = height
                        if self.meter:
                            self.meter.height = height
                        print(
                            f"Verified direct Taproot output | block {height} | {amount} sat if solved",
                            flush=True,
                        )
                prefix = job.prefix(extra2)
                last = 0.0

                def progress(n, elapsed, temps):
                    nonlocal last
                    if self.meter:
                        self.meter.report(
                            self.hashes + n,
                            self.compute_seconds + elapsed,
                            len(self.cpus),
                            self.accepted,
                            self.rejected,
                        )
                    if elapsed - last >= 10:
                        print(
                            f"{n / elapsed / 1e6:.2f} MH/s | {max(temps.values()):.1f} C | "
                            f"accepted {self.accepted} rejected {self.rejected}",
                            flush=True,
                        )
                        last = elapsed

                result = run(
                    self.engine,
                    self.cpus,
                    self.lanes,
                    prefix,
                    max(network, job.target),
                    cancel=cancel,
                    callback=lambda n, x=extra2: self.submit(job, x, n, cancel),
                    progress=progress,
                )
                self.hashes += result["hashes"]
                self.records.append(result)
                if self.meter:
                    self.compute_seconds += result["seconds"]
                    self.meter.report(
                        self.hashes,
                        self.compute_seconds,
                        len(self.cpus),
                        self.accepted,
                        self.rejected,
                    )
                if self.replay:
                    if self.final_request is None and not cancel.is_set():
                        raise RuntimeError("historical nonce was not found")
                    return
            raise PoolError("extranonce2 exhausted, request fresh work")
        except Exception as exc:
            self.problem = exc
            self.stop.set()
            self.disconnect()

    def dispatch(self, reset=False):
        if not self.authorized or self.extra is None or self.early is None:
            return
        params, target = self.early
        job = Job.parse(params, self.extra, self.size, target)
        self.early = None
        if not reset and self.latest == job:
            return
        with self.lock:
            if (
                reset
                or job.clean
                or self.latest is None
                or job.previous != self.latest.previous
                or job.enonce1 != self.latest.enonce1
                or job.size != self.latest.size
            ):
                self.eligible.clear()
            self.latest = job
            self.job_cancel.set()
            if self.future:
                self.future.cancel()
            self.job_cancel = threading.Event()
            self.eligible[job.name] = self.job_cancel
            self.future = self.pool.submit(self.compute, job, self.job_cancel)
        if not self.payout_script:
            print("New work received", flush=True)

    def receive(self, msg):
        if not isinstance(msg, dict):
            raise PoolError("invalid message")
        method = msg.get("method")
        params = msg.get("params") or []
        rid = msg.get("id")
        if not isinstance(params, list) or (
            rid is not None and type(rid) not in (str, int)
        ):
            raise PoolError("invalid parameters or id")
        if method == "mining.set_difficulty":
            if len(params) != 1:
                raise PoolError("missing difficulty")
            self.target = share_target(params[0])
        elif method == "mining.set_extranonce":
            if len(params) != 2:
                raise PoolError("invalid extranonce")
            self.next_extra = octets(params[0]), params[1]
        elif method == "mining.notify":
            reset = self.next_extra is not None
            if reset:
                self.extra, self.size = self.next_extra
                self.next_extra = None
            self.early = (params, self.target)
            self.dispatch(reset)
        elif method == "client.get_version":
            with self.write_lock:
                self.write(dict(id=rid, result="RadxaBTC/1.0", error=None))
        elif method:
            # Do not follow server-supplied redirects or run server commands.
            return
        elif rid == 1:
            if self.subscribed or msg.get("error") or not msg.get("result"):
                raise PoolError("subscription rejected")
            _, extra, self.size = msg["result"]
            self.extra = octets(extra)
            self.subscribed = True
            self.send(2, "mining.authorize", [self.worker, self.password])
        elif rid == 2:
            if (
                not self.subscribed
                or self.authorized
                or msg.get("error")
                or msg.get("result") is not True
            ):
                raise PoolError("authorization rejected")
            self.authorized = True
            self.dispatch()
        elif rid is not None:
            with self.lock:
                if rid not in self.pending:
                    return
                self.pending.remove(rid)
                block_id = self.block_requests.pop(rid, None)
                if msg.get("result") is True and not msg.get("error"):
                    self.accepted += 1
                    print("Share accepted", flush=True)
                    if block_id:
                        print(
                            f"Network candidate {block_id} | pool ACK, chain confirmation required",
                            flush=True,
                        )
                else:
                    self.rejected += 1
                    print("Share rejected", flush=True)
                    if block_id:
                        print(
                            f"Network candidate {block_id} | pool rejected", flush=True
                        )
                if self.replay and rid == self.final_request:
                    self.stop.set()
            # Record the ACK even if the pool closes before our next rate sample.
            if self.meter and self.meter.totals is not None:
                self.meter.totals.update(accepted=self.accepted, rejected=self.rejected)

    def serve(self, sock):
        self.sock = sock
        sock.settimeout(425 if self.replay else 180)
        with ThreadPoolExecutor(max_workers=1) as self.pool:
            try:
                self.send(1, "mining.subscribe", ["RadxaBTC/1.0"])
                with sock.makefile("rb") as f:
                    while not self.stop.is_set():
                        line = f.readline(MAX_LINE + 1)
                        if not line:
                            if self.problem:
                                raise self.problem
                            raise ConnectionError("pool disconnected")
                        if len(line) > MAX_LINE:
                            raise PoolError("oversize line")
                        self.receive(json.loads(line, parse_float=Decimal))
            finally:
                self.stop.set()
                self.job_cancel.set()
                self.disconnect()
                with self.lock:
                    for block_id in self.block_requests.values():
                        print(
                            f"Network candidate {block_id} | no pool ACK, delivery unknown",
                            flush=True,
                        )
        if self.problem:
            raise self.problem


def connect(url):
    u = endpoint(url)
    sock = socket.create_connection((u.hostname, u.port), timeout=12)
    if u.scheme != "stratum+tcp":
        try:
            return ssl.create_default_context().wrap_socket(
                sock, server_hostname=u.hostname
            )
        except BaseException:
            sock.close()
            raise
    return sock


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--pool", required=True, help="Full Stratum v1 endpoint; TLS recommended"
    )
    p.add_argument(
        "--worker",
        default=os.getenv("BTC_WORKER"),
        help="Pool worker or address (defaults to BTC_WORKER)",
    )
    p.add_argument(
        "--verify-solo",
        action="store_true",
        help="Require the sole coinbase payment to match the worker Taproot address",
    )
    p.add_argument("--cores", type=int, choices=range(1, 9), default=8)
    p.add_argument("--lanes", type=int, choices=[1, 2, 3], default=3)
    p.add_argument("--retries", type=int, choices=range(0, 11), default=3)
    p.add_argument(
        "--save-totals",
        action="store_true",
        help="Persist counts for the configured miner",
    )
    args = p.parse_args()
    endpoint(args.pool)
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", args.worker or ""):
        p.error("missing or invalid worker name")
    os.nice(10)
    e = Engine()
    for i in range(args.retries + 1):
        wait_for_cooling()
        try:
            s = Session(
                e,
                cores(args.cores),
                args.lanes,
                args.worker,
                os.getenv("STRATUM_PASSWORD", "x"),
            )
            if args.verify_solo:
                s.payout_script = taproot_script(args.worker)
            counts = Totals() if args.save_totals else None
            with connect(args.pool) as sock, Meter("POOL", totals=counts) as meter:
                s.meter = meter
                s.serve(sock)
            break
        except ssl.SSLCertVerificationError:
            raise
        except OSError as exc:
            if s.problem and not isinstance(s.problem, ConnectionError):
                raise s.problem from exc
            if i == args.retries:
                raise
            print("Connection lost:", type(exc).__name__, "retrying", flush=True)
            time.sleep(min(30, 2 ** (i + 1)))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Stopped")
    except (OSError, PoolError, RuntimeError, TypeError, ValueError) as error:
        raise SystemExit(f"Stopped: {error}") from None
