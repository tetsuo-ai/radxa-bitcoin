"""Verify a full Stratum exchange against Bitcoin block 1 on loopback."""

import argparse
import datetime
import json
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from engine import DIFF1, Engine, cores, dsha, nonce_bytes
from stratum import MAX_LINE, Session, encode
from work import BLOCK1_HEADER, BLOCK1_ID, BLOCK1_NOTIFY


def receive(stream, expected):
    line = stream.readline(MAX_LINE + 1)
    if not line or len(line) > MAX_LINE:
        raise ValueError("missing or oversized client request")
    request = json.loads(line)
    if request.get("method") != expected:
        raise ValueError("expected " + expected)
    return request["id"], request["params"]


def validate(params):
    if len(params) != 5 or params[:4] != ["loopback", "height-1", "00", "4966bc61"]:
        return False
    if not isinstance(params[4], str) or len(params[4]) != 8:
        return False
    header = BLOCK1_HEADER[:76] + nonce_bytes(int(params[4], 16))
    digest = dsha(header)
    return int.from_bytes(digest, "little") <= DIFF1


def server(listener):
    conn, _ = listener.accept()
    with conn, conn.makefile("rb") as stream:
        conn.settimeout(420)

        def ack(request_id, result):
            conn.sendall(encode(dict(id=request_id, result=result, error=None)))

        request_id, _ = receive(stream, "mining.subscribe")
        ack(request_id, [[["mining.notify", "historical"]], "ffff", 1])
        request_id, auth = receive(stream, "mining.authorize")
        if auth != ["loopback", "x"]:
            raise ValueError("unexpected credentials")
        # Send work early to exercise jobs arriving during login.
        conn.sendall(
            encode(dict(id=None, method="mining.set_difficulty", params=[1]))
            + encode(dict(id=None, method="mining.notify", params=BLOCK1_NOTIFY))
        )
        ack(request_id, True)
        solutions = []
        while True:
            request_id, params = receive(stream, "mining.submit")
            ok = validate(params)
            ack(request_id, ok)
            if not ok:
                raise RuntimeError("share verification failed")
            nonce = int(params[4], 16)
            header = BLOCK1_HEADER[:76] + nonce_bytes(nonce)
            block_hash = dsha(header)[::-1].hex()
            solutions.append({"nonce": nonce, "hash": block_hash})
            if header == BLOCK1_HEADER and block_hash == BLOCK1_ID:
                return solutions


def replay(lanes):
    client = Session(
        Engine(), cores(8), lanes, "loopback", replay=True, replay_hash=BLOCK1_ID
    )
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(5)
        listener.listen(1)
        side = pool.submit(server, listener)
        with socket.create_connection(listener.getsockname(), timeout=5) as sock:
            client.serve(sock)
        solutions = side.result()
    if (client.sent, client.accepted, client.rejected) != (
        len(solutions),
        len(solutions),
        0,
    ):
        raise RuntimeError("incorrect submission count")
    result = client.records[-1]
    if (
        result["first_hit"] != solutions[0]["nonce"]
        or solutions[-1]["hash"] != BLOCK1_ID
    ):
        raise RuntimeError("unexpected nonce")
    return dict(
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        test="Stratum v1 localhost only, historical block 1",
        real_btc_earned=0,
        block_hash=BLOCK1_ID,
        historical_nonce=solutions[-1]["nonce"],
        solutions=solutions,
        start_nonce=0,
        submitted=client.sent,
        accepted=client.accepted,
        rejected=client.rejected,
        **result,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lanes", type=int, choices=[1, 2, 3], default=3)
    parser.add_argument("--output")
    args = parser.parse_args()
    os.nice(10)
    print("Offline replay of historical Bitcoin block 1. No BTC payout.", flush=True)
    try:
        report = json.dumps(replay(args.lanes), indent=2) + "\n"
    except KeyboardInterrupt:
        raise SystemExit("Stopped") from None
    print(report, end="")
    if args.output:
        Path(args.output).write_text(report)
