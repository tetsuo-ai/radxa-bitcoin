"""Read-only Bitcoin mainnet data. No payout addresses, names or keys sent."""

import json
import time
from http.client import HTTPException
from threading import Thread
from urllib.request import Request, urlopen


def get(path):
    request = Request(
        "https://mempool.space/api/" + path, headers={"User-Agent": "Cubie-BTC-LCD/1"}
    )
    with urlopen(request, timeout=6) as response:
        data = response.read(1048577)
        if len(data) > 1048576:
            raise ValueError("response too large")
        return json.loads(data)


class Mainnet:
    def __init__(self):
        self.data = {}
        self.last_rate = 0
        self.retry_rate = 0

    def refresh(self):
        b = get("blocks")[0]
        height, timestamp, count = (
            int(b["height"]),
            int(b["timestamp"]),
            int(b["tx_count"]),
        )
        difficulty = float(b["difficulty"])
        if not (
            0 < height < 100000000
            and 0 < timestamp < time.time() + 7200
            and 0 < count < 1000000
            and 0 < difficulty < 1e30
        ):
            raise ValueError("bad block")
        snapshot = dict(
            stamp=time.monotonic(),
            height=height,
            timestamp=timestamp,
            tx=count,
            difficulty=difficulty,
        )
        if self.data.get("height") != height:
            print(f"Bitcoin mainnet | block {height} | {count} tx", flush=True)
        if self.last_rate and time.monotonic() - self.last_rate < 600:
            snapshot = dict(snapshot, network_rate=self.rate)
        elif time.monotonic() >= self.retry_rate:
            self.data = snapshot
            self.retry_rate = time.monotonic() + 180
            try:
                rate = float(get("v1/mining/hashrate/3d")["currentHashrate"])
                if 0 < rate < 1e35:
                    self.rate = rate
                    self.last_rate = time.monotonic()
                    snapshot = dict(snapshot, network_rate=rate)
            except (
                HTTPException,
                OSError,
                TypeError,
                ValueError,
                KeyError,
                IndexError,
                OverflowError,
            ):
                pass
        self.data = snapshot

    def run(self):
        while True:
            try:
                self.refresh()
            except (
                HTTPException,
                OSError,
                ValueError,
                TypeError,
                KeyError,
                IndexError,
                OverflowError,
            ) as e:
                print("Bitcoin network unavailable:", type(e).__name__, flush=True)
            time.sleep(60)

    def start(self):
        Thread(target=self.run, daemon=True).start()

    def current(self):
        snapshot = self.data
        if not snapshot or time.monotonic() - snapshot["stamp"] > 140:
            return {}
        return dict(snapshot, age=max(0, int(time.time()) - snapshot["timestamp"]))
