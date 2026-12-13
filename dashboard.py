"""Bitcoin dashboard for a 128 x 128 Seengreat ST7735S display."""

import signal
import subprocess
import time
from functools import lru_cache
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from lcd import Display
from mainnet import Mainnet
from telemetry import read_record

BASE = Path(__file__).resolve().parent
ANGLE = BASE / ".lcd-angle"
ORANGE = "#FF9D21"
GREEN = "#45E4BA"
WHITE = "#F8FBFF"
MUTED = "#ADBED2"
DARK = "#09121D"
BLUE = "#71C8FF"
RULE = "#26394A"
FONT_PATH = Path("/usr/share/fonts/truetype/dejavu")


@lru_cache(maxsize=40)
def font(size, mono=False):
    path = FONT_PATH / ("DejaVuSansMono-Bold.ttf" if mono else "DejaVuSans-Bold.ttf")
    return ImageFont.truetype(str(path), size)


def elapsed(seconds):
    value = int(seconds)
    if value >= 3600:
        return f"{value // 3600}h {value // 60 % 60:02}m"
    return f"{value // 60:02}:{value % 60:02}"


def render(record, page=0, network=None, idle_status="IDLE"):
    im = Image.new("RGB", (128, 128), DARK)
    d = ImageDraw.Draw(im)

    def txt(x, y, s, size, color=WHITE, anchor="lm", width=118, mono=False):
        face = font(size, mono)
        while size > 7 and d.textlength(s, font=face) > width:
            size -= 1
            face = font(size, mono)
        d.text((x, y), s, font=face, fill=color, anchor=anchor)

    active = bool(record and record["active"])
    status = "LIVE" if active else idle_status
    tone = GREEN if active else ("#FF8888" if status == "FAIL" else MUTED)
    d.ellipse((5, 4, 23, 22), fill=ORANGE)
    txt(14, 13, "B", 14, anchor="mm")
    for x in [12, 15]:
        d.line((x, 6, x, 8), fill=WHITE)
        d.line((x, 18, x, 20), fill=WHITE)
    txt(28, 13, "BITCOIN", 12, width=59)
    d.rounded_rectangle(
        (88, 5, 122, 21), radius=5, fill="#14372F" if active else "#233448"
    )
    txt(105, 13, status, 10, tone, "mm")
    d.line((6, 26, 121, 26), fill=RULE)
    net = network or {}
    if page == 0 and active:
        height = record.get("height")
        name = f"SOLO  #{height:,}" if type(height) is int else "POOL MINING"
        txt(64, 36, name, 11, GREEN, "mm")
        txt(6, 56, f"{record['mh_s']:.2f}", 25, WHITE, width=77)
        txt(122, 59, "MH/s", 13, BLUE, "rm", width=39)
        txt(6, 79, "HASHES", 9, MUTED, width=36)
        counts = record.get("totals", record)
        total = counts["hashes"]
        text = f"{total:,}" if total < 10**12 else f"{total / 1e12:.3f} TH"
        txt(122, 79, text, 10, WHITE, "rm", width=74, mono=True)
        d.line((6, 90, 121, 90), fill=RULE)
        for x, title, v, col, w in [
            (22, "OK", counts["accepted"], GREEN, 33),
            (
                60,
                "REJ",
                counts["rejected"],
                "#FF7C78" if counts["rejected"] else MUTED,
                35,
            ),
            (103, "RUN", elapsed(record["seconds"]), WHITE, 47),
        ]:
            txt(x, 100, title, 9, MUTED, "mm")
            txt(x, 115, str(v), 13, col, "mm", width=w, mono=True)
        return im
    if net:
        txt(64, 37, "MAINNET BLOCK", 11, ORANGE, "mm")
        txt(64, 56, f"#{net['height']:,}", 22, WHITE, "mm")
        txt(6, 78, f"{net['tx']:,} TX", 11, GREEN, width=62)
        txt(122, 78, elapsed(net["age"]) + " ago", 10, MUTED, "rm", width=54, mono=True)
    else:
        txt(64, 50, "MAINNET", 13, ORANGE, "mm")
        txt(64, 72, "WAITING FOR DATA", 10, MUTED, "mm")
    d.line((6, 89, 121, 89), fill=RULE)
    if page == 0:
        txt(6, 107, "RADXA", 10, MUTED, width=40)
        txt(122, 107, "0.00 MH/s", 12, WHITE, "rm", width=71)
    else:
        txt(6, 100, "NET", 10, MUTED)
        rate = net.get("network_rate")
        txt(
            122,
            100,
            f"{rate / 1e18:,.1f} EH/s" if rate else "--",
            11,
            BLUE,
            "rm",
            width=81,
        )
        txt(6, 117, "DIFF", 10, MUTED)
        txt(
            122,
            117,
            f"{net['difficulty'] / 1e12:.2f} T" if net else "--",
            11,
            WHITE,
            "rm",
            width=81,
        )
    return im


def angle():
    try:
        n = int(ANGLE.read_text())
        return n if n in (0, 90, 180, 270) else 0
    except (ValueError, OSError):
        return 0


def inactive_label():
    try:
        state = subprocess.run(
            ["systemctl", "is-active", "radxa-btc-miner.service"],
            capture_output=True,
            text=True,
            timeout=1,
        ).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return "IDLE"
    return {"failed": "FAIL", "active": "WAIT", "activating": "WAIT"}.get(state, "IDLE")


def serve():
    stop = False

    def finish(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, finish)
    signal.signal(signal.SIGINT, finish)
    chain = Mainnet()
    chain.start()
    prev = None
    display_on = True
    page = 0
    rot = angle()
    with Display() as panel:
        panel.enable_keys()
        print(
            f"LCD ready | {sum(len(m) for _, m in panel.keys)} keys | rotation {rot}",
            flush=True,
        )
        keys = set()
        held = set()
        changed = due = 0
        cached = None
        next_status = 0
        label = "IDLE"
        while not stop:
            now = time.monotonic()
            raw = panel.pressed()
            if raw != keys:
                keys = raw
                changed = now
            if now - changed >= 0.04 and held != keys:
                pressed = keys - held
                held = keys
                if pressed:
                    if not display_on or "K4" in pressed:
                        display_on = not display_on
                        if not display_on:
                            panel.backlight(False)
                    elif "center" in pressed:
                        rot = (rot + 180) % 360
                        try:
                            ANGLE.write_text(str(rot))
                        except OSError:
                            pass
                    else:
                        page = 1 - page
                    cached = None
                    due = 0
            if now >= due:
                rec = read_record()
                if rec and not rec["active"]:
                    rec = None
                if bool(prev) != bool(rec):
                    if rec:
                        page = 0
                    print("POOL LIVE" if rec else "MINER IDLE", flush=True)
                net = chain.current()
                if not rec and (now >= next_status or bool(prev) != bool(rec)):
                    label = inactive_label()
                    next_status = now + 6
                prev = rec
                # Only the visible page should cause an SPI update.
                token = (
                    page,
                    rot,
                    bool(rec),
                    label if not rec else "",
                    net if page or not rec else rec,
                )
                if display_on and token != cached:
                    frame = render(rec, page, net, label)
                    panel.show(frame, rot)
                    cached = token
                due = now + 1
            time.sleep(0.04)


if __name__ == "__main__":
    serve()
