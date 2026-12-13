"""Seengreat 1.44 inch ST7735S rev 1.3 on the Cubie A7Z 40-pin header."""

import time
from contextlib import ExitStack

# (gpiochip, offset), addressed by physical pin, not Raspberry Pi BCM numbers.
OUTPUTS = {13: (1, 6), 22: (1, 5), 18: (0, 313)}
KEYS = {
    11: (0, 33, "K1"),
    12: (0, 37, "K2"),
    15: (1, 7, "K3"),
    16: (0, 312, "K4"),
    38: (0, 40, "R"),
    40: (0, 39, "L"),
    29: (0, 34, "left"),
    31: (0, 35, "center"),
    33: (1, 35, "up"),
    35: (0, 38, "right"),
    37: (1, 36, "down"),
}
# ST7735S register data for this panel, 4-wire 8 MHz mode 0. See
# https://seengreat.com/wiki/68/1-44inch-lcd-display (demo, LCD 1inch44)
REGISTERS = (
    (0xB1, "023536"),
    (0xB2, "023536"),
    (0xB3, "023536023536"),
    (0xB4, "03"),
    (0xC0, "a20284"),
    (0xC1, "c5"),
    (0xC2, "0d00"),
    (0xC3, "8d2a"),
    (0xC4, "8dee"),
    (0xC5, "0a"),
    (0x36, "68"),
    (0xE0, "121c1018332c252828272f3c00030310"),
    (0xE1, "121c10182d28232828262f3b00030310"),
    (0xF0, "01"),
    (0xF6, "00"),
    (0x3A, "05"),
)


def rgb565(img):
    import numpy as np

    if img.size != (128, 128):
        raise ValueError("128 x 128 pixels required")
    rgb = np.asarray(img.convert("RGB"), dtype=np.uint16)
    packed = (
        ((rgb[:, :, 0] & 248) << 8) | ((rgb[:, :, 1] & 252) << 3) | (rgb[:, :, 2] >> 3)
    )
    return packed.astype(">u2").tobytes()


class Display:
    def __enter__(self):
        import gpiod
        import spidev
        from gpiod.line import Direction, Value

        self.stack = ExitStack()
        self.gpiod = gpiod
        self.keys = []
        self.outputs = {}
        self.lit = False
        try:
            for pin, (chip, offset) in OUTPUTS.items():
                dev = f"/dev/gpiochip{chip}"
                with gpiod.Chip(dev) as c:
                    info = c.get_line_info(offset)
                    if info.used or info.name != f"PIN_{pin}":
                        raise RuntimeError(f"Check GPIO {pin}: {info}")
            for pin in (18, 22, 13):
                chip, offset = OUTPUTS[pin]
                cfg = gpiod.LineSettings(
                    direction=Direction.OUTPUT, output_value=Value.INACTIVE
                )
                self.outputs[pin] = self.stack.enter_context(
                    gpiod.request_lines(
                        f"/dev/gpiochip{chip}", consumer="btc-lcd", config={offset: cfg}
                    )
                )
            self.spi = spidev.SpiDev()
            self.spi.open(1, 0)
            self.stack.callback(self.spi.close)
            self.spi.max_speed_hz = 8000000
            self.spi.mode = 0
            self.spi.bits_per_word = 8
            self.initialize()
            return self
        except BaseException:
            self.stack.close()
            raise

    def enable_keys(self):
        from gpiod.line import Bias, Direction

        for chip in (0, 1):
            path = f"/dev/gpiochip{chip}"
            keymap = {}
            with self.gpiod.Chip(path) as c:
                for pin, (bank, offset, key) in KEYS.items():
                    if chip != bank:
                        continue
                    info = c.get_line_info(offset)
                    if info.name == f"PIN_{pin}" and not info.used:
                        keymap[offset] = key
            if keymap:
                cfg = self.gpiod.LineSettings(
                    direction=Direction.INPUT, bias=Bias.PULL_UP
                )
                req = self.stack.enter_context(
                    self.gpiod.request_lines(
                        path, consumer="btc-keys", config={tuple(keymap): cfg}
                    )
                )
                self.keys.append((req, keymap))

    def pressed(self):
        return {
            keymap[off]
            for req, keymap in self.keys
            for off, val in zip(keymap, req.get_values(list(keymap)))
            if val.value == 0
        }

    def pin(self, physical, state):
        val = self.gpiod.line.Value.ACTIVE if state else self.gpiod.line.Value.INACTIVE
        self.outputs[physical].set_value(OUTPUTS[physical][1], val)

    def backlight(self, on):
        self.pin(18, on)
        self.lit = on

    def command(self, cmd, data=b""):
        self.pin(22, False)
        self.spi.writebytes([cmd])
        if data:
            self.pin(22, True)
            self.spi.writebytes(list(data))

    def initialize(self):
        for level, delay in ((True, 0.01), (False, 0.02), (True, 0.12)):
            self.pin(13, level)
            time.sleep(delay)
        self.command(0x01)
        time.sleep(0.15)
        self.command(0x11)
        time.sleep(0.15)
        for cmd, data in REGISTERS:
            self.command(cmd, bytes.fromhex(data))
        self.command(0x29)
        time.sleep(0.05)

    def show(self, img, rotation=0):
        if rotation not in (0, 90, 180, 270):
            raise ValueError("rotation must be a multiple of 90 degrees")
        data = rgb565(img.rotate(rotation) if rotation else img)
        # MADCTL 0x68 uses a visible window at x=1, y=2.
        self.command(0x2A, bytes([0, 1, 0, 128]))
        self.command(0x2B, bytes([0, 2, 0, 129]))
        self.command(0x2C)
        self.pin(22, True)
        for i in range(0, len(data), 4096):
            self.spi.writebytes2(data[i : i + 4096])
        if not self.lit:
            self.backlight(True)

    def __exit__(self, *exc):
        try:
            self.backlight(False)
            self.command(0x28)
            self.command(0x10)
        finally:
            self.stack.close()
