"""Taproot payout check for a direct, zero-fee solo Bitcoin template."""

from io import BytesIO

ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def taproot_script(address):
    """Decode a canonical Bitcoin mainnet v1 address using BIP350."""
    if not address.startswith("bc1p") or len(address) != 62:
        raise ValueError("expected mainnet Taproot address")
    words = [ALPHABET.index(c) for c in address[3:]]
    check = 1
    for word in [3, 3, 0, 2, 3] + words:  # expanded HRP "bc"
        top = check >> 25
        check = ((check & 0x1FFFFFF) << 5) ^ word
        for i, gen in enumerate(
            (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
        ):
            if top & (1 << i):
                check ^= gen
    if check != 0x2BC830A3 or words[0] != 1 or words[-7] & 15:
        raise ValueError("invalid Taproot checksum or padding")
    bits = 0
    for word in words[1:-6]:
        bits = bits * 32 + word
    return bytes([0x51, 0x20]) + (bits >> 4).to_bytes(32, "big")


def verify_coinbase(job, extra2, expected):
    """Allow a single spendable output, plus zero-value commitments.

    Stratum v1 supplies the non-witness serialization used for the txid.
    Reject unfamiliar transaction layouts rather than inferring a payout.
    """
    stream = BytesIO(job.cb1 + job.enonce1 + extra2 + job.cb2)

    def read(n):
        data = stream.read(n)
        if len(data) != n:
            raise ValueError("truncated coinbase")
        return data

    def integer(n):
        return int.from_bytes(read(n), "little")

    def length():
        value = integer(1)
        if value > 252:
            raise ValueError("unsupported coinbase field length")
        return value

    read(4)
    if length() != 1 or read(36) != bytes(32) + b"\xff" * 4:
        raise ValueError("not a coinbase")
    size = length()
    if not 2 <= size <= 100:
        raise ValueError("invalid coinbase script")
    first = stream.tell()
    if not first <= len(job.cb1) <= first + size - len(job.enonce1) - len(extra2):
        raise ValueError("extranonce outside script")
    script = read(size)
    if not 1 <= script[0] <= 5 or script[0] >= size:
        raise ValueError("invalid BIP34 block height")
    width = script[0]
    if first + width + 1 > len(job.cb1):
        raise ValueError("variable BIP34 height")
    if script[width] & 0x80 or (
        script[width] == 0 and (width == 1 or not script[width - 1] & 0x80)
    ):
        raise ValueError("negative or non-minimal height")
    height = int.from_bytes(script[1 : 1 + width], "little")
    read(4)
    amount = 0
    for _ in range(length()):
        value = integer(8)
        destination = read(length())
        if value == 0 and destination.startswith(b"\x6a"):
            continue
        if not value or destination != expected or amount > 0:
            raise ValueError("unexpected coinbase payout, stopping miner")
        amount = value
    read(4)
    if stream.read(1) or not 0 < amount <= 21000000 * 100000000:
        raise ValueError("invalid coinbase payment")
    return height, amount
