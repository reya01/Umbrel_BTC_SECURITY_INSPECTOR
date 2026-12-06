"""BIP-380 output descriptor checksum.

A small, self-contained implementation so pasted descriptors with a checksum
can be checked for transcription errors.  See Bitcoin Core's descriptor
checksum design and BIP-380 test vectors.
"""
from __future__ import annotations

INPUT_CHARSET = (
    "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
    "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
)
CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GENERATOR = (0xF5DEE51989, 0xA9FDCA3312, 0x1BAB10E32D, 0x3706B1677A, 0x644D626FFD)


def _polymod(symbols: list[int]) -> int:
    chk = 1
    for value in symbols:
        top = chk >> 35
        chk = ((chk & 0x7FFFFFFFF) << 5) ^ value
        for i, generator in enumerate(GENERATOR):
            if (top >> i) & 1:
                chk ^= generator
    return chk


def _expand(value: str) -> list[int] | None:
    groups: list[int] = []
    symbols: list[int] = []
    for char in value:
        if char not in INPUT_CHARSET:
            return None
        position = INPUT_CHARSET.index(char)
        symbols.append(position & 31)
        groups.append(position >> 5)
        if len(groups) == 3:
            symbols.append(groups[0] * 9 + groups[1] * 3 + groups[2])
            groups = []
    if groups:
        section = 0
        for i, group in enumerate(groups):
            section += group * (3 ** (len(groups) - 1 - i))
        symbols.append(section)
    return symbols


def create(value: str) -> str:
    body = value.split("#", 1)[0]
    symbols = _expand(body)
    if symbols is None:
        raise ValueError("Descriptor contains characters outside the checksum alphabet")
    checksum = _polymod(symbols + [0] * 8) ^ 1
    return "".join(CHECKSUM_CHARSET[(checksum >> (5 * (7 - i))) & 31] for i in range(8))


def verify(value: str, checksum: str) -> bool:
    try:
        expected = create(value)
    except ValueError:
        return False
    # Constant-time comparison is not needed for a public checksum, but this
    # avoids leaking a partially-matching checksum through timing in principle.
    if len(expected) != len(checksum):
        return False
    difference = 0
    for left, right in zip(expected, checksum):
        difference |= ord(left) ^ ord(right)
    return difference == 0