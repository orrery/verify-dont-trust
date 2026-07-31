"""Base58 and Base58Check.

Base58 is base conversion with a hand-picked alphabet. There is no
specification document; the definition is Bitcoin Core's original
implementation, and it long predates the BIPs.

The alphabet is the 62 alphanumeric characters minus four:

    0  O  I  l

removed because they are the pairs people confuse when reading a string off a
screen or a piece of paper. That is the entire design rationale. Base58 exists
because addresses and keys get transcribed by humans.

Why extended keys still use it
------------------------------
Modern addresses are Bech32, which is better in every way that matters:
lower case only, a real error-detecting checksum, and QR codes that encode more
efficiently. But ``xpub``/``zpub`` extended keys are still Base58Check, so
verifying a hardware wallet's account key means implementing this.

What the checksum does
----------------------
Base58Check appends four bytes of ``SHA256(SHA256(payload))``. It catches
typos. It is not a signature and proves nothing about origin: anyone can
construct a well-formed Base58Check string.

Note the asymmetry with Bech32. Base58Check's checksum tells you *that*
something is wrong; Bech32's is designed to tell you *where*.
"""

from __future__ import annotations

from verify_dont_trust.hashes import CHECKSUM_LENGTH_BYTES, checksum

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE = 58
LEADING_ZERO_CHARACTER = ALPHABET[0]  # "1"


class Base58Error(ValueError):
    """The string was not valid Base58 or its checksum did not match."""


# ---------------------------------------------------------------------------
# region: base58
# ---------------------------------------------------------------------------


def encode(data: bytes) -> str:
    """Encode bytes as Base58.

    Two steps that are easy to conflate:

      1. read the whole input as one big-endian integer and repeatedly divide
         by 58, which produces the digits;
      2. handle leading zero bytes separately.

    Step 2 is needed because a leading zero byte adds nothing to an integer;
    0x0012 and 0x12 are the same number, but it does change the payload. So
    each leading zero byte is written as one explicit "1" character.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("base58 encodes bytes")
    data = bytes(data)

    number = int.from_bytes(data, "big")
    digits: list[str] = []
    while number > 0:
        number, remainder = divmod(number, BASE)
        digits.append(ALPHABET[remainder])

    leading_zero_bytes = len(data) - len(data.lstrip(b"\x00"))
    return LEADING_ZERO_CHARACTER * leading_zero_bytes + "".join(reversed(digits))


def decode(text: str) -> bytes:
    """Decode Base58 back to bytes."""
    if not isinstance(text, str):
        raise TypeError("base58 decodes a string")

    number = 0
    for position, character in enumerate(text, start=1):
        index = ALPHABET.find(character)
        if index < 0:
            raise Base58Error(
                f"character {position} ({character!r}) is not in the Base58 alphabet"
            )
        number = number * BASE + index

    leading_ones = len(text) - len(text.lstrip(LEADING_ZERO_CHARACTER))
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * leading_ones + body


# endregion


# ---------------------------------------------------------------------------
# region: base58check
# ---------------------------------------------------------------------------


def encode_check(payload: bytes) -> str:
    """Append a four-byte checksum, then Base58 encode."""
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("base58check encodes bytes")
    payload = bytes(payload)
    return encode(payload + checksum(payload))


def decode_check(text: str) -> bytes:
    """Base58 decode and verify the checksum, returning the payload.

    A single mistyped character almost always fails here rather than silently
    yielding a different valid payload, which is the entire reason the
    checksum exists.
    """
    raw = decode(text)
    if len(raw) < CHECKSUM_LENGTH_BYTES:
        raise Base58Error("string is too short to contain a checksum")

    payload, presented = raw[:-CHECKSUM_LENGTH_BYTES], raw[-CHECKSUM_LENGTH_BYTES:]
    expected = checksum(payload)
    if presented != expected:
        raise Base58Error(
            f"checksum mismatch: string carries {presented.hex()}, "
            f"payload requires {expected.hex()}"
        )
    return payload


# endregion
