"""Bech32 and Bech32m, the checksummed base32 format used by native SegWit.

Specifications:
  * BIP173, "Base32 address format for native v0-16 witness outputs".
    https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki
  * BIP350, which replaces the checksum constant for witness versions 1+.
    https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki

Shape of an address
-------------------
    bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
    |  | |                                  |
    |  | data part                          checksum (last 6 characters)
    |  separator, always the last "1" in the string
    human-readable part: "bc" for mainnet, "tb" for testnet

The separator is ``1`` precisely because ``1`` is *not* in the data alphabet,
so the split point is unambiguous even though the human-readable part may
itself contain digits.

The alphabet excludes ``1``, ``b``, ``i`` and ``o``, and the order is not
alphabetical; it is arranged so that characters which look alike are far
apart in value, which helps the checksum tell them apart.

Why the checksum is unusually good
----------------------------------
Base58Check appends a truncated hash: it tells you something is wrong. Bech32
uses a BCH code over GF(32), which guarantees detection of **up to four
substituted characters**, and makes undetected error probability below
one in a billion beyond that. It can also identify *which* characters are
likely wrong, so wallets can point at the mistake, though this module does
not implement error location, only detection.

Case
----
An address is valid in all-lower or all-upper case, never mixed. Lower case is
the canonical form; upper case exists because QR codes encode it more
compactly. The checksum is computed over the lower-case form either way.

The 2017 mistake, and why there are two constants
-------------------------------------------------
The original Bech32 checksum has a flaw: inserting or deleting a ``q``
immediately before the final checksum can go undetected in some cases. It does
not matter for witness version 0, whose program lengths are fixed at 20 or 32
bytes, so an insertion changes the length and is caught anyway. For the
variable-length programs allowed from version 1, it does matter.

BIP350 therefore changed the final constant from ``1`` to ``0x2bc830a3`` for
witness versions 1 and above. The two encodings are otherwise identical. A
version 0 address must use Bech32 and a version 1+ address must use Bech32m;
accepting the wrong one for a given version is a real bug that this module's
tests check for explicitly.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
SEPARATOR = "1"
CHECKSUM_LENGTH = 6
MAXIMUM_LENGTH = 90
MINIMUM_HRP_CHARACTER = 33
MAXIMUM_HRP_CHARACTER = 126

BECH32_CONSTANT = 1
BECH32M_CONSTANT = 0x2BC830A3

# The BCH generator coefficients. Specification BIP173, "Checksum design".
GENERATOR_COEFFICIENTS = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


class Encoding(Enum):
    """Which of the two checksum constants a string uses."""

    BECH32 = BECH32_CONSTANT
    BECH32M = BECH32M_CONSTANT


class Bech32Error(ValueError):
    """The string was not valid Bech32 or Bech32m."""


# ---------------------------------------------------------------------------
# region: checksum
# ---------------------------------------------------------------------------


def polymod(values: list[int]) -> int:
    """The BCH checksum function over GF(32).

    Treats the input as coefficients of a polynomial and reduces it modulo the
    generator polynomial. The five constants are the generator's coefficients;
    each is conditionally mixed in depending on the top bits shifted out.

    This is the one function here you cannot check by reading. It is checked by
    the published test vectors instead.
    """
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for index in range(5):
            if (top >> index) & 1:
                checksum ^= GENERATOR_COEFFICIENTS[index]
    return checksum


def expand_human_readable_part(hrp: str) -> list[int]:
    """Spread the human-readable part into checksum input values.

    Each character contributes twice (its high bits first, then a zero
    separator, then its low bits) so that the checksum covers the prefix as
    well as the data. Without this an attacker could move a valid data part
    onto a different network's prefix.
    """
    return [ord(character) >> 5 for character in hrp] + [0] + [
        ord(character) & 31 for character in hrp
    ]


def verify_checksum(hrp: str, data: list[int]) -> Encoding | None:
    """Which encoding the checksum is valid under, or ``None`` if neither."""
    residue = polymod(expand_human_readable_part(hrp) + data)
    for encoding in Encoding:
        if residue == encoding.value:
            return encoding
    return None


def create_checksum(hrp: str, data: list[int], encoding: Encoding) -> list[int]:
    """The six checksum values for a human-readable part and data."""
    values = expand_human_readable_part(hrp) + data + [0] * CHECKSUM_LENGTH
    residue = polymod(values) ^ encoding.value
    return [(residue >> 5 * (5 - index)) & 31 for index in range(CHECKSUM_LENGTH)]


# endregion


# ---------------------------------------------------------------------------
# region: bit-conversion
# ---------------------------------------------------------------------------


def convert_bits(
    data: list[int], from_bits: int, to_bits: int, pad: bool = True
) -> list[int] | None:
    """Regroup a sequence of values from one bit width to another.

    Addresses need this because a witness program is bytes, groups of 8 bits,
    while Bech32 encodes groups of 5. Twenty bytes is 160 bits, which is 32
    groups of 5 exactly; that tidiness is not an accident.

    When encoding, ``pad`` fills the final group with zero bits. When decoding,
    padding must be *absent or zero* and must be fewer than a whole input
    group: leftover non-zero bits mean the string encodes something other than
    a whole number of bytes. Returns ``None`` rather than raising, so callers
    can treat it as one more validity check.
    """
    accumulator = 0
    bits = 0
    result: list[int] = []
    maximum_value = (1 << to_bits) - 1
    maximum_accumulator = (1 << (from_bits + to_bits - 1)) - 1

    for value in data:
        if value < 0 or (value >> from_bits):
            return None
        accumulator = ((accumulator << from_bits) | value) & maximum_accumulator
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            result.append((accumulator >> bits) & maximum_value)

    if pad:
        if bits:
            result.append((accumulator << (to_bits - bits)) & maximum_value)
    elif bits >= from_bits or ((accumulator << (to_bits - bits)) & maximum_value):
        return None

    return result


# endregion


# ---------------------------------------------------------------------------
# region: encode-decode
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DecodedBech32:
    """A parsed Bech32 string, before any SegWit interpretation."""

    human_readable_part: str
    data: tuple[int, ...]
    encoding: Encoding


def encode(hrp: str, data: list[int], encoding: Encoding) -> str:
    """Assemble a Bech32 string from a prefix and 5-bit data values."""
    if any(value < 0 or value > 31 for value in data):
        raise Bech32Error("data values must each fit in 5 bits")

    combined = data + create_checksum(hrp, data, encoding)
    result = hrp + SEPARATOR + "".join(CHARSET[value] for value in combined)

    if len(result) > MAXIMUM_LENGTH:
        raise Bech32Error(f"result is {len(result)} characters, maximum is {MAXIMUM_LENGTH}")
    return result


def decode(text: str) -> DecodedBech32:
    """Parse and checksum-verify a Bech32 or Bech32m string.

    Every check below corresponds to an entry in the BIP173 or BIP350 lists of
    invalid strings.
    """
    if not isinstance(text, str):
        raise TypeError("bech32 decodes a string")

    if len(text) > MAXIMUM_LENGTH:
        raise Bech32Error(f"string is {len(text)} characters, maximum is {MAXIMUM_LENGTH}")

    if text.lower() != text and text.upper() != text:
        raise Bech32Error("string mixes upper and lower case")
    normalised = text.lower()

    for character in normalised:
        if not MINIMUM_HRP_CHARACTER <= ord(character) <= MAXIMUM_HRP_CHARACTER:
            raise Bech32Error(f"character {character!r} is outside the printable range")

    position = normalised.rfind(SEPARATOR)
    if position < 1:
        raise Bech32Error("no separator, or the human-readable part is empty")
    if position + CHECKSUM_LENGTH + 1 > len(normalised):
        raise Bech32Error("checksum is too short")

    hrp = normalised[:position]
    data_characters = normalised[position + 1 :]

    data: list[int] = []
    for index, character in enumerate(data_characters):
        value = CHARSET.find(character)
        if value < 0:
            raise Bech32Error(
                f"data character {index + 1} ({character!r}) is not in the Bech32 alphabet"
            )
        data.append(value)

    encoding = verify_checksum(hrp, data)
    if encoding is None:
        raise Bech32Error("checksum does not match")

    return DecodedBech32(
        human_readable_part=hrp,
        data=tuple(data[:-CHECKSUM_LENGTH]),
        encoding=encoding,
    )


# endregion
