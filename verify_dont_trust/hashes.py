"""The two hash compositions Bitcoin uses everywhere.

Neither is a new algorithm. Both are ordinary applications of the hashes in
``sha256.py`` and ``ripemd160.py``, given names because they appear constantly
and because getting the order or the count wrong produces a valid-looking
result that is simply the wrong address.
"""

from __future__ import annotations

from verify_dont_trust.ripemd160 import ripemd160
from verify_dont_trust.sha256 import sha256

HASH160_LENGTH_BYTES = 20
CHECKSUM_LENGTH_BYTES = 4


def double_sha256(data: bytes) -> bytes:
    """SHA-256 applied twice. 32 bytes out.

    Used for Base58Check checksums, transaction identifiers and block hashes.

    The second pass is often explained as protection against length-extension
    attacks, which the construction does happen to provide. Satoshi never wrote
    down a reason, so treat any confident explanation with mild suspicion; what
    matters here is that it is two passes and not one.
    """
    return sha256(sha256(data))


def hash160(data: bytes) -> bytes:
    """RIPEMD-160 of SHA-256 of the data. 20 bytes out.

    This is what stands between a public key and an address. Two different
    hash families in sequence, so a break in one does not obviously break the
    pair, and 160 bits rather than 256 because addresses have to be typed and
    written down by humans.

    Order matters and is easy to invert by accident: SHA-256 first, then
    RIPEMD-160. Doing it the other way round yields 20 perfectly plausible
    bytes and an address nobody can spend from.
    """
    digest = ripemd160(sha256(data))
    assert len(digest) == HASH160_LENGTH_BYTES
    return digest


def checksum(data: bytes) -> bytes:
    """The first four bytes of ``double_sha256``, as Base58Check uses."""
    return double_sha256(data)[:CHECKSUM_LENGTH_BYTES]
