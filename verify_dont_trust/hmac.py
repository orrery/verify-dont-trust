"""HMAC, implemented from the specification.

This is the primary auditable implementation. The standard library's ``hmac``
module appears only in the test suite, clearly labelled, as an independent
comparison.

Specification: RFC 2104 and FIPS 198-1.
https://www.rfc-editor.org/rfc/rfc2104

Note on the filename
--------------------
This module is called ``hmac.py`` and Python's standard library also has a
module called ``hmac``. There is no conflict: Python 3 resolves imports
absolutely, so ``import hmac`` anywhere still finds the standard library one,
and this module is only ever reached as ``verify_dont_trust.hmac``.

What HMAC is for
----------------
A hash answers "what is the fingerprint of this data". A MAC answers "was this
data produced by someone holding this key". BIP32 uses the second question to
build a key tree: each child key is an HMAC of its parent's chain code and some
derivation data, so knowing a child tells you nothing about its siblings.

Why not simply hash the key and message together
------------------------------------------------
The obvious construction, ``H(key || message)``, is broken for the SHA-2
family. Because these hashes work by feeding blocks through a running state and
publishing that state as the digest, anyone holding ``H(key || message)`` can
resume from it and compute ``H(key || message || padding || extra)`` without
knowing the key at all. That is a length-extension attack.

HMAC avoids it by hashing twice with two different derived keys:

    HMAC(K, m) = H( (K' XOR opad) || H( (K' XOR ipad) || m ) )

The outer hash consumes a fixed-size digest rather than attacker-controlled
data, so there is nothing left to extend.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from verify_dont_trust.sha256 import BLOCK_SIZE_BYTES as SHA256_BLOCK_SIZE
from verify_dont_trust.sha256 import DIGEST_SIZE_BYTES as SHA256_DIGEST_SIZE
from verify_dont_trust.sha256 import sha256
from verify_dont_trust.sha512 import BLOCK_SIZE_BYTES as SHA512_BLOCK_SIZE
from verify_dont_trust.sha512 import DIGEST_SIZE_BYTES as SHA512_DIGEST_SIZE
from verify_dont_trust.sha512 import sha512

# RFC 2104 section 2. Two constants, chosen only to differ from each other in
# many bit positions: 0x36 XOR 0x5c = 0x6a, which has half its bits set.
INNER_PAD_BYTE = 0x36
OUTER_PAD_BYTE = 0x5C


@dataclass(frozen=True)
class HashFunction:
    """A hash, described in the terms HMAC needs to know about it.

    ``block_size_bytes`` is the hash's *internal* block size, not its digest
    size. Getting these two confused is the classic HMAC bug: SHA-512 produces
    64 bytes but processes 128-byte blocks, and padding the key to 64 would
    produce a wrong but plausible-looking MAC.
    """

    name: str
    compute: Callable[[bytes], bytes]
    block_size_bytes: int
    digest_size_bytes: int


SHA256 = HashFunction("SHA-256", sha256, SHA256_BLOCK_SIZE, SHA256_DIGEST_SIZE)
SHA512 = HashFunction("SHA-512", sha512, SHA512_BLOCK_SIZE, SHA512_DIGEST_SIZE)


# ---------------------------------------------------------------------------
# region: key-normalisation
# ---------------------------------------------------------------------------


def normalise_key(hash_function: HashFunction, key: bytes) -> bytes:
    """Bring a key of any length to exactly one block, per RFC 2104 section 2.

    Three cases:

      * longer than a block: hash it, then zero-pad the digest;
      * exactly a block: unchanged;
      * shorter: zero-pad on the right.

    A consequence worth knowing: because oversized keys are hashed, a key and
    its digest are interchangeable. HMAC treats a 200-byte key and the 32-byte
    SHA-256 of that key as the same key.
    """
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes")

    key = bytes(key)
    if len(key) > hash_function.block_size_bytes:
        key = hash_function.compute(key)

    padded = key.ljust(hash_function.block_size_bytes, b"\x00")
    assert len(padded) == hash_function.block_size_bytes
    return padded


def _exclusive_or_with_byte(data: bytes, pad_byte: int) -> bytes:
    """XOR every byte of ``data`` with the same constant."""
    return bytes(byte ^ pad_byte for byte in data)


# endregion


# ---------------------------------------------------------------------------
# region: hmac
# ---------------------------------------------------------------------------


def hmac(hash_function: HashFunction, key: bytes, message: bytes) -> bytes:
    """The HMAC of ``message`` under ``key``, using ``hash_function``."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes")

    padded_key = normalise_key(hash_function, key)
    inner_padded_key = _exclusive_or_with_byte(padded_key, INNER_PAD_BYTE)
    outer_padded_key = _exclusive_or_with_byte(padded_key, OUTER_PAD_BYTE)

    inner_digest = hash_function.compute(inner_padded_key + bytes(message))
    return hash_function.compute(outer_padded_key + inner_digest)


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """HMAC-SHA-256. 32 bytes out."""
    return hmac(SHA256, key, message)


def hmac_sha512(key: bytes, message: bytes) -> bytes:
    """HMAC-SHA-512. 64 bytes out.

    This is the one that matters for wallets: BIP32 derives every key in the
    tree with it, and BIP39 uses it as the PBKDF2 pseudorandom function.
    """
    return hmac(SHA512, key, message)


# endregion


# ---------------------------------------------------------------------------
# Intermediate values. The site renders these; it never computes them.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HmacTrace:
    """A complete record of one HMAC computation."""

    hash_name: str
    key: bytes
    key_was_hashed: bool
    padded_key: bytes
    inner_padded_key: bytes
    outer_padded_key: bytes
    message: bytes
    inner_digest: bytes
    mac: bytes

    @property
    def mac_hex(self) -> str:
        return self.mac.hex()


def hmac_with_trace(
    hash_function: HashFunction, key: bytes, message: bytes
) -> tuple[bytes, HmacTrace]:
    """As ``hmac``, but also returns every intermediate value."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes")

    key_was_hashed = len(key) > hash_function.block_size_bytes
    padded_key = normalise_key(hash_function, key)
    inner_padded_key = _exclusive_or_with_byte(padded_key, INNER_PAD_BYTE)
    outer_padded_key = _exclusive_or_with_byte(padded_key, OUTER_PAD_BYTE)

    inner_digest = hash_function.compute(inner_padded_key + bytes(message))
    mac = hash_function.compute(outer_padded_key + inner_digest)

    trace = HmacTrace(
        hash_name=hash_function.name,
        key=bytes(key),
        key_was_hashed=key_was_hashed,
        padded_key=padded_key,
        inner_padded_key=inner_padded_key,
        outer_padded_key=outer_padded_key,
        message=bytes(message),
        inner_digest=inner_digest,
        mac=mac,
    )
    return mac, trace
