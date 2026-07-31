"""PBKDF2, implemented from the specification.

This is the primary auditable implementation. ``hashlib.pbkdf2_hmac`` appears
only in the test suite, clearly labelled, as an independent comparison.

Specification: RFC 2898 (PKCS #5 v2.0) section 5.2, restated in RFC 8018.
https://www.rfc-editor.org/rfc/rfc8018#section-5.2

Where this sits in a wallet
---------------------------
Your 24 words are not your key. BIP39 puts them through this function to get
the 64-byte seed that BIP32 then turns into a key tree:

    seed = PBKDF2(
        password   = mnemonic, NFKD-normalised, UTF-8 encoded
        salt       = b"mnemonic" + passphrase
        iterations = 2048
        length     = 64 bytes
        PRF        = HMAC-SHA-512
    )

Two consequences worth understanding before you rely on them:

  * The mnemonic is the *password* and the passphrase is part of the *salt*.
    Any passphrase produces a valid seed, and therefore a valid wallet. There
    is no such thing as a wrong BIP39 passphrase; a typo silently gives you
    a different, empty wallet rather than an error.
  * Nothing here checks the mnemonic. PBKDF2 will happily derive a seed from
    words that fail the BIP39 checksum. That check happens in ``bip39.py``.

Why it is deliberately slow
---------------------------
2048 iterations exist to make guessing expensive. If you ever wrap this in a
loop to search for something, that cost is working exactly as intended.

Note that 2048 iterations is very low by modern standards; it protects a
128-bit-entropy secret, not a human-chosen password. A BIP39 passphrase you
invented yourself is not defended by this iteration count.
"""

from __future__ import annotations

from verify_dont_trust.hmac import SHA512, HashFunction, hmac

BIP39_ITERATIONS = 2048
BIP39_SEED_LENGTH_BYTES = 64
BLOCK_INDEX_LENGTH_BYTES = 4


# ---------------------------------------------------------------------------
# region: pbkdf2
# ---------------------------------------------------------------------------


def pbkdf2(
    hash_function: HashFunction,
    password: bytes,
    salt: bytes,
    iterations: int,
    derived_key_length: int,
) -> bytes:
    """Derive ``derived_key_length`` bytes from ``password`` and ``salt``.

    RFC 8018 section 5.2. The derived key is assembled from blocks:

        DK = T(1) || T(2) || ... truncated to the requested length

    Each block is the XOR of a chain of HMACs, where the first is taken over
    the salt followed by the block's own 1-based index, big-endian, and each
    later one is taken over the previous HMAC's output:

        U(1) = HMAC(password, salt || INT_32_BE(block_index))
        U(j) = HMAC(password, U(j-1))
        T(i) = U(1) XOR U(2) XOR ... XOR U(iterations)

    The XOR chain is what makes the work unavoidable: you cannot shortcut to
    the answer without walking every iteration in order.

    Blocks are independent of one another, which is why asking for 64 bytes
    gives you the same first 32 bytes as asking for 32.
    """
    if not isinstance(password, (bytes, bytearray)):
        raise TypeError("password must be bytes; encode text explicitly first")
    if not isinstance(salt, (bytes, bytearray)):
        raise TypeError("salt must be bytes; encode text explicitly first")
    if iterations < 1:
        raise ValueError("iterations must be at least 1")
    if derived_key_length < 1:
        raise ValueError("derived_key_length must be at least 1")

    digest_size = hash_function.digest_size_bytes
    maximum_length = (2**32 - 1) * digest_size
    if derived_key_length > maximum_length:
        raise ValueError("derived key would need more than 2**32 - 1 blocks")

    password = bytes(password)
    salt = bytes(salt)

    blocks_required = -(-derived_key_length // digest_size)  # ceiling division
    derived = bytearray()

    for block_index in range(1, blocks_required + 1):
        index_suffix = block_index.to_bytes(BLOCK_INDEX_LENGTH_BYTES, "big")
        current = hmac(hash_function, password, salt + index_suffix)
        accumulated = bytearray(current)

        for _ in range(iterations - 1):
            current = hmac(hash_function, password, current)
            for position, byte in enumerate(current):
                accumulated[position] ^= byte

        derived.extend(accumulated)

    return bytes(derived[:derived_key_length])


# endregion


def pbkdf2_hmac_sha512(
    password: bytes,
    salt: bytes,
    iterations: int = BIP39_ITERATIONS,
    derived_key_length: int = BIP39_SEED_LENGTH_BYTES,
) -> bytes:
    """PBKDF2 with HMAC-SHA-512, defaulting to the BIP39 parameters.

    The defaults are BIP39's: 2048 iterations, 64 bytes out. Pass others
    explicitly if you are doing something that is not BIP39.
    """
    return pbkdf2(SHA512, password, salt, iterations, derived_key_length)
