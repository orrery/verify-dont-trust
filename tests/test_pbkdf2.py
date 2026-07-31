"""Official test vectors for ``verify_dont_trust.pbkdf2``.

Sources:

  * RFC 7914 section 11, which publishes PBKDF2-HMAC-SHA256 vectors.
    https://www.rfc-editor.org/rfc/rfc7914
  * BIP39, whose seed derivation is PBKDF2-HMAC-SHA512 with 2048 iterations.
    https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki

RFC 6070 is the usual PBKDF2 reference but its vectors are HMAC-SHA-1, which
this project does not implement, so they cannot be used here.

Note on the SHA-512 vector below: it is the first official BIP39 vector. The
full set of BIP39 vectors lives in ``test_bip39.py``; this one is repeated here
so that a PBKDF2 failure is diagnosable without BIP39 in the picture.

Run:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import hashlib
import unittest

from verify_dont_trust.hmac import SHA256, SHA512
from verify_dont_trust.pbkdf2 import pbkdf2, pbkdf2_hmac_sha512

RFC_7914_SHA256_PASSWD_SALT = (
    "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
    "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
)

# BIP39 English vector 1: entropy 0x00000000000000000000000000000000,
# passphrase "TREZOR", so the salt is b"mnemonic" + b"TREZOR".
BIP39_VECTOR_1_MNEMONIC = (
    b"abandon abandon abandon abandon abandon abandon "
    b"abandon abandon abandon abandon abandon about"
)
BIP39_VECTOR_1_SEED = (
    "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553"
    "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
)


class Rfc7914Tests(unittest.TestCase):
    def test_pbkdf2_hmac_sha256_one_iteration(self) -> None:
        derived = pbkdf2(SHA256, b"passwd", b"salt", iterations=1, derived_key_length=64)
        self.assertEqual(derived.hex(), RFC_7914_SHA256_PASSWD_SALT)


class Bip39SeedTests(unittest.TestCase):
    """The step that turns your words into the number a wallet actually uses.

    2048 iterations in pure Python takes a second or two. That slowness is the
    point of a key derivation function, not a defect in this implementation."""

    def test_first_official_bip39_vector(self) -> None:
        seed = pbkdf2_hmac_sha512(
            password=BIP39_VECTOR_1_MNEMONIC,
            salt=b"mnemonic" + b"TREZOR",
            iterations=2048,
            derived_key_length=64,
        )
        self.assertEqual(seed.hex(), BIP39_VECTOR_1_SEED)


class BlockAssemblyTests(unittest.TestCase):
    """Derived keys longer than one digest are built from several blocks, each
    salted with its own big-endian index. Off-by-one errors in that index are
    the classic PBKDF2 bug, so the multi-block cases matter."""

    def test_output_length_is_exactly_as_requested(self) -> None:
        for length in (1, 16, 31, 32, 33, 64, 65, 100):
            with self.subTest(length=length):
                derived = pbkdf2(
                    SHA256, b"password", b"salt", iterations=2, derived_key_length=length
                )
                self.assertEqual(len(derived), length)

    def test_a_longer_key_extends_a_shorter_one(self) -> None:
        # Block i does not depend on block i-1, so a 100-byte key must begin
        # with exactly the same bytes as a 32-byte key.
        short = pbkdf2(SHA256, b"password", b"salt", iterations=2, derived_key_length=32)
        long = pbkdf2(SHA256, b"password", b"salt", iterations=2, derived_key_length=100)
        self.assertEqual(long[:32], short)

    def test_more_iterations_change_the_result(self) -> None:
        one = pbkdf2(SHA256, b"password", b"salt", iterations=1, derived_key_length=32)
        two = pbkdf2(SHA256, b"password", b"salt", iterations=2, derived_key_length=32)
        self.assertNotEqual(one, two)


class ValidationTests(unittest.TestCase):
    def test_rejects_zero_iterations(self) -> None:
        with self.assertRaises(ValueError):
            pbkdf2(SHA256, b"password", b"salt", iterations=0, derived_key_length=32)

    def test_rejects_negative_iterations(self) -> None:
        with self.assertRaises(ValueError):
            pbkdf2(SHA256, b"password", b"salt", iterations=-1, derived_key_length=32)

    def test_rejects_zero_length_output(self) -> None:
        with self.assertRaises(ValueError):
            pbkdf2(SHA256, b"password", b"salt", iterations=1, derived_key_length=0)

    def test_rejects_text_password(self) -> None:
        with self.assertRaises(TypeError):
            pbkdf2(SHA256, "password", b"salt", iterations=1, derived_key_length=32)  # type: ignore[arg-type]

    def test_rejects_text_salt(self) -> None:
        with self.assertRaises(TypeError):
            pbkdf2(SHA256, b"password", "salt", iterations=1, derived_key_length=32)  # type: ignore[arg-type]

    def test_empty_password_and_salt_are_allowed(self) -> None:
        # Cryptographically a terrible idea, but not this function's business
        # to refuse. BIP39 permits an empty passphrase.
        derived = pbkdf2(SHA256, b"", b"", iterations=1, derived_key_length=32)
        self.assertEqual(len(derived), 32)


class IndependentComparisonTests(unittest.TestCase):
    """Independent comparison implementation, not the primary auditable
    implementation. Iteration counts are kept low so the suite stays fast;
    the 2048-iteration case is covered by the BIP39 vector above."""

    def test_agrees_with_hashlib_pbkdf2_sha256(self) -> None:
        for iterations in (1, 2, 7):
            for length in (16, 32, 33, 100):
                with self.subTest(iterations=iterations, length=length):
                    self.assertEqual(
                        pbkdf2(SHA256, b"password", b"NaCl", iterations, length),
                        hashlib.pbkdf2_hmac("sha256", b"password", b"NaCl", iterations, length),
                    )

    def test_agrees_with_hashlib_pbkdf2_sha512(self) -> None:
        for iterations in (1, 3):
            for length in (32, 64, 65):
                with self.subTest(iterations=iterations, length=length):
                    self.assertEqual(
                        pbkdf2(SHA512, b"password", b"NaCl", iterations, length),
                        hashlib.pbkdf2_hmac("sha512", b"password", b"NaCl", iterations, length),
                    )


if __name__ == "__main__":
    unittest.main()
