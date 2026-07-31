"""Official test vectors for ``verify_dont_trust.sha512``.

SHA-512 matters here because BIP39 turns a mnemonic into a seed with
PBKDF2-HMAC-SHA512, and BIP32 derives every key in the tree with HMAC-SHA512.
Everything downstream of your seed words depends on this file being right.

A note on the round-constant table
----------------------------------
SHA-512 has eighty 64-bit round constants. Rather than transcribe all eighty
by hand, which would make this test file a likelier source of error than the
code it checks, we verify them three ways:

  1. The first sixty-four are the cube roots of the same primes SHA-256 uses,
     so their top 32 bits must equal the already-verified SHA-256 table. That
     checks 64 of 80 against something independently confirmed against FIPS.
  2. A handful of anchors transcribed from FIPS 180-4 directly.
  3. The NIST digest vectors, which fail if any single constant is wrong.

Run:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import hashlib
import random
import unittest

from verify_dont_trust.sha256 import (
    INITIAL_HASH_VALUES as SHA256_INITIAL_HASH_VALUES,
)
from verify_dont_trust.sha256 import (
    ROUND_CONSTANTS as SHA256_ROUND_CONSTANTS,
)
from verify_dont_trust.sha512 import (
    derive_initial_hash_values,
    derive_round_constants,
    pad_message,
    sha512,
    sha512_hex,
    sha512_with_trace,
)

# FIPS 180-4 section 5.3.5: square roots of the first eight primes.
FIPS_180_4_INITIAL_HASH_VALUES = (
    0x6A09E667F3BCC908, 0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
    0x510E527FADE682D1, 0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
)

# FIPS 180-4 section 4.2.3, first five and last four entries.
FIPS_180_4_FIRST_FIVE_ROUND_CONSTANTS = (
    0x428A2F98D728AE22, 0x7137449123EF65CD,
    0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC,
    0x3956C25BF348B538,
)
FIPS_180_4_LAST_FOUR_ROUND_CONSTANTS = (
    0x4CC5D4BECB3E42B6, 0x597F299CFC657E2A,
    0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817,
)

# FIPS 180-4 Appendix C, plus the NIST "one million a" example.
NIST_VECTORS: tuple[tuple[bytes, str], ...] = (
    (
        b"",
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    ),
    (
        b"abc",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    ),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335"
        "96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445",
    ),
    (
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
        b"hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
    ),
)

NIST_ONE_MILLION_A_DIGEST = (
    "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
    "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
)


class DerivedConstantTests(unittest.TestCase):
    def test_initial_hash_values_match_fips_180_4(self) -> None:
        self.assertEqual(derive_initial_hash_values(), FIPS_180_4_INITIAL_HASH_VALUES)

    def test_first_five_round_constants_match_fips_180_4(self) -> None:
        self.assertEqual(
            derive_round_constants()[:5], FIPS_180_4_FIRST_FIVE_ROUND_CONSTANTS
        )

    def test_last_four_round_constants_match_fips_180_4(self) -> None:
        self.assertEqual(
            derive_round_constants()[-4:], FIPS_180_4_LAST_FOUR_ROUND_CONSTANTS
        )

    def test_there_are_eighty_constants(self) -> None:
        self.assertEqual(len(derive_round_constants()), 80)
        self.assertEqual(len(set(derive_round_constants())), 80)

    def test_all_constants_are_64_bit(self) -> None:
        for constant in derive_round_constants() + derive_initial_hash_values():
            self.assertTrue(0 <= constant <= 0xFFFFFFFFFFFFFFFF)

    def test_top_halves_agree_with_the_verified_sha256_tables(self) -> None:
        """SHA-256 and SHA-512 take their constants from the roots of the same
        primes, differing only in how many bits they keep. So the SHA-256 table
        (which the SHA-256 tests check against FIPS in full) must be the top
        32 bits of this one. This checks 64 of the 80 round constants and all 8
        initial values without transcribing anything."""
        round_constants = derive_round_constants()
        for index, sha256_constant in enumerate(SHA256_ROUND_CONSTANTS):
            with self.subTest(index=index):
                self.assertEqual(round_constants[index] >> 32, sha256_constant)

        initial_values = derive_initial_hash_values()
        for index, sha256_value in enumerate(SHA256_INITIAL_HASH_VALUES):
            with self.subTest(index=index):
                self.assertEqual(initial_values[index] >> 32, sha256_value)


class PaddingTests(unittest.TestCase):
    """SHA-512 uses 128-byte blocks and a 128-bit length field, so its
    boundaries sit at 111/112 rather than SHA-256's 55/56."""

    def test_padded_length_is_always_a_whole_number_of_blocks(self) -> None:
        for length in list(range(0, 300)) + [1000, 2047, 2048]:
            self.assertEqual(len(pad_message(b"x" * length)) % 128, 0)

    def test_boundary_lengths(self) -> None:
        self.assertEqual(len(pad_message(b"")), 128)
        self.assertEqual(len(pad_message(b"x" * 111)), 128)
        self.assertEqual(len(pad_message(b"x" * 112)), 256)
        self.assertEqual(len(pad_message(b"x" * 127)), 256)
        self.assertEqual(len(pad_message(b"x" * 128)), 256)

    def test_padding_shape(self) -> None:
        padded = pad_message(b"abc")
        self.assertEqual(padded[:3], b"abc")
        self.assertEqual(padded[3], 0x80)
        self.assertEqual(padded[4:112], b"\x00" * 108)
        # Length in bits, big-endian, in the final 16 bytes.
        self.assertEqual(int.from_bytes(padded[112:], "big"), 24)


class NistVectorTests(unittest.TestCase):
    def test_published_vectors(self) -> None:
        for message, expected in NIST_VECTORS:
            with self.subTest(message=message[:24]):
                self.assertEqual(sha512_hex(message), expected)

    def test_one_million_a(self) -> None:
        self.assertEqual(sha512_hex(b"a" * 1_000_000), NIST_ONE_MILLION_A_DIGEST)

    def test_digest_is_64_bytes(self) -> None:
        self.assertEqual(len(sha512(b"abc")), 64)


class TraceTests(unittest.TestCase):
    def test_trace_digest_agrees_with_plain_digest(self) -> None:
        for message, expected in NIST_VECTORS:
            digest, trace = sha512_with_trace(message)
            self.assertEqual(digest, sha512(message))
            self.assertEqual(trace.digest_hex, expected)

    def test_trace_records_every_round_of_every_block(self) -> None:
        _, trace = sha512_with_trace(b"x" * 112)
        self.assertEqual(len(trace.blocks), 2)
        for block in trace.blocks:
            self.assertEqual(len(block.rounds), 80)
            self.assertEqual(len(block.message_schedule), 80)

    def test_trace_schedule_first_16_words_are_the_block_itself(self) -> None:
        _, trace = sha512_with_trace(b"abc")
        block = trace.blocks[0]
        rebuilt = b"".join(w.to_bytes(8, "big") for w in block.message_schedule[:16])
        self.assertEqual(rebuilt, block.block_bytes)


class IndependentComparisonTests(unittest.TestCase):
    """Independent comparison implementation, not the primary auditable
    implementation."""

    def test_agrees_with_hashlib_across_many_lengths(self) -> None:
        rng = random.Random(20260731)
        for length in list(range(0, 300)) + [511, 512, 513, 1023, 1024, 4096]:
            message = bytes(rng.randrange(256) for _ in range(length))
            with self.subTest(length=length):
                self.assertEqual(sha512(message), hashlib.sha512(message).digest())


if __name__ == "__main__":
    unittest.main()
