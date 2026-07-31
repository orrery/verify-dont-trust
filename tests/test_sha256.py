"""Official test vectors for ``verify_dont_trust.sha256``.

Every constant in this file is transcribed from a published specification and
cited inline. Nothing here was copied from our own implementation's output.

That direction matters. The specification checks the code; the code never
defines what is correct. If our derivation of the round constants disagrees
with FIPS 180-4, this file is what says so.

Run:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import hashlib
import random
import unittest

from verify_dont_trust.sha256 import (
    derive_initial_hash_values,
    derive_round_constants,
    pad_message,
    sha256,
    sha256_hex,
    sha256_with_trace,
)

# --------------------------------------------------------------------------
# Published constants: FIPS 180-4, section 4.2.2 and section 5.3.3.
#
# These are the values we must REPRODUCE by derivation, not the values we use.
# The implementation computes its constants from prime roots; these exist only
# so a disagreement becomes a test failure.
# --------------------------------------------------------------------------

FIPS_180_4_INITIAL_HASH_VALUES = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

FIPS_180_4_ROUND_CONSTANTS = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

# --------------------------------------------------------------------------
# Published digests: FIPS 180-4 Appendix B, and the NIST "one million a"
# example. https://csrc.nist.gov/publications/detail/fips/180/4/final
# --------------------------------------------------------------------------

NIST_VECTORS: tuple[tuple[bytes, str], ...] = (
    (
        b"",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        b"abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    ),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
    (
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
        b"hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
    ),
)

NIST_ONE_MILLION_A_DIGEST = (
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
)


class DerivedConstantTests(unittest.TestCase):
    """The point of the project in miniature: we do not ask anyone to trust a
    copied table. We recompute it and compare against the published one."""

    def test_initial_hash_values_match_fips_180_4(self) -> None:
        self.assertEqual(derive_initial_hash_values(), FIPS_180_4_INITIAL_HASH_VALUES)

    def test_round_constants_match_fips_180_4(self) -> None:
        self.assertEqual(derive_round_constants(), FIPS_180_4_ROUND_CONSTANTS)

    def test_round_constants_are_distinct(self) -> None:
        self.assertEqual(len(set(derive_round_constants())), 64)

    def test_all_constants_are_32_bit(self) -> None:
        for constant in derive_round_constants() + derive_initial_hash_values():
            self.assertTrue(0 <= constant <= 0xFFFFFFFF)


class PaddingTests(unittest.TestCase):
    """Block-boundary lengths are where padding implementations break."""

    def test_padded_length_is_always_a_whole_number_of_blocks(self) -> None:
        for length in list(range(0, 200)) + [1000, 1023, 1024]:
            padded = pad_message(b"x" * length)
            self.assertEqual(len(padded) % 64, 0)

    def test_boundary_lengths_gain_the_expected_blocks(self) -> None:
        # 55 bytes still fits one block with the 1 byte marker and 8 byte length.
        self.assertEqual(len(pad_message(b"x" * 55)), 64)
        # 56 bytes no longer fits: the length field spills into a second block.
        self.assertEqual(len(pad_message(b"x" * 56)), 128)
        self.assertEqual(len(pad_message(b"x" * 63)), 128)
        self.assertEqual(len(pad_message(b"x" * 64)), 128)
        # The same 55/56 boundary, one block further along: 119 is 55 mod 64.
        self.assertEqual(len(pad_message(b"x" * 119)), 128)
        self.assertEqual(len(pad_message(b"x" * 120)), 192)

    def test_padding_shape(self) -> None:
        padded = pad_message(b"abc")
        self.assertEqual(padded[:3], b"abc")
        self.assertEqual(padded[3], 0x80)
        self.assertEqual(padded[4:56], b"\x00" * 52)
        # Length is in BITS, big-endian, in the final 8 bytes.
        self.assertEqual(int.from_bytes(padded[56:], "big"), 24)


class NistVectorTests(unittest.TestCase):
    def test_published_vectors(self) -> None:
        for message, expected in NIST_VECTORS:
            with self.subTest(message=message[:24]):
                self.assertEqual(sha256_hex(message), expected)

    def test_one_million_a(self) -> None:
        self.assertEqual(sha256_hex(b"a" * 1_000_000), NIST_ONE_MILLION_A_DIGEST)

    def test_digest_is_32_bytes(self) -> None:
        self.assertEqual(len(sha256(b"abc")), 32)


class TraceTests(unittest.TestCase):
    def test_trace_digest_agrees_with_plain_digest(self) -> None:
        for message, expected in NIST_VECTORS:
            digest, trace = sha256_with_trace(message)
            self.assertEqual(digest, sha256(message))
            self.assertEqual(trace.digest_hex, expected)

    def test_trace_records_every_round_of_every_block(self) -> None:
        # 56 bytes forces two blocks, so this also checks multi-block tracing.
        _, trace = sha256_with_trace(b"x" * 56)
        self.assertEqual(len(trace.blocks), 2)
        for block in trace.blocks:
            self.assertEqual(len(block.rounds), 64)
            self.assertEqual(len(block.message_schedule), 64)

    def test_trace_schedule_first_16_words_are_the_block_itself(self) -> None:
        _, trace = sha256_with_trace(b"abc")
        block = trace.blocks[0]
        rebuilt = b"".join(w.to_bytes(4, "big") for w in block.message_schedule[:16])
        self.assertEqual(rebuilt, block.block_bytes)


class IndependentComparisonTests(unittest.TestCase):
    """Independent comparison implementation, not the primary auditable
    implementation. ``hashlib`` is used here, and ONLY here, to cross-check.

    A test corpus with a fixed seed, so failures are reproducible."""

    def test_agrees_with_hashlib_across_many_lengths(self) -> None:
        rng = random.Random(20260731)
        for length in list(range(0, 200)) + [255, 256, 257, 511, 512, 513, 4096]:
            message = bytes(rng.randrange(256) for _ in range(length))
            with self.subTest(length=length):
                self.assertEqual(sha256(message), hashlib.sha256(message).digest())


if __name__ == "__main__":
    unittest.main()
