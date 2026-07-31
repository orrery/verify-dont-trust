"""Official test vectors for ``verify_dont_trust.ripemd160``.

Vectors are from the RIPEMD-160 reference page, Dobbertin, Bosselaers and
Preneel: https://homes.esat.kuleuven.be/~bosselae/ripemd160.html

Read the module docstring before relying on the comparison test at the bottom.
Unlike SHA-256 and SHA-512, RIPEMD-160 is often unavailable in ``hashlib``,
because OpenSSL 3.0 moved it to a legacy provider that is not loaded by
default. Where it is missing, that test skips, and the published vectors are
all the assurance there is. Which is the point.

Run:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import hashlib
import random
import unittest

from verify_dont_trust.ripemd160 import (
    LEFT_ROTATIONS,
    LEFT_WORD_ORDER,
    RIGHT_ROTATIONS,
    RIGHT_WORD_ORDER,
    ROUNDS_PER_GROUP,
    ROUNDS_PER_LINE,
    derive_left_line_constants,
    derive_right_line_constants,
    pad_message,
    ripemd160,
    ripemd160_hex,
    ripemd160_with_trace,
)

REFERENCE_VECTORS: tuple[tuple[bytes, str], ...] = (
    (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
    (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
    (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
    (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
    (
        b"abcdefghijklmnopqrstuvwxyz",
        "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
    ),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "12a053384a9c0c88e405a06c27dcf49ada62eb2b",
    ),
    (
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "b0e20b6e3116640286ed3a87a5713079b21f5189",
    ),
    (b"1234567890" * 8, "9b752e45573d4b39f4dbd3323cab82bf63326bfb"),
)

REFERENCE_ONE_MILLION_A_DIGEST = "52783243c1697bdbe16d37f97f68f08325dc1528"

RIPEMD160_AVAILABLE_IN_HASHLIB = "ripemd160" in hashlib.algorithms_available


class DerivedConstantTests(unittest.TestCase):
    """Specification section 2. Left line uses square roots, right line uses
    cube roots, and the zero constant sits at opposite ends."""

    def test_left_line_constants(self) -> None:
        self.assertEqual(
            derive_left_line_constants(),
            (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E),
        )

    def test_right_line_constants(self) -> None:
        self.assertEqual(
            derive_right_line_constants(),
            (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000),
        )


class TableStructureTests(unittest.TestCase):
    """Structural checks on the permutation and rotation tables.

    A mistranscribed table is the likeliest way this file could be wrong, and
    these properties catch most such errors without needing to compare eighty
    numbers by eye against the paper."""

    def test_tables_have_eighty_entries(self) -> None:
        for table in (LEFT_WORD_ORDER, RIGHT_WORD_ORDER, LEFT_ROTATIONS, RIGHT_ROTATIONS):
            self.assertEqual(len(table), ROUNDS_PER_LINE)

    def test_each_group_of_sixteen_is_a_permutation(self) -> None:
        """Every message word is used exactly once per group of 16 rounds."""
        for name, table in (("left", LEFT_WORD_ORDER), ("right", RIGHT_WORD_ORDER)):
            for start in range(0, ROUNDS_PER_LINE, ROUNDS_PER_GROUP):
                group = table[start : start + ROUNDS_PER_GROUP]
                with self.subTest(line=name, group=start // ROUNDS_PER_GROUP):
                    self.assertEqual(sorted(group), list(range(16)))

    def test_rotation_amounts_are_in_range(self) -> None:
        for name, table in (("left", LEFT_ROTATIONS), ("right", RIGHT_ROTATIONS)):
            for index, amount in enumerate(table):
                with self.subTest(line=name, index=index):
                    self.assertTrue(5 <= amount <= 15)

    def test_the_two_lines_differ(self) -> None:
        self.assertNotEqual(LEFT_WORD_ORDER, RIGHT_WORD_ORDER)
        self.assertNotEqual(LEFT_ROTATIONS, RIGHT_ROTATIONS)

    def test_left_line_first_group_is_the_identity(self) -> None:
        self.assertEqual(LEFT_WORD_ORDER[:16], tuple(range(16)))


class PaddingTests(unittest.TestCase):
    def test_padded_length_is_always_a_whole_number_of_blocks(self) -> None:
        for length in list(range(0, 200)) + [1000, 1023, 1024]:
            self.assertEqual(len(pad_message(b"x" * length)) % 64, 0)

    def test_length_field_is_little_endian(self) -> None:
        """The difference from SHA-256 that is easiest to get wrong."""
        padded = pad_message(b"abc")
        self.assertEqual(int.from_bytes(padded[56:], "little"), 24)
        self.assertEqual(padded[56], 24)
        self.assertEqual(padded[63], 0)

    def test_boundary_lengths(self) -> None:
        self.assertEqual(len(pad_message(b"x" * 55)), 64)
        self.assertEqual(len(pad_message(b"x" * 56)), 128)


class ReferenceVectorTests(unittest.TestCase):
    def test_published_vectors(self) -> None:
        for message, expected in REFERENCE_VECTORS:
            with self.subTest(message=message[:24]):
                self.assertEqual(ripemd160_hex(message), expected)

    def test_one_million_a(self) -> None:
        self.assertEqual(ripemd160_hex(b"a" * 1_000_000), REFERENCE_ONE_MILLION_A_DIGEST)

    def test_digest_is_20_bytes(self) -> None:
        self.assertEqual(len(ripemd160(b"abc")), 20)

    def test_single_bit_change_changes_everything(self) -> None:
        first = ripemd160(b"abc")
        second = ripemd160(b"abd")
        differing_bits = sum(
            bin(a ^ b).count("1") for a, b in zip(first, second, strict=True)
        )
        # Roughly half of 160 bits should differ. Anything near zero would mean
        # the avalanche is broken.
        self.assertGreater(differing_bits, 50)


class TraceTests(unittest.TestCase):
    def test_trace_digest_agrees_with_plain_digest(self) -> None:
        for message, expected in REFERENCE_VECTORS:
            digest, trace = ripemd160_with_trace(message)
            self.assertEqual(digest, ripemd160(message))
            self.assertEqual(trace.digest_hex, expected)

    def test_trace_records_every_round(self) -> None:
        _, trace = ripemd160_with_trace(b"x" * 56)
        self.assertEqual(len(trace.blocks), 2)
        for block in trace.blocks:
            self.assertEqual(len(block.rounds), 80)
            self.assertEqual(len(block.message_words), 16)

    def test_the_two_lines_diverge(self) -> None:
        """Both lines start from the same state; if they still agree after
        eighty rounds, one of the tables is being used for both."""
        _, trace = ripemd160_with_trace(b"abc")
        block = trace.blocks[0]
        self.assertNotEqual(block.left_line_final, block.right_line_final)


class ValidationTests(unittest.TestCase):
    def test_rejects_text(self) -> None:
        with self.assertRaises(TypeError):
            ripemd160("not bytes")  # type: ignore[arg-type]


@unittest.skipUnless(
    RIPEMD160_AVAILABLE_IN_HASHLIB,
    "hashlib has no ripemd160 on this system; OpenSSL 3.x usually moves it "
    "to the legacy provider. The published vectors above are the check.",
)
class IndependentComparisonTests(unittest.TestCase):
    """Independent comparison implementation, not the primary auditable
    implementation.

    This test is the one that may simply not run for you. When it does not,
    nothing is wrong: it means your platform cannot offer a second opinion,
    and the reference vectors are carrying the whole load."""

    def test_agrees_with_hashlib_across_many_lengths(self) -> None:
        rng = random.Random(20260731)
        for length in list(range(0, 200)) + [255, 256, 257, 511, 512, 4096]:
            message = bytes(rng.randrange(256) for _ in range(length))
            with self.subTest(length=length):
                self.assertEqual(
                    ripemd160(message), hashlib.new("ripemd160", message).digest()
                )


if __name__ == "__main__":
    unittest.main()
