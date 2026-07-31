"""Tests for ``verify_dont_trust.entropy``.

There is no published specification for turning dice into entropy; it is a
convention rather than a standard. So these tests check two things instead: that the
arithmetic about how much entropy dice provide is exact, and that the encoding
rules are enforced strictly enough that a written-down dice sequence has
exactly one interpretation.

The dice sequences below are fixed strings in a public test file. They are
demonstration values and control nothing.

Run:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import hashlib
import unittest

from verify_dont_trust.entropy import (
    DiceSequenceError,
    dice_to_entropy,
    entropy_bits_of,
    outcomes_for,
    rolls_required_for,
    validate_dice_sequence,
)

# A fixed demonstration sequence: 100 rolls, published, worth nothing.
DEMONSTRATION_100_ROLLS = (
    "4162553142615342316451264531625143265134162553142615"
    "342316451264531625143265134162553142615342316451264531"
)[:100]


class EntropyAccountingTests(unittest.TestCase):
    def test_rolls_required_for_the_two_targets_in_the_spec(self) -> None:
        self.assertEqual(rolls_required_for(128), 50)
        self.assertEqual(rolls_required_for(256), 100)

    def test_boundary_is_computed_exactly_not_by_logarithm(self) -> None:
        """99 rolls fall just short of 256 bits and 100 clear it. A float
        logarithm gets this right by luck; integer comparison gets it right by
        construction."""
        self.assertLess(6**99, 2**256)
        self.assertGreater(6**100, 2**256)
        self.assertLess(6**49, 2**128)
        self.assertGreater(6**50, 2**128)

    def test_required_rolls_always_actually_suffice(self) -> None:
        for target_bits in range(1, 300):
            rolls = rolls_required_for(target_bits)
            with self.subTest(target_bits=target_bits):
                self.assertGreaterEqual(outcomes_for(rolls), 1 << target_bits)
                self.assertLess(outcomes_for(rolls - 1), 1 << target_bits)

    def test_entropy_bits_is_about_2_585_per_roll(self) -> None:
        self.assertAlmostEqual(entropy_bits_of(1), 2.5849625007, places=9)
        self.assertAlmostEqual(entropy_bits_of(100), 258.4962500721, places=9)
        self.assertAlmostEqual(entropy_bits_of(50), 129.2481250360, places=9)

    def test_a_die_is_not_worth_two_and_a_half_bits(self) -> None:
        """Rounding 2.585 down to 2.5 would say 103 rolls are needed for 256
        bits; rounding up to 3 would say 86. Both are wrong."""
        self.assertNotEqual(rolls_required_for(256), 103)
        self.assertNotEqual(rolls_required_for(256), 86)

    def test_rejects_nonsense_targets(self) -> None:
        with self.assertRaises(ValueError):
            rolls_required_for(0)
        with self.assertRaises(ValueError):
            outcomes_for(-1)


class ValidationTests(unittest.TestCase):
    def test_accepts_a_clean_sequence(self) -> None:
        self.assertEqual(validate_dice_sequence("123456"), "123456")

    def test_rejects_zero_and_seven(self) -> None:
        """A six-sided die has no 0 face. A 0 in the sequence usually means
        someone recorded a d6 as 0-5, which is a different encoding and a
        different wallet."""
        for sequence in ("0123456", "1234567", "12345 6"):
            with self.subTest(sequence=sequence):
                with self.assertRaises(DiceSequenceError):
                    validate_dice_sequence(sequence)

    def test_rejects_separators(self) -> None:
        for sequence in ("1 2 3", "1,2,3", "1-2-3", "123\n456", "12 34"):
            with self.subTest(sequence=repr(sequence)):
                with self.assertRaises(DiceSequenceError):
                    validate_dice_sequence(sequence)

    def test_rejects_surrounding_whitespace(self) -> None:
        for sequence in (" 123456", "123456 ", "123456\n"):
            with self.subTest(sequence=repr(sequence)):
                with self.assertRaises(DiceSequenceError):
                    validate_dice_sequence(sequence)

    def test_rejects_empty(self) -> None:
        with self.assertRaises(DiceSequenceError):
            validate_dice_sequence("")

    def test_rejects_non_string(self) -> None:
        with self.assertRaises(TypeError):
            validate_dice_sequence(123456)  # type: ignore[arg-type]

    def test_error_names_the_offending_position(self) -> None:
        with self.assertRaises(DiceSequenceError) as raised:
            validate_dice_sequence("11117111")
        self.assertIn("character 5", str(raised.exception))

    def test_expected_count_is_enforced(self) -> None:
        validate_dice_sequence("1234", expected_count=4)
        with self.assertRaises(DiceSequenceError):
            validate_dice_sequence("1234", expected_count=5)


class DiceToEntropyTests(unittest.TestCase):
    def test_hashes_the_ascii_digits(self) -> None:
        """The encoding is ASCII text, so the digit 4 is the byte 0x34. This
        is the single most important convention in the file: a tool that packs
        the rolls as raw values would produce a different wallet from the same
        physical dice."""
        result = dice_to_entropy(DEMONSTRATION_100_ROLLS)
        self.assertEqual(result.ascii_bytes, DEMONSTRATION_100_ROLLS.encode("ascii"))
        self.assertEqual(result.ascii_bytes[0], 0x34)  # first roll is a 4
        self.assertEqual(len(result.ascii_bytes), 100)

    def test_entropy_is_the_sha256_of_those_bytes(self) -> None:
        # Independent comparison implementation, not the primary auditable
        # implementation.
        result = dice_to_entropy(DEMONSTRATION_100_ROLLS)
        self.assertEqual(
            result.entropy_bytes,
            hashlib.sha256(DEMONSTRATION_100_ROLLS.encode("ascii")).digest(),
        )
        self.assertEqual(len(result.entropy_bytes), 32)

    def test_reports_the_accounting(self) -> None:
        result = dice_to_entropy(DEMONSTRATION_100_ROLLS)
        self.assertEqual(result.roll_count, 100)
        self.assertEqual(result.possible_outcomes, 6**100)
        self.assertEqual(result.target_bits, 256)
        self.assertTrue(result.meets_target)

    def test_128_bit_target_yields_16_bytes(self) -> None:
        rolls = DEMONSTRATION_100_ROLLS[:50]
        result = dice_to_entropy(rolls, target_bits=128)
        self.assertEqual(len(result.entropy_bytes), 16)
        self.assertTrue(result.meets_target)

    def test_refuses_a_sequence_that_is_too_short(self) -> None:
        with self.assertRaises(DiceSequenceError) as raised:
            dice_to_entropy(DEMONSTRATION_100_ROLLS[:60])
        self.assertIn("100 rolls are needed", str(raised.exception))

    def test_short_sequences_allowed_only_when_asked_for(self) -> None:
        result = dice_to_entropy(
            DEMONSTRATION_100_ROLLS[:10], allow_short_sequence=True
        )
        self.assertFalse(result.meets_target)
        self.assertEqual(result.roll_count, 10)

    def test_hashing_does_not_manufacture_entropy(self) -> None:
        """Ten rolls hashed to 256 bits are still ten rolls. The output is 32
        uniform-looking bytes either way, which is exactly why the roll count
        has to be checked rather than eyeballed."""
        weak = dice_to_entropy("1111111111", allow_short_sequence=True)
        self.assertEqual(len(weak.entropy_bytes), 32)
        self.assertFalse(weak.meets_target)
        self.assertLess(weak.possible_outcomes, 2**256)

    def test_order_matters(self) -> None:
        forward = dice_to_entropy(DEMONSTRATION_100_ROLLS)
        reversed_rolls = DEMONSTRATION_100_ROLLS[::-1]
        backward = dice_to_entropy(reversed_rolls)
        self.assertNotEqual(forward.entropy_bytes, backward.entropy_bytes)

    def test_display_hex_is_the_input_not_the_output(self) -> None:
        result = dice_to_entropy(DEMONSTRATION_100_ROLLS)
        self.assertTrue(result.ascii_bytes_hex.startswith("34 31 36 32"))


if __name__ == "__main__":
    unittest.main()
