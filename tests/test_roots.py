"""Tests for ``verify_dont_trust.roots``.

The SHA-2 constants are only trustworthy if the arithmetic that produces them
is exact. These tests check that arithmetic on its own, away from any hash, so
that a failure here points at the root finder rather than at SHA-256.
"""

from __future__ import annotations

import math
import random
import unittest

from verify_dont_trust.roots import (
    first_primes,
    fractional_bits_of_cube_root,
    fractional_bits_of_square_root,
    integer_cube_root,
    scaled_cube_root,
    scaled_square_root,
)


class FirstPrimesTests(unittest.TestCase):
    def test_the_first_ten(self) -> None:
        self.assertEqual(
            first_primes(10), (2, 3, 5, 7, 11, 13, 17, 19, 23, 29)
        )

    def test_counts_used_by_sha2(self) -> None:
        # SHA-256 needs 64 constants, SHA-512 needs 80.
        self.assertEqual(len(first_primes(64)), 64)
        self.assertEqual(first_primes(64)[-1], 311)
        self.assertEqual(len(first_primes(80)), 80)
        self.assertEqual(first_primes(80)[-1], 409)

    def test_empty(self) -> None:
        self.assertEqual(first_primes(0), ())

    def test_rejects_negative(self) -> None:
        with self.assertRaises(ValueError):
            first_primes(-1)

    def test_every_result_is_actually_prime(self) -> None:
        for prime in first_primes(80):
            self.assertFalse(
                any(prime % divisor == 0 for divisor in range(2, prime)),
                f"{prime} is not prime",
            )


class IntegerCubeRootTests(unittest.TestCase):
    def test_exact_cubes(self) -> None:
        for base in list(range(0, 200)) + [10**6, 2**64, 3**40]:
            self.assertEqual(integer_cube_root(base**3), base)

    def test_is_floor_not_round(self) -> None:
        for base in range(1, 300):
            cube = base**3
            self.assertEqual(integer_cube_root(cube - 1), base - 1)
            self.assertEqual(integer_cube_root(cube + 1), base)

    def test_defining_property_on_large_values(self) -> None:
        rng = random.Random(20260731)
        for _ in range(300):
            value = rng.getrandbits(rng.randint(1, 400))
            root = integer_cube_root(value)
            self.assertLessEqual(root**3, value)
            self.assertGreater((root + 1) ** 3, value)

    def test_rejects_negative(self) -> None:
        with self.assertRaises(ValueError):
            integer_cube_root(-1)


class FractionalBitsTests(unittest.TestCase):
    """Anchored against the four best-known SHA-2 constants.

    sqrt(2) and cbrt(2) begin the SHA-256 and SHA-512 tables respectively, so
    these four values appear in FIPS 180-4 and can be checked against it
    directly.
    """

    def test_square_root_of_two(self) -> None:
        self.assertEqual(fractional_bits_of_square_root(2, 32), 0x6A09E667)
        self.assertEqual(fractional_bits_of_square_root(2, 64), 0x6A09E667F3BCC908)

    def test_cube_root_of_two(self) -> None:
        self.assertEqual(fractional_bits_of_cube_root(2, 32), 0x428A2F98)
        self.assertEqual(fractional_bits_of_cube_root(2, 64), 0x428A2F98D728AE22)

    def test_truncation_is_consistent_across_widths(self) -> None:
        # The 32-bit value must be the top half of the 64-bit value; if it is
        # not, the derivation is rounding somewhere it should be truncating.
        for prime in first_primes(20):
            self.assertEqual(
                fractional_bits_of_square_root(prime, 64) >> 32,
                fractional_bits_of_square_root(prime, 32),
            )
            self.assertEqual(
                fractional_bits_of_cube_root(prime, 64) >> 32,
                fractional_bits_of_cube_root(prime, 32),
            )

    def test_results_fit_the_requested_width(self) -> None:
        for prime in first_primes(80):
            for bits in (32, 64):
                self.assertTrue(0 <= fractional_bits_of_square_root(prime, bits) < 2**bits)
                self.assertTrue(0 <= fractional_bits_of_cube_root(prime, bits) < 2**bits)

    def test_perfect_powers_have_no_fractional_part(self) -> None:
        self.assertEqual(fractional_bits_of_square_root(49, 32), 0)
        self.assertEqual(fractional_bits_of_cube_root(27, 32), 0)

    def test_rejects_zero_width(self) -> None:
        with self.assertRaises(ValueError):
            fractional_bits_of_square_root(2, 0)
        with self.assertRaises(ValueError):
            fractional_bits_of_cube_root(2, 0)


class ScaledRootTests(unittest.TestCase):
    """Anchored against RIPEMD-160's round constants, which are scaled roots
    including their whole part rather than fractional parts.

    Source: Dobbertin, Bosselaers and Preneel, "RIPEMD-160: A Strengthened
    Version of RIPEMD", section 2.
    """

    def test_ripemd160_left_line_constants(self) -> None:
        self.assertEqual(scaled_square_root(2, 30), 0x5A827999)
        self.assertEqual(scaled_square_root(3, 30), 0x6ED9EBA1)
        self.assertEqual(scaled_square_root(5, 30), 0x8F1BBCDC)
        self.assertEqual(scaled_square_root(7, 30), 0xA953FD4E)

    def test_ripemd160_right_line_constants(self) -> None:
        self.assertEqual(scaled_cube_root(2, 30), 0x50A28BE6)
        self.assertEqual(scaled_cube_root(3, 30), 0x5C4DD124)
        self.assertEqual(scaled_cube_root(5, 30), 0x6D703EF3)
        self.assertEqual(scaled_cube_root(7, 30), 0x7A6D76E9)

    def test_scaled_root_is_whole_part_plus_fraction(self) -> None:
        for prime in first_primes(20):
            for bits in (30, 32, 64):
                with self.subTest(prime=prime, bits=bits):
                    self.assertEqual(
                        scaled_square_root(prime, bits),
                        (math.isqrt(prime) << bits)
                        + fractional_bits_of_square_root(prime, bits),
                    )
                    self.assertEqual(
                        scaled_cube_root(prime, bits),
                        (integer_cube_root(prime) << bits)
                        + fractional_bits_of_cube_root(prime, bits),
                    )

    def test_defining_property(self) -> None:
        for prime in first_primes(30):
            scaled = scaled_square_root(prime, 40)
            self.assertLessEqual(scaled**2, prime << 80)
            self.assertGreater((scaled + 1) ** 2, prime << 80)

    def test_rejects_zero_width(self) -> None:
        with self.assertRaises(ValueError):
            scaled_square_root(2, 0)
        with self.assertRaises(ValueError):
            scaled_cube_root(2, 0)


if __name__ == "__main__":
    unittest.main()
