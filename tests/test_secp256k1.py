"""Tests for ``verify_dont_trust.secp256k1``.

Curve parameters are from SEC 2 section 2.4.1: https://www.secg.org/sec2-v2.pdf

There is no elliptic-curve implementation in the Python standard library, so
unlike SHA-256 there is no one-line second opinion available here. What takes
its place:

  * published small multiples of the generator, from the SEC test data widely
    reproduced in the Bitcoin literature;
  * algebraic identities that must hold for *any* correct implementation:
    ORDER * G = infinity, (ORDER-1) * G = -G, associativity, k*G computed two
    different ways agreeing;
  * ``modular_inverse`` checked against Python's own ``pow(x, -1, p)``;
  * and, once BIP32 lands, the official BIP32 vectors, which contain public
    keys derived from known private keys and therefore exercise this file
    against data published by someone else entirely.

Run:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import random
import unittest

from verify_dont_trust.secp256k1 import (
    CURVE_B,
    CURVE_ORDER,
    FIELD_PRIME,
    GENERATOR,
    GENERATOR_X,
    GENERATOR_Y,
    POINT_AT_INFINITY,
    Point,
    Secp256k1Error,
    decode_public_key,
    encode_compressed,
    encode_uncompressed,
    is_on_curve,
    modular_inverse,
    modular_square_root,
    point_add,
    point_double,
    point_negate,
    public_key_from_private,
    public_key_from_private_with_trace,
    scalar_multiply,
    validate_private_key,
)

# Small multiples of the generator. These are the standard published values.
GENERATOR_MULTIPLES: dict[int, tuple[int, int]] = {
    1: (GENERATOR_X, GENERATOR_Y),
    2: (
        0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5,
        0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A,
    ),
    3: (
        0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9,
        0x388F7B0F632DE8140FE337E62A37F3566500A99934C2231B6CB9FD7584B8E672,
    ),
    4: (
        0xE493DBF1C10D80F3581E4904930B1404CC6C13900EE0758474FA94ABE8C4CD13,
        0x51ED993EA0D455B75642E2098EA51448D967AE33BFBDFE40CFE97BDC47739922,
    ),
    5: (
        0x2F8BDE4D1A07209355B4A7250A5C5128E88B84BDDC619AB7CBA8D569B240EFE4,
        0xD8AC222636E5E3D6D4DBA9DDA6C9C426F788271BAB0D6840DCA87D3AA6AC62D6,
    ),
}

# The long-standing worked example from the Bitcoin literature.
KNOWN_PRIVATE_KEY = 0x18E14A7B6A307F426A94F8114701E7C8E774E7F9A47E2C2035DB29A206321725
KNOWN_COMPRESSED_PUBLIC_KEY = (
    "0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352"
)


class CurveParameterTests(unittest.TestCase):
    def test_field_prime_has_the_published_shape(self) -> None:
        self.assertEqual(FIELD_PRIME, 2**256 - 2**32 - 977)
        self.assertEqual(
            FIELD_PRIME,
            0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        )

    def test_field_prime_is_three_mod_four(self) -> None:
        """What makes the square root a single exponentiation."""
        self.assertEqual(FIELD_PRIME % 4, 3)

    def test_generator_is_on_the_curve(self) -> None:
        self.assertTrue(is_on_curve(GENERATOR))
        self.assertEqual(
            (GENERATOR_Y * GENERATOR_Y) % FIELD_PRIME,
            (GENERATOR_X**3 + CURVE_B) % FIELD_PRIME,
        )

    def test_order_is_close_to_but_not_equal_to_the_field_prime(self) -> None:
        """A common misconception is that these are the same number. They are
        not: keys are reduced modulo the ORDER, coordinates modulo the PRIME."""
        self.assertNotEqual(CURVE_ORDER, FIELD_PRIME)
        self.assertLess(CURVE_ORDER, FIELD_PRIME)


class ModularArithmeticTests(unittest.TestCase):
    def test_inverse_agrees_with_python_pow(self) -> None:
        """Independent comparison: ``pow(x, -1, p)`` is the standard library
        doing the same job by a different route."""
        rng = random.Random(20260731)
        for _ in range(200):
            value = rng.randrange(1, FIELD_PRIME)
            self.assertEqual(modular_inverse(value), pow(value, -1, FIELD_PRIME))

    def test_inverse_defining_property(self) -> None:
        rng = random.Random(20260731)
        for _ in range(200):
            value = rng.randrange(1, FIELD_PRIME)
            self.assertEqual((value * modular_inverse(value)) % FIELD_PRIME, 1)

    def test_inverse_of_one_is_one(self) -> None:
        self.assertEqual(modular_inverse(1), 1)

    def test_zero_has_no_inverse(self) -> None:
        with self.assertRaises(Secp256k1Error):
            modular_inverse(0)
        with self.assertRaises(Secp256k1Error):
            modular_inverse(FIELD_PRIME)

    def test_square_root_round_trips(self) -> None:
        rng = random.Random(20260731)
        checked = 0
        for _ in range(200):
            value = rng.randrange(1, FIELD_PRIME)
            square = (value * value) % FIELD_PRIME
            root = modular_square_root(square)
            self.assertEqual((root * root) % FIELD_PRIME, square)
            checked += 1
        self.assertGreater(checked, 0)

    def test_square_root_rejects_non_residues(self) -> None:
        # Half of all field elements have no square root. Find one and check
        # it is refused rather than silently returning nonsense.
        rng = random.Random(1)
        for _ in range(100):
            candidate = rng.randrange(1, FIELD_PRIME)
            if pow(candidate, (FIELD_PRIME - 1) // 2, FIELD_PRIME) != 1:
                with self.assertRaises(Secp256k1Error):
                    modular_square_root(candidate)
                return
        self.fail("found no quadratic non-residue to test with")


class PointArithmeticTests(unittest.TestCase):
    def test_published_small_multiples(self) -> None:
        for scalar, (x, y) in GENERATOR_MULTIPLES.items():
            with self.subTest(scalar=scalar):
                point = scalar_multiply(scalar, GENERATOR)
                self.assertEqual(point.x, x)
                self.assertEqual(point.y, y)
                self.assertTrue(is_on_curve(point))

    def test_repeated_addition_matches_scalar_multiplication(self) -> None:
        """The definition, checked against the fast algorithm."""
        running = POINT_AT_INFINITY
        for scalar in range(1, 25):
            running = point_add(running, GENERATOR)
            with self.subTest(scalar=scalar):
                self.assertEqual(running, scalar_multiply(scalar, GENERATOR))

    def test_doubling_matches_adding_to_self(self) -> None:
        for scalar in (1, 2, 3, 7, 100):
            point = scalar_multiply(scalar, GENERATOR)
            with self.subTest(scalar=scalar):
                self.assertEqual(point_double(point), point_add(point, point))

    def test_order_times_generator_is_infinity(self) -> None:
        """The defining property of the group order. If this fails, the order
        constant is wrong, and every key range check in the project is too."""
        self.assertTrue(scalar_multiply(CURVE_ORDER, GENERATOR).is_infinity)

    def test_order_minus_one_times_generator_is_the_negated_generator(self) -> None:
        self.assertEqual(
            scalar_multiply(CURVE_ORDER - 1, GENERATOR), point_negate(GENERATOR)
        )

    def test_adding_a_point_to_its_negation_gives_infinity(self) -> None:
        for scalar in (1, 2, 12345):
            point = scalar_multiply(scalar, GENERATOR)
            with self.subTest(scalar=scalar):
                self.assertTrue(point_add(point, point_negate(point)).is_infinity)

    def test_infinity_is_the_identity(self) -> None:
        self.assertEqual(point_add(GENERATOR, POINT_AT_INFINITY), GENERATOR)
        self.assertEqual(point_add(POINT_AT_INFINITY, GENERATOR), GENERATOR)
        self.assertTrue(point_add(POINT_AT_INFINITY, POINT_AT_INFINITY).is_infinity)
        self.assertTrue(scalar_multiply(5, POINT_AT_INFINITY).is_infinity)
        self.assertTrue(scalar_multiply(0, GENERATOR).is_infinity)

    def test_addition_is_commutative(self) -> None:
        a = scalar_multiply(7, GENERATOR)
        b = scalar_multiply(19, GENERATOR)
        self.assertEqual(point_add(a, b), point_add(b, a))

    def test_addition_is_associative(self) -> None:
        a = scalar_multiply(7, GENERATOR)
        b = scalar_multiply(19, GENERATOR)
        c = scalar_multiply(43, GENERATOR)
        self.assertEqual(point_add(point_add(a, b), c), point_add(a, point_add(b, c)))

    def test_scalar_multiplication_is_distributive(self) -> None:
        """(j + k) * G must equal j*G + k*G for any j, k. This is a strong
        check: it constrains the whole implementation, not one code path."""
        rng = random.Random(20260731)
        for _ in range(20):
            j = rng.randrange(1, CURVE_ORDER)
            k = rng.randrange(1, CURVE_ORDER)
            left = scalar_multiply((j + k) % CURVE_ORDER, GENERATOR)
            right = point_add(scalar_multiply(j, GENERATOR), scalar_multiply(k, GENERATOR))
            self.assertEqual(left, right)

    def test_negative_scalars(self) -> None:
        self.assertEqual(
            scalar_multiply(-5, GENERATOR), point_negate(scalar_multiply(5, GENERATOR))
        )

    def test_every_multiple_stays_on_the_curve(self) -> None:
        rng = random.Random(20260731)
        for _ in range(20):
            scalar = rng.randrange(1, CURVE_ORDER)
            self.assertTrue(is_on_curve(scalar_multiply(scalar, GENERATOR)))


class CurveMembershipTests(unittest.TestCase):
    def test_infinity_counts_as_on_the_curve(self) -> None:
        self.assertTrue(is_on_curve(POINT_AT_INFINITY))

    def test_a_point_off_the_curve_is_rejected(self) -> None:
        self.assertFalse(is_on_curve(Point(GENERATOR_X, GENERATOR_Y + 1)))
        self.assertFalse(is_on_curve(Point(1, 1)))

    def test_coordinates_outside_the_field_are_rejected(self) -> None:
        self.assertFalse(is_on_curve(Point(FIELD_PRIME, 0)))
        self.assertFalse(is_on_curve(Point(-1, 0)))

    def test_half_a_point_is_not_a_point(self) -> None:
        with self.assertRaises(Secp256k1Error):
            Point(GENERATOR_X, None)


class PrivateKeyTests(unittest.TestCase):
    def test_valid_range(self) -> None:
        self.assertEqual(validate_private_key(1), 1)
        self.assertEqual(validate_private_key(CURVE_ORDER - 1), CURVE_ORDER - 1)

    def test_zero_and_order_are_refused(self) -> None:
        for invalid in (0, -1, CURVE_ORDER, CURVE_ORDER + 1):
            with self.subTest(invalid=invalid):
                with self.assertRaises(Secp256k1Error):
                    validate_private_key(invalid)

    def test_booleans_are_not_integers_here(self) -> None:
        with self.assertRaises(TypeError):
            validate_private_key(True)  # type: ignore[arg-type]

    def test_known_worked_example(self) -> None:
        public_key = public_key_from_private(KNOWN_PRIVATE_KEY)
        self.assertEqual(encode_compressed(public_key).hex(), KNOWN_COMPRESSED_PUBLIC_KEY)


class EncodingTests(unittest.TestCase):
    def test_compressed_is_33_bytes_with_a_parity_prefix(self) -> None:
        for scalar in range(1, 12):
            point = scalar_multiply(scalar, GENERATOR)
            encoded = encode_compressed(point)
            with self.subTest(scalar=scalar):
                self.assertEqual(len(encoded), 33)
                assert point.y is not None
                self.assertEqual(encoded[0], 0x02 if point.y % 2 == 0 else 0x03)

    def test_both_parities_occur(self) -> None:
        """If every key encoded to 0x02 the parity logic would be inverted or
        constant, and half of all addresses would be wrong."""
        prefixes = {encode_compressed(scalar_multiply(k, GENERATOR))[0] for k in range(1, 20)}
        self.assertEqual(prefixes, {0x02, 0x03})

    def test_uncompressed_is_65_bytes(self) -> None:
        encoded = encode_uncompressed(GENERATOR)
        self.assertEqual(len(encoded), 65)
        self.assertEqual(encoded[0], 0x04)

    def test_compressed_round_trip(self) -> None:
        for scalar in range(1, 30):
            point = scalar_multiply(scalar, GENERATOR)
            with self.subTest(scalar=scalar):
                self.assertEqual(decode_public_key(encode_compressed(point)), point)

    def test_uncompressed_round_trip(self) -> None:
        for scalar in range(1, 10):
            point = scalar_multiply(scalar, GENERATOR)
            with self.subTest(scalar=scalar):
                self.assertEqual(decode_public_key(encode_uncompressed(point)), point)

    def test_compressed_and_uncompressed_agree_on_x(self) -> None:
        point = scalar_multiply(9, GENERATOR)
        self.assertEqual(encode_compressed(point)[1:], encode_uncompressed(point)[1:33])

    def test_infinity_has_no_encoding(self) -> None:
        with self.assertRaises(Secp256k1Error):
            encode_compressed(POINT_AT_INFINITY)
        with self.assertRaises(Secp256k1Error):
            encode_uncompressed(POINT_AT_INFINITY)

    def test_rejects_malformed_encodings(self) -> None:
        good = encode_compressed(GENERATOR)
        for bad in (b"", b"\x02", good[:-1], b"\x05" + good[1:], good + b"\x00"):
            with self.subTest(length=len(bad)):
                with self.assertRaises(Secp256k1Error):
                    decode_public_key(bad)

    def test_rejects_a_point_not_on_the_curve(self) -> None:
        off_curve = b"\x04" + (1).to_bytes(32, "big") + (1).to_bytes(32, "big")
        with self.assertRaises(Secp256k1Error):
            decode_public_key(off_curve)

    def test_rejects_x_outside_the_field(self) -> None:
        with self.assertRaises(Secp256k1Error):
            decode_public_key(b"\x02" + FIELD_PRIME.to_bytes(32, "big"))


class TraceTests(unittest.TestCase):
    def test_trace_agrees_with_the_plain_function(self) -> None:
        point, trace = public_key_from_private_with_trace(KNOWN_PRIVATE_KEY)
        self.assertEqual(point, public_key_from_private(KNOWN_PRIVATE_KEY))
        self.assertEqual(trace.compressed_hex, KNOWN_COMPRESSED_PUBLIC_KEY)

    def test_trace_has_one_step_per_bit_of_the_scalar(self) -> None:
        _, trace = public_key_from_private_with_trace(KNOWN_PRIVATE_KEY)
        self.assertEqual(len(trace.steps), KNOWN_PRIVATE_KEY.bit_length())

    def test_trace_records_which_bits_were_added(self) -> None:
        _, trace = public_key_from_private_with_trace(0b1011)
        self.assertEqual([step.bit for step in trace.steps], [1, 1, 0, 1])
        self.assertEqual([step.added for step in trace.steps], [True, True, False, True])

    def test_trace_final_step_is_the_public_key(self) -> None:
        _, trace = public_key_from_private_with_trace(12345)
        self.assertEqual(trace.steps[-1].result_after, trace.public_key)


if __name__ == "__main__":
    unittest.main()
