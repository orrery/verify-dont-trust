"""The secp256k1 elliptic curve, implemented from first principles.

This is the primary auditable implementation. It uses no elliptic-curve
library. Everything below is integer arithmetic modulo a prime, and every
operation is one you can check by hand on small numbers first.

Curve parameters: SEC 2, "Recommended Elliptic Curve Domain Parameters",
section 2.4.1. https://www.secg.org/sec2-v2.pdf

The curve
---------
    y**2 = x**3 + 7   (mod p)

That is the whole equation. There is no ``a`` term because secp256k1 sets
a = 0, which is unusual among standard curves and is part of why it is fast.

The set of points satisfying it, plus a special "point at infinity" that acts
as zero, forms a group: you can add two points and get a third. Multiplying a
point by an integer just means adding it to itself that many times.

Your private key is an integer. Your public key is the generator point added
to itself that many times. Going forwards is a few hundred doublings and
additions. Going backwards, recovering the integer from the resulting point,
is the discrete logarithm problem, and nobody knows how to do it. That
asymmetry is the entire basis of Bitcoin ownership.

A warning this file has to make
-------------------------------
**This implementation is not resistant to side-channel attacks.**

``scalar_multiply`` walks the bits of the scalar and does more work for a 1 bit
than for a 0 bit. Anything that can measure how long it took, or how much power
the machine drew while doing it, can learn your private key. Production
libraries go to considerable trouble to avoid this; clarity and constant-time
execution are genuinely at odds, and this file chooses clarity.

That is an acceptable trade for what this project is: reading, checking, and
verifying on an air-gapped machine you control. It is not acceptable on a
shared server, in a browser, or anywhere an attacker can observe execution.
Do not lift this file into a signing service.
"""

from __future__ import annotations

from dataclasses import dataclass

# ---------------------------------------------------------------------------
# region: curve-parameters
# SEC 2 section 2.4.1. Every one of these is a published constant; unlike the
# SHA-2 tables they are not derived from anything, so they are checked in the
# tests against their own structure and against the curve equation itself.
# ---------------------------------------------------------------------------

# The field prime. Note its shape: 2**256 - 2**32 - 977, chosen to make
# reduction fast. This is checkable arithmetic, not a magic number.
FIELD_PRIME = 2**256 - 2**32 - 977

CURVE_A = 0
CURVE_B = 7

GENERATOR_X = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GENERATOR_Y = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

# The group order: how many distinct points the generator produces before
# returning to the point at infinity. Private keys must lie in 1..ORDER-1.
CURVE_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

COFACTOR = 1
PRIVATE_KEY_BYTES = 32
COMPRESSED_PUBLIC_KEY_BYTES = 33
UNCOMPRESSED_PUBLIC_KEY_BYTES = 65
EVEN_Y_PREFIX = 0x02
ODD_Y_PREFIX = 0x03
UNCOMPRESSED_PREFIX = 0x04

# endregion


class Secp256k1Error(ValueError):
    """A value was not a valid point, key or encoding on this curve."""


# ---------------------------------------------------------------------------
# region: modular-arithmetic
# ---------------------------------------------------------------------------


def modular_inverse(value: int, modulus: int = FIELD_PRIME) -> int:
    """The ``x`` with ``value * x % modulus == 1``, by extended Euclid.

    Division is the one field operation with no direct integer equivalent, so
    it is done by multiplying with an inverse. The extended Euclidean algorithm
    tracks the coefficients that express each remainder as a combination of the
    two starting numbers; when the remainder reaches 1, the coefficient on
    ``value`` is its inverse.

    Python can also compute this as ``pow(value, -1, modulus)``. The tests
    compare against that as an independent check; this version is here so the
    operation is visible rather than delegated.
    """
    if modulus < 1:
        raise ValueError("modulus must be positive")

    value %= modulus
    if value == 0:
        raise Secp256k1Error("zero has no modular inverse")

    remainder, previous_remainder = value, modulus
    coefficient, previous_coefficient = 1, 0

    while remainder != 0:
        quotient = previous_remainder // remainder
        previous_remainder, remainder = remainder, previous_remainder - quotient * remainder
        previous_coefficient, coefficient = (
            coefficient,
            previous_coefficient - quotient * coefficient,
        )

    if previous_remainder != 1:
        raise Secp256k1Error(f"{value} is not invertible modulo {modulus}")

    return previous_coefficient % modulus


def modular_square_root(value: int, modulus: int = FIELD_PRIME) -> int:
    """A square root of ``value`` modulo ``modulus``, or raise.

    Only correct for primes congruent to 3 mod 4, which is checked. The field
    prime of secp256k1 satisfies this (it ends in ...FC2F, and 977 mod 4 = 1
    makes p mod 4 = 3), so the root is simply ``value ** ((p + 1) / 4)``.
    """
    if modulus % 4 != 3:
        raise ValueError("this square root only works for primes 3 mod 4")

    root = pow(value % modulus, (modulus + 1) // 4, modulus)
    if (root * root) % modulus != value % modulus:
        raise Secp256k1Error("value is not a quadratic residue; no square root exists")
    return root


# endregion


# ---------------------------------------------------------------------------
# region: points
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Point:
    """A point on the curve, or the point at infinity.

    The point at infinity is the group's zero element. It is not a coordinate
    pair; it is what you get when you add a point to its own negation, so
    it is represented by both fields being ``None`` rather than by some
    sentinel coordinate that might collide with a real point.
    """

    x: int | None
    y: int | None

    def __post_init__(self) -> None:
        if (self.x is None) != (self.y is None):
            raise Secp256k1Error("a point needs both coordinates, or neither")

    @property
    def is_infinity(self) -> bool:
        return self.x is None

    def __str__(self) -> str:
        if self.is_infinity:
            return "point at infinity"
        return f"({self.x:#066x}, {self.y:#066x})"


POINT_AT_INFINITY = Point(None, None)
GENERATOR = Point(GENERATOR_X, GENERATOR_Y)


def is_on_curve(point: Point) -> bool:
    """Whether ``point`` satisfies y**2 = x**3 + 7 (mod p).

    The point at infinity counts as on the curve: it is a member of the group
    by definition, even though it has no coordinates to substitute in.

    Checking this matters. A point that is not on the curve is not a public
    key, and feeding one into arithmetic that assumes curve membership is a
    known way to leak private keys.
    """
    if point.is_infinity:
        return True
    assert point.x is not None and point.y is not None

    if not (0 <= point.x < FIELD_PRIME and 0 <= point.y < FIELD_PRIME):
        return False

    left = (point.y * point.y) % FIELD_PRIME
    right = (point.x * point.x * point.x + CURVE_A * point.x + CURVE_B) % FIELD_PRIME
    return left == right


def point_negate(point: Point) -> Point:
    """The point that adds to ``point`` to give infinity: same x, negated y."""
    if point.is_infinity:
        return POINT_AT_INFINITY
    assert point.x is not None and point.y is not None
    return Point(point.x, (-point.y) % FIELD_PRIME)


def point_double(point: Point) -> Point:
    """Add a point to itself.

    Needs its own formula because the general addition formula divides by
    ``x2 - x1``, which is zero when the two points are the same. Instead the
    slope is the tangent to the curve at that point, from implicit
    differentiation of y**2 = x**3 + ax + b:

        slope = (3 * x**2 + a) / (2 * y)

    A point with y = 0 is its own negation, so doubling it gives infinity.
    """
    if point.is_infinity:
        return POINT_AT_INFINITY
    assert point.x is not None and point.y is not None

    if point.y == 0:
        return POINT_AT_INFINITY

    numerator = (3 * point.x * point.x + CURVE_A) % FIELD_PRIME
    denominator = (2 * point.y) % FIELD_PRIME
    slope = (numerator * modular_inverse(denominator)) % FIELD_PRIME

    result_x = (slope * slope - 2 * point.x) % FIELD_PRIME
    result_y = (slope * (point.x - result_x) - point.y) % FIELD_PRIME
    return Point(result_x, result_y)


def point_add(left: Point, right: Point) -> Point:
    """The group addition law.

    Geometrically: draw the line through the two points, find the third place
    it crosses the curve, and reflect that across the x-axis. Algebraically,
    with slope ``s = (y2 - y1) / (x2 - x1)``:

        x3 = s**2 - x1 - x2
        y3 = s * (x1 - x3) - y1

    Three cases need separate handling before that formula applies: either
    operand being infinity, the two points being negations of each other (the
    line is vertical and never meets a third point), and the two points being
    equal (the line is a tangent, so use ``point_double``).
    """
    if left.is_infinity:
        return right
    if right.is_infinity:
        return left

    assert left.x is not None and left.y is not None
    assert right.x is not None and right.y is not None

    if left.x == right.x:
        if (left.y + right.y) % FIELD_PRIME == 0:
            return POINT_AT_INFINITY
        return point_double(left)

    numerator = (right.y - left.y) % FIELD_PRIME
    denominator = (right.x - left.x) % FIELD_PRIME
    slope = (numerator * modular_inverse(denominator)) % FIELD_PRIME

    result_x = (slope * slope - left.x - right.x) % FIELD_PRIME
    result_y = (slope * (left.x - result_x) - left.y) % FIELD_PRIME
    return Point(result_x, result_y)


def scalar_multiply(scalar: int, point: Point = GENERATOR) -> Point:
    """Add ``point`` to itself ``scalar`` times, by double-and-add.

    Adding a point to itself 2**256 times individually is not possible in any
    amount of time. Instead, walk the bits of the scalar from least to most
    significant, keeping a running doubling of the point, and add in whichever
    doublings correspond to set bits. That turns 2**256 additions into about
    256 doublings and 128 additions.

    See the module docstring: the branch on each bit is a side channel.
    """
    if point.is_infinity or scalar == 0:
        return POINT_AT_INFINITY
    if scalar < 0:
        return scalar_multiply(-scalar, point_negate(point))

    result = POINT_AT_INFINITY
    addend = point
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_double(addend)
        scalar >>= 1
    return result


# endregion


# ---------------------------------------------------------------------------
# region: keys
# ---------------------------------------------------------------------------


def validate_private_key(private_key: int) -> int:
    """Check a private key is in range, or raise.

    Valid keys are 1 to ORDER-1. Zero maps to the point at infinity, which is
    no key at all, and anything at or beyond the order wraps around to a
    smaller key, so it is not a distinct key, just a confusing way of writing
    one.

    BIP32 relies on this check: a derived child key that falls out of range
    must be skipped rather than reduced.
    """
    if not isinstance(private_key, int) or isinstance(private_key, bool):
        raise TypeError("private key must be an integer")
    if not 1 <= private_key < CURVE_ORDER:
        raise Secp256k1Error(
            "private key must be at least 1 and less than the group order"
        )
    return private_key


def public_key_from_private(private_key: int) -> Point:
    """The public key for a private key: that many additions of the generator."""
    return scalar_multiply(validate_private_key(private_key), GENERATOR)


def encode_compressed(point: Point) -> bytes:
    """Compressed SEC encoding: a parity byte, then x. 33 bytes.

    The curve equation gives two possible y values for any valid x, and they
    are negations of each other modulo an odd prime, so exactly one is even.
    Recording which one costs a single byte instead of a whole coordinate:
    ``0x02`` for even y, ``0x03`` for odd.

    Every modern Bitcoin address commits to the compressed form. Hashing the
    uncompressed form of the same key gives a different, equally valid address
    holding no funds, which is a real way people have lost coins.
    """
    if point.is_infinity:
        raise Secp256k1Error("the point at infinity has no encoding")
    assert point.x is not None and point.y is not None

    prefix = EVEN_Y_PREFIX if point.y % 2 == 0 else ODD_Y_PREFIX
    return bytes([prefix]) + point.x.to_bytes(PRIVATE_KEY_BYTES, "big")


def encode_uncompressed(point: Point) -> bytes:
    """Uncompressed SEC encoding: 0x04, then x, then y. 65 bytes."""
    if point.is_infinity:
        raise Secp256k1Error("the point at infinity has no encoding")
    assert point.x is not None and point.y is not None

    return (
        bytes([UNCOMPRESSED_PREFIX])
        + point.x.to_bytes(PRIVATE_KEY_BYTES, "big")
        + point.y.to_bytes(PRIVATE_KEY_BYTES, "big")
    )


def decode_public_key(encoded: bytes) -> Point:
    """Recover a point from its SEC encoding, compressed or uncompressed.

    For the compressed form this solves the curve equation for y and then picks
    the root whose parity matches the prefix. The result is checked against the
    curve before being returned.
    """
    if not isinstance(encoded, (bytes, bytearray)):
        raise TypeError("encoded public key must be bytes")
    encoded = bytes(encoded)

    if len(encoded) == COMPRESSED_PUBLIC_KEY_BYTES and encoded[0] in (
        EVEN_Y_PREFIX,
        ODD_Y_PREFIX,
    ):
        x = int.from_bytes(encoded[1:], "big")
        if x >= FIELD_PRIME:
            raise Secp256k1Error("x coordinate is not in the field")
        y_squared = (x * x * x + CURVE_A * x + CURVE_B) % FIELD_PRIME
        y = modular_square_root(y_squared)
        wanted_even = encoded[0] == EVEN_Y_PREFIX
        if (y % 2 == 0) != wanted_even:
            y = FIELD_PRIME - y
        point = Point(x, y)

    elif len(encoded) == UNCOMPRESSED_PUBLIC_KEY_BYTES and encoded[0] == UNCOMPRESSED_PREFIX:
        point = Point(
            int.from_bytes(encoded[1:33], "big"),
            int.from_bytes(encoded[33:], "big"),
        )

    else:
        raise Secp256k1Error(
            "public key must be 33 bytes starting 0x02/0x03, "
            "or 65 bytes starting 0x04"
        )

    if not is_on_curve(point):
        raise Secp256k1Error("decoded point is not on the curve")
    return point


# endregion


# ---------------------------------------------------------------------------
# Intermediate values. The site renders these; it never computes them.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScalarMultiplyStep:
    """One bit of the scalar, and what the algorithm did with it."""

    bit_index: int
    bit: int
    added: bool
    result_after: Point


@dataclass(frozen=True)
class PublicKeyTrace:
    """The derivation of a public key from a private key."""

    private_key: int
    private_key_hex: str
    steps: tuple[ScalarMultiplyStep, ...]
    public_key: Point
    compressed: bytes
    uncompressed: bytes

    @property
    def compressed_hex(self) -> str:
        return self.compressed.hex()

    @property
    def y_is_even(self) -> bool:
        assert self.public_key.y is not None
        return self.public_key.y % 2 == 0


def public_key_from_private_with_trace(private_key: int) -> tuple[Point, PublicKeyTrace]:
    """As ``public_key_from_private``, but recording every doubling step."""
    scalar = validate_private_key(private_key)

    steps: list[ScalarMultiplyStep] = []
    result = POINT_AT_INFINITY
    addend = GENERATOR
    bit_index = 0
    remaining = scalar

    while remaining:
        bit = remaining & 1
        if bit:
            result = point_add(result, addend)
        steps.append(
            ScalarMultiplyStep(
                bit_index=bit_index, bit=bit, added=bool(bit), result_after=result
            )
        )
        addend = point_double(addend)
        remaining >>= 1
        bit_index += 1

    trace = PublicKeyTrace(
        private_key=scalar,
        private_key_hex=scalar.to_bytes(PRIVATE_KEY_BYTES, "big").hex(),
        steps=tuple(steps),
        public_key=result,
        compressed=encode_compressed(result),
        uncompressed=encode_uncompressed(result),
    )
    return result, trace
