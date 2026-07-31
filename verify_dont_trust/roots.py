"""Exact integer roots of small primes.

The SHA-2 family takes its constants from the fractional parts of the square
and cube roots of the first few primes. This module computes them, so that no
implementation in this project has to paste in a table of magic numbers and
ask you to believe it.

Nothing here uses floating point. A double carries 53 bits of mantissa; SHA-256
needs 32 exact bits of a fractional part and SHA-512 needs 64. Floating point
would be close enough to look right on most values and silently wrong on
others, which is the worst possible failure mode for a constant that ends up
deciding a Bitcoin address.

Everything below is integer arithmetic, and every result is exact.
"""

from __future__ import annotations

import math


def first_primes(count: int) -> tuple[int, ...]:
    """The first ``count`` primes, by trial division.

    The largest we need is the 80th prime, 409. A sieve would be faster and
    harder to check by eye; at this size, obviousness wins.
    """
    if count < 0:
        raise ValueError("count must not be negative")

    primes: list[int] = []
    candidate = 2
    while len(primes) < count:
        if all(candidate % prime for prime in primes if prime * prime <= candidate):
            primes.append(candidate)
        candidate += 1
    return tuple(primes)


def integer_cube_root(value: int) -> int:
    """The largest integer ``x`` such that ``x ** 3 <= value``.

    Newton's method on integers. Python's standard library has ``math.isqrt``
    but no integer cube root, so we write one. It must be exact: a single wrong
    bit in a round constant produces a wrong digest that still looks like a
    perfectly ordinary hash.
    """
    if value < 0:
        raise ValueError("cube root of a negative value is not defined here")
    if value == 0:
        return 0

    # 2 ** ceil(bit_length / 3) is always >= the true cube root, which is the
    # starting condition Newton's method needs in order to converge downwards.
    estimate = 1 << ((value.bit_length() + 2) // 3)
    while True:
        better = (2 * estimate + value // (estimate * estimate)) // 3
        if better >= estimate:
            break
        estimate = better

    assert estimate**3 <= value < (estimate + 1) ** 3
    return estimate


def scaled_square_root(value: int, bits: int) -> int:
    """``floor(sqrt(value) * 2**bits)``, exactly.

    Scaling the input by ``2**2b`` scales its square root by ``2**b``, so this
    is just ``isqrt`` on a shifted input. Whole part included.

    RIPEMD-160 wants its constants in this form: its first left-line constant
    is ``floor(sqrt(2) * 2**30)``, which is ``0x5A827999``.
    """
    if bits <= 0:
        raise ValueError("bits must be positive")
    if value < 0:
        raise ValueError("square root of a negative value is not defined here")
    return math.isqrt(value << (2 * bits))


def scaled_cube_root(value: int, bits: int) -> int:
    """``floor(cbrt(value) * 2**bits)``, exactly.

    Same trick, scaling by ``2**3b`` instead. RIPEMD-160's first right-line
    constant is ``floor(cbrt(2) * 2**30)``, which is ``0x50A28BE6``.
    """
    if bits <= 0:
        raise ValueError("bits must be positive")
    return integer_cube_root(value << (3 * bits))


def fractional_bits_of_square_root(value: int, bits: int) -> int:
    """The first ``bits`` bits of the fractional part of ``sqrt(value)``.

    The scaled root with the shifted whole part subtracted off, leaving only
    the fraction. This is the form SHA-256 and SHA-512 use.
    """
    return scaled_square_root(value, bits) - (math.isqrt(value) << bits)


def fractional_bits_of_cube_root(value: int, bits: int) -> int:
    """The first ``bits`` bits of the fractional part of ``cbrt(value)``."""
    return scaled_cube_root(value, bits) - (integer_cube_root(value) << bits)
