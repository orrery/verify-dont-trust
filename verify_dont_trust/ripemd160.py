"""RIPEMD-160, implemented from the specification.

This is the primary auditable implementation.

Specification: Dobbertin, Bosselaers and Preneel, "RIPEMD-160: A Strengthened
Version of RIPEMD" (1996).
https://homes.esat.kuleuven.be/~bosselae/ripemd160.html

Why this one cannot be taken for granted
----------------------------------------
For SHA-256 and SHA-512 you can check our work against ``hashlib`` in one line.
For RIPEMD-160 you often cannot.

OpenSSL 3.0 moved RIPEMD-160 into its "legacy" provider, which is not loaded by
default. On many current systems ``hashlib.new("ripemd160")`` therefore raises
``ValueError: unsupported hash type``, and ``openssl dgst -ripemd160`` fails
too. Whether it works on your machine is a packaging accident, not a statement
about the algorithm.

This is worth sitting with, because it is the situation the whole project is
about. Bitcoin puts RIPEMD-160 in the middle of every P2PKH and P2WPKH
address, so the function is load-bearing for your money, and the convenient
way to double-check it is often simply absent. What is left is what should have
been used all along: published test vectors, and an implementation you can
read.

Where it sits in a wallet
-------------------------
Addresses use it via HASH160, the composition ``RIPEMD160(SHA256(data))``. The
two hashes come from different design lineages, so a structural weakness in one
is unlikely to be shared by the other. The 160-bit output is also simply
shorter than SHA-256's 256 bits, which is why Bitcoin addresses are the length
they are.

Shape of the algorithm
----------------------
Unlike SHA-2, RIPEMD-160 reads and writes its words **little-endian**, and it
runs *two independent lines* of 80 rounds over each block: a left line and a
right line, with different constants, different message orderings, different
rotations, and the five nonlinear functions applied in opposite order. The two
results are mixed together at the end. That parallel structure is the
"strengthened" part of the name.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from verify_dont_trust.roots import scaled_cube_root, scaled_square_root

WORD_BITS = 32
WORD_MASK = 0xFFFFFFFF
BLOCK_SIZE_BYTES = 64
DIGEST_SIZE_BYTES = 20
LENGTH_FIELD_BYTES = 8
ROUNDS_PER_LINE = 80
ROUNDS_PER_GROUP = 16
MAX_MESSAGE_BITS = 2**64 - 1

# The five starting words, inherited from MD4. These are not derived from
# anything: they are the hex digits 0-7 written forwards, backwards, and in
# two more patterns, chosen so that nobody could have hidden a weakness in
# them. Read them as little-endian byte sequences and the pattern is plain:
# 0x67452301 is 01 23 45 67, and 0xEFCDAB89 is 89 AB CD EF.
INITIAL_HASH_VALUES = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)


# ---------------------------------------------------------------------------
# region: derived-constants
# ---------------------------------------------------------------------------


def derive_left_line_constants() -> tuple[int, ...]:
    """One constant per group of 16 rounds: 0, then sqrt(2), sqrt(3), sqrt(5),
    sqrt(7), each scaled by 2**30 and truncated."""
    return (0x00000000,) + tuple(scaled_square_root(prime, 30) for prime in (2, 3, 5, 7))


def derive_right_line_constants() -> tuple[int, ...]:
    """The mirror image: cbrt(2), cbrt(3), cbrt(5), cbrt(7) scaled by 2**30,
    then 0. The zero sits at the opposite end from the left line's."""
    return tuple(scaled_cube_root(prime, 30) for prime in (2, 3, 5, 7)) + (0x00000000,)


# endregion

LEFT_LINE_CONSTANTS = derive_left_line_constants()
RIGHT_LINE_CONSTANTS = derive_right_line_constants()


# ---------------------------------------------------------------------------
# region: nonlinear-functions
# The five functions of the specification, section 2. The left line uses them
# in order across its five groups of rounds; the right line uses them in
# reverse.
# ---------------------------------------------------------------------------


def f1(x: int, y: int, z: int) -> int:
    """Parity: exclusive-or of all three."""
    return x ^ y ^ z


def f2(x: int, y: int, z: int) -> int:
    """Choose: x selects between y and z, bit by bit."""
    return (x & y) | ((WORD_MASK ^ x) & z)


def f3(x: int, y: int, z: int) -> int:
    return (x | (WORD_MASK ^ y)) ^ z


def f4(x: int, y: int, z: int) -> int:
    """Choose again, with the roles of the operands rotated."""
    return (x & z) | (y & (WORD_MASK ^ z))


def f5(x: int, y: int, z: int) -> int:
    return x ^ (y | (WORD_MASK ^ z))


NONLINEAR_FUNCTIONS: tuple[Callable[[int, int, int], int], ...] = (f1, f2, f3, f4, f5)


# endregion


# ---------------------------------------------------------------------------
# region: permutation-tables
# Specification section 3. Each group of sixteen entries in a word-order table
# is a permutation of 0..15, so every message word is used exactly once per
# group, in a different order in each group, and a different order again in
# the other line. The tests check that permutation property directly, which is
# what catches a mistranscribed table.
# ---------------------------------------------------------------------------

LEFT_WORD_ORDER = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)

RIGHT_WORD_ORDER = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)

LEFT_ROTATIONS = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)

RIGHT_ROTATIONS = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)

# endregion


def rotate_left(word: int, amount: int) -> int:
    """Circular left shift. Bits pushed off the left re-enter on the right."""
    return ((word << amount) | (word >> (WORD_BITS - amount))) & WORD_MASK


# ---------------------------------------------------------------------------
# region: padding
# ---------------------------------------------------------------------------


def pad_message(message: bytes) -> bytes:
    """Append the terminator, the zero filler, and the 64-bit length.

    Identical in shape to SHA-256's padding with one difference that matters:
    the length is written **little-endian**, matching the rest of the
    algorithm. Writing it big-endian here is an easy mistake and produces a
    digest that is wrong for every input longer than zero bytes.
    """
    message_bits = len(message) * 8
    if message_bits > MAX_MESSAGE_BITS:
        raise ValueError("message is too long for a 64-bit length field")

    padded = bytearray(message)
    padded.append(0x80)
    while len(padded) % BLOCK_SIZE_BYTES != BLOCK_SIZE_BYTES - LENGTH_FIELD_BYTES:
        padded.append(0x00)
    padded.extend(message_bits.to_bytes(LENGTH_FIELD_BYTES, "little"))

    assert len(padded) % BLOCK_SIZE_BYTES == 0
    return bytes(padded)


def split_into_blocks(padded_message: bytes) -> tuple[bytes, ...]:
    """Cut a padded message into 64-byte blocks."""
    if len(padded_message) % BLOCK_SIZE_BYTES != 0:
        raise ValueError("padded message is not a whole number of blocks")
    return tuple(
        padded_message[offset : offset + BLOCK_SIZE_BYTES]
        for offset in range(0, len(padded_message), BLOCK_SIZE_BYTES)
    )


# endregion


# ---------------------------------------------------------------------------
# Intermediate values. The site renders these; it never computes them.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RoundTrace:
    """One round, in both lines at once."""

    index: int
    left_state: tuple[int, ...]
    right_state: tuple[int, ...]


@dataclass(frozen=True)
class BlockTrace:
    """One 64-byte block, and everything that happened inside it."""

    index: int
    block_bytes: bytes
    message_words: tuple[int, ...]
    state_before: tuple[int, ...]
    rounds: tuple[RoundTrace, ...]
    left_line_final: tuple[int, ...]
    right_line_final: tuple[int, ...]
    state_after: tuple[int, ...]


@dataclass(frozen=True)
class Ripemd160Trace:
    """A complete record of one RIPEMD-160 computation."""

    message: bytes
    padded_message: bytes
    blocks: tuple[BlockTrace, ...]
    digest: bytes

    @property
    def digest_hex(self) -> str:
        return self.digest.hex()


# ---------------------------------------------------------------------------
# region: compression
# ---------------------------------------------------------------------------


def read_message_words(block: bytes) -> tuple[int, ...]:
    """Read a block as sixteen 32-bit words, little-endian."""
    if len(block) != BLOCK_SIZE_BYTES:
        raise ValueError(f"block must be {BLOCK_SIZE_BYTES} bytes")
    return tuple(
        int.from_bytes(block[index * 4 : index * 4 + 4], "little") for index in range(16)
    )


def compress_block(
    state: tuple[int, ...],
    block: bytes,
    round_log: list[RoundTrace] | None = None,
) -> tuple[int, ...]:
    """Run both 80-round lines over one block and mix them into the state.

    Both lines start from the same incoming state and never look at each other
    until the very end.
    """
    words = read_message_words(block)

    left_a, left_b, left_c, left_d, left_e = state
    right_a, right_b, right_c, right_d, right_e = state

    for index in range(ROUNDS_PER_LINE):
        group = index // ROUNDS_PER_GROUP

        left_result = (
            rotate_left(
                (
                    left_a
                    + NONLINEAR_FUNCTIONS[group](left_b, left_c, left_d)
                    + words[LEFT_WORD_ORDER[index]]
                    + LEFT_LINE_CONSTANTS[group]
                )
                & WORD_MASK,
                LEFT_ROTATIONS[index],
            )
            + left_e
        ) & WORD_MASK
        left_a, left_e, left_d, left_c, left_b = (
            left_e,
            left_d,
            rotate_left(left_c, 10),
            left_b,
            left_result,
        )

        # The right line applies the five nonlinear functions in reverse.
        right_result = (
            rotate_left(
                (
                    right_a
                    + NONLINEAR_FUNCTIONS[4 - group](right_b, right_c, right_d)
                    + words[RIGHT_WORD_ORDER[index]]
                    + RIGHT_LINE_CONSTANTS[group]
                )
                & WORD_MASK,
                RIGHT_ROTATIONS[index],
            )
            + right_e
        ) & WORD_MASK
        right_a, right_e, right_d, right_c, right_b = (
            right_e,
            right_d,
            rotate_left(right_c, 10),
            right_b,
            right_result,
        )

        if round_log is not None:
            round_log.append(
                RoundTrace(
                    index=index,
                    left_state=(left_a, left_b, left_c, left_d, left_e),
                    right_state=(right_a, right_b, right_c, right_d, right_e),
                )
            )

    # Combine the two lines with the incoming state. Note the deliberate
    # one-position offset: the new word 0 is built from the old word 1, not
    # the old word 0. Each output word mixes one word from each line.
    old_0, old_1, old_2, old_3, old_4 = state
    return (
        (old_1 + left_c + right_d) & WORD_MASK,
        (old_2 + left_d + right_e) & WORD_MASK,
        (old_3 + left_e + right_a) & WORD_MASK,
        (old_4 + left_a + right_b) & WORD_MASK,
        (old_0 + left_b + right_c) & WORD_MASK,
    )


# endregion


def ripemd160(message: bytes) -> bytes:
    """The RIPEMD-160 digest of ``message``, as 20 bytes."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("ripemd160 hashes bytes; encode text explicitly first")

    state = INITIAL_HASH_VALUES
    for block in split_into_blocks(pad_message(bytes(message))):
        state = compress_block(state, block)

    digest = b"".join(word.to_bytes(4, "little") for word in state)
    assert len(digest) == DIGEST_SIZE_BYTES
    return digest


def ripemd160_hex(message: bytes) -> str:
    """The RIPEMD-160 digest of ``message``, as 40 lowercase hex characters."""
    return ripemd160(message).hex()


def ripemd160_with_trace(message: bytes) -> tuple[bytes, Ripemd160Trace]:
    """As ``ripemd160``, but also returns every intermediate value."""
    padded = pad_message(bytes(message))
    state = INITIAL_HASH_VALUES
    block_traces: list[BlockTrace] = []

    for index, block in enumerate(split_into_blocks(padded)):
        round_log: list[RoundTrace] = []
        state_before = state
        state = compress_block(state, block, round_log)
        block_traces.append(
            BlockTrace(
                index=index,
                block_bytes=block,
                message_words=read_message_words(block),
                state_before=state_before,
                rounds=tuple(round_log),
                left_line_final=round_log[-1].left_state,
                right_line_final=round_log[-1].right_state,
                state_after=state,
            )
        )

    digest = b"".join(word.to_bytes(4, "little") for word in state)
    trace = Ripemd160Trace(
        message=bytes(message),
        padded_message=padded,
        blocks=tuple(block_traces),
        digest=digest,
    )
    return digest, trace
