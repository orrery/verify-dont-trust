"""SHA-256, implemented from the specification.

This is the primary auditable implementation. It does not call ``hashlib``.
``hashlib`` appears only in the test suite, clearly labelled, as an independent
comparison.

Specification: FIPS 180-4, "Secure Hash Standard".
https://csrc.nist.gov/publications/detail/fips/180/4/final

Why this file exists at all
---------------------------
Everything later in a Bitcoin wallet rests on SHA-256: the BIP39 checksum,
the BIP32 key tree, the address itself. If you cannot check SHA-256, you
cannot meaningfully check any of them. So this is where verification starts,
and nothing downstream is worth reading until this file convinces you.

On the constants
----------------
Most SHA-256 implementations paste in two tables of magic numbers and ask you
to believe them. We do not. Both tables are *derived* here:

  * the eight initial hash values are the fractional parts of the square roots
    of the first eight primes;
  * the sixty-four round constants are the fractional parts of the cube roots
    of the first sixty-four primes.

The derivation uses exact integer arithmetic. No floating point appears
anywhere in this file, because a double has 53 bits of mantissa and we need 32
exact bits of a fractional part, close enough to work by accident on some
values, and wrong on others. The published tables live in
``tests/test_sha256.py``, where they check this code rather than define it.
"""

from __future__ import annotations

from dataclasses import dataclass

from verify_dont_trust.roots import (
    first_primes,
    fractional_bits_of_cube_root,
    fractional_bits_of_square_root,
)

WORD_BITS = 32
WORD_MASK = 0xFFFFFFFF
BLOCK_SIZE_BYTES = 64
DIGEST_SIZE_BYTES = 32
LENGTH_FIELD_BYTES = 8
ROUNDS_PER_BLOCK = 64
MAX_MESSAGE_BITS = 2**64 - 1


# ---------------------------------------------------------------------------
# region: derived-constants
# The two tables, derived rather than pasted. See roots.py for the arithmetic.
# ---------------------------------------------------------------------------


def derive_initial_hash_values() -> tuple[int, ...]:
    """FIPS 180-4 section 5.3.3: square roots of the first 8 primes."""
    return tuple(
        fractional_bits_of_square_root(prime, WORD_BITS) for prime in first_primes(8)
    )


def derive_round_constants() -> tuple[int, ...]:
    """FIPS 180-4 section 4.2.2: cube roots of the first 64 primes."""
    return tuple(
        fractional_bits_of_cube_root(prime, WORD_BITS) for prime in first_primes(64)
    )


# endregion

INITIAL_HASH_VALUES = derive_initial_hash_values()
ROUND_CONSTANTS = derive_round_constants()


# ---------------------------------------------------------------------------
# region: bit-operations
# The six functions FIPS 180-4 defines for SHA-256, section 4.1.2.
# ---------------------------------------------------------------------------


def rotate_right(word: int, amount: int) -> int:
    """Circular right shift. Bits pushed off the right re-enter on the left."""
    return ((word >> amount) | (word << (WORD_BITS - amount))) & WORD_MASK


def shift_right(word: int, amount: int) -> int:
    """Plain right shift. Bits pushed off the right are discarded."""
    return word >> amount


def choose(x: int, y: int, z: int) -> int:
    """Ch(x, y, z): for each bit position, x selects between y and z."""
    return (x & y) ^ ((WORD_MASK ^ x) & z)


def majority(x: int, y: int, z: int) -> int:
    """Maj(x, y, z): each output bit is whichever value two of three agree on."""
    return (x & y) ^ (x & z) ^ (y & z)


def big_sigma_0(x: int) -> int:
    return rotate_right(x, 2) ^ rotate_right(x, 13) ^ rotate_right(x, 22)


def big_sigma_1(x: int) -> int:
    return rotate_right(x, 6) ^ rotate_right(x, 11) ^ rotate_right(x, 25)


def small_sigma_0(x: int) -> int:
    return rotate_right(x, 7) ^ rotate_right(x, 18) ^ shift_right(x, 3)


def small_sigma_1(x: int) -> int:
    return rotate_right(x, 17) ^ rotate_right(x, 19) ^ shift_right(x, 10)


# endregion


# ---------------------------------------------------------------------------
# region: padding
# ---------------------------------------------------------------------------


def pad_message(message: bytes) -> bytes:
    """Append the terminator, the zero filler, and the 64-bit length.

    FIPS 180-4 section 5.1.1. The result is a whole number of 64-byte blocks.

    The length recorded is the length in **bits**, big-endian, and it is the
    length of the *original* message. This is what makes 55 and 56 byte
    messages behave differently: 1 marker byte plus 8 length bytes need 9 bytes
    of room, so 56 bytes of message spills into a second block.
    """
    message_bits = len(message) * 8
    if message_bits > MAX_MESSAGE_BITS:
        raise ValueError("message is too long for a 64-bit length field")

    padded = bytearray(message)
    padded.append(0x80)  # a single 1 bit, then seven 0 bits
    while len(padded) % BLOCK_SIZE_BYTES != BLOCK_SIZE_BYTES - LENGTH_FIELD_BYTES:
        padded.append(0x00)
    padded.extend(message_bits.to_bytes(LENGTH_FIELD_BYTES, "big"))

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
# Intermediate values.
#
# These records are how numbers reach the website: the site never computes
# anything, it renders a trace produced by this code. Running the CLI yourself
# must give byte-identical values to any page.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RoundTrace:
    """One of the 64 rounds within one block."""

    index: int
    schedule_word: int
    round_constant: int
    temporary_1: int
    temporary_2: int
    state_after: tuple[int, ...]


@dataclass(frozen=True)
class BlockTrace:
    """One 64-byte block, and everything that happened inside it."""

    index: int
    block_bytes: bytes
    message_schedule: tuple[int, ...]
    state_before: tuple[int, ...]
    rounds: tuple[RoundTrace, ...]
    state_after: tuple[int, ...]


@dataclass(frozen=True)
class Sha256Trace:
    """A complete record of one SHA-256 computation."""

    message: bytes
    padded_message: bytes
    blocks: tuple[BlockTrace, ...]
    digest: bytes

    @property
    def digest_hex(self) -> str:
        return self.digest.hex()


# ---------------------------------------------------------------------------
# region: schedule-and-compression
# ---------------------------------------------------------------------------


def build_message_schedule(block: bytes) -> tuple[int, ...]:
    """Expand a 64-byte block into 64 words of 32 bits.

    FIPS 180-4 section 6.2.2 step 1. The first sixteen words are the block
    itself, read big-endian. The remaining forty-eight are mixed from earlier
    words, which is how one changed input byte reaches every later round.
    """
    if len(block) != BLOCK_SIZE_BYTES:
        raise ValueError(f"block must be {BLOCK_SIZE_BYTES} bytes")

    schedule = [
        int.from_bytes(block[index * 4 : index * 4 + 4], "big") for index in range(16)
    ]
    for index in range(16, ROUNDS_PER_BLOCK):
        mixed = (
            small_sigma_1(schedule[index - 2])
            + schedule[index - 7]
            + small_sigma_0(schedule[index - 15])
            + schedule[index - 16]
        )
        schedule.append(mixed & WORD_MASK)
    return tuple(schedule)


def compress_block(
    state: tuple[int, ...],
    block: bytes,
    round_log: list[RoundTrace] | None = None,
) -> tuple[int, ...]:
    """Run 64 rounds over one block and add the result to the running state.

    FIPS 180-4 section 6.2.2 steps 2 to 4. Pass ``round_log`` to record every
    round; leave it as ``None`` for the plain digest.
    """
    schedule = build_message_schedule(block)
    a, b, c, d, e, f, g, h = state

    for index in range(ROUNDS_PER_BLOCK):
        temporary_1 = (
            h
            + big_sigma_1(e)
            + choose(e, f, g)
            + ROUND_CONSTANTS[index]
            + schedule[index]
        ) & WORD_MASK
        temporary_2 = (big_sigma_0(a) + majority(a, b, c)) & WORD_MASK

        h, g, f, e = g, f, e, (d + temporary_1) & WORD_MASK
        d, c, b, a = c, b, a, (temporary_1 + temporary_2) & WORD_MASK

        if round_log is not None:
            round_log.append(
                RoundTrace(
                    index=index,
                    schedule_word=schedule[index],
                    round_constant=ROUND_CONSTANTS[index],
                    temporary_1=temporary_1,
                    temporary_2=temporary_2,
                    state_after=(a, b, c, d, e, f, g, h),
                )
            )

    # The feed-forward: without adding the incoming state back in, the
    # compression function would be invertible and the hash would be useless.
    return tuple(
        (old + new) & WORD_MASK
        for old, new in zip(state, (a, b, c, d, e, f, g, h), strict=True)
    )


# endregion


def sha256(message: bytes) -> bytes:
    """The SHA-256 digest of ``message``, as 32 bytes."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("sha256 hashes bytes; encode text explicitly first")

    state = INITIAL_HASH_VALUES
    for block in split_into_blocks(pad_message(bytes(message))):
        state = compress_block(state, block)

    digest = b"".join(word.to_bytes(4, "big") for word in state)
    assert len(digest) == DIGEST_SIZE_BYTES
    return digest


def sha256_hex(message: bytes) -> str:
    """The SHA-256 digest of ``message``, as 64 lowercase hex characters."""
    return sha256(message).hex()


def sha256_with_trace(message: bytes) -> tuple[bytes, Sha256Trace]:
    """As ``sha256``, but also returns every intermediate value.

    Memory grows with the message: one record per round, 64 rounds per block.
    Intended for explaining and checking short inputs, not for bulk hashing.
    """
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
                message_schedule=build_message_schedule(block),
                state_before=state_before,
                rounds=tuple(round_log),
                state_after=state,
            )
        )

    digest = b"".join(word.to_bytes(4, "big") for word in state)
    trace = Sha256Trace(
        message=bytes(message),
        padded_message=padded,
        blocks=tuple(block_traces),
        digest=digest,
    )
    return digest, trace
