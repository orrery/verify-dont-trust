"""SHA-512, implemented from the specification.

This is the primary auditable implementation. It does not call ``hashlib``.
``hashlib`` appears only in the test suite, clearly labelled, as an independent
comparison.

Specification: FIPS 180-4, "Secure Hash Standard".
https://csrc.nist.gov/publications/detail/fips/180/4/final

Why a Bitcoin project needs SHA-512
-----------------------------------
SHA-256 gets the attention, but SHA-512 is what actually carries your seed:

  * BIP39 turns your mnemonic into a 64-byte seed with PBKDF2-HMAC-SHA512;
  * BIP32 derives the master key, and then every child key in the tree, with
    HMAC-SHA512.

So the path from your words to your address runs through this file far more
often than it runs through SHA-256.

Same shape as SHA-256, four things changed
------------------------------------------
If you have read ``sha256.py``, you already know this algorithm. The
differences are mechanical:

  * words are 64 bits wide rather than 32;
  * blocks are 128 bytes rather than 64, and the length field is 128 bits;
  * there are 80 rounds rather than 64, so 80 round constants;
  * the six logical functions use different rotation amounts.

The constants come from the same place: square roots of the first eight primes
for the initial state, cube roots of the first eighty primes for the round
constants, keeping 64 bits of the fractional part instead of 32. They are
derived here, not pasted in. See ``roots.py``.
"""

from __future__ import annotations

from dataclasses import dataclass

from verify_dont_trust.roots import (
    first_primes,
    fractional_bits_of_cube_root,
    fractional_bits_of_square_root,
)

WORD_BITS = 64
WORD_MASK = 0xFFFFFFFFFFFFFFFF
BLOCK_SIZE_BYTES = 128
DIGEST_SIZE_BYTES = 64
LENGTH_FIELD_BYTES = 16
ROUNDS_PER_BLOCK = 80
MAX_MESSAGE_BITS = 2**128 - 1


# ---------------------------------------------------------------------------
# region: derived-constants
# ---------------------------------------------------------------------------


def derive_initial_hash_values() -> tuple[int, ...]:
    """FIPS 180-4 section 5.3.5: square roots of the first 8 primes."""
    return tuple(
        fractional_bits_of_square_root(prime, WORD_BITS) for prime in first_primes(8)
    )


def derive_round_constants() -> tuple[int, ...]:
    """FIPS 180-4 section 4.2.3: cube roots of the first 80 primes."""
    return tuple(
        fractional_bits_of_cube_root(prime, WORD_BITS) for prime in first_primes(80)
    )


# endregion

INITIAL_HASH_VALUES = derive_initial_hash_values()
ROUND_CONSTANTS = derive_round_constants()


# ---------------------------------------------------------------------------
# region: bit-operations
# FIPS 180-4 section 4.1.3. Ch and Maj are identical to SHA-256; only the
# rotation amounts in the four sigma functions differ.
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
    return rotate_right(x, 28) ^ rotate_right(x, 34) ^ rotate_right(x, 39)


def big_sigma_1(x: int) -> int:
    return rotate_right(x, 14) ^ rotate_right(x, 18) ^ rotate_right(x, 41)


def small_sigma_0(x: int) -> int:
    return rotate_right(x, 1) ^ rotate_right(x, 8) ^ shift_right(x, 7)


def small_sigma_1(x: int) -> int:
    return rotate_right(x, 19) ^ rotate_right(x, 61) ^ shift_right(x, 6)


# endregion


# ---------------------------------------------------------------------------
# region: padding
# ---------------------------------------------------------------------------


def pad_message(message: bytes) -> bytes:
    """Append the terminator, the zero filler, and the 128-bit length.

    FIPS 180-4 section 5.1.2. The result is a whole number of 128-byte blocks.

    One marker byte plus sixteen length bytes need seventeen bytes of room, so
    a message of 111 bytes still fits one block and 112 bytes does not. That is
    the SHA-512 equivalent of SHA-256's 55/56 boundary.
    """
    message_bits = len(message) * 8
    if message_bits > MAX_MESSAGE_BITS:
        raise ValueError("message is too long for a 128-bit length field")

    padded = bytearray(message)
    padded.append(0x80)  # a single 1 bit, then seven 0 bits
    while len(padded) % BLOCK_SIZE_BYTES != BLOCK_SIZE_BYTES - LENGTH_FIELD_BYTES:
        padded.append(0x00)
    padded.extend(message_bits.to_bytes(LENGTH_FIELD_BYTES, "big"))

    assert len(padded) % BLOCK_SIZE_BYTES == 0
    return bytes(padded)


def split_into_blocks(padded_message: bytes) -> tuple[bytes, ...]:
    """Cut a padded message into 128-byte blocks."""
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
    """One of the 80 rounds within one block."""

    index: int
    schedule_word: int
    round_constant: int
    temporary_1: int
    temporary_2: int
    state_after: tuple[int, ...]


@dataclass(frozen=True)
class BlockTrace:
    """One 128-byte block, and everything that happened inside it."""

    index: int
    block_bytes: bytes
    message_schedule: tuple[int, ...]
    state_before: tuple[int, ...]
    rounds: tuple[RoundTrace, ...]
    state_after: tuple[int, ...]


@dataclass(frozen=True)
class Sha512Trace:
    """A complete record of one SHA-512 computation."""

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
    """Expand a 128-byte block into 80 words of 64 bits.

    FIPS 180-4 section 6.4.2 step 1. The first sixteen words are the block
    itself, read big-endian. The remaining sixty-four are mixed from earlier
    words, which is how one changed input byte reaches every later round.
    """
    if len(block) != BLOCK_SIZE_BYTES:
        raise ValueError(f"block must be {BLOCK_SIZE_BYTES} bytes")

    schedule = [
        int.from_bytes(block[index * 8 : index * 8 + 8], "big") for index in range(16)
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
    """Run 80 rounds over one block and add the result to the running state.

    FIPS 180-4 section 6.4.2 steps 2 to 4. Pass ``round_log`` to record every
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


def sha512(message: bytes) -> bytes:
    """The SHA-512 digest of ``message``, as 64 bytes."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("sha512 hashes bytes; encode text explicitly first")

    state = INITIAL_HASH_VALUES
    for block in split_into_blocks(pad_message(bytes(message))):
        state = compress_block(state, block)

    digest = b"".join(word.to_bytes(8, "big") for word in state)
    assert len(digest) == DIGEST_SIZE_BYTES
    return digest


def sha512_hex(message: bytes) -> str:
    """The SHA-512 digest of ``message``, as 128 lowercase hex characters."""
    return sha512(message).hex()


def sha512_with_trace(message: bytes) -> tuple[bytes, Sha512Trace]:
    """As ``sha512``, but also returns every intermediate value.

    Memory grows with the message: one record per round, 80 rounds per block.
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

    digest = b"".join(word.to_bytes(8, "big") for word in state)
    trace = Sha512Trace(
        message=bytes(message),
        padded_message=padded,
        blocks=tuple(block_traces),
        digest=digest,
    )
    return digest, trace
