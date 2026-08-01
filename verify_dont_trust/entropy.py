"""Turning physical dice rolls into entropy bytes.

This is the one stage of the whole pipeline that a computer cannot do for you.
Everything downstream (the mnemonic, the seed, the keys, the address) is a
deterministic function of the bytes produced here. If these bytes are guessable,
nothing later in the chain can repair that, and every verification step in this
project will cheerfully confirm that your guessable wallet was derived
correctly.

Why dice
--------
A hardware wallet's random number generator is a component you cannot inspect,
manufactured by people you have not met, and you cannot tell a good one from a
broken one by looking at its output; both look random. Wallets have shipped
with defective generators before. Dice let you supply entropy you watched come
into existence.

How much a die gives you
------------------------
A fair six-sided die has six equally likely outcomes, so each roll contributes
log2(6) = 2.585 bits. Not 2.5, and definitely not 3.

  *  50 rolls -> 6**50 outcomes, about 129.2 bits. Enough for a 128-bit target.
  * 100 rolls -> 6**100 outcomes, about 258.5 bits. Enough for a 256-bit target.

``rolls_required_for`` computes this by exact integer comparison rather than
floating-point logarithms, because a function that quietly returns 99 instead
of 100 would weaken every wallet built with it.

Things people get wrong
-----------------------
**Do not discard "non-random-looking" results.** If you roll 6-6-6-6-6 and roll
again because it "doesn't look random", you have just removed outcomes from the
distribution and made your entropy *worse*. Every sequence is equally likely.
Keep what you roll, in the order you rolled it.

**Do not invent the digits yourself.** Human-chosen sequences are worth a small
fraction of their apparent length. This is the brainwallet mistake in another
costume.

**Hashing does not create entropy.** SHA-256 of a weak input is exactly as
guessable as the weak input. The hash below compresses your rolls into 32
uniform bytes; it does not add anything. Twenty rolls hashed to 256 bits are
still twenty rolls.

**Every signer needs its own entropy.** In a 2-of-3 multisig wallet, three seeds
derived from one dice session are not three independent keys.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from verify_dont_trust.sha256 import sha256

DIE_FACES = "123456"
FACES_PER_DIE = 6
DEFAULT_TARGET_BITS = 256
ROLLS_FOR_128_BIT_TARGET = 50
ROLLS_FOR_256_BIT_TARGET = 100


class DiceSequenceError(ValueError):
    """The dice input was not in the exact form this project requires."""


# ---------------------------------------------------------------------------
# region: entropy-accounting
# ---------------------------------------------------------------------------


def rolls_required_for(target_bits: int) -> int:
    """The fewest six-sided rolls whose outcome space covers ``target_bits``.

    The smallest ``n`` with ``6**n >= 2**target_bits``, computed by integer
    comparison. No logarithms, no floating point, no rounding question.
    """
    if target_bits < 1:
        raise ValueError("target_bits must be at least 1")

    possible_outcomes = 1
    target_outcomes = 1 << target_bits
    rolls = 0
    while possible_outcomes < target_outcomes:
        possible_outcomes *= FACES_PER_DIE
        rolls += 1
    return rolls


def outcomes_for(roll_count: int) -> int:
    """How many distinct sequences ``roll_count`` rolls can produce: 6**n."""
    if roll_count < 0:
        raise ValueError("roll_count must not be negative")
    return FACES_PER_DIE**roll_count


def entropy_bits_of(roll_count: int) -> float:
    """The entropy of ``roll_count`` fair rolls, in bits.

    For display and explanation only, which is why returning a float is
    acceptable here. Nothing decides anything on this number: the sufficiency
    check in ``dice_to_entropy`` compares exact integers via
    ``rolls_required_for``.
    """
    if roll_count < 0:
        raise ValueError("roll_count must not be negative")
    return roll_count * math.log2(FACES_PER_DIE)


# endregion


# ---------------------------------------------------------------------------
# region: dice-validation
# ---------------------------------------------------------------------------


def validate_dice_sequence(rolls: str, expected_count: int | None = None) -> str:
    """Check a dice string against the exact encoding rules, or refuse it.

    The rules are deliberately rigid, because the bytes that get hashed must be
    reproducible from the written-down rolls with no room for interpretation:

      * digits ``1`` to ``6`` only;
      * no spaces, commas, dashes or newlines;
      * no leading or trailing whitespace;
      * the rolls in the order they were thrown;
      * exactly the expected number of them.

    A sequence recorded as "4 1 6, 2" and one recorded as "4162" would hash to
    different bytes and produce different wallets. Only one form is accepted.
    """
    if not isinstance(rolls, str):
        raise TypeError("dice sequence must be a string of digits 1-6")
    if rolls == "":
        raise DiceSequenceError("dice sequence is empty")

    if rolls != rolls.strip():
        raise DiceSequenceError(
            "dice sequence has leading or trailing whitespace; "
            "it must be digits 1-6 and nothing else"
        )

    for position, character in enumerate(rolls, start=1):
        if character not in DIE_FACES:
            description = repr(character)
            if character.isspace():
                description = f"whitespace ({description})"
            raise DiceSequenceError(
                f"character {position} is {description}; "
                f"only the digits 1-6 are allowed, with no separators"
            )

    if expected_count is not None and len(rolls) != expected_count:
        raise DiceSequenceError(
            f"expected exactly {expected_count} rolls, got {len(rolls)}"
        )

    return rolls


# endregion


@dataclass(frozen=True)
class DiceEntropy:
    """A dice session and the entropy bytes it produced.

    Every field is here so it can be shown and re-checked by hand. In
    particular ``ascii_bytes`` is exactly what went into the hash: if you want
    to reproduce ``entropy_bytes`` with ``sha256sum`` on Linux, or ``shasum
    -a 256`` on macOS, that is the input.
    """

    rolls: str
    roll_count: int
    ascii_bytes: bytes
    possible_outcomes: int
    entropy_bits: float
    target_bits: int
    entropy_bytes: bytes

    @property
    def entropy_hex(self) -> str:
        return self.entropy_bytes.hex()

    @property
    def ascii_bytes_hex(self) -> str:
        """The hashed input as spaced hex, the way the site displays it."""
        return " ".join(f"{byte:02x}" for byte in self.ascii_bytes)

    @property
    def meets_target(self) -> bool:
        return self.possible_outcomes >= (1 << self.target_bits)


# ---------------------------------------------------------------------------
# region: dice-to-entropy
# ---------------------------------------------------------------------------


def dice_to_entropy(
    rolls: str,
    target_bits: int = DEFAULT_TARGET_BITS,
    allow_short_sequence: bool = False,
) -> DiceEntropy:
    """Hash a validated dice sequence into entropy bytes.

    The rolls are encoded as ASCII digits, so the character ``4`` becomes the
    byte ``0x34`` rather than the value ``4``, concatenated with no separators, and
    hashed once with SHA-256.

    That encoding is a convention, not a law of nature. Other tools make other
    choices, and a wallet that concatenates the rolls as raw values, or in
    reverse order, or hashes them twice, will produce a completely different
    and equally valid seed from the same physical dice. This is why the exact
    byte sequence is recorded here and displayed on the site: reproducing your
    wallet later means reproducing this convention exactly.

    Set ``allow_short_sequence`` only for demonstrations. It permits a roll
    count that does not reach ``target_bits``, which is never acceptable for a
    wallet holding funds.
    """
    required = rolls_required_for(target_bits)
    validate_dice_sequence(rolls)

    if not allow_short_sequence and len(rolls) < required:
        raise DiceSequenceError(
            f"{len(rolls)} rolls give about {entropy_bits_of(len(rolls)):.1f} bits, "
            f"short of the {target_bits}-bit target; {required} rolls are needed"
        )

    ascii_bytes = rolls.encode("ascii")
    return DiceEntropy(
        rolls=rolls,
        roll_count=len(rolls),
        ascii_bytes=ascii_bytes,
        possible_outcomes=outcomes_for(len(rolls)),
        entropy_bits=entropy_bits_of(len(rolls)),
        target_bits=target_bits,
        entropy_bytes=sha256(ascii_bytes)[: target_bits // 8],
    )


# endregion
