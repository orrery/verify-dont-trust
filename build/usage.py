"""Runnable examples: how to call each module, and what it prints.

Every example on the site is **executed at build time** and its real output is
rendered beside it. Nothing is transcribed by hand, so an example cannot show a
result the code does not actually produce, and it cannot silently rot when a
signature changes. If it raises, the build fails.

Each snippet is a complete script. It carries its own imports and ends in
``print``, so copying the block and pasting it into a file or a terminal works
with nothing added and nothing removed. There are no ``>>>`` prompts and no
``$`` prefixes for that reason.

What the examples may use
-------------------------
Published test vectors and demonstration values only. In particular no example
derives a mnemonic from a dice sequence: a dice sequence printed on a public
web page is a published private key, and the entropy page says so rather than
demonstrating it.
"""

from __future__ import annotations

import contextlib
import functools
import io
from dataclasses import dataclass

from build.codeblock import render_output_block, render_plain_block


class ExampleError(RuntimeError):
    """An example failed to run, so the build cannot continue."""


@dataclass(frozen=True)
class Example:
    """A self-contained snippet and a one-line description of the point."""

    caption: str
    code: str

    @property
    def source(self) -> str:
        return self.code.strip("\n")


@functools.lru_cache(maxsize=None)
def run(example: Example) -> str:
    """Execute an example and capture exactly what it prints.

    Memoised because the build runs every example twice, once to render it and
    once to collect its output for the traced-values check, and several of
    them derive a BIP39 seed, which is 2048 iterations of PBKDF2 apiece.
    ``Example`` is frozen, so caching on it is safe.
    """
    buffer = io.StringIO()
    namespace: dict[str, object] = {"__name__": "__main__"}
    try:
        with contextlib.redirect_stdout(buffer):
            exec(compile(example.source, "<example>", "exec"), namespace)  # noqa: S102
    except Exception as error:  # pragma: no cover - surfaced as a build failure
        raise ExampleError(
            f"example {example.caption!r} failed: {type(error).__name__}: {error}"
        ) from error

    output = buffer.getvalue().rstrip("\n")
    if not output:
        raise ExampleError(f"example {example.caption!r} printed nothing")
    return output


def render(example: Example) -> str:
    """Render an example as a copyable script plus its actual output."""
    # Its own class, not "shell": a reader is meant to save this to a file and
    # run it, which is a different action from typing a command. build/paste_
    # check.py uses the class to find the blocks it must actually execute.
    return render_plain_block(
        example.source,
        caption=example.caption,
        css_class="python-script",
        kind="script",
    ) + "\n" + render_output_block(run(example), caption="Output")


def render_all(examples: tuple[Example, ...]) -> str:
    return "\n".join(render(example) for example in examples)


def outputs(examples: tuple[Example, ...]) -> list[str]:
    """Every example's output, for the build's traced-values check."""
    return [run(example) for example in examples]


def traceable_text(examples: tuple[Example, ...]) -> list[str]:
    """Example sources and outputs, for the build's traced-values check.

    Both halves belong there. The outputs were produced by running the code.
    The sources are code (they live in this file) and they legitimately
    contain values that appear in no derivation: a demonstration dice sequence,
    and an address with one character corrupted to show that decoding refuses
    it. Those are the point of the example, not values someone typed into a
    page, and the check would otherwise reject them.
    """
    return [example.source for example in examples] + outputs(examples)


# ---------------------------------------------------------------------------
# The examples, by page.
# ---------------------------------------------------------------------------

ENTROPY = (
    Example(
        "How many rolls a target needs, by exact integer comparison",
        """
from verify_dont_trust.entropy import rolls_required_for, entropy_bits_of

print(rolls_required_for(128), "rolls for 128 bits")
print(rolls_required_for(256), "rolls for 256 bits")
print(f"{entropy_bits_of(100):.4f} bits from 100 rolls")
""",
    ),
    Example(
        "The exact bytes a dice sequence turns into. "
        "These rolls are a published demonstration and are worth nothing.",
        """
from verify_dont_trust.entropy import dice_to_entropy

rolls = "41625531426153423164512645316251432651341625531426" \\
        "15342316451264531625143265134162553142615342316451"

result = dice_to_entropy(rolls)
print("rolls      ", result.roll_count)
print("ascii bytes", result.ascii_bytes_hex[:35], "...")
print("meets 256  ", result.meets_target)
""",
    ),
)

SHA256 = (
    Example(
        "Hashing, checked against the FIPS 180-4 example",
        """
from verify_dont_trust.sha256 import sha256_hex

print(sha256_hex(b"abc"))
""",
    ),
    Example(
        "Deriving the constants instead of trusting a table",
        """
from verify_dont_trust.roots import fractional_bits_of_cube_root, first_primes

for prime in first_primes(4):
    print(prime, format(fractional_bits_of_cube_root(prime, 32), "08x"))
""",
    ),
    Example(
        "Every intermediate value of one compression",
        """
from verify_dont_trust.sha256 import sha256_with_trace

digest, trace = sha256_with_trace(b"abc")
block = trace.blocks[0]
print("blocks        ", len(trace.blocks))
print("padded length ", len(trace.padded_message))
print("schedule[0]   ", format(block.message_schedule[0], "08x"))
print("round 0 state ", " ".join(format(w, "08x") for w in block.rounds[0].state_after))
print("digest        ", digest.hex())
""",
    ),
)

BIP39 = (
    Example(
        "Entropy to words, and back",
        """
from verify_dont_trust.bip39 import entropy_to_mnemonic, mnemonic_to_entropy

entropy = bytes(32)
mnemonic = entropy_to_mnemonic(entropy)
print(mnemonic)
print(mnemonic_to_entropy(mnemonic).hex())
""",
    ),
    Example(
        "Where the checksum comes from",
        """
from verify_dont_trust.bip39 import entropy_to_mnemonic_with_trace

_, trace = entropy_to_mnemonic_with_trace(bytes(32))
print("sha256(entropy)", trace.entropy_digest_hex)
print("checksum bits  ", trace.checksum_bit_string)
print("last group     ", trace.groups[-1], "->", trace.indexes[-1], "->", trace.words[-1])
""",
    ),
    Example(
        "A wrong word is refused, and the message says why",
        """
from verify_dont_trust.bip39 import Bip39Error, mnemonic_to_entropy

try:
    mnemonic_to_entropy("abandon " * 23 + "abandon")
except Bip39Error as error:
    print(error)
""",
    ),
)

PBKDF2 = (
    Example(
        "HMAC, checked against RFC 4231 test case 2",
        """
from verify_dont_trust.hmac import hmac_sha512

print(hmac_sha512(b"Jefe", b"what do ya want for nothing?").hex())
""",
    ),
    Example(
        "Words to seed. Slow on purpose: 2048 iterations.",
        """
from verify_dont_trust.bip39 import mnemonic_to_seed

mnemonic = "abandon " * 11 + "about"
print(mnemonic_to_seed(mnemonic, "TREZOR").hex())
""",
    ),
    Example(
        "Any passphrase is valid, so a typo opens a different wallet",
        """
from verify_dont_trust.bip39 import mnemonic_to_seed

mnemonic = "abandon " * 11 + "about"
print(mnemonic_to_seed(mnemonic, "TREZOR").hex()[:32], " passphrase TREZOR")
print(mnemonic_to_seed(mnemonic, "trezor").hex()[:32], " passphrase trezor")
""",
    ),
)

BIP32 = (
    Example(
        "Master key from a seed, then a BIP84 receiving key",
        """
from verify_dont_trust.bip32 import derive_path, master_key_from_seed
from verify_dont_trust.bip39 import mnemonic_to_seed

seed = mnemonic_to_seed("abandon " * 11 + "about")
master = master_key_from_seed(seed)
print("fingerprint", master.fingerprint_hex)

child, steps = derive_path(master, "m/84'/0'/0'/0/0")
print("public key ", child.public_key_bytes.hex())
print("path steps ", " ".join(step.path_component for step in steps))
""",
    ),
    Example(
        "Hardened derivation cannot be done from a public key",
        """
from verify_dont_trust.bip32 import (
    HARDENED_OFFSET, Bip32Error, derive_child, master_key_from_seed,
)

master = master_key_from_seed(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
try:
    derive_child(master.neuter(), HARDENED_OFFSET)
except Bip32Error as error:
    print(error)
""",
    ),
)

SECP256K1 = (
    Example(
        "A private key to a public key, and the parity byte",
        """
from verify_dont_trust.secp256k1 import encode_compressed, public_key_from_private

private_key = 0x18E14A7B6A307F426A94F8114701E7C8E774E7F9A47E2C2035DB29A206321725
point = public_key_from_private(private_key)
print("x         ", format(point.x, "064x"))
print("y is even ", point.y % 2 == 0)
print("compressed", encode_compressed(point).hex())
""",
    ),
    Example(
        "Properties any correct implementation must have",
        """
from verify_dont_trust.secp256k1 import (
    CURVE_ORDER, GENERATOR, is_on_curve, point_add, scalar_multiply,
)

print("G is on the curve      ", is_on_curve(GENERATOR))
print("order * G is infinity  ", scalar_multiply(CURVE_ORDER, GENERATOR).is_infinity)
left = scalar_multiply(7 + 19, GENERATOR)
right = point_add(scalar_multiply(7, GENERATOR), scalar_multiply(19, GENERATOR))
print("(7+19)G == 7G + 19G    ", left == right)
""",
    ),
)

SEGWIT = (
    Example(
        "A public key to a bc1q address",
        """
from verify_dont_trust.segwit import public_key_to_address_with_trace

public_key = bytes.fromhex(
    "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"
)
address, trace = public_key_to_address_with_trace(public_key)
print("sha256      ", trace.sha256_digest.hex())
print("hash160     ", trace.witness_program_hex)
print("scriptPubKey", trace.script_pubkey_hex)
print("address     ", address)
""",
    ),
    Example(
        "Reading an address back, and refusing a broken one",
        """
from verify_dont_trust.segwit import SegwitError, decode_address

decoded = decode_address("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
print(decoded.script_type, decoded.witness_program.hex())

try:
    decode_address("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyv")
except SegwitError as error:
    print(error)
""",
    ),
)

PIPELINE = (
    Example(
        "The whole chain in one call, from the published test mnemonic",
        """
from verify_dont_trust.pipeline import derive_from_mnemonic

result = derive_from_mnemonic("abandon " * 11 + "about")
print("fingerprint", result.master_fingerprint)
print("path       ", result.path)
print("public key ", result.child_key.public_key_bytes.hex())
print("address    ", result.address)
""",
    ),
)

TOOLKIT = (
    Example(
        "Checking the word list from Python",
        """
from verify_dont_trust.bip39 import verify_wordlist

check = verify_wordlist()
print("words       ", check.word_count)
print("sorted      ", check.is_sorted)
print("sha256      ", check.file_sha256)
print("digest match", check.digest_matches)
""",
    ),
)

FIRST_PRINCIPLES = (
    Example(
        "A hash is deterministic: the same input always gives the same output",
        """
from verify_dont_trust.sha256 import sha256_hex

print(sha256_hex(b"hello"))
print(sha256_hex(b"hello"))
print("same:", sha256_hex(b"hello") == sha256_hex(b"hello"))
""",
    ),
    Example(
        "The output is always 32 bytes, however much you put in",
        """
from verify_dont_trust.sha256 import sha256

for message in (b"", b"a", b"a longer message", b"x" * 10000):
    print(f"{len(message):>6} bytes in -> {len(sha256(message))} bytes out")
""",
    ),
    Example(
        "Change one bit and roughly half the output bits change",
        """
from verify_dont_trust.sha256 import sha256, sha256_hex

first = sha256(b"abc")
second = sha256(b"abd")          # one letter later in the alphabet

print("abc ->", sha256_hex(b"abc"))
print("abd ->", sha256_hex(b"abd"))

differing = sum(bin(a ^ b).count("1") for a, b in zip(first, second))
print(f"bits different: {differing} of 256")
""",
    ),
    Example(
        "How big 2**128 actually is",
        """
possibilities = 2 ** 128
print(f"{possibilities:,}")
print(f"digits: {len(str(possibilities))}")

# A billion machines, each trying a billion keys every second.
per_second = 1_000_000_000 * 1_000_000_000
seconds = possibilities // per_second
print(f"years to try them all: {seconds // (365 * 24 * 3600):,}")
""",
    ),
    Example(
        "A private key is just a number, and the public key comes from it",
        """
from verify_dont_trust.secp256k1 import encode_compressed, public_key_from_private

private_key = 12345          # absurdly small, for illustration only
point = public_key_from_private(private_key)

print("private key (a number):", private_key)
print("public key  (a point) :", encode_compressed(point).hex())
print("going back the other way is the problem nobody can solve")
""",
    ),
)


DICE_ENCODING = (
    Example(
        "Why a die is worth log2(6) bits, and why that is not a whole number",
        """
from math import log2

# A bit is one doubling. n bits distinguish 2**n possibilities.
for bits in (1, 2, 3):
    print(f"{bits} bit(s) -> {2 ** bits} possibilities")

print()
print("a die has 6 outcomes, which sits between 4 and 8")
print(f"so a roll is worth log2(6) = {log2(6):.10f} bits")
print(f"check: 2 ** {log2(6):.6f} = {2 ** log2(6):.6f}")
""",
    ),
    Example(
        "Why rounding down wastes rolls and rounding up loses security",
        """
from math import ceil, log2

target = 256
for name, bits_per_roll in (("rounded down to 2.5", 2.5),
                            ("actual, log2(6)", log2(6)),
                            ("rounded up to 3", 3.0)):
    rolls = ceil(target / bits_per_roll)
    print(f"{name:>22}: {rolls:>3} rolls claimed to give {target} bits")

print()
print("but the true entropy of that many rolls is:")
for rolls in (86, 100, 103):
    print(f"  {rolls} rolls -> {rolls * log2(6):.1f} bits", end="")
    print("   SHORT" if rolls * log2(6) < target else "")
""",
    ),
    Example(
        "The exact answer, by integer comparison instead of logarithms",
        """
# The question is not "how many bits is a roll" but "how many rolls until
# the number of outcomes reaches 2**256". That is exact integer arithmetic.
target = 2 ** 256

print(f"6**99  < 2**256 ? {6 ** 99 < target}")
print(f"6**100 < 2**256 ? {6 ** 100 < target}")
print()
print("so 99 rolls are not enough and 100 are, with no rounding involved")

from verify_dont_trust.entropy import rolls_required_for
print("rolls_required_for(256) =", rolls_required_for(256))
""",
    ),
    Example(
        "Why the character 4 is the byte 0x34, and not the value 4",
        """
# Text is stored as numbers. ASCII is the table saying which number means
# which character. The character "4" was assigned 52, written 0x34 in hex.
for character in "123456":
    print(f'the character {character!r} is stored as byte 0x{ord(character):02x}')

print()
print("the value four, by contrast, is the byte 0x04")
print("hashing 0x34 and hashing 0x04 give completely different results,")
print("so this convention has to be written down, not assumed")
""",
    ),
    Example(
        "Why separators and order change the answer",
        """
from verify_dont_trust.sha256 import sha256_hex

for label, rolls in (("as recorded ", "416255"),
                     ("with spaces ", "4 1 6 2 5 5"),
                     ("with newline", "416255" + chr(10)),
                     ("reordered   ", "552614")):
    print(f"{label} {rolls!r:16} -> {sha256_hex(rolls.encode())[:32]}...")

print()
print("four different byte sequences, four unrelated wallets")
""",
    ),
)


BY_PAGE: dict[str, tuple[Example, ...]] = {
    "first-principles": FIRST_PRINCIPLES,
    "entropy": ENTROPY + DICE_ENCODING,
    "sha256": SHA256,
    "bip39": BIP39,
    "pbkdf2": PBKDF2,
    "bip32": BIP32,
    "secp256k1": SECP256K1,
    "segwit": SEGWIT,
    "dice-to-address": PIPELINE,
    "toolkit": TOOLKIT,
}


def all_examples() -> tuple[Example, ...]:
    return tuple(example for group in BY_PAGE.values() for example in group)
