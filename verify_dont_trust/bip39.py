"""BIP39: entropy to mnemonic words, and words to seed.

Specification: BIP39, "Mnemonic code for generating deterministic keys".
https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki

What the words actually are
---------------------------
Your 24 words are not a password and they are not a key. They are 256 bits of
entropy plus an 8-bit checksum, written in base 2048 with a dictionary instead
of digits:

    256 entropy bits
  +   8 checksum bits, the first 8 bits of SHA256(entropy)
  = 264 bits

    264 bits / 11 bits per word = 24 words

That is the whole encoding. The word list is a display convention; it exists
because humans copy "abandon" more reliably than "0x9f", and because the 2048
words were chosen so that the first four letters of each are unique, making
them recoverable from a partial or badly handwritten backup.

What the checksum does and does not do
--------------------------------------
The checksum catches accidents: a mistyped word, two words swapped, a word
dropped. It does not authenticate anything. Anyone can construct a valid
mnemonic, so "the checksum passes" means "these words are well-formed", not
"these words are yours" and certainly not "these words are safe".

With 24 words the checksum is 8 bits, so roughly 1 in 256 random word
sequences will pass it by chance.

The seed is a separate step
---------------------------
``mnemonic_to_seed`` is not the inverse of ``entropy_to_mnemonic``. Recovering
your entropy from your words is exact and instant; turning your words into the
64-byte seed a wallet actually uses runs PBKDF2-HMAC-SHA512 for 2048 iterations
over the *text* of the mnemonic. The seed does not contain the entropy, and the
entropy cannot be recovered from the seed.

One consequence catches people out: **any passphrase is valid.** The passphrase
is mixed into the PBKDF2 salt, so a typo does not produce an error; it
produces a different, perfectly valid, empty wallet.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from pathlib import Path

from verify_dont_trust.pbkdf2 import (
    BIP39_ITERATIONS,
    BIP39_SEED_LENGTH_BYTES,
    pbkdf2_hmac_sha512,
)
from verify_dont_trust.sha256 import sha256, sha256_hex

WORDLIST_PATH = Path(__file__).parent / "wordlist" / "english.txt"

WORDLIST_SOURCE_URL = (
    "https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt"
)

# The SHA-256 of the official English word list, as published in the Bitcoin
# BIPs repository at bip-0039/english.txt.
#
# This project does not ship that file, and the omission is deliberate.
#
# Shipping the word list alongside this digest would make checking one against
# the other circular: both would have come from us, and a tampered list would
# arrive with a digest that matched it. The check only means something when the
# file comes from the Bitcoin BIPs repository and the digest comes from here,
# so that two independent sources have to agree.
#
# It is also worth exactly as much as your SHA-256 implementation is. If you
# have not yet convinced yourself that ``sha256.py`` is correct, this line
# proves nothing: a compromised hash would happily report that a tampered word
# list matched. Verify the hash first, then the file.
WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

MISSING_WORDLIST_MESSAGE = f"""\
The BIP39 English word list is not present at:

    {{path}}

This project does not ship it. That file is defined by BIP39, and if we
distributed our own copy you would have to trust that our copy is the real one.
Fetch it from the Bitcoin BIPs repository instead, and check it against the
digest published in this file, so that two independent sources have to agree.

    mkdir -p {{directory}}
    curl -L {WORDLIST_SOURCE_URL} \\
      -o {{path}}

Then confirm it is the right file. On Linux:

    sha256sum {{path}}

On macOS:

    shasum -a 256 {{path}}

It must print:

    {WORDLIST_SHA256}

If it prints anything else, do not use the file."""

WORD_COUNT = 2048
BITS_PER_WORD = 11
UNIQUE_PREFIX_LENGTH = 4
ENTROPY_BITS_PER_CHECKSUM_BIT = 32
VALID_ENTROPY_BYTE_LENGTHS = (16, 20, 24, 28, 32)
VALID_WORD_COUNTS = (12, 15, 18, 21, 24)
SEED_SALT_PREFIX = "mnemonic"


class Bip39Error(ValueError):
    """The mnemonic, entropy or word list was not valid BIP39."""


# ---------------------------------------------------------------------------
# region: wordlist
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WordlistVerification:
    """Everything checkable about the word list, reported rather than asserted.

    Each field is a fact you can confirm independently against the BIPs
    repository. ``is_valid`` is only a convenience over the rest.
    """

    word_count: int
    file_sha256: str
    expected_sha256: str
    first_word: str
    last_word: str
    is_sorted: bool
    all_unique: bool
    prefixes_unique: bool

    @property
    def digest_matches(self) -> bool:
        return self.file_sha256 == self.expected_sha256

    @property
    def is_valid(self) -> bool:
        return (
            self.word_count == WORD_COUNT
            and self.digest_matches
            and self.is_sorted
            and self.all_unique
            and self.prefixes_unique
        )


class WordlistMissingError(Bip39Error):
    """The word list is absent, and has to be fetched from its source."""


def read_wordlist_bytes(path: Path = WORDLIST_PATH) -> bytes:
    """The raw bytes of the word list file.

    Raises with the exact commands to obtain and verify it if it is not there,
    rather than a bare file-not-found: a reader who has just extracted the
    toolkit onto an air-gapped machine needs to be told what to do, not what
    went wrong.
    """
    if not path.is_file():
        raise WordlistMissingError(
            MISSING_WORDLIST_MESSAGE.format(path=path, directory=path.parent)
        )
    return path.read_bytes()


def load_wordlist(path: Path = WORDLIST_PATH) -> tuple[str, ...]:
    """The 2048 English BIP39 words, in specification order.

    Order is not cosmetic: a word's position in this list *is* its 11-bit
    value. Sorting the file differently would silently produce different
    mnemonics for the same entropy.
    """
    text = read_wordlist_bytes(path).decode("utf-8")
    words = tuple(line for line in text.split("\n") if line)
    if len(words) != WORD_COUNT:
        raise Bip39Error(f"word list has {len(words)} words, expected {WORD_COUNT}")
    return words


def verify_wordlist(path: Path = WORDLIST_PATH) -> WordlistVerification:
    """Check the word list against every property BIP39 gives it."""
    raw = read_wordlist_bytes(path)
    words = tuple(line for line in raw.decode("utf-8").split("\n") if line)
    prefixes = {word[:UNIQUE_PREFIX_LENGTH] for word in words}

    return WordlistVerification(
        word_count=len(words),
        file_sha256=sha256_hex(raw),
        expected_sha256=WORDLIST_SHA256,
        first_word=words[0] if words else "",
        last_word=words[-1] if words else "",
        is_sorted=list(words) == sorted(words),
        all_unique=len(set(words)) == len(words),
        prefixes_unique=len(prefixes) == len(words),
    )


# endregion


# ---------------------------------------------------------------------------
# region: bit-plumbing
# ---------------------------------------------------------------------------


def bytes_to_bit_string(data: bytes) -> str:
    """Render bytes as a string of '0' and '1', most significant bit first.

    Working in text rather than integers is slower and completely clear, and
    it is what the site displays. For 264 bits, clarity is worth more than
    speed.
    """
    return "".join(f"{byte:08b}" for byte in data)


def bit_string_to_bytes(bits: str) -> bytes:
    """The inverse. The length must be a whole number of bytes."""
    if len(bits) % 8 != 0:
        raise Bip39Error("bit string length must be a multiple of 8")
    return bytes(int(bits[offset : offset + 8], 2) for offset in range(0, len(bits), 8))


def checksum_bits_for(entropy: bytes) -> str:
    """The leading ``len(entropy) * 8 / 32`` bits of SHA256(entropy)."""
    checksum_length = (len(entropy) * 8) // ENTROPY_BITS_PER_CHECKSUM_BIT
    return bytes_to_bit_string(sha256(entropy))[:checksum_length]


# endregion


# ---------------------------------------------------------------------------
# Intermediate values. The site renders these; it never computes them.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Bip39Trace:
    """Every intermediate value between entropy and words."""

    entropy: bytes
    entropy_hex: str
    entropy_bits: int
    entropy_bit_string: str
    entropy_digest_hex: str
    checksum_bit_count: int
    checksum_bit_string: str
    combined_bit_string: str
    groups: tuple[str, ...]
    indexes: tuple[int, ...]
    words: tuple[str, ...]

    @property
    def mnemonic(self) -> str:
        return " ".join(self.words)


# ---------------------------------------------------------------------------
# region: entropy-to-mnemonic
# ---------------------------------------------------------------------------


def _validate_entropy(entropy: bytes) -> bytes:
    if not isinstance(entropy, (bytes, bytearray)):
        raise TypeError("entropy must be bytes")
    if len(entropy) not in VALID_ENTROPY_BYTE_LENGTHS:
        allowed = ", ".join(str(length) for length in VALID_ENTROPY_BYTE_LENGTHS)
        raise Bip39Error(
            f"entropy is {len(entropy)} bytes; BIP39 allows {allowed} bytes only"
        )
    return bytes(entropy)


def entropy_to_mnemonic_with_trace(
    entropy: bytes, wordlist: tuple[str, ...] | None = None
) -> tuple[str, Bip39Trace]:
    """Encode entropy as a mnemonic, recording every step.

    The steps, in order:

      1. write the entropy as bits;
      2. hash the entropy and take the leading bits as a checksum;
      3. append the checksum to the entropy bits;
      4. cut the result into groups of 11 bits;
      5. read each group as a number from 0 to 2047;
      6. look that number up in the word list.
    """
    entropy = _validate_entropy(entropy)
    words_available = load_wordlist() if wordlist is None else wordlist

    entropy_bit_string = bytes_to_bit_string(entropy)
    checksum_bit_string = checksum_bits_for(entropy)
    combined = entropy_bit_string + checksum_bit_string

    assert len(combined) % BITS_PER_WORD == 0
    groups = tuple(
        combined[offset : offset + BITS_PER_WORD]
        for offset in range(0, len(combined), BITS_PER_WORD)
    )
    indexes = tuple(int(group, 2) for group in groups)
    words = tuple(words_available[index] for index in indexes)

    trace = Bip39Trace(
        entropy=entropy,
        entropy_hex=entropy.hex(),
        entropy_bits=len(entropy) * 8,
        entropy_bit_string=entropy_bit_string,
        entropy_digest_hex=sha256_hex(entropy),
        checksum_bit_count=len(checksum_bit_string),
        checksum_bit_string=checksum_bit_string,
        combined_bit_string=combined,
        groups=groups,
        indexes=indexes,
        words=words,
    )
    return trace.mnemonic, trace


def entropy_to_mnemonic(
    entropy: bytes, wordlist: tuple[str, ...] | None = None
) -> str:
    """Encode entropy as a BIP39 mnemonic."""
    mnemonic, _ = entropy_to_mnemonic_with_trace(entropy, wordlist)
    return mnemonic


# endregion


# ---------------------------------------------------------------------------
# region: mnemonic-to-entropy
# ---------------------------------------------------------------------------


def normalise_text(text: str) -> str:
    """Unicode NFKD normalisation, as BIP39 requires.

    English mnemonics are plain ASCII and unaffected. Passphrases are not: the
    same accented character can be written as one code point or as a letter
    followed by a combining mark, and those are different bytes. NFKD picks one
    form so that a passphrase typed on two devices produces one seed.
    """
    return unicodedata.normalize("NFKD", text)


def split_mnemonic(mnemonic: str) -> tuple[str, ...]:
    """Normalise and split a mnemonic into words.

    Runs of whitespace are treated as one separator, so a mnemonic wrapped
    across lines still works.
    """
    if not isinstance(mnemonic, str):
        raise TypeError("mnemonic must be a string")
    return tuple(normalise_text(mnemonic).split())


def mnemonic_to_entropy(
    mnemonic: str, wordlist: tuple[str, ...] | None = None
) -> bytes:
    """Recover the entropy from a mnemonic, refusing it if the checksum fails.

    Exact and instant, unlike ``mnemonic_to_seed``. This is the direction that
    lets you confirm the words on your steel plate encode the entropy you
    generated from your dice.
    """
    words_available = load_wordlist() if wordlist is None else wordlist
    words = split_mnemonic(mnemonic)

    if len(words) not in VALID_WORD_COUNTS:
        allowed = ", ".join(str(count) for count in VALID_WORD_COUNTS)
        raise Bip39Error(
            f"mnemonic has {len(words)} words; BIP39 allows {allowed} words only"
        )

    index_of = {word: index for index, word in enumerate(words_available)}
    indexes: list[int] = []
    for position, word in enumerate(words, start=1):
        if word not in index_of:
            raise Bip39Error(f"word {position} ({word!r}) is not in the BIP39 list")
        indexes.append(index_of[word])

    combined = "".join(f"{index:011b}" for index in indexes)
    checksum_length = len(combined) // (ENTROPY_BITS_PER_CHECKSUM_BIT + 1)
    entropy_length = len(combined) - checksum_length

    entropy = bit_string_to_bytes(combined[:entropy_length])
    presented_checksum = combined[entropy_length:]
    expected_checksum = checksum_bits_for(entropy)

    if presented_checksum != expected_checksum:
        raise Bip39Error(
            "mnemonic checksum does not match: the words encode "
            f"{presented_checksum} but this entropy requires {expected_checksum}. "
            "One or more words are wrong, or in the wrong order."
        )

    return entropy


def is_valid_mnemonic(mnemonic: str, wordlist: tuple[str, ...] | None = None) -> bool:
    """Whether a mnemonic is well-formed. Says nothing about whether it is safe."""
    try:
        mnemonic_to_entropy(mnemonic, wordlist)
    except (Bip39Error, TypeError):
        return False
    return True


# endregion


# ---------------------------------------------------------------------------
# region: mnemonic-to-seed
# ---------------------------------------------------------------------------


def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """Stretch a mnemonic into the 64-byte BIP39 seed.

        password = NFKD(mnemonic), UTF-8
        salt     = "mnemonic" + NFKD(passphrase), UTF-8
        PBKDF2-HMAC-SHA512, 2048 iterations, 64 bytes out

    Note what is *not* here: no checksum check, and no word list lookup. This
    function will derive a seed from any text at all. Validate the mnemonic
    with ``mnemonic_to_entropy`` first if you care whether it is well-formed.

    The passphrase is part of the salt, never compared against anything, so
    every passphrase produces a valid seed for a different wallet. There is no
    "wrong passphrase" error, only an unexpectedly empty wallet.
    """
    if not isinstance(mnemonic, str):
        raise TypeError("mnemonic must be a string")
    if not isinstance(passphrase, str):
        raise TypeError("passphrase must be a string")

    password_bytes = normalise_text(mnemonic).encode("utf-8")
    salt_bytes = (SEED_SALT_PREFIX + normalise_text(passphrase)).encode("utf-8")

    return pbkdf2_hmac_sha512(
        password=password_bytes,
        salt=salt_bytes,
        iterations=BIP39_ITERATIONS,
        derived_key_length=BIP39_SEED_LENGTH_BYTES,
    )


# endregion
