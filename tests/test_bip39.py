"""Official test vectors for ``verify_dont_trust.bip39``.

Vectors come from ``verify_dont_trust/vectors/bip39_english.json``, transcribed
from the Bitcoin BIPs repository. The passphrase for every published seed is
the literal string ``TREZOR``.

On test duration
----------------
Deriving a seed runs PBKDF2 for 2048 iterations, which takes a second or two
per vector in pure Python. Encoding entropy as words is instant. So every
vector is checked in the fast direction, and a documented subset is checked all
the way to its seed. Set ``VDT_FULL_VECTORS=1`` to derive every seed:

    VDT_FULL_VECTORS=1 python -m unittest discover -s tests -t .

That is a real coverage limit, not a rounding of it: without the environment
variable, six of the nine published seeds are not recomputed.

Run:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import os
import unittest

from verify_dont_trust import vectors
from verify_dont_trust.bip39 import (
    UNIQUE_PREFIX_LENGTH,
    WORD_COUNT,
    Bip39Error,
    bit_string_to_bytes,
    bytes_to_bit_string,
    checksum_bits_for,
    entropy_to_mnemonic,
    entropy_to_mnemonic_with_trace,
    is_valid_mnemonic,
    load_wordlist,
    mnemonic_to_entropy,
    mnemonic_to_seed,
    normalise_text,
    verify_wordlist,
)

BIP39_VECTORS = vectors.load("bip39_english")

# The word list is fetched from the BIPs repository, not shipped, so it may not
# be present. Skipping loudly is right; passing quietly would not be.
try:
    load_wordlist()
    WORDLIST_PRESENT = True
except Exception:  # noqa: BLE001 - any failure to load means the same thing
    WORDLIST_PRESENT = False

NEEDS_WORDLIST = unittest.skipUnless(
    WORDLIST_PRESENT,
    "the BIP39 word list is not present; run `make wordlist` to fetch and "
    "verify it from the Bitcoin BIPs repository",
)
PASSPHRASE = BIP39_VECTORS["passphrase"]
ALL_VECTORS = BIP39_VECTORS["vectors"]

# One of each mnemonic length, so the fast run still exercises 12, 18 and 24
# words end to end.
SEED_SUBSET_IDS = ("en-12-zero", "en-18-zero", "en-24-zero")
RUN_ALL_SEEDS = os.environ.get("VDT_FULL_VECTORS") == "1"

SEED_VECTORS = (
    ALL_VECTORS
    if RUN_ALL_SEEDS
    else [vector for vector in ALL_VECTORS if vector["id"] in SEED_SUBSET_IDS]
)


@NEEDS_WORDLIST
class WordlistTests(unittest.TestCase):
    def test_wordlist_passes_every_check(self) -> None:
        verification = verify_wordlist()
        self.assertTrue(verification.digest_matches, verification.file_sha256)
        self.assertEqual(verification.word_count, WORD_COUNT)
        self.assertEqual(verification.first_word, "abandon")
        self.assertEqual(verification.last_word, "zoo")
        self.assertTrue(verification.is_sorted)
        self.assertTrue(verification.all_unique)
        self.assertTrue(verification.prefixes_unique)
        self.assertTrue(verification.is_valid)

    def test_first_four_letters_identify_a_word(self) -> None:
        """The property that makes a smudged backup recoverable."""
        words = load_wordlist()
        prefixes = {word[:UNIQUE_PREFIX_LENGTH] for word in words}
        self.assertEqual(len(prefixes), WORD_COUNT)

    def test_index_zero_is_abandon(self) -> None:
        """A word's position in the list is its 11-bit value, so index 0 must
        be the first word or every mnemonic in the world would be different."""
        words = load_wordlist()
        self.assertEqual(words[0], "abandon")
        self.assertEqual(words[2047], "zoo")


class BitPlumbingTests(unittest.TestCase):
    def test_bytes_to_bit_string(self) -> None:
        self.assertEqual(bytes_to_bit_string(b"\x00"), "00000000")
        self.assertEqual(bytes_to_bit_string(b"\xff"), "11111111")
        self.assertEqual(bytes_to_bit_string(b"\x80\x01"), "1000000000000001")

    def test_round_trip(self) -> None:
        for data in (b"", b"\x00", b"\xff\x00\xa5", bytes(range(32))):
            self.assertEqual(bit_string_to_bytes(bytes_to_bit_string(data)), data)

    def test_bit_string_must_be_whole_bytes(self) -> None:
        with self.assertRaises(Bip39Error):
            bit_string_to_bytes("0101")

    def test_checksum_length_scales_with_entropy(self) -> None:
        self.assertEqual(len(checksum_bits_for(bytes(16))), 4)
        self.assertEqual(len(checksum_bits_for(bytes(24))), 6)
        self.assertEqual(len(checksum_bits_for(bytes(32))), 8)


@NEEDS_WORDLIST
class OfficialVectorTests(unittest.TestCase):
    def test_entropy_to_mnemonic(self) -> None:
        for vector in ALL_VECTORS:
            with self.subTest(vector=vector["id"]):
                entropy = bytes.fromhex(vector["entropy"])
                self.assertEqual(entropy_to_mnemonic(entropy), vector["mnemonic"])

    def test_mnemonic_to_entropy(self) -> None:
        for vector in ALL_VECTORS:
            with self.subTest(vector=vector["id"]):
                self.assertEqual(
                    mnemonic_to_entropy(vector["mnemonic"]).hex(), vector["entropy"]
                )

    def test_mnemonic_to_seed(self) -> None:
        for vector in SEED_VECTORS:
            with self.subTest(vector=vector["id"]):
                seed = mnemonic_to_seed(vector["mnemonic"], PASSPHRASE)
                self.assertEqual(seed.hex(), vector["seed"])

    def test_every_published_mnemonic_is_valid(self) -> None:
        for vector in ALL_VECTORS:
            with self.subTest(vector=vector["id"]):
                self.assertTrue(is_valid_mnemonic(vector["mnemonic"]))


@NEEDS_WORDLIST
class TraceTests(unittest.TestCase):
    def test_trace_of_the_all_zero_24_word_vector(self) -> None:
        """Worked by hand, because this is the example the site walks through.

        Entropy is 256 zero bits. SHA-256 of 32 zero bytes begins 0x66, which
        is 0110 0110, so the 8 checksum bits are 01100110. The last 11-bit
        group is therefore 000 0110 0110 = 102, and word 102 is 'art'.
        """
        entropy = bytes(32)
        mnemonic, trace = entropy_to_mnemonic_with_trace(entropy)

        self.assertEqual(trace.entropy_bits, 256)
        self.assertEqual(trace.entropy_bit_string, "0" * 256)
        self.assertEqual(trace.checksum_bit_count, 8)
        self.assertEqual(len(trace.combined_bit_string), 264)
        self.assertEqual(len(trace.groups), 24)
        self.assertEqual(len(trace.indexes), 24)

        # The checksum is the first 8 bits of SHA256(entropy).
        self.assertEqual(
            trace.checksum_bit_string, bytes_to_bit_string(bytes.fromhex(trace.entropy_digest_hex))[:8]
        )

        # 23 zero indexes, then the checksum-bearing one.
        self.assertEqual(trace.indexes[:23], (0,) * 23)
        self.assertEqual(trace.words[:23], ("abandon",) * 23)
        self.assertEqual(trace.words[23], "art")
        self.assertEqual(trace.indexes[23], int(trace.groups[23], 2))
        self.assertEqual(mnemonic, trace.mnemonic)

    def test_every_group_is_eleven_bits(self) -> None:
        _, trace = entropy_to_mnemonic_with_trace(bytes(32))
        for group in trace.groups:
            self.assertEqual(len(group), 11)

    def test_groups_reassemble_into_the_combined_string(self) -> None:
        _, trace = entropy_to_mnemonic_with_trace(bytes.fromhex("7f" * 32))
        self.assertEqual("".join(trace.groups), trace.combined_bit_string)


@NEEDS_WORDLIST
class RoundTripTests(unittest.TestCase):
    def test_all_valid_entropy_lengths(self) -> None:
        for length in (16, 20, 24, 28, 32):
            entropy = bytes(range(length))
            with self.subTest(length=length):
                mnemonic = entropy_to_mnemonic(entropy)
                self.assertEqual(len(mnemonic.split()), (length * 8 + length // 4) // 11)
                self.assertEqual(mnemonic_to_entropy(mnemonic), entropy)


@NEEDS_WORDLIST
class RejectionTests(unittest.TestCase):
    """A mnemonic that fails these checks is malformed. A mnemonic that passes
    them is merely well-formed, which is a much weaker statement."""

    def test_rejects_bad_checksum(self) -> None:
        # Valid words, valid count, last word swapped for another real word.
        broken = "abandon " * 23 + "abandon"
        with self.assertRaises(Bip39Error) as raised:
            mnemonic_to_entropy(broken.strip())
        self.assertIn("checksum", str(raised.exception))

    def test_rejects_unknown_word(self) -> None:
        broken = "abandon " * 23 + "notaword"
        with self.assertRaises(Bip39Error) as raised:
            mnemonic_to_entropy(broken.strip())
        self.assertIn("not in the BIP39 list", str(raised.exception))

    def test_rejects_wrong_word_count(self) -> None:
        for count in (0, 11, 13, 23, 25):
            with self.subTest(count=count):
                with self.assertRaises(Bip39Error):
                    mnemonic_to_entropy(" ".join(["abandon"] * count))

    def test_rejects_swapped_words(self) -> None:
        """Reordering valid words almost always breaks the checksum."""
        original = ALL_VECTORS[1]["mnemonic"].split()
        swapped = original.copy()
        swapped[0], swapped[1] = swapped[1], swapped[0]
        self.assertFalse(is_valid_mnemonic(" ".join(swapped)))

    def test_rejects_invalid_entropy_length(self) -> None:
        for length in (0, 15, 17, 31, 33, 64):
            with self.subTest(length=length):
                with self.assertRaises(Bip39Error):
                    entropy_to_mnemonic(bytes(length))

    def test_extra_whitespace_is_tolerated_when_reading(self) -> None:
        mnemonic = ALL_VECTORS[0]["mnemonic"]
        messy = "  " + mnemonic.replace(" ", "\n  ") + "  "
        self.assertEqual(
            mnemonic_to_entropy(messy), mnemonic_to_entropy(mnemonic)
        )


@NEEDS_WORDLIST
class PassphraseTests(unittest.TestCase):
    def test_no_passphrase_differs_from_a_passphrase(self) -> None:
        mnemonic = ALL_VECTORS[0]["mnemonic"]
        self.assertNotEqual(mnemonic_to_seed(mnemonic), mnemonic_to_seed(mnemonic, "x"))

    def test_any_passphrase_is_accepted(self) -> None:
        """There is no such thing as a wrong BIP39 passphrase. A typo does not
        raise; it silently opens a different wallet."""
        mnemonic = ALL_VECTORS[0]["mnemonic"]
        # Empty, a lone space, and the wrong case. All three are realistic
        # typos, and none of them is an error; each opens its own wallet.
        for passphrase in ("", " ", "trezor"):
            with self.subTest(passphrase=repr(passphrase)):
                self.assertEqual(len(mnemonic_to_seed(mnemonic, passphrase)), 64)

    def test_nfkd_normalisation_makes_equivalent_passphrases_agree(self) -> None:
        """U+00E9 and 'e' + U+0301 are the same character written two ways.
        NFKD is what stops them producing two different wallets."""
        mnemonic = ALL_VECTORS[0]["mnemonic"]
        precomposed = "café"
        decomposed = "café"
        self.assertNotEqual(precomposed, decomposed)
        self.assertEqual(normalise_text(precomposed), normalise_text(decomposed))
        self.assertEqual(
            mnemonic_to_seed(mnemonic, precomposed),
            mnemonic_to_seed(mnemonic, decomposed),
        )

    def test_rejects_non_string_arguments(self) -> None:
        with self.assertRaises(TypeError):
            mnemonic_to_seed(b"bytes not str")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            mnemonic_to_seed("abandon", b"bytes")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
