"""Official test vectors for ``verify_dont_trust.bech32`` and ``segwit``.

Vectors come from ``verify_dont_trust/vectors/bech32.json`` (BIP173 and BIP350)
and ``bip84.json``, extracted from the BIPs repository with their source
checksums recorded.

The BIP84 test at the bottom is the one that matters most: it runs the entire
project end to end, from the public ``abandon ... about`` mnemonic to
``bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu``, through every module in this
package. If it passes, the whole chain agrees with a specification written by
someone else.

Run:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import unittest

from verify_dont_trust import vectors
from verify_dont_trust.bech32 import (
    CHARSET,
    Bech32Error,
    Encoding,
    convert_bits,
    decode,
    encode,
)
from verify_dont_trust.bip32 import (
    MAINNET_BIP84,
    derive_path,
    master_key_from_seed,
)
from verify_dont_trust.bip39 import load_wordlist, mnemonic_to_seed

try:
    load_wordlist()
    WORDLIST_PRESENT = True
except Exception:  # noqa: BLE001
    WORDLIST_PRESENT = False
from verify_dont_trust.hashes import hash160
from verify_dont_trust.segwit import (
    MAINNET_HRP,
    SegwitError,
    decode_address,
    encode_address,
    public_key_to_address,
    public_key_to_address_with_trace,
    public_key_to_witness_program,
    witness_script_pubkey,
)

BECH32_VECTORS = vectors.load("bech32")
BIP84_VECTORS = vectors.load("bip84")

# BIP173, "The following string are not valid Bech32". The three entries whose
# invalidity comes from a non-printable character are constructed here rather
# than transcribed, since they cannot be written literally in a source file.
INVALID_BECH32 = (
    ("\x20" + "1nwldj5", "HRP character out of range"),
    ("\x7f" + "1axkwrx", "HRP character out of range"),
    ("\x80" + "1eym55h", "HRP character out of range"),
    (
        "an84characterslonghumanreadablepartthatcontainsthenumber1"
        "andtheexcludedcharactersbio1569pvx",
        "overall max length exceeded",
    ),
    ("pzry9x0s0muk", "no separator character"),
    ("1pzry9x0s0muk", "empty HRP"),
    ("x1b4n0q5v", "invalid data character"),
    ("li1dgmt3", "too short checksum"),
    ("de1lg7wt" + "\xff", "invalid character in checksum"),
    ("A1G7SGD8", "checksum calculated with uppercase form of HRP"),
    ("10a06t8", "empty HRP"),
    ("1qzzfhee", "empty HRP"),
)


def hrp_of(address: str) -> str:
    """The network prefix an address declares, for feeding back to the decoder."""
    return address.lower().rsplit("1", 1)[0]


class CharsetTests(unittest.TestCase):
    def test_alphabet_is_32_characters_and_excludes_the_confusable_ones(self) -> None:
        self.assertEqual(len(CHARSET), 32)
        self.assertEqual(len(set(CHARSET)), 32)
        for excluded in "1bio":
            self.assertNotIn(excluded, CHARSET)

    def test_q_is_zero_and_p_is_one(self) -> None:
        """Why every P2WPKH address starts bc1q and every Taproot one bc1p."""
        self.assertEqual(CHARSET.index("q"), 0)
        self.assertEqual(CHARSET.index("p"), 1)


class ConvertBitsTests(unittest.TestCase):
    def test_twenty_bytes_becomes_thirty_two_groups(self) -> None:
        """160 bits divides exactly by 5, so a P2WPKH program needs no padding."""
        converted = convert_bits(list(bytes(20)), 8, 5, pad=True)
        assert converted is not None
        self.assertEqual(len(converted), 32)

    def test_round_trip(self) -> None:
        for length in (2, 20, 32, 40):
            data = bytes(range(length))
            forward = convert_bits(list(data), 8, 5, pad=True)
            assert forward is not None
            back = convert_bits(forward, 5, 8, pad=False)
            with self.subTest(length=length):
                self.assertEqual(bytes(back or b""), data)

    def test_rejects_out_of_range_values(self) -> None:
        self.assertIsNone(convert_bits([256], 8, 5))
        self.assertIsNone(convert_bits([-1], 8, 5))

    def test_rejects_non_zero_padding_when_decoding(self) -> None:
        # A trailing group carrying set bits that do not complete a byte.
        self.assertIsNone(convert_bits([31, 31], 5, 8, pad=False))


class Bech32StringTests(unittest.TestCase):
    def test_published_valid_bech32_strings(self) -> None:
        for text in BECH32_VECTORS["valid_bech32"]:
            with self.subTest(text=text):
                result = decode(text)
                self.assertIs(result.encoding, Encoding.BECH32)

    def test_published_valid_bech32m_strings(self) -> None:
        for text in BECH32_VECTORS["valid_bech32m"]:
            with self.subTest(text=text):
                result = decode(text)
                self.assertIs(result.encoding, Encoding.BECH32M)

    def test_published_invalid_strings_are_refused(self) -> None:
        for text, reason in INVALID_BECH32:
            with self.subTest(reason=reason):
                with self.assertRaises(Bech32Error):
                    decode(text)

    def test_mixed_case_is_refused(self) -> None:
        with self.assertRaises(Bech32Error):
            decode("A1G7SGD8".lower()[:4] + "A1G7SGD8".upper()[4:])

    def test_case_does_not_change_the_meaning(self) -> None:
        text = BECH32_VECTORS["valid_bech32"][0]
        self.assertEqual(decode(text.lower()).data, decode(text.upper()).data)

    def test_encode_decode_round_trip(self) -> None:
        for encoding in (Encoding.BECH32, Encoding.BECH32M):
            data = [0, 1, 2, 30, 31]
            text = encode("bc", data, encoding)
            with self.subTest(encoding=encoding.name):
                result = decode(text)
                self.assertEqual(list(result.data), data)
                self.assertIs(result.encoding, encoding)


class AddressVectorTests(unittest.TestCase):
    def test_bip173_version_0_addresses(self) -> None:
        """The version-0 entries from BIP173 remain valid today."""
        checked = 0
        for entry in BECH32_VECTORS["bip173_address_vectors"]:
            script = entry["script_pubkey"]
            if not script.startswith("00"):
                continue
            address = entry["address"]
            with self.subTest(address=address):
                decoded = decode_address(address, hrp_of(address))
                self.assertEqual(decoded.witness_version, 0)
                self.assertEqual(decoded.script_pubkey_hex, script)
                checked += 1
        self.assertGreater(checked, 0)

    def test_bip173_version_1_plus_addresses_are_now_invalid(self) -> None:
        """BIP350 changed the checksum constant for witness versions 1 and
        above, so these addresses, published as valid in 2017, must be
        rejected now. An implementation that still accepts them is applying
        the superseded rule."""
        checked = 0
        for entry in BECH32_VECTORS["bip173_address_vectors"]:
            if entry["script_pubkey"].startswith("00"):
                continue
            address = entry["address"]
            with self.subTest(address=address):
                with self.assertRaises(SegwitError):
                    decode_address(address, hrp_of(address))
                checked += 1
        self.assertGreater(checked, 0)

    def test_bip350_addresses(self) -> None:
        for entry in BECH32_VECTORS["bip350_address_vectors"]:
            address = entry["address"]
            with self.subTest(address=address):
                decoded = decode_address(address, hrp_of(address))
                self.assertEqual(decoded.script_pubkey_hex, entry["script_pubkey"])

    def test_address_round_trip(self) -> None:
        for entry in BECH32_VECTORS["bip350_address_vectors"]:
            address = entry["address"]
            decoded = decode_address(address, hrp_of(address))
            with self.subTest(address=address):
                self.assertEqual(
                    encode_address(
                        decoded.witness_version, decoded.witness_program, hrp_of(address)
                    ),
                    address.lower(),
                )


class WitnessProgramTests(unittest.TestCase):
    def test_p2wpkh_program_is_hash160_of_the_public_key(self) -> None:
        public_key = bytes.fromhex(BIP84_VECTORS["derivations"][0]["pubkey"])
        self.assertEqual(
            public_key_to_witness_program(public_key), hash160(public_key)
        )

    def test_script_pubkey_is_op_0_push_20(self) -> None:
        program = bytes(range(20))
        script = witness_script_pubkey(0, program)
        self.assertEqual(script[0], 0x00)  # OP_0, the witness version
        self.assertEqual(script[1], 0x14)  # 20, the push length
        self.assertEqual(script[2:], program)
        self.assertEqual(len(script), 22)

    def test_version_0_rejects_program_lengths_other_than_20_or_32(self) -> None:
        for length in (2, 19, 21, 31, 33, 40):
            with self.subTest(length=length):
                with self.assertRaises(SegwitError):
                    encode_address(0, bytes(length))

    def test_version_0_accepts_both_valid_lengths(self) -> None:
        self.assertTrue(encode_address(0, bytes(20)).startswith("bc1q"))
        self.assertTrue(encode_address(0, bytes(32)).startswith("bc1q"))

    def test_uncompressed_public_keys_are_refused(self) -> None:
        """Hashing the uncompressed form of the same key gives a different,
        valid-looking address that no modern wallet watches."""
        with self.assertRaises(SegwitError):
            public_key_to_witness_program(b"\x04" + bytes(64))

    def test_rejects_witness_versions_above_16(self) -> None:
        with self.assertRaises(SegwitError):
            encode_address(17, bytes(20))


@unittest.skipUnless(WORDLIST_PRESENT, "run `make wordlist` first")
class Bip84EndToEndTests(unittest.TestCase):
    """The whole project in one test.

    mnemonic -> seed -> master key -> m/84'/0'/0'/0/0 -> public key -> address,
    checked against BIP84's published values at every stage.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.seed = mnemonic_to_seed(
            BIP84_VECTORS["mnemonic"], BIP84_VECTORS["passphrase"]
        )
        cls.master = master_key_from_seed(cls.seed)

    def test_root_key_matches_the_published_zprv_and_zpub(self) -> None:
        self.assertEqual(
            self.master.serialise(MAINNET_BIP84, private=True),
            BIP84_VECTORS["rootpriv"],
        )
        self.assertEqual(
            self.master.serialise(MAINNET_BIP84, private=False),
            BIP84_VECTORS["rootpub"],
        )

    def test_account_key_matches_the_published_values(self) -> None:
        account, _ = derive_path(self.master, BIP84_VECTORS["account0_path"])
        self.assertEqual(
            account.serialise(MAINNET_BIP84, private=True),
            BIP84_VECTORS["account0_xpriv"],
        )
        self.assertEqual(
            account.serialise(MAINNET_BIP84, private=False),
            BIP84_VECTORS["account0_xpub"],
        )

    def test_every_published_derivation(self) -> None:
        for entry in BIP84_VECTORS["derivations"]:
            with self.subTest(path=entry["path"]):
                derived, _ = derive_path(self.master, entry["path"])
                self.assertEqual(derived.public_key_bytes.hex(), entry["pubkey"])
                self.assertEqual(
                    public_key_to_address(derived.public_key_bytes), entry["address"]
                )

    def test_the_first_receiving_address(self) -> None:
        """The single value this project exists to let someone verify."""
        derived, _ = derive_path(self.master, "m/84'/0'/0'/0/0")
        address, trace = public_key_to_address_with_trace(derived.public_key_bytes)

        self.assertEqual(address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
        self.assertEqual(address, BIP84_VECTORS["derivations"][0]["address"])

        # And every intermediate value on the way there.
        self.assertEqual(len(trace.public_key), 33)
        self.assertEqual(len(trace.sha256_digest), 32)
        self.assertEqual(len(trace.witness_program), 20)
        self.assertEqual(trace.witness_version, 0)
        self.assertEqual(len(trace.five_bit_groups), 32)
        self.assertEqual(trace.human_readable_part, MAINNET_HRP)
        self.assertTrue(trace.script_pubkey_hex.startswith("0014"))
        self.assertEqual(trace.script_pubkey_hex[4:], trace.witness_program_hex)

    def test_decoding_the_address_recovers_the_witness_program(self) -> None:
        derived, _ = derive_path(self.master, "m/84'/0'/0'/0/0")
        address = public_key_to_address(derived.public_key_bytes)
        decoded = decode_address(address)
        self.assertEqual(decoded.script_type, "P2WPKH")
        self.assertEqual(
            decoded.witness_program, hash160(derived.public_key_bytes)
        )

    def test_change_and_receive_chains_differ(self) -> None:
        receive, _ = derive_path(self.master, "m/84'/0'/0'/0/0")
        change, _ = derive_path(self.master, "m/84'/0'/0'/1/0")
        self.assertNotEqual(receive.public_key_bytes, change.public_key_bytes)


if __name__ == "__main__":
    unittest.main()
