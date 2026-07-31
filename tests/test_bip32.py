"""Official test vectors for ``verify_dont_trust.bip32`` and ``base58``.

Vectors come from ``verify_dont_trust/vectors/bip32.json``, extracted from
bip-0032.mediawiki in the Bitcoin BIPs repository. The file records the source
URL and the SHA-256 of the document it was taken from.

These vectors do more than check BIP32. Every extended key in them contains a
public key derived from a known private key, so passing them is also an
independent check on ``secp256k1.py``, against data published by someone
else, which is the closest thing to a second opinion available for the curve
arithmetic.

Run:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import unittest

from verify_dont_trust import vectors
from verify_dont_trust.base58 import Base58Error, decode, decode_check, encode, encode_check
from verify_dont_trust.bip32 import (
    HARDENED_OFFSET,
    MAINNET_BIP32,
    Bip32Error,
    ExtendedKey,
    derive_child,
    derive_path,
    deserialise,
    format_path,
    is_hardened,
    master_key_from_seed,
    parse_path,
    serialise_private_key,
)
from verify_dont_trust.hashes import double_sha256, hash160

BIP32_VECTORS = vectors.load("bip32")


class Base58Tests(unittest.TestCase):
    def test_alphabet_excludes_the_confusable_characters(self) -> None:
        from verify_dont_trust.base58 import ALPHABET

        self.assertEqual(len(ALPHABET), 58)
        for excluded in "0OIl":
            self.assertNotIn(excluded, ALPHABET)

    def test_round_trip(self) -> None:
        for data in (b"", b"\x00", b"\x00\x00", b"hello", bytes(range(32))):
            with self.subTest(data=data):
                self.assertEqual(decode(encode(data)), data)

    def test_leading_zero_bytes_become_leading_ones(self) -> None:
        """A leading zero byte adds nothing to an integer but is part of the
        payload, so it needs its own representation."""
        self.assertEqual(encode(b"\x00"), "1")
        self.assertEqual(encode(b"\x00\x00"), "11")
        self.assertTrue(encode(b"\x00" + b"\xff" * 4).startswith("1"))
        self.assertEqual(decode("11"), b"\x00\x00")

    def test_check_round_trip(self) -> None:
        for data in (b"", b"\x00", bytes(range(40))):
            with self.subTest(data=data):
                self.assertEqual(decode_check(encode_check(data)), data)

    def test_checksum_is_the_first_four_bytes_of_double_sha256(self) -> None:
        payload = b"payload"
        encoded = encode_check(payload)
        raw = decode(encoded)
        self.assertEqual(raw[:-4], payload)
        self.assertEqual(raw[-4:], double_sha256(payload)[:4])

    def test_a_single_character_typo_is_caught(self) -> None:
        good = encode_check(bytes(range(20)))
        for position in range(len(good)):
            replacement = "2" if good[position] != "2" else "3"
            broken = good[:position] + replacement + good[position + 1 :]
            with self.subTest(position=position):
                with self.assertRaises(Base58Error):
                    decode_check(broken)

    def test_rejects_characters_outside_the_alphabet(self) -> None:
        for bad in ("0", "O", "I", "l", "hello0world"):
            with self.subTest(bad=bad):
                with self.assertRaises(Base58Error):
                    decode(bad)

    def test_rejects_too_short_for_a_checksum(self) -> None:
        with self.assertRaises(Base58Error):
            decode_check("11")


class PathTests(unittest.TestCase):
    def test_bip84_receive_path(self) -> None:
        self.assertEqual(
            parse_path("m/84'/0'/0'/0/0"),
            (
                84 + HARDENED_OFFSET,
                0 + HARDENED_OFFSET,
                0 + HARDENED_OFFSET,
                0,
                0,
            ),
        )

    def test_master_path_has_no_components(self) -> None:
        self.assertEqual(parse_path("m"), ())
        self.assertEqual(parse_path("m/"), ())

    def test_hardened_markers_are_interchangeable(self) -> None:
        self.assertEqual(parse_path("m/84'"), parse_path("m/84h"))
        self.assertEqual(parse_path("m/84'"), parse_path("m/84H"))

    def test_round_trip_through_formatting(self) -> None:
        for path in ("m", "m/0", "m/0'", "m/84'/0'/0'/0/0", "m/2147483647'"):
            with self.subTest(path=path):
                self.assertEqual(format_path(parse_path(path)), path)

    def test_is_hardened(self) -> None:
        self.assertFalse(is_hardened(0))
        self.assertFalse(is_hardened(HARDENED_OFFSET - 1))
        self.assertTrue(is_hardened(HARDENED_OFFSET))

    def test_rejects_malformed_paths(self) -> None:
        for path in ("84'/0'", "m/", "m//0", "m/x", "m/-1", "m/2147483648'", "n/0"):
            if path == "m/":
                continue
            with self.subTest(path=path):
                with self.assertRaises(Bip32Error):
                    parse_path(path)


class SerialisationHelperTests(unittest.TestCase):
    def test_private_keys_are_padded_to_32_bytes(self) -> None:
        """BIP32 test vector 4 exists because implementations have trimmed
        these leading zeros and derived the wrong children."""
        self.assertEqual(len(serialise_private_key(1)), 32)
        self.assertEqual(serialise_private_key(1).hex(), "00" * 31 + "01")


class OfficialVectorTests(unittest.TestCase):
    """Every chain of every published vector, in both directions."""

    def test_all_chains(self) -> None:
        for vector in BIP32_VECTORS["vectors"]:
            seed = bytes.fromhex(vector["seed"])
            master = master_key_from_seed(seed)

            for chain in vector["chains"]:
                path = chain["path"]
                with self.subTest(vector=vector["id"], path=path):
                    derived, _ = derive_path(master, path)
                    self.assertEqual(
                        derived.serialise(MAINNET_BIP32, private=True),
                        chain["xprv"],
                        f"{vector['id']} {path} xprv",
                    )
                    self.assertEqual(
                        derived.serialise(MAINNET_BIP32, private=False),
                        chain["xpub"],
                        f"{vector['id']} {path} xpub",
                    )

    def test_published_keys_parse_back(self) -> None:
        for vector in BIP32_VECTORS["vectors"]:
            for chain in vector["chains"]:
                with self.subTest(vector=vector["id"], path=chain["path"]):
                    private_key, _, was_private = deserialise(chain["xprv"])
                    self.assertTrue(was_private)
                    self.assertEqual(
                        private_key.serialise(MAINNET_BIP32, private=True), chain["xprv"]
                    )

                    public_key, _, was_private = deserialise(chain["xpub"])
                    self.assertFalse(was_private)
                    self.assertEqual(
                        public_key.serialise(MAINNET_BIP32, private=False), chain["xpub"]
                    )

    def test_neutering_reproduces_the_published_xpub(self) -> None:
        for vector in BIP32_VECTORS["vectors"]:
            master = master_key_from_seed(bytes.fromhex(vector["seed"]))
            for chain in vector["chains"]:
                with self.subTest(vector=vector["id"], path=chain["path"]):
                    derived, _ = derive_path(master, chain["path"])
                    self.assertEqual(
                        derived.neuter().serialise(MAINNET_BIP32), chain["xpub"]
                    )

    def test_every_invalid_extended_key_is_refused(self) -> None:
        for entry in BIP32_VECTORS["invalid_extended_keys"]:
            with self.subTest(reason=entry["reason"]):
                with self.assertRaises((Bip32Error, Base58Error)):
                    deserialise(entry["extended_key"])


class PublicDerivationTests(unittest.TestCase):
    """The property that makes watch-only wallets possible, and the reason
    hardened derivation has to exist."""

    def setUp(self) -> None:
        vector = BIP32_VECTORS["vectors"][0]
        self.master = master_key_from_seed(bytes.fromhex(vector["seed"]))

    def test_public_derivation_matches_private_derivation(self) -> None:
        account, _ = derive_path(self.master, "m/0'")
        watch_only = account.neuter()

        for index in (0, 1, 2, 1000):
            with self.subTest(index=index):
                from_private, _ = derive_child(account, index)
                from_public, _ = derive_child(watch_only, index)
                self.assertEqual(from_private.public_point, from_public.public_point)
                self.assertEqual(from_private.chain_code, from_public.chain_code)
                self.assertFalse(from_public.is_private)

    def test_hardened_derivation_from_a_public_key_is_impossible(self) -> None:
        watch_only = self.master.neuter()
        with self.assertRaises(Bip32Error) as raised:
            derive_child(watch_only, HARDENED_OFFSET)
        self.assertIn("hardened", str(raised.exception))

    def test_the_attack_hardening_prevents(self) -> None:
        """With an xpub and one unhardened child private key, the parent
        private key falls out by subtraction. This test performs that recovery
        to show it is real, and it is exactly why m/84'/0'/0' is hardened."""
        from verify_dont_trust.secp256k1 import CURVE_ORDER

        account, _ = derive_path(self.master, "m/0'")
        exposed_child, step = derive_child(account, 7)

        # The attacker has: the account xpub (hence its chain code) and one
        # unhardened child private key.
        offset = int.from_bytes(step.left_half, "big")
        assert exposed_child.private_key is not None
        recovered = (exposed_child.private_key - offset) % CURVE_ORDER

        self.assertEqual(recovered, account.private_key)


class MasterKeyTests(unittest.TestCase):
    def test_master_key_uses_the_bitcoin_seed_salt(self) -> None:
        from verify_dont_trust.hmac import hmac_sha512

        seed = bytes.fromhex(BIP32_VECTORS["vectors"][0]["seed"])
        digest = hmac_sha512(b"Bitcoin seed", seed)
        master = master_key_from_seed(seed)
        self.assertEqual(master.private_key, int.from_bytes(digest[:32], "big"))
        self.assertEqual(master.chain_code, digest[32:])

    def test_master_key_has_zero_depth_and_no_parent(self) -> None:
        master = master_key_from_seed(bytes(32))
        self.assertEqual(master.depth, 0)
        self.assertEqual(master.parent_fingerprint, b"\x00\x00\x00\x00")
        self.assertEqual(master.child_number, 0)

    def test_rejects_seeds_of_the_wrong_size(self) -> None:
        for length in (0, 15, 65, 128):
            with self.subTest(length=length):
                with self.assertRaises(Bip32Error):
                    master_key_from_seed(bytes(length))

    def test_rejects_non_bytes_seed(self) -> None:
        with self.assertRaises(TypeError):
            master_key_from_seed("not bytes")  # type: ignore[arg-type]


class FingerprintTests(unittest.TestCase):
    def test_fingerprint_is_the_first_four_bytes_of_hash160(self) -> None:
        master = master_key_from_seed(bytes.fromhex(BIP32_VECTORS["vectors"][0]["seed"]))
        self.assertEqual(master.fingerprint, hash160(master.public_key_bytes)[:4])
        self.assertEqual(len(master.fingerprint), 4)

    def test_child_records_its_parents_fingerprint(self) -> None:
        master = master_key_from_seed(bytes.fromhex(BIP32_VECTORS["vectors"][0]["seed"]))
        child, _ = derive_child(master, 0)
        self.assertEqual(child.parent_fingerprint, master.fingerprint)
        self.assertEqual(child.depth, 1)


class DerivationTraceTests(unittest.TestCase):
    def test_hardened_and_unhardened_feed_different_data_to_the_hmac(self) -> None:
        master = master_key_from_seed(bytes.fromhex(BIP32_VECTORS["vectors"][0]["seed"]))

        _, hardened_step = derive_child(master, HARDENED_OFFSET)
        _, normal_step = derive_child(master, 0)

        # Hardened feeds 0x00 followed by the private key.
        self.assertEqual(hardened_step.hmac_data[0], 0x00)
        self.assertEqual(
            hardened_step.hmac_data[1:33], serialise_private_key(master.private_key)
        )
        # Unhardened feeds the compressed public key, which starts 0x02 or 0x03.
        self.assertIn(normal_step.hmac_data[0], (0x02, 0x03))
        self.assertEqual(normal_step.hmac_data[:33], master.public_key_bytes)

        self.assertEqual(len(hardened_step.hmac_data), 37)
        self.assertEqual(len(normal_step.hmac_data), 37)

    def test_trace_halves_reassemble_the_hmac_output(self) -> None:
        master = master_key_from_seed(bytes.fromhex(BIP32_VECTORS["vectors"][0]["seed"]))
        _, step = derive_child(master, 0)
        self.assertEqual(step.left_half + step.right_half, step.hmac_output)
        self.assertEqual(len(step.hmac_output), 64)

    def test_path_walk_records_one_step_per_level(self) -> None:
        master = master_key_from_seed(bytes.fromhex(BIP32_VECTORS["vectors"][0]["seed"]))
        _, steps = derive_path(master, "m/84'/0'/0'/0/0")
        self.assertEqual(len(steps), 5)
        self.assertEqual(
            [step.path_component for step in steps], ["84'", "0'", "0'", "0", "0"]
        )
        self.assertEqual([step.hardened for step in steps], [True, True, True, False, False])


class ExtendedKeyValidationTests(unittest.TestCase):
    def test_rejects_a_wrong_length_chain_code(self) -> None:
        master = master_key_from_seed(bytes(32))
        with self.assertRaises(Bip32Error):
            ExtendedKey(chain_code=b"\x00" * 31, public_point=master.public_point)

    def test_cannot_serialise_a_private_key_that_is_not_there(self) -> None:
        master = master_key_from_seed(bytes(32))
        with self.assertRaises(Bip32Error):
            master.neuter().serialise(MAINNET_BIP32, private=True)


if __name__ == "__main__":
    unittest.main()
