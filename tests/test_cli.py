"""Tests for the shipped vector files, the pipeline and the command-line tool.

The vector files in ``verify_dont_trust/vectors/`` ship with the offline
package, so ``selftest`` can check the implementation on a machine with no test
suite and no network. That makes them a second transcription of values the test
modules already carry, and a second transcription is a second chance to make a
typo. These tests close that gap by running our own verified implementation
against the shipped files.

Run:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import contextlib
import functools
import io
import json
import tempfile
import unittest
from pathlib import Path

from verify_dont_trust import vectors
from verify_dont_trust.bip39 import load_wordlist

try:
    load_wordlist()
    WORDLIST_PRESENT = True
except Exception:  # noqa: BLE001
    WORDLIST_PRESENT = False

NEEDS_WORDLIST = unittest.skipUnless(
    WORDLIST_PRESENT, "run `make wordlist` to fetch and verify the BIP39 list"
)
from verify_dont_trust.cli import build_parser, main, run_derive, run_selftest
from verify_dont_trust.hmac import hmac_sha512
from verify_dont_trust.pipeline import derive_from_dice, derive_from_mnemonic, to_dictionary
from verify_dont_trust.ripemd160 import ripemd160_hex
from verify_dont_trust.sha256 import sha256_hex
from verify_dont_trust.sha512 import sha512_hex

DEMONSTRATION_ROLLS = (
    "4162553142615342316451264531625143265134162553142615"
    "342316451264531625143265134162553142615342316451264531"
)[:100]


# Each derivation runs PBKDF2 for 2048 iterations, which costs a second or two
# in pure Python. Caching keeps the suite fast enough that people actually run
# it, which for this project is a correctness property rather than a
# convenience.
@functools.lru_cache(maxsize=None)
def cached_dice_derivation(
    rolls: str = DEMONSTRATION_ROLLS, passphrase: str = "", short: bool = False
):
    return derive_from_dice(
        rolls, passphrase=passphrase, allow_short_sequence=short
    )


@functools.lru_cache(maxsize=None)
def cached_selftest_output() -> tuple[int, str]:
    stream = io.StringIO()
    exit_code = run_selftest(stream)
    return exit_code, stream.getvalue()


class ShippedVectorTests(unittest.TestCase):
    def test_every_vector_file_records_its_provenance(self) -> None:
        for path in vectors.VECTORS_DIRECTORY.glob("*.json"):
            data = json.loads(path.read_text(encoding="utf-8"))
            with self.subTest(file=path.name):
                self.assertIn("specification", data)
                has_source = (
                    "source_url" in data
                    or "sources" in data
                    or "source" in data
                    or "source_bip173" in data
                )
                self.assertTrue(has_source, f"{path.name} names no source")

    def test_shipped_hash_vectors_are_correct(self) -> None:
        hashes = vectors.load("hashes")
        for entry in hashes["sha256"]:
            self.assertEqual(sha256_hex(entry["message_utf8"].encode()), entry["digest"])
        for entry in hashes["sha512"]:
            self.assertEqual(sha512_hex(entry["message_utf8"].encode()), entry["digest"])
        for entry in hashes["ripemd160"]:
            self.assertEqual(ripemd160_hex(entry["message_utf8"].encode()), entry["digest"])
        for entry in hashes["hmac_sha512"]:
            key = (
                bytes.fromhex(entry["key_hex"])
                if "key_hex" in entry
                else entry["key_utf8"].encode()
            )
            self.assertEqual(
                hmac_sha512(key, entry["data_utf8"].encode()).hex(), entry["mac"]
            )

    def test_unknown_vector_file_raises_helpfully(self) -> None:
        with self.assertRaises(FileNotFoundError) as raised:
            vectors.load("no_such_file")
        self.assertIn("available:", str(raised.exception))


@NEEDS_WORDLIST
class PipelineTests(unittest.TestCase):
    def test_dice_and_mnemonic_routes_agree(self) -> None:
        from_dice = cached_dice_derivation()
        from_mnemonic = derive_from_mnemonic(from_dice.mnemonic)
        self.assertEqual(from_dice.address, from_mnemonic.address)
        self.assertEqual(from_dice.seed, from_mnemonic.seed)
        self.assertIsNotNone(from_dice.dice)
        self.assertIsNone(from_mnemonic.dice)

    def test_bip84_vector_through_the_pipeline(self) -> None:
        bip84 = vectors.load("bip84")
        derivation = derive_from_mnemonic(bip84["mnemonic"], bip84["passphrase"])
        self.assertEqual(derivation.address, bip84["derivations"][0]["address"])
        self.assertEqual(derivation.account_xpub, bip84["account0_xpub"])

    def test_a_passphrase_produces_a_warning_and_a_different_address(self) -> None:
        plain = cached_dice_derivation()
        with_passphrase = cached_dice_derivation(passphrase="x")
        self.assertNotEqual(plain.address, with_passphrase.address)
        self.assertEqual(plain.warnings, ())
        self.assertTrue(any("passphrase" in w for w in with_passphrase.warnings))

    def test_short_sequences_are_flagged(self) -> None:
        derivation = cached_dice_derivation(
            rolls=DEMONSTRATION_ROLLS[:20], short=True
        )
        self.assertTrue(any("short of" in w for w in derivation.warnings))

    def test_public_only_serialisation_omits_every_secret(self) -> None:
        derivation = cached_dice_derivation()
        record = to_dictionary(derivation, include_secrets=False)
        serialised = json.dumps(record)

        for secret in (
            derivation.seed.hex(),
            derivation.entropy.hex(),
            derivation.mnemonic,
            derivation.dice.rolls,
            derivation.public_key_trace.private_key_hex,
        ):
            with self.subTest(secret=secret[:16]):
                self.assertNotIn(secret, serialised)

        for word in derivation.words:
            self.assertNotIn(f'"{word}"', serialised)

        # The public values are still all there.
        self.assertEqual(record["address"], derivation.address)
        self.assertEqual(record["account_xpub"], derivation.account_xpub)

    def test_full_serialisation_round_trips_through_json(self) -> None:
        derivation = cached_dice_derivation()
        record = json.loads(json.dumps(to_dictionary(derivation)))
        self.assertEqual(record["address"], derivation.address)
        self.assertEqual(record["seed"], derivation.seed.hex())
        self.assertEqual(len(record["words"]), 24)
        self.assertEqual(len(record["derivation_steps"]), 5)


@NEEDS_WORDLIST
class SelftestTests(unittest.TestCase):
    def test_selftest_passes_and_says_what_it_does_not_prove(self) -> None:
        exit_code, output = cached_selftest_output()

        self.assertEqual(exit_code, 0)
        self.assertNotIn("[FAIL]", output)
        self.assertIn("checks passed", output)
        self.assertIn("does not prove your entropy is good", output)

    def test_selftest_checks_the_target_address(self) -> None:
        _, output = cached_selftest_output()
        self.assertIn("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", output)


@NEEDS_WORDLIST
class CommandLineTests(unittest.TestCase):
    def parse(self, argv: list[str]):
        return build_parser().parse_args(argv)

    def test_derive_requires_exactly_one_source(self) -> None:
        # argparse writes its usage message to stderr before exiting; swallow
        # it so it does not pollute the test run's output.
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                self.parse(["derive"])
            with self.assertRaises(SystemExit):
                self.parse(["derive", "--dice", "111", "--mnemonic", "abandon"])

    def test_derive_from_a_published_vector(self) -> None:
        stream = io.StringIO()
        arguments = self.parse(["derive", "--vector", "bip84", "--show-intermediates"])
        self.assertEqual(run_derive(arguments, stream), 0)
        output = stream.getvalue()

        self.assertIn("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", output)
        self.assertIn("control no funds", output)
        self.assertIn("STAGE 7", output)

    def test_trace_file_is_written_and_warns_about_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            trace_path = Path(directory) / "trace.json"
            stream = io.StringIO()
            arguments = self.parse(
                ["derive", "--vector", "bip84", "--trace", str(trace_path)]
            )
            run_derive(arguments, stream)

            self.assertTrue(trace_path.is_file())
            record = json.loads(trace_path.read_text())
            self.assertEqual(
                record["address"], "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
            )
            self.assertIn("contains the seed and private keys", stream.getvalue())

    def test_public_only_trace_carries_no_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            trace_path = Path(directory) / "trace.json"
            arguments = self.parse(
                [
                    "derive",
                    "--vector",
                    "bip84",
                    "--trace",
                    str(trace_path),
                    "--public-only",
                ]
            )
            run_derive(arguments, io.StringIO())
            record = json.loads(trace_path.read_text())
            self.assertNotIn("seed", record)
            self.assertNotIn("mnemonic", record)
            self.assertIn("address", record)

    def test_wordlist_command(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as captured:
            self.assertEqual(main(["wordlist"]), 0)
        self.assertIn("MATCH          True", captured.getvalue())

    def test_vectors_command(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as captured:
            self.assertEqual(main(["vectors"]), 0)
        self.assertIn("bip84", captured.getvalue())

    def test_help_carries_the_offline_warning(self) -> None:
        self.assertIn("Run this offline", build_parser().format_help())
        self.assertIn("shell history", build_parser().format_help())


if __name__ == "__main__":
    unittest.main()
