"""The offline verification tool.

    python -m verify_dont_trust selftest
    python -m verify_dont_trust derive --vector bip84
    python -m verify_dont_trust derive --dice 4162... --show-intermediates
    python -m verify_dont_trust wordlist

This is the only part of the project that ever touches a real secret, and it
should only ever run on a machine that is offline. It makes no network
requests, reads no configuration, and writes nothing unless you pass
``--trace``.

Refusing to be clever
---------------------
There is no interactive prompt, no clipboard integration, no QR code, no
"paste your seed here". Every input is an explicit argument, so nothing is
captured by accident and nothing lands in a file you did not name.

Your shell history is a real risk that this tool cannot fix. Passing a real
dice sequence or mnemonic as a command-line argument records it in
``~/.bash_history`` or ``~/.zsh_history``, and on many systems the arguments
are also visible to other users via ``ps``. Use ``--dice-file`` on an
air-gapped machine you are going to wipe, or accept the exposure knowingly.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from verify_dont_trust import vectors
from verify_dont_trust.bech32 import Encoding
from verify_dont_trust.bip32 import MAINNET_BIP84, derive_path, master_key_from_seed
from verify_dont_trust.bip39 import (
    WordlistMissingError,
    entropy_to_mnemonic,
    mnemonic_to_entropy,
    mnemonic_to_seed,
    verify_wordlist,
)
from verify_dont_trust.hmac import hmac_sha512
from verify_dont_trust.pipeline import (
    DEFAULT_PATH,
    WalletDerivation,
    derive_from_dice,
    derive_from_mnemonic,
    to_dictionary,
)
from verify_dont_trust.ripemd160 import (
    derive_left_line_constants,
    derive_right_line_constants,
    ripemd160_hex,
)
from verify_dont_trust.segwit import decode_address, public_key_to_address
from verify_dont_trust.sha256 import (
    ROUND_CONSTANTS as SHA256_ROUND_CONSTANTS,
)
from verify_dont_trust.sha256 import (
    INITIAL_HASH_VALUES as SHA256_INITIAL_HASH_VALUES,
)
from verify_dont_trust.sha256 import sha256_hex
from verify_dont_trust.sha512 import (
    ROUND_CONSTANTS as SHA512_ROUND_CONSTANTS,
)
from verify_dont_trust.sha512 import (
    INITIAL_HASH_VALUES as SHA512_INITIAL_HASH_VALUES,
)
from verify_dont_trust.sha512 import sha512_hex

VERSION = "0.1.0"

SECRET_WARNING = """\
This tool handles real secrets. Before using it with real dice or a real
mnemonic, disconnect the machine from every network. Command-line arguments
are recorded in your shell history and may be visible to other users.
"""


# ---------------------------------------------------------------------------
# region: reporting
# ---------------------------------------------------------------------------


class Report:
    """Accumulates pass/fail lines and remembers whether anything failed."""

    def __init__(self, stream: Any = None) -> None:
        # Resolved here, not as a default argument: defaults are evaluated once
        # at import and would capture the original sys.stdout, making
        # contextlib.redirect_stdout silently ineffective.
        self.stream = sys.stdout if stream is None else stream
        self.failures = 0
        self.checks = 0

    def check(self, passed: bool, description: str, detail: str = "") -> bool:
        self.checks += 1
        if not passed:
            self.failures += 1
        mark = "ok  " if passed else "FAIL"
        line = f"  [{mark}] {description}"
        if detail:
            line += f"  {detail}"
        print(line, file=self.stream)
        return passed

    def heading(self, text: str) -> None:
        print(f"\n{text}", file=self.stream)
        print("-" * len(text), file=self.stream)

    def note(self, text: str) -> None:
        print(f"         {text}", file=self.stream)


# endregion


# ---------------------------------------------------------------------------
# region: selftest
# ---------------------------------------------------------------------------


def run_selftest(stream: Any = None) -> int:
    """Check every stage against published vectors. Returns an exit code."""
    stream = sys.stdout if stream is None else stream
    report = Report(stream)
    hash_vectors = vectors.load("hashes")
    constants = hash_vectors["derived_constants"]

    print(f"verify_dont_trust {VERSION} selftest", file=stream)
    print("Every value below is checked against a published specification.", file=stream)

    report.heading("Constants, derived from prime roots rather than pasted")
    report.check(
        f"{SHA256_INITIAL_HASH_VALUES[0]:08x}" == constants["sha256_initial_hash_values_first"],
        "SHA-256 initial value 0 = fractional sqrt(2)",
        f"{SHA256_INITIAL_HASH_VALUES[0]:08x}",
    )
    report.check(
        f"{SHA256_ROUND_CONSTANTS[0]:08x}" == constants["sha256_round_constants_first"],
        "SHA-256 round constant 0 = fractional cbrt(2)",
        f"{SHA256_ROUND_CONSTANTS[0]:08x}",
    )
    report.check(
        f"{SHA512_INITIAL_HASH_VALUES[0]:016x}"
        == constants["sha512_initial_hash_values_first"],
        "SHA-512 initial value 0 = fractional sqrt(2), 64 bits",
        f"{SHA512_INITIAL_HASH_VALUES[0]:016x}",
    )
    report.check(
        f"{SHA512_ROUND_CONSTANTS[0]:016x}" == constants["sha512_round_constants_first"],
        "SHA-512 round constant 0 = fractional cbrt(2), 64 bits",
        f"{SHA512_ROUND_CONSTANTS[0]:016x}",
    )
    report.check(
        all(
            SHA512_ROUND_CONSTANTS[index] >> 32 == value
            for index, value in enumerate(SHA256_ROUND_CONSTANTS)
        ),
        "SHA-256 constants are the top halves of the SHA-512 constants",
        "64 of 80 cross-checked",
    )
    report.check(
        f"{derive_left_line_constants()[1]:08x}" == constants["ripemd160_left_constant_second"],
        "RIPEMD-160 left constant 1 = sqrt(2) * 2**30",
    )
    report.check(
        f"{derive_right_line_constants()[0]:08x}" == constants["ripemd160_right_constant_first"],
        "RIPEMD-160 right constant 0 = cbrt(2) * 2**30",
    )

    report.heading("Hash functions, against published digests")
    for entry in hash_vectors["sha256"]:
        message = entry["message_utf8"].encode("utf-8")
        report.check(
            sha256_hex(message) == entry["digest"],
            f"SHA-256 of {entry['message_utf8'][:28]!r}",
        )
    for entry in hash_vectors["sha512"]:
        message = entry["message_utf8"].encode("utf-8")
        report.check(
            sha512_hex(message) == entry["digest"],
            f"SHA-512 of {entry['message_utf8'][:28]!r}",
        )
    for entry in hash_vectors["ripemd160"]:
        message = entry["message_utf8"].encode("utf-8")
        report.check(
            ripemd160_hex(message) == entry["digest"],
            f"RIPEMD-160 of {entry['message_utf8'][:28]!r}",
        )
    for entry in hash_vectors["hmac_sha512"]:
        key = (
            bytes.fromhex(entry["key_hex"])
            if "key_hex" in entry
            else entry["key_utf8"].encode("utf-8")
        )
        data = entry["data_utf8"].encode("utf-8")
        report.check(
            hmac_sha512(key, data).hex() == entry["mac"],
            f"HMAC-SHA-512 of {entry['data_utf8'][:28]!r}",
        )

    report.heading("BIP39 word list")
    verification = verify_wordlist()
    report.check(verification.word_count == 2048, "2048 words")
    report.check(verification.is_sorted, "in specification order")
    report.check(verification.all_unique, "no duplicates")
    report.check(verification.prefixes_unique, "first four letters identify each word")
    report.check(
        verification.digest_matches,
        "file SHA-256 matches the published digest",
        verification.file_sha256[:16] + "...",
    )
    report.note("This digest is only as trustworthy as the SHA-256 above.")

    report.heading("BIP39, entropy to words and back")
    bip39_vectors = vectors.load("bip39_english")
    for entry in bip39_vectors["vectors"]:
        entropy = bytes.fromhex(entry["entropy"])
        report.check(
            entropy_to_mnemonic(entropy) == entry["mnemonic"]
            and mnemonic_to_entropy(entry["mnemonic"]) == entropy,
            f"vector {entry['id']}",
            f"{len(entry['mnemonic'].split())} words",
        )

    report.heading("BIP32, official test vectors")
    bip32_vectors = vectors.load("bip32")
    for entry in bip32_vectors["vectors"]:
        master = master_key_from_seed(bytes.fromhex(entry["seed"]))
        chains_ok = True
        for chain in entry["chains"]:
            derived, _ = derive_path(master, chain["path"])
            if (
                derived.serialise(private=True) != chain["xprv"]
                or derived.serialise(private=False) != chain["xpub"]
            ):
                chains_ok = False
        report.check(chains_ok, f"vector {entry['id']}", f"{len(entry['chains'])} chains")

    refused = sum(
        1
        for entry in bip32_vectors["invalid_extended_keys"]
        if _is_refused(entry["extended_key"])
    )
    report.check(
        refused == len(bip32_vectors["invalid_extended_keys"]),
        "invalid extended keys refused",
        f"{refused}/{len(bip32_vectors['invalid_extended_keys'])}",
    )

    report.heading("BIP84, mnemonic to bc1q address")
    bip84 = vectors.load("bip84")
    seed = mnemonic_to_seed(bip84["mnemonic"], bip84["passphrase"])
    master = master_key_from_seed(seed)
    report.check(
        master.serialise(MAINNET_BIP84, private=False) == bip84["rootpub"],
        "root zpub",
    )
    account, _ = derive_path(master, bip84["account0_path"])
    report.check(
        account.serialise(MAINNET_BIP84, private=False) == bip84["account0_xpub"],
        "account 0 zpub",
    )
    for entry in bip84["derivations"]:
        derived, _ = derive_path(master, entry["path"])
        report.check(
            derived.public_key_bytes.hex() == entry["pubkey"]
            and public_key_to_address(derived.public_key_bytes) == entry["address"],
            entry["path"],
            entry["address"],
        )

    report.heading("Bech32 and Bech32m")
    bech32_vectors = vectors.load("bech32")
    valid = sum(1 for text in bech32_vectors["valid_bech32"] if _decodes(text, Encoding.BECH32))
    report.check(
        valid == len(bech32_vectors["valid_bech32"]),
        "published valid Bech32 strings",
        f"{valid}/{len(bech32_vectors['valid_bech32'])}",
    )
    valid_m = sum(
        1 for text in bech32_vectors["valid_bech32m"] if _decodes(text, Encoding.BECH32M)
    )
    report.check(
        valid_m == len(bech32_vectors["valid_bech32m"]),
        "published valid Bech32m strings",
        f"{valid_m}/{len(bech32_vectors['valid_bech32m'])}",
    )
    addresses_ok = sum(
        1
        for entry in bech32_vectors["bip350_address_vectors"]
        if _address_matches(entry["address"], entry["script_pubkey"])
    )
    report.check(
        addresses_ok == len(bech32_vectors["bip350_address_vectors"]),
        "BIP350 address vectors",
        f"{addresses_ok}/{len(bech32_vectors['bip350_address_vectors'])}",
    )

    print(file=stream)
    if report.failures:
        print(
            f"FAILED: {report.failures} of {report.checks} checks did not pass.",
            file=stream,
        )
        print("Do not use this build. Something is wrong.", file=stream)
        return 1

    print(f"All {report.checks} checks passed.", file=stream)
    print(
        "\nThis proves the calculations agree with their specifications.\n"
        "It does not prove your entropy is good, your machine is clean, or\n"
        "your backup is safe. Those are separate problems.",
        file=stream,
    )
    return 0


def _is_refused(extended_key: str) -> bool:
    from verify_dont_trust.base58 import Base58Error
    from verify_dont_trust.bip32 import Bip32Error, deserialise

    try:
        deserialise(extended_key)
    except (Bip32Error, Base58Error):
        return True
    return False


def _decodes(text: str, expected: Encoding) -> bool:
    from verify_dont_trust.bech32 import Bech32Error, decode

    try:
        return decode(text).encoding is expected
    except Bech32Error:
        return False


def _address_matches(address: str, script_pubkey: str) -> bool:
    from verify_dont_trust.segwit import SegwitError

    hrp = address.lower().rsplit("1", 1)[0]
    try:
        return decode_address(address, hrp).script_pubkey_hex == script_pubkey
    except SegwitError:
        return False


# endregion


# ---------------------------------------------------------------------------
# region: derive-output
# ---------------------------------------------------------------------------


def print_derivation(
    derivation: WalletDerivation, show_intermediates: bool, stream: Any = None
) -> None:
    """Human-readable output for a derivation."""
    stream = sys.stdout if stream is None else stream
    write = lambda text="": print(text, file=stream)  # noqa: E731

    if derivation.dice is not None:
        write("STAGE 1  Physical entropy")
        write(f"  rolls            {derivation.dice.roll_count}")
        write(f"  entropy provided {derivation.dice.entropy_bits:.1f} bits")
        write(f"  target           {derivation.dice.target_bits} bits")
        write(f"  meets target     {'yes' if derivation.dice.meets_target else 'NO'}")
        if show_intermediates:
            write(f"  rolls            {derivation.dice.rolls}")
            write(f"  ascii bytes      {derivation.dice.ascii_bytes_hex}")
        write()

    write("STAGE 2  Entropy")
    write(f"  entropy          {derivation.entropy.hex()}")
    if show_intermediates:
        write(f"  as bits          {derivation.bip39.entropy_bit_string[:88]}")
        write(f"                   {derivation.bip39.entropy_bit_string[88:176]}")
        write(f"                   {derivation.bip39.entropy_bit_string[176:]}")
        write(f"  SHA256(entropy)  {derivation.bip39.entropy_digest_hex}")
        write(f"  checksum bits    {derivation.bip39.checksum_bit_string}")
    write()

    write("STAGE 3  BIP39 mnemonic")
    for row in range(0, len(derivation.words), 4):
        numbered = "  ".join(
            f"{index + 1:2d}. {word:<9}"
            for index, word in enumerate(derivation.words[row : row + 4], start=row)
        )
        write(f"  {numbered}")
    if show_intermediates:
        write()
        write("  group        bits         index  word")
        for index, (group, word_index, word) in enumerate(
            zip(derivation.bip39.groups, derivation.bip39.indexes, derivation.words, strict=True)
        ):
            write(f"  {index + 1:2d}           {group}  {word_index:4d}   {word}")
    write()

    write("STAGE 4  BIP39 seed")
    write(f"  passphrase used  {'yes' if derivation.passphrase else 'no'}")
    write(f"  seed             {derivation.seed.hex()[:64]}")
    write(f"                   {derivation.seed.hex()[64:]}")
    write()

    write("STAGE 5  BIP32 master key")
    write(f"  fingerprint      {derivation.master_fingerprint}")
    if show_intermediates:
        write(f"  chain code       {derivation.master_key.chain_code.hex()}")
    write()

    write("STAGE 6  Derivation")
    write(f"  account path     {derivation.account_path}")
    write(f"  account xpub     {derivation.account_xpub}")
    write(f"  key path         {derivation.path}")
    if show_intermediates:
        for step in derivation.derivation_steps:
            write(f"    {step.path_component:<6} hardened={str(step.hardened):<5}")
            write(f"      hmac key   {step.hmac_key.hex()}")
            write(f"      hmac data  {step.hmac_data.hex()}")
            write(f"      left half  {step.left_half.hex()}")
            write(f"      right half {step.right_half.hex()}")
    write()

    write("STAGE 7  secp256k1 public key")
    point = derivation.public_key_trace.public_key
    write(f"  compressed       {derivation.child_key.public_key_bytes.hex()}")
    if show_intermediates:
        write(f"  x                {point.x:064x}")
        write(f"  y                {point.y:064x}")
        write(
            f"  y parity         {'even -> prefix 02' if derivation.public_key_trace.y_is_even else 'odd -> prefix 03'}"
        )
    write()

    write("STAGE 8  Native SegWit address")
    address = derivation.address_trace
    if show_intermediates:
        write(f"  SHA256(pubkey)   {address.sha256_digest.hex()}")
    write(f"  HASH160          {address.witness_program_hex}")
    write(f"  scriptPubKey     {address.script_pubkey_hex}")
    write(f"  witness version  {address.witness_version}")
    write()
    write(f"  ADDRESS          {derivation.address}")
    write()

    for warning in derivation.warnings:
        write(f"  WARNING: {warning}")
    if derivation.warnings:
        write()


# endregion


# ---------------------------------------------------------------------------
# region: argument-parsing
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify_dont_trust",
        description=(
            "Verify a Bitcoin wallet derivation from first principles. "
            "Run this offline."
        ),
        epilog=SECRET_WARNING,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=VERSION)
    subcommands = parser.add_subparsers(dest="command", required=True)

    subcommands.add_parser(
        "selftest", help="check every stage against published test vectors"
    )
    subcommands.add_parser("wordlist", help="verify the BIP39 English word list")
    subcommands.add_parser("vectors", help="list the shipped test vector files")

    derive = subcommands.add_parser(
        "derive", help="run the full chain from dice, a mnemonic, or a test vector"
    )
    source = derive.add_mutually_exclusive_group(required=True)
    source.add_argument("--dice", help="dice rolls as digits 1-6, no separators")
    source.add_argument("--dice-file", type=Path, help="a file containing the rolls")
    source.add_argument("--mnemonic", help="an existing BIP39 mnemonic")
    source.add_argument(
        "--vector",
        choices=("bip84",),
        help="use a published test vector instead of a real secret",
    )
    derive.add_argument("--passphrase", default="", help="BIP39 passphrase")
    derive.add_argument("--path", default=DEFAULT_PATH, help=f"default {DEFAULT_PATH}")
    derive.add_argument(
        "--target-bits", type=int, default=256, help="entropy target, default 256"
    )
    derive.add_argument(
        "--allow-short-sequence",
        action="store_true",
        help="permit fewer rolls than the target needs (demonstrations only)",
    )
    derive.add_argument(
        "--show-intermediates", action="store_true", help="print every intermediate value"
    )
    derive.add_argument("--trace", type=Path, help="write the full trace as JSON")
    derive.add_argument(
        "--public-only",
        action="store_true",
        help="omit secrets from the --trace output",
    )
    return parser


def run_derive(arguments: argparse.Namespace, stream: Any = None) -> int:
    stream = sys.stdout if stream is None else stream
    if arguments.vector:
        bip84 = vectors.load("bip84")
        print(
            "Using the published BIP84 test vector. These words are public and\n"
            "control no funds.\n",
            file=stream,
        )
        derivation = derive_from_mnemonic(
            bip84["mnemonic"], bip84["passphrase"], arguments.path
        )
    elif arguments.mnemonic:
        derivation = derive_from_mnemonic(
            arguments.mnemonic, arguments.passphrase, arguments.path
        )
    else:
        rolls = (
            arguments.dice
            if arguments.dice
            else arguments.dice_file.read_text(encoding="utf-8").strip()
        )
        derivation = derive_from_dice(
            rolls,
            passphrase=arguments.passphrase,
            path=arguments.path,
            target_bits=arguments.target_bits,
            allow_short_sequence=arguments.allow_short_sequence,
        )

    print_derivation(derivation, arguments.show_intermediates, stream)

    if arguments.trace:
        record = to_dictionary(derivation, include_secrets=not arguments.public_only)
        arguments.trace.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        print(f"  trace written to {arguments.trace}", file=stream)
        if not arguments.public_only:
            print("  WARNING: that file contains the seed and private keys.", file=stream)

    return 0


def main(argv: list[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)

    try:
        return _dispatch(arguments)
    except WordlistMissingError as error:
        # Not a crash. The file is meant to be fetched from the BIPs repository
        # rather than shipped, so this is an instruction, and a traceback would
        # bury it.
        print(error, file=sys.stderr)
        return 2


def _dispatch(arguments: argparse.Namespace) -> int:

    if arguments.command == "selftest":
        return run_selftest()

    if arguments.command == "wordlist":
        verification = verify_wordlist()
        print(f"words          {verification.word_count}")
        print(f"first / last   {verification.first_word} / {verification.last_word}")
        print(f"sorted         {verification.is_sorted}")
        print(f"unique         {verification.all_unique}")
        print(f"4-char unique  {verification.prefixes_unique}")
        print(f"sha256         {verification.file_sha256}")
        print(f"expected       {verification.expected_sha256}")
        print(f"MATCH          {verification.digest_matches}")
        return 0 if verification.is_valid else 1

    if arguments.command == "vectors":
        for path in sorted(vectors.VECTORS_DIRECTORY.glob("*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            print(f"{path.stem:16} {data.get('specification', '')}")
        return 0

    if arguments.command == "derive":
        return run_derive(arguments)

    return 1  # pragma: no cover


# endregion
