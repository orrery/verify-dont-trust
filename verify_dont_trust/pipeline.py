"""The whole derivation, in one place, with every intermediate value kept.

This module composes the others. It adds no cryptography of its own; its job is
to run the chain

    dice -> entropy -> mnemonic -> seed -> master key -> child key
         -> public key -> witness program -> address

and hold on to everything that happened along the way.

Why it exists
-------------
Two consumers need the same numbers and must never disagree about them:

  * the command-line tool, which you run on your own machine;
  * the website build, which bakes values into static HTML.

Both call ``derive`` and read the same record. The site cannot display a value
this code did not produce, and running the CLI yourself must reproduce any page
byte for byte. If those two ever diverge, the site's central claim is false, so
there is exactly one code path.

Nothing here is secret-aware
----------------------------
``WalletDerivation`` holds private keys and seed bytes in memory and will print
them if asked. That is correct for an offline verification tool and completely
wrong for anything networked. The website build only ever serialises
derivations built from *published test vectors*.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from verify_dont_trust.bip32 import (
    MAINNET_BIP84,
    DerivationStep,
    ExtendedKey,
    Version,
    derive_path,
    master_key_from_seed,
)
from verify_dont_trust.bip39 import (
    Bip39Trace,
    entropy_to_mnemonic_with_trace,
    mnemonic_to_entropy,
    mnemonic_to_seed,
)
from verify_dont_trust.entropy import DiceEntropy, dice_to_entropy
from verify_dont_trust.secp256k1 import PublicKeyTrace, public_key_from_private_with_trace
from verify_dont_trust.segwit import (
    MAINNET_HRP,
    AddressTrace,
    public_key_to_address_with_trace,
)

DEFAULT_PATH = "m/84'/0'/0'/0/0"
DEFAULT_ACCOUNT_PATH = "m/84'/0'/0'"


@dataclass(frozen=True)
class WalletDerivation:
    """Every value between a dice sequence and a receiving address."""

    # Stage 1-2: physical entropy. Absent when starting from a mnemonic.
    dice: DiceEntropy | None

    # Stage 3: entropy to words.
    entropy: bytes
    bip39: Bip39Trace
    mnemonic: str

    # Stage 4: words to seed.
    passphrase: str
    seed: bytes

    # Stage 5-6: the key tree.
    master_key: ExtendedKey
    account_path: str
    account_key: ExtendedKey
    path: str
    child_key: ExtendedKey
    derivation_steps: tuple[DerivationStep, ...]

    # Stage 7-8: the point, and the address.
    public_key_trace: PublicKeyTrace
    address_trace: AddressTrace
    address: str

    version: Version = MAINNET_BIP84
    human_readable_part: str = MAINNET_HRP
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def master_fingerprint(self) -> str:
        return self.master_key.fingerprint_hex

    @property
    def account_xpub(self) -> str:
        return self.account_key.serialise(self.version, private=False)

    @property
    def words(self) -> tuple[str, ...]:
        return self.bip39.words


# ---------------------------------------------------------------------------
# region: derive
# ---------------------------------------------------------------------------


def derive_from_mnemonic(
    mnemonic: str,
    passphrase: str = "",
    path: str = DEFAULT_PATH,
    account_path: str = DEFAULT_ACCOUNT_PATH,
    version: Version = MAINNET_BIP84,
    hrp: str = MAINNET_HRP,
    dice: DiceEntropy | None = None,
) -> WalletDerivation:
    """Run the chain from an existing mnemonic.

    The mnemonic's checksum is verified first. ``mnemonic_to_seed`` would
    happily accept malformed words, so the check has to be explicit.
    """
    entropy = mnemonic_to_entropy(mnemonic)
    _, bip39_trace = entropy_to_mnemonic_with_trace(entropy)

    seed = mnemonic_to_seed(mnemonic, passphrase)
    master = master_key_from_seed(seed)
    account, _ = derive_path(master, account_path)
    child, steps = derive_path(master, path)

    assert child.private_key is not None
    _, public_key_trace = public_key_from_private_with_trace(child.private_key)
    address, address_trace = public_key_to_address_with_trace(
        child.public_key_bytes, hrp
    )

    warnings: list[str] = []
    if dice is not None and not dice.meets_target:
        warnings.append(
            f"the dice sequence provides about {dice.entropy_bits:.1f} bits, "
            f"short of the {dice.target_bits}-bit target"
        )
    if passphrase:
        warnings.append(
            "a passphrase is in use; without it these words open a different wallet"
        )

    return WalletDerivation(
        dice=dice,
        entropy=entropy,
        bip39=bip39_trace,
        mnemonic=mnemonic,
        passphrase=passphrase,
        seed=seed,
        master_key=master,
        account_path=account_path,
        account_key=account,
        path=path,
        child_key=child,
        derivation_steps=steps,
        public_key_trace=public_key_trace,
        address_trace=address_trace,
        address=address,
        version=version,
        human_readable_part=hrp,
        warnings=tuple(warnings),
    )


def derive_from_dice(
    rolls: str,
    passphrase: str = "",
    path: str = DEFAULT_PATH,
    target_bits: int = 256,
    allow_short_sequence: bool = False,
    **kwargs: Any,
) -> WalletDerivation:
    """Run the chain from a physical dice sequence."""
    dice = dice_to_entropy(
        rolls, target_bits=target_bits, allow_short_sequence=allow_short_sequence
    )
    mnemonic, _ = entropy_to_mnemonic_with_trace(dice.entropy_bytes)
    return derive_from_mnemonic(mnemonic, passphrase, path, dice=dice, **kwargs)


# endregion


# ---------------------------------------------------------------------------
# region: serialisation
# ---------------------------------------------------------------------------


def to_dictionary(derivation: WalletDerivation, include_secrets: bool = True) -> dict[str, Any]:
    """A JSON-serialisable record of a derivation.

    Set ``include_secrets`` to ``False`` to omit the dice rolls, entropy,
    mnemonic, seed and every private key, keeping only public values. The
    website build uses the full form, but only ever on published test
    vectors, never on anything real.
    """
    bip39 = derivation.bip39
    address = derivation.address_trace

    public_only: dict[str, Any] = {
        "path": derivation.path,
        "account_path": derivation.account_path,
        "master_fingerprint": derivation.master_fingerprint,
        "account_xpub": derivation.account_xpub,
        "public_key": derivation.child_key.public_key_bytes.hex(),
        "public_key_x": f"{derivation.public_key_trace.public_key.x:064x}",
        "public_key_y": f"{derivation.public_key_trace.public_key.y:064x}",
        "public_key_y_is_even": derivation.public_key_trace.y_is_even,
        "sha256_of_public_key": address.sha256_digest.hex(),
        "witness_program": address.witness_program_hex,
        "witness_version": address.witness_version,
        "five_bit_groups": list(address.five_bit_groups),
        "script_pubkey": address.script_pubkey_hex,
        "human_readable_part": derivation.human_readable_part,
        "address": derivation.address,
        "warnings": list(derivation.warnings),
        "derivation_steps": [
            {
                "component": step.path_component,
                "index": step.index,
                "hardened": step.hardened,
                "parent_fingerprint": step.parent_fingerprint.hex(),
                "parent_chain_code": step.parent_chain_code.hex(),
                "parent_public_key": step.parent_public_key.hex(),
                "hmac_data": step.hmac_data.hex(),
                "hmac_output": step.hmac_output.hex(),
                "left_half": step.left_half.hex(),
                "right_half": step.right_half.hex(),
                "child_chain_code": step.child_chain_code.hex(),
                "child_public_key": step.child_public_key.hex(),
            }
            for step in derivation.derivation_steps
        ],
    }

    if not include_secrets:
        return public_only

    secrets: dict[str, Any] = {
        "entropy": derivation.entropy.hex(),
        "entropy_bits": bip39.entropy_bits,
        "entropy_bit_string": bip39.entropy_bit_string,
        "entropy_digest": bip39.entropy_digest_hex,
        "checksum_bit_count": bip39.checksum_bit_count,
        "checksum_bit_string": bip39.checksum_bit_string,
        "combined_bit_string": bip39.combined_bit_string,
        "groups": list(bip39.groups),
        "indexes": list(bip39.indexes),
        "words": list(bip39.words),
        "mnemonic": derivation.mnemonic,
        "passphrase_used": bool(derivation.passphrase),
        "seed": derivation.seed.hex(),
        "master_chain_code": derivation.master_key.chain_code.hex(),
        "child_private_key": derivation.public_key_trace.private_key_hex,
    }

    if derivation.dice is not None:
        secrets["dice"] = {
            "rolls": derivation.dice.rolls,
            "roll_count": derivation.dice.roll_count,
            "ascii_bytes": derivation.dice.ascii_bytes_hex,
            "possible_outcomes_bits": derivation.dice.entropy_bits,
            "target_bits": derivation.dice.target_bits,
            "meets_target": derivation.dice.meets_target,
        }

    for step, serialised in zip(
        derivation.derivation_steps, public_only["derivation_steps"], strict=True
    ):
        if step.child_private_key is not None:
            serialised["child_private_key"] = f"{step.child_private_key:064x}"

    return {**secrets, **public_only}


# endregion
