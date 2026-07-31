"""Native SegWit addresses: witness programs and the scripts they stand for.

Specifications:
  * BIP141, which defines witness programs.
  * BIP173 and BIP350, which define the address encoding.
  * BIP84, which fixes the derivation path for P2WPKH wallets.

What an address actually is
---------------------------
An address is not an account and it is not a key. It is a compact way of
writing down a **script**, the conditions under which some bitcoin may be
spent. A native SegWit address encodes exactly two things: a witness version
number, and a witness program.

For a single-signature wallet (P2WPKH) the program is the HASH160 of your
compressed public key:

    compressed public key   33 bytes
      -> SHA-256            32 bytes
      -> RIPEMD-160         20 bytes    <- the witness program
      -> Bech32 with hrp "bc" and witness version 0
      -> bc1q...

and the script it represents is two bytes of prefix followed by that program:

    OP_0 <20-byte-public-key-hash>
    00   14  <20 bytes>

``OP_0`` here is the witness version, not a pushed zero. ``0x14`` is simply 20,
the length of what follows.

Note what an address does not contain: your public key. Only its hash. The
public key is not revealed until you spend, which is why address reuse costs
you privacy and a little security.

Why the ``q``
-------------
Every P2WPKH address starts ``bc1q``. The ``bc`` is the network, ``1`` is the
separator, and ``q`` is the Bech32 character for the value 0, the witness
version. All version-0 addresses start ``bc1q``; Taproot is version 1, whose
character is ``p``, which is why those addresses start ``bc1p``.

The two version-0 lengths
-------------------------
A version-0 program is either 20 bytes (P2WPKH, a single key) or 32 bytes
(P2WSH, the hash of a script, which is what multisig uses). Nothing else is
valid at version 0. That fixed-length rule is also what made the original
Bech32 checksum flaw harmless here.
"""

from __future__ import annotations

from dataclasses import dataclass

from verify_dont_trust import bech32
from verify_dont_trust.bech32 import Bech32Error, Encoding, convert_bits
from verify_dont_trust.hashes import hash160
from verify_dont_trust.secp256k1 import Point, encode_compressed

MAINNET_HRP = "bc"
TESTNET_HRP = "tb"
REGTEST_HRP = "bcrt"

WITNESS_VERSION_0 = 0
MAXIMUM_WITNESS_VERSION = 16
MINIMUM_PROGRAM_BYTES = 2
MAXIMUM_PROGRAM_BYTES = 40
P2WPKH_PROGRAM_BYTES = 20
P2WSH_PROGRAM_BYTES = 32

# Script opcodes. OP_0 pushes an empty array; in a witness program its position
# means "witness version 0" rather than a pushed value.
OP_0 = 0x00
OP_1 = 0x51


class SegwitError(ValueError):
    """The address, witness version or witness program was not valid."""


# ---------------------------------------------------------------------------
# region: witness-program
# ---------------------------------------------------------------------------


def public_key_to_witness_program(public_key: bytes) -> bytes:
    """HASH160 of a compressed public key. The P2WPKH witness program.

    Only the compressed form belongs here. The uncompressed encoding of the
    same key hashes to something completely different, giving a valid address
    that your wallet will never watch. BIP143 forbids uncompressed keys in
    version-0 witness programs for exactly this reason.
    """
    if not isinstance(public_key, (bytes, bytearray)):
        raise TypeError("public key must be bytes")
    if len(public_key) != 33 or public_key[0] not in (0x02, 0x03):
        raise SegwitError(
            "P2WPKH requires a 33-byte compressed public key starting 0x02 or 0x03"
        )
    return hash160(bytes(public_key))


def point_to_witness_program(point: Point) -> bytes:
    """As above, starting from a curve point."""
    return public_key_to_witness_program(encode_compressed(point))


def witness_script_pubkey(witness_version: int, witness_program: bytes) -> bytes:
    """The scriptPubKey a witness program stands for.

    Version 0 is written as ``OP_0``; versions 1 to 16 use ``OP_1`` through
    ``OP_16``, which are the single bytes 0x51 to 0x60. Then a length byte, then
    the program.
    """
    validate_witness(witness_version, witness_program)
    version_opcode = (
        OP_0 if witness_version == 0 else OP_1 + witness_version - 1
    )
    return bytes([version_opcode, len(witness_program)]) + witness_program


def validate_witness(witness_version: int, witness_program: bytes) -> None:
    """Check a version and program against the consensus rules, or raise."""
    if not 0 <= witness_version <= MAXIMUM_WITNESS_VERSION:
        raise SegwitError(f"witness version {witness_version} is not in 0..16")

    length = len(witness_program)
    if not MINIMUM_PROGRAM_BYTES <= length <= MAXIMUM_PROGRAM_BYTES:
        raise SegwitError(
            f"witness program is {length} bytes; it must be "
            f"{MINIMUM_PROGRAM_BYTES} to {MAXIMUM_PROGRAM_BYTES}"
        )

    if witness_version == WITNESS_VERSION_0 and length not in (
        P2WPKH_PROGRAM_BYTES,
        P2WSH_PROGRAM_BYTES,
    ):
        raise SegwitError(
            f"witness version 0 programs must be {P2WPKH_PROGRAM_BYTES} bytes "
            f"(P2WPKH) or {P2WSH_PROGRAM_BYTES} bytes (P2WSH), not {length}"
        )


def encoding_for_version(witness_version: int) -> Encoding:
    """Version 0 uses Bech32; versions 1 and above use Bech32m (BIP350)."""
    return Encoding.BECH32 if witness_version == WITNESS_VERSION_0 else Encoding.BECH32M


# endregion


# ---------------------------------------------------------------------------
# region: address
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DecodedAddress:
    """A parsed native SegWit address."""

    human_readable_part: str
    witness_version: int
    witness_program: bytes
    encoding: Encoding

    @property
    def script_pubkey(self) -> bytes:
        return witness_script_pubkey(self.witness_version, self.witness_program)

    @property
    def script_pubkey_hex(self) -> str:
        return self.script_pubkey.hex()

    @property
    def script_type(self) -> str:
        if self.witness_version == 0:
            return "P2WPKH" if len(self.witness_program) == 20 else "P2WSH"
        if self.witness_version == 1 and len(self.witness_program) == 32:
            return "P2TR"
        return f"witness v{self.witness_version}"


def encode_address(
    witness_version: int, witness_program: bytes, hrp: str = MAINNET_HRP
) -> str:
    """Encode a witness program as a native SegWit address."""
    validate_witness(witness_version, witness_program)

    converted = convert_bits(list(witness_program), 8, 5, pad=True)
    if converted is None:  # pragma: no cover - unreachable for byte input
        raise SegwitError("could not regroup the witness program into 5-bit values")

    return bech32.encode(
        hrp, [witness_version] + converted, encoding_for_version(witness_version)
    )


def decode_address(address: str, hrp: str = MAINNET_HRP) -> DecodedAddress:
    """Parse a native SegWit address, refusing everything the BIPs refuse."""
    try:
        decoded = bech32.decode(address)
    except Bech32Error as error:
        raise SegwitError(str(error)) from error

    if decoded.human_readable_part != hrp:
        raise SegwitError(
            f"address is for network {decoded.human_readable_part!r}, expected {hrp!r}"
        )

    if not decoded.data:
        raise SegwitError("address has no witness version")

    witness_version = decoded.data[0]
    if witness_version > MAXIMUM_WITNESS_VERSION:
        raise SegwitError(f"witness version {witness_version} is not in 0..16")

    program = convert_bits(list(decoded.data[1:]), 5, 8, pad=False)
    if program is None:
        raise SegwitError(
            "witness program is not a whole number of bytes, or its padding is "
            "non-zero"
        )

    witness_program = bytes(program)
    validate_witness(witness_version, witness_program)

    expected = encoding_for_version(witness_version)
    if decoded.encoding is not expected:
        raise SegwitError(
            f"witness version {witness_version} requires {expected.name}, "
            f"but this address uses {decoded.encoding.name}"
        )

    return DecodedAddress(
        human_readable_part=decoded.human_readable_part,
        witness_version=witness_version,
        witness_program=witness_program,
        encoding=decoded.encoding,
    )


# endregion


# ---------------------------------------------------------------------------
# Intermediate values. The site renders these; it never computes them.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AddressTrace:
    """The whole path from a public key to a bc1q address."""

    public_key: bytes
    sha256_digest: bytes
    witness_program: bytes
    witness_version: int
    five_bit_groups: tuple[int, ...]
    human_readable_part: str
    address: str
    script_pubkey: bytes

    @property
    def public_key_hex(self) -> str:
        return self.public_key.hex()

    @property
    def witness_program_hex(self) -> str:
        return self.witness_program.hex()

    @property
    def script_pubkey_hex(self) -> str:
        return self.script_pubkey.hex()


def public_key_to_address_with_trace(
    public_key: bytes, hrp: str = MAINNET_HRP
) -> tuple[str, AddressTrace]:
    """Derive a P2WPKH address, recording every intermediate value."""
    from verify_dont_trust.sha256 import sha256

    sha_digest = sha256(bytes(public_key))
    witness_program = public_key_to_witness_program(public_key)
    converted = convert_bits(list(witness_program), 8, 5, pad=True)
    assert converted is not None

    address = encode_address(WITNESS_VERSION_0, witness_program, hrp)

    trace = AddressTrace(
        public_key=bytes(public_key),
        sha256_digest=sha_digest,
        witness_program=witness_program,
        witness_version=WITNESS_VERSION_0,
        five_bit_groups=tuple(converted),
        human_readable_part=hrp,
        address=address,
        script_pubkey=witness_script_pubkey(WITNESS_VERSION_0, witness_program),
    )
    return address, trace


def public_key_to_address(public_key: bytes, hrp: str = MAINNET_HRP) -> str:
    """Derive a P2WPKH address from a compressed public key."""
    return encode_address(
        WITNESS_VERSION_0, public_key_to_witness_program(public_key), hrp
    )
