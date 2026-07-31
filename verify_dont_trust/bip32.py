"""BIP32 hierarchical deterministic keys.

Specification: BIP32, "Hierarchical Deterministic Wallets".
https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki

What BIP32 solves
-----------------
Before it, a wallet was a bag of unrelated private keys, and backing up meant
backing up every one of them, again after every new address. BIP32 makes one
seed generate an unlimited tree of keys deterministically, so the seed *is* the
backup, permanently.

The construction
----------------
Every node holds a key and a 32-byte **chain code**, which is extra entropy
that stops the tree from being reconstructible from a key alone. A child is
derived by HMAC-SHA512 over the parent's chain code and the child's index:

    I = HMAC-SHA512(key = parent chain code, data = parent key material || index)

The left 32 bytes are added to the parent private key modulo the group order to
give the child private key; the right 32 bytes become the child chain code.

Because the left half is *added* rather than mixed in irreversibly, the same
derivation works on public keys: adding a scalar to a private key corresponds
to adding that scalar times the generator to the public key. That is what makes
an ``xpub`` useful: a watch-only wallet can generate every receiving address
without ever holding a private key.

Hardened derivation, and why it exists
--------------------------------------
That public-key derivation is also a liability. If someone learns your ``xpub``
*and* any one child private key beneath it, they can subtract and recover the
parent private key, and then every other key in the branch. One leaked child
key plus a public backup file compromises the whole account.

Hardened derivation closes it by feeding the parent *private* key into the HMAC
instead of the public key. There is then no public-key equivalent, so the
attack has nothing to work with, and an xpub at a hardened level cannot derive
children at all.

This is why the standard paths harden the first three levels (purpose, coin
type and account) and leave the last two unhardened, so that an account xpub
can still be exported to a watch-only wallet safely.

    m / 84' / 0' / 0' / 0 / 0
        |     |    |    |   |
        |     |    |    |   address index
        |     |    |    receive (0) or change (1)
        |     |    account number
        |     coin type: 0 is Bitcoin mainnet
        purpose: 84 means native SegWit, BIP84

A derivation path is part of your backup
----------------------------------------
The same seed produces entirely different addresses under different paths. Two
wallets can both be "correct" and show you different balances from identical
words. Write the path down alongside the words.
"""

from __future__ import annotations

from dataclasses import dataclass

from verify_dont_trust import base58
from verify_dont_trust.hashes import hash160
from verify_dont_trust.hmac import hmac_sha512
from verify_dont_trust.secp256k1 import (
    CURVE_ORDER,
    GENERATOR,
    Point,
    Secp256k1Error,
    decode_public_key,
    encode_compressed,
    point_add,
    public_key_from_private,
    scalar_multiply,
)

MASTER_KEY_SALT = b"Bitcoin seed"
HARDENED_OFFSET = 0x80000000
CHAIN_CODE_BYTES = 32
KEY_DATA_BYTES = 33
FINGERPRINT_BYTES = 4
SERIALIZED_BYTES = 78
MINIMUM_SEED_BYTES = 16
MAXIMUM_SEED_BYTES = 64
MAXIMUM_INDEX = 2**32 - 1


class Bip32Error(ValueError):
    """The seed, index, path or extended key was not valid BIP32."""


# ---------------------------------------------------------------------------
# region: versions
# Version bytes decide the human-readable prefix and nothing else. They carry
# no cryptographic weight: the same key can be printed as an xpub or a zpub,
# and both are the same key. Wallets use the prefix as a hint about which
# script type was intended, which is a convention layered on top of BIP32, not
# part of it.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Version:
    """A pair of serialisation version bytes and the prefixes they produce."""

    name: str
    private_version: int
    public_version: int
    private_prefix: str
    public_prefix: str
    intended_script_type: str


MAINNET_BIP32 = Version(
    name="mainnet BIP32",
    private_version=0x0488ADE4,
    public_version=0x0488B21E,
    private_prefix="xprv",
    public_prefix="xpub",
    intended_script_type="unspecified",
)

MAINNET_BIP84 = Version(
    name="mainnet BIP84 native SegWit",
    private_version=0x04B2430C,
    public_version=0x04B24746,
    private_prefix="zprv",
    public_prefix="zpub",
    intended_script_type="P2WPKH",
)

TESTNET_BIP32 = Version(
    name="testnet BIP32",
    private_version=0x04358394,
    public_version=0x043587CF,
    private_prefix="tprv",
    public_prefix="tpub",
    intended_script_type="unspecified",
)

KNOWN_VERSIONS = (MAINNET_BIP32, MAINNET_BIP84, TESTNET_BIP32)

# endregion


# ---------------------------------------------------------------------------
# region: serialisation-helpers
# ---------------------------------------------------------------------------


def serialise_index(index: int) -> bytes:
    """ser32: a child index as four big-endian bytes."""
    if not 0 <= index <= MAXIMUM_INDEX:
        raise Bip32Error(f"child index {index} does not fit in 32 bits")
    return index.to_bytes(4, "big")


def serialise_private_key(private_key: int) -> bytes:
    """ser256: a private key as exactly 32 big-endian bytes.

    The fixed width is the point. A private key that happens to be small has
    leading zero bytes, and an implementation that trims them feeds shorter
    data into the HMAC and derives a different and wrong child. BIP32's
    fourth test vector exists specifically to catch this, and it is a real bug
    that has shipped in real wallets.
    """
    if not 0 <= private_key < 2**256:
        raise Bip32Error("private key does not fit in 32 bytes")
    return private_key.to_bytes(32, "big")


def is_hardened(index: int) -> bool:
    """Whether an index selects hardened derivation."""
    return index >= HARDENED_OFFSET


# endregion


# ---------------------------------------------------------------------------
# region: extended-key
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExtendedKey:
    """A node in the key tree: a key, a chain code, and where it sits."""

    chain_code: bytes
    public_point: Point
    private_key: int | None = None
    depth: int = 0
    parent_fingerprint: bytes = b"\x00\x00\x00\x00"
    child_number: int = 0

    def __post_init__(self) -> None:
        if len(self.chain_code) != CHAIN_CODE_BYTES:
            raise Bip32Error(f"chain code must be {CHAIN_CODE_BYTES} bytes")
        if len(self.parent_fingerprint) != FINGERPRINT_BYTES:
            raise Bip32Error(f"parent fingerprint must be {FINGERPRINT_BYTES} bytes")
        if not 0 <= self.depth <= 255:
            raise Bip32Error("depth must fit in one byte")
        if self.public_point.is_infinity:
            raise Bip32Error("the point at infinity is not a public key")

    @property
    def is_private(self) -> bool:
        return self.private_key is not None

    @property
    def public_key_bytes(self) -> bytes:
        """The compressed public key. 33 bytes."""
        return encode_compressed(self.public_point)

    @property
    def identifier(self) -> bytes:
        """HASH160 of the compressed public key. 20 bytes."""
        return hash160(self.public_key_bytes)

    @property
    def fingerprint(self) -> bytes:
        """The first four bytes of the identifier.

        This is what a hardware wallet shows as its "master fingerprint" when
        derived from the root key. It is a label, not a checksum: four bytes
        collide easily enough that a match is confirmation you are looking at
        the same key, not proof of it.
        """
        return self.identifier[:FINGERPRINT_BYTES]

    @property
    def fingerprint_hex(self) -> str:
        return self.fingerprint.hex()

    def neuter(self) -> ExtendedKey:
        """The same node with the private key removed.

        This is what turns an xprv into an xpub. Everything below it in the
        tree can still be derived, as long as no level is hardened.
        """
        return ExtendedKey(
            chain_code=self.chain_code,
            public_point=self.public_point,
            private_key=None,
            depth=self.depth,
            parent_fingerprint=self.parent_fingerprint,
            child_number=self.child_number,
        )

    def serialise(
        self, version: Version = MAINNET_BIP32, private: bool | None = None
    ) -> str:
        """Base58Check the 78-byte extended key encoding.

        Layout, in order:

            4 bytes   version
            1 byte    depth
            4 bytes   parent fingerprint
            4 bytes   child number
            32 bytes  chain code
            33 bytes  key data
        """
        want_private = self.is_private if private is None else private
        if want_private and not self.is_private:
            raise Bip32Error("cannot serialise a private key from a public-only node")

        if want_private:
            assert self.private_key is not None
            version_bytes = version.private_version
            key_data = b"\x00" + serialise_private_key(self.private_key)
        else:
            version_bytes = version.public_version
            key_data = self.public_key_bytes

        payload = (
            version_bytes.to_bytes(4, "big")
            + bytes([self.depth])
            + self.parent_fingerprint
            + serialise_index(self.child_number)
            + self.chain_code
            + key_data
        )
        assert len(payload) == SERIALIZED_BYTES
        return base58.encode_check(payload)


def deserialise(text: str) -> tuple[ExtendedKey, Version, bool]:
    """Parse an extended key string, refusing every malformed shape BIP32 names.

    Returns the key, the version it declared, and whether it was private.

    The checks below are not defensive padding: BIP32's fifth test vector is a
    list of strings that are well-formed Base58Check but invalid extended keys,
    and each check here corresponds to one of them.
    """
    payload = base58.decode_check(text)
    if len(payload) != SERIALIZED_BYTES:
        raise Bip32Error(
            f"extended key payload is {len(payload)} bytes, expected {SERIALIZED_BYTES}"
        )

    version_bytes = int.from_bytes(payload[:4], "big")
    depth = payload[4]
    parent_fingerprint = payload[5:9]
    child_number = int.from_bytes(payload[9:13], "big")
    chain_code = payload[13:45]
    key_data = payload[45:]

    version = next(
        (
            candidate
            for candidate in KNOWN_VERSIONS
            if version_bytes in (candidate.private_version, candidate.public_version)
        ),
        None,
    )
    if version is None:
        raise Bip32Error(f"unknown extended key version {version_bytes:#010x}")

    declared_private = version_bytes == version.private_version

    if depth == 0:
        if parent_fingerprint != b"\x00\x00\x00\x00":
            raise Bip32Error("depth is zero but the parent fingerprint is not")
        if child_number != 0:
            raise Bip32Error("depth is zero but the child number is not")

    if declared_private:
        if key_data[0] != 0x00:
            raise Bip32Error(
                f"version says private but key data begins {key_data[0]:#04x}, "
                "not 0x00"
            )
        private_key = int.from_bytes(key_data[1:], "big")
        if not 1 <= private_key < CURVE_ORDER:
            raise Bip32Error("private key is not in the range 1..n-1")
        public_point = public_key_from_private(private_key)
    else:
        if key_data[0] not in (0x02, 0x03):
            raise Bip32Error(
                f"version says public but key data begins {key_data[0]:#04x}, "
                "not 0x02 or 0x03"
            )
        try:
            public_point = decode_public_key(key_data)
        except Secp256k1Error as error:
            raise Bip32Error(f"public key is not a valid curve point: {error}") from error
        private_key = None

    key = ExtendedKey(
        chain_code=chain_code,
        public_point=public_point,
        private_key=private_key,
        depth=depth,
        parent_fingerprint=parent_fingerprint,
        child_number=child_number,
    )
    return key, version, declared_private


# endregion


# ---------------------------------------------------------------------------
# region: master-key
# ---------------------------------------------------------------------------


def master_key_from_seed(seed: bytes) -> ExtendedKey:
    """The root of the tree, from a BIP39 seed.

        I = HMAC-SHA512(key = "Bitcoin seed", data = seed)

    The left 32 bytes become the master private key and the right 32 bytes the
    master chain code.

    The literal string "Bitcoin seed" as the HMAC key is domain separation: it
    ensures that the same seed bytes used by some other protocol with a
    different label produce unrelated keys.

    A master key outside 1..n-1 is astronomically unlikely and, per the
    specification, is an error rather than something to reduce into range.
    """
    if not isinstance(seed, (bytes, bytearray)):
        raise TypeError("seed must be bytes")
    seed = bytes(seed)
    if not MINIMUM_SEED_BYTES <= len(seed) <= MAXIMUM_SEED_BYTES:
        raise Bip32Error(
            f"seed must be {MINIMUM_SEED_BYTES} to {MAXIMUM_SEED_BYTES} bytes, "
            f"got {len(seed)}"
        )

    digest = hmac_sha512(MASTER_KEY_SALT, seed)
    master_secret = int.from_bytes(digest[:32], "big")
    chain_code = digest[32:]

    if not 1 <= master_secret < CURVE_ORDER:
        raise Bip32Error("this seed does not produce a valid master key")

    return ExtendedKey(
        chain_code=chain_code,
        public_point=public_key_from_private(master_secret),
        private_key=master_secret,
        depth=0,
        parent_fingerprint=b"\x00\x00\x00\x00",
        child_number=0,
    )


# endregion


# ---------------------------------------------------------------------------
# Intermediate values. The site renders these; it never computes them.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DerivationStep:
    """One level of a derivation path, with every value the HMAC saw."""

    index: int
    hardened: bool
    path_component: str
    parent_fingerprint: bytes
    parent_chain_code: bytes
    parent_public_key: bytes
    hmac_key: bytes
    hmac_data: bytes
    hmac_output: bytes
    left_half: bytes
    right_half: bytes
    child_private_key: int | None
    child_chain_code: bytes
    child_public_key: bytes

    @property
    def hmac_data_hex(self) -> str:
        return self.hmac_data.hex()


# ---------------------------------------------------------------------------
# region: child-derivation
# ---------------------------------------------------------------------------


def derive_child(parent: ExtendedKey, index: int) -> tuple[ExtendedKey, DerivationStep]:
    """Derive one child, returning it along with a record of the arithmetic.

    Three cases, and the difference between the first two is the whole point of
    hardened derivation:

      * hardened, from a private parent: the HMAC data is
        ``0x00 || parent private key || index``;
      * unhardened, from a private parent: the data is
        ``parent public key || index``;
      * unhardened, from a public parent: the same data, with the resulting
        scalar added to the parent *point* instead of the parent scalar.

    Hardened derivation from a public parent is impossible, not merely
    disallowed: the required input is the private key.
    """
    if not 0 <= index <= MAXIMUM_INDEX:
        raise Bip32Error(f"child index {index} does not fit in 32 bits")

    hardened = is_hardened(index)

    if hardened:
        if not parent.is_private:
            raise Bip32Error(
                f"cannot derive hardened child {index - HARDENED_OFFSET}' from a "
                "public key; hardened derivation needs the private key"
            )
        assert parent.private_key is not None
        data = b"\x00" + serialise_private_key(parent.private_key) + serialise_index(index)
    else:
        data = parent.public_key_bytes + serialise_index(index)

    digest = hmac_sha512(parent.chain_code, data)
    left, right = digest[:32], digest[32:]
    offset = int.from_bytes(left, "big")

    # BIP32: if the left half is not a valid scalar, this index is unusable and
    # the caller should move to the next one. Probability about 1 in 2**127.
    if offset >= CURVE_ORDER:
        raise Bip32Error(
            f"child index {index} is unusable (HMAC left half exceeds the group "
            "order); the specification says to skip to the next index"
        )

    if parent.is_private:
        assert parent.private_key is not None
        child_secret = (offset + parent.private_key) % CURVE_ORDER
        if child_secret == 0:
            raise Bip32Error(f"child index {index} is unusable (child key is zero)")
        child_point = public_key_from_private(child_secret)
    else:
        child_secret = None
        child_point = point_add(scalar_multiply(offset, GENERATOR), parent.public_point)
        if child_point.is_infinity:
            raise Bip32Error(f"child index {index} is unusable (child key is infinity)")

    child = ExtendedKey(
        chain_code=right,
        public_point=child_point,
        private_key=child_secret,
        depth=parent.depth + 1,
        parent_fingerprint=parent.fingerprint,
        child_number=index,
    )

    step = DerivationStep(
        index=index,
        hardened=hardened,
        path_component=format_index(index),
        parent_fingerprint=parent.fingerprint,
        parent_chain_code=parent.chain_code,
        parent_public_key=parent.public_key_bytes,
        hmac_key=parent.chain_code,
        hmac_data=data,
        hmac_output=digest,
        left_half=left,
        right_half=right,
        child_private_key=child_secret,
        child_chain_code=right,
        child_public_key=child.public_key_bytes,
    )
    return child, step


# endregion


# ---------------------------------------------------------------------------
# region: paths
# ---------------------------------------------------------------------------


def format_index(index: int) -> str:
    """Render a child index the way paths are written: ``0`` or ``0'``."""
    if is_hardened(index):
        return f"{index - HARDENED_OFFSET}'"
    return str(index)


def parse_path(path: str) -> tuple[int, ...]:
    """Parse ``m/84'/0'/0'/0/0`` into child indexes.

    Accepts ``'``, ``h`` or ``H`` for hardened, since all three appear in the
    wild and mean the same thing. A bare ``m`` is the master key: no children.
    """
    if not isinstance(path, str):
        raise TypeError("path must be a string")

    cleaned = path.strip()
    if cleaned in ("m", "m/", ""):
        return ()
    if not cleaned.startswith("m/"):
        raise Bip32Error(f"path {path!r} must start with 'm/'")

    indexes: list[int] = []
    for component in cleaned[2:].split("/"):
        if component == "":
            raise Bip32Error(f"path {path!r} has an empty component")

        hardened = component[-1] in ("'", "h", "H")
        number_text = component[:-1] if hardened else component
        if not number_text.isdigit():
            raise Bip32Error(f"path component {component!r} is not a number")

        number = int(number_text)
        if number >= HARDENED_OFFSET:
            raise Bip32Error(f"path component {component!r} is out of range")

        indexes.append(number + HARDENED_OFFSET if hardened else number)

    return tuple(indexes)


def format_path(indexes: tuple[int, ...]) -> str:
    """The inverse of ``parse_path``."""
    return "/".join(("m", *(format_index(index) for index in indexes)))


def derive_path(key: ExtendedKey, path: str) -> tuple[ExtendedKey, tuple[DerivationStep, ...]]:
    """Walk a whole path, returning the final key and every step taken."""
    current = key
    steps: list[DerivationStep] = []
    for index in parse_path(path):
        current, step = derive_child(current, index)
        steps.append(step)
    return current, tuple(steps)


# endregion
