"""Official test vectors for ``verify_dont_trust.hmac``.

Vectors are RFC 4231, "Identifiers and Test Vectors for HMAC-SHA-224,
HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512".
https://www.rfc-editor.org/rfc/rfc4231

Case 5 (truncated output) is omitted: we never truncate a MAC, so there is
nothing to check.

Run:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import hmac as stdlib_hmac
import hashlib
import random
import unittest

from verify_dont_trust.hmac import (
    SHA256,
    SHA512,
    hmac,
    hmac_sha256,
    hmac_sha512,
    hmac_with_trace,
    normalise_key,
)

# RFC 4231 section 4. (key, data, hmac-sha256, hmac-sha512)
RFC_4231_VECTORS: tuple[tuple[bytes, bytes, str, str], ...] = (
    (
        bytes.fromhex("0b" * 20),
        b"Hi There",
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
        "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
    ),
    (
        b"Jefe",
        b"what do ya want for nothing?",
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
        "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
    ),
    (
        bytes.fromhex("aa" * 20),
        bytes.fromhex("dd" * 50),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39"
        "bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
    ),
    (
        bytes.fromhex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
        bytes.fromhex("cd" * 50),
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3db"
        "a91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
    ),
    (
        # Case 6: key longer than the block size, so it must be hashed first.
        bytes.fromhex("aa" * 131),
        b"Test Using Larger Than Block-Size Key - Hash Key First",
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
        "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
    ),
    (
        # Case 7: oversized key and oversized data.
        bytes.fromhex("aa" * 131),
        b"This is a test using a larger than block-size key and a larger "
        b"than block-size data. The key needs to be hashed before being "
        b"used by the HMAC algorithm.",
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
        "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944"
        "b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
    ),
)


class Rfc4231Tests(unittest.TestCase):
    def test_hmac_sha256_vectors(self) -> None:
        for index, (key, data, expected, _) in enumerate(RFC_4231_VECTORS, start=1):
            with self.subTest(case=index):
                self.assertEqual(hmac_sha256(key, data).hex(), expected)

    def test_hmac_sha512_vectors(self) -> None:
        for index, (key, data, _, expected) in enumerate(RFC_4231_VECTORS, start=1):
            with self.subTest(case=index):
                self.assertEqual(hmac_sha512(key, data).hex(), expected)


class KeyNormalisationTests(unittest.TestCase):
    """The three cases in RFC 2104 section 2: short keys are zero-padded,
    exact-length keys pass through, oversized keys are hashed first."""

    def test_short_key_is_zero_padded_to_the_block_size(self) -> None:
        normalised = normalise_key(SHA256, b"key")
        self.assertEqual(len(normalised), 64)
        self.assertEqual(normalised, b"key" + b"\x00" * 61)

    def test_exact_block_size_key_is_unchanged(self) -> None:
        key = bytes(range(64))
        self.assertEqual(normalise_key(SHA256, key), key)

    def test_oversized_key_is_hashed_then_padded(self) -> None:
        key = bytes.fromhex("aa" * 131)
        normalised = normalise_key(SHA256, key)
        self.assertEqual(len(normalised), 64)
        self.assertEqual(normalised[:32], hashlib.sha256(key).digest())
        self.assertEqual(normalised[32:], b"\x00" * 32)

    def test_sha512_uses_a_128_byte_block(self) -> None:
        self.assertEqual(len(normalise_key(SHA512, b"key")), 128)

    def test_empty_key_is_allowed(self) -> None:
        self.assertEqual(normalise_key(SHA256, b""), b"\x00" * 64)


class HashFunctionTests(unittest.TestCase):
    def test_declared_sizes_match_reality(self) -> None:
        for hash_function in (SHA256, SHA512):
            with self.subTest(hash_function=hash_function.name):
                digest = hash_function.compute(b"abc")
                self.assertEqual(len(digest), hash_function.digest_size_bytes)


class TraceTests(unittest.TestCase):
    def test_trace_agrees_with_plain_result(self) -> None:
        key, data = b"Jefe", b"what do ya want for nothing?"
        result, trace = hmac_with_trace(SHA512, key, data)
        self.assertEqual(result, hmac_sha512(key, data))
        self.assertEqual(trace.mac_hex, result.hex())

    def test_trace_exposes_the_two_padded_keys(self) -> None:
        _, trace = hmac_with_trace(SHA256, b"key", b"message")
        self.assertEqual(len(trace.inner_padded_key), 64)
        self.assertEqual(len(trace.outer_padded_key), 64)
        # The two pads differ in every byte, which is the whole point of using
        # two of them: 0x36 XOR 0x5c = 0x6a, no zero bytes.
        for inner, outer in zip(trace.inner_padded_key, trace.outer_padded_key):
            self.assertNotEqual(inner, outer)


class ValidationTests(unittest.TestCase):
    def test_rejects_text_key(self) -> None:
        with self.assertRaises(TypeError):
            hmac_sha256("not bytes", b"message")  # type: ignore[arg-type]

    def test_rejects_text_message(self) -> None:
        with self.assertRaises(TypeError):
            hmac_sha256(b"key", "not bytes")  # type: ignore[arg-type]


class IndependentComparisonTests(unittest.TestCase):
    """Independent comparison implementation, not the primary auditable
    implementation."""

    def test_agrees_with_stdlib_hmac(self) -> None:
        rng = random.Random(20260731)
        for key_length in (0, 1, 20, 63, 64, 65, 127, 128, 129, 200):
            for data_length in (0, 1, 55, 64, 200):
                key = bytes(rng.randrange(256) for _ in range(key_length))
                data = bytes(rng.randrange(256) for _ in range(data_length))
                with self.subTest(key_length=key_length, data_length=data_length):
                    self.assertEqual(
                        hmac(SHA256, key, data),
                        stdlib_hmac.new(key, data, hashlib.sha256).digest(),
                    )
                    self.assertEqual(
                        hmac(SHA512, key, data),
                        stdlib_hmac.new(key, data, hashlib.sha512).digest(),
                    )


if __name__ == "__main__":
    unittest.main()
