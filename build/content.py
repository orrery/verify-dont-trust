"""The pages.

Every value shown here is read off a ``WalletDerivation`` produced by the
package at build time, from the **published BIP84 test vector**, the
``abandon ... about`` mnemonic, which is printed in the specification and
controls no funds. Nothing on the site is typed in by hand, and
``check.py`` fails the build if a value appears that the trace does not
contain.
"""

from __future__ import annotations

import html
from dataclasses import replace

from verify_dont_trust import vectors
from verify_dont_trust.bip39 import verify_wordlist
from verify_dont_trust.pipeline import WalletDerivation

from build import usage
from build.codeblock import read_excerpt, render_code_block, render_output_block, render_plain_block
from build.render import (
    Page,
    citations,
    context_bar,
    page_link,
    related,
    note,
    ordered_list,
    panels,
    paragraph,
    section,
    unordered_list,
    value_table,
    warning,
)

NEVER_ENTER = (
    "Never enter a real seed phrase, passphrase, private key or private dice "
    "sequence into an online website, including this one."
)


def code(path: str, region: str | None = None, caption: str = "") -> str:
    return render_code_block(read_excerpt(path, region), caption)


# Where each page's numbers come from. Every entry is a document published by
# somebody other than this project, so a reader can confirm that what we
# checked against is itself legitimate.
SPECIFICATIONS = {
    "fips180": (
        "FIPS 180-4, Secure Hash Standard (SHA-256, SHA-512)",
        "https://csrc.nist.gov/publications/detail/fips/180/4/final",
    ),
    "ripemd": (
        "RIPEMD-160 reference page and test vectors, Dobbertin, Bosselaers, Preneel",
        "https://homes.esat.kuleuven.be/~bosselae/ripemd160.html",
    ),
    "rfc4231": (
        "RFC 4231, HMAC-SHA test vectors",
        "https://www.rfc-editor.org/rfc/rfc4231",
    ),
    "rfc8018": (
        "RFC 8018, PKCS #5: PBKDF2",
        "https://www.rfc-editor.org/rfc/rfc8018#section-5.2",
    ),
    "rfc7914": (
        "RFC 7914 section 11, PBKDF2-HMAC-SHA256 vectors",
        "https://www.rfc-editor.org/rfc/rfc7914",
    ),
    "sec2": (
        "SEC 2 section 2.4.1, the secp256k1 curve parameters",
        "https://www.secg.org/sec2-v2.pdf",
    ),
    "bip32": (
        "BIP32, Hierarchical Deterministic Wallets",
        "https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki",
    ),
    "bip39": (
        "BIP39, Mnemonic code for generating deterministic keys",
        "https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki",
    ),
    "bip39words": (
        "BIP39 English word list",
        "https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt",
    ),
    "bip84": (
        "BIP84, Derivation scheme for P2WPKH based accounts",
        "https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki",
    ),
    "bip141": (
        "BIP141, Segregated Witness",
        "https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki",
    ),
    "bip173": (
        "BIP173, Base32 address format for native v0-16 witness outputs",
        "https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki",
    ),
    "bip350": (
        "BIP350, Bech32m format for v1+ witness addresses",
        "https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki",
    ),
}

SOURCES_BY_PAGE: dict[str, tuple[tuple[str, str], ...]] = {
    "entropy": (("fips180", "SHA-256, used to compress the rolls"),),
    "sha256": (("fips180", "the specification this file implements"),),
    "bip39": (
        ("bip39", "the specification this file implements"),
        ("bip39words", "the word list, which you can diff against ours"),
    ),
    "pbkdf2": (
        ("rfc8018", "PBKDF2"),
        ("rfc4231", "the HMAC vectors we check against"),
        ("rfc7914", "the PBKDF2-HMAC-SHA256 vectors we check against"),
    ),
    "bip32": (("bip32", "the specification, and its five test vectors"),),
    "secp256k1": (("sec2", "the curve parameters, section 2.4.1"),),
    "segwit": (
        ("bip141", "witness programs"),
        ("bip173", "the Bech32 address encoding"),
        ("bip350", "Bech32m, which supersedes Bech32 for v1 and above"),
        ("bip84", "the derivation path and its published addresses"),
    ),
    "dice-to-address": (
        ("bip39", "words and seed"),
        ("bip32", "the key tree"),
        ("bip84", "the path and the address this page derives"),
    ),
    "hardware-wallet": (("bip84", "the published mnemonic and addresses to practise with"),),
}


# The walkthrough is the spine of the site. Every stage page belongs to a
# position in it, and every stage page has a neighbour on each side. Without
# this, a reader who lands on "PBKDF2 and HMAC" from a search engine has no way
# of knowing what it is a stage of.
STAGE_SEQUENCE = (
    ("entropy", "Entropy", "stage-1"),
    ("sha256", "SHA-256", "stage-2"),
    ("bip39", "BIP39", "stage-3"),
    ("pbkdf2", "PBKDF2 and HMAC", "stage-4"),
    ("bip32", "BIP32", "stage-5"),
    ("secp256k1", "secp256k1", "stage-7"),
    ("segwit", "Native SegWit", "stage-8"),
)

STAGE_SLUGS = tuple(slug for slug, _, _ in STAGE_SEQUENCE)


def in_depth(slug: str, title: str) -> str:
    """The link from a walkthrough stage to the page that explains it."""
    return f'<p class="in-depth">In depth: {page_link(slug, title)}</p>'


def stage_context(slug: str) -> str:
    """Orientation for a stage page: where it sits, and what is either side."""
    if slug not in STAGE_SLUGS:
        return ""

    index = STAGE_SLUGS.index(slug)
    _, _, anchor = STAGE_SEQUENCE[index]

    pieces = [
        f'Stage {index + 1} of '
        f'<a href="dice-to-address.html#{anchor}">From Dice to Address</a>'
    ]
    if index > 0:
        previous_slug, previous_title, _ = STAGE_SEQUENCE[index - 1]
        pieces.append("Previous: " + page_link(previous_slug, previous_title))
    if index < len(STAGE_SEQUENCE) - 1:
        next_slug, next_title, _ = STAGE_SEQUENCE[index + 1]
        pieces.append("Next: " + page_link(next_slug, next_title))

    return context_bar(pieces)


# Onward links for pages that are not stages. Stage pages get theirs from
# STAGE_SEQUENCE, so they are not listed here.
RELATED_BY_PAGE: dict[str, tuple[tuple[str, str, str], ...]] = {
    "index": (
        ("start-here", "Start Here", "what you need, and in what order"),
        ("dice-to-address", "From Dice to Address", "the complete walkthrough"),
        ("incidents", "Security Incidents", "why the arithmetic being right is not enough"),
        ("toolkit", "Offline Toolkit", "running it yourself, disconnected"),
    ),
    "start-here": (
        ("dice-to-address", "From Dice to Address", "the walkthrough this all builds to"),
        ("entropy", "Entropy", "the first stage, and the only irreplaceable one"),
        ("test-vectors", "Test Vectors", "what this project checks itself against"),
        ("toolkit", "Offline Toolkit", "how to run it on an air-gapped machine"),
    ),
    "dice-to-address": (
        ("hardware-wallet", "Hardware Wallet Verification", "comparing this against a device"),
        ("toolkit", "Offline Toolkit", "doing it with your own dice, offline"),
        ("test-vectors", "Test Vectors", "the published values every stage is checked against"),
        ("glossary", "Glossary", "any term above that was not defined"),
    ),
    "hardware-wallet": (
        ("bip32", "BIP32", "where the fingerprint and account xpub come from"),
        ("segwit", "Native SegWit", "how the address you are comparing is built"),
        ("incidents", "Security Incidents", "the failures a matching address does not cover"),
        ("dice-to-address", "From Dice to Address", "generating the seed in the first place"),
    ),
    "incidents": (
        ("entropy", "Entropy", "the stage weak randomness ruins"),
        ("hardware-wallet", "Hardware Wallet Verification", "what checking a device does and does not cover"),
        ("bip39", "BIP39", "why a valid mnemonic is not a safe one"),
    ),
    "test-vectors": (
        ("sha256", "SHA-256", "the stage whose vectors matter most"),
        ("source", "Source Code", "the modules those vectors exercise"),
        ("toolkit", "Offline Toolkit", "running the vectors yourself"),
    ),
    "toolkit": (
        ("source", "Source Code", "what you are about to run"),
        ("test-vectors", "Test Vectors", "confirming it before trusting it"),
        ("dice-to-address", "From Dice to Address", "what the output means"),
    ),
    "source": (
        ("test-vectors", "Test Vectors", "how each module is checked"),
        ("toolkit", "Offline Toolkit", "running it"),
        ("sha256", "SHA-256", "the module to read first"),
    ),
    "glossary": (
        ("dice-to-address", "From Dice to Address", "these terms in the order they appear"),
        ("bip32", "BIP32", "chain codes, hardening, fingerprints"),
        ("segwit", "Native SegWit", "witness programs and script types"),
    ),
}


def related_section(slug: str) -> str:
    """Onward links, so no page is a dead end reachable only from the sidebar."""
    if slug in STAGE_SLUGS:
        index = STAGE_SLUGS.index(slug)
        items = [
            (
                "dice-to-address",
                "From Dice to Address",
                f"this stage in the context of the whole chain",
            )
        ]
        if index > 0:
            previous_slug, previous_title, _ = STAGE_SEQUENCE[index - 1]
            items.append((previous_slug, previous_title, "the stage before this one"))
        if index < len(STAGE_SEQUENCE) - 1:
            next_slug, next_title, _ = STAGE_SEQUENCE[index + 1]
            items.append((next_slug, next_title, "the stage after this one"))
        items.append(("test-vectors", "Test Vectors", "the published values behind these numbers"))
    else:
        items = list(RELATED_BY_PAGE.get(slug, ()))

    if not items:
        return ""

    return section("related", "Where to go next", related(items))


def sources_section(slug: str) -> str:
    """Links to the specifications a page's values come from.

    Deliberately its own section rather than a footnote. A reader who wants to
    know whether our transcription of a test vector is honest needs the
    original in front of them, and needs to reach it without hunting.
    """
    entries = SOURCES_BY_PAGE.get(slug, ())
    if not entries:
        return ""

    # Not named `note`: that is an imported helper, and shadowing it here would
    # be a trap for the next person to add a line to this function.
    items = []
    for key, description in entries:
        title, url = SPECIFICATIONS[key]
        items.append((title, url, description))

    return section(
        "sources",
        "Sources",
        paragraph(
            "The values on this page were checked against the documents below, "
            "which this project did not write. Read them and confirm that what "
            "we claim to be checking against is what those documents actually "
            "say. Nothing on this site is fetched from these hosts; they are "
            "links, not requests."
        ),
        citations(items),
    )


def usage_section(slug: str) -> str:
    """The runnable examples for a page, if it has any.

    Each block is a complete script: copy it, paste it into a file next to the
    package, and run it. The output shown underneath was produced by running
    exactly that script when this page was built.
    """
    examples = usage.BY_PAGE.get(slug, ())
    if not examples:
        return ""

    return section(
        "calling-it",
        "Calling it",
        paragraph(
            "Each block below is a complete script. It carries its own "
            "imports and needs nothing added. The output underneath it is what "
            "that script actually printed when this page was built, not a "
            "transcription. If an example stopped working, the build would "
            "fail rather than publish a stale one."
        ),
        usage.render_all(examples),
    )


def home(derivation: WalletDerivation) -> Page:
    return Page(
        slug="index",
        title="Verify, Don't Trust",
        summary=(
            "An auditable path from physical dice rolls to a Bitcoin address, "
            "with every intermediate value exposed and every stage checked "
            "against a published specification."
        ),
        body="\n".join(
            [
                paragraph(
                    "You are told to trust a hardware wallet's random number "
                    "generator, its firmware, its screen, and the wallet "
                    "software talking to it. Each of those has failed for "
                    "somebody. This site is about not having to take any of "
                    "them at their word."
                ),
                paragraph(
                    "It walks the entire chain from a hundred dice rolls to a "
                    "<code>bc1q</code> address, implements every step in "
                    "readable Python, shows every intermediate value, and "
                    "checks each stage against the specification that defines "
                    "it: NIST for the hashes, the Bitcoin BIPs for everything "
                    "else."
                ),
                warning(html.escape(NEVER_ENTER)),
                section(
                    "chain",
                    "The chain",
                    render_plain_block(
                        "physical dice rolls\n"
                        "  -> entropy\n"
                        "  -> SHA-256\n"
                        "  -> BIP39 mnemonic\n"
                        "  -> BIP39 seed\n"
                        "  -> BIP32 master key\n"
                        "  -> child private key\n"
                        "  -> secp256k1 public key\n"
                        "  -> Bitcoin script\n"
                        "  -> bc1q address\n"
                        "  -> independent verification against a hardware wallet",
                        css_class="diagram",
                    ),
                    paragraph(
                        "Each arrow is a page. Each page gives you the "
                        "specification, an explanation, the implementation, the "
                        "intermediate values, and at least one way to check the "
                        "result using something that is not us."
                    ),
                ),
                section(
                    "not-a-generator",
                    "This is not a wallet generator",
                    paragraph(
                        "The site computes nothing. It has no input fields, no "
                        "JavaScript that calculates anything, and no way to "
                        "receive data from you. Every number you see was "
                        "produced on a build machine by the Python in this "
                        "repository, running on public test vectors, and baked "
                        "into static HTML."
                    ),
                    paragraph(
                        "For real verification you download the offline "
                        "toolkit, read it, and run it yourself on a machine "
                        "that is not connected to anything. See "
                        '<a href="toolkit.html">Offline Toolkit</a>.'
                    ),
                ),
                section(
                    "what-this-proves",
                    "What verification does and does not prove",
                    panels(
                        (
                            "It does prove",
                            unordered_list(
                                [
                                    "the arithmetic at each stage matches its specification",
                                    "your words encode the entropy you generated",
                                    "your address is controlled by that seed",
                                    "two independent implementations agree",
                                ]
                            ),
                        ),
                        (
                            "It does not prove",
                            unordered_list(
                                [
                                    "your entropy was unpredictable",
                                    "your secret was never exposed",
                                    "the signing firmware is honest",
                                    "the device will sign only what it displays",
                                    "your backup cannot be stolen",
                                ]
                            ),
                        ),
                    ),
                    paragraph(
                        "These are different problems and they need different "
                        "answers. Conflating them is how people end up "
                        "confident and broke."
                    ),
                ),
                section(
                    "start",
                    "Where to begin",
                    paragraph(
                        'Read <a href="start-here.html">Start Here</a> for what '
                        "you need and what the risks are, then follow "
                        '<a href="dice-to-address.html">From Dice to Address</a>.'
                    ),
                ),
            ]
        ),
        reproduce_command="python -m verify_dont_trust selftest",
    )


def start_here(derivation: WalletDerivation) -> Page:
    return Page(
        slug="start-here",
        title="Start Here",
        summary="What this project assumes about you, what you need, and what it will not do.",
        body="\n".join(
            [
                section(
                    "audience",
                    "Who this is for",
                    paragraph(
                        "People who already hold their own keys and want to "
                        "check their tools rather than believe them. You should "
                        "be comfortable in a terminal and able to read basic "
                        "Python. You are not expected to know how SHA-256 works; "
                        "that is what the pages are for."
                    ),
                ),
                section(
                    "need",
                    "What you need",
                    unordered_list(
                        [
                            "Python 3.11 or later. Nothing else: no <code>pip install</code>, no package manager.",
                            "A machine you can disconnect from every network.",
                            "At least one fair six-sided die, and patience for a hundred rolls.",
                            "Somewhere durable to write 24 words and a derivation path.",
                        ]
                    ),
                ),
                section(
                    "rules",
                    "Two rules",
                    warning(html.escape(NEVER_ENTER)),
                    paragraph(
                        "The second rule: <strong>hashing does not create "
                        "entropy.</strong> Twenty dice rolls hashed to 256 bits "
                        "produce 32 uniform-looking bytes that are still worth "
                        "twenty dice rolls. The output of a hash always looks "
                        "strong. That is precisely why the roll count has to be "
                        "checked rather than eyeballed."
                    ),
                ),
                section(
                    "order",
                    "The order matters",
                    paragraph(
                        "Verify from the bottom up. Checking that a word list "
                        "has the right SHA-256 proves nothing until you have "
                        "satisfied yourself that your SHA-256 is real; a "
                        "compromised hash will happily report that a tampered "
                        "file matches."
                    ),
                    ordered_list(
                        [
                            'Establish that <a href="sha256.html">SHA-256</a> is correct, using NIST vectors and a derivation of its constants.',
                            "Then the other hashes, HMAC and PBKDF2, which are built on it.",
                            'Then <a href="bip39.html">BIP39</a>, whose word list you can now check.',
                            'Then <a href="secp256k1.html">secp256k1</a> and <a href="bip32.html">BIP32</a>.',
                            'Only then the <a href="segwit.html">address</a>, and finally your hardware wallet.',
                        ]
                    ),
                ),
                section(
                    "verify-us",
                    "Verifying this project itself",
                    paragraph(
                        "Every page ends with the command that reproduces its "
                        "values. Running it should give you byte-identical "
                        "output. If it does not, one of us is wrong and you "
                        "should assume it is us."
                    ),
                    render_plain_block(
                        "python -m unittest discover -s tests -t .\n"
                        "python -m verify_dont_trust selftest"
                    ),
                ),
            ]
        ),
    )


def dice_to_address(derivation: WalletDerivation) -> Page:
    dice_note = (
        "The dice stage below is illustrated with the published BIP84 test "
        "mnemonic rather than a dice sequence, because a dice sequence shown on "
        "a public web page would be a published private key."
    )
    bip39 = derivation.bip39
    address = derivation.address_trace

    return Page(
        slug="dice-to-address",
        title="From Dice to Address",
        summary=(
            "The complete walkthrough, using the public BIP84 test vector at "
            "every stage. These values control no funds."
        ),
        body="\n".join(
            [
                warning(html.escape(NEVER_ENTER)),
                note(html.escape(dice_note)),
                section(
                    "stage-1",
                    "Stage 1: Physical entropy",
                    in_depth("entropy", "Entropy"),
                    paragraph(
                        "A fair six-sided die gives log2(6) = 2.585 bits per "
                        "roll. Not 2.5, and not 3. So 100 rolls give about 258.5 "
                        "bits, which covers a 256-bit target; 50 rolls give "
                        "about 129.2 bits, which covers 128."
                    ),
                    paragraph(
                        "The rolls are recorded as ASCII digits with no "
                        "separators, in the order thrown, and hashed once. The "
                        "digit <code>4</code> becomes the byte <code>0x34</code>."
                    ),
                    render_plain_block(
                        "Dice sequence:\n"
                        "416255...\n"
                        "\n"
                        "ASCII bytes:\n"
                        "34 31 36 32 35 35 ...",
                        caption="The exact bytes that get hashed",
                    ),
                    warning(
                        "Do not re-roll results that look non-random. Discarding "
                        "6-6-6-6-6 because it &ldquo;does not look random&rdquo; removes "
                        "outcomes from the distribution and makes your entropy "
                        "worse. Every sequence is equally likely."
                    ),
                    code("verify_dont_trust/entropy.py", "dice-to-entropy"),
                ),
                section(
                    "stage-2",
                    "Stage 2: SHA-256",
                    in_depth("sha256", "SHA-256"),
                    paragraph(
                        "The rolls are compressed into 32 uniform bytes by "
                        "SHA-256. This does not add entropy; it only redistributes "
                        'what you gave it. See <a href="sha256.html">SHA-256</a> '
                        "for the implementation and how its constants are derived "
                        "rather than copied."
                    ),
                ),
                section(
                    "stage-3",
                    "Stage 3: BIP39 mnemonic",
                    in_depth("bip39", "BIP39"),
                    paragraph(
                        "The 24 words are 256 bits of entropy plus an 8-bit "
                        "checksum, written in base 2048."
                    ),
                    render_plain_block(
                        "256 entropy bits\n"
                        "+   8 checksum bits, the first 8 bits of SHA256(entropy)\n"
                        "= 264 bits\n"
                        "\n"
                        "264 bits / 11 bits per word = 24 words"
                    ),
                    value_table(
                        [
                            ("Entropy (hex)", derivation.entropy.hex()),
                            ("SHA256(entropy)", bip39.entropy_digest_hex),
                            ("Checksum bits", bip39.checksum_bit_string),
                            ("First 11-bit group", bip39.groups[0]),
                            ("First word index", str(bip39.indexes[0])),
                            ("First word", bip39.words[0]),
                            ("Last 11-bit group", bip39.groups[-1]),
                            ("Last word index", str(bip39.indexes[-1])),
                            ("Last word", bip39.words[-1]),
                        ],
                        caption="Published BIP84 test vector. Public values, no funds",
                    ),
                    render_output_block(
                        derivation.mnemonic, caption="The resulting mnemonic"
                    ),
                ),
                section(
                    "stage-4",
                    "Stage 4: BIP39 seed",
                    in_depth("pbkdf2", "PBKDF2 and HMAC"),
                    paragraph(
                        "The mnemonic is not the master key. It is stretched into "
                        "a 64-byte seed by PBKDF2-HMAC-SHA512 with 2048 "
                        "iterations, salted with <code>&quot;mnemonic&quot;</code> "
                        "followed by your passphrase."
                    ),
                    value_table(
                        [
                            ("Iterations", "2048"),
                            ("Salt", "mnemonic" + (derivation.passphrase or "")),
                            ("Seed", derivation.seed.hex()),
                        ]
                    ),
                    note(
                        "Any passphrase is valid. It is mixed into the salt and "
                        "never compared against anything, so a typo does not "
                        "raise an error; it silently opens a different, empty "
                        "wallet."
                    ),
                ),
                section(
                    "stage-5",
                    "Stage 5: BIP32 master key",
                    in_depth("bip32", "BIP32"),
                    render_plain_block(
                        'HMAC-SHA512(\n'
                        '    key  = "Bitcoin seed",\n'
                        "    data = BIP39 seed\n"
                        ")"
                    ),
                    paragraph(
                        "The left 32 bytes become the master private key; the "
                        "right 32 become the master chain code."
                    ),
                    value_table(
                        [
                            ("Master fingerprint", derivation.master_fingerprint),
                            ("Master chain code", derivation.master_key.chain_code.hex()),
                        ]
                    ),
                ),
                section(
                    "stage-6",
                    "Stage 6: Derivation",
                    in_depth("bip32", "BIP32"),
                    render_plain_block("m / 84' / 0' / 0' / 0 / 0"),
                    unordered_list(
                        [
                            "<code>84'</code> is BIP84, native SegWit",
                            "<code>0'</code> is Bitcoin mainnet",
                            "<code>0'</code> is account zero",
                            "<code>0</code> is the external receiving chain",
                            "<code>0</code> is the first receiving address",
                        ]
                    ),
                    value_table(
                        [(f"Step {step.path_component}", step.hmac_data.hex())
                         for step in derivation.derivation_steps],
                        caption="What each level fed into the HMAC",
                    ),
                    value_table([("Account xpub", derivation.account_xpub)]),
                    note(
                        "The path is part of your backup. The same words under a "
                        "different path give different addresses, and both "
                        "wallets are &ldquo;correct&rdquo;. Write the path down "
                        "with the words."
                    ),
                ),
                section(
                    "stage-7",
                    "Stage 7: secp256k1 public key",
                    in_depth("secp256k1", "secp256k1"),
                    paragraph(
                        "The private key is an integer. The public key is the "
                        "generator point added to itself that many times."
                    ),
                    value_table(
                        [
                            ("x", f"{derivation.public_key_trace.public_key.x:064x}"),
                            ("y", f"{derivation.public_key_trace.public_key.y:064x}"),
                            (
                                "y parity",
                                "even, so the prefix is 02"
                                if derivation.public_key_trace.y_is_even
                                else "odd, so the prefix is 03",
                            ),
                            ("Compressed", derivation.child_key.public_key_bytes.hex()),
                        ]
                    ),
                ),
                section(
                    "stage-8",
                    "Stage 8: Native SegWit address",
                    in_depth("segwit", "Native SegWit"),
                    render_plain_block(
                        "compressed public key\n"
                        "  -> SHA-256\n"
                        "  -> RIPEMD-160\n"
                        "  -> 20-byte witness program\n"
                        "  -> Bech32\n"
                        "  -> bc1q address"
                    ),
                    value_table(
                        [
                            ("SHA256(pubkey)", address.sha256_digest.hex()),
                            ("HASH160 witness program", address.witness_program_hex),
                            ("scriptPubKey", address.script_pubkey_hex),
                            ("Script", "OP_0 <20-byte-public-key-hash>"),
                            ("Address", derivation.address),
                        ]
                    ),
                    note(
                        "Every P2WPKH address begins <code>bc1q</code> because "
                        "<code>q</code> is the Bech32 character for zero, and "
                        "zero is the witness version."
                    ),
                ),
                usage_section("dice-to-address"),
                section(
                    "stage-9",
                    "Stage 9: Verify against a hardware wallet",
                    in_depth("hardware-wallet", "Hardware Wallet Verification"),
                    paragraph(
                        'See <a href="hardware-wallet.html">Hardware Wallet '
                        "Verification</a> for what to compare and, more importantly, "
                        "what a match does and does not prove."
                    ),
                ),
                sources_section("dice-to-address"),
            ]
        ),
        reproduce_command=(
            "python -m verify_dont_trust derive --vector bip84 --show-intermediates"
        ),
    )


def stage_page(
    slug: str,
    title: str,
    summary: str,
    explanation: list[str],
    source: tuple[str, str | None],
    values: list[tuple[str, str]],
    checks: list[str],
    extra: list[str] | None = None,
    reproduce: str = "",
) -> Page:
    """A module page in the four-panel layout the brief calls for."""
    path, region = source
    return Page(
        slug=slug,
        title=title,
        summary=summary,
        context=stage_context(slug),
        body="\n".join(
            [
                *(extra or []),
                section(
                    "explanation",
                    "Explanation",
                    *[paragraph(text) for text in explanation],
                ),
                section("source", "Source", code(path, region)),
                usage_section(slug),
                section(
                    "values",
                    "Intermediate values",
                    value_table(values, caption="From the published test vector"),
                ),
                section(
                    "checks",
                    "Independent checks",
                    paragraph(
                        "Things you can run yourself that do not depend on this "
                        "project being honest:"
                    ),
                    unordered_list(checks),
                ),
                sources_section(slug),
            ]
        ),
        reproduce_command=reproduce or "python -m verify_dont_trust selftest",
    )


def all_pages(derivation: WalletDerivation) -> list[Page]:
    """Every page, each with its onward links appended.

    Adding the Related block here rather than inside each page function means a
    new page cannot be added without one, which is what let six pages end up
    reachable only from the sidebar.
    """
    return [
        replace(page, body=page.body + "\n" + related_section(page.slug))
        for page in _pages(derivation)
    ]


def _pages(derivation: WalletDerivation) -> list[Page]:
    bip39 = derivation.bip39
    address = derivation.address_trace
    step = derivation.derivation_steps[-1]

    return [
        home(derivation),
        start_here(derivation),
        dice_to_address(derivation),
        stage_page(
            "entropy",
            "Entropy",
            "Where the only irreplaceable part of your wallet comes from.",
            [
                "Entropy is the one thing a computer cannot supply for you in a "
                "way you can check. Everything after this stage is a "
                "deterministic function of these bytes; if they are guessable, "
                "every verification in this project will confirm that your "
                "guessable wallet was derived perfectly correctly.",
                "A fair six-sided die contributes log2(6) = 2.585 bits per roll. "
                "The number of rolls needed is computed here by exact integer "
                "comparison (the smallest n with 6ⁿ ≥ 2²⁵⁶) rather than by a "
                "floating-point logarithm, because a function that quietly "
                "returns 99 instead of 100 weakens every wallet built with it.",
                "Hashing does not manufacture entropy. SHA-256 of a weak input "
                "is exactly as guessable as the weak input.",
            ],
            ("verify_dont_trust/entropy.py", "entropy-accounting"),
            [
                ("Rolls for 128 bits", "50"),
                ("Rolls for 256 bits", "100"),
                ("Bits per roll", "2.5849625007"),
                ("100 rolls provide", "258.4962500721 bits"),
            ],
            [
                "Confirm 6<sup>99</sup> &lt; 2<sup>256</sup> and 6<sup>100</sup> &gt; 2<sup>256</sup> "
                "in any language with big integers: <code>python3 -c \"print(6**99 &lt; 2**256, 6**100 &gt; 2**256)\"</code>",
                "Roll a die 100 times and count. There is no shortcut and no software substitute.",
                "Ask any wallet that accepts dice how it encodes the rolls, and check it matches.",
            ],
            extra=[
                warning(
                    "In a multisig wallet, every signer needs independently "
                    "generated entropy. Three seeds from one dice session are "
                    "not three independent keys."
                )
            ],
        ),
        stage_page(
            "sha256",
            "SHA-256",
            "The function everything else rests on, with its constants derived rather than pasted.",
            [
                "Everything later depends on SHA-256: the BIP39 checksum, the BIP32 "
                "key tree, the address itself. If you cannot check it, you cannot "
                "meaningfully check any of them. So this is where verification "
                "starts.",
                "Most implementations paste in two tables of magic numbers and ask "
                "you to believe them. This one derives both: the eight initial "
                "values are the fractional parts of the square roots of the first "
                "eight primes, and the sixty-four round constants are the "
                "fractional parts of the cube roots of the first sixty-four primes.",
                "The derivation uses exact integer arithmetic. No floating point "
                "appears anywhere, because a double carries 53 bits of mantissa "
                "and 32 exact bits of a fractional part are needed. That is close "
                "enough to work by accident on some values, and wrong on others.",
            ],
            ("verify_dont_trust/roots.py", None),
            [
                ("Initial value 0", "6a09e667  = fractional sqrt(2)"),
                ("Round constant 0", "428a2f98  = fractional cbrt(2)"),
                ("SHA256(entropy)", bip39.entropy_digest_hex),
                ("SHA256(public key)", address.sha256_digest.hex()),
            ],
            [
                "<code>printf 'abc' | sha256sum</code> and compare with the NIST vector "
                "<code>ba7816bf...</code>",
                "<code>python3 -c \"import hashlib; print(hashlib.sha256(b'abc').hexdigest())\"</code>",
                "Derive the constants yourself: the first is <code>floor(frac(2**(1/3)) * 2**32)</code>",
                "Run <code>python -m verify_dont_trust selftest</code>, which checks the NIST vectors "
                "and confirms 64 of SHA-512's 80 constants are the top halves of SHA-256's.",
            ],
        ),
        stage_page(
            "bip39",
            "BIP39",
            "Turning entropy into words, and the word list you should not take on faith.",
            [
                "The 24 words are an encoding, not a password: 256 bits of entropy "
                "plus an 8-bit checksum, written in base 2048 with a dictionary "
                "instead of digits.",
                "The 2048 words were chosen so that the first four letters of each "
                "are unique, which is what makes a smudged or partially damaged "
                "backup recoverable.",
                "The checksum catches accidents: a mistyped word, two words "
                "swapped. It authenticates nothing. Anyone can construct a valid "
                "mnemonic, so &ldquo;the checksum passes&rdquo; means these words "
                "are well-formed, not that they are yours or that they are safe.",
            ],
            ("verify_dont_trust/bip39.py", "entropy-to-mnemonic"),
            [
                ("Word list SHA-256", verify_wordlist().file_sha256),
                ("Words", str(verify_wordlist().word_count)),
                (
                    "First / last word",
                    f"{verify_wordlist().first_word} / {verify_wordlist().last_word}",
                ),
                ("Checksum bits", bip39.checksum_bit_string),
                ("Combined bit length", str(len(bip39.combined_bit_string))),
                ("Mnemonic", derivation.mnemonic),
            ],
            [
                "<code>sha256sum english.txt</code> against the digest above, but only "
                "after you have satisfied yourself that SHA-256 is correct.",
                "<code>wc -l english.txt</code> should print 2048.",
                "<code>sort -c english.txt</code> should be silent, confirming the order.",
                "<code>cut -c1-4 english.txt | sort -u | wc -l</code> should also print 2048.",
                "Compare the file against bip-0039/english.txt in the Bitcoin BIPs repository.",
            ],
            extra=[
                note(
                    "Checking the word list's digest is worth exactly as much as "
                    "your SHA-256 implementation is. Verify the hash first, then "
                    "the file."
                )
            ],
        ),
        stage_page(
            "pbkdf2",
            "PBKDF2 and HMAC",
            "Why hashing the key and the message together would not have worked.",
            [
                "A hash answers &ldquo;what is the fingerprint of this data&rdquo;. "
                "A MAC answers &ldquo;was this produced by someone holding this "
                "key&rdquo;. BIP32 builds its key tree out of the second question.",
                "The obvious construction, H(key ‖ message), is broken for the "
                "SHA-2 family: because these hashes publish their running state as "
                "the digest, anyone holding the result can resume from it and "
                "extend the message without knowing the key. HMAC avoids this by "
                "hashing twice with two derived keys, so the outer hash consumes a "
                "fixed-size digest rather than attacker-controlled data.",
                "PBKDF2 then applies HMAC 2048 times, XORing the chain together. "
                "The slowness is the feature. Note that 2048 iterations is very low "
                "by modern standards; it protects a 128-bit secret, not a "
                "human-chosen passphrase.",
            ],
            ("verify_dont_trust/pbkdf2.py", "pbkdf2"),
            [
                ("Iterations", "2048"),
                ("Output length", "64 bytes"),
                ("Salt prefix", "mnemonic"),
                ("Seed", derivation.seed.hex()),
            ],
            [
                "<code>python3 -c \"import hashlib;print(hashlib.pbkdf2_hmac('sha512', "
                "b'"
                + derivation.mnemonic[:24]
                + "...', b'mnemonic', 2048, 64).hex())\"</code> using the full mnemonic",
                "Check HMAC against RFC 4231 test case 2: key <code>Jefe</code>, "
                "data <code>what do ya want for nothing?</code>",
                "Restore the same mnemonic on any wallet and compare the master fingerprint.",
            ],
        ),
        stage_page(
            "bip32",
            "BIP32",
            "The key tree, and the reason the first three levels are hardened.",
            [
                "Every node holds a key and a 32-byte chain code. A child is derived "
                "by HMAC-SHA512 over the parent's chain code and the child's index. "
                "The left half is added to the parent private key; the right half "
                "becomes the child chain code.",
                "Because the left half is added rather than mixed in irreversibly, "
                "the same derivation works on public keys, which is what makes an "
                "xpub useful, and also what makes it dangerous. Anyone holding your "
                "xpub and any one child private key beneath it can subtract and "
                "recover the parent private key, and then the whole branch.",
                "Hardened derivation closes that hole by feeding the parent private "
                "key into the HMAC instead of the public key. That is why the "
                "standard path hardens purpose, coin type and account, and leaves "
                "the last two levels unhardened so an account xpub can still be "
                "exported safely.",
            ],
            ("verify_dont_trust/bip32.py", "child-derivation"),
            [
                ("Master fingerprint", derivation.master_fingerprint),
                ("Path", derivation.path),
                ("Final HMAC data", step.hmac_data.hex()),
                ("Final HMAC output", step.hmac_output.hex()),
                ("Child chain code", step.child_chain_code.hex()),
                ("Account xpub", derivation.account_xpub),
            ],
            [
                "Run the official BIP32 test vectors: <code>python -m verify_dont_trust selftest</code>",
                "Compare the account xpub against your hardware wallet's export.",
                "Compare the master fingerprint against the one your device displays.",
                "Confirm that a hardened index cannot be derived from an xpub. Any "
                "correct implementation must refuse it.",
            ],
            extra=[
                warning(
                    "The derivation path is part of your backup. The same words "
                    "under a different path produce entirely different addresses, "
                    "and both wallets are correct."
                )
            ],
        ),
        stage_page(
            "secp256k1",
            "secp256k1",
            "Elliptic curve arithmetic from first principles, with no library.",
            [
                "The curve is y² = x³ + 7 modulo a 256-bit prime. That is the whole "
                "equation; there is no <em>a</em> term, which is unusual among "
                "standard curves and part of why it is fast.",
                "Your private key is an integer. Your public key is the generator "
                "point added to itself that many times. Forwards is a few hundred "
                "doublings and additions; backwards is the discrete logarithm "
                "problem, which nobody knows how to solve. That asymmetry is the "
                "entire basis of Bitcoin ownership.",
                "The compressed public key encoding exploits the fact that the "
                "curve gives two possible y values for any valid x, and exactly one "
                "of them is even, so a single parity byte replaces a whole "
                "coordinate.",
            ],
            ("verify_dont_trust/secp256k1.py", "points"),
            [
                ("Field prime", "2**256 - 2**32 - 977"),
                ("Curve", "y^2 = x^3 + 7"),
                ("Public key x", f"{derivation.public_key_trace.public_key.x:064x}"),
                ("Public key y", f"{derivation.public_key_trace.public_key.y:064x}"),
                ("Compressed", derivation.child_key.public_key_bytes.hex()),
            ],
            [
                "Confirm the public key satisfies the curve: y² mod p must equal x³ + 7 mod p.",
                "Confirm ORDER × G is the point at infinity. If it is not, the order constant is wrong.",
                "Check (j + k)·G equals j·G + k·G for random j and k; this constrains the whole implementation.",
                "Compare against the BIP32 test vectors, whose extended keys contain public keys "
                "derived from known private keys by someone else entirely.",
            ],
            extra=[
                warning(
                    "This implementation is not resistant to side-channel "
                    "attacks. Scalar multiplication branches on the bits of the "
                    "key, so anything that can measure timing or power draw can "
                    "learn it. That is an acceptable trade for reading and "
                    "checking on an air-gapped machine, and unacceptable "
                    "anywhere an attacker can observe execution."
                )
            ],
        ),
        stage_page(
            "segwit",
            "Native SegWit",
            "What an address actually encodes, and why yours starts bc1q.",
            [
                "An address is not an account and not a key. It is a compact way of "
                "writing down a script, the conditions under which some bitcoin "
                "may be spent. A native SegWit address encodes exactly two things: "
                "a witness version and a witness program.",
                "For a single-signature wallet the program is HASH160 of your "
                "compressed public key, and the script is OP_0 followed by those 20 "
                "bytes. Note what the address does not contain: your public key, "
                "only its hash.",
                "Bech32's checksum is a BCH code that detects up to four substituted "
                "characters, which is a far stronger guarantee than Base58Check's "
                "truncated hash. BIP350 later changed the checksum constant for "
                "witness versions 1 and above, so several addresses published as "
                "valid in 2017 are invalid today.",
            ],
            ("verify_dont_trust/segwit.py", "address"),
            [
                ("Public key", derivation.child_key.public_key_bytes.hex()),
                ("SHA-256", address.sha256_digest.hex()),
                ("HASH160", address.witness_program_hex),
                ("Witness version", str(address.witness_version)),
                ("scriptPubKey", address.script_pubkey_hex),
                ("Address", derivation.address),
            ],
            [
                "Decode the address with any independent Bech32 implementation and compare "
                "the witness program against the HASH160 above.",
                "Confirm the scriptPubKey is <code>0014</code> followed by the 20-byte program.",
                "Check the BIP173 and BIP350 address vectors: "
                "<code>python -m verify_dont_trust selftest</code>",
                "Have your hardware wallet display the first receiving address and compare "
                "every character.",
            ],
            reproduce=(
                "python -m verify_dont_trust derive --vector bip84 --show-intermediates"
            ),
        ),
        hardware_wallet(derivation),
        incidents(derivation),
        test_vectors(derivation),
        toolkit(derivation),
        source(derivation),
        glossary(derivation),
    ]


def hardware_wallet(derivation: WalletDerivation) -> Page:
    return Page(
        slug="hardware-wallet",
        title="Hardware Wallet Verification",
        summary="What to compare and, more importantly, what a match does not prove.",
        body="\n".join(
            [
                section(
                    "method",
                    "The comparison",
                    paragraph(
                        "Restore your mnemonic on a separate device and compare "
                        "its output with the offline toolkit's. Both must use "
                        "identical settings, or you are comparing two different "
                        "wallets and learning nothing."
                    ),
                    unordered_list(
                        [
                            "the same mnemonic",
                            "the same BIP39 passphrase, including whether there is one at all",
                            "the same derivation path",
                            "the same network",
                            "the same script type",
                            "the same account number",
                        ]
                    ),
                    paragraph("Then compare, in this order:"),
                    ordered_list(
                        [
                            "the master fingerprint",
                            "the account xpub",
                            "the first receiving address",
                            "the second and third receiving addresses",
                            "the first change address",
                        ]
                    ),
                    note(
                        "Compare the change address too. A wallet that agrees on "
                        "the receive chain and disagrees on change will send your "
                        "change somewhere you cannot reach."
                    ),
                ),
                section(
                    "proves",
                    "What a match proves",
                    unordered_list(
                        [
                            "the mnemonic was interpreted identically by both",
                            "the derivation path was applied identically",
                            "the child key was derived identically",
                            "the public key and address were derived identically",
                            "the device is displaying an address controlled by that seed",
                        ]
                    ),
                ),
                section(
                    "does-not-prove",
                    "What a match does not prove",
                    warning(
                        "This is the part that matters, and the part that gets "
                        "skipped."
                    ),
                    unordered_list(
                        [
                            "that the secret was never exposed; a leaked seed derives correctly too",
                            "that the signing firmware is harmless",
                            "that the device will sign only the transaction it displays",
                            "that your backup cannot be stolen or destroyed",
                            "that any other address in the wallet is correct",
                            "that your entropy was unpredictable in the first place",
                        ]
                    ),
                    paragraph(
                        "One matching address confirms one derivation. It says "
                        "nothing about wallet policy, and nothing about what "
                        "happens when you actually spend. Verifying a wallet and "
                        "verifying a transaction are separate problems."
                    ),
                ),
                section(
                    "practice",
                    "Practise with a throwaway seed first",
                    paragraph(
                        "Do the whole procedure once with the published test "
                        "mnemonic below before doing it with anything real. It "
                        "controls no funds and every wallet in the world derives "
                        "the same addresses from it."
                    ),
                    render_output_block(
                        derivation.mnemonic + "\n\n" + derivation.address,
                        caption="Published BIP84 test vector. Never send funds here",
                    ),
                ),
                sources_section("hardware-wallet"),
            ]
        ),
        reproduce_command="python -m verify_dont_trust derive --vector bip84",
    )


def incidents(derivation: WalletDerivation) -> Page:
    def incident(identifier: str, title: str, rows: list[tuple[str, str]]) -> str:
        return section(
            identifier,
            title,
            "".join(
                f"<h3>{html.escape(label)}</h3><p>{text}</p>" for label, text in rows
            ),
        )

    return Page(
        slug="incidents",
        title="Security Incidents",
        summary=(
            "Three cases where a wallet was derived perfectly correctly and the "
            "money still went away."
        ),
        body="\n".join(
            [
                paragraph(
                    "These are here because they show the gap between "
                    "&ldquo;the arithmetic is right&rdquo; and &ldquo;the money "
                    "is safe&rdquo;. In every case below, every derivation "
                    "checked out."
                ),
                incident(
                    "weak-rng",
                    "Predictable random number generation",
                    [
                        ("Intended behaviour", "The wallet generates unpredictable entropy from a hardware or system source."),
                        ("Actual failure", "The source was seeded predictably, or had far less entropy than assumed, so the key space was small enough to search."),
                        ("Assumption broken", "That the entropy was unpredictable. Nothing downstream can detect this: the derivation is flawless and the address is valid."),
                        ("Would a passphrase help?", "Yes, if the passphrase itself has real entropy and is stored separately."),
                        ("Would multisig help?", "Only if the other signers used independent, non-defective sources."),
                        ("Would dice help?", "Yes. This is the failure dice exist to remove."),
                        ("How to detect it", "You largely cannot, after the fact; weak output looks exactly like strong output. The answer is to supply entropy you generated and watched."),
                    ],
                ),
                incident(
                    "brainwallet",
                    "Brainwallets",
                    [
                        ("Intended behaviour", "A memorable passphrase is hashed to a private key, so nothing needs to be written down."),
                        ("Actual failure", "Attackers precomputed keys for enormous dictionaries of phrases (song lyrics, book passages, everything) and swept funds within seconds of arrival."),
                        ("Assumption broken", "That hashing a human-chosen phrase produces a random-looking key. It produces a random-looking key with human-sized entropy behind it."),
                        ("Would a passphrase help?", "No. The passphrase was the problem."),
                        ("Would multisig help?", "Only if the other keys were not generated the same way."),
                        ("Would dice help?", "Yes, and this is the same lesson as inventing your own dice digits."),
                        ("How to detect it", "Count the entropy of the input, not the length of the output."),
                    ],
                ),
                incident(
                    "address-substitution",
                    "Address-substitution malware",
                    [
                        ("Intended behaviour", "You copy a receiving address and paste it where funds are being sent."),
                        ("Actual failure", "Malware watching the clipboard replaces the address with the attacker's, often choosing one with a matching prefix and suffix so a glance does not catch it."),
                        ("Assumption broken", "That what you pasted is what you copied. Wallet derivation is entirely irrelevant here; the wallet did everything right."),
                        ("Would a passphrase help?", "No."),
                        ("Would multisig help?", "Not for receiving. For spending, it forces the substitution past more than one device."),
                        ("Would dice help?", "No."),
                        ("Would receive-only addresses help?", "Yes, in the sense that verifying the address on the hardware wallet's own screen, not the computer's, defeats it."),
                        ("How to detect it", "Compare the address on the signing device's display, character by character, against what the other party expects. Never trust the screen of the machine that holds the clipboard."),
                    ],
                ),
                note(
                    "The pattern is the same each time: verification of the "
                    "calculation is necessary and nowhere near sufficient. Ask "
                    "which assumption a check actually covers."
                ),
            ]
        ),
    )


def test_vectors(derivation: WalletDerivation) -> Page:
    """The provenance page.

    Every other page says "checked against the published vectors". This one has
    to make that claim checkable, which means naming the document, linking it,
    and publishing the digest of the copy the vectors were taken from.
    """
    provenance = []
    for name in ("bip32", "bip84"):
        data = vectors.load(name)
        provenance.append(
            (data["specification"], data["source_url"], data.get("source_sha256", ""))
        )

    bech32_data = vectors.load("bech32")
    for key in ("source_bip173", "source_bip350"):
        entry = bech32_data[key]
        provenance.append(
            (
                key.replace("source_", "").upper(),
                entry["source_url"],
                entry.get("source_sha256", ""),
            )
        )

    wordlist = verify_wordlist()

    return Page(
        slug="test-vectors",
        title="Test Vectors",
        summary=(
            "Which published vectors this project checks itself against, where "
            "each one came from, and how to confirm we transcribed it honestly."
        ),
        body="\n".join(
            [
                paragraph(
                    "A test vector is only worth as much as its provenance. "
                    "&ldquo;This matches the NIST vector&rdquo; means nothing if you "
                    "cannot go and read the NIST vector. So every source is "
                    "named and linked below, and for the documents that were "
                    "downloaded rather than read on a web page, the SHA-256 of "
                    "the exact copy used is published too."
                ),
                warning(
                    "Read these documents rather than taking our word for what "
                    "they say. If a value in this project disagrees with the "
                    "specification, the specification is right and we are wrong."
                ),
                section(
                    "specifications",
                    "The specifications",
                    citations(
                        [
                            (SPECIFICATIONS[key][0], SPECIFICATIONS[key][1], note_text)
                            for key, note_text in (
                                ("fips180", "SHA-256 and SHA-512, including the million-byte example"),
                                ("ripemd", "RIPEMD-160, whose vectors carry more weight than usual"),
                                ("rfc4231", "HMAC test cases 1 to 4, 6 and 7"),
                                ("rfc7914", "PBKDF2-HMAC-SHA256, section 11"),
                                ("rfc8018", "the PBKDF2 construction itself"),
                                ("sec2", "the secp256k1 curve parameters"),
                                ("bip39", "9 English vectors, 12, 18 and 24 words"),
                                ("bip39words", "the 2048-word English list"),
                                ("bip32", "4 seed vectors, 17 chains, 16 invalid keys"),
                                ("bip84", "root, account and three bc1q addresses"),
                                ("bip173", "Bech32 strings and v0 addresses"),
                                ("bip350", "Bech32m, and the v1+ addresses BIP173 got wrong"),
                            )
                        ]
                    ),
                ),
                section(
                    "extracted",
                    "Documents these vectors were extracted from",
                    paragraph(
                        "These vector files were generated by parsing the source "
                        "document rather than by retyping it. The digest below "
                        "is of the copy that was parsed, so you can fetch the "
                        "same file and confirm you are looking at what we looked "
                        "at."
                    ),
                    value_table(
                        [(name, f"{url}") for name, url, _ in provenance],
                        caption="Source document",
                    ),
                    value_table(
                        [(name, digest) for name, _, digest in provenance if digest],
                        caption="SHA-256 of the document that was parsed",
                    ),
                    paragraph("Check one for yourself:"),
                    render_plain_block(
                        "curl -sL https://raw.githubusercontent.com/bitcoin/bips/master/bip-0084.mediawiki \\\n"
                        "  | sha256sum"
                    ),
                    note(
                        "A mismatch does not necessarily mean tampering. These "
                        "documents are edited, so a newer revision hashes "
                        "differently. It means the copy you have is not the copy "
                        "we parsed, and the vectors are worth re-checking by eye."
                    ),
                ),
                section(
                    "wordlist",
                    "The word list",
                    paragraph(
                        "The BIP39 English list ships with this project. It is the "
                        "one file where a single altered byte silently changes "
                        "which words your entropy encodes to."
                    ),
                    value_table(
                        [
                            ("Our copy, SHA-256", wordlist.file_sha256),
                            ("Words", str(wordlist.word_count)),
                            ("First / last", f"{wordlist.first_word} / {wordlist.last_word}"),
                            ("In specification order", str(wordlist.is_sorted)),
                        ]
                    ),
                    render_plain_block(
                        "curl -sL https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt \\\n"
                        "  | sha256sum"
                    ),
                    note(
                        "That digest is only as trustworthy as the SHA-256 doing "
                        "the checking. Satisfy yourself about the hash first."
                    ),
                ),
                section(
                    "ripemd",
                    "The one you may not be able to double-check",
                    paragraph(
                        "OpenSSL 3.0 moved RIPEMD-160 into a legacy provider that "
                        "is not loaded by default, so on many current systems "
                        "<code>hashlib.new(&quot;ripemd160&quot;)</code> raises an "
                        "error and <code>openssl dgst -ripemd160</code> fails. "
                        "Whether it works on your machine is a packaging accident."
                    ),
                    paragraph(
                        "Bitcoin puts RIPEMD-160 in the middle of every P2WPKH "
                        "address, so it is load-bearing for your money, and the "
                        "convenient way to check it is often simply absent. What "
                        "is left is the reference vectors, linked above, and an "
                        "implementation you can read."
                    ),
                ),
                section(
                    "run",
                    "Running them",
                    render_plain_block(
                        "python -m verify_dont_trust selftest\n"
                        "python -m unittest discover -s tests -t .\n"
                        "VDT_FULL_VECTORS=1 python -m unittest discover -s tests -t ."
                    ),
                    note(
                        "The third form derives every published BIP39 seed rather "
                        "than a documented subset of three. Without it, six of the "
                        "nine seeds are not recomputed; a real coverage limit, "
                        "stated rather than hidden."
                    ),
                ),
            ]
        ),
    )


def toolkit(derivation: WalletDerivation) -> Page:
    return Page(
        slug="toolkit",
        title="Offline Toolkit",
        summary="How to run the verification yourself, on a machine that is not connected to anything.",
        body="\n".join(
            [
                warning(html.escape(NEVER_ENTER)),
                section(
                    "requirements",
                    "Requirements",
                    paragraph(
                        "Python 3.11 or later and nothing else. No "
                        "<code>pip install</code>, no <code>node_modules</code>, "
                        "no package manager. It runs from a clean Linux live "
                        "environment."
                    ),
                ),
                section(
                    "procedure",
                    "Procedure",
                    ordered_list(
                        [
                            "Download the release and its manifest on a networked machine.",
                            "Verify the manifest checksums and the signature.",
                            "Copy the archive to removable media.",
                            "Boot the air-gapped machine from a live image.",
                            "Extract, then read the source before running it.",
                            "Run <code>selftest</code> and confirm every check passes.",
                            "Only then use it with your own dice.",
                            "Wipe the machine, or never reconnect it.",
                        ]
                    ),
                ),
                section(
                    "commands",
                    "Commands",
                    render_plain_block(
                        "python -m verify_dont_trust selftest\n"
                        "python -m verify_dont_trust wordlist\n"
                        "python -m verify_dont_trust vectors\n"
                        "python -m verify_dont_trust derive --vector bip84 --show-intermediates"
                    ),
                    paragraph("With your own entropy, offline:"),
                    render_plain_block(
                        "python -m verify_dont_trust derive --dice-file rolls.txt --show-intermediates"
                    ),
                    warning(
                        "Passing a real dice sequence or mnemonic as a "
                        "command-line argument records it in your shell history, "
                        "and on many systems makes it visible to other users via "
                        "<code>ps</code>. Prefer <code>--dice-file</code> on a "
                        "machine you are going to wipe."
                    ),
                ),
                usage_section("toolkit"),
                section(
                    "guarantees",
                    "What the offline package does not do",
                    render_output_block(
                        "Network access: disabled\nRemote resources: none\nAnalytics: none",
                        caption="Offline private mode",
                    ),
                    paragraph(
                        "It makes no network requests, reads no configuration, "
                        "loads no remote code, and writes nothing unless you pass "
                        "<code>--trace</code> and name a file."
                    ),
                ),
            ]
        ),
        reproduce_command="python -m verify_dont_trust selftest",
    )


def source(derivation: WalletDerivation) -> Page:
    modules = [
        ("entropy.py", "Dice validation, encoding and entropy accounting"),
        ("roots.py", "Exact integer roots of primes, for deriving constants"),
        ("sha256.py", "SHA-256 from FIPS 180-4"),
        ("sha512.py", "SHA-512 from FIPS 180-4"),
        ("ripemd160.py", "RIPEMD-160 from the reference paper"),
        ("hmac.py", "HMAC from RFC 2104"),
        ("pbkdf2.py", "PBKDF2 from RFC 8018"),
        ("hashes.py", "double-SHA256 and HASH160"),
        ("bip39.py", "Mnemonic encoding and seed derivation"),
        ("secp256k1.py", "Elliptic curve arithmetic"),
        ("base58.py", "Base58 and Base58Check"),
        ("bip32.py", "Hierarchical deterministic keys"),
        ("bech32.py", "Bech32 and Bech32m"),
        ("segwit.py", "Witness programs and addresses"),
        ("pipeline.py", "The whole chain, with every intermediate value"),
        ("cli.py", "The offline command-line tool"),
    ]

    return Page(
        slug="source",
        title="Source Code",
        summary="Every module, what it is for, and the one script this site ships.",
        body="\n".join(
            [
                paragraph(
                    "Each module implements one specification, exposes its "
                    "intermediate values, validates its inputs, and is checked "
                    "against published test vectors. Where a standard-library "
                    "function is used for comparison it appears only in the tests "
                    "and is labelled as an independent comparison, never as the "
                    "primary implementation."
                ),
                value_table(
                    [(name, description) for name, description in modules],
                    caption="verify_dont_trust/",
                ),
                section(
                    "the-script",
                    "The only JavaScript on this site",
                    paragraph(
                        "It copies text to the clipboard. It computes nothing, "
                        "and every page works without it: code blocks are "
                        "ordinary selectable text. Here it is in full:"
                    ),
                    render_plain_block(
                        "document.documentElement.classList.add('has-script');\n"
                        "\n"
                        "document.querySelectorAll('[data-copy]').forEach(function (button) {\n"
                        "  button.addEventListener('click', function () {\n"
                        "    var figure = button.closest('figure');\n"
                        "    var code = figure && figure.querySelector('.code-text code');\n"
                        "    if (!code) { return; }\n"
                        "    navigator.clipboard.writeText(code.innerText);\n"
                        "  });\n"
                        "});",
                        caption="Abridged for reading; the full version only adds the "
                        "'Copied' label and its timeout.",
                        css_class="shell",
                    ),
                ),
                section(
                    "build",
                    "How the site is built",
                    paragraph(
                        "A Python script runs the package on published test "
                        "vectors, collects the trace, and renders static HTML. "
                        "Code blocks are read verbatim out of the real source "
                        "files by name or by region marker, so the site cannot "
                        "drift from the code. A build check then refuses to "
                        "publish if any page contains an input element, a remote "
                        "resource, or a value that appears in no trace."
                    ),
                    render_plain_block("python build/site.py"),
                ),
            ]
        ),
    )


def glossary(derivation: WalletDerivation) -> Page:
    terms = [
        ("Entropy", "Unpredictability, measured in bits. Not the same as output length."),
        ("Chain code", "32 bytes carried alongside a BIP32 key so that a key alone does not let anyone derive its siblings."),
        ("Hardened derivation", "Deriving a child from the parent private key rather than the public key, so no xpub-based shortcut exists."),
        ("Fingerprint", "The first four bytes of HASH160 of a public key. A label for matching keys, not a checksum."),
        ("xpub / zpub", "A serialised extended public key. The prefix hints at the intended script type; it carries no cryptographic weight."),
        ("HASH160", "RIPEMD-160 of SHA-256. Twenty bytes. What stands between a public key and an address."),
        ("Witness program", "The bytes an address commits to. For P2WPKH, the HASH160 of your public key."),
        ("Witness version", "The number that says how to interpret the program. 0 is P2WPKH and P2WSH; 1 is Taproot."),
        ("scriptPubKey", "The actual script an output carries. For P2WPKH: OP_0 followed by 20 bytes."),
        ("P2WPKH", "Pay to witness public key hash. A single-signature native SegWit output."),
        ("P2WSH", "Pay to witness script hash. A 32-byte version-0 program; what multisig uses."),
        ("Bech32 / Bech32m", "The address encoding. Bech32m replaced Bech32 for witness versions 1 and above."),
        ("Derivation path", "Which key in the tree. Part of your backup: the same words under a different path give different addresses."),
        ("BIP39 passphrase", "Extra input mixed into the seed salt. Every value is valid, so a typo opens a different empty wallet."),
        ("Point at infinity", "The zero element of the curve group. Not a coordinate pair."),
        ("Group order", "How many distinct points the generator produces. Private keys must lie in 1 to order-1."),
    ]

    return Page(
        slug="glossary",
        title="Glossary",
        summary="Terms used on this site, defined narrowly.",
        body=value_table(terms),
    )
