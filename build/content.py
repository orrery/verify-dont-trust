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


def diagram_block(text: str, caption: str = "") -> str:
    """A picture of a process: the shape of a computation, not a command.

    Rendered without a Copy button. On this site a Copy button means the text
    can be pasted and used, and build/paste_check.py runs every block that has
    one; a diagram would fail, and rightly, because it was never a command.
    """
    return render_plain_block(text, caption=caption, css_class="diagram", kind="diagram")


def code(path: str, region: str | None = None, caption: str = "") -> str:
    return render_code_block(read_excerpt(path, region), caption)


# Where each page's numbers come from. Every entry is a document published by
# somebody other than this project, so a reader can confirm that what we
# checked against is itself legitimate.
SPECIFICATIONS = {
    # Each entry is (title, url, publisher). The publisher is shown on the
    # page, because "NIST" and "a co-author's university homepage" are not the
    # same kind of citation and a reader should not have to guess which one
    # they are looking at.
    #
    # Where a standards body publishes both a landing page and the document,
    # the document itself is linked. A landing page is a wrapper; the PDF is
    # the thing that actually says what SHA-256 does.
    "fips180": (
        "FIPS 180-4, Secure Hash Standard",
        "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf",
        "NIST, the document itself",
    ),
    "fips180page": (
        "FIPS 180-4 publication record",
        "https://csrc.nist.gov/publications/detail/fips/180/4/final",
        "NIST, Computer Security Resource Center",
    ),
    "cavp": (
        "Cryptographic Algorithm Validation Program, secure hashing",
        "https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing",
        "NIST, the official SHA test vector programme",
    ),
    "fips198": (
        "FIPS 198-1, The Keyed-Hash Message Authentication Code",
        "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.198-1.pdf",
        "NIST, the document itself",
    ),
    "ripemd": (
        "RIPEMD-160 reference page and test vectors",
        "https://homes.esat.kuleuven.be/~bosselae/ripemd160.html",
        "Bosselaers, KU Leuven. Not a standards body: see the note below.",
    ),
    "rfc2104": (
        "RFC 2104, HMAC: Keyed-Hashing for Message Authentication",
        "https://www.rfc-editor.org/rfc/rfc2104",
        "IETF, via the RFC Editor",
    ),
    "rfc4231": (
        "RFC 4231, HMAC-SHA identifiers and test vectors",
        "https://www.rfc-editor.org/rfc/rfc4231",
        "IETF, via the RFC Editor",
    ),
    "rfc8018": (
        "RFC 8018, PKCS #5: Password-Based Cryptography Specification v2.1",
        "https://www.rfc-editor.org/rfc/rfc8018#section-5.2",
        "IETF, via the RFC Editor",
    ),
    "rfc7914": (
        "RFC 7914 section 11, PBKDF2-HMAC-SHA256 test vectors",
        "https://www.rfc-editor.org/rfc/rfc7914",
        "IETF, via the RFC Editor",
    ),
    "sec2": (
        "SEC 2 v2.0 section 2.4.1, recommended elliptic curve domain parameters",
        "https://www.secg.org/sec2-v2.pdf",
        "SECG, the body that defined secp256k1",
    ),
    "bip32": (
        "BIP32, Hierarchical Deterministic Wallets",
        "https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki",
        "the Bitcoin BIPs repository, where BIPs are published",
    ),
    "bip39": (
        "BIP39, Mnemonic code for generating deterministic keys",
        "https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki",
        "the Bitcoin BIPs repository, where BIPs are published",
    ),
    "bip39words": (
        "BIP39 English word list",
        "https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt",
        "the Bitcoin BIPs repository, where BIPs are published",
    ),
    "bip84": (
        "BIP84, Derivation scheme for P2WPKH based accounts",
        "https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki",
        "the Bitcoin BIPs repository, where BIPs are published",
    ),
    "bip141": (
        "BIP141, Segregated Witness",
        "https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki",
        "the Bitcoin BIPs repository, where BIPs are published",
    ),
    "bip173": (
        "BIP173, Base32 address format for native v0-16 witness outputs",
        "https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki",
        "the Bitcoin BIPs repository, where BIPs are published",
    ),
    "bip350": (
        "BIP350, Bech32m format for v1+ witness addresses",
        "https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki",
        "the Bitcoin BIPs repository, where BIPs are published",
    ),
}


SOURCES_BY_PAGE: dict[str, tuple[tuple[str, str], ...]] = {
    "entropy": (("fips180", "SHA-256, used to compress the rolls"),),
    "sha256": (
        ("fips180", "the specification this file implements"),
        ("cavp", "NIST's official test vector programme for the SHA family"),
    ),
    "bip39": (
        ("bip39", "the specification this file implements"),
        ("bip39words", "the word list, which you can diff against ours"),
    ),
    "pbkdf2": (
        ("rfc2104", "the definition of HMAC, which this file implements"),
        ("fips198", "NIST's version of the same construction"),
        ("rfc4231", "the HMAC vectors we check against"),
        ("rfc8018", "the PBKDF2 construction"),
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
    "first-principles": (
        ("dice-to-address", "From Dice to Address", "the whole chain, with real values"),
        ("entropy", "Entropy", "the first stage, and the only irreplaceable one"),
        ("glossary", "Glossary", "anything left undefined"),
    ),
    "index": (
        ("start-here", "Start Here", "what you need, and in what order"),
        ("first-principles", "First Principles", "what a hash and a key actually are"),
        ("dice-to-address", "From Dice to Address", "the complete walkthrough"),
        ("incidents", "Security Incidents", "why the arithmetic being right is not enough"),
        ("toolkit", "Offline Toolkit", "running it yourself, disconnected"),
    ),
    "start-here": (
        ("first-principles", "First Principles", "read this first if the terms are unfamiliar"),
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
        ("first-principles", "First Principles", "the same ideas explained rather than defined"),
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
        title, url, publisher = SPECIFICATIONS[key]
        items.append((title, url, publisher, description))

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


def platform_commands(linux: str, macos: str, caption: str = "") -> str:
    """A command that differs between Linux and macOS, with both spelled out.

    Writing only the Linux form assumes the reader is on Linux, and a macOS
    reader gets "command not found" with no hint that the instruction was fine
    and only the platform was wrong. ``check.py`` fails the build if a page
    mentions sha256sum without its macOS counterpart.
    """
    return (
        render_plain_block(linux, caption=caption or "Linux")
        + "\n"
        + render_plain_block(macos, caption="macOS, which has no sha256sum")
    )


def _step(number: int, title: str, *blocks: str, explained_at=None) -> str:
    """One numbered step of a procedure, linked to where it is explained.

    A numbered list on its own tells a reader what to type but not why, and the
    page that says why is somewhere else entirely. That gap is where people
    either give up or follow instructions they do not understand, which is the
    opposite of what this site is for. So every step that has a reason carries
    a link to it.

    ``explained_at`` is (slug, page title, why) with an optional fourth element
    naming a section anchor on that page.
    """
    pieces = [
        f'<h3 class="step-title">'
        f'<span class="step-number">{number}</span>{html.escape(title)}</h3>'
    ]
    pieces.extend(blocks)

    if explained_at:
        slug, page_title, why = explained_at[0], explained_at[1], explained_at[2]
        anchor = explained_at[3] if len(explained_at) > 3 else ""
        href = f"{slug}.html" + (f"#{anchor}" if anchor else "")
        pieces.append(
            f'<p class="step-explained">Why: '
            f'<a href="{href}">{html.escape(page_title)}</a>, {why}.</p>'
        )

    return f'<div class="step" id="step-{number}">' + "".join(pieces) + "</div>"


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


def first_principles(derivation: WalletDerivation) -> Page:
    return Page(
        slug="first-principles",
        title="First Principles",
        summary=(
            "What a hash actually is, what entropy actually measures, and what a "
            "key actually is. Enough to follow the rest of the site without "
            "taking anything on faith."
        ),
        body="\n".join(
            [
                paragraph(
                    "The pages that follow implement SHA-256, elliptic curves and "
                    "address encoding. None of that is readable unless a few "
                    "ideas underneath it are clear first. This page covers them "
                    "in plain terms. It assumes you can use a terminal and "
                    "nothing else."
                ),
                paragraph(
                    "There is no mathematics here beyond counting and doubling. "
                    "The demonstrations run real code from this project, and "
                    "their output was produced by running them."
                ),
                section(
                    "hash",
                    "A hash is a fingerprint",
                    paragraph(
                        "A hash function takes any amount of data and returns a "
                        "fixed-size result. SHA-256 always returns 32 bytes, "
                        "whether you give it one letter or a film."
                    ),
                    paragraph("Three properties matter, and you can check all of them:"),
                    unordered_list(
                        [
                            "<strong>Deterministic.</strong> The same input always gives the same output. Not sometimes. Always, on every machine, forever.",
                            "<strong>Fixed size.</strong> The output length never changes, so the output cannot contain the input. Information is genuinely thrown away.",
                            "<strong>Avalanche.</strong> Change one bit of the input and about half the output bits flip. There is no partial similarity to exploit: a near-miss tells you nothing.",
                        ]
                    ),
                    warning(
                        "A hash is not encryption. Encryption is reversible if you "
                        "hold the key; a hash has no key and nothing can reverse "
                        "it. It is also not compression, because the original "
                        "cannot be recovered, and it is not a random number "
                        "generator, because it has no randomness of its own. It "
                        "returns exactly what its input determines."
                    ),
                ),
                section(
                    "one-way",
                    "What one-way means",
                    paragraph(
                        "Given some data, computing its hash takes microseconds. "
                        "Given a hash, finding data that produces it is not "
                        "something anyone knows how to do faster than trying "
                        "possibilities one at a time."
                    ),
                    paragraph(
                        "Note the careful wording. Not <em>impossible</em>: "
                        "infeasible. There is no proof that no shortcut exists, "
                        "only decades of people failing to find one. That is the "
                        "actual claim, and it is weaker than people assume. It is "
                        "also the claim the entire system rests on."
                    ),
                ),
                usage_section("first-principles"),
                section(
                    "entropy",
                    "Entropy is counting, not randomness",
                    paragraph(
                        "&ldquo;Entropy&rdquo; sounds vague. It is not. It counts how many "
                        "equally likely possibilities there are, expressed as "
                        "doublings."
                    ),
                    value_table(
                        [
                            ("1 bit", "2 possibilities, like a coin"),
                            ("2 bits", "4 possibilities"),
                            ("10 bits", "1,024 possibilities"),
                            ("128 bits", "about 340 undecillion, a 39-digit number"),
                            ("256 bits", "that number squared"),
                        ],
                        caption="Each bit doubles the search space",
                    ),
                    paragraph(
                        "One die roll is not a whole number of bits. Six outcomes "
                        "sit between four and eight, so a roll is worth log2(6), "
                        "about 2.585 bits. That is why 100 rolls are needed for a "
                        "256-bit target and 50 for 128."
                    ),
                    warning(
                        "The trap: looking random and being unpredictable are "
                        "different things. The output of a hash always looks "
                        "random, even when its input was the word "
                        "<code>password</code>. Entropy is a property of how the "
                        "input was chosen, not of how the output appears. You "
                        "cannot inspect a number and tell whether it was well "
                        "generated, which is exactly why the dice matter."
                    ),
                ),
                section(
                    "keys",
                    "A private key is a number",
                    paragraph(
                        "That is the whole of it. A private key is an integer "
                        "below about 2**256. Owning bitcoin means knowing such a "
                        "number, and nothing more; there is no account, no "
                        "registration, and nobody to ask."
                    ),
                    paragraph(
                        "The public key is computed from the private key by an "
                        "operation that is quick forwards and, as far as anyone "
                        "knows, infeasible backwards. So you can publish the "
                        "public key safely: it identifies you without revealing "
                        "the number that controls the coins."
                    ),
                    paragraph(
                        "That asymmetry is the only thing standing between your "
                        'coins and everybody else. See '
                        '<a href="secp256k1.html">secp256k1</a> for what the '
                        "operation actually is."
                    ),
                ),
                section(
                    "checksum",
                    "A checksum is not a signature",
                    paragraph(
                        "These get confused constantly, and the difference "
                        "matters when you are deciding what a green tick means."
                    ),
                    panels(
                        (
                            "A checksum catches accidents",
                            paragraph(
                                "A few extra characters derived from the data. If "
                                "you mistype one letter of an address, the "
                                "checksum will not match and your wallet will "
                                "refuse it. Anyone can compute one, so it proves "
                                "nothing about who made the data. It defends "
                                "against typos, not against people."
                            ),
                        ),
                        (
                            "A signature catches people",
                            paragraph(
                                "Proof that whoever produced it knew a particular "
                                "private key, without revealing that key. Only the "
                                "keyholder can make one, and anybody can check it. "
                                "This is what actually authorises spending."
                            ),
                        ),
                    ),
                    note(
                        "The BIP39 checksum on your 24 words is the first kind. It "
                        "confirms the words are well-formed. It says nothing about "
                        "whether they are yours, or safe, or generated properly."
                    ),
                ),
                section(
                    "derived",
                    "Why keys are derived instead of stored",
                    paragraph(
                        "A wallet needs many keys, mostly for privacy: reusing one "
                        "address publishes your entire history to anyone who "
                        "looks. Storing hundreds of unrelated keys would mean "
                        "backing up again every time you received a payment."
                    ),
                    paragraph(
                        "Instead one secret, the seed, generates all of them by a "
                        "fixed procedure. Same seed and same path, same keys, on "
                        "any correct wallet, forever. The backup becomes a single "
                        "thing that never changes, and that is what your 24 words "
                        "are."
                    ),
                    paragraph(
                        "The cost is that the procedure has to be followed "
                        'exactly. This is why <a href="bip32.html">the derivation '
                        "path</a> is part of your backup, not an implementation "
                        "detail."
                    ),
                ),
                section(
                    "address",
                    "An address is a condition, not an account",
                    paragraph(
                        "An address does not hold anything and is not owned by "
                        "anyone. It is a compact way of writing down the "
                        "conditions under which some coins may be spent, and for "
                        "an ordinary wallet that condition is: whoever can sign "
                        "with the key matching this fingerprint."
                    ),
                    paragraph(
                        "Note that the address contains the <em>hash</em> of your "
                        "public key, not the public key itself. The key is only "
                        'revealed when you spend. See <a href="segwit.html">Native '
                        "SegWit</a>."
                    ),
                ),
                section(
                    "notation",
                    "Reading the notation",
                    paragraph(
                        "The stages show working, and the working uses a handful "
                        "of conventions. None is complicated."
                    ),
                    value_table(
                        [
                            ("hex", "base 16, digits 0-9 then a-f. Two hex characters are one byte. 0x34 is 52."),
                            ("byte", "eight bits, a number from 0 to 255"),
                            ("big-endian", "most significant byte written first, the way we write ordinary numbers"),
                            ("XOR", "combine two values bit by bit; 1 where the bits differ, 0 where they match"),
                            ("mod p", "the remainder after dividing by p, so values wrap round instead of growing"),
                            ("||", "concatenation: put these bytes after those bytes"),
                            ("2**256", "2 multiplied by itself 256 times"),
                        ]
                    ),
                    note(
                        "One convention causes more confusion than the rest. When "
                        "dice rolls are hashed, the digit <code>4</code> is "
                        "recorded as the ASCII character, byte <code>0x34</code>, "
                        "not as the value four. Encode it the other way and you "
                        "get a completely different and equally valid wallet from "
                        "the same physical dice."
                    ),
                ),
                section(
                    "next",
                    "What to read next",
                    paragraph(
                        'If that all landed, <a href="dice-to-address.html">From '
                        "Dice to Address</a> walks the whole chain with real "
                        "values. If you would rather build up one stage at a "
                        'time, start with <a href="entropy.html">Entropy</a>, '
                        "which is where the only irreplaceable part of a wallet "
                        "comes from."
                    ),
                    paragraph(
                        'Any term that was not defined here is in the '
                        '<a href="glossary.html">Glossary</a>.'
                    ),
                ),
            ]
        ),
        reproduce_command="python -m verify_dont_trust selftest",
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
                    diagram_block(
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
                        "Python. No cryptography background is assumed: if terms "
                        "like hash, entropy or public key are not solid, read "
                        "<a href=\"first-principles.html\">First Principles</a> "
                        "first and the rest will follow."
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
                            'Establish that <a href="sha256.html#checks">SHA-256 is correct</a>, using NIST vectors and a derivation of its constants.',
                            'Then <a href="pbkdf2.html#explanation">HMAC and PBKDF2</a>, which are built on it.',
                            'Then <a href="bip39.html#checks">BIP39</a>, whose word list you can now check.',
                            'Then <a href="secp256k1.html#checks">secp256k1</a> and <a href="bip32.html#checks">BIP32</a>.',
                            'Then <a href="segwit.html#checks">the address</a> itself.',
                            'Only then <a href="hardware-wallet.html#method">compare against a hardware wallet</a>.',
                        ]
                    ),
                ),
                section(
                    "setup",
                    "Setting it up",
                    paragraph(
                        "Every step below was run from an empty directory before "
                        "being written down, and a job in continuous integration "
                        "runs exactly these commands on every push, so they cannot "
                        "quietly stop working."
                    ),
                    paragraph("<strong>1. Get the source.</strong>"),
                    render_plain_block(
                        "git clone https://github.com/orrery/verify-dont-trust.git\n"
                        "cd verify-dont-trust"
                    ),
                    paragraph(
                        "<strong>2. Check your Python.</strong> 3.11 or later. "
                        "Nothing else is required."
                    ),
                    render_plain_block("python3 --version"),
                    paragraph(
                        "<strong>3. Make a virtual environment.</strong> This "
                        "project has no dependencies, so a virtual environment "
                        "installs nothing and is not strictly needed. It is worth "
                        "doing anyway: it pins which interpreter you are using and "
                        "keeps this work separate from the rest of your system."
                    ),
                    render_plain_block(
                        "python3 -m venv .venv\n"
                        ". .venv/bin/activate"
                    ),
                    note(
                        "On Windows the activate step is "
                        "<code>.venv\\Scripts\\activate</code>. On Debian and "
                        "Ubuntu, <code>python3 -m venv</code> may first need "
                        "<code>apt install python3-venv</code>, which is the only "
                        "package this project will ever ask you to install, and "
                        "only to create the empty environment."
                    ),
                    paragraph(
                        "<strong>4. Confirm the environment is genuinely empty.</strong> "
                        "If this lists anything beyond pip, you are not running "
                        "what this repository contains."
                    ),
                    render_plain_block("pip list"),
                    render_output_block(
                        "Package Version\n" + ("-" * 7) + " " + ("-" * 7) + "\npip     26.1.1",
                        caption="What it printed when these steps were verified",
                    ),
                    paragraph("<strong>5. Run the tests.</strong>"),
                    render_plain_block("python -m unittest discover -s tests -t ."),
                    render_output_block(
                        "----------------------------------------------------------------------\n"
                        "Ran 306 tests in 60.174s\n"
                        "\n"
                        "OK",
                        caption="Takes about a minute. Pure Python cryptography is slow on purpose.",
                    ),
                    paragraph(
                        "<strong>6. Check every stage against its specification.</strong>"
                    ),
                    render_plain_block("python3 -m verify_dont_trust selftest"),
                    paragraph("<strong>7. Rebuild this site and compare it with what you are reading.</strong>"),
                    render_plain_block("python build/site.py"),
                    warning(
                        "Run these from the repository root. "
                        "<code>python -m verify_dont_trust</code> finds the package "
                        "because it is in the current directory; from anywhere else "
                        "you will get <code>No module named verify_dont_trust</code>. "
                        "Nothing is installed system-wide, which is deliberate."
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
                        "Two things have to be pinned down before a die can "
                        "become a wallet: how much a roll is actually worth, and "
                        "exactly which bytes get hashed. Both are places where a "
                        "reasonable-looking shortcut costs you security."
                    ),

                    section(
                        "stage-1-bits",
                        "How much is one roll worth?",
                        paragraph(
                            "A <em>bit</em> is one doubling. One bit "
                            "distinguishes 2 possibilities, two bits 4, three "
                            "bits 8. So the number of bits in something is the "
                            "number of times you have to double to reach the "
                            "number of possibilities it has."
                        ),
                        paragraph(
                            "A die has 6 outcomes. Six is more than 4 and less "
                            "than 8, so a roll is worth more than 2 bits and less "
                            "than 3. The exact figure is the power you must raise "
                            "2 to in order to get 6, which is written log2(6) and "
                            "equals 2.5849625 and so on, forever. It is not a "
                            "whole number, because 6 is not a power of 2."
                        ),
                        note(
                            "That is the whole of the mathematics on this page. "
                            "log2(6) is not a special function; it is the answer "
                            "to &ldquo;2 to the what makes 6?&rdquo;"
                        ),
                        paragraph(
                            "Now the trap. It is tempting to round. Rounding "
                            "<em>down</em> to 2.5 is merely wasteful: you would "
                            "roll 103 times instead of 100. Rounding <em>up</em> "
                            "to 3 is dangerous: it says 86 rolls are enough, when "
                            "86 rolls give about 222 bits. You would be 34 bits "
                            "short and have no way of noticing, because 32 bytes "
                            "of output look identical either way."
                        ),
                        paragraph(
                            "So this project does not use logarithms at all for "
                            "the decision. It asks an exact question about whole "
                            "numbers: what is the smallest n where 6 multiplied "
                            "by itself n times reaches 2 multiplied by itself 256 "
                            "times? The answer is 100, with nothing rounded."
                        ),
                    ),

                    section(
                        "stage-1-bytes",
                        "Which bytes get hashed?",
                        paragraph(
                            "Computers store text as numbers, and ASCII is the "
                            "table that says which number means which character. "
                            "In that table the character <code>4</code> was "
                            "assigned the number 52, which is written "
                            "<code>0x34</code> in hexadecimal."
                        ),
                        paragraph(
                            "This matters because the <em>value</em> four is a "
                            "different byte, <code>0x04</code>. Writing your "
                            "rolls into a text file gives the first; packing them "
                            "as numbers gives the second. Hashing the two "
                            "produces two completely unrelated seeds, and both "
                            "are perfectly valid wallets. Only one is yours."
                        ),
                        paragraph(
                            "The same applies to anything else that ends up in "
                            "the file. A space is a byte. A newline is a byte. "
                            "Recording <code>4 1 6</code> instead of "
                            "<code>416</code> changes the input and therefore "
                            "changes the wallet, and so does a stray line break "
                            "at the end, and so does rolling the dice in a "
                            "different order."
                        ),
                        paragraph(
                            "None of this is a rule of cryptography. It is a "
                            "convention, and its only job is to be written down "
                            "precisely enough that you can repeat it in ten years "
                            "and get the same wallet back. The rule here: the "
                            "digits 1 to 6, as ASCII characters, in the order "
                            "thrown, with nothing between them and nothing after "
                            "them, hashed once with SHA-256."
                        ),
                        note(
                            'Hashed <em>once</em>. Bitcoin hashes twice in other '
                            'places, such as transaction identifiers, and twice '
                            'gives a different answer from once. See '
                            '<a href="first-principles.html#hash">First '
                            "Principles</a> if the idea of a hash is not solid "
                            "yet."
                        ),
                    ),
                    diagram_block(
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
                    paragraph(
                        "The complete file, not an extract. Save it at the path "
                        "shown and it works. Every other file the package needs "
                        'is on <a href="source.html">Source Code</a>, each one '
                        "whole."
                    ),
                    code("verify_dont_trust/entropy.py", None),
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
                    diagram_block(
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
                    diagram_block(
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
                    diagram_block("m / 84' / 0' / 0' / 0 / 0"),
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
                    diagram_block(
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
                section(
                    "source",
                    "Source",
                    paragraph(
                        "The complete file, not an extract. Save it at the path "
                        "shown and it works; an extract would refer to names "
                        "defined further up the file and fail the moment you ran "
                        'it. <a href="source.html">Source Code</a> lists every '
                        "file the package needs, and the build reconstructs the "
                        "whole package from these pages and runs the test vectors "
                        "against it, so nothing can be missing."
                    ),
                    code(path, None),
                ),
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
        first_principles(derivation),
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
                'The file below is the whole of SHA-256. It imports the root '
                'arithmetic from <code>roots.py</code>, which is published in '
                'full on <a href="source.html#file-roots-py">Source Code</a> '
                "along with every other file the package needs.",
            ],
            ("verify_dont_trust/sha256.py", None),
            [
                ("Initial value 0", "6a09e667  = fractional sqrt(2)"),
                ("Round constant 0", "428a2f98  = fractional cbrt(2)"),
                ("SHA256(entropy)", bip39.entropy_digest_hex),
                ("SHA256(public key)", address.sha256_digest.hex()),
            ],
            [
                "<code>printf 'abc' | sha256sum</code> on Linux, or "
                "<code>printf 'abc' | shasum -a 256</code> on macOS, and compare "
                "with the NIST vector <code>ba7816bf...</code>",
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
                "Fetch the list from the BIPs repository yourself, then "
                "<code>sha256sum english.txt</code> on Linux or "
                "<code>shasum -a 256 english.txt</code> on macOS against the "
                "digest above. This project does not ship the file, so the two "
                "come from different places and the comparison means something. "
                "Do this only after satisfying yourself that SHA-256 is correct.",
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
                            'the master fingerprint, four bytes, shown by the device in its settings '
                            '(<a href="bip32.html#values">where this comes from</a>)',
                            'the account xpub for <code>m/84\'/0\'/0\'</code>, which the device exports '
                            'as a long string beginning <code>zpub</code> '
                            '(<a href="bip32.html#values">where this comes from</a>)',
                            'the first receiving address, <code>m/84\'/0\'/0\'/0/0</code>, compared '
                            'character by character on the device\'s own screen '
                            '(<a href="segwit.html#values">how it is built</a>)',
                            "the second and third receiving addresses, indexes 1 and 2 on the same chain",
                            'the first change address, <code>m/84\'/0\'/0\'/1/0</code>, which is a '
                            'different chain and is the one people forget',
                        ]
                    ),
                    paragraph(
                        "Produce the same five values from the toolkit with:"
                    ),
                    render_plain_block(
                        "python3 -m verify_dont_trust derive --dice-file rolls.txt --path \"m/84'/0'/0'/0/0\"\n"
                        "python3 -m verify_dont_trust derive --dice-file rolls.txt --path \"m/84'/0'/0'/0/1\"\n"
                        "python3 -m verify_dont_trust derive --dice-file rolls.txt --path \"m/84'/0'/0'/0/2\"\n"
                        "python3 -m verify_dont_trust derive --dice-file rolls.txt --path \"m/84'/0'/0'/1/0\""
                    ),
                    note(
                        "The master fingerprint and the account xpub are printed by "
                        "every one of those commands, so the first is enough to "
                        "check them."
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
                            (
                                SPECIFICATIONS[key][0],
                                SPECIFICATIONS[key][1],
                                SPECIFICATIONS[key][2],
                                note_text,
                            )
                            for key, note_text in (
                                ("fips180", "SHA-256 and SHA-512, including the million-byte example"),
                                ("fips180page", "the publication record for the document above"),
                                ("cavp", "NIST's validation programme for the SHA family"),
                                ("ripemd", "RIPEMD-160 reference vectors"),
                                ("rfc2104", "the definition of HMAC"),
                                ("fips198", "NIST's version of HMAC"),
                                ("rfc4231", "HMAC test cases 1 to 4, 6 and 7"),
                                ("rfc8018", "the PBKDF2 construction"),
                                ("rfc7914", "PBKDF2-HMAC-SHA256 vectors, section 11"),
                                ("sec2", "the secp256k1 curve parameters"),
                                ("bip39", "9 English vectors, 12, 18 and 24 words"),
                                ("bip39words", "the 2048-word English list"),
                                ("bip32", "4 seed vectors, 17 chains, 16 invalid keys"),
                                ("bip84", "root, account and three bc1q addresses"),
                                ("bip141", "witness programs"),
                                ("bip173", "Bech32 strings and v0 addresses"),
                                ("bip350", "Bech32m, and the v1+ addresses BIP173 got wrong"),
                            )
                        ]
                    ),
                    warning(
                        "One of those is not like the others. Every source above "
                        "is published by the body that defines the standard, "
                        "except RIPEMD-160. Its formal specification is ISO/IEC "
                        "10118-3, which is paywalled and cannot be linked here; "
                        "the page listed is maintained by one of the algorithm's "
                        "three authors at KU Leuven and is the reference "
                        "everybody uses. That is a weaker provenance than a NIST "
                        "publication, and it is worth knowing rather than "
                        "assuming otherwise."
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
                    platform_commands(
                        "curl -sL https://raw.githubusercontent.com/bitcoin/bips/master/bip-0084.mediawiki \\\n"
                        "  | sha256sum",
                        "curl -sL https://raw.githubusercontent.com/bitcoin/bips/master/bip-0084.mediawiki \\\n"
                        "  | shasum -a 256",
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
                    platform_commands(
                        "curl -sL https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt \\\n"
                        "  | sha256sum",
                        "curl -sL https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt \\\n"
                        "  | shasum -a 256",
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
                        "python3 -m verify_dont_trust selftest\n"
                        "python3 -m unittest discover -s tests -t .\n"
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
                    paragraph(
                        "Ten steps. Every command was run before being written "
                        "down, and the output shown is what appeared. Each step "
                        "links to the page that explains why it is there, so no "
                        "step has to be taken on faith."
                    ),
                    note(
                        "Notation: lines in a grey block are typed exactly as "
                        "shown. Lines in a paler block below are what you should "
                        "see back. Where Linux and macOS differ, both are given."
                    ),

                    _step(
                        1,
                        "Download the release, its manifest and its instructions",
                        paragraph(
                            "Four files, on any machine with a network. Download "
                            "<strong>both</strong> archives: the manifest lists "
                            "digests for both, and checking it with one missing "
                            "reports a failure for the file you do not have."
                        ),
                        render_plain_block(
                            "base=https://github.com/orrery/verify-dont-trust/releases/latest/download\n"
                            "\n"
                            "curl -LO $base/verify-dont-trust-0.1.0.tar.gz\n"
                            "curl -LO $base/verify-dont-trust-site-0.1.0.tar.gz\n"
                            "curl -LO $base/MANIFEST.sha256\n"
                            "curl -LO $base/VERIFYING.txt"
                        ),
                        note(
                            "The second archive is this website. On a machine with "
                            "no network you cannot read these pages, so take them "
                            "with you: extract it and open "
                            "<code>index.html</code> in a browser."
                        ),
                        explained_at=("source", "Source Code", "what these archives contain"),
                    ),

                    _step(
                        2,
                        "Check the archive matches the manifest",
                        paragraph(
                            "This detects a file that changed on its way to you. "
                            "It is a checksum, not a signature, so it proves "
                            "nothing about who published it."
                        ),
                        render_plain_block("sha256sum -c MANIFEST.sha256"),
                        paragraph("macOS has no <code>sha256sum</code>. Use:"),
                        render_plain_block("shasum -a 256 -c MANIFEST.sha256"),
                        render_output_block(
                            "verify-dont-trust-0.1.0.tar.gz: OK\n"
                            "verify-dont-trust-site-0.1.0.tar.gz: OK",
                            caption="Anything other than OK: stop, and download again over a different network",
                        ),
                        explained_at=(
                            "first-principles",
                            "First Principles",
                            "why a checksum catches accidents but not people",
                            "checksum",
                        ),
                    ),

                    _step(
                        3,
                        "Check who built it",
                        paragraph(
                            "The archives are built by a public GitHub Actions "
                            "workflow, and GitHub records a signed statement of "
                            "which repository and workflow produced them. If you "
                            "have the GitHub CLI:"
                        ),
                        render_plain_block(
                            "gh attestation verify verify-dont-trust-0.1.0.tar.gz \\\n"
                            "  --repo orrery/verify-dont-trust"
                        ),
                        note(
                            "No <code>gh</code> command? Install it from "
                            "cli.github.com, or skip this step. Skipping is not "
                            "fatal: step 6 does not depend on it. There is "
                            "deliberately no PGP signature; the reasoning is in "
                            "<code>VERIFYING.txt</code>."
                        ),
                    ),

                    _step(
                        4,
                        "Copy the files to removable media",
                        paragraph(
                            "A USB stick. Copy all three files. From here on "
                            "nothing needs a network, and the machine you use "
                            "next should not have one."
                        ),
                        render_plain_block(
                            "cp verify-dont-trust-0.1.0.tar.gz MANIFEST.sha256 VERIFYING.txt /path/to/usb/"
                        ),
                    ),

                    _step(
                        5,
                        "Boot a machine with no network",
                        paragraph(
                            "A Linux live image is the usual choice: it runs from "
                            "the USB stick, keeps nothing after you power it off, "
                            "and starts from a known state rather than from "
                            "whatever your laptop has accumulated. Physically "
                            "disconnect the network cable and switch off Wi-Fi "
                            "before continuing."
                        ),
                        paragraph(
                            "Confirm Python is present and new enough. You need "
                            "3.11 or later, and nothing else at all."
                        ),
                        render_plain_block("python3 --version"),
                        explained_at=("start-here", "Start Here", "what the toolkit needs", "need"),
                    ),

                    _step(
                        6,
                        "Extract it, and read it before running it",
                        paragraph(
                            "51 files, small enough to actually read. Start with "
                            "<code>sha256.py</code>: everything else depends on "
                            "it being right."
                        ),
                        render_plain_block(
                            "tar xzf verify-dont-trust-0.1.0.tar.gz\n"
                            "cd verify-dont-trust-0.1.0\n"
                            "ls"
                        ),
                        render_output_block(
                            "build\nLICENSE\nREADME.md\ntests\nverify_dont_trust"
                        ),
                        explained_at=("source", "Source Code", "what each module does"),
                    ),

                    _step(
                        7,
                        "Fetch the BIP39 word list",
                        paragraph(
                            "The archive does not contain it, on purpose. The "
                            "list is defined by BIP39, and if we handed you a "
                            "copy <em>and</em> the digest to check it against, "
                            "both would have come from us and comparing them "
                            "would prove nothing. Fetch it from the Bitcoin BIPs "
                            "repository so two independent sources have to agree."
                        ),
                        paragraph(
                            "Do this back on the networked machine, and carry the "
                            "file across with the archive."
                        ),
                        render_plain_block(
                            "curl -L https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt \\\n"
                            "  -o english.txt"
                        ),
                        platform_commands(
                            "sha256sum english.txt",
                            "shasum -a 256 english.txt",
                        ),
                        render_output_block(
                            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
                            caption="It must print exactly this. Anything else: do not use the file.",
                        ),
                        paragraph("On the offline machine, put it here:"),
                        render_plain_block(
                            "mkdir -p verify_dont_trust/wordlist\n"
                            "cp /path/to/english.txt verify_dont_trust/wordlist/english.txt"
                        ),
                        note(
                            "Skip this and everything except the BIP39 stages "
                            "still works. The tool will tell you exactly what is "
                            "missing and where to get it."
                        ),
                        explained_at=(
                            "bip39",
                            "BIP39",
                            "what the word list is and why its order matters",
                        ),
                    ),

                    _step(
                        8,
                        "Check every stage against its specification",
                        paragraph(
                            "No virtual environment, no installation. The release "
                            "runs from the directory you extracted it into."
                        ),
                        render_plain_block(
                            "python3 -m unittest discover -s tests -t .\n"
                            "python3 -m verify_dont_trust selftest"
                        ),
                        paragraph(
                            "The tests take about a minute. Selftest prints a line "
                            "per check. If anything reports FAIL, stop and do not "
                            "use this build."
                        ),
                        note(
                            "One check may be skipped rather than passed: the "
                            "RIPEMD-160 comparison against your system's hashlib. "
                            "That is expected on most current systems and is not "
                            "a failure."
                        ),
                        explained_at=(
                            "test-vectors",
                            "Test Vectors",
                            "which published documents these are checked against",
                            "specifications",
                        ),
                    ),

                    _step(
                        9,
                        "Roll your dice, and record them exactly",
                        paragraph(
                            "100 rolls for a 256-bit target. Write them into a "
                            "plain text file as digits 1 to 6, with no spaces, no "
                            "commas and no line breaks. Do not re-roll results "
                            "that look insufficiently random."
                        ),
                        render_plain_block("nano rolls.txt"),
                        explained_at=(
                            "entropy",
                            "Entropy",
                            "why 100, and why you must not discard rolls",
                        ),
                    ),

                    _step(
                        10,
                        "Derive, compare, and destroy the evidence",
                        render_plain_block(
                            "python3 -m verify_dont_trust derive --dice-file rolls.txt --show-intermediates"
                        ),
                        paragraph(
                            "Write down the 24 words and the derivation path. "
                            "Compare the address against a hardware wallet "
                            "restored from the same words. Then power the machine "
                            "off so the live image forgets everything, and destroy "
                            "or wipe the USB stick."
                        ),
                        warning(
                            "Do not pass dice or a mnemonic as a command-line "
                            "argument. It is recorded in your shell history and, "
                            "on many systems, visible to other users through "
                            "<code>ps</code>. Use <code>--dice-file</code>."
                        ),
                        explained_at=(
                            "hardware-wallet",
                            "Hardware Wallet Verification",
                            "what to compare, and what a match does not prove",
                        ),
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


# Every file the package is made of, in dependency order so that reading them
# top to bottom never refers forward. This list is checked against the
# directory on disk, so a new module cannot be added without appearing here.
PACKAGE_FILES = (
    ("verify_dont_trust/__init__.py", "Marks the directory as a package, and refuses to run on a Python older than 3.11"),
    ("verify_dont_trust/roots.py", "Exact integer roots of primes, for deriving constants"),
    ("verify_dont_trust/sha256.py", "SHA-256, from FIPS 180-4"),
    ("verify_dont_trust/sha512.py", "SHA-512, from FIPS 180-4"),
    ("verify_dont_trust/ripemd160.py", "RIPEMD-160, from the reference paper"),
    ("verify_dont_trust/hmac.py", "HMAC, from RFC 2104"),
    ("verify_dont_trust/pbkdf2.py", "PBKDF2, from RFC 8018"),
    ("verify_dont_trust/hashes.py", "double-SHA256 and HASH160"),
    ("verify_dont_trust/entropy.py", "Dice validation, encoding and entropy accounting"),
    ("verify_dont_trust/bip39.py", "Mnemonic encoding and seed derivation"),
    ("verify_dont_trust/secp256k1.py", "Elliptic curve arithmetic"),
    ("verify_dont_trust/base58.py", "Base58 and Base58Check"),
    ("verify_dont_trust/bip32.py", "Hierarchical deterministic keys"),
    ("verify_dont_trust/bech32.py", "Bech32 and Bech32m"),
    ("verify_dont_trust/segwit.py", "Witness programs and addresses"),
    ("verify_dont_trust/pipeline.py", "The whole chain, with every intermediate value"),
    ("verify_dont_trust/vectors/__init__.py", "Loads the published test vector files"),
    ("verify_dont_trust/cli.py", "The offline command-line tool"),
    ("verify_dont_trust/__main__.py", "Entry point for python -m verify_dont_trust"),
)


def source(derivation: WalletDerivation) -> Page:
    """Every file, in full, so the package can be rebuilt from this page alone."""
    file_blocks = []
    for path, description in PACKAGE_FILES:
        file_blocks.append(
            section(
                "file-" + path.split("/")[-1].replace(".", "-"),
                path,
                paragraph(description + "."),
                code(path, None),
            )
        )

    return Page(
        slug="source",
        title="Source Code",
        summary=(
            "Every file the package is made of, complete and in full. Copy them "
            "off this page and you have the toolkit, with nothing downloaded."
        ),
        body="\n".join(
            [
                paragraph(
                    "This page is not a summary or a selection. It is the entire "
                    "package, file by file, each one complete and labelled with "
                    "the path to save it at. If you copy all of them into the "
                    "layout shown below, you have a working copy of the toolkit "
                    "without having downloaded anything or trusted an archive."
                ),
                warning(
                    "That is the point of showing them here rather than only "
                    "linking a repository. A reader who has to fetch code before "
                    "they can read it is being asked to trust the fetch. "
                    "Everything needed is on this page."
                ),
                section(
                    "layout",
                    "Where the files go",
                    paragraph(
                        "Make a directory, put the files in it with exactly these "
                        "names, and run the tool from the directory that contains "
                        "it."
                    ),
                    diagram_block(
                        "somewhere/\n"
                        "  verify_dont_trust/\n"
                        "    __init__.py\n"
                        "    roots.py\n"
                        "    sha256.py\n"
                        "    ... one file per section below ...\n"
                        "    wordlist/\n"
                        "      english.txt\n"
                        "    vectors/\n"
                        "      __init__.py\n"
                        "      *.json"
                    ),
                    paragraph(
                        "Then, from <code>somewhere/</code>:"
                    ),
                    render_plain_block("python3 -m verify_dont_trust selftest"),
                    warning(
                        "The word list is not on this site and is not in the "
                        "release, deliberately. It is defined by BIP39, so if we "
                        "handed you a copy <em>and</em> the digest to check it "
                        "against, both would have come from us and comparing them "
                        "would prove nothing. Fetch it from the Bitcoin BIPs "
                        "repository so that two independent sources have to "
                        "agree."
                    ),
                    platform_commands(
                        "mkdir -p verify_dont_trust/wordlist\n"
                        "curl -L https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt \\\n"
                        "  -o verify_dont_trust/wordlist/english.txt\n"
                        "sha256sum verify_dont_trust/wordlist/english.txt",
                        "mkdir -p verify_dont_trust/wordlist\n"
                        "curl -L https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt \\\n"
                        "  -o verify_dont_trust/wordlist/english.txt\n"
                        "shasum -a 256 verify_dont_trust/wordlist/english.txt",
                    ),
                    render_output_block(
                        "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
                        caption="It must print exactly this. Anything else: do not use the file.",
                    ),
                    note(
                        "The <code>vectors/</code> directory holds the published "
                        "test vectors, each recording the document it came from "
                        'and that document\'s digest. See '
                        '<a href="test-vectors.html#specifications">Test Vectors</a>. '
                        "Without the word list everything except the BIP39 stages "
                        "still runs, and the tool prints these instructions rather "
                        "than a stack trace."
                    ),
                ),
                section(
                    "verified",
                    "This page is checked, not asserted",
                    paragraph(
                        "On every build, the code blocks below are harvested back "
                        "out of the rendered HTML, written into a fresh directory, "
                        "and the test vectors are run against that reconstruction. "
                        "If a file were missing from this page, or truncated, or "
                        "mangled by the highlighter, that run would fail and the "
                        "site would not publish."
                    ),
                    render_plain_block("python3 build/paste_check.py dist"),
                ),
                *file_blocks,
                section(
                    "the-script",
                    "The only JavaScript on this site",
                    paragraph(
                        "It copies text to the clipboard. It computes nothing, and "
                        "every page works without it, since code blocks are "
                        "ordinary selectable text."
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
                        caption="Abridged: the full version only adds the 'Copied' label and its timeout.",
                        kind="javascript",
                    ),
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
