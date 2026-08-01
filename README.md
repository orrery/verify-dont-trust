# Verify, Don't Trust

An auditable path from physical dice rolls to a Bitcoin address, with every
intermediate value exposed and every stage checked against a published
specification.

This is not a wallet generator. It is a verification system for people who
already practise self-custody and want to prove, rather than assume, that
their entropy, seed words, public keys and receiving address are
mathematically connected.

```
100 D6 rolls -> SHA-256 -> 24-word BIP39 mnemonic -> BIP39 seed
  -> BIP32 m/84'/0'/0'/0/0 -> secp256k1 public key -> P2WPKH -> bc1q address
  -> comparison against a hardware wallet
```

## The claim this project makes

> You should not have to trust this project either.

So every stage provides the relevant specification, a minimal readable
implementation, its intermediate values, published test vectors, and at least
one way to check the result using something that is not us.

## Two rules

**1. The website executes nothing.**

There is no JavaScript that computes anything, no WebAssembly, and **no input
fields anywhere**. There is nowhere to type a secret, even by accident. Every
number on the site was produced by the Python in this repository at build time,
from published test vectors, and baked into static HTML. The build refuses to
publish a page that breaks this.

**2. Never type a secret into a website.**

> Never enter a real seed phrase, passphrase, private key or private dice
> sequence into an online website, including this one.

For real verification, download the offline toolkit, read it, and run it on an
air-gapped machine.

## The site

Published from `main` at <https://orrery.github.io/verify-dont-trust/>.

It is built by GitHub Actions from the source in this repository, not committed
as HTML. That is deliberate: a checked-in site would have to be taken on trust,
whereas a built one can be reproduced with `make site` and diffed against what
is live. The workflow refuses to deploy if the build's invariants fail.

One limitation worth stating rather than glossing over. GitHub Pages cannot set
custom response headers, so the ones in `dist/HEADERS.txt` (`frame-ancestors`,
`X-Content-Type-Options`, `Permissions-Policy` and the rest) are **not** applied
there. The per-page `Content-Security-Policy` in each document's `<meta>` still
is, which is what stops the page fetching anything. If you host it yourself,
apply those headers.

## Getting started

Every step below was run from an empty directory before being written down, and
the `quickstart` CI job runs exactly these commands on Linux and macOS on every
push, so they cannot quietly stop working.

```
git clone https://github.com/orrery/verify-dont-trust.git
cd verify-dont-trust

python3 --version                 # 3.11 or later
python3 -m venv .venv             # installs nothing; there are no dependencies
. .venv/bin/activate              # Windows: .venv\Scripts\activate

pip list                          # should show pip and nothing else

make wordlist                     # fetch the BIP39 list from the BIPs repo

python -m unittest discover -s tests -t .   # ~1 minute
python -m verify_dont_trust selftest
python build/site.py                        # rebuilds the site into dist/
```

Run these from the repository root. `python -m verify_dont_trust` finds the
package because it is in the current directory; from anywhere else you get
`No module named verify_dont_trust`. Nothing is installed system-wide, which is
deliberate.

The virtual environment is optional, since the project has no dependencies. It
is worth making anyway: it pins which interpreter you are using. On Debian and
Ubuntu `python3 -m venv` may first need `apt install python3-venv`, which is the
only package this project will ever ask you to install, and only to create the
empty environment.

## The BIP39 word list is not in this repository

`make wordlist` fetches it from the Bitcoin BIPs repository and checks it
against the digest published in `verify_dont_trust/bip39.py`.

It is left out on purpose. The list is defined by BIP39, not by this project.
Shipping our own copy *and* the digest to check it against would be circular:
both would have come from us, and a tampered list would arrive with a matching
tampered digest. The check only means something when the file and the digest
come from different places.

Without it, everything except the BIP39 stages still runs, and the tool prints
the commands to obtain and verify it rather than a stack trace.

## Requirements

Python 3.11 or later. Nothing else: no `pip install`, no `node_modules`, no
package manager. Runs from a clean Linux live environment.

## Usage

```
make test        # 300 tests against published vectors, stdlib unittest
make selftest    # check every stage without the test suite
make site        # build the static site into dist/
make release     # reproducible archives into release/
make verify      # build twice, confirm the archives are byte-identical
make check       # all of the above
```

Deriving from a published test vector, which controls no funds:

```
python -m verify_dont_trust derive --vector bip84 --show-intermediates
```

Deriving from your own dice, offline:

```
python -m verify_dont_trust derive --dice-file rolls.txt --show-intermediates
```

> Passing a real dice sequence or mnemonic as a command-line argument records
> it in your shell history, and on many systems makes it visible to other users
> via `ps`. Prefer `--dice-file` on a machine you will wipe.

## How to verify this project itself

Nothing below asks you to trust whoever published it.

1. **Check the code against its specifications, not against us.**
   `make selftest` checks every stage against NIST, RFC and BIP vectors that
   were transcribed from published documents; each vector file records the
   source URL and the SHA-256 of the document it came from.

2. **Check the constants are derived, not pasted.** SHA-256's round constants
   are recomputed here from the cube roots of the first 64 primes using exact
   integer arithmetic, and compared against FIPS 180-4. Same for SHA-512 and
   RIPEMD-160. No table of magic numbers is taken on faith.

3. **Rebuild and compare.** `make verify` builds the release twice and confirms
   the archives are byte-identical. If your rebuild matches the published
   manifest, the archive contains exactly the source you are reading.

4. **Reproduce any value on any page.** Every page footer names the command
   that regenerates its values. The site ships `trace.json`, the complete
   record the build rendered from.

5. **Check the vectors themselves, not our transcription.** Every page links
   the specification its values were checked against, and the Test Vectors page
   publishes the SHA-256 of each source document that was parsed, so you can
   fetch the same file and confirm you are reading what we read.

## What verification proves, and what it does not

| Proves | Does not prove |
| --- | --- |
| the arithmetic matches its specification | your entropy was unpredictable |
| your words encode your entropy | your secret was never exposed |
| your address is controlled by that seed | the signing firmware is honest |
| two implementations agree | the device signs only what it displays |
| | your backup cannot be stolen |

These are different problems needing different answers. Conflating them is how
people end up confident and broke.

## Layout

```
verify_dont_trust/     the auditable package, standard library only
  roots.py             exact integer roots, for deriving constants
  sha256.py sha512.py ripemd160.py hmac.py pbkdf2.py hashes.py
  entropy.py bip39.py secp256k1.py base58.py bip32.py bech32.py segwit.py
  pipeline.py          the whole chain, with every intermediate value
  cli.py               the offline tool
  vectors/             published test vectors, each with its provenance
  wordlist/english.txt the official BIP39 English list
build/                 the static site generator and release pipeline
tests/                 300 tests, stdlib unittest
```

Multisig, output descriptors and PSBT verification come after this slice.
`multisig.py`, `descriptor.py` and `psbt.py` are deliberately absent rather
than stubbed.

## A note on RIPEMD-160

OpenSSL 3.0 moved RIPEMD-160 into a legacy provider that is not loaded by
default, so on many current systems `hashlib.new("ripemd160")` fails and
`openssl dgst -ripemd160` fails with it. Bitcoin puts RIPEMD-160 in the middle
of every address, so it is load-bearing for your money, and the convenient way
to double-check it is often simply absent. The test suite skips that comparison
where it is unavailable and says so. What is left is what should have been used
all along: published vectors and an implementation you can read.

## A note on side channels

`secp256k1.py` is not resistant to timing or power analysis. Scalar
multiplication branches on the bits of the key, and clarity was chosen over
constant-time execution deliberately. That is an acceptable trade for reading
and checking on an air-gapped machine you control. Do not lift it into a
signing service.

## Licence

Code: MIT. Prose: CC BY-SA 4.0. See `LICENSE`.
