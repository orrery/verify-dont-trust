"""Build the static site.

    python build/site.py [output-directory]

What this does, in order:

  1. runs the package on the **published BIP84 test vector** and keeps the
     complete trace;
  2. renders every page, pulling code blocks verbatim out of the real source
     files;
  3. checks the built output against the invariants in ``check.py`` and refuses
     to leave a broken site on disk.

The trace is written alongside the pages as ``trace.json``, so a reader can
diff any value on any page against the record the code produced.

Determinism
-----------
Nothing here reads the clock, the environment or a random number generator.
Given the same source tree, the build produces byte-identical output, which is
what makes the release reproducible.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from verify_dont_trust import vectors  # noqa: E402
from verify_dont_trust.bip39 import verify_wordlist  # noqa: E402
from verify_dont_trust.pipeline import derive_from_mnemonic, to_dictionary  # noqa: E402
from verify_dont_trust.sha256 import sha256_hex  # noqa: E402

from build import check as check_module  # noqa: E402
from build import paste_check  # noqa: E402
from build import usage  # noqa: E402
from build.content import all_pages  # noqa: E402
from build.render import render_page  # noqa: E402

VERSION = "0.1.0"
STYLESHEET = Path(__file__).resolve().parent / "style.css"


def build_digest() -> str:
    """A digest over every source file the build depends on.

    Printed in each page footer so a reader can tell which tree produced the
    values in front of them.
    """
    parts: list[bytes] = []
    for directory in ("verify_dont_trust", "build"):
        root = REPOSITORY_ROOT / directory
        for path in sorted(root.rglob("*")):
            if path.is_file() and path.suffix in (".py", ".json", ".txt", ".css"):
                parts.append(path.relative_to(REPOSITORY_ROOT).as_posix().encode())
                parts.append(path.read_bytes())
    return sha256_hex(b"\x00".join(parts))


def build(output_directory: Path) -> int:
    print(f"verify_dont_trust site build {VERSION}")

    # 1. Produce the values, from a published vector and nothing else.
    bip84 = vectors.load("bip84")
    print(f"  deriving from the published {bip84['specification']} test vector")
    derivation = derive_from_mnemonic(bip84["mnemonic"], bip84["passphrase"])

    if derivation.address != bip84["derivations"][0]["address"]:
        print(
            f"  ABORT: derived {derivation.address}, "
            f"specification says {bip84['derivations'][0]['address']}"
        )
        return 1
    print(f"  address {derivation.address} matches the specification")

    digest = build_digest()
    print(f"  build digest {digest[:16]}...")

    # 2. Render.
    if output_directory.exists():
        shutil.rmtree(output_directory)
    output_directory.mkdir(parents=True)

    pages = all_pages(derivation)
    for page in pages:
        html = render_page(page, VERSION, digest)
        (output_directory / page.filename).write_text(html, encoding="utf-8")
    print(f"  {len(pages)} pages written to {output_directory}")

    shutil.copyfile(STYLESHEET, output_directory / "style.css")

    # Headers a browser ignores when they arrive in a <meta> element, so they
    # have to be set by whoever serves the files. Written out rather than
    # assumed, because a policy nobody applies is not a policy.
    (output_directory / "HEADERS.txt").write_text(
        "Response headers this site expects to be served with.\n"
        "The meta CSP in each page covers what meta can cover; these cannot be\n"
        "set from a document and must be configured on the server.\n"
        "\n"
        "GitHub Pages cannot set custom response headers, so none of the below\n"
        "are applied on the published copy at orrery.github.io. The per-page\n"
        "meta CSP still is. Apply these if you host it yourself.\n"
        "\n"
        "Content-Security-Policy: frame-ancestors 'none'\n"
        "X-Content-Type-Options: nosniff\n"
        "Referrer-Policy: no-referrer\n"
        "Permissions-Policy: accelerometer=(), camera=(), geolocation=(), "
        "gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()\n"
        "Cross-Origin-Opener-Policy: same-origin\n"
        "Cross-Origin-Resource-Policy: same-origin\n"
        "Strict-Transport-Security: max-age=63072000; includeSubDomains\n",
        encoding="utf-8",
    )

    # The word list verification is part of the record too: the site displays
    # the file's digest, so that digest has to come from the code like every
    # other value rather than being typed into a page.
    verification = verify_wordlist()
    trace = to_dictionary(derivation)
    trace["wordlist"] = {
        "sha256": verification.file_sha256,
        "expected_sha256": verification.expected_sha256,
        "word_count": verification.word_count,
        "first_word": verification.first_word,
        "last_word": verification.last_word,
        "is_sorted": verification.is_sorted,
        "prefixes_unique": verification.prefixes_unique,
        "digest_matches": verification.digest_matches,
    }
    (output_directory / "trace.json").write_text(
        json.dumps(trace, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    # 3. Check, and refuse to publish a site that breaks its own claims.
    print("  checking invariants")
    # The runnable examples print real values, so those outputs are part of
    # what the code produced and belong in the traced-values set alongside the
    # derivation and the published vectors.
    known = check_module.gather_known_values(
        [
            trace,
            *[
                vectors.load(name)
                for name in ("bip39_english", "bip32", "bip84", "bech32", "hashes")
            ],
            usage.traceable_text(usage.all_examples()),
        ]
    )
    report = check_module.check_directory(output_directory, known)
    exit_code = check_module.print_report(report)

    if exit_code != 0:
        print("  build FAILED; the output does not satisfy the site's own claims")
        return exit_code

    # The site tells readers to copy a block and run it. Check that they can,
    # by doing it: every runnable block is written to a file and executed in a
    # separate process, and its output compared with what the page displays.
    print("  pasting every copyable script into a file and running it")
    if paste_check.main([str(output_directory)]) != 0:
        print("  build FAILED; a block the site says is copyable does not run")
        return 1

    print("  build ok")
    return 0


def main() -> int:
    output_directory = Path(sys.argv[1]) if len(sys.argv) > 1 else REPOSITORY_ROOT / "dist"
    return build(output_directory)


if __name__ == "__main__":
    raise SystemExit(main())
