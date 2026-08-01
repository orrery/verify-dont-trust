"""Build a reproducible release.

    python build/release.py [output-directory]

Produces, under ``release/``:

    verify-dont-trust-<version>.tar.gz    the offline toolkit: source, word
                                          list, vectors, tests, README
    verify-dont-trust-site-<version>.tar.gz   the static site
    MANIFEST.txt                          SHA-256 and SHA-512 of each archive
    VERIFYING.txt                         how to check all of the above

Reproducibility
---------------
Two builds of the same source tree must produce byte-identical archives, so
that anyone can rebuild and compare rather than trusting the file we published.
Gzip and tar both leak non-determinism by default, so every source of it is
pinned:

  * entries are added in sorted order, not filesystem order;
  * every mtime is set to a fixed timestamp;
  * uid, gid, uname and gname are zeroed;
  * file modes are normalised to 0644, directories to 0755;
  * gzip is given ``mtime=0`` and written through a fixed compression level.

The remaining input is the source tree itself. ``python build/release.py``
twice in a row, or on two different machines, should give the same digests, and
``--verify`` checks exactly that by building twice and comparing.
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import shutil
import sys
import tarfile
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from build.site import VERSION, build  # noqa: E402

# A fixed point in time for every archive entry. Any constant would do; this
# one is chosen to be recognisably deliberate rather than "now".
FIXED_TIMESTAMP = 1600000000

TOOLKIT_CONTENTS = (
    "verify_dont_trust",
    "tests",
    "README.md",
    "LICENSE",
)

EXCLUDED_NAMES = {"__pycache__", ".DS_Store", ".git"}
EXCLUDED_SUFFIXES = {".pyc", ".pyo"}

# The BIP39 word list is defined by BIP39 and belongs to the BIPs repository.
# Putting it in this archive would mean a reader checking it against the digest
# in bip39.py was comparing two files that both came from us, which proves
# nothing. They fetch it from the source instead; VERIFYING.txt says how.
EXCLUDED_PATHS = {"verify_dont_trust/wordlist/english.txt"}


def should_include(path: Path) -> bool:
    if any(part in EXCLUDED_NAMES for part in path.parts):
        return False
    if path.as_posix() in EXCLUDED_PATHS:
        return False
    return path.suffix not in EXCLUDED_SUFFIXES


def normalise(info: tarfile.TarInfo) -> tarfile.TarInfo:
    """Strip everything that would differ between two machines."""
    info.mtime = FIXED_TIMESTAMP
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mode = 0o755 if info.isdir() else 0o644
    return info


def collect(root: Path, names: tuple[str, ...]) -> list[tuple[Path, str]]:
    """Every file to archive, as (absolute path, name inside the archive)."""
    found: list[tuple[Path, str]] = []
    for name in names:
        source = root / name
        if source.is_file():
            found.append((source, name))
        elif source.is_dir():
            for path in source.rglob("*"):
                if path.is_file() and should_include(path.relative_to(root)):
                    found.append((path, path.relative_to(root).as_posix()))
    # Sorting by archive name is what makes the ordering machine-independent.
    return sorted(found, key=lambda pair: pair[1])


def write_archive(
    destination: Path, entries: list[tuple[Path, str]], prefix: str
) -> bytes:
    """Write a deterministic .tar.gz and return its bytes."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for source, name in entries:
            info = archive.gettarinfo(str(source), arcname=f"{prefix}/{name}")
            normalise(info)
            with source.open("rb") as handle:
                archive.addfile(info, handle)

    # gzip's own header carries an mtime and the original filename; both are
    # pinned so the compressed bytes depend only on the tar content.
    compressed = io.BytesIO()
    with gzip.GzipFile(
        filename="", mode="wb", fileobj=compressed, compresslevel=9, mtime=0
    ) as zipped:
        zipped.write(raw.getvalue())

    payload = compressed.getvalue()
    destination.write_bytes(payload)
    return payload


def digests(payload: bytes) -> tuple[str, str]:
    """SHA-256 and SHA-512, using the standard library.

    Deliberately ``hashlib`` and not our own implementation: a release manifest
    a reader checks with ``sha256sum`` should be produced by something other
    than the code being shipped, so that a bug in ours cannot make a corrupted
    archive look correct.
    """
    return hashlib.sha256(payload).hexdigest(), hashlib.sha512(payload).hexdigest()


VERIFYING_TEXT = """\
Verifying this release
======================

Nothing below asks you to trust the person who published these files. Every
step says exactly what to type and what you should see.

Throughout: lines you type start at the left margin. Everything is run from the
directory you downloaded the files into.


1. Check the archives against the manifest
------------------------------------------

The manifest covers both archives, the toolkit and the website. Download both,
or this step reports a failure for the one you are missing.

On Linux:

    sha256sum -c MANIFEST.sha256

On macOS, which has no sha256sum:

    shasum -a 256 -c MANIFEST.sha256

You should see, for each archive:

    verify-dont-trust-{version}.tar.gz: OK
    verify-dont-trust-site-{version}.tar.gz: OK

Anything other than OK means the file you have is not the file that was
published. Stop, and download it again over a different network.

This proves the file did not change on its way to you. It proves nothing about
whether the code is correct. Step 4 is where you check that.


2. Check who built it
---------------------

These archives are built by a GitHub Actions workflow, and GitHub records a
signed statement of which repository and which workflow produced them. Check
it with the GitHub CLI:

    gh attestation verify verify-dont-trust-{version}.tar.gz \\
      --repo orrery/verify-dont-trust

You should see "Verification succeeded!" and an exit code of 0. A file that was
not attested exits non-zero with an HTTP 404. Note that gh prints nothing at
all when its output is piped rather than shown in a terminal, so check the exit
code if you see no message.

If you do not have the gh command, install it from https://cli.github.com or
skip this step. Skipping it is not fatal: step 3 does not depend on it.

There is no PGP signature. Some projects publish one; this one does not,
because a PGP key is only as good as your ability to confirm it is the right
key, and that confirmation usually reduces to trusting the same website that
served you the key. The attestation above is checked against GitHub's
transparency log rather than against a key you were handed. If that reasoning
does not satisfy you, step 3 is the one that does not require trusting anybody.


3. Rebuild it and compare
-------------------------

This is the check that depends on nobody. The build is deterministic, so
building the same source twice gives byte-identical archives.

    tar xzf verify-dont-trust-{version}.tar.gz
    cd verify-dont-trust-{version}
    python3 build/release.py --verify

You should see:

    Reproducible: two builds produced byte-identical archives.

Then compare what you built against what you downloaded:

    sha256sum release/verify-dont-trust-{version}.tar.gz

on Linux, or:

    shasum -a 256 release/verify-dont-trust-{version}.tar.gz

on macOS. The digest should match the line in MANIFEST.sha256 you checked in
step 1. If it does, the archive you downloaded contains exactly the source you
are now reading, and no signature was needed to establish it.


4. Fetch the BIP39 word list
----------------------------

This archive does not contain it. The list is defined by BIP39, and if it were
shipped here then checking it against the digest in verify_dont_trust/bip39.py
would be circular: both would have come from the same place. Fetch it from the
Bitcoin BIPs repository so that two independent sources have to agree.

On a machine with a network:

    curl -L https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt \\
      -o english.txt

    sha256sum english.txt        # Linux
    shasum -a 256 english.txt    # macOS

It must print:

    2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda

Carry it across with the archive and put it at:

    verify-dont-trust-{version}/verify_dont_trust/wordlist/english.txt

If you skip this, everything except the BIP39 stages still works, and the tool
will tell you exactly what is missing and where to get it.


5. Check the code against the specifications
--------------------------------------------

Still inside the extracted directory:

    python3 -m unittest discover -s tests -t .
    python3 -m verify_dont_trust selftest

The first takes about a minute. The second prints a line per check and ends
with a count. Both run entirely offline and use only the standard library, so
there is nothing to install and nothing to configure.

If selftest reports any FAIL, do not use this build.

One check may be skipped rather than passed: the RIPEMD-160 comparison against
your system's hashlib. OpenSSL 3.x moves RIPEMD-160 to a legacy provider that
is often not loaded, so the comparison is simply unavailable on many machines.
That is expected. The published reference vectors still run and still pass.


6. Only then, use it with your own entropy
-------------------------------------------

On a machine that is disconnected from every network:

    python3 -m verify_dont_trust derive --dice-file rolls.txt --show-intermediates

where rolls.txt contains your 100 dice rolls as digits 1 to 6, with no spaces,
no commas and no line breaks.

Passing rolls on the command line instead would record them in your shell
history and, on many systems, make them visible to other users through ps.


What none of this proves
------------------------

That the specifications are sound. That your machine is clean. That your
entropy was unpredictable. That your backup is safe. Those are separate
problems, and no checksum addresses any of them.
"""


def build_release(output_directory: Path, quiet: bool = False) -> dict[str, str]:
    """Build both archives and the manifest. Returns name -> sha256."""
    say = (lambda *_: None) if quiet else print

    say(f"verify_dont_trust release {VERSION}")

    site_directory = output_directory / f"site-{VERSION}"
    with contextlib.redirect_stdout(io.StringIO() if quiet else sys.stdout):
        site_status = build(site_directory)
    if site_status != 0:
        raise SystemExit("site build failed; refusing to make a release")

    output_directory.mkdir(parents=True, exist_ok=True)
    prefix = f"verify-dont-trust-{VERSION}"

    toolkit_entries = collect(REPOSITORY_ROOT, TOOLKIT_CONTENTS)
    # The build directory ships too: a reader cannot check a reproducible build
    # without the code that performs it.
    toolkit_entries += collect(REPOSITORY_ROOT, ("build",))
    toolkit_entries = sorted(set(toolkit_entries), key=lambda pair: pair[1])

    site_entries = sorted(
        (
            (path, path.relative_to(site_directory).as_posix())
            for path in site_directory.rglob("*")
            if path.is_file()
        ),
        key=lambda pair: pair[1],
    )

    manifest: dict[str, str] = {}
    lines: list[str] = []

    for name, entries, archive_prefix in (
        (f"{prefix}.tar.gz", toolkit_entries, prefix),
        (f"verify-dont-trust-site-{VERSION}.tar.gz", site_entries, f"{prefix}-site"),
    ):
        payload = write_archive(output_directory / name, entries, archive_prefix)
        sha256, sha512 = digests(payload)
        manifest[name] = sha256
        lines.append(f"{sha256}  {name}")
        say(f"  {name}")
        say(f"    {len(entries)} files, {len(payload):,} bytes")
        say(f"    sha256 {sha256}")
        say(f"    sha512 {sha512[:64]}...")

    (output_directory / "MANIFEST.sha256").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    (output_directory / "VERIFYING.txt").write_text(
        VERIFYING_TEXT.format(version=VERSION), encoding="utf-8"
    )
    shutil.rmtree(site_directory)

    say(f"  manifest and instructions written to {output_directory}")
    return manifest


def verify_reproducible() -> int:
    """Build twice into scratch directories and compare the digests."""
    import tempfile

    print("Building twice to check reproducibility.")
    with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
        one = build_release(Path(first), quiet=True)
        two = build_release(Path(second), quiet=True)

    ok = True
    for name in sorted(set(one) | set(two)):
        matched = one.get(name) == two.get(name)
        ok = ok and matched
        print(f"  [{'ok  ' if matched else 'FAIL'}] {name}")
        print(f"           {one.get(name)}")
        if not matched:
            print(f"           {two.get(name)}")

    print()
    if ok:
        print("Reproducible: two builds produced byte-identical archives.")
        return 0
    print("NOT reproducible: the archives differ between builds.")
    return 1


def main() -> int:
    arguments = sys.argv[1:]
    if "--verify" in arguments:
        return verify_reproducible()

    output_directory = (
        Path(arguments[0]) if arguments else REPOSITORY_ROOT / "release"
    )
    build_release(output_directory)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
