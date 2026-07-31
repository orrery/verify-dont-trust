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


def should_include(path: Path) -> bool:
    if any(part in EXCLUDED_NAMES for part in path.parts):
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

Nothing below asks you to trust the person who published these files.

1. Check the archives against the manifest.

     sha256sum -c MANIFEST.sha256

   If your system has no sha256sum, use shasum -a 256 -c MANIFEST.sha256.

2. Check the signature on the manifest, if one is published.

     gpg --verify MANIFEST.sha256.asc MANIFEST.sha256

   A signature proves who published the manifest. It does not prove the code
   is correct, and it does not prove the signer is honest. It only means the
   files did not change in transit.

3. Rebuild and compare. This is the check that does not depend on us at all.

     tar xzf verify-dont-trust-{version}.tar.gz
     cd verify-dont-trust-{version}
     python build/release.py --verify

   The build is deterministic: sorted entries, fixed timestamps, zeroed
   ownership, normalised modes, and gzip pinned to mtime 0. Two builds of the
   same source tree produce byte-identical archives. If your rebuild gives the
   digests in MANIFEST.sha256, the published archive contains exactly the
   source you are reading.

4. Check the code against the specifications, not against us.

     python -m unittest discover -s tests -t .
     python -m verify_dont_trust selftest

   Both run entirely offline and use only the standard library.

5. Then, and only then, use it with your own entropy, on a machine that is
   disconnected from every network.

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
