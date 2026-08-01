"""Copy every block off the built site, paste it into a file, and run it.

The site puts a Copy button on a block to say: this text can be pasted and
used. That is a promise, and this module is what keeps it. Every block with a
Copy button is accounted for individually. Nothing is skipped quietly.

The rule
--------
A Copy button means the text is usable as-is. Extracts and diagrams therefore
do not get one: an extract refers to names defined above it, and a diagram is a
picture. The renderer enforces that half; this module enforces the other, that
everything which does carry a button actually works.

How each kind is checked
------------------------
``script``   Written to a real file and run in a subprocess, from a directory
             that is not the repository. Its output is compared against the
             Output block the page shows underneath it.

``file``     Written out and byte-compiled on its own, then all the files
             together are assembled into a package and the published test
             vectors are run against that reconstruction. A file missing from
             the site, truncated, or mangled by the highlighter fails here.

``shell``    Parsed with ``bash -n``, then executed unless it matches one of
             the stated reasons below. A block that is neither executed nor
             covered by a reason is a failure. That is what stops an unrunnable
             command being added quietly.

Running a source string through ``exec`` inside the build, which ``usage.py``
does, is a weaker check: it shares the interpreter, the imports and the working
directory. Writing the file and running it is what a reader actually does, and
it catches escaping that survives ``exec`` but not a file.
"""

from __future__ import annotations

import html
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent

FIGURE = re.compile(
    r'<figure class="code[^"]*" data-kind="([^"]+)"([^>]*)>(.*?)</figure>', re.DOTALL
)
CODE_TEXT = re.compile(r'<pre class="code-text"><code>(.*?)</code></pre>', re.DOTALL)
SPAN = re.compile(r"</?span[^>]*>")
CAPTION = re.compile(r'<p class="code-caption">(.*?)</p>', re.DOTALL)
SOURCE_PATH = re.compile(r'data-source-path="([^"]+)"')

RUNNABLE_KINDS = {"script", "file", "shell", "javascript"}

# A shell block is executed unless it matches one of these. Each entry is a
# statement about the command rather than an excuse: a block matching none of
# them is executed, and if it then fails, the check fails and says so.
NOT_EXECUTED_REASONS: tuple[tuple[str, str], ...] = (
    ("curl ", "reaches the network, which the offline toolkit must never require"),
    ("git clone", "reaches the network"),
    ("make wordlist", "reaches the network by design, and has its own CI step"),
    ("gh attestation", "reaches the network and needs the GitHub CLI"),
    ("nano ", "opens an interactive editor"),
    ("sha256sum -c", "checks a manifest that only exists beside a downloaded release"),
    ("shasum -a 256 -c", "checks a manifest that only exists beside a downloaded release"),
    ("tar xzf", "extracts a release archive that is not present here"),
    ("cp /path/to", "uses a placeholder path the reader substitutes"),
    ("cp verify-dont-trust", "operates on a downloaded release archive"),
    ("base=https://", "sets a variable used by the download commands above it"),
    ("build/site.py", "would rebuild the site from inside the site build"),
    # Without this the checker executes itself, which recurses until the build
    # times out. Found exactly that way.
    ("build/paste_check.py", "is this check; running it from inside itself recurses"),
    ("make ", "invokes the build, which is what is running this check"),
    ("-m unittest", "is the test suite, which CI runs directly rather than through here"),
    ("derive --dice-file", "needs a dice file that the reader supplies"),
    ("build/release.py", "builds a release, which CI does in its own job"),
    ("mkdir -p verify_dont_trust/wordlist", "is part of the word list fetch, which reaches the network"),
    ("somewhere/", "is a directory layout, not a command"),
    ("english.txt", "operates on the word list, which the reader has just fetched"),
    ("python -m", "runs inside the virtual environment created two blocks earlier"),
    ("cp /path", "uses a placeholder path the reader substitutes"),
    ("python3 --version", "reports the interpreter version and is checked by the quickstart job"),
    ("python3 -m venv", "creates a virtual environment, which the quickstart job does"),
    (".venv/bin/activate", "activates a virtual environment created by the previous block"),
    ("pip list", "lists an environment created by the previous block"),
)


@dataclass
class Block:
    page: str
    index: int
    kind: str
    caption: str
    text: str
    copyable: bool
    source_path: str | None = None
    disposition: str = ""
    detail: str = ""


@dataclass
class Report:
    blocks: list[Block] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    def fail(self, block: Block, message: str) -> None:
        self.problems.append(f"{block.page} block {block.index}: {message}")

    @property
    def passed(self) -> bool:
        return not self.problems

    def counts(self) -> dict[str, int]:
        totals: dict[str, int] = {}
        for block in self.blocks:
            totals[block.disposition] = totals.get(block.disposition, 0) + 1
        return totals


def clipboard_text(fragment: str) -> str:
    """Exactly what the Copy button would put on the clipboard."""
    match = CODE_TEXT.search(fragment)
    if not match:
        return ""
    return html.unescape(SPAN.sub("", match.group(1)))


def blocks_on(page: Path) -> list[Block]:
    text = page.read_text(encoding="utf-8")
    found: list[Block] = []
    for index, (kind, attributes, fragment) in enumerate(FIGURE.findall(text)):
        caption_match = CAPTION.search(fragment)
        source_match = SOURCE_PATH.search(attributes)
        found.append(
            Block(
                page=page.name,
                index=index,
                kind=kind,
                caption=html.unescape(
                    SPAN.sub("", caption_match.group(1)) if caption_match else ""
                ).strip(),
                text=clipboard_text(fragment),
                copyable="data-copy" in fragment,
                source_path=source_match.group(1) if source_match else None,
            )
        )
    return found


def run_file(script: str, name: str, workspace: Path):
    path = workspace / name
    path.write_text(script, encoding="utf-8")
    return subprocess.run(
        [sys.executable, str(path)],
        capture_output=True,
        text=True,
        cwd=workspace,
        timeout=300,
        env={"PYTHONPATH": str(REPOSITORY_ROOT), "PATH": "/usr/bin:/bin"},
    )


def check_script(block: Block, expected: str | None, workspace: Path, report: Report) -> None:
    """Paste it into a file, run it, and compare with what the page shows."""
    finished = run_file(block.text, "pasted.py", workspace)
    if finished.returncode != 0:
        block.disposition = "FAILED"
        last = finished.stderr.strip().splitlines()
        report.fail(block, f"does not run: {last[-1] if last else 'no stderr'}")
        return

    if expected is not None and finished.stdout.rstrip("\n") != expected.rstrip("\n"):
        block.disposition = "FAILED"
        report.fail(block, "runs, but prints something other than the page shows")
        return

    block.disposition = "ran"
    block.detail = "output matches the page" if expected is not None else "no output block"


def check_file(block: Block, workspace: Path, report: Report) -> None:
    """Byte-compile it alone, so a truncated file cannot pass unnoticed."""
    if not block.source_path:
        block.disposition = "FAILED"
        report.fail(block, "is a complete file but does not say where to save it")
        return

    target = workspace / "compile" / block.source_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(block.text, encoding="utf-8")

    finished = subprocess.run(
        [sys.executable, "-m", "py_compile", str(target)],
        capture_output=True,
        text=True,
        timeout=120,
        env={"PATH": "/usr/bin:/bin"},
    )
    if finished.returncode != 0:
        block.disposition = "FAILED"
        last = finished.stderr.strip().splitlines()
        report.fail(block, f"does not compile: {last[-1] if last else 'unknown'}")
        return

    block.disposition = "compiled"
    block.detail = block.source_path


def check_javascript(block: Block, report: Report) -> None:
    """Syntax-check it with node, if node is here.

    This is the script the page itself already runs, so it is checked rather
    than executed: running it outside a browser would fail on `document`,
    which says nothing about whether it is correct.
    """
    node = shutil.which("node")
    if not node:
        block.disposition = "parsed"
        block.detail = "no JavaScript engine available to check it"
        return

    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as handle:
        handle.write(block.text)
        path = handle.name

    finished = subprocess.run(
        [node, "--check", path], capture_output=True, text=True, timeout=60
    )
    Path(path).unlink(missing_ok=True)

    if finished.returncode != 0:
        block.disposition = "FAILED"
        report.fail(block, f"is not valid JavaScript: {finished.stderr.strip()[:120]}")
        return

    block.disposition = "compiled"
    block.detail = "valid JavaScript, checked with node --check"


def reason_not_to_execute(text: str) -> str | None:
    for marker, reason in NOT_EXECUTED_REASONS:
        if marker in text:
            return reason
    return None


def check_shell(block: Block, workspace: Path, report: Report) -> None:
    """Parse it, then run it unless there is a stated reason not to."""
    bash = shutil.which("bash")
    if bash:
        parsed = subprocess.run(
            [bash, "-n"], input=block.text, capture_output=True, text=True, timeout=60
        )
        if parsed.returncode != 0:
            block.disposition = "FAILED"
            report.fail(block, f"is not valid shell: {parsed.stderr.strip()[:120]}")
            return

    reason = reason_not_to_execute(block.text)
    if reason:
        block.disposition = "parsed"
        block.detail = reason
        return

    if not bash:
        block.disposition = "parsed"
        block.detail = "no bash available to run it"
        return

    # The interpreter this is running under satisfies the version the site
    # states as a prerequisite, so put it first on the path. Testing a
    # documented command against a Python the documentation explicitly
    # excludes would be testing the wrong thing; the version guard in
    # verify_dont_trust/__init__.py is what covers the too-old case.
    interpreter_directory = str(Path(sys.executable).parent)
    finished = subprocess.run(
        [bash, "-c", block.text],
        capture_output=True,
        text=True,
        cwd=REPOSITORY_ROOT,
        timeout=600,
        env={
            "PATH": f"{interpreter_directory}:/usr/bin:/bin:/usr/local/bin",
            "HOME": str(workspace),
        },
    )
    if finished.returncode != 0:
        block.disposition = "FAILED"
        last = (finished.stderr or finished.stdout).strip().splitlines()
        report.fail(
            block,
            "is offered as a command but fails when run: "
            f"{last[-1] if last else 'no output'}. Either fix it, or add an entry "
            "to NOT_EXECUTED_REASONS stating why it cannot run here.",
        )
        return

    block.disposition = "executed"
    block.detail = block.text.splitlines()[0][:48]


def reconstruct_package(blocks: list[Block], workspace: Path, report: Report) -> int:
    """Rebuild the package from the pages and run the published vectors."""
    harvested = {b.source_path: b.text for b in blocks if b.kind == "file" and b.source_path}
    if not harvested:
        report.problems.append("no complete files were published on any page")
        return 0

    target = workspace / "reconstructed"
    for path, contents in harvested.items():
        destination = target / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(contents, encoding="utf-8")

    # Data rather than code. The word list is fetched from the BIPs repository
    # rather than published here, so it is copied in from wherever the build
    # already put it.
    wordlist = REPOSITORY_ROOT / "verify_dont_trust" / "wordlist" / "english.txt"
    if wordlist.is_file():
        destination = target / "verify_dont_trust" / "wordlist" / "english.txt"
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(wordlist.read_bytes())

    vectors_target = target / "verify_dont_trust" / "vectors"
    vectors_target.mkdir(parents=True, exist_ok=True)
    for json_file in (REPOSITORY_ROOT / "verify_dont_trust" / "vectors").glob("*.json"):
        (vectors_target / json_file.name).write_bytes(json_file.read_bytes())

    finished = subprocess.run(
        [sys.executable, "-m", "verify_dont_trust", "selftest"],
        capture_output=True,
        text=True,
        cwd=target,
        timeout=900,
        env={"PATH": "/usr/bin:/bin"},
    )
    if finished.returncode != 0 or "checks passed" not in finished.stdout:
        tail = (finished.stderr or finished.stdout).strip().splitlines()
        report.problems.append(
            "the package rebuilt from these pages does not pass its own vectors:\n"
            + "\n".join(f"      {line}" for line in tail[-6:])
        )
    return len(harvested)


def expected_output_for(page_blocks: list[Block], index: int) -> str | None:
    if index + 1 >= len(page_blocks):
        return None
    following = page_blocks[index + 1]
    return following.text if following.kind == "output" else None


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    positional = [a for a in argv if not a.startswith("--")]
    output_directory = Path(positional[0] if positional else "dist")
    verbose = "--verbose" in argv

    pages = sorted(output_directory.glob("*.html"))
    if not pages:
        print(f"  no pages in {output_directory}")
        return 1

    report = Report()

    with tempfile.TemporaryDirectory() as directory:
        workspace = Path(directory)

        for page in pages:
            page_blocks = blocks_on(page)
            for index, block in enumerate(page_blocks):
                if not block.copyable:
                    # Nothing is promised about a block with no Copy button, but
                    # it must not be a kind that implies it can be used as-is.
                    if block.kind in {"script", "file"}:
                        report.fail(block, f"is a {block.kind} but offers no Copy button")
                    continue

                report.blocks.append(block)

                if block.kind not in RUNNABLE_KINDS:
                    block.disposition = "FAILED"
                    report.fail(
                        block,
                        f"has a Copy button but its kind is {block.kind!r}. A Copy "
                        "button promises the text can be pasted and used.",
                    )
                    continue

                if not block.text.strip():
                    if block.kind == "file":
                        # __init__.py is empty on purpose: it marks a directory
                        # as a package and has nothing to say.
                        block.disposition = "compiled"
                        block.detail = f"{block.source_path} is intentionally empty"
                        continue
                    block.disposition = "FAILED"
                    report.fail(block, "is copyable but empty")
                    continue

                if block.kind == "javascript":
                    check_javascript(block, report)
                elif block.kind == "script":
                    check_script(block, expected_output_for(page_blocks, index), workspace, report)
                elif block.kind == "file":
                    check_file(block, workspace, report)
                else:
                    check_shell(block, workspace, report)

        harvested = reconstruct_package(report.blocks, workspace, report)

    for block in report.blocks:
        if not block.disposition:
            report.fail(block, "was never checked")

    counts = report.counts()
    print(f"  {len(report.blocks)} copyable block(s), every one accounted for:")
    for disposition in ("ran", "compiled", "executed", "parsed", "FAILED"):
        if counts.get(disposition):
            print(f"      {counts[disposition]:>3}  {disposition}")
    print(f"  {harvested} complete file(s) rebuilt into a package that passes its own vectors")

    if verbose:
        print()
        for block in report.blocks:
            first_line = block.text.splitlines()[0][:58] if block.text.splitlines() else ""
            print(f"    [{block.disposition:8}] {block.page} #{block.index} ({block.kind})")
            print(f"               {block.caption[:58] or first_line}")
            if block.detail:
                print(f"               {block.detail}")

    if not report.passed:
        print(f"\n  {len(report.problems)} problem(s):")
        for problem in report.problems:
            print(f"    {problem}")
        return 1

    print("  no block was skipped without a stated reason")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
