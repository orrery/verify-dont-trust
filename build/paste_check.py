"""Copy every code block off the built site, paste it into a file, and run it.

The site tells readers to copy a block and run it. That promise is only worth
something if somebody actually does it, so this does, mechanically, for every
copyable block on every page.

What it does
------------
For each page in the built site it finds every block that carries a Copy
button, takes the text exactly as the clipboard would receive it, writes it to
a real file, and runs it in a subprocess from a directory that is not the
repository. Then it compares what the script printed against the Output block
the page shows underneath it.

Running the source string through ``exec`` inside the build, which is what
``usage.py`` already does, is a weaker check: it shares the build's interpreter,
its imports and its working directory. Writing the file and running it as a
separate process is what a reader actually does, and it catches encoding
problems, escaping that survived ``exec`` but not a file, and output that has
drifted from what is displayed.

Blocks that are excerpts of source files rather than complete scripts are
skipped, and reported, so the count of what was and was not executed is
visible rather than implied.
"""

from __future__ import annotations

import html
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent

# A copyable block is a <figure class="code ..."> containing a Copy button.
# Output blocks have no button, which is how they are told apart.
FIGURE = re.compile(r"<figure class=\"code([^\"]*)\"[^>]*>(.*?)</figure>", re.DOTALL)
SOURCE_FILE = re.compile(
    r"<figure class=\"code complete-file\" data-source-path=\"([^\"]+)\">(.*?)</figure>",
    re.DOTALL,
)
CODE_TEXT = re.compile(r'<pre class="code-text"><code>(.*?)</code></pre>', re.DOTALL)
SPAN = re.compile(r"</?span[^>]*>")
CAPTION = re.compile(r'<p class="code-caption">(.*?)</p>', re.DOTALL)


@dataclass
class Block:
    page: str
    index: int
    caption: str
    text: str
    copyable: bool
    css_class: str

    @property
    def is_a_runnable_script(self) -> bool:
        """Blocks the site presents as complete scripts to save and run.

        Identified by the class the renderer gives them rather than by guessing
        from their contents: guessing is how the first version of this check
        skipped all seventy-one blocks and reported success.
        """
        return "python-script" in self.css_class


def clipboard_text(fragment: str) -> str:
    """Exactly what the Copy button would put on the clipboard.

    The button reads ``innerText`` of the code element, so the tags come out
    and the HTML entities come back. Line numbers live in a separate element
    and are never part of this.
    """
    match = CODE_TEXT.search(fragment)
    if not match:
        return ""
    return html.unescape(SPAN.sub("", match.group(1)))


def blocks_on(page: Path) -> list[Block]:
    text = page.read_text(encoding="utf-8")
    found: list[Block] = []
    for index, (css_class, fragment) in enumerate(FIGURE.findall(text)):
        caption_match = CAPTION.search(fragment)
        caption = SPAN.sub("", caption_match.group(1)) if caption_match else ""
        found.append(
            Block(
                page=page.name,
                index=index,
                caption=html.unescape(caption).strip(),
                text=clipboard_text(fragment),
                copyable="data-copy" in fragment,
                css_class=css_class.strip(),
            )
        )
    return found


def expected_output_after(page: Path, block: Block) -> str | None:
    """The Output block the page shows immediately after this one, if any."""
    text = page.read_text(encoding="utf-8")
    figures = FIGURE.findall(text)
    if block.index + 1 >= len(figures):
        return None
    css_class, fragment = figures[block.index + 1]
    if "output" not in css_class:
        return None
    return clipboard_text(fragment).rstrip("\n")


def run_pasted(script: str, working_directory: Path) -> tuple[int, str, str]:
    """Write the text to a file and run it, the way a reader would."""
    path = working_directory / "pasted.py"
    path.write_text(script, encoding="utf-8")
    finished = subprocess.run(
        [sys.executable, str(path)],
        capture_output=True,
        text=True,
        cwd=working_directory,
        timeout=180,
        # The reader has the package on their path because they are in the
        # repository. Reproduce that without running from inside it, so a
        # script that only works by accident of the build's cwd is caught.
        env={"PYTHONPATH": str(REPOSITORY_ROOT), "PATH": "/usr/bin:/bin"},
    )
    return finished.returncode, finished.stdout, finished.stderr


def reconstruct_package(pages: list[Path], workspace: Path) -> tuple[int, list[str]]:
    """Rebuild the package from the rendered HTML, then run the test vectors.

    This is the check that matters most. The site claims a reader can copy the
    code off these pages and have a working toolkit without downloading
    anything. The only way to know that is true is to do it: harvest every
    block that declares itself a complete file, write it to the path it names,
    add the two data directories, and run selftest against the result.

    A file missing from the site, truncated, or mangled by the highlighter
    makes this fail. Nothing else in the build would notice.
    """
    harvested: dict[str, str] = {}
    for page in pages:
        text = page.read_text(encoding="utf-8")
        for path, fragment in SOURCE_FILE.findall(text):
            harvested[path] = clipboard_text(fragment)

    if not harvested:
        return 0, ["no complete files were published on any page"]

    target = workspace / "reconstructed"
    for path, contents in harvested.items():
        destination = target / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(contents, encoding="utf-8")

    # The word list and the vector files are data, not code. They are too long
    # to paste sensibly, so the site links them with digests instead; copy them
    # in so the reconstruction is complete.
    for relative in ("verify_dont_trust/wordlist/english.txt",):
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((REPOSITORY_ROOT / relative).read_bytes())

    vectors_source = REPOSITORY_ROOT / "verify_dont_trust" / "vectors"
    vectors_target = target / "verify_dont_trust" / "vectors"
    vectors_target.mkdir(parents=True, exist_ok=True)
    for json_file in vectors_source.glob("*.json"):
        (vectors_target / json_file.name).write_bytes(json_file.read_bytes())

    finished = subprocess.run(
        [sys.executable, "-m", "verify_dont_trust", "selftest"],
        capture_output=True,
        text=True,
        cwd=target,
        timeout=600,
        env={"PATH": "/usr/bin:/bin"},
    )

    problems: list[str] = []
    if finished.returncode != 0:
        tail = (finished.stderr or finished.stdout).strip().splitlines()
        problems.append(
            "the package rebuilt from these pages does not pass its own vectors:\n"
            + "\n".join(f"      {line}" for line in tail[-6:])
        )
    elif "checks passed" not in finished.stdout:
        problems.append("selftest ran on the reconstruction but reported no pass")

    return len(harvested), problems


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    output_directory = Path(argv[0] if argv else "dist")
    pages = sorted(output_directory.glob("*.html"))
    if not pages:
        print(f"no pages in {output_directory}")
        return 1

    executed = skipped = 0
    problems: list[str] = []

    with tempfile.TemporaryDirectory() as directory:
        workspace = Path(directory)

        for page in pages:
            for block in blocks_on(page):
                if not block.copyable or not block.text.strip():
                    continue

                if not block.is_a_runnable_script:
                    skipped += 1
                    continue

                executed += 1
                code, out, err = run_pasted(block.text, workspace)
                where = f"{block.page} block {block.index} ({block.caption[:44]})"

                if code != 0:
                    problems.append(
                        f"{where}\n    exited {code}\n"
                        f"    {err.strip().splitlines()[-1] if err.strip() else 'no stderr'}"
                    )
                    continue

                expected = expected_output_after(page, block)
                if expected is not None and out.rstrip("\n") != expected:
                    problems.append(
                        f"{where}\n    output differs from what the page shows\n"
                        f"    page says: {expected.splitlines()[0][:70] if expected else '(empty)'}\n"
                        f"    got:       {out.rstrip().splitlines()[0][:70] if out.strip() else '(empty)'}"
                    )

        harvested, reconstruction_problems = reconstruct_package(pages, workspace)
        problems.extend(reconstruction_problems)

    print(f"  {executed} copyable script(s) pasted into a file and run")
    print(f"  {skipped} block(s) skipped as shell commands or prose")
    print(f"  {harvested} complete file(s) harvested off the pages and rebuilt into a package")

    if problems:
        print(f"\n  {len(problems)} problem(s):")
        for problem in problems:
            print(f"    {problem}")
        return 1

    print("  every one ran, and printed exactly what the page shows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
