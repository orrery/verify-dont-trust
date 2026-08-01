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
FIGURE = re.compile(r"<figure class=\"code([^\"]*)\">(.*?)</figure>", re.DOTALL)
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

    print(f"  {executed} copyable script(s) pasted into a file and run")
    print(f"  {skipped} block(s) skipped as shell commands or source excerpts")

    if problems:
        print(f"\n  {len(problems)} problem(s):")
        for problem in problems:
            print(f"    {problem}")
        return 1

    print("  every one ran, and printed exactly what the page shows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
