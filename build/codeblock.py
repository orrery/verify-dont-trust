"""Pulling source code onto the page, verbatim.

Nothing on this site is hand-pasted prose imitating code. Every code block is
read out of a real file in this repository at build time, either whole or by a
named region marked in the source like this:

    # region: padding
    ...
    # endregion

If a region named in the content does not exist, the build fails. That is the
mechanism that stops the site and the code from drifting apart: you cannot
delete a function the site is explaining without the build telling you.

What "copyable" has to mean
---------------------------
The text a reader selects and copies must be byte-identical to the file. So
this module renders line numbers as a separate, unselectable column rather than
as part of the text, never prefixes shell blocks with ``$``, and never
introduces typographic quotes or non-breaking spaces. ``check.py`` enforces
this on the built output.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from pathlib import Path

from verify_dont_trust.sha256 import sha256_hex

from build.highlight import highlight_python

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
REGION_START = re.compile(r"^\s*#\s*region:\s*(?P<name>[\w-]+)\s*$")
REGION_END = re.compile(r"^\s*#\s*endregion\s*$")


class CodeBlockError(ValueError):
    """A referenced file or region does not exist."""


@dataclass(frozen=True)
class CodeExcerpt:
    """A verbatim piece of a source file, with everything needed to check it."""

    relative_path: str
    text: str
    first_line: int
    last_line: int
    file_sha256: str
    region: str | None = None

    @property
    def line_count(self) -> int:
        return self.last_line - self.first_line + 1

    @property
    def label(self) -> str:
        location = f"{self.relative_path}:{self.first_line}-{self.last_line}"
        return f"{location}  ({self.region})" if self.region else location


def read_excerpt(relative_path: str, region: str | None = None) -> CodeExcerpt:
    """Read a whole file, or one named region of it.

    The region markers themselves are excluded from the excerpt: they are
    build scaffolding, not something a reader should have to copy.
    """
    path = REPOSITORY_ROOT / relative_path
    if not path.is_file():
        raise CodeBlockError(f"no such source file: {relative_path}")

    raw = path.read_bytes()
    source = raw.decode("utf-8")
    lines = source.splitlines(keepends=True)
    digest = sha256_hex(raw)

    if region is None:
        return CodeExcerpt(
            relative_path=relative_path,
            text=source,
            first_line=1,
            last_line=len(lines),
            file_sha256=digest,
        )

    start_index: int | None = None
    end_index: int | None = None
    for index, line in enumerate(lines):
        match = REGION_START.match(line)
        if match and match.group("name") == region:
            start_index = index + 1
            continue
        if start_index is not None and REGION_END.match(line):
            end_index = index
            break

    if start_index is None:
        available = sorted(
            match.group("name")
            for match in (REGION_START.match(line) for line in lines)
            if match
        )
        raise CodeBlockError(
            f"{relative_path} has no region {region!r}; "
            f"available: {', '.join(available) or 'none'}"
        )
    if end_index is None:
        raise CodeBlockError(f"region {region!r} in {relative_path} is never closed")

    # Trim blank lines at either end so the excerpt starts on real code.
    while start_index < end_index and not lines[start_index].strip():
        start_index += 1
    while end_index > start_index and not lines[end_index - 1].strip():
        end_index -= 1

    return CodeExcerpt(
        relative_path=relative_path,
        text="".join(lines[start_index:end_index]),
        first_line=start_index + 1,
        last_line=end_index,
        file_sha256=digest,
        region=region,
    )


def render_code_block(
    excerpt: CodeExcerpt, caption: str = "", language: str = "python"
) -> str:
    """Render source as a copyable, highlighted block.

    A block holding a complete file carries ``data-source-path``, naming where
    the reader should save it. That attribute is not decoration: it is what
    lets build/paste_check.py harvest every file off the rendered pages,
    rebuild the package from the website's own text, and run the test vectors
    against it. If the site is missing a line, that reconstruction fails.
    """
    body = highlight_python(excerpt.text) if language == "python" else html.escape(excerpt.text)
    numbers = "\n".join(
        str(number) for number in range(excerpt.first_line, excerpt.last_line + 1)
    )

    caption_html = f'<p class="code-caption">{html.escape(caption)}</p>' if caption else ""

    # A whole file can be saved and used. A region cannot: it starts mid-file
    # and refers to names defined above it.
    complete = excerpt.region is None
    figure_class = "code complete-file" if complete else "code excerpt"
    kind = "file" if complete else "excerpt"
    source_attribute = (
        f' data-source-path="{html.escape(excerpt.relative_path)}"' if complete else ""
    )
    save_as = (
        f'<span class="code-save">save as <code>{html.escape(excerpt.relative_path)}</code></span>'
        if complete
        else '<span class="code-save excerpt-warning">excerpt, not a complete file</span>'
    )

    return f"""<figure class="{figure_class}" data-kind="{kind}"{source_attribute}>
{caption_html}<div class="code-head">
<span class="code-source">{html.escape(excerpt.label)}</span>
{save_as}
<span class="code-digest" title="SHA-256 of the whole file">sha256 {excerpt.file_sha256[:16]}...</span>
</div>
<div class="code-body">
<pre class="line-numbers" aria-hidden="true">{numbers}</pre>
<pre class="code-text"><code>{body}</code></pre>
</div>
{'<button class="copy" type="button" data-copy>Copy</button>' if complete else ''}
</figure>"""


def render_plain_block(
    text: str, caption: str = "", css_class: str = "shell", kind: str = "shell"
) -> str:
    """Render literal text (a command, a value, expected output) copyably.

    No prompt characters are added. A block a reader is meant to run contains
    exactly what they should run, so selecting all of it and pasting works.
    """
    caption_html = f'<p class="code-caption">{html.escape(caption)}</p>' if caption else ""
    # A diagram is a picture of a process, not something to run, so it carries
    # no Copy button. On this site a Copy button means the text can be pasted
    # and used, and build/paste_check.py enforces that by running every block
    # that has one.
    copy_button = (
        "" if kind == "diagram" else '<button class="copy" type="button" data-copy>Copy</button>'
    )
    return f"""<figure class="code {css_class}" data-kind="{kind}">
{caption_html}<div class="code-body">
<pre class="code-text"><code>{html.escape(text)}</code></pre>
</div>
{copy_button}
</figure>"""


def render_output_block(text: str, caption: str = "Expected output") -> str:
    """Render expected output. Deliberately *not* copyable; it is something
    to compare against, not something to run."""
    return f"""<figure class="code output" data-kind="output">
<p class="code-caption">{html.escape(caption)}</p>
<div class="code-body">
<pre class="code-text"><code>{html.escape(text)}</code></pre>
</div>
</figure>"""
