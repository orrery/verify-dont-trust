"""Syntax highlighting for Python, using the standard library's tokenizer.

No dependency, and no regular expressions guessing at syntax: ``tokenize`` is
the same machinery CPython uses to read source, so it agrees with the language
by construction.

Highlighting happens here, at build time. The published pages contain no
highlighting code, because the published pages contain no code that runs at
all.

The one rule this module must never break: **the text a reader copies must be
byte-identical to the file on disk.** Highlighting adds ``<span>`` wrappers
around tokens and escapes HTML metacharacters; it must not add line numbers,
prompts, ellipses, smart quotes or non-breaking spaces, and it must not
re-indent anything. Anything that changes what lands on the clipboard is a bug,
not a style choice.
"""

from __future__ import annotations

import html
import io
import keyword
import token as token_module
import tokenize

CSS_CLASS_FOR_TOKEN = {
    token_module.STRING: "s",
    token_module.NUMBER: "m",
    token_module.COMMENT: "c",
    token_module.OP: "o",
}

SOFT_KEYWORDS = {"match", "case", "type", "_"}


def highlight_python(source: str) -> str:
    """Return ``source`` as HTML with token spans, preserving every character.

    Falls back to plain escaped text if the source does not tokenize; a
    partially highlighted file would be worse than an unhighlighted one.
    """
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return html.escape(source)

    lines = source.splitlines(keepends=True)
    pieces: list[str] = []
    row, column = 1, 0

    for item in tokens:
        start_row, start_column = item.start
        end_row, end_column = item.end

        # Emit whatever lies between the previous token and this one verbatim:
        # whitespace, newlines, indentation. Losing this is how highlighters
        # corrupt what gets copied.
        while row < start_row:
            pieces.append(html.escape(lines[row - 1][column:]))
            row += 1
            column = 0
        if column < start_column:
            pieces.append(html.escape(lines[row - 1][column:start_column]))
            column = start_column

        text = item.string
        if not text:
            continue

        css_class = _class_for(item, tokens)
        escaped = html.escape(text)
        pieces.append(f'<span class="{css_class}">{escaped}</span>' if css_class else escaped)

        row, column = end_row, end_column

    # Anything after the final token.
    while row <= len(lines):
        pieces.append(html.escape(lines[row - 1][column:]))
        row += 1
        column = 0

    return "".join(pieces)


def _class_for(item: tokenize.TokenInfo, tokens: list[tokenize.TokenInfo]) -> str:
    """The CSS class for one token, or an empty string for no styling."""
    if item.type == token_module.NAME:
        if keyword.iskeyword(item.string):
            return "k"
        if item.string in ("True", "False", "None"):
            return "kc"
        if item.string in SOFT_KEYWORDS and keyword.issoftkeyword(item.string):
            return "k"
        if _follows_def_or_class(item, tokens):
            return "nf"
        if item.string.isupper() and len(item.string) > 1:
            return "no"
        return ""
    return CSS_CLASS_FOR_TOKEN.get(item.type, "")


def _follows_def_or_class(item: tokenize.TokenInfo, tokens: list[tokenize.TokenInfo]) -> bool:
    """Whether this name is the one being defined by a ``def`` or ``class``."""
    try:
        index = tokens.index(item)
    except ValueError:  # pragma: no cover - defensive
        return False
    for previous in reversed(tokens[:index]):
        if previous.type in (token_module.NL, token_module.NEWLINE, token_module.INDENT):
            return False
        if previous.type == token_module.NAME:
            return previous.string in ("def", "class")
        if previous.string.strip():
            return False
    return False
