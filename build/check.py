"""Invariants the built site must satisfy, enforced at build time.

The site makes three claims about itself. Claims are worth nothing unless
something checks them, so each one is a test here and the build fails if any of
them breaks.

  1. **There is nowhere to type a secret.** No form, input, textarea or select
     appears in any page. A reader cannot paste a seed phrase into this site by
     accident, because there is no field to paste it into.

  2. **The page cannot reach the network.** No remote scripts, stylesheets,
     images or fonts. Ordinary citation links to specifications are allowed,
     because a link is not a request until someone follows it, and only to a
     short list of specification hosts.

  3. **Every value came from the code.** Any long hex string or Bitcoin address
     on a page must appear in the trace produced by ``verify_dont_trust``, or in
     a published test vector file. A number that appears nowhere in the trace
     is a number somebody typed, and typed numbers are exactly what this
     project exists to distrust.

Run as part of ``python build/site.py``, or on its own against a built
directory.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

FORBIDDEN_ELEMENTS = ("<form", "<input", "<textarea", "<select", "<option")

# Hosts whose documents this site cites. Links only; nothing is ever fetched.
ALLOWED_LINK_HOSTS = (
    "github.com",
    "raw.githubusercontent.com",
    "csrc.nist.gov",
    "nvlpubs.nist.gov",
    "www.rfc-editor.org",
    "www.secg.org",
    "homes.esat.kuleuven.be",
    "en.bitcoin.it",
)

ANALYTICS_MARKERS = (
    "google-analytics",
    "googletagmanager",
    "gtag(",
    "plausible.io",
    "matomo",
    "segment.com",
    "hotjar",
    "fbq(",
    "mixpanel",
)

# Characters that break copy-paste: smart quotes, non-breaking space, ellipsis
# where a literal three dots was meant.
COPY_HOSTILE_CHARACTERS = {
    " ": "non-breaking space",
    "‘": "left single quote",
    "’": "right single quote",
    "“": "left double quote",
    "”": "right double quote",
    "–": "en dash",
    "—": "em dash",
}

LONG_HEX = re.compile(r"\b[0-9a-f]{32,}\b")
BECH32_ADDRESS = re.compile(r"\b(?:bc|tb|bcrt)1[02-9ac-hj-np-z]{8,}\b")
BASE58_EXTENDED_KEY = re.compile(r"\b[xyzt](?:pub|prv)[1-9A-HJ-NP-Za-km-z]{50,}\b")
SRC_ATTRIBUTE = re.compile(r'\bsrc\s*=\s*"([^"]*)"', re.IGNORECASE)
LINK_HREF = re.compile(r"<link\b[^>]*\bhref\s*=\s*\"([^\"]*)\"", re.IGNORECASE)
ANCHOR_HREF = re.compile(r'<a\b[^>]*\bhref\s*=\s*"([^"]*)"', re.IGNORECASE)
CODE_BLOCK = re.compile(r'<pre class="code-text"><code>(.*?)</code></pre>', re.DOTALL)


@dataclass
class CheckReport:
    """Problems found, grouped by the invariant they break."""

    problems: list[str] = field(default_factory=list)
    files_checked: int = 0
    values_checked: int = 0

    def fail(self, page: str, message: str) -> None:
        self.problems.append(f"{page}: {message}")

    @property
    def passed(self) -> bool:
        return not self.problems


def check_no_input_elements(page: str, text: str, report: CheckReport) -> None:
    """Invariant 1: there is nowhere to type a secret."""
    lowered = text.lower()
    for element in FORBIDDEN_ELEMENTS:
        if element in lowered:
            report.fail(
                page,
                f"contains {element}>; the site must have no way to enter a secret",
            )
    # A submit button implies a form even if the form tag is missing.
    if 'type="submit"' in lowered:
        report.fail(page, 'contains a submit button')


def check_no_remote_resources(page: str, text: str, report: CheckReport) -> None:
    """Invariant 2: the page cannot reach the network."""
    for source in SRC_ATTRIBUTE.findall(text):
        if not source.startswith("data:"):
            report.fail(page, f"loads a remote resource: src={source!r}")

    for href in LINK_HREF.findall(text):
        if href.startswith(("http://", "https://", "//")):
            report.fail(page, f"links a remote stylesheet or resource: {href!r}")

    for href in ANCHOR_HREF.findall(text):
        if not href.startswith(("http://", "https://", "//")):
            continue
        host = href.split("//", 1)[-1].split("/", 1)[0]
        if host not in ALLOWED_LINK_HOSTS:
            report.fail(page, f"cites an unapproved host: {host}")
        if href.startswith("http://"):
            report.fail(page, f"cites over plain http: {href!r}")

    for marker in ANALYTICS_MARKERS:
        if marker in text.lower():
            report.fail(page, f"contains an analytics marker: {marker!r}")

    if "Content-Security-Policy" not in text:
        report.fail(page, "has no Content-Security-Policy")
    elif "connect-src" in text:
        report.fail(page, "declares connect-src; the page must not be able to fetch")


def check_no_unrunnable_code(page: str, text: str, report: CheckReport) -> None:
    """No extracts. Every piece of code on the site is a complete file.

    An extract refers to names defined above it, so it cannot be saved and run.
    Showing one means a reader who wants to try it has to go and fetch the
    repository, and being asked to fetch code before you can read it is being
    asked to trust the fetch. The whole point of publishing the files here is
    that nothing has to be taken on faith.
    """
    if 'data-kind="excerpt"' in text:
        count = text.count('data-kind="excerpt"')
        report.fail(
            page,
            f"shows {count} code extract(s). Publish the complete file instead: "
            "an extract cannot be saved and run.",
        )


def check_no_dashes_as_punctuation(page: str, text: str, report: CheckReport) -> None:
    """No em or en dashes anywhere in a page.

    A house style rule, enforced rather than remembered. Sentences here use
    commas, colons, semicolons, parentheses or full stops. Dashes are also
    awkward in code blocks, where they break a copied command, so the rule is
    the same everywhere and there is nothing to keep track of.
    """
    for character, description in (("—", "em dash"), ("–", "en dash")):
        count = text.count(character)
        if count:
            report.fail(page, f"contains {count} {description}(s); use ordinary punctuation")


def check_instructions_are_platform_explicit(
    page: str, text: str, report: CheckReport
) -> None:
    """An instruction must not silently assume which system the reader is on.

    ``sha256sum`` does not exist on macOS, and a reader who hits "command not
    found" has no way to tell whether the instruction was wrong or only their
    platform was. Any page telling someone to run it must also give the
    ``shasum`` form.
    """
    if "sha256sum" in text and "shasum" not in text:
        report.fail(
            page,
            "tells the reader to run sha256sum without giving the macOS "
            "shasum equivalent",
        )


def check_code_blocks_are_copyable(page: str, text: str, report: CheckReport) -> None:
    """Copy-paste fidelity: nothing in a code block may be typographically
    'improved' into something that will not run when pasted."""
    for block in CODE_BLOCK.findall(text):
        for character, description in COPY_HOSTILE_CHARACTERS.items():
            if character in block:
                report.fail(
                    page,
                    f"a code block contains a {description}, which breaks copy-paste",
                )
                break


def collect_displayed_values(text: str) -> set[str]:
    """Every long hex string, address and extended key shown on a page."""
    found: set[str] = set()
    found.update(LONG_HEX.findall(text.lower()))
    found.update(BECH32_ADDRESS.findall(text.lower()))
    found.update(BASE58_EXTENDED_KEY.findall(text))
    return found


def check_values_are_traced(
    page: str, text: str, known_values: set[str], report: CheckReport
) -> None:
    """Invariant 3: every value shown was produced by the code."""
    for value in collect_displayed_values(text):
        report.values_checked += 1
        if value.lower() not in known_values:
            report.fail(
                page,
                f"displays {value[:24]}... which appears in no trace or test vector",
            )


def gather_known_values(sources: list[dict | list | str]) -> set[str]:
    """Flatten trace records and vector files into a set of lower-case values."""
    known: set[str] = set()

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
        elif isinstance(node, str):
            lowered = node.lower()
            known.add(lowered)
            # Long values also appear split across table cells and prose, so
            # index every long token inside a string too.
            known.update(LONG_HEX.findall(lowered))
            known.update(BECH32_ADDRESS.findall(lowered))
            known.update(BASE58_EXTENDED_KEY.findall(node))
        elif isinstance(node, int):
            known.add(format(node, "x"))

    for source in sources:
        walk(source)
    return known


NAV_BLOCK = re.compile(r'<nav class="sidebar".*?</nav>', re.DOTALL)
INTERNAL_LINK = re.compile(r'href="([a-z0-9-]+\.html)')


def body_links(text: str) -> set[str]:
    """Internal links in a page's prose, ignoring the sidebar.

    The sidebar links every page from every page, so counting it would make the
    orphan check below pass trivially and prove nothing.
    """
    return set(INTERNAL_LINK.findall(NAV_BLOCK.sub("", text)))


def check_no_orphan_pages(pages: dict[str, str], report: CheckReport) -> None:
    """Every page must be reachable from another page's prose.

    A page that only the sidebar points at is one nothing in the writing ever
    refers to, which usually means it was written and then forgotten about.
    Six pages were in that state before this check existed.

    Also fails on links to pages that do not exist, which is the other way a
    cross-reference goes wrong.
    """
    inbound = {name: set() for name in pages}

    for source, text in pages.items():
        for target in body_links(text):
            if target == source:
                continue
            if target not in pages:
                report.fail(source, f"links to {target}, which was not built")
                continue
            inbound[target].add(source)

    for name, sources in inbound.items():
        if name == "index.html":
            continue  # the masthead wordmark links home from every page
        if not sources:
            report.fail(name, "is reachable only from the navigation; nothing links to it")


ANCHOR_LINK = re.compile(r'href="([a-z0-9-]+\.html)#([^"]+)"')
LOCAL_ANCHOR = re.compile(r'href="#([^"]+)"')
ELEMENT_ID = re.compile(r'id="([^"]+)"')


def check_anchors_resolve(pages: dict[str, str], report: CheckReport) -> None:
    """Every cross-reference must land somewhere that exists.

    Procedure steps link to the sections that explain them. A link to a section
    that has been renamed does not error, it silently drops the reader at the
    top of the page, which looks like the explanation is missing.
    """
    identifiers = {name: set(ELEMENT_ID.findall(text)) for name, text in pages.items()}

    for name, text in pages.items():
        for target, anchor in ANCHOR_LINK.findall(text):
            if target not in pages:
                report.fail(name, f"links to {target}, which was not built")
            elif anchor not in identifiers[target]:
                report.fail(name, f"links to {target}#{anchor}, which has no such id")

        for anchor in LOCAL_ANCHOR.findall(text):
            if anchor not in identifiers[name]:
                report.fail(name, f"links to #{anchor}, which has no such id")


def check_directory(
    output_directory: Path, known_values: set[str], report: CheckReport | None = None
) -> CheckReport:
    """Run every invariant over every built page."""
    report = report or CheckReport()

    pages = sorted(output_directory.glob("*.html"))
    if not pages:
        report.problems.append(f"{output_directory}: no pages were built")
        return report

    contents = {path.name: path.read_text(encoding="utf-8") for path in pages}
    check_no_orphan_pages(contents, report)
    check_anchors_resolve(contents, report)

    for path in pages:
        text = contents[path.name]
        page = path.name
        report.files_checked += 1

        check_no_input_elements(page, text, report)
        check_no_remote_resources(page, text, report)
        check_no_dashes_as_punctuation(page, text, report)
        check_no_unrunnable_code(page, text, report)
        check_instructions_are_platform_explicit(page, text, report)
        check_code_blocks_are_copyable(page, text, report)
        check_values_are_traced(page, text, known_values, report)

    return report


def print_report(report: CheckReport, stream=None) -> int:
    # Resolved here rather than as a default argument: a default is evaluated
    # once at import, which would capture the original sys.stdout and make
    # contextlib.redirect_stdout silently ineffective.
    stream = sys.stdout if stream is None else stream
    if report.passed:
        print(
            f"  {report.files_checked} pages checked, "
            f"{report.values_checked} displayed values traced. All invariants hold.",
            file=stream,
        )
        return 0

    print(f"  {len(report.problems)} problem(s):", file=stream)
    for problem in report.problems:
        print(f"    {problem}", file=stream)
    return 1


def main() -> int:  # pragma: no cover - used when run standalone
    output_directory = Path(sys.argv[1] if len(sys.argv) > 1 else "dist")
    trace_path = output_directory / "trace.json"
    sources: list[dict | list | str] = []
    if trace_path.is_file():
        sources.append(json.loads(trace_path.read_text(encoding="utf-8")))
    report = check_directory(output_directory, gather_known_values(sources))
    return print_report(report)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
