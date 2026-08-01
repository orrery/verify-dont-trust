"""The page shell: navigation, the warning banner, and the footer.

Deliberately not a template engine. The whole site is a handful of pages with
one layout, and a dependency-free ``str`` substitution keeps the build
inspectable by the same people the site asks to inspect everything else.

The one script on the site
--------------------------
There is exactly one piece of JavaScript, inlined below, and it copies text to
the clipboard. It is about twenty lines, it is printed on the Source Code page
like everything else, and every page works without it: code blocks are
ordinary selectable text.

There is no other script because there is nothing else for a script to do. The
site computes nothing.

The Content-Security-Policy has no ``connect-src`` and no ``script-src``
beyond the inline hash, so the page cannot fetch anything even if something
managed to inject a request.
"""

from __future__ import annotations

import html
from dataclasses import dataclass, field

SITE_TITLE = "Verify, Don't Trust"
SITE_TAGLINE = "Prove, from first principles, that your dice became your address."

# The site asks readers to check the source rather than believe the pages.
# That is an empty request unless the source is one click away, so the repo
# is linked from the footer of every page as well as from Source Code.
REPOSITORY_URL = "https://github.com/orrery/verify-dont-trust"

# The banner is split so that a narrow screen can drop the reassurance and keep
# the instruction. The middle sentence describes what the site does not do; the
# last one tells the reader what not to do. If only one fits, it is the last.
BANNER_LEAD = "ONLINE: DEMONSTRATION VALUES ONLY."
BANNER_DETAIL = "This site has no input fields and executes no code."
BANNER_WARNING = (
    "Never enter a real seed phrase, passphrase, private key or private dice "
    "sequence into any website, including this one."
)
BANNER_TEXT = f"{BANNER_LEAD} {BANNER_DETAIL} {BANNER_WARNING}"

# style-src needs 'unsafe-inline' only because the stylesheet is a single
# inlined file; there is no script-src at all beyond the one inline block,
# and no connect-src, so the page cannot make a network request.
#
# frame-ancestors is deliberately absent: browsers ignore it when it arrives
# via a <meta> element, so including it here would be decoration that looks
# like protection. It belongs in an HTTP header at deploy time, along with
# X-Content-Type-Options and Referrer-Policy. See dist/HEADERS.txt, which the
# build writes for whoever configures the server.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "script-src 'unsafe-inline'; "
    "base-uri 'none'; "
    "form-action 'none'"
)

# A die face, inline as a data URI. Without this the browser requests
# /favicon.ico, which is a network request the site otherwise never makes.
# Dice rather than a coin: the subject here is entropy, not money.
FAVICON = (
    "data:image/svg+xml,"
    "%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E"
    "%3Crect width='16' height='16' rx='3' fill='%2316181d'/%3E"
    "%3Ccircle cx='4.8' cy='4.8' r='1.5' fill='%23fbfbf9'/%3E"
    "%3Ccircle cx='8' cy='8' r='1.5' fill='%23fbfbf9'/%3E"
    "%3Ccircle cx='11.2' cy='11.2' r='1.5' fill='%23fbfbf9'/%3E"
    "%3C/svg%3E"
)

CLIPBOARD_SCRIPT = """\
// The only script on this site. It copies text; it computes nothing.
// The copy buttons are hidden by CSS until this line runs, so a reader with
// JavaScript disabled is not offered a button that would do nothing. Code
// blocks are ordinary selectable text either way.
document.documentElement.classList.add('has-script');

document.querySelectorAll('[data-copy]').forEach(function (button) {
  button.addEventListener('click', function () {
    var figure = button.closest('figure');
    var code = figure && figure.querySelector('.code-text code');
    if (!code) { return; }
    navigator.clipboard.writeText(code.innerText).then(function () {
      var previous = button.textContent;
      button.textContent = 'Copied';
      button.classList.add('copied');
      setTimeout(function () {
        button.textContent = previous;
        button.classList.remove('copied');
      }, 1200);
    });
  });
});
"""


@dataclass(frozen=True)
class NavigationItem:
    slug: str
    title: str
    group: str


NAVIGATION = (
    NavigationItem("index", "Home", "Start"),
    NavigationItem("start-here", "Start Here", "Start"),
    NavigationItem("first-principles", "First Principles", "Start"),
    NavigationItem("dice-to-address", "From Dice to Address", "Start"),
    NavigationItem("entropy", "Entropy", "Stages"),
    NavigationItem("sha256", "SHA-256", "Stages"),
    NavigationItem("bip39", "BIP39", "Stages"),
    NavigationItem("pbkdf2", "PBKDF2 and HMAC", "Stages"),
    NavigationItem("bip32", "BIP32", "Stages"),
    NavigationItem("secp256k1", "secp256k1", "Stages"),
    NavigationItem("segwit", "Native SegWit", "Stages"),
    NavigationItem("hardware-wallet", "Hardware Wallet Verification", "Checking"),
    NavigationItem("incidents", "Security Incidents", "Checking"),
    NavigationItem("test-vectors", "Test Vectors", "Reference"),
    NavigationItem("toolkit", "Offline Toolkit", "Reference"),
    NavigationItem("source", "Source Code", "Reference"),
    NavigationItem("glossary", "Glossary", "Reference"),
)


@dataclass(frozen=True)
class Page:
    """One page of the site."""

    slug: str
    title: str
    summary: str
    body: str
    context: str = ""
    reproduce_command: str = ""
    sections: tuple[str, ...] = field(default_factory=tuple)

    @property
    def filename(self) -> str:
        return f"{self.slug}.html"


def render_navigation(current_slug: str) -> str:
    """The site navigation, grouped, with the current page marked."""
    pieces: list[str] = []
    last_group = ""
    for item in NAVIGATION:
        if item.group != last_group:
            if last_group:
                pieces.append("</ul>")
            pieces.append(f'<p class="nav-group">{html.escape(item.group)}</p><ul>')
            last_group = item.group
        current = ' aria-current="page"' if item.slug == current_slug else ""
        pieces.append(
            f'<li><a href="{item.slug}.html"{current}>{html.escape(item.title)}</a></li>'
        )
    pieces.append("</ul>")
    return "".join(pieces)


def render_page(page: Page, version: str, build_digest: str) -> str:
    """Wrap a page body in the site shell."""
    reproduce = page.reproduce_command or "python -m verify_dont_trust selftest"
    # The home page's title is the site's title; do not repeat it.
    document_title = (
        SITE_TITLE if page.title == SITE_TITLE else f"{page.title} | {SITE_TITLE}"
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{CONTENT_SECURITY_POLICY}">
<meta name="referrer" content="no-referrer">
<meta name="description" content="{html.escape(page.summary)}">
<title>{html.escape(document_title)}</title>
<link rel="icon" href="{FAVICON}">
<link rel="stylesheet" href="style.css">
</head>
<body>
<p class="banner" role="note"><strong>{html.escape(BANNER_LEAD)}</strong> <span class="banner-detail">{html.escape(BANNER_DETAIL)}</span> {html.escape(BANNER_WARNING)}</p>

<div class="layout">
<header class="masthead">
<a class="wordmark" href="index.html">{SITE_TITLE}</a>
<p class="tagline">{html.escape(SITE_TAGLINE)}</p>
</header>

<nav class="sidebar" aria-label="Sections">
{render_navigation(page.slug)}
</nav>

<main>
<h1>{html.escape(page.title)}</h1>
<p class="summary">{html.escape(page.summary)}</p>
{page.context}
{page.body}
</main>
</div>

<footer>
<p class="provenance">
This page computes nothing. Every value on it was produced by
<code>verify_dont_trust {html.escape(version)}</code>
(build {html.escape(build_digest[:16])}...) running on public test vectors, and
baked into static HTML. Reproduce it yourself:
</p>
<pre class="code-text footer-command"><code>{html.escape(reproduce)}</code></pre>
<p class="repository">
Source: <a href="{REPOSITORY_URL}" rel="noreferrer">{REPOSITORY_URL}</a><br>
Read it, run the tests, rebuild this site, and compare. Every page here is
output of that repository.
</p>
<p class="licence">
Code MIT. Prose CC BY-SA 4.0. No analytics, no cookies, no third-party
requests, no input fields.
</p>
</footer>

<script>
{CLIPBOARD_SCRIPT}</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Small helpers for writing page bodies. Plain functions returning strings,
# so a page is readable as a Python file.
# ---------------------------------------------------------------------------


def section(identifier: str, heading: str, *blocks: str) -> str:
    return (
        f'<section id="{identifier}">\n<h2>{html.escape(heading)}</h2>\n'
        + "\n".join(blocks)
        + "\n</section>"
    )


def paragraph(text: str) -> str:
    return f"<p>{text}</p>"


def note(text: str, kind: str = "note") -> str:
    return f'<aside class="{kind}"><p>{text}</p></aside>'


def warning(text: str) -> str:
    return note(text, "warning")


def panels(*items: tuple[str, str]) -> str:
    """The four coordinated panels: explanation, source, values, checks."""
    rendered = "".join(
        f'<div class="panel"><h3>{html.escape(title)}</h3>{body}</div>'
        for title, body in items
    )
    return f'<div class="panels">{rendered}</div>'


def value_table(rows: list[tuple[str, str]], caption: str = "") -> str:
    """A two-column table of labelled values, each anchored for provenance."""
    caption_html = f"<caption>{html.escape(caption)}</caption>" if caption else ""
    body = "".join(
        f'<tr id="v-{_anchor(label)}"><th scope="row">{html.escape(label)}</th>'
        f'<td class="value"><a class="self" href="#v-{_anchor(label)}">'
        f"<code>{html.escape(value)}</code></a></td></tr>"
        for label, value in rows
    )
    return f'<table class="values">{caption_html}<tbody>{body}</tbody></table>'


def _anchor(label: str) -> str:
    return "".join(character if character.isalnum() else "-" for character in label.lower())


def page_link(slug: str, text: str) -> str:
    """A link to another page of this site."""
    return f'<a href="{slug}.html">{html.escape(text)}</a>'


def context_bar(pieces: list[str]) -> str:
    """A line of orientation at the top of a page: where it sits, what is
    either side of it. Rendered above the body, below the summary."""
    return '<p class="context">' + " &middot; ".join(pieces) + "</p>"


def related(items: list[tuple[str, str, str]]) -> str:
    """Onward links, as (slug, title, why it is relevant).

    Every page needs somewhere to go next. Relying on the sidebar alone leaves
    pages that nothing in the prose ever points at, which reads as an
    afterthought even when it is not; ``check.py`` fails the build if any page
    is reachable only from the navigation.
    """
    rows = "".join(
        f'<li>{page_link(slug, title)}<span class="related-why">{why}</span></li>'
        for slug, title, why in items
    )
    return f'<ul class="related">{rows}</ul>'


def citations(items: list[tuple[str, str, str]]) -> str:
    """Links to the documents a page's values come from.

    Each entry is (title, url, publisher, note). Naming the publisher matters
    as much as the link: "NIST" and "one of the authors' university pages" are
    both citable, and a reader deciding how much weight to give a vector needs
    to know which one they are looking at.

    The URL is shown as well as linked, so it
    survives printing, copying and a reader who does not want to click. Every
    host here is on the allow-list in ``check.py``; nothing is ever fetched from
    them, because the page loads no remote resources at all.

    This exists because a transcribed test vector is only as good as its
    provenance. Telling a reader "this matches the NIST vector" is worth
    nothing unless they can go and read the NIST vector.
    """
    rows = "".join(
        f'<li><span class="citation-title">{html.escape(title)}</span>'
        f'<span class="citation-publisher">{html.escape(publisher)}</span>'
        f'<a class="citation-url" href="{html.escape(url)}" rel="noreferrer">'
        f"{html.escape(url)}</a>"
        + (f'<span class="citation-note">{note}</span>' if note else "")
        + "</li>"
        for title, url, publisher, note in items
    )
    return f'<ul class="citations">{rows}</ul>'


def unordered_list(items: list[str]) -> str:
    return "<ul>" + "".join(f"<li>{item}</li>" for item in items) + "</ul>"


def ordered_list(items: list[str]) -> str:
    return "<ol>" + "".join(f"<li>{item}</li>" for item in items) + "</ol>"
