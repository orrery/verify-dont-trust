"""Tests for the site build: code extraction, highlighting, and the invariants.

The build's job is to make two promises true: that the site displays no value
the code did not produce, and that copying a code block gives you the file
byte for byte. These tests check both, and check that the checker itself
notices when they are broken. A build check that cannot fail is not a check.

Run:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from build.check import (
    CheckReport,
    check_code_blocks_are_copyable,
    check_directory,
    check_no_dashes_as_punctuation,
    check_no_input_elements,
    check_no_orphan_pages,
    check_no_remote_resources,
    check_values_are_traced,
    gather_known_values,
)
from build.codeblock import (
    CodeBlockError,
    read_excerpt,
    render_code_block,
    render_plain_block,
)
from build.highlight import highlight_python


class CodeExtractionTests(unittest.TestCase):
    def test_whole_file(self) -> None:
        excerpt = read_excerpt("verify_dont_trust/roots.py")
        self.assertIn("def integer_cube_root", excerpt.text)
        self.assertEqual(excerpt.first_line, 1)
        self.assertEqual(len(excerpt.file_sha256), 64)

    def test_named_region(self) -> None:
        excerpt = read_excerpt("verify_dont_trust/sha256.py", "padding")
        self.assertIn("def pad_message", excerpt.text)
        self.assertNotIn("def sha256(", excerpt.text)
        self.assertEqual(excerpt.region, "padding")
        self.assertGreater(excerpt.first_line, 1)

    def test_region_markers_are_not_included(self) -> None:
        excerpt = read_excerpt("verify_dont_trust/sha256.py", "padding")
        self.assertNotIn("# region:", excerpt.text)
        self.assertNotIn("# endregion", excerpt.text)

    def test_extracted_text_is_byte_identical_to_the_file(self) -> None:
        """The promise the whole code-block design rests on."""
        excerpt = read_excerpt("verify_dont_trust/bech32.py", "checksum")
        source = Path("verify_dont_trust/bech32.py").read_text(encoding="utf-8")
        lines = source.splitlines(keepends=True)
        original = "".join(lines[excerpt.first_line - 1 : excerpt.last_line])
        self.assertEqual(excerpt.text, original)

    def test_missing_file_is_a_build_error(self) -> None:
        with self.assertRaises(CodeBlockError):
            read_excerpt("verify_dont_trust/does_not_exist.py")

    def test_missing_region_is_a_build_error_and_lists_what_exists(self) -> None:
        with self.assertRaises(CodeBlockError) as raised:
            read_excerpt("verify_dont_trust/sha256.py", "no-such-region")
        self.assertIn("available:", str(raised.exception))
        self.assertIn("padding", str(raised.exception))


class HighlightingTests(unittest.TestCase):
    def test_highlighting_preserves_every_character(self) -> None:
        """Un-escaping the output must give back the exact input. If this ever
        fails, readers are copying something other than the source."""
        import html as html_module
        import re

        source = Path("verify_dont_trust/hashes.py").read_text(encoding="utf-8")
        highlighted = highlight_python(source)
        stripped = re.sub(r"</?span[^>]*>", "", highlighted)
        self.assertEqual(html_module.unescape(stripped), source)

    def test_html_metacharacters_are_escaped(self) -> None:
        highlighted = highlight_python("a = 1 < 2 & 3\n")
        self.assertIn("&lt;", highlighted)
        self.assertIn("&amp;", highlighted)

    def test_unparseable_source_falls_back_to_plain_text(self) -> None:
        highlighted = highlight_python("def broken(:\n")
        self.assertNotIn("<span", highlighted)
        self.assertIn("def broken", highlighted)

    def test_keywords_and_strings_are_marked(self) -> None:
        highlighted = highlight_python('def f():\n    return "x"\n')
        self.assertIn('<span class="k">def</span>', highlighted)
        self.assertIn('class="s"', highlighted)


class RenderedBlockTests(unittest.TestCase):
    def test_line_numbers_live_outside_the_copied_text(self) -> None:
        rendered = render_code_block(read_excerpt("verify_dont_trust/hashes.py"))
        code_start = rendered.index('<pre class="code-text">')
        numbers_start = rendered.index('<pre class="line-numbers"')
        self.assertLess(numbers_start, code_start)
        self.assertIn('aria-hidden="true"', rendered)

    def test_shell_blocks_carry_no_prompt_characters(self) -> None:
        rendered = render_plain_block("python -m verify_dont_trust selftest")
        self.assertNotIn("$ python", rendered)
        self.assertIn("python -m verify_dont_trust selftest", rendered)


class InvariantCheckerTests(unittest.TestCase):
    """The checker must actually fail on bad input."""

    def test_input_elements_are_caught(self) -> None:
        for markup in (
            '<form action="/x"></form>',
            '<input type="text">',
            "<textarea></textarea>",
            '<button type="submit">Go</button>',
        ):
            report = CheckReport()
            check_no_input_elements("page.html", markup, report)
            with self.subTest(markup=markup[:20]):
                self.assertFalse(report.passed)

    def test_a_clean_page_passes(self) -> None:
        report = CheckReport()
        check_no_input_elements("page.html", "<p>no fields here</p>", report)
        self.assertTrue(report.passed)

    def test_remote_resources_are_caught(self) -> None:
        for markup in (
            '<script src="https://cdn.example.com/x.js"></script>',
            '<link rel="stylesheet" href="https://cdn.example.com/x.css">',
            '<img src="https://tracker.example.com/pixel.gif">',
            '<a href="https://evil.example.com/x">link</a>',
            "<p>gtag('config')</p>",
        ):
            report = CheckReport()
            check_no_remote_resources("page.html", markup, report)
            with self.subTest(markup=markup[:32]):
                self.assertFalse(report.passed)

    def test_approved_citation_links_are_allowed(self) -> None:
        report = CheckReport()
        markup = (
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'">'
            '<a href="https://github.com/bitcoin/bips">BIPs</a>'
            '<link rel="stylesheet" href="style.css">'
        )
        check_no_remote_resources("page.html", markup, report)
        self.assertTrue(report.passed, report.problems)

    def test_missing_csp_is_caught(self) -> None:
        report = CheckReport()
        check_no_remote_resources("page.html", "<p>hello</p>", report)
        self.assertFalse(report.passed)

    def test_dashes_used_as_punctuation_are_caught(self) -> None:
        for markup in ("<p>a sentence — with an em dash</p>", "<p>1–2</p>"):
            report = CheckReport()
            check_no_dashes_as_punctuation("page.html", markup, report)
            with self.subTest(markup=markup):
                self.assertFalse(report.passed)

    def test_ordinary_punctuation_passes(self) -> None:
        report = CheckReport()
        check_no_dashes_as_punctuation(
            "page.html",
            "<p>A sentence, with a comma; a semicolon: a colon (and a bracket).</p>",
            report,
        )
        self.assertTrue(report.passed, report.problems)

    def test_copy_hostile_characters_are_caught(self) -> None:
        report = CheckReport()
        markup = '<pre class="code-text"><code>print(‘x’)</code></pre>'
        check_code_blocks_are_copyable("page.html", markup, report)
        self.assertFalse(report.passed)

    def test_untraced_values_are_caught(self) -> None:
        report = CheckReport()
        markup = "<p><code>" + "de" * 20 + "</code></p>"
        check_values_are_traced("page.html", markup, set(), report)
        self.assertFalse(report.passed)

    def test_traced_values_pass(self) -> None:
        value = "ab" * 20
        report = CheckReport()
        check_values_are_traced(
            "page.html", f"<p><code>{value}</code></p>", gather_known_values([{"x": value}]), report
        )
        self.assertTrue(report.passed, report.problems)

    def test_an_empty_directory_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            report = check_directory(Path(directory), set())
            self.assertFalse(report.passed)


class CrossReferenceTests(unittest.TestCase):
    """The sidebar reaches every page, which is exactly why it cannot be what
    the orphan check counts. Six pages were once linked from nothing but the
    navigation, so nothing in the writing ever sent a reader to them."""

    def test_orphan_pages_are_caught(self) -> None:
        pages = {
            "index.html": '<nav class="sidebar"><a href="lonely.html">L</a></nav>'
            '<p><a href="a.html">a</a></p>',
            "a.html": '<nav class="sidebar"><a href="lonely.html">L</a></nav><p>none</p>',
            "lonely.html": '<nav class="sidebar"><a href="a.html">a</a></nav><p>none</p>',
        }
        report = CheckReport()
        check_no_orphan_pages(pages, report)
        self.assertFalse(report.passed)
        self.assertIn("lonely.html", report.problems[0])

    def test_links_to_pages_that_do_not_exist_are_caught(self) -> None:
        report = CheckReport()
        check_no_orphan_pages({"index.html": '<a href="missing.html">x</a>'}, report)
        self.assertFalse(report.passed)
        self.assertIn("not built", report.problems[0])

    def test_the_sidebar_does_not_count_as_a_reference(self) -> None:
        from build.check import body_links

        text = '<nav class="sidebar"><a href="hidden.html">H</a></nav><a href="real.html">R</a>'
        self.assertEqual(body_links(text), {"real.html"})

    def test_every_stage_has_a_place_in_the_walkthrough(self) -> None:
        from build.content import STAGE_SEQUENCE
        from build.render import NAVIGATION

        stage_slugs = {item.slug for item in NAVIGATION if item.group == "Stages"}
        sequenced = {slug for slug, _, _ in STAGE_SEQUENCE}
        self.assertEqual(stage_slugs, sequenced)

    def test_stage_context_names_its_neighbours(self) -> None:
        from build.content import stage_context

        first = stage_context("entropy")
        self.assertIn("Stage 1", first)
        self.assertIn("dice-to-address.html#stage-1", first)
        self.assertNotIn("Previous:", first)
        self.assertIn("Next:", first)

        last = stage_context("segwit")
        self.assertIn("Previous:", last)
        self.assertNotIn("Next:", last)

    def test_non_stage_pages_have_no_stage_context(self) -> None:
        from build.content import stage_context

        self.assertEqual(stage_context("glossary"), "")


class CitationTests(unittest.TestCase):
    """The site tells readers to check its sources, so the sources have to be
    reachable and have to survive the build's own link policy.

    These checks are offline and structural. That the URLs actually resolve was
    confirmed separately; a test suite that reaches the network would fail on
    the air-gapped machine this project asks people to use.
    """

    def test_every_cited_host_is_on_the_allow_list(self) -> None:
        from build.check import ALLOWED_LINK_HOSTS
        from build.content import SPECIFICATIONS

        for key, (title, url, _publisher) in SPECIFICATIONS.items():
            host = url.split("//", 1)[1].split("/", 1)[0]
            with self.subTest(key=key):
                self.assertIn(host, ALLOWED_LINK_HOSTS, f"{title} cites {host}")

    def test_every_citation_is_https(self) -> None:
        from build.content import SPECIFICATIONS

        for key, (_, url, _publisher) in SPECIFICATIONS.items():
            with self.subTest(key=key):
                self.assertTrue(url.startswith("https://"), url)

    def test_every_citation_names_who_published_it(self) -> None:
        """A reader weighing a test vector needs to know whether it came from a
        standards body or from somebody's university homepage. Both are citable;
        they are not equivalent."""
        from build.content import SPECIFICATIONS

        for key, (_, _, publisher) in SPECIFICATIONS.items():
            with self.subTest(key=key):
                self.assertTrue(publisher.strip(), f"{key} names no publisher")

    def test_the_one_non_standards_body_source_is_flagged(self) -> None:
        """RIPEMD-160's formal standard is ISO/IEC 10118-3, which is paywalled,
        so the cited page is maintained by one of the authors. That is weaker
        provenance than the rest and the site must not imply otherwise."""
        from build.content import SPECIFICATIONS

        _, _, publisher = SPECIFICATIONS["ripemd"]
        self.assertIn("Not a standards body", publisher)

    def test_every_referenced_specification_exists(self) -> None:
        from build.content import SOURCES_BY_PAGE, SPECIFICATIONS

        for slug, entries in SOURCES_BY_PAGE.items():
            for key, _ in entries:
                with self.subTest(page=slug, key=key):
                    self.assertIn(key, SPECIFICATIONS)

    def test_every_stage_page_names_its_sources(self) -> None:
        """A page that shows values without saying where they were checked
        against is the thing this project exists to argue against."""
        from build.content import SOURCES_BY_PAGE

        for slug in (
            "entropy",
            "sha256",
            "bip39",
            "pbkdf2",
            "bip32",
            "secp256k1",
            "segwit",
        ):
            with self.subTest(page=slug):
                self.assertIn(slug, SOURCES_BY_PAGE)
                self.assertTrue(SOURCES_BY_PAGE[slug])


class BuiltSiteTests(unittest.TestCase):
    """Build the real site into a scratch directory and check the result."""

    @classmethod
    def setUpClass(cls) -> None:
        import contextlib
        import io as io_module

        from build.site import build

        cls._directory = tempfile.TemporaryDirectory()
        cls.output = Path(cls._directory.name) / "dist"
        with contextlib.redirect_stdout(io_module.StringIO()):
            cls.status = build(cls.output)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._directory.cleanup()

    def test_the_build_succeeds(self) -> None:
        self.assertEqual(self.status, 0)

    def test_every_navigation_target_exists(self) -> None:
        from build.render import NAVIGATION

        for item in NAVIGATION:
            with self.subTest(page=item.slug):
                self.assertTrue((self.output / f"{item.slug}.html").is_file())

    def test_the_target_address_appears_on_the_walkthrough(self) -> None:
        text = (self.output / "dice-to-address.html").read_text(encoding="utf-8")
        self.assertIn("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", text)

    def test_pages_that_show_values_link_their_sources(self) -> None:
        from build.content import SOURCES_BY_PAGE

        for slug in SOURCES_BY_PAGE:
            text = (self.output / f"{slug}.html").read_text(encoding="utf-8")
            with self.subTest(page=slug):
                self.assertIn('class="citations"', text)
                self.assertIn('id="sources"', text)

    def test_the_warning_is_on_every_page(self) -> None:
        for path in self.output.glob("*.html"):
            with self.subTest(page=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertIn("Never enter a real seed phrase", text)
                self.assertIn("executes no code", text)

    def test_there_is_exactly_one_script_per_page(self) -> None:
        for path in self.output.glob("*.html"):
            with self.subTest(page=path.name):
                self.assertEqual(path.read_text(encoding="utf-8").count("<script"), 1)

    def test_the_build_is_deterministic(self) -> None:
        import contextlib
        import io as io_module

        from build.site import build

        with tempfile.TemporaryDirectory() as directory:
            second = Path(directory) / "dist"
            with contextlib.redirect_stdout(io_module.StringIO()):
                build(second)

            for path in sorted(self.output.glob("*")):
                with self.subTest(file=path.name):
                    self.assertEqual(
                        path.read_bytes(), (second / path.name).read_bytes()
                    )


if __name__ == "__main__":
    unittest.main()
