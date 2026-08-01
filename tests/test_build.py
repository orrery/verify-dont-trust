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
from verify_dont_trust.bip39 import load_wordlist

try:
    load_wordlist()
    WORDLIST_PRESENT = True
except Exception:  # noqa: BLE001
    WORDLIST_PRESENT = False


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


class PasteCheckTests(unittest.TestCase):
    """The site promises a block can be copied and run. This checks the checker
    that checks it, because a paste check that silently skips everything is
    worse than none: its first version classified blocks by guessing at their
    contents, skipped all seventy-one, and reported success."""

    def test_clipboard_text_matches_what_the_copy_button_would_give(self) -> None:
        from build.paste_check import clipboard_text

        fragment = (
            '<pre class="code-text"><code>'
            '<span class="k">print</span>(<span class="s">&quot;a &amp; b&quot;</span>)'
            "</code></pre>"
        )
        self.assertEqual(clipboard_text(fragment), 'print("a & b")')

    def test_blocks_are_identified_by_declared_kind_not_by_guessing(self) -> None:
        """Guessing from contents is how the first version of this check skipped
        all seventy-one blocks and reported success."""
        from build.paste_check import RUNNABLE_KINDS

        self.assertEqual(RUNNABLE_KINDS, {"script", "file", "shell", "javascript"})

    def test_every_non_executed_shell_block_has_a_stated_reason(self) -> None:
        """A block that is neither run nor covered by a reason is a failure. The
        reasons are statements about the command, not a place to hide."""
        from build.paste_check import NOT_EXECUTED_REASONS

        for marker, reason in NOT_EXECUTED_REASONS:
            with self.subTest(marker=marker):
                self.assertTrue(marker.strip(), "a reason matches everything")
                self.assertGreater(len(reason), 14, f"{marker}: reason is not a reason")

    def test_the_checker_cannot_run_itself(self) -> None:
        """It did, once, and recursed until the build timed out."""
        from build.paste_check import reason_not_to_execute

        self.assertIsNotNone(reason_not_to_execute("python3 build/paste_check.py dist"))

    def test_a_broken_script_is_reported(self) -> None:
        import tempfile
        from pathlib import Path as _Path

        from build.paste_check import run_file

        with tempfile.TemporaryDirectory() as directory:
            finished = run_file(
                "import nonexistent_module_xyz\n", "broken.py", _Path(directory)
            )
        self.assertNotEqual(finished.returncode, 0)
        self.assertIn("nonexistent_module_xyz", finished.stderr)

    def test_a_working_script_runs_and_returns_its_output(self) -> None:
        import tempfile
        from pathlib import Path as _Path

        from build.paste_check import run_file

        script = "from verify_dont_trust.sha256 import sha256_hex\nprint(sha256_hex(b'abc'))\n"
        with tempfile.TemporaryDirectory() as directory:
            finished = run_file(script, "works.py", _Path(directory))
        self.assertEqual(finished.returncode, 0)
        self.assertEqual(
            finished.stdout.strip(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_every_example_the_site_publishes_is_a_complete_script(self) -> None:
        """Carries its own imports and prints something, so pasting it into an
        empty file and running it works with nothing added."""
        from build.usage import all_examples

        for example in all_examples():
            with self.subTest(caption=example.caption[:40]):
                self.assertIn("print(", example.source)
                self.assertFalse(example.source.startswith(">>>"))
                self.assertFalse(example.source.lstrip().startswith("$"))


class PythonVersionGuardTests(unittest.TestCase):
    """A stock macOS python3 is 3.9, so this is the failure a reader following
    the instructions on their own laptop is most likely to hit. Without the
    guard they get `TypeError: zip() takes no keyword arguments` partway through
    selftest, which says nothing about the actual problem."""

    def test_the_package_states_its_minimum(self) -> None:
        import verify_dont_trust

        self.assertEqual(verify_dont_trust.MINIMUM_PYTHON, (3, 11))

    def test_the_guard_names_the_version_and_where_it_came_from(self) -> None:
        source = Path("verify_dont_trust/__init__.py").read_text(encoding="utf-8")
        for expected in ("sys.version_info", "MINIMUM_PYTHON", "sys.executable", "venv"):
            with self.subTest(expected=expected):
                self.assertIn(expected, source)

    def test_the_guard_exits_rather_than_raising_a_traceback(self) -> None:
        source = Path("verify_dont_trust/__init__.py").read_text(encoding="utf-8")
        self.assertIn("SystemExit", source)


class SiteIsSelfSufficientTests(unittest.TestCase):
    """The site claims a reader can copy the code off these pages and have a
    working toolkit, without downloading anything. That claim is either checked
    or it is decoration."""

    def test_every_package_file_is_published(self) -> None:
        from pathlib import Path as _Path

        from build.content import PACKAGE_FILES

        published = {path for path, _ in PACKAGE_FILES}
        on_disk = {
            p.relative_to(_Path(".")).as_posix()
            for p in _Path("verify_dont_trust").rglob("*.py")
        }
        missing = on_disk - published
        self.assertEqual(
            missing,
            set(),
            f"these modules exist but are not published on the site: {sorted(missing)}",
        )

    def test_complete_files_declare_where_to_save_them(self) -> None:
        from build.codeblock import read_excerpt, render_code_block

        whole = render_code_block(read_excerpt("verify_dont_trust/hashes.py"))
        self.assertIn('data-source-path="verify_dont_trust/hashes.py"', whole)
        self.assertIn("complete-file", whole)
        self.assertIn("save as", whole)

    def test_extracts_are_marked_and_offer_no_copy_button(self) -> None:
        """The renderer still supports extracts, and marks them honestly. The
        site publishes none: check_no_unrunnable_code fails the build if one
        appears, because an extract cannot be saved and run."""
        from build.codeblock import read_excerpt, render_code_block

        part = render_code_block(read_excerpt("verify_dont_trust/sha256.py", "padding"))
        self.assertNotIn("data-source-path", part)
        self.assertNotIn("data-copy", part)
        self.assertIn("excerpt, not a complete file", part)

    def test_the_site_publishes_no_extracts_at_all(self) -> None:
        from build.check import CheckReport, check_no_unrunnable_code

        report = CheckReport()
        check_no_unrunnable_code(
            "p.html", '<figure class="code excerpt" data-kind="excerpt">x</figure>', report
        )
        self.assertFalse(report.passed)
        self.assertIn("complete file", report.problems[0])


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


@unittest.skipUnless(
    WORDLIST_PRESENT,
    "building the site derives from the BIP84 vector, which needs the BIP39 "
    "word list; run `make wordlist` to fetch and verify it",
)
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

    def test_no_page_shows_code_that_cannot_be_run(self) -> None:
        """Every code block on the built site is a complete file. This is the
        one the walkthrough kept failing: its Stage 1 showed the dice_to_entropy
        function on its own, which refers to eight names defined elsewhere."""
        for path in self.output.glob("*.html"):
            with self.subTest(page=path.name):
                self.assertNotIn('data-kind="excerpt"', path.read_text(encoding="utf-8"))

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
