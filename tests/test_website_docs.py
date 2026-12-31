"""The website must not drift from the repository it documents.

The site reuses content that also lives in the repo (case studies, examples).
Copies rot: someone fixes a number in one place and the other quietly keeps
claiming the old one. These tests fail when that happens.

They are deliberately cheap and offline - no build, no network - so they run in
the normal suite rather than only in the website workflow.
"""

import ast
import re
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).parent.parent
WEBSITE = ROOT / "website"
WEBSITE_DOCS = WEBSITE / "docs"


@unittest.skipUnless(WEBSITE.exists(), "website/ is not present")
class TestWebsiteStructure(unittest.TestCase):
    def test_every_sidebar_entry_resolves_to_a_file(self):
        """A sidebar id with no file breaks the build; catch it here first."""
        sidebar = (WEBSITE / "sidebars.ts").read_text(encoding="utf-8")
        ids = re.findall(r"'([a-z0-9][a-z0-9/-]*)'", sidebar)
        # Filter out config keys and type names, keeping doc ids.
        candidates = [i for i in ids if not i.startswith(("doc", "category"))]
        missing = [
            doc_id
            for doc_id in candidates
            if not (WEBSITE_DOCS / f"{doc_id}.md").exists()
            and not (WEBSITE_DOCS / f"{doc_id}.mdx").exists()
            and not (WEBSITE_DOCS / doc_id / "index.md").exists()
        ]
        self.assertEqual(missing, [], f"sidebar references missing docs: {missing}")

    def test_no_incompatible_image_scan_flags(self):
        """Published commands must not combine mutually exclusive scan modes."""
        paths = sorted(WEBSITE_DOCS.rglob("*.md"))
        paths += sorted(WEBSITE_DOCS.rglob("*.mdx"))
        paths += [
            ROOT / "README.md",
            WEBSITE / "src" / "components" / "transcripts.ts",
        ]

        offenders = []

        for path in paths:
            text = re.sub(r"\\\r?\n[ \t]*", " ", path.read_text(encoding="utf-8"))

            for number, line in enumerate(text.splitlines(), start=1):
                if "--image-only" in line and "--scan-only" in line:
                    offenders.append(f"{path.relative_to(ROOT)}:{number}")

        self.assertEqual(
            offenders,
            [],
            f"Incompatible scan flags in published commands: {offenders}",
        )

    def test_every_doc_has_front_matter(self):
        """Without a title, Docusaurus infers one from the filename."""
        for path in WEBSITE_DOCS.rglob("*.md"):
            text = path.read_text(encoding="utf-8")
            self.assertTrue(
                text.startswith("---\n"),
                f"{path.relative_to(ROOT)} is missing front matter",
            )
            self.assertIn(
                "title:",
                text.split("---")[1],
                f"{path.relative_to(ROOT)} front matter has no title",
            )

    def test_no_relative_links_escape_the_website(self):
        """Relative Markdown links must resolve inside the website."""
        offenders = []
        for path in WEBSITE_DOCS.rglob("*.md"):
            for _, link in re.findall(r"\[([^\]]*)\]\(([^)]+)\)", path.read_text(encoding="utf-8")):
                parsed = urlsplit(link)
                if parsed.scheme or parsed.netloc or not parsed.path:
                    continue

                target = unquote(parsed.path)
                if target.startswith("/"):
                    resolved = (WEBSITE / target.lstrip("/")).resolve()
                else:
                    resolved = (path.parent / target).resolve()

                try:
                    resolved.relative_to(WEBSITE.resolve())
                except ValueError:
                    offenders.append(f"{path.relative_to(ROOT)}: {link}")

        self.assertEqual(offenders, [], f"links escape the site root: {offenders}")


@unittest.skipUnless(WEBSITE.exists(), "website/ is not present")
class TestWebsiteIsolation(unittest.TestCase):
    """The scanner must never gain a frontend dependency."""

    def test_website_deps_are_not_in_the_package(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        for marker in ("docusaurus", "react", "node_modules"):
            self.assertNotIn(
                marker,
                pyproject.lower(),
                f"'{marker}' leaked into the Python package metadata",
            )

    def test_website_build_output_is_ignored(self):
        gitignore = (WEBSITE / ".gitignore").read_text(encoding="utf-8")
        for path in ("/build", "/.docusaurus", "/node_modules"):
            self.assertIn(path, gitignore, f"{path} is not gitignored")


@unittest.skipUnless(WEBSITE.exists(), "website/ is not present")
class TestComposeRulesStayInSync(unittest.TestCase):
    """The published Compose rules must match the scanner."""

    RULES_DIR = WEBSITE_DOCS / "rules"
    SOURCE_DIR = ROOT / "docs" / "rules"

    def get_scanner_rules(self):
        from docksec.enums import Severity

        scanner = ROOT / "docksec" / "compose_scanner.py"
        tree = ast.parse(scanner.read_text(encoding="utf-8"))
        rules = {}
        unparsed_calls = []
        conflicting_rules = []

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            if not isinstance(node.func, ast.Attribute):
                continue

            if node.func.attr != "_add_finding":
                continue

            if len(node.args) < 2:
                unparsed_calls.append(ast.unparse(node))
                continue

            rule_id, severity = node.args[:2]

            if (
                not isinstance(rule_id, ast.Constant)
                or not isinstance(rule_id.value, str)
                or not isinstance(severity, ast.Attribute)
            ):
                unparsed_calls.append(ast.unparse(node))
                continue

            rule_id = rule_id.value
            severity = Severity[severity.attr].value

            if rule_id in rules and rules[rule_id] != severity:
                conflicting_rules.append(f"{rule_id}: {rules[rule_id]} vs {severity}")
            else:
                rules[rule_id] = severity

        self.assertEqual(
            unparsed_calls,
            [],
            "Could not extract some scanner rules",
        )
        self.assertEqual(
            conflicting_rules,
            [],
            f"Conflicting severities for duplicate rule IDs: {conflicting_rules}",
        )

        return rules

    def get_index_rules(self):
        index = (self.RULES_DIR / "index.md").read_text(encoding="utf-8")
        pattern = (
            r"^\|\s*\[(compose-[a-z0-9-]+)\]\([^)]+\)"
            r"\s*\|\s*(CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN)\s*\|"
        )
        return dict(re.findall(pattern, index, re.MULTILINE))

    def test_every_scanner_rule_has_a_website_page(self):
        scanner_rules = set(self.get_scanner_rules())
        rule_files = self.RULES_DIR.glob("compose-*.md")
        website_rules = {path.stem for path in rule_files}

        self.assertEqual(
            scanner_rules,
            website_rules,
            f"Missing pages: {scanner_rules - website_rules}; "
            f"extra pages: {website_rules - scanner_rules}",
        )

    def test_index_contains_every_rule_with_correct_severity(self):
        scanner_rules = self.get_scanner_rules()
        index_rules = self.get_index_rules()

        mismatches = []
        for rule_id in sorted(scanner_rules.keys() | index_rules.keys()):
            expected = scanner_rules.get(rule_id)
            actual = index_rules.get(rule_id)

            if expected != actual:
                mismatches.append(f"{rule_id}: expected {expected!r}, got {actual!r}")

        self.assertEqual(
            mismatches,
            [],
            f"Scanner/index severity mismatches: {mismatches}",
        )

    def test_every_rule_page_has_correct_severity(self):
        scanner_rules = self.get_scanner_rules()
        mismatches = []

        for rule_id, expected in sorted(scanner_rules.items()):
            page = self.RULES_DIR / f"{rule_id}.md"
            if not page.exists():
                mismatches.append(f"{rule_id}: page is missing")
                continue

            match = re.search(
                r"^\*\*Severity:\*\*\s*" r"(CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN)\b",
                page.read_text(encoding="utf-8"),
                re.MULTILINE,
            )

            actual = match.group(1) if match else None
            if actual != expected:
                mismatches.append(f"{rule_id}: expected {expected!r}, got {actual!r}")

        self.assertEqual(
            mismatches,
            [],
            f"Scanner/page severity mismatches: {mismatches}",
        )

    def normalize_published_links(self, text):
        # Intentional source-to-website link rewrites.
        # Update this mapping whenever either copy's link targets change.
        link_mappings = {
            "https://github.com/OWASP/DockSec/blob/main/docksec/compose_scanner.py": "../../docksec/compose_scanner.py",
            "https://github.com/OWASP/DockSec/blob/main/docksec/provenance.py": "../../docksec/provenance.py",
            "index.md": "README.md",
            "../configuration.md#disabling-rules": "https://owasp.github.io/DockSec/docs/configuration#disabling-rules",
            "../configuration.md#waivers": "https://owasp.github.io/DockSec/docs/configuration#waivers",
            "../configuration.md#verifying-base-images": "https://owasp.github.io/DockSec/docs/configuration#verifying-base-images",
            "../exploit-chains.md": "https://owasp.github.io/DockSec/docs/exploit-chains",
        }

        return re.sub(
            r"(\]\()([^)]+)(\))",
            lambda match: (
                match.group(1)
                + link_mappings.get(match.group(2), match.group(2))
                + match.group(3)
            ),
            text,
        )

    def test_website_pages_match_source_pages(self):
        sources = sorted(self.SOURCE_DIR.glob("compose-*.md"))
        self.assertTrue(
            sources,
            f"No Compose rule source pages found in {self.SOURCE_DIR}",
        )

        for source in sources:
            website_page = self.RULES_DIR / source.name

            self.assertTrue(website_page.exists(), f"Missing {website_page}")

            original = source.read_text(encoding="utf-8")
            published = website_page.read_text(encoding="utf-8")

            published = re.sub(
                r"\A---\n.*?\n---\n\n",
                "",
                published,
                count=1,
                flags=re.DOTALL,
            )

            published = self.normalize_published_links(published)

            self.assertEqual(
                original,
                published,
                f"{source.name} differs from its published copy",
            )


    def test_image_signature_rules_are_published_and_indexed(self):
        expected_rules = {
            "image-unexpected-signer": "HIGH",
            "image-unsigned": "MEDIUM",
        }
        index = (self.RULES_DIR / "index.md").read_text(encoding="utf-8")
        sidebar = (WEBSITE / "sidebars.ts").read_text(encoding="utf-8")

        for rule_id, severity in expected_rules.items():
            with self.subTest(rule=rule_id):
                source = self.SOURCE_DIR / f"{rule_id}.md"
                published = self.RULES_DIR / f"{rule_id}.md"

                self.assertTrue(source.exists(), f"Missing source page: {source}")
                self.assertTrue(
                    published.exists(), f"Missing website page: {published}"
                )
                self.assertIsNotNone(
                    re.search(
                        rf"^\|\s*\[{rule_id}\]\({rule_id}\.md\)"
                        rf"\s*\|\s*{severity}\s*\|",
                        index,
                        re.MULTILINE,
                    ),
                    f"{rule_id} is missing from the website rule index",
                )
                self.assertIn(
                    f"'rules/{rule_id}'",
                    sidebar,
                    f"{rule_id} is missing from the website sidebar",
                )

                source_text = source.read_text(encoding="utf-8")
                published_text = re.sub(
                    r"\A---\n.*?\n---\n\n",
                    "",
                    published.read_text(encoding="utf-8"),
                    count=1,
                    flags=re.DOTALL,
                )
                published_text = self.normalize_published_links(published_text)
                self.assertEqual(
                    source_text,
                    published_text,
                    f"{rule_id} differs from its published copy",
                )



if __name__ == "__main__":
    unittest.main()
