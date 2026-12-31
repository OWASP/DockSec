"""Tests for the changelog drafter's file handling.

The drafter rewrites CHANGELOG.md on every merge to main, so a parsing slip
would silently reshape hand-written entries or lose them. These tests cover
the structure handling; the model call is not exercised.
"""

import importlib.util
import re
import unittest
from datetime import datetime
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "draft_release",
    Path(__file__).parent.parent / ".github" / "scripts" / "draft_release.py",
)
draft_release = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(draft_release)

BASE = """# Changelog

## Unreleased

## 2026.9.21

### Added

- old entry
"""


def _section(text, heading):
    match = re.search(rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    return match.group(1) if match else None


class InsertTests(unittest.TestCase):
    def test_entries_go_under_their_category_in_unreleased(self):
        text = draft_release.insert(BASE, [
            {"pr": 5, "category": "Fixed", "text": "**A fix.** It works."},
            {"pr": 6, "category": "Added", "text": "**A flag.**"},
        ])
        body = _section(text, "Unreleased")
        self.assertIn("### Added\n\n- **A flag.** (#6)", body)
        self.assertIn("### Fixed\n\n- **A fix.** It works. (#5)", body)
        self.assertIn("- old entry", _section(text, "2026.9.21"))

    def test_existing_category_is_reused_not_duplicated(self):
        text = draft_release.insert(BASE, [{"pr": 5, "category": "Fixed", "text": "**One.**"}])
        text = draft_release.insert(text, [{"pr": 7, "category": "Fixed", "text": "**Two.**"}])
        body = _section(text, "Unreleased")
        self.assertEqual(body.count("### Fixed"), 1)
        self.assertLess(body.index("(#5)"), body.index("(#7)"))

    def test_qualified_heading_is_not_taken_for_the_plain_category(self):
        text = BASE.replace("## Unreleased\n", "## Unreleased\n\n### Added (adoption)\n\n- x\n")
        text = draft_release.insert(text, [{"pr": 5, "category": "Added", "text": "**New.**"}])
        body = _section(text, "Unreleased")
        self.assertIn("### Added (adoption)\n\n- x", body)
        self.assertIn("### Added\n\n- **New.** (#5)", body)

    def test_entries_are_wrapped_and_mentions_broken(self):
        line = draft_release.format_entry(
            "**Fix.** Thanks @someone " + "word " * 30 + "`--fail-on`", 9)
        self.assertTrue(all(len(row) <= 80 for row in line.splitlines()))
        self.assertTrue(line.startswith("- **Fix.**"))
        self.assertTrue(line.endswith("(#9)"))
        self.assertNotIn("@someone", line)
        self.assertIn("`--fail-on`", line.replace("\n  ", " "))


class FileReleaseTests(unittest.TestCase):
    def test_only_blocks_present_at_the_tag_move_under_the_release(self):
        released = BASE.replace("## Unreleased\n", "## Unreleased\n\n### Fixed\n\n- **A.**\n")
        text = BASE.replace("## Unreleased\n",
                            "## Unreleased\n\n### Fixed\n\n- **A.**\n\n- **Written later.**\n")
        filed = draft_release.file_release(text, "2026.12.28", released)
        self.assertIn("- **Written later.**", _section(filed, "Unreleased"))
        self.assertNotIn("**A.**", _section(filed, "Unreleased"))
        self.assertIn("### Fixed\n\n- **A.**", _section(filed, "2026.12.28"))
        self.assertLess(filed.index("## 2026.12.28"), filed.index("## 2026.9.21"))

    def test_everything_shipped_moves_verbatim(self):
        body = "### Fixed\n\n- **A.**\n- **B.**\n"
        text = BASE.replace("## Unreleased\n", "## Unreleased\n\n" + body)
        filed = draft_release.file_release(text, "2026.12.28", text)
        self.assertEqual(_section(filed, "2026.12.28").strip("\n"), body.strip("\n"))
        self.assertEqual(_section(filed, "Unreleased").strip(), "")

    def test_nothing_moves_when_the_release_already_has_a_heading(self):
        self.assertEqual(draft_release.file_release(BASE, "2026.9.21", BASE), BASE)

    def test_empty_unreleased_adds_no_empty_heading(self):
        filed = draft_release.file_release(BASE, "2026.12.28", BASE)
        self.assertNotIn("## 2026.12.28", filed)

    def test_real_changelog_section_survives_a_round_trip(self):
        text = (Path(__file__).parent.parent / "CHANGELOG.md").read_text(encoding="utf-8")
        body = _section(text, "2026.9.21").strip("\n")
        self.assertEqual(draft_release.render(draft_release.parse(body)), body)


class BotPullRequestTests(unittest.TestCase):
    def test_bot_pull_requests_are_internal_unless_they_touch_runtime_files(self):
        bot = {"is_bot": True}
        website = {"author": bot, "files": [{"path": "website/package-lock.json"}]}
        runtime = {"author": bot, "files": [{"path": "requirements.txt"}]}
        person = {"author": {"is_bot": False}, "files": [{"path": "website/x"}]}
        self.assertTrue(draft_release.bot_internal(website))
        self.assertFalse(draft_release.bot_internal(runtime))
        self.assertFalse(draft_release.bot_internal(person))


class VersionTests(unittest.TestCase):
    def test_calendar_version_with_suffix_when_taken(self):
        day = datetime(2026, 12, 25)
        self.assertEqual(draft_release.next_version(set(), day), "2026.12.25")
        self.assertEqual(draft_release.next_version({"v2026.12.25"}, day), "2026.12.25.1")
        self.assertEqual(
            draft_release.next_version({"v2026.12.25", "v2026.12.25.1"}, day), "2026.12.25.2")


if __name__ == "__main__":
    unittest.main()
