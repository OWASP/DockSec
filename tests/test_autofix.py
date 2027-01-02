"""Tests for `docksec --fix`.

A tool that edits someone's Dockerfile has to be conservative in a way that is
verifiable, so most of what is asserted here is what --fix refuses to do.
"""

import argparse
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from docksec import autofix
from docksec.cli import _apply_autofix
from docksec.remediation import build_plan


def _plan(rule_ids, dockerfile="Dockerfile"):
    findings = [
        {
            "VulnerabilityID": rule_id, "PkgName": "dockerfile",
            "Severity": "HIGH", "Line": 1, "Target": dockerfile,
            "Title": rule_id,
        }
        for rule_id in rule_ids
    ]
    return build_plan(findings, dockerfile)


def _write(tmp, content):
    path = os.path.join(tmp, "Dockerfile")
    Path(path).write_text(content)
    return path


class TestAddUser(unittest.TestCase):
    def test_user_is_inserted_before_cmd(self):
        """A USER line after CMD has no effect, so position matters."""
        lines = ["FROM alpine\n", "CMD [\"app\"]\n"]
        result, description = autofix._add_user(lines)
        joined = "".join(result)
        self.assertIn("USER appuser", joined)
        self.assertLess(joined.index("USER appuser"), joined.index("CMD"))
        self.assertIsNotNone(description)

    def test_existing_non_root_user_is_left_alone(self):
        lines = ["FROM alpine\n", "USER node\n", "CMD [\"app\"]\n"]
        result, description = autofix._add_user(lines)
        self.assertEqual(result, lines)
        self.assertIsNone(description)

    def test_file_with_no_cmd_still_gets_a_user(self):
        lines = ["FROM alpine\n", "RUN echo hi\n"]
        result, description = autofix._add_user(lines)
        self.assertIn("USER appuser", "".join(result))
        self.assertIsNotNone(description)


class TestExplicitRootUser(unittest.TestCase):
    """Switching an explicit `USER root` to a user the image does not have
    builds, but the container cannot start, so the line is left alone (#356)."""

    def _fix(self, content, dry_run=False):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, content)
            result = autofix.apply_to_dockerfile(path, _plan(["DS002"]), dry_run=dry_run)
            return result, Path(path).read_text()

    def test_explicit_root_is_left_alone_and_listed_for_review(self):
        for user in ("root", "0", "root:root", "0:0"):
            for dry_run in (False, True):
                with self.subTest(user=user, dry_run=dry_run):
                    content = f"FROM alpine\nUSER {user}\nCMD [\"app\"]\n"
                    result, after = self._fix(content, dry_run)
                    self.assertEqual(result.applied, [])
                    self.assertEqual(result.new_content, content)
                    self.assertEqual(after, content)
                    self.assertEqual([edit["rule"] for edit in result.skipped], ["DS002"])
                    self.assertIn(f"line 2 sets 'USER {user}'", result.skipped[0]["reason"])

    def test_root_after_a_non_root_user_is_listed_for_review(self):
        content = "FROM alpine\nUSER node\nUSER root\nCMD [\"app\"]\n"
        result, after = self._fix(content)
        self.assertEqual(after, content)
        self.assertIn("line 3", result.skipped[0]["reason"])

    def test_non_root_runtime_user_needs_nothing(self):
        for name, content in {
            "root in an earlier stage": (
                "FROM golang AS build\nUSER root\nRUN make\n"
                "FROM alpine\nUSER node\nCMD [\"app\"]\n"
            ),
            "root for one step": "FROM alpine\nUSER root\nRUN make\nUSER node\nCMD [\"app\"]\n",
        }.items():
            with self.subTest(name):
                result, after = self._fix(content)
                self.assertEqual(after, content)
                self.assertEqual(result.applied, [])
                self.assertEqual(result.skipped, [])


class TestFixCommand(unittest.TestCase):
    """What --fix tells the user when `USER root` stays in place."""

    def _run(self, content, rules):
        output = MagicMock()

        def scan(path, offline=False):
            text = Path(path).read_text()
            return [rule for rule, line in rules.items() if line in text], []

        with tempfile.TemporaryDirectory() as tmp:
            args = argparse.Namespace(
                dockerfile=_write(tmp, content), dry_run=False, force=True, offline=True
            )
            findings = [
                {"VulnerabilityID": rule, "PkgName": "dockerfile", "Severity": "HIGH",
                 "Line": 1, "Target": args.dockerfile, "Title": rule}
                for rule in rules
            ]
            results = {"json_data": findings, "dockerfile_findings": findings}
            with patch("docksec.findings.scan_dockerfile_findings", side_effect=scan):
                changed = _apply_autofix(output, args, results)
        return changed, output

    def test_root_user_alone_is_a_manual_item(self):
        changed, output = self._run(
            "FROM alpine\nUSER root\nCMD [\"app\"]\n", {"DS002": "USER root"}
        )
        self.assertIsNone(changed)
        output.fix_diff.assert_not_called()
        self.assertNotIn("already in place", output.info.call_args.args[0])
        self.assertIn("line 2 sets 'USER root'", output.detail.call_args.args[0])

    def test_rescan_still_counts_the_root_user(self):
        changed, output = self._run(
            "FROM alpine\nADD ./app /app\nUSER root\nCMD [\"/app\"]\n",
            {"DS002": "USER root", "DL3020": "ADD "},
        )
        self.assertTrue(changed)
        shown = output.fix_diff.call_args
        self.assertEqual((shown.kwargs["before"], shown.kwargs["after"]), (2, 1))
        self.assertEqual([edit["rule"] for edit in shown.args[1]], ["DL3020"])
        self.assertEqual([edit["rule"] for edit in shown.args[2]], ["DS002"])


class TestHealthcheckIsNotApplied(unittest.TestCase):
    """DockSec cannot know what this service considers healthy. A generic
    HEALTHCHECK would make DS026 pass while checking nothing useful, so the
    rule stays a manual item instead (#360)."""

    NO_HEALTHCHECK = "FROM alpine:3.20\nCMD [\"sleep\", \"infinity\"]\n"

    def test_ds026_is_listed_for_review_not_applied(self):
        applicable, needs_review = autofix.plan_edits(_plan(["DS026"]))
        self.assertEqual(applicable, [])
        self.assertEqual([edit["rule"] for edit in needs_review], ["DS026"])
        self.assertIn("ready", needs_review[0]["reason"])

    def test_fix_does_not_add_a_healthcheck(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, self.NO_HEALTHCHECK)
            result = autofix.apply_to_dockerfile(path, _plan(["DS026"]))
            self.assertEqual(result.applied, [])
            self.assertFalse(result.changed)
            self.assertEqual(Path(path).read_text(), self.NO_HEALTHCHECK)
            self.assertIsNone(result.backup_path)
            self.assertIn("DS026", [edit["rule"] for edit in result.skipped])

    def test_dry_run_does_not_add_a_healthcheck(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, self.NO_HEALTHCHECK)
            result = autofix.apply_to_dockerfile(path, _plan(["DS026"]), dry_run=True)
            self.assertEqual(result.applied, [])
            self.assertNotIn("HEALTHCHECK", result.new_content)
            self.assertEqual(result.diff(), "")

    def test_existing_healthcheck_is_left_alone(self):
        content = (
            "FROM alpine:3.20\n"
            "HEALTHCHECK CMD wget -qO- http://localhost:8080/health || exit 1\n"
            "CMD [\"app\"]\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, content)
            result = autofix.apply_to_dockerfile(path, _plan(["DS002", "DS026"]))
            self.assertEqual([edit["edit_kind"] for edit in result.applied], ["add_user"])
            new_content = Path(path).read_text()
            self.assertEqual(new_content.count("HEALTHCHECK"), 1)
            self.assertIn("http://localhost:8080/health", new_content)


class TestWholeInstructions(unittest.TestCase):
    """--fix used to look at single lines, so it could edit the wrong place (#406)."""

    def _fix(self, content, rule="DS002"):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, content)
            result = autofix.apply_to_dockerfile(path, _plan([rule]))
            return result, Path(path).read_text()

    def test_multi_line_healthcheck_is_not_split(self):
        healthcheck = "HEALTHCHECK --interval=30s \\\n  CMD python -c \"print('ok')\"\n"
        content = f"FROM python:3.12-slim\nCMD [\"python\", \"/app.py\"]\n{healthcheck}"
        _, after = self._fix(content)
        self.assertIn(healthcheck, after)
        self.assertLess(after.index("USER appuser"), after.index("CMD [\"python\""))

    def test_user_goes_into_the_last_stage(self):
        for name, first_stage in {
            "CMD in an earlier stage": "FROM node:22 AS dev\nCMD [\"npm\", \"start\"]\n",
            "USER in an earlier stage": "FROM node:22 AS dev\nUSER node\n",
            "USER root in an earlier stage": "FROM node:22 AS dev\nUSER root\n",
        }.items():
            with self.subTest(name):
                result, after = self._fix(f"{first_stage}FROM nginx:1.27\nCOPY site /site\n")
                self.assertTrue(after.startswith(first_stage + "FROM nginx:1.27\n"))
                self.assertIn("USER appuser", after)
                self.assertEqual(result.skipped, [])

    def test_user_inherited_from_an_earlier_stage_counts(self):
        """`FROM base` keeps the user of `base`, which may not be able to run useradd."""
        stages = "FROM node:22 AS Base\nUSER {}\nFROM alpine AS other\nFROM base\nCMD [\"app\"]\n"
        result, after = self._fix(stages.format("node"))
        self.assertEqual(after, stages.format("node"))
        self.assertEqual(result.skipped, [])

        result, after = self._fix(stages.format("root"))
        self.assertEqual(after, stages.format("root"))
        self.assertIn("line 2 sets 'USER root'", result.skipped[0]["reason"])

    def test_add_with_an_option_before_a_url_is_left_alone(self):
        remote = "ADD --chmod=755 https://example.com/tool /usr/bin/tool\n"
        _, after = self._fix(f"FROM alpine\nADD --chown=1:1 app.sh /app.sh\n{remote}", "DL3020")
        self.assertEqual(after, f"FROM alpine\nCOPY --chown=1:1 app.sh /app.sh\n{remote}")

    def test_add_with_a_url_on_the_next_line_is_left_alone(self):
        content = "FROM alpine\nADD \\\n  https://example.com/tool /usr/bin/tool\n"
        _, after = self._fix(content, "DL3020")
        self.assertEqual(after, content)

    def test_line_with_only_a_backslash_does_not_crash(self):
        _, after = self._fix("FROM alpine\nCMD [\"app\"]\n\\\n")
        self.assertLess(after.index("USER appuser"), after.index("CMD"))

    def test_user_is_found_through_a_chain_of_stages(self):
        """The last stage builds on b, and b on a. The stage between them does not count."""
        content = (
            "FROM alpine AS a\nUSER {}\nFROM a AS b\nRUN make\n"
            "FROM debian AS other\nUSER {}\nFROM b\nCMD [\"app\"]\n"
        )
        _, after = self._fix(content.format("node", "root"))
        self.assertEqual(after, content.format("node", "root"))

        result, _ = self._fix(content.format("root", "node"))
        self.assertIn("line 2 sets 'USER root'", result.skipped[0]["reason"])

    def test_edits_land_on_the_right_line(self):
        """Comments and blank lines inside an instruction and heredoc bodies are
        not instructions, but they still count as lines of the file."""
        before_target = {
            "comment in a continued instruction": "RUN one \\\n  # CMD in a comment\n  && two\n",
            "blank line in a continued instruction": "RUN one \\\n\n  && two\n",
            "heredoc body": "RUN <<EOF\nADD ./x /x\nCMD z\nEOF\n",
            "all of them": "RUN one \\\n  # note\n\n  && two\n\n# note\nCOPY <<A <<B /etc/\nCMD a\nA\nADD b /b\nB\n",
        }
        for name, text in before_target.items():
            start = f"FROM alpine\n{text}"
            with self.subTest(name, edit="add_user"):
                _, after = self._fix(f"{start}CMD [\"app\"]\n")
                user = (
                    "# Added by docksec --fix: run as a non-root user\n"
                    "RUN id -u appuser >/dev/null 2>&1 || "
                    "useradd --create-home --shell /bin/false appuser || "
                    "adduser -D -s /bin/false appuser\nUSER appuser\n"
                )
                self.assertEqual(after, f"{start}{user}CMD [\"app\"]\n")
            with self.subTest(name, edit="add_to_copy"):
                result, after = self._fix(f"{start}ADD ./app /app\nCMD [\"app\"]\n", "DL3020")
                self.assertEqual(after, f"{start}COPY ./app /app\nCMD [\"app\"]\n")
                line = start.count("\n") + 1
                self.assertEqual(
                    result.applied[0]["description"], f"converted ADD to COPY on line(s) {line}"
                )

    def test_only_the_add_keyword_is_replaced(self):
        for before, expected in {
            "  add ./add /add\n": "  COPY ./add /add\n",
            "# add the app\nADD --chown=add:add ./add /add\n":
                "# add the app\nCOPY --chown=add:add ./add /add\n",
            "\\\nADD ./app /app\n": "\\\nADD ./app /app\n",
        }.items():
            with self.subTest(before):
                result, after = self._fix("FROM alpine\n" + before, "DL3020")
                self.assertEqual(after, "FROM alpine\n" + expected)
                self.assertEqual(bool(result.applied), before != expected)

    def test_unclosed_heredoc_is_listed_for_review(self):
        content = "FROM alpine\nRUN <<EOF\necho hi\n"
        for rule in ("DS002", "DL3020"):
            with self.subTest(rule):
                result, after = self._fix(content, rule)
                self.assertEqual(after, content)
                self.assertIn("never closed", result.skipped[0]["reason"])


class TestImageWithoutShell(unittest.TestCase):
    """The user is created with a RUN line, which needs a shell in the image (#419)."""

    END = "COPY --from=build /app /app\nENTRYPOINT [\"/app\"]\n"

    def _fix(self, content):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, content)
            result = autofix.apply_to_dockerfile(path, _plan(["DS002"]))
            return result, Path(path).read_text()

    def test_image_without_a_shell_is_listed_for_review(self):
        distroless = "gcr.io/distroless/static-debian12"
        for name, (start, image) in {
            "scratch": ("FROM scratch\n", "scratch"),
            "distroless": (f"FROM {distroless}\n", distroless),
            "distroless with a platform and a tag": (
                f"FROM --platform=linux/amd64 {distroless}:nonroot AS final\n",
                f"{distroless}:nonroot",
            ),
            "stage built on scratch": (
                "FROM scratch AS base\nFROM alpine AS other\nFROM base\n", "scratch"
            ),
            "stage built on distroless": (
                f"FROM {distroless} AS base\nFROM base AS next\nFROM next\n", distroless
            ),
            "distroless from a build argument": (
                f"ARG BASE={distroless}\nFROM golang AS build\nFROM ${{BASE}}\n", distroless
            ),
        }.items():
            with self.subTest(name):
                content = start + self.END
                result, after = self._fix(content)
                self.assertEqual(after, content)
                self.assertEqual(result.applied, [])
                self.assertEqual([edit["rule"] for edit in result.skipped], ["DS002"])
                self.assertIn(f"'{image}' has no shell", result.skipped[0]["reason"])

    def test_only_the_image_of_the_last_stage_counts(self):
        for name, start in {
            "scratch in an earlier stage": "FROM scratch AS files\nFROM alpine\n",
            "distroless in an earlier stage": (
                "FROM gcr.io/distroless/static-debian12 AS files\nFROM alpine\n"
            ),
            "stage chosen by a build argument": (
                "ARG BASE=base\nFROM alpine AS base\nFROM ${BASE}\n"
            ),
            "build argument without a default": "ARG BASE\nFROM ${BASE}\n",
        }.items():
            with self.subTest(name):
                result, after = self._fix(start + self.END)
                self.assertIn("USER appuser\nENTRYPOINT", after)
                self.assertEqual(result.skipped, [])

    def test_existing_user_needs_nothing(self):
        content = "FROM scratch\nUSER 65532:65532\n" + self.END
        result, after = self._fix(content)
        self.assertEqual(after, content)
        self.assertEqual(result.skipped, [])


class TestAppuserAlreadyExists(unittest.TestCase):
    """Creating a user or group that already exists fails the build."""

    def _fix(self, content):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, content)
            result = autofix.apply_to_dockerfile(path, _plan(["DS002"]))
            return result, Path(path).read_text()

    def test_appuser_set_up_but_not_used_is_listed_for_review(self):
        for name, (content, line) in {
            "same stage": ("FROM debian\nRUN useradd --create-home appuser\nCMD [\"app\"]\n", 2),
            "parent stage": (
                "FROM debian AS base\nRUN useradd appuser\nFROM base\nCMD [\"app\"]\n", 2
            ),
            "group only, useradd": ("FROM debian\nRUN groupadd appuser\nCMD [\"app\"]\n", 2),
            "group only, adduser": ("FROM alpine\nRUN addgroup -S appuser\nCMD [\"app\"]\n", 2),
            "split over several lines": (
                "FROM debian\nRUN apt-get update && \\\n  useradd \\\n  # note\n  appuser\n", 2
            ),
            "after CMD": ("FROM alpine\nCMD [\"app\"]\nRUN adduser -D appuser\n", 3),
            "exec form": ('FROM debian\nRUN ["/usr/sbin/useradd","appuser"]\n', 2),
            "glued separator": ("FROM debian\nRUN useradd appuser&& true\n", 2),
            "inside an if": ("FROM debian\nRUN if true; then useradd 'appuser'; fi\n", 2),
            "redirected, group": ("FROM debian\nRUN groupadd appuser>/dev/null\n", 2),
            "redirected, user": ("FROM debian\nRUN useradd appuser>/dev/null\n", 2),
            "brackets in quotes": ('FROM debian\nRUN useradd -c "App (svc)" appuser\n', 2),
            "ampersand in quotes": ('FROM debian\nRUN useradd -c "R&D" appuser\n', 2),
            "hash in quotes": ("FROM debian\nRUN echo \"see #1\" 'a #b' && groupadd appuser\n", 2),
            "command passed to a shell": ('FROM debian\nRUN sh -c "useradd appuser; true"\n', 2),
            "backticks": ("FROM debian\nRUN echo `useradd appuser`\n", 2),
        }.items():
            with self.subTest(name):
                result, after = self._fix(content)
                self.assertEqual(after, content)
                self.assertEqual(result.applied, [])
                self.assertEqual([edit["rule"] for edit in result.skipped], ["DS002"])
                self.assertIn(
                    f"line {line} already sets up 'appuser'", result.skipped[0]["reason"]
                )

    def test_appuser_not_set_up_in_the_final_image_is_still_added(self):
        for name, content in {
            "unrelated builder stage": (
                "FROM debian AS build\nRUN useradd appuser\n"
                "FROM debian\nCOPY --from=build /a /a\nCMD [\"app\"]\n"
            ),
            "full line comment": "FROM debian\n# RUN useradd appuser\nCMD [\"app\"]\n",
            "shell comment": "FROM debian\nRUN true # then; useradd appuser\nCMD [\"app\"]\n",
            "chown": "FROM debian\nRUN useradd bob && chown appuser /app\nCMD [\"app\"]\n",
            "similar name": "FROM debian\nRUN useradd my-appuser\nCMD [\"app\"]\n",
            "not run in this build": "FROM debian\nONBUILD RUN useradd appuser\nCMD [\"app\"]\n",
        }.items():
            with self.subTest(name):
                result, after = self._fix(content)
                self.assertIn("USER appuser\nCMD", after)
                self.assertEqual(result.skipped, [])

    def test_added_line_keeps_an_appuser_the_search_cannot_see(self):
        content = "FROM debian\nRUN <<EOF\nuseradd appuser\nEOF\nCMD [\"app\"]\n"
        result, after = self._fix(content)
        self.assertIn(
            "RUN id -u appuser >/dev/null 2>&1 || useradd --create-home --shell /bin/false appuser"
            " || adduser -D -s /bin/false appuser\nUSER appuser\nCMD",
            after,
        )
        self.assertEqual(result.skipped, [])


class TestAptNoRecommends(unittest.TestCase):
    def test_flag_is_added(self):
        lines = ["RUN apt-get update && apt-get install -y curl\n"]
        result, description = autofix._apt_no_recommends(lines)
        self.assertIn("--no-install-recommends", result[0])
        self.assertIsNotNone(description)

    def test_existing_flag_is_not_duplicated(self):
        lines = ["RUN apt-get install --no-install-recommends -y curl\n"]
        result, description = autofix._apt_no_recommends(lines)
        self.assertEqual(result, lines)
        self.assertIsNone(description)
        self.assertEqual(result[0].count("--no-install-recommends"), 1)

    def test_flag_is_added_to_every_install_in_one_run(self):
        lines = ["RUN apt-get install -y curl && apt-get install -y git\n"]
        result, description = autofix._apt_no_recommends(lines)
        self.assertEqual(
            result[0],
            "RUN apt-get install --no-install-recommends -y curl"
            " && apt-get install --no-install-recommends -y git\n",
        )
        self.assertIsNotNone(description)

    def test_flag_before_install_subcommand_is_not_duplicated(self):
        lines = ["RUN apt-get --no-install-recommends install -y curl && apt-get install -y git\n"]
        result, description = autofix._apt_no_recommends(lines)
        self.assertEqual(
            result[0],
            "RUN apt-get --no-install-recommends install -y curl"
            " && apt-get install --no-install-recommends -y git\n",
        )
        self.assertEqual(result[0].count("--no-install-recommends"), 2)
        self.assertIsNotNone(description)

    def test_non_run_lines_and_heredocs_are_left_alone(self):
        cases = {
            "comment": "FROM debian:12\n# apt-get install -y curl\n",
            "env": 'FROM debian:12\nENV NOTE="run apt-get install -y curl"\n',
            "label": 'FROM debian:12\nLABEL hint="apt-get install -y curl"\n',
            "heredoc": (
                "FROM debian:12\n"
                "RUN cat <<EOF > /notes.txt\n"
                "apt-get install -y curl\n"
                "EOF\n"
            ),
        }
        for name, content in cases.items():
            with self.subTest(name):
                lines = content.splitlines(keepends=True)
                result, description = autofix._apt_no_recommends(lines)
                self.assertEqual(result, lines)
                self.assertIsNone(description)

    def test_flag_on_continuation_line_is_not_duplicated(self):
        lines = [
            "FROM debian:12\n",
            "RUN apt-get update && apt-get install \\\n",
            "    --no-install-recommends \\\n",
            "    -y curl\n",
        ]
        result, description = autofix._apt_no_recommends(lines)
        self.assertEqual(result, lines)
        self.assertIsNone(description)

    def test_multiline_run_edits_command_not_comment(self):
        lines = [
            "FROM debian:12\n",
            "RUN apt-get update && \\\n",
            "    # consider --no-install-recommends later\n",
            "    apt-get install -y curl\n",
        ]
        expected = [
            "FROM debian:12\n",
            "RUN apt-get update && \\\n",
            "    # consider --no-install-recommends later\n",
            "    apt-get install --no-install-recommends -y curl\n",
        ]
        result, description = autofix._apt_no_recommends(lines)
        self.assertEqual(result, expected)
        self.assertEqual(description, "added --no-install-recommends on line(s) 4")

    def test_unclosed_heredoc_is_listed_for_review(self):
        content = "FROM debian:12\nRUN <<EOF\napt-get install -y curl\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, content)
            result = autofix.apply_to_dockerfile(path, _plan(["DS029"]))
            self.assertEqual(Path(path).read_text(), content)
            self.assertEqual(result.applied, [])
            self.assertIn("never closed", result.skipped[0]["reason"])


class TestAddToCopy(unittest.TestCase):
    """ADD has behaviour COPY does not replicate, so only local paths convert."""

    def test_local_path_is_converted(self):
        result, description = autofix._add_to_copy(["ADD ./app /opt/app\n"])
        self.assertIn("COPY ./app", result[0])
        self.assertIsNotNone(description)

    def test_url_source_is_left_alone(self):
        """COPY cannot fetch a URL; converting would break the build."""
        lines = ["ADD https://example.com/f.tar.gz /tmp/\n"]
        result, description = autofix._add_to_copy(lines)
        self.assertEqual(result, lines)
        self.assertIsNone(description)

    def test_archive_source_is_left_alone(self):
        """ADD auto-extracts a local tarball; COPY does not."""
        lines = ["ADD release.tar.gz /opt/\n"]
        result, description = autofix._add_to_copy(lines)
        self.assertEqual(result, lines)
        self.assertIsNone(description)

    def _converts(self, line):
        lines = [f"{line}\n"]
        result, description = autofix._add_to_copy(lines)
        self.assertEqual(description is not None, result != lines)
        return result != lines

    def test_variable_source_is_left_alone(self):
        """The variable can hold a URL or an archive name, which COPY cannot handle."""
        for line in (
            "ADD ${APP_URL} /app.jar",
            "ADD $ROOTFS /",
            "ADD --chown=1:1 dist/$APP /app",
            "ADD app.py ${EXTRA} /app/",
            'ADD ["${APP_URL}", "/app.jar"]',
            'ADD ["${APP_URL}","/app.jar"]',
        ):
            with self.subTest(line):
                self.assertFalse(self._converts(line))

    def test_every_remote_source_is_left_alone(self):
        for line in (
            "ADD HTTPS://example.com/tool /tool",
            "ADD git://example.com/a.git /src",
            "ADD ssh://git@example.com/a.git /src",
            "ADD git@example.com:a/b.git /src",
            "ADD deploy@example.com:a/b.git /src",
            'ADD ["https://example.com/tool","/tool"]',
        ):
            with self.subTest(line):
                self.assertFalse(self._converts(line))

    def test_every_archive_name_is_left_alone(self):
        for name in ("a.tar", "a.tar.zst", "a.tgz", "a.tbz2", "a.txz", "a.TXZ", "a.tzst", "a.gz", "a.tar*"):
            for line in (f"ADD {name} /", f'ADD ["{name}","/"]', f'ADD "{name}" /'):
                with self.subTest(line):
                    self.assertFalse(self._converts(line))

    def test_option_that_copy_does_not_have_is_left_alone(self):
        for option in ("--unpack=true", "--unpack", "--checksum=sha256:0", "--keep-git-dir=true"):
            with self.subTest(option):
                self.assertFalse(self._converts(f"ADD {option} app /app"))

    def test_only_the_sources_decide(self):
        """A variable or an archive name in the destination does not matter."""
        for line in (
            "ADD app.py $HOME/",
            "ADD --chown=$USER:$USER app.py /app/",
            "ADD app.py /backup.tar",
            'ADD ["app.py", "$HOME/"]',
            'ADD ["my app.py","/app/"]',
        ):
            with self.subTest(line):
                self.assertTrue(self._converts(line))


class TestPlanFiltering(unittest.TestCase):
    def test_base_image_pin_is_never_applied(self):
        """Choosing a version is a judgement call, and a wrong tag breaks the
        build rather than leaving a finding in place."""
        applicable, needs_review = autofix.plan_edits(_plan(["DS001"]))
        self.assertEqual(applicable, [])
        self.assertEqual(len(needs_review), 1)
        self.assertIn("judgement", needs_review[0]["reason"])

    def test_secret_in_env_is_never_applied(self):
        applicable, _ = autofix.plan_edits(_plan(["DS031"]))
        self.assertEqual(applicable, [])

    def test_compose_changes_are_never_applied(self):
        """Editing a compose file changes runtime topology."""
        findings = [{
            "VulnerabilityID": "compose-privileged", "Severity": "CRITICAL",
            "Target": "c.yml:db:4", "PkgName": "docker-compose", "Title": "t",
        }]
        applicable, needs_review = autofix.plan_edits(build_plan(findings))
        self.assertEqual(applicable, [])
        self.assertTrue(any("topology" in e["reason"] for e in needs_review))

    def test_duplicate_edit_kinds_collapse(self):
        """DS002 and DL3002 both mean 'add a non-root USER' - one change."""
        applicable, _ = autofix.plan_edits(_plan(["DS002", "DL3002"]))
        self.assertEqual(len(applicable), 1)


class TestApplyToDockerfile(unittest.TestCase):
    CONTENT = (
        "FROM ubuntu:22.04\n"
        "RUN apt-get update && apt-get install -y curl\n"
        "ADD ./app /opt/app\n"
        "USER root\n"
        "CMD [\"/opt/app/start\"]\n"
    )

    def test_dry_run_does_not_touch_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, self.CONTENT)
            result = autofix.apply_to_dockerfile(
                path, _plan(["DS002", "DS029", "DL3020"]), dry_run=True
            )
            self.assertTrue(result.applied)
            self.assertEqual(Path(path).read_text(), self.CONTENT)
            self.assertIsNone(result.backup_path)
            self.assertTrue(result.diff())

    def test_apply_writes_the_file_and_keeps_a_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, self.CONTENT)
            result = autofix.apply_to_dockerfile(path, _plan(["DS002", "DS029"]))

            self.assertTrue(result.changed)
            self.assertNotEqual(Path(path).read_text(), self.CONTENT)
            self.assertIsNotNone(result.backup_path)
            self.assertEqual(Path(result.backup_path).read_text(), self.CONTENT)

    def test_a_second_run_keeps_the_first_backup(self):
        content = self.CONTENT.replace("USER root\n", "")
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, content)
            first = autofix.apply_to_dockerfile(path, _plan(["DS029"]))
            after_first = Path(path).read_text()
            second = autofix.apply_to_dockerfile(path, _plan(["DL3020"]))
            after_second = Path(path).read_text()
            third = autofix.apply_to_dockerfile(path, _plan(["DS002"]))

            self.assertEqual(first.backup_path, f"{path}.bak")
            self.assertEqual(second.backup_path, f"{path}.bak.1")
            self.assertEqual(third.backup_path, f"{path}.bak.2")
            self.assertEqual(Path(first.backup_path).read_text(), content)
            self.assertEqual(Path(second.backup_path).read_text(), after_first)
            self.assertEqual(Path(third.backup_path).read_text(), after_second)

    def test_a_backup_the_user_made_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, self.CONTENT)
            Path(f"{path}.bak").write_text("my own copy\n")
            result = autofix.apply_to_dockerfile(path, _plan(["DS029"]))

            self.assertEqual(Path(f"{path}.bak").read_text(), "my own copy\n")
            self.assertEqual(Path(result.backup_path).read_text(), self.CONTENT)

    def test_line_endings_are_kept(self):
        """Only the edited lines may change on disk (#606)."""
        user_block = (
            "# Added by docksec --fix: run as a non-root user\n"
            "RUN id -u appuser >/dev/null 2>&1 || "
            "useradd --create-home --shell /bin/false appuser || "
            "adduser -D -s /bin/false appuser\n"
            "USER appuser\n"
        )
        cases = {
            "user before CMD": (
                "FROM ubuntu:22.04\n"
                "RUN apt-get update && \\\n"
                "    apt-get install -y curl\n"
                "ADD ./app /opt/app\n"
                "CMD [\"/opt/app/start\"]\n",
                "FROM ubuntu:22.04\n"
                "RUN apt-get update && \\\n"
                "    apt-get install --no-install-recommends -y curl\n"
                "COPY ./app /opt/app\n"
                f"{user_block}"
                "CMD [\"/opt/app/start\"]\n",
            ),
            "user at the end, no final newline": (
                "FROM ubuntu:22.04\nADD ./app /opt/app",
                f"FROM ubuntu:22.04\nCOPY ./app /opt/app\n{user_block}",
            ),
            "flag on a continuation line": (
                "FROM ubuntu:22.04\n"
                "RUN apt-get install -y \\\n"
                "    --no-install-recommends curl\n"
                "ADD ./app /opt/app\n"
                "USER 1000\n",
                "FROM ubuntu:22.04\n"
                "RUN apt-get install -y \\\n"
                "    --no-install-recommends curl\n"
                "COPY ./app /opt/app\n"
                "USER 1000\n",
            ),
        }
        for name, (content, expected) in cases.items():
            for newline in ("\n", "\r\n"):
                with self.subTest(name, newline=newline), tempfile.TemporaryDirectory() as tmp:
                    original = content.replace("\n", newline).encode()
                    path = Path(tmp) / "Dockerfile"
                    path.write_bytes(original)

                    result = autofix.apply_to_dockerfile(
                        str(path), _plan(["DS002", "DS029", "DL3020"])
                    )

                    self.assertEqual(path.read_bytes(), expected.replace("\n", newline).encode())
                    self.assertEqual(Path(result.backup_path).read_bytes(), original)

    def test_an_empty_file_does_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_bytes(b"")
            autofix.apply_to_dockerfile(str(path), _plan(["DS002"]))
            self.assertTrue(path.read_bytes().endswith(b"USER appuser\n"))

    def test_each_line_of_a_mixed_file_keeps_its_ending(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_bytes(b"FROM alpine:3.22\r\nWORKDIR /app\nADD a /app/\r\nADD b /app/\n")
            autofix.apply_to_dockerfile(str(path), _plan(["DL3020"]))
            self.assertEqual(
                path.read_bytes(),
                b"FROM alpine:3.22\r\nWORKDIR /app\nCOPY a /app/\r\nCOPY b /app/\n",
            )

    def test_applying_twice_is_a_no_op(self):
        """Re-running must not stack duplicate USER lines."""
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, self.CONTENT)
            autofix.apply_to_dockerfile(path, _plan(["DS002", "DS026"]))
            after_first = Path(path).read_text()

            second = autofix.apply_to_dockerfile(path, _plan(["DS002", "DS026"]))
            self.assertEqual(Path(path).read_text(), after_first)
            self.assertEqual(second.applied, [])

    def test_unapplicable_edits_are_reported_not_attempted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, self.CONTENT)
            result = autofix.apply_to_dockerfile(path, _plan(["DS001", "DS031"]))
            self.assertEqual(result.applied, [])
            self.assertTrue(result.skipped)
            self.assertEqual(Path(path).read_text(), self.CONTENT)

    def test_diff_is_a_readable_unified_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, self.CONTENT)
            result = autofix.apply_to_dockerfile(path, _plan(["DS029"]), dry_run=True)
            diff = result.diff("Dockerfile")
            self.assertIn("--- a/Dockerfile", diff)
            self.assertIn("+++ b/Dockerfile", diff)
            self.assertTrue(any(line.startswith("+") for line in diff.splitlines()))


class TestWorkingTreeGuard(unittest.TestCase):
    """git is the real undo, so --fix makes sure git can help."""

    def _repo(self, tmp):
        subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
        subprocess.run(["git", "config", "user.email", "t@t.t"], cwd=tmp, check=True)
        subprocess.run(["git", "config", "user.name", "t"], cwd=tmp, check=True)
        path = _write(tmp, "FROM alpine\nCMD [\"x\"]\n")
        subprocess.run(["git", "add", "-A"], cwd=tmp, check=True)
        subprocess.run(["git", "commit", "-qm", "init"], cwd=tmp, check=True)
        return path

    def test_clean_tree_reports_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._repo(tmp)
            self.assertFalse(autofix.working_tree_is_dirty(path))

    def test_modified_file_reports_dirty(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._repo(tmp)
            Path(path).write_text("FROM alpine\n# edited\nCMD [\"x\"]\n")
            self.assertTrue(autofix.working_tree_is_dirty(path))

    def test_outside_a_repository_returns_unknown(self):
        """None means 'the question does not apply', which the caller must not
        confuse with 'clean'."""
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, "FROM alpine\n")
            self.assertIsNone(autofix.working_tree_is_dirty(path))


class TestRescan(unittest.TestCase):
    def test_rescan_counts_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(tmp, "FROM ubuntu:latest\nUSER root\nCMD [\"x\"]\n")
            count = autofix.rescan(path)
            if count is None:
                self.skipTest("scanners not available in this environment")
            self.assertGreater(count, 0)

    def test_rescan_failure_returns_none_rather_than_raising(self):
        self.assertIsNone(autofix.rescan("/nonexistent/path/Dockerfile"))


if __name__ == "__main__":
    unittest.main()
