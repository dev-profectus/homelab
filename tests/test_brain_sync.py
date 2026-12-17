"""Tests for scripts/brain-sync.py (stdlib unittest: python -m unittest discover -s tests).

Sensitive-looking fixtures are assembled at runtime so that no address, key header or
token pattern appears literally in the repository (and secret scanners stay quiet).
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import shutil
import subprocess  # nosec B404
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "brain-sync.py"
_spec = importlib.util.spec_from_file_location("brain_sync", SCRIPT)
assert _spec is not None and _spec.loader is not None
bs = importlib.util.module_from_spec(_spec)
sys.modules["brain_sync"] = bs  # dataclasses resolve annotations through sys.modules
_spec.loader.exec_module(bs)

TODAY = date(2026, 12, 17)
HEADER = "---\nowner: someone\nupdated: 2026-12-01\ntags: [test]\n---\n"

EMAIL = "someone" + "@" + "mail.invalid"
MAC = ":".join(["02", "00", "00", "aa", "bb", "cc"])
IPV6 = "fd00" + "::" + "1"
CGNAT = ".".join(["100", "64", "0", "7"])
OUTSIDE_CGNAT = ".".join(["100", "128", "0", "1"])
KEY = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
TOKEN = "ghp" + "_" + "A1b2" * 9


class VaultTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.vault = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def note(self, rel: str, body: str, header: str = HEADER) -> Path:
        path = self.vault / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(header + body, encoding="utf-8")
        return path

    def rules(self, **kwargs: object) -> list[str]:
        _, findings = bs.lint_vault(self.vault, today=TODAY, **kwargs)
        return sorted(f.rule for f in findings)


class FrontmatterTests(VaultTest):
    def test_clean_note(self) -> None:
        self.note("a.md", "# A\n- one fact\n")
        self.assertEqual(self.rules(), [])

    def test_missing_and_unterminated_frontmatter(self) -> None:
        self.note("a.md", "# no header\n", header="")
        self.note("b.md", "# never closed\n", header="---\nowner: x\n")
        self.assertEqual(self.rules(), ["BS001", "BS001"])

    def test_missing_and_empty_required_keys(self) -> None:
        self.note("a.md", "x\n", header="---\nowner:\nupdated: 2026-12-01\n---\n")
        self.assertEqual(self.rules(), ["BS002", "BS002"])  # owner empty, tags missing

    def test_custom_required_keys(self) -> None:
        self.note("a.md", "x\n", header="---\nupdated: 2026-12-01\n---\n")
        self.assertEqual(self.rules(required=("updated",)), [])

    def test_updated_date_format_and_future(self) -> None:
        self.note("a.md", "x\n", header="---\nowner: a\ntags: []\nupdated: 17/12/2026\n---\n")
        self.note("b.md", "x\n", header="---\nowner: a\ntags: []\nupdated: 2026-02-30\n---\n")
        self.note("c.md", "x\n", header="---\nowner: a\ntags: []\nupdated: 2027-01-01\n---\n")
        self.note("d.md", "x\n", header="---\nowner: a\ntags: []\nupdated: '2026-12-17'\n---\n")
        self.assertEqual(self.rules(), ["BS003", "BS003", "BS003"])


class WikilinkTests(VaultTest):
    def test_resolution_forms(self) -> None:
        self.note("01_infra/server.md", "x\n")
        (self.vault / "img").mkdir()
        (self.vault / "img" / "diagram.png").write_bytes(b"")
        self.note(
            "index.md",
            "- [[server]] [[SERVER]] [[01_infra/server]] [[server|alias]] [[server#Disks]]\n"
            "- ![[diagram.png]] [[img/diagram.png]] [[#local heading]] [[server.md]]\n",
        )
        self.assertEqual(self.rules(), [])

    def test_broken_links_are_reported_once_each(self) -> None:
        self.note("index.md", "- [[missing]] and [[other/missing|x]]\n")
        _, findings = bs.lint_vault(self.vault, today=TODAY)
        self.assertEqual([f.rule for f in findings], ["BS004", "BS004"])
        self.assertTrue(all(f.line == 6 for f in findings))

    def test_links_in_code_are_ignored(self) -> None:
        self.note("index.md", "- `[[inline]]`\n```\n[[fenced]]\n```\n~~~\n[[tilde]]\n~~~\n")
        self.assertEqual(self.rules(), [])

    def test_excluded_directories_are_neither_linted_nor_linkable(self) -> None:
        self.note(".obsidian/plugin.md", "no header\n", header="")
        self.note("index.md", "- [[plugin]]\n")
        self.assertEqual(self.rules(), ["BS004"])


class LineLengthTests(VaultTest):
    def test_long_lines(self) -> None:
        long = "x" * 201
        self.note("a.md", f"{long}\n| {long} |\n```\n{long}\n```\n" + "y" * 200 + "\n")
        self.assertEqual(self.rules(), ["BS005"])
        self.assertEqual(self.rules(max_line=0), [])
        self.assertEqual(self.rules(max_line=300), [])

    def test_frontmatter_is_not_length_checked(self) -> None:
        self.note(
            "a.md", "x\n", header=f"---\nowner: a\ntags: [{'t' * 250}]\nupdated: 2026-12-01\n---\n"
        )
        self.assertEqual(self.rules(), [])


class OpsecTests(VaultTest):
    def test_each_sensitive_pattern(self) -> None:
        cases = {
            "BS101": EMAIL,
            "BS102": MAC,
            "BS103": IPV6,
            "BS104": CGNAT,
            "BS105": KEY,
            "BS106": TOKEN,
        }
        for rule, value in cases.items():
            with self.subTest(rule=rule):
                self.note("a.md", f"- value {value}\n")
                self.assertEqual(self.rules(), [rule])

    def test_findings_never_echo_the_value(self) -> None:
        self.note("a.md", f"- {EMAIL} {MAC} {IPV6} {CGNAT} {TOKEN}\n```\n{KEY}\n```\n")
        _, findings = bs.lint_vault(self.vault, today=TODAY)
        self.assertEqual(len(findings), 6)  # code blocks are scanned too
        rendered = json.dumps([f.__dict__ for f in findings])
        for value in (EMAIL, MAC, IPV6, CGNAT, KEY, TOKEN):
            self.assertNotIn(value, rendered)

    def test_documentation_values_and_lookalikes_are_allowed(self) -> None:
        self.note(
            "a.md",
            "- ops@example.org, 2001:db8::10, 00:00:5e:00:53:01, 192.0.2.10, 198.51.100.7\n"
            f"- backup at 03:00:12, C++ std::map, a :: b, {OUTSIDE_CGNAT}, 10.100.64.1\n",
        )
        self.assertEqual(self.rules(), [])

    def test_mac_is_not_double_reported_as_ipv6(self) -> None:
        self.note("a.md", f"- {MAC.upper()} and {MAC.replace(':', '-')}\n")
        self.assertEqual(self.rules(), ["BS102"])

    def test_denylist_is_case_insensitive(self) -> None:
        deny = self.vault.parent / f"{self.vault.name}-deny.txt"
        deny.write_text("# comment\n\nPrivateTerm\n", encoding="utf-8")
        self.addCleanup(deny.unlink)
        self.note("a.md", "- mentions privateterm here\n")
        self.assertEqual(self.rules(denylist=bs.load_denylist(deny)), ["BS107"])

    def test_non_utf8_note(self) -> None:
        (self.vault / "bad.md").write_bytes(b"---\nowner: \xff\n---\n")
        self.assertEqual(self.rules(), ["BS000"])


class CliTests(VaultTest):
    def run_cli(self, *args: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = bs.main(["--vault", str(self.vault), *args])
        return code, out.getvalue()

    def test_exit_codes_and_json(self) -> None:
        self.note("a.md", "- fine\n")
        self.assertEqual(self.run_cli()[0], 0)
        self.note("b.md", "- [[nowhere]]\n")
        code, out = self.run_cli("--format", "json")
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["notes"], 2)
        self.assertEqual(payload["findings"][0]["rule"], "BS004")
        self.assertIsNone(payload["snapshot"])

    def test_usage_errors(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(bs.main(["--vault", str(self.vault / "nope")]), 2)
            self.assertEqual(bs.main(["--vault", str(self.vault), "--max-line", "-1"]), 2)
            self.assertEqual(
                bs.main(["--vault", str(self.vault), "--denylist", str(self.vault / "x")]), 2
            )

    def test_snapshot_requires_a_git_repository(self) -> None:
        self.note("a.md", "- fine\n")
        if shutil.which("git") is None:
            self.skipTest("git not installed")
        self.assertEqual(self.run_cli("--snapshot")[0], 2)


@unittest.skipIf(shutil.which("git") is None, "git not installed")
class SnapshotTests(VaultTest):
    def git(self, *args: str) -> str:
        return subprocess.run(  # nosec B603 B607
            ["git", "-C", str(self.vault), *args], capture_output=True, text=True, check=True
        ).stdout

    def test_commits_only_when_clean_and_changed(self) -> None:
        self.git("init", "-q")
        self.git("config", "commit.gpgsign", "false")
        self.note("a.md", "- fine\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(bs.main(["--vault", str(self.vault), "--snapshot"]), 0)
        self.assertIn("; snapshot ", out.getvalue())
        self.assertRegex(self.git("log", "--format=%s"), r"^brain-sync: snapshot \d{4}-")
        self.assertEqual(
            self.git("log", "--format=%an <%ae>").strip(), "brain-sync <brain-sync@localhost>"
        )

        self.assertIsNone(bs.snapshot(self.vault))  # nothing changed

        self.note("b.md", "- [[broken]]\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(bs.main(["--vault", str(self.vault), "--snapshot"]), 1)
        self.assertEqual(len(self.git("log", "--format=%h").split()), 1)
        self.assertIn("b.md", self.git("status", "--porcelain"))


if __name__ == "__main__":
    unittest.main()
