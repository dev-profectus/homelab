"""Robustness of scripts/brain-sync.py: links, file sizes, deny-list and Git state.

Sensitive-looking fixtures are assembled at runtime (see test_brain_sync.py).
"""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

# unittest discover -s tests puts this directory on sys.path.
from test_brain_sync import EMAIL, HEADER, TODAY, VaultTest, bs


def _symlink(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError) as exc:  # Windows without Developer Mode
        raise unittest.SkipTest(f"cannot create symlinks here: {exc}") from exc


class LinkTests(VaultTest):
    def setUp(self) -> None:
        super().setUp()
        self._outside = tempfile.TemporaryDirectory()
        self.outside = Path(self._outside.name)
        (self.outside / "secret.md").write_text(HEADER + f"- {EMAIL}\n", encoding="utf-8")
        self.note("a.md", "- fine\n")

    def tearDown(self) -> None:
        self._outside.cleanup()
        super().tearDown()

    def test_file_and_directory_links_outside_the_vault_are_findings(self) -> None:
        _symlink(self.vault / "file.md", self.outside / "secret.md")
        _symlink(self.vault / "sub", self.outside)
        _, findings = bs.lint_vault(self.vault, today=TODAY)
        self.assertEqual(
            sorted((f.rule, f.path) for f in findings),
            [
                ("BS008", "file.md"),
                ("BS008", "sub"),
            ],
        )
        self.assertTrue(all(str(self.outside) not in f.message for f in findings))

    def test_links_inside_the_vault_are_fine(self) -> None:
        (self.vault / "real").mkdir()
        _symlink(self.vault / "alias.md", self.vault / "a.md")
        _symlink(self.vault / "alias-dir", self.vault / "real")
        self.assertEqual(self.rules(), [])

    def test_dangling_and_looping_links_are_findings(self) -> None:
        _symlink(self.vault / "gone.md", self.outside / "missing.md")
        _symlink(self.vault / "loop-a", self.vault / "loop-b")
        _symlink(self.vault / "loop-b", self.vault / "loop-a")
        rules = self.rules()
        self.assertIn("BS008", rules)
        self.assertTrue(set(rules) <= {"BS008"})

    def test_links_in_excluded_directories_are_ignored(self) -> None:
        (self.vault / ".obsidian").mkdir()
        _symlink(self.vault / ".obsidian" / "plugins", self.outside)
        self.assertEqual(self.rules(), [])

    def test_escaping_link_blocks_the_snapshot(self) -> None:
        _symlink(self.vault / "sub", self.outside)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(bs.main(["--vault", str(self.vault), "--snapshot"]), 1)


if __name__ == "__main__":
    unittest.main()
