"""Robustness of scripts/brain-sync.py: links, file sizes, deny-list and Git state.

Sensitive-looking fixtures are assembled at runtime (see test_brain_sync.py).
"""

from __future__ import annotations

import contextlib
import io
import shutil
import subprocess  # nosec B404
import tempfile
import time
import unittest
import unittest.mock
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


class FileContentTests(VaultTest):
    def test_oversized_note_is_a_finding_and_is_not_read_whole(self) -> None:
        path = self.note("big.md", f"- {EMAIL}\n")
        with path.open("r+b") as handle:  # sparse: cheap to create, huge to read
            handle.truncate(256 * 1024 * 1024)
        reads: list[int] = []
        real_open = Path.open

        def spy(self: Path, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
            handle = real_open(self, *args, **kwargs)
            real_read = handle.read
            handle.read = lambda size=-1: reads.append(size) or real_read(size)  # type: ignore[method-assign]
            return handle

        with unittest.mock.patch.object(Path, "open", spy):
            _, findings = bs.lint_vault(self.vault, today=TODAY)
        self.assertEqual([(f.rule, f.path) for f in findings], [("BS006", "big.md")])
        self.assertTrue(reads and all(0 < size <= bs.MAX_NOTE_BYTES + 1 for size in reads))

    def test_note_at_the_size_limit_is_linted(self) -> None:
        path = self.note("edge.md", "")
        filler = "x" * 100 + "\n"
        body = filler * ((bs.MAX_NOTE_BYTES - len(HEADER)) // len(filler))
        path.write_bytes((HEADER + body).encode())
        self.assertLessEqual(path.stat().st_size, bs.MAX_NOTE_BYTES)
        self.assertEqual(self.rules(), [])

    def test_binary_and_non_utf8_notes(self) -> None:
        (self.vault / "bin.md").write_bytes(b"\x00\x01\xff\xfe" * 64)
        (self.vault / "latin.md").write_bytes(HEADER.encode() + "- caf\xe9\n".encode("latin-1"))
        self.assertEqual(self.rules(), ["BS000", "BS000"])

    def test_crlf_and_cr_notes_keep_their_frontmatter(self) -> None:
        (self.vault / "crlf.md").write_bytes((HEADER + "- fine\n").replace("\n", "\r\n").encode())
        (self.vault / "cr.md").write_bytes((HEADER + "- fine\n").replace("\n", "\r").encode())
        self.assertEqual(self.rules(), [])

    def test_unreadable_note_is_a_finding_not_a_crash(self) -> None:
        self.note("a.md", "- fine\n")
        real_open = Path.open

        def deny(self: Path, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
            if self.name == "a.md":
                raise PermissionError(13, "Permission denied")
            return real_open(self, *args, **kwargs)

        with unittest.mock.patch.object(Path, "open", deny):
            _, findings = bs.lint_vault(self.vault, today=TODAY)
        self.assertEqual([(f.rule, f.message) for f in findings], [("BS000", "cannot be read")])


class DenylistTests(VaultTest):
    def run_cli(self, *args: str) -> tuple[int, str]:
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = bs.main(["--vault", str(self.vault), *args])
        return code, err.getvalue()

    def test_non_utf8_denylist_is_a_usage_error(self) -> None:
        self.note("a.md", "- fine\n")
        with tempfile.TemporaryDirectory() as outside:
            denylist = Path(outside) / "deny.txt"
            denylist.write_bytes("caf\xe9\n".encode("latin-1"))
            code, err = self.run_cli("--denylist", str(denylist))
        self.assertEqual(code, 2)
        self.assertIn("not valid UTF-8", err)
        self.assertNotIn("caf", err)

    def test_denylist_that_is_a_directory_is_a_usage_error(self) -> None:
        self.note("a.md", "- fine\n")
        with tempfile.TemporaryDirectory() as outside:
            self.assertEqual(self.run_cli("--denylist", outside)[0], 2)


@unittest.skipIf(shutil.which("git") is None, "git not installed")
class GitStateTests(VaultTest):
    def git(self, *args: str, cwd: Path | None = None, check: bool = True) -> str:
        return subprocess.run(  # nosec B603 B607
            ["git", "-C", str(cwd or self.vault), *args],
            capture_output=True,
            text=True,
            check=check,
        ).stdout

    def init(self, where: Path | None = None) -> None:
        where = where or self.vault
        self.git("init", "-q", "-b", "main", cwd=where)
        for key, value in (
            ("commit.gpgsign", "false"),
            ("user.name", "test"),
            ("user.email", "test@example.com"),
        ):
            self.git("config", key, value, cwd=where)

    def snap(self) -> tuple[int, str]:
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = bs.main(["--vault", str(self.vault), "--snapshot"])
        return code, err.getvalue()

    def test_vault_nested_in_a_bigger_repository_is_refused(self) -> None:
        repo = self.vault
        self.init(repo)
        (repo / "other.txt").write_text(f"{EMAIL}\n", encoding="utf-8")
        nested = repo / "vault"
        nested.mkdir()
        (nested / "a.md").write_text(HEADER + "- fine\n", encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = bs.main(["--vault", str(nested), "--snapshot"])
        self.assertEqual(code, 2)
        self.assertIn("top level", err.getvalue())
        self.assertEqual(self.git("rev-list", "--all", cwd=repo), "")
        self.assertEqual(self.git("diff", "--cached", "--name-only", cwd=repo), "")

    def conflict(self) -> None:
        """Leave the vault in the middle of a conflicting merge."""
        self.init()
        self.note("a.md", "- base\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        self.git("checkout", "-qb", "other")
        self.note("a.md", "- other\n")
        self.git("commit", "-qam", "other")
        self.git("checkout", "-q", "main")
        self.note("a.md", "- main\n")
        self.git("commit", "-qam", "main")
        self.git("merge", "other", check=False)

    def test_merge_with_conflicts_is_not_concluded(self) -> None:
        self.conflict()
        head = self.git("rev-parse", "HEAD")
        code, err = self.snap()
        self.assertEqual(code, 2)
        self.assertIn("MERGE_HEAD", err)
        self.assertEqual(self.git("rev-parse", "HEAD"), head)
        self.assertNotEqual(self.git("ls-files", "--unmerged"), "")  # still the user's to resolve

    def test_conflicts_without_a_merge_head_are_refused(self) -> None:
        self.conflict()
        merge_head = Path(self.git("rev-parse", "--git-path", "MERGE_HEAD").strip())
        (self.vault / merge_head).unlink()  # as after a conflicting 'git stash pop'
        code, err = self.snap()
        self.assertEqual(code, 2)
        self.assertIn("conflicts", err)

    def test_rebase_in_progress_is_refused(self) -> None:
        self.init()
        self.note("a.md", "- fine\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        marker = Path(self.git("rev-parse", "--git-path", "rebase-merge").strip())
        (self.vault / marker).mkdir()
        self.note("b.md", "- new\n")
        self.assertEqual(self.snap()[0], 2)
        self.assertEqual(self.git("rev-list", "--count", "HEAD").strip(), "1")

    def test_index_lock_is_a_runtime_error(self) -> None:
        self.init()
        self.note("a.md", "- fine\n")
        lock = Path(self.git("rev-parse", "--git-path", "index.lock").strip())
        (self.vault / lock).write_text("", encoding="utf-8")
        code, err = self.snap()
        self.assertEqual(code, 2)
        self.assertIn("git add failed", err)

    def snap_while_linting(self, change) -> tuple[int, str]:  # type: ignore[no-untyped-def]
        """Run --snapshot, applying ``change`` right after the lint has read the notes."""
        real_lint = bs.lint_vault

        def lint_then_change(*args: object, **kwargs: object):  # type: ignore[no-untyped-def]
            result = real_lint(*args, **kwargs)
            change()
            return result

        with unittest.mock.patch.object(bs, "lint_vault", lint_then_change):
            return self.snap()

    def test_note_edited_after_the_lint_is_not_committed(self) -> None:
        self.init()
        self.note("a.md", "- fine\n")
        code, err = self.snap_while_linting(lambda: self.note("a.md", f"- {EMAIL}\n"))
        self.assertEqual(code, 2)
        self.assertIn("changed while they were linted", err)
        self.assertEqual(self.git("rev-list", "--all"), "")

    def test_note_added_or_removed_after_the_lint_is_not_committed(self) -> None:
        self.init()
        self.note("a.md", "- fine\n")
        self.assertEqual(self.snap_while_linting(lambda: self.note("b.md", f"- {EMAIL}\n"))[0], 2)
        (self.vault / "b.md").unlink()
        self.assertEqual(self.snap()[0], 0)
        self.note("c.md", "- fine\n")
        self.assertEqual(self.snap_while_linting(lambda: (self.vault / "c.md").unlink())[0], 2)
        self.assertEqual(self.git("rev-list", "--count", "HEAD").strip(), "1")

    def test_changes_outside_the_notes_do_not_abort(self) -> None:
        self.init()
        self.note("a.md", "- fine\n")
        (self.vault / ".obsidian").mkdir()

        def touch_workspace() -> None:
            (self.vault / ".obsidian" / "workspace.json").write_text("{}", encoding="utf-8")

        self.assertEqual(self.snap_while_linting(touch_workspace)[0], 0)

    def test_git_missing_or_hanging_is_a_runtime_error(self) -> None:
        self.init()
        self.note("a.md", "- fine\n")
        with unittest.mock.patch.object(bs.shutil, "which", return_value=None):
            code, err = self.snap()
        self.assertEqual((code, "git is not installed" in err), (2, True))
        hang = subprocess.TimeoutExpired(cmd="git", timeout=120)
        with unittest.mock.patch.object(bs.subprocess, "run", side_effect=hang):
            self.assertEqual(self.snap()[0], 2)
        self.assertEqual(self.git("rev-list", "--all"), "")

    def test_failing_commit_is_a_runtime_error(self) -> None:
        self.init()
        self.note("a.md", "- fine\n")
        hooks = Path(self.git("rev-parse", "--git-path", "hooks").strip())
        hook = self.vault / hooks / "pre-commit"
        hook.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        hook.chmod(0o755)
        code, err = self.snap()
        self.assertEqual(code, 2)
        self.assertIn("git commit failed", err)
        self.assertEqual(self.git("rev-list", "--all"), "")

    def test_vault_at_the_top_level_is_committed(self) -> None:
        self.init()
        self.note("a.md", "- fine\n")
        self.assertEqual(self.snap()[0], 0)
        self.assertEqual(self.git("show", "--name-only", "--format=").split(), ["a.md"])


class ByteOrderMarkTests(VaultTest):
    """Windows editors, and PowerShell 5.1, save UTF-8 with a byte order mark."""

    BOM = "\ufeff".encode()

    def test_note_with_a_byte_order_mark_keeps_its_frontmatter(self) -> None:
        (self.vault / "bom.md").write_bytes(self.BOM + (HEADER + "- fine\n").encode())
        self.assertEqual(self.rules(), [])

    def test_note_with_a_byte_order_mark_is_still_scanned(self) -> None:
        (self.vault / "bom.md").write_bytes(self.BOM + (HEADER + f"- {EMAIL}\n").encode())
        self.assertEqual(self.rules(), ["BS101"])

    def test_first_term_of_a_deny_list_with_a_byte_order_mark_matches(self) -> None:
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        deny = Path(outside.name) / "deny.txt"
        deny.write_bytes(self.BOM + b"privateterm\n")
        self.note("a.md", "- mentions privateterm here\n")
        self.assertEqual(self.rules(denylist=bs.load_denylist(deny)), ["BS107"])


class HostileLineTests(VaultTest):
    def test_long_unbroken_line_is_linted_in_linear_time(self) -> None:
        # A pasted blob: the e-mail pattern used to rescan the rest of it at every position.
        self.note("blob.md", "```\n" + "a." * 100_000 + "\n```\n")
        start = time.perf_counter()
        self.assertEqual(self.rules(), [])
        self.assertLess(time.perf_counter() - start, 5.0)

    def test_address_with_a_very_long_local_part_is_still_found(self) -> None:
        self.note("a.md", "```\n" + "a" * 500 + EMAIL + "\n```\n")
        self.assertEqual(self.rules(), ["BS101"])

