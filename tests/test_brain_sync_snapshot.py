"""What a snapshot of the vault may run, and what it may record (SECURITY_AUDIT.md, H2 and H3).

Sensitive-looking fixtures are assembled at runtime (see test_brain_sync.py).
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess  # nosec B404
import tempfile
import unittest
import unittest.mock
from pathlib import Path

# unittest discover -s tests puts this directory on sys.path.
from test_brain_sync import CGNAT, EMAIL, HEADER, TODAY, TOKEN, VaultTest, bs


@unittest.skipIf(shutil.which("git") is None, "git not installed")
class SnapshotTest(VaultTest):
    def setUp(self) -> None:
        super().setUp()
        self.git("init", "-q", "-b", "main")
        for key, value in (("user.name", "test"), ("user.email", "test@example.com")):
            self.git("config", key, value)
        self.git("config", "commit.gpgsign", "false")
        self.note("a.md", "- fine\n")

    def git(self, *args: str) -> str:
        return subprocess.run(  # nosec B603 B607
            ["git", "-C", str(self.vault), *args], capture_output=True, encoding="utf-8", check=True
        ).stdout

    def write(self, rel: str, content: str | bytes) -> Path:
        path = self.vault / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
        return path

    def snap(self, *args: str) -> tuple[int, str]:
        """Exit code and everything printed."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = bs.main(["--vault", str(self.vault), "--snapshot", *args])
        return code, out.getvalue()

    def committed(self) -> list[str]:
        if not self.git("rev-list", "--all").strip():
            return []
        return self.git("ls-tree", "-r", "--name-only", "-z", "HEAD").split("\0")[:-1]


class CommandTests(SnapshotTest):
    """The repository belongs to whoever writes in the vault: nothing in it may run."""

    def setUp(self) -> None:
        super().setUp()
        self._outside = tempfile.TemporaryDirectory()
        self.addCleanup(self._outside.cleanup)
        self.proof = Path(self._outside.name) / "ran"
        self.command = f"echo x >> '{self.proof.as_posix()}'"
        self.script = Path(self._outside.name) / "script.sh"
        self.script.write_text(f"#!/bin/sh\n{self.command}\n", encoding="utf-8", newline="\n")
        self.script.chmod(0o755)

    def test_hooks_do_not_run(self) -> None:
        for name in ("pre-commit", "prepare-commit-msg", "commit-msg", "post-commit", "post-index-change"):
            hook = self.vault / ".git" / "hooks" / name
            hook.parent.mkdir(exist_ok=True)
            shutil.copy(self.script, hook)
        self.assertEqual(self.snap()[0], 0)
        self.assertEqual(self.committed(), ["a.md"])
        self.assertFalse(self.proof.exists())

    def test_the_hooks_folder_cannot_be_moved(self) -> None:
        hooks = self.vault / "hooks"
        hooks.mkdir()
        shutil.copy(self.script, hooks / "pre-commit")
        self.git("config", "core.hooksPath", "hooks")
        self.assertEqual(self.snap()[0], 0)
        self.assertFalse(self.proof.exists())

    def test_the_file_monitor_does_not_run(self) -> None:
        self.git("config", "core.fsmonitor", self.script.as_posix())
        self.assertEqual(self.snap()[0], 0)
        self.assertFalse(self.proof.exists())

    def test_the_signing_program_does_not_run(self) -> None:
        self.git("config", "commit.gpgsign", "true")
        self.git("config", "gpg.format", "openpgp")
        self.git("config", "gpg.program", self.script.as_posix())
        self.assertEqual(self.snap()[0], 0)
        self.assertEqual(self.committed(), ["a.md"])
        self.assertFalse(self.proof.exists())

    def test_settings_that_run_commands_or_move_the_vault_are_refused(self) -> None:
        other = Path(self._outside.name) / "other"
        other.write_text(f'[filter "x"]\n\tclean = {self.script.as_posix()}\n', encoding="utf-8")
        self.write(".gitattributes", "* filter=x\n")
        for key, value in (
            ("filter.x.clean", self.script.as_posix()),
            ("filter.x.process", self.script.as_posix()),
            ("FILTER.x.smudge", "cat"),
            ("include.path", other.as_posix()),
            ("includeIf.gitdir:**.path", other.as_posix()),
            ("extensions.worktreeConfig", "true"),
            ("core.worktree", self.vault.as_posix()),
            ("hook.x.command", self.command),
            ("gc.recentObjectsHook", self.command),
            ("remote.x.promisor", "true"),
        ):
            with self.subTest(key):
                self.git("config", key, value)
                code, output = self.snap()
                self.git("config", "--unset", key)
                self.assertEqual(code, 2)
                self.assertIn(key.split(".")[0].lower(), output.lower())
                self.assertNotIn(self._outside.name, output)
        self.assertEqual(self.committed(), [])
        self.assertFalse(self.proof.exists())

    def test_a_repository_inside_the_vault_is_refused(self) -> None:
        nested = self.vault / "project"
        nested.mkdir()
        self.write("project/file.txt", "x\n")
        for command in (["init", "-q"], ["add", "-A"]):
            subprocess.run(["git", "-C", str(nested), *command], check=True)  # nosec B603 B607
        subprocess.run(  # nosec B603 B607
            ["git", "-C", str(nested), "-c", "user.name=t", "-c", "user.email=t@example.com",
             "-c", "commit.gpgsign=false", "commit", "-qm", "x"], check=True,
        )
        code, output = self.snap()
        self.assertEqual(code, 2)
        self.assertIn("project", output)
        self.assertEqual(self.committed(), [])

    def test_ordinary_settings_are_accepted(self) -> None:
        for key, value in (("core.autocrlf", "false"), ("remote.origin.url", "https://example.com/x"),
                           ("branch.main.remote", "origin"), ("alias.st", "status")):
            self.git("config", key, value)
        self.assertEqual(self.snap()[0], 0)


class ContentTests(SnapshotTest):
    """What the lint did not see does not go into the history."""

    def test_excluded_folders_stay_out(self) -> None:
        self.write(".obsidian/plugins/sync/data.json", json.dumps({"token": TOKEN}))
        self.write(".trash/old.md", f"- {EMAIL}\n")
        self.write("sub/.trash/old.md", f"- {EMAIL}\n")
        self.write("private/x.txt", f"{EMAIL}\n")
        self.write("draft.tmp", f"{EMAIL}\n")
        code, _ = self.snap("--exclude", "private", "--exclude", "*.tmp")
        self.assertEqual((code, self.committed()), (0, ["a.md"]))

    def test_an_excluded_folder_that_git_ignores_is_no_error(self) -> None:
        self.write(".gitignore", ".obsidian/\n.trash/\n")
        self.write(".obsidian/app.json", "{}")
        self.assertEqual(self.snap()[0], 0)
        self.assertEqual(self.committed(), [".gitignore", "a.md"])

    def test_an_excluded_file_staged_by_hand_is_refused(self) -> None:
        self.write(".obsidian/app.json", "{}")
        self.git("add", "-A")
        code, output = self.snap()
        self.assertEqual(code, 2)
        self.assertIn("excluded", output)
        self.assertEqual(self.committed(), [])

    def test_an_excluded_folder_already_recorded_can_be_removed(self) -> None:
        self.write(".obsidian/app.json", "{}")
        self.git("add", "-A")
        self.git("commit", "-qm", "before")
        self.write(".obsidian/app.json", '{"changed": true}')
        self.note("b.md", "- new\n")
        self.assertEqual(self.snap()[0], 0)
        self.assertEqual(self.git("show", "HEAD:.obsidian/app.json"), "{}")
        self.git("rm", "-rq", "--cached", ".obsidian")
        self.assertEqual(self.snap()[0], 0)
        self.assertEqual(self.committed(), ["a.md", "b.md"])

    def test_other_text_files_are_checked(self) -> None:
        for rel, content, rule in (
            (".env", f"TOKEN={TOKEN}\n", "BS106"),
            ("board.canvas", json.dumps({"text": EMAIL}), "BS101"),
            ("sub/hosts.txt", f"one\ntwo {CGNAT}\n", "BS104"),
            ("windows.txt", ("\ufeff" + EMAIL).encode("utf-16-le"), "BS101"),
            ("latin.txt", "caf\xe9 ".encode("latin-1") + EMAIL.encode(), "BS101"),
        ):
            with self.subTest(rel):
                path = self.write(rel, content)
                code, output = self.snap()
                self.assertEqual(code, 1)
                self.assertIn(rule, output)
                self.assertIn(rel, output)
                self.assertIn("snapshot skipped", output)
                self.assertNotIn(EMAIL, output)
                self.assertEqual(self.git("diff", "--cached", "--name-only"), "")
                path.unlink()
        self.assertEqual(self.committed(), [])

    def test_a_changed_or_staged_file_is_checked_too(self) -> None:
        self.write("list.txt", "fine\n")
        self.assertEqual(self.snap()[0], 0)
        self.write("list.txt", f"{EMAIL}\n")
        self.assertEqual(self.snap()[0], 1)
        self.git("add", "-A")
        self.assertEqual(self.snap()[0], 1)
        (self.vault / "list.txt").unlink()
        self.assertEqual(self.snap()[0], 0)
        self.assertEqual(self.committed(), ["a.md"])

    def test_a_note_with_a_capital_extension_is_a_note(self) -> None:
        self.write("NOTA.MD", f"- {EMAIL}\n")
        self.assertEqual(self.rules(), ["BS001", "BS101"])

    def test_the_deny_list_covers_other_files_and_names(self) -> None:
        with tempfile.TemporaryDirectory() as outside:
            deny = Path(outside) / "deny.txt"
            deny.write_text("PrivateTerm\n", encoding="utf-8")
            for rel, content in (("x.txt", "a privateterm\n"), ("my PRIVATETERM.txt", "fine\n")):
                with self.subTest(rel):
                    path = self.write(rel, content)
                    code, output = self.snap("--denylist", str(deny))
                    self.assertEqual(code, 1)
                    self.assertIn("BS107", output)
                    self.assertNotIn("privateterm", output.casefold())
                    path.unlink()

    def test_names_are_checked_and_not_repeated(self) -> None:
        for rel in (f"people/{EMAIL}.md", f"{EMAIL}/note.md", f"{TOKEN}.png"):
            with self.subTest(rel):
                path = self.write(rel, HEADER + "- fine\n")
                for arguments in ((), ("--format", "json")):
                    code, output = self.snap(*arguments)
                    self.assertEqual(code, 1)
                    self.assertIn("name", output)
                    self.assertNotIn(EMAIL, output)
                    self.assertNotIn(TOKEN, output)
                path.unlink()
        self.assertEqual(self.committed(), [])

    def test_attachments_are_not_read_as_text(self) -> None:
        self.write("photo.png", b"\x89PNG\r\n\x1a\n\0\0\0\r" + os.urandom(3 * 1024 * 1024))
        self.write("paper.pdf", b"%PDF-1.7\n" + EMAIL.encode())
        self.assertEqual(self.snap()[0], 0)
        self.assertEqual(self.committed(), ["a.md", "paper.pdf", "photo.png"])

    def test_a_large_text_file_is_a_finding(self) -> None:
        self.write("dump.csv", b"x" * (bs.MAX_NOTE_BYTES + 1))
        code, output = self.snap()
        self.assertEqual(code, 1)
        self.assertIn("BS006", output)

    def test_a_file_that_appears_after_the_check_is_not_committed(self) -> None:
        real_git = bs._git

        def git_then_write(vault: Path, *args: str):  # type: ignore[no-untyped-def]
            if "add" in args:
                self.write("late.txt", f"{EMAIL}\n")
            return real_git(vault, *args)

        with unittest.mock.patch.object(bs, "_git", git_then_write):
            code, output = self.snap()
        self.assertEqual(code, 2)
        self.assertIn("changed while they were", output)
        self.assertEqual(self.committed(), [])
        self.assertEqual(self.snap()[0], 1)

    def test_names_with_odd_characters_are_recorded(self) -> None:
        names = ["com espaço.txt", "colchetes [1].txt", "olá.canvas"]
        for name in names:
            self.write(name, "fine\n")
        self.assertEqual(self.snap()[0], 0)
        self.assertEqual(sorted(self.committed()), sorted(["a.md", *names]))


class EchoTests(VaultTest):
    def test_a_broken_link_is_not_repeated(self) -> None:
        self.note("a.md", f"- [[{EMAIL}]]\n")
        _, findings = bs.lint_vault(self.vault, today=TODAY)
        self.assertEqual(sorted(f.rule for f in findings), ["BS004", "BS101"])
        self.assertTrue(all(EMAIL not in f.message for f in findings))


if __name__ == "__main__":
    unittest.main()
