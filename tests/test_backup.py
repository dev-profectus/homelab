"""homelab-backup.sh must not report success when a database was left out."""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "homelab-backup.sh"
TEMPLATE = ROOT / "ansible/roles/backups_and_timers/templates/homelab-backup.sh.j2"

# Functions win over commands, so nothing outside the temporary folder is touched.
FAKES = """
install() { mkdir -p "$BASE/data/backups"; }
restic() { for word in "$@"; do case "$word" in backup|forget|check) echo "restic $word" >> "$BASE/log";; esac; done; }
curl() { echo heartbeat >> "$BASE/log"; }
docker() {
  [ "$DOCKER" = down ] && return 1
  if [ "$1" = ps ]; then
    [ "$DOCKER" = up ] && echo nextcloud-db
    [ "$DOCKER" = broken ] && echo nextcloud-db
    [ "$DOCKER" = stopped ] && [ "$2" = -a ] && echo nextcloud-db
    # Many more names: a reader that stops at the first match breaks the pipe.
    i=0; while [ $i -lt 20000 ]; do echo "other-container-$i"; i=$((i+1)); done
    return 0
  fi
  [ "$DOCKER" = up ] && { echo dump; return 0; }
  echo partial
  return 1
}
"""


def find_bash() -> str | None:
    if os.name != "nt":
        return shutil.which("bash")
    git = shutil.which("git")  # not the bash of WSL, which has another file system
    for folder in Path(git).parents if git else ():
        if (folder / "git-cmd.exe").exists():
            return str(folder / "bin" / "bash.exe")
    return None


BASH = find_bash()


@unittest.skipIf(BASH is None, "bash not installed")
class BackupTests(unittest.TestCase):
    def run_backup(self, source: Path, docker: str) -> tuple[int, list[str], str, bool]:
        """Exit code, what ran in order, what was printed, and whether there is a dump."""
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            secrets = base / "root/.config/restic"
            secrets.mkdir(parents=True)
            (secrets / "kuma-push-url").write_text("https://example.com/push", encoding="utf-8")
            text = source.read_text(encoding="utf-8")
            text = text.replace("{{ '{{.Names}}' }}", "{{.Names}}")
            text = text.replace("{{ backup_data_root }}", "/data")
            text = text.replace("{{ nextcloud_db_container_name }}", "nextcloud-db")
            text = text.replace("/data/", f"{base.as_posix()}/data/")
            text = text.replace("/root/", f"{base.as_posix()}/root/")
            script = base / "backup.sh"
            script.write_text(FAKES + text, encoding="utf-8", newline="\n")
            done = subprocess.run(  # nosec B603
                [str(BASH), str(script)],
                capture_output=True,
                encoding="utf-8",
                timeout=60,
                env={**os.environ, "BASE": base.as_posix(), "DOCKER": docker},
            )
            log = base / "log"
            ran = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
            dumped = (base / "data/backups/nextcloud-db.sql.gz").exists()
            self.assertEqual(list((base / "data/backups").glob("*.tmp")), [])
            return done.returncode, ran, done.stderr, dumped

    def test_a_database_that_was_not_copied_is_a_failure(self) -> None:
        for source in (SCRIPT, TEMPLATE):
            for docker in ("stopped", "broken", "down"):
                with self.subTest(source.name, docker=docker):
                    code, ran, errors, dumped = self.run_backup(source, docker)
                    self.assertNotEqual(code, 0)
                    self.assertEqual(ran, ["restic backup", "restic forget", "restic check"])
                    self.assertIn("nextcloud-db", errors)
                    self.assertFalse(dumped)

    def test_a_complete_backup_sends_the_heartbeat(self) -> None:
        for source in (SCRIPT, TEMPLATE):
            for docker, expected in (("up", True), ("absent", False)):
                with self.subTest(source.name, docker=docker):
                    code, ran, errors, dumped = self.run_backup(source, docker)
                    self.assertEqual((code, errors), (0, ""))
                    self.assertEqual(ran[-1], "heartbeat")
                    self.assertEqual(dumped, expected)


if __name__ == "__main__":
    unittest.main()
