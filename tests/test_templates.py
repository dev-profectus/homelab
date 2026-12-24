"""What the Compose and Ansible templates give away (SECURITY_AUDIT.md, H4)."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROLES = ROOT / "ansible" / "roles"
# The disk with every application, dump and vault, or everything the applications keep.
SHARED = re.compile(r"/|/data(?:/appdata|/backups)?/?|\{\{\s*(?:data_root|appdata_dir|backups_dir)\s*\}\}/?")


def compose_templates() -> list[Path]:
    return [*ROOT.glob("scripts/**/docker-compose*.yml"), *ROLES.glob("*/templates/*compose*.j2")]


class MountTests(unittest.TestCase):
    def test_no_container_gets_the_whole_data_disk(self) -> None:
        templates = compose_templates()
        self.assertGreater(len(templates), 5)
        for template in templates:
            text = template.read_text(encoding="utf-8")
            sources = re.findall(r"^\s*- [\"']?((?:/|\{\{)[^\n:]*):/", text, re.MULTILINE)
            sources += re.findall(r"^\s*(?:- )?source:\s*[\"']?([^\n\"']+)", text, re.MULTILINE)
            for source in sources:
                with self.subTest(template.name, source=source):
                    self.assertIsNone(SHARED.fullmatch(source.strip()))

    def test_the_disk_marker_exists_before_the_agent_starts(self) -> None:
        defaults = (ROLES / "docker_host/defaults/main.yml").read_text(encoding="utf-8")
        self.assertIn('- "/data/.beszel"', defaults)

    def test_the_vault_folder_is_private(self) -> None:
        tasks = (ROLES / "soc_and_cockpit/tasks/main.yml").read_text(encoding="utf-8")
        [task] = [t for t in tasks.split("\n- name: ") if "appdata/vaultwarden/data" in t]
        self.assertIn('mode: "0700"', task)
        self.assertNotIn('"0755"', task)


if __name__ == "__main__":
    unittest.main()
