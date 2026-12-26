"""SSHD and Samba firewall hardening, as the role writes them."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROLE = ROOT / "ansible" / "roles" / "base_hardening"
TASKS = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8").split("\n- name: ")


def tasks_with(*fragments: str) -> list[str]:
    return [task for task in TASKS if all(fragment in task for fragment in fragments)]


class SambaFirewallTests(unittest.TestCase):
    def test_samba_is_allowed_only_from_lan_and_tailscale(self) -> None:
        for task in tasks_with("community.general.ufw", "'445'"):
            self.assertIn("[lan_cidr, tailscale_cidr]", task)
            self.assertIn("src:", task)
        allowed = [t for t in tasks_with("rule: allow", "445") if "delete: true" not in t]
        self.assertEqual(len(allowed), 1)

    def test_any_source_samba_rules_are_removed_after_the_narrow_ones_exist(self) -> None:
        removals = tasks_with("community.general.ufw", "delete: true")
        self.assertEqual(len(removals), 2)
        for task in removals:
            self.assertNotIn("src:", task)
        ports = set(re.findall(r'port: "(\d+)"', "".join(removals)))
        self.assertEqual(ports, {"137", "138", "139", "445"})
        narrow = next(i for i, t in enumerate(TASKS) if "and Samba from LAN" in t)
        self.assertTrue(all(TASKS.index(task) > narrow for task in removals))


if __name__ == "__main__":
    unittest.main()
