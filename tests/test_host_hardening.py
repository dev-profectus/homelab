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


class SshdTests(unittest.TestCase):
    def test_the_role_checks_every_setting_it_writes(self) -> None:
        template = (ROLE / "templates" / "00-hardening.conf.j2").read_text(encoding="utf-8")
        written = dict(
            line.split(None, 1) for line in template.lower().splitlines() if line[:1].isalpha()
        )
        [check] = tasks_with("ansible.builtin.assert", "sshd_effective")
        checked = dict(re.findall(r'- "([a-z0-9]+) ([a-z0-9]+)"', check))
        for key in (
            "permitrootlogin",
            "passwordauthentication",
            "kbdinteractiveauthentication",
            "maxauthtries",
            "x11forwarding",
            "allowagentforwarding",
        ):
            self.assertEqual(checked[key], written[key], key)


class ExampleTests(unittest.TestCase):
    def test_the_hand_written_example_does_not_drift_from_the_role(self) -> None:
        def settings(path: Path) -> set[str]:
            lines = path.read_text(encoding="utf-8").splitlines()
            return {" ".join(line.split()) for line in lines if line[:1].isalpha()}

        example = settings(ROOT / "scripts" / "sshd" / "99-hardening.conf.example")
        role = settings(ROLE / "templates" / "00-hardening.conf.j2")
        self.assertEqual(example, {s for s in role if not s.startswith("PubkeyAccepted")})


if __name__ == "__main__":
    unittest.main()
