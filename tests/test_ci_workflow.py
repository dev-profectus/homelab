"""The Ansible install in CI survives a passing outage of the package index."""

from __future__ import annotations

import re
import shutil
import subprocess
import textwrap
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "security.yml"


def _install_script() -> str:
    text = WORKFLOW.read_text(encoding="utf-8")
    step = text.split("- name: Install Ansible & validate playbook syntax", 1)[1]
    block = re.search(r"run: \|\n((?: {10}.*\n|\n)+)", step)
    assert block, "the step has no run block"
    return textwrap.dedent(block[1])


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class AnsibleInstallTest(unittest.TestCase):
    def _run(self, failures: int) -> tuple[int, str]:
        # Stand-ins for the network, the clock and Ansible; the script itself is the real one.
        stubs = f"""
        n=0
        python() {{ n=$((n + 1)); echo "pip attempt $n"; [ $n -gt {failures} ]; }}
        sleep() {{ echo "waited $1"; }}
        ansible-playbook() {{ echo "syntax checked"; }}
        """
        done = subprocess.run(
            [shutil.which("bash"), "-eo", "pipefail", "-c", stubs + _install_script()],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return done.returncode, done.stdout

    def test_it_runs_once_when_the_index_answers(self) -> None:
        code, out = self._run(0)
        self.assertEqual(code, 0)
        self.assertEqual(out.split("\n")[:2], ["pip attempt 1", "syntax checked"])

    def test_it_waits_longer_each_time_and_recovers(self) -> None:
        code, out = self._run(3)
        self.assertEqual(code, 0)
        self.assertEqual(re.findall(r"waited (\d+)", out), ["15", "30", "45"])
        self.assertIn("syntax checked", out)

    def test_a_lasting_outage_fails_without_checking(self) -> None:
        code, out = self._run(99)
        self.assertNotEqual(code, 0)
        self.assertEqual(len(re.findall("pip attempt", out)), 4)
        self.assertNotIn("syntax checked", out)


if __name__ == "__main__":
    unittest.main()
