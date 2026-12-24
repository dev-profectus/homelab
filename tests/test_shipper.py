"""scripts/log-sentinel-shipper.py: nothing written to a log may go by without being analysed."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import tempfile
import time
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "log-sentinel-shipper.py"
_spec = importlib.util.spec_from_file_location("shipper", SCRIPT)
assert _spec and _spec.loader
shipper = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(shipper)

ATTACKER = "203.0.113.50"
NOISE = f"Dec 24 10:00:00 h sshd[1]: Connection closed by {ATTACKER} port 22 [preauth]\n"


def caddy(uri: str = "/", pad: int = 0, ip: str = ATTACKER, marker: str = "") -> str:
    request = {"client_ip": ip, "host": "app.example", "uri": uri, "headers": {"X": ["p" * pad]}}
    return json.dumps({"ts": 1.5, "request": request, "status": 200, "size": marker}) + "\n"


def alert(rule: str = "LS001", ip: str = ATTACKER, resource: str = "", detail: str = "d") -> dict:
    return {
        "rule_id": rule,
        "severity": "HIGH",
        "source": "ssh",
        "title": "Title",
        "src_ip": ip,
        "evidence_count": 5,
        "detail": detail,
        "mitre_technique": "T1110",
        "nis2_reference": "NIS2 Art. 21",
        "recommended_action": "Act.",
        "resource": resource,
    }


class ShipperTest(unittest.TestCase):
    """Runs main() against log files in a temporary folder, with the SIEM and Telegram faked."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.auth, self.web = self.dir / "auth.log", self.dir / "access.json"
        self.state = self.dir / "state" / "state.json"
        self.batches: list[str] = []
        self.messages: list[str] = []
        self.alerts: Any = lambda _logs: []
        environment = {
            "LOG_FILES": f"{self.auth},{self.web}",
            "TELEGRAM_BOT_TOKEN": "t",
            "TELEGRAM_CHAT_ID": "c",
            "USE_AI_ON_ALERT": "false",
        }
        for patch in (
            unittest.mock.patch.dict(os.environ, environment),
            unittest.mock.patch.object(shipper, "ENV_FILE", self.dir / "none"),
            unittest.mock.patch.object(shipper, "STATE_PATH", self.state),
            unittest.mock.patch.object(shipper, "post_analyze", self._analyze),
            unittest.mock.patch.object(shipper, "send_telegram", self._send),
            unittest.mock.patch.object(shipper.time, "sleep", lambda _seconds: None),
            unittest.mock.patch("sys.argv", ["shipper"]),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.auth.write_text("", encoding="utf-8")
        self.web.write_text("", encoding="utf-8")

    def _analyze(self, _url: str, logs: str, **_options: Any) -> dict[str, Any]:
        self.assertLessEqual(len(logs), 500_000)  # what the API accepts
        self.batches.append(logs)
        return {"alerts": self.alerts(logs)}

    def _send(self, _token: str, _chat: str, message: str) -> None:
        self.assertLessEqual(len(message), 4_096)  # what Telegram accepts
        self.messages.append(message)

    def run_main(self) -> int:
        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            return shipper.main()

    def lines(self) -> list[str]:
        return "\n".join(self.batches).split("\n")

    @staticmethod
    def append(path: Path, text: str) -> None:
        with path.open("a", encoding="utf-8", newline="") as handle:
            handle.write(text)


class NoiseTests(ShipperTest):
    def test_noise_in_one_log_does_not_hide_another(self) -> None:
        self.run_main()
        self.append(self.auth, NOISE * 10_000)
        self.append(self.web, caddy("/.env"))
        self.run_main()
        self.assertEqual(sum("/.env" in line for line in self.lines()), 1)
        self.assertEqual(sum(line == NOISE.strip() for line in self.lines()), 10_000)

    def test_every_line_arrives_whole_and_once(self) -> None:
        self.run_main()
        sent = [caddy(f"/{index}", pad=index % 3_000) for index in range(1_500)]
        self.append(self.web, "".join(sent))
        self.append(self.auth, NOISE * 3_000)
        self.run_main()
        self.assertGreater(len(self.batches), 1)
        got = [line for line in self.lines() if line.startswith("{")]
        self.assertEqual(got, [line.strip() for line in sent])
        self.batches.clear()
        self.run_main()
        self.assertEqual(self.batches, [])

    def test_a_line_still_being_written_waits_for_its_end(self) -> None:
        self.run_main()
        line = caddy("/.env")
        self.append(self.web, line[:40])
        self.run_main()
        self.assertEqual(self.batches, [])
        self.append(self.web, line[40:])
        self.run_main()
        self.assertEqual(self.lines(), [line.strip()])

    def test_the_first_run_does_not_start_in_the_middle_of_a_line(self) -> None:
        self.append(self.web, "".join(caddy(f"/{i}", pad=700) for i in range(200)))
        self.run_main()
        self.assertTrue(self.lines()[0].startswith('{"ts"'))
        self.assertIn('"/199"', self.lines()[-1])

    def test_more_than_one_run_can_read_is_a_warning(self) -> None:
        self.run_main()
        self.append(self.auth, NOISE * 100)
        with unittest.mock.patch.object(shipper, "MAX_BATCHES", 2):
            with unittest.mock.patch.object(shipper, "MAX_CHUNK_BYTES", 4_000):
                self.run_main()
        self.assertEqual(len(self.batches), 2)
        self.assertIn("SHIPPER", self.messages[0])
        self.run_main()
        self.assertEqual(sum(line == NOISE.strip() for line in self.lines()), 100)


class LongLineTests(ShipperTest):
    def test_large_headers_are_dropped_and_the_request_is_analysed(self) -> None:
        self.run_main()
        self.append(self.web, caddy("/.env", pad=900_000) + caddy("/next"))
        self.run_main()
        entries = [json.loads(line) for line in self.lines()]
        self.assertEqual([entry["request"]["uri"] for entry in entries], ["/.env", "/next"])
        self.assertEqual(entries[0]["request"]["client_ip"], ATTACKER)
        self.assertEqual(entries[0]["status"], 200)

    def test_a_line_too_long_to_send_is_an_alert_with_its_address(self) -> None:
        self.run_main()
        self.append(self.web, caddy("/" + "a" * 600_000) + caddy("/next"))
        self.run_main()
        self.assertEqual(len(self.lines()), 1)
        self.assertIn("/next", self.lines()[0])
        self.assertEqual(len(self.messages), 1)
        self.assertIn(ATTACKER, self.messages[0])
        self.assertIn("access.json", self.messages[0])

    def test_a_long_text_line_keeps_both_ends(self) -> None:
        self.run_main()
        self.append(self.auth, f"Dec 24 10:00:00 h sshd[1]: Invalid user {'x' * 900_000} from {ATTACKER}\n")
        self.run_main()
        [line] = self.lines()
        self.assertTrue(line.startswith("Dec 24 10:00:00 h sshd[1]: Invalid user x"))
        self.assertTrue(line.endswith(f"x from {ATTACKER}"))

    def test_an_endless_line_is_skipped_without_being_loaded(self) -> None:
        self.run_main()
        with unittest.mock.patch.object(shipper, "MAX_RAW_LINE_BYTES", 50_000):
            self.append(self.web, "x" * 200_000 + "\n" + caddy("/next"))
            self.run_main()
        self.assertEqual(len(self.lines()), 1)
        self.assertIn("/next", self.lines()[0])
        self.assertIn("SHIPPER", self.messages[0])


class RotationTests(ShipperTest):
    def rotate(self, name: str, path: Path | None = None) -> Path:
        path = path or self.web
        target = path.with_name(name)
        os.replace(path, target)
        path.write_text("", encoding="utf-8")
        return target

    def test_the_rest_of_a_rotated_log_is_read(self) -> None:
        for name in ("access.json.1", "access-2026-12-24T10-00-00.000.json", "access.json-20261224"):
            with self.subTest(name):
                self.batches.clear()
                self.append(self.web, caddy("/seen"))
                self.run_main()
                self.append(self.web, caddy("/.env"))
                rotated = self.rotate(name)
                self.append(self.web, caddy("/after"))
                self.batches.clear()
                self.run_main()
                self.assertEqual([json.loads(x)["request"]["uri"] for x in self.lines()], ["/.env", "/after"])
                self.assertEqual(self.messages, [])
                rotated.unlink()
                self.append(self.web, caddy("/seen"))
                self.run_main()

    def test_several_rotations_between_two_runs(self) -> None:
        self.run_main()
        for index in range(3):
            self.append(self.web, caddy(f"/{index}"))
            os.utime(self.web, (1_000 + index, 1_000 + index))
            self.rotate(f"access-2026-12-24T10-00-0{index}.000-size.json")
        self.append(self.web, caddy("/3"))
        self.run_main()
        self.assertEqual([json.loads(x)["request"]["uri"] for x in self.lines()], ["/0", "/1", "/2", "/3"])

    def test_another_log_in_the_same_folder_is_not_a_rotation(self) -> None:
        self.append(self.web, caddy("/seen"))
        self.run_main()
        (self.dir / "access-admin.json").write_text(caddy("/other"), encoding="utf-8")
        self.append(self.web, caddy("/rest"))
        self.rotate("access.json.1")
        self.batches.clear()
        self.run_main()
        self.assertEqual([json.loads(x)["request"]["uri"] for x in self.lines()], ["/rest"])

    def test_a_rotated_log_that_is_gone_is_a_warning(self) -> None:
        self.append(self.web, caddy("/seen"))
        self.run_main()
        keep = self.rotate("access.json.1")
        keep.replace(self.dir / "elsewhere.gz")
        self.append(self.web, caddy("/after"))
        self.run_main()
        self.assertIn("access.json", self.messages[0])
        self.assertIn("/after", self.lines()[-1])


class AlertTests(ShipperTest):
    def test_every_alert_is_told_before_it_goes_quiet(self) -> None:
        many = [alert(ip=f"203.0.113.{index}", detail="d" * 300) for index in range(30)]
        self.alerts = lambda _logs: many
        self.append(self.auth, NOISE)
        self.run_main()
        text = "\n".join(self.messages)
        self.assertGreater(len(self.messages), 1)
        for index in range(30):
            self.assertIn(f"IP: 203.0.113.{index} ", text)
        sent = len(self.messages)
        self.append(self.auth, NOISE)
        self.run_main()
        self.assertEqual(len(self.messages), sent)

    def test_a_flood_is_bounded_and_says_so(self) -> None:
        self.alerts = lambda _logs: [alert(ip=f"192.0.2.{i % 250}", resource=str(i)) for i in range(3_000)]
        self.append(self.auth, NOISE)
        self.run_main()
        self.assertLessEqual(len(self.messages), shipper.MAX_MESSAGES)
        self.assertIn("more alert(s)", self.messages[-1])

    def test_a_flood_does_not_hide_the_worst_alert(self) -> None:
        flood = [alert(resource=str(index)) for index in range(3_000)]
        self.alerts = lambda _logs: [*flood, alert("LS013", "192.0.2.9") | {"severity": "CRITICAL"}]
        self.append(self.auth, NOISE)
        self.run_main()
        self.assertIn("LS013", self.messages[0])

    def test_an_alert_larger_than_a_message_is_cut_not_lost(self) -> None:
        self.alerts = lambda _logs: [alert(detail="d" * 20_000), alert(rule="LS013")]
        self.append(self.auth, NOISE)
        self.run_main()
        text = "\n".join(self.messages)
        self.assertIn("LS001", text)
        self.assertIn("LS013", text)

    def test_two_resources_do_not_share_the_quiet_hour(self) -> None:
        self.alerts = lambda _logs: [alert("LS006", "local", "bob")]
        self.append(self.auth, NOISE)
        self.run_main()
        self.alerts = lambda _logs: [alert("LS006", "local", "bob"), alert("LS006", "local", "eve")]
        self.append(self.auth, NOISE)
        self.run_main()
        self.assertEqual(len(self.messages), 2)
        self.assertIn("1 alert(s)", self.messages[1])

    def test_a_batch_is_sent_again_when_the_siem_fails(self) -> None:
        self.run_main()
        self.append(self.auth, NOISE)

        def fail(_logs: str) -> list:
            raise RuntimeError("HTTP 503")

        self.alerts = fail
        with self.assertRaises(RuntimeError):
            self.run_main()
        self.batches.clear()
        self.alerts = lambda _logs: []
        self.run_main()
        self.assertEqual(self.lines(), [NOISE.strip()])

    def test_an_alert_that_telegram_refused_is_told_again(self) -> None:
        self.alerts = lambda _logs: [alert()]
        self.append(self.auth, NOISE)
        with unittest.mock.patch.object(shipper, "send_telegram", side_effect=RuntimeError("429")):
            with self.assertRaises(RuntimeError):
                self.run_main()
        self.run_main()
        self.assertEqual(len(self.messages), 1)

    def test_a_slow_model_is_asked_once_per_run(self) -> None:
        asked: list[bool] = []

        def analyze(_url: str, _logs: str, *, use_ai: bool, **_options: Any) -> dict[str, Any]:
            asked.append(use_ai)
            return {"alerts": [alert(ip=str(len(asked)))], "ai_summary": "summary"}

        self.append(self.auth, NOISE * 700)
        with unittest.mock.patch.dict(os.environ, {"USE_AI_ON_ALERT": "true"}):
            with unittest.mock.patch.object(shipper, "post_analyze", analyze):
                with unittest.mock.patch.object(shipper, "MAX_CHUNK_BYTES", 20_000):
                    self.run_main()
        self.assertGreater(asked.count(False), 1)
        self.assertEqual(asked.count(True), 1)


class RequestTests(unittest.TestCase):
    def test_a_full_batch_fits_in_the_size_limit_of_the_api(self) -> None:
        for character in ("\U0001f600", "\x01", "é", '"'):
            with self.subTest(character), unittest.mock.patch.object(
                shipper.http.client, "HTTPConnection"
            ) as connection:
                reply = connection.return_value.getresponse.return_value
                reply.status, reply.read.return_value = 200, b"{}"
                logs = character * shipper.MAX_CHUNK_BYTES
                shipper.post_analyze("http://127.0.0.1:1/analyze", logs, use_ai=False, timeout=1)
                body = connection.return_value.request.call_args.kwargs["body"]
                self.assertLess(len(body), 4 * 1024 * 1024)
                self.assertEqual(json.loads(body)["logs"], logs)


class StateTests(ShipperTest):
    def test_the_state_of_the_previous_version_still_works(self) -> None:
        self.append(self.auth, NOISE * 2)
        old = {
            "files": {str(self.auth): {"inode": self.auth.stat().st_ino, "offset": len(NOISE)}},
            "cooldowns": {f"LS001|{ATTACKER}": time.time()},
        }
        self.state.parent.mkdir()
        self.state.write_text(json.dumps(old), encoding="utf-8")
        self.run_main()
        self.assertEqual(self.lines(), [NOISE.strip()])

    def test_a_truncated_log_is_read_from_the_start(self) -> None:
        self.append(self.auth, NOISE * 5)
        self.run_main()
        self.batches.clear()
        self.auth.write_text(NOISE, encoding="utf-8", newline="")
        self.run_main()
        self.assertEqual(self.lines(), [NOISE.strip()])


if __name__ == "__main__":
    unittest.main()
