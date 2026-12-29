"""Limits of scripts/ollama-wol-proxy.py: any container on the bridge can reach it."""

from __future__ import annotations

import contextlib
import http.client
import http.server
import importlib.util
import os
import socket
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "ollama-wol-proxy.py"
UNIT = SCRIPT.parent.parent / "ansible/roles/wol_proxy/templates/ollama-wol-proxy.service.j2"
_spec = importlib.util.spec_from_file_location("wol_proxy", SCRIPT)
assert _spec and _spec.loader
proxy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(proxy)


class Ollama(http.server.BaseHTTPRequestHandler):
    """Repeats the body it gets, after waiting for ``gate``."""

    gate = threading.Event()
    bodies: list[bytes] = []

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.bodies.append(body)
        self.gate.wait(10)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


class BrokenOllama(http.server.BaseHTTPRequestHandler):
    """Gives up in the middle of its answer: chunked for /api/chat, with a length otherwise."""

    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        if self.path == "/api/chat":
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"5\r\nhello\r\n")
        else:
            self.send_header("Content-Length", "100")
            self.end_headers()
            self.wfile.write(b"hello")
        self.close_connection = True

    def log_message(self, *_args: object) -> None:
        pass


class ProxyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.port = self.serve(proxy.OllamaWoLHandler)
        self.patch(proxy.OllamaWoLHandler, "log_message", lambda *_args: None)
        Ollama.bodies.clear()
        Ollama.gate.set()

    def patch(self, target: object, name: str, value: object) -> None:
        patcher = unittest.mock.patch.object(target, name, value, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def serve(self, handler: type) -> int:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.handle_error = lambda *_args: None  # type: ignore[method-assign]
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def online(self) -> None:
        self.patch(proxy, "TARGET_HOST", "127.0.0.1")
        self.patch(proxy, "TARGET_PORT", self.serve(Ollama))

    def offline(self) -> None:
        self.patch(proxy, "target_is_up", lambda timeout=0: False)

    def request(self, method: str, path: str, body: bytes | None = None) -> tuple[int, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        with contextlib.closing(connection):
            connection.request(method, path, body=body)
            reply = connection.getresponse()
            return reply.status, reply.read()

    def raw(self, declared: int) -> socket.socket:
        client = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        self.addCleanup(client.close)
        client.sendall(f"POST /api/chat HTTP/1.1\r\nHost: x\r\nContent-Length: {declared}\r\n\r\n".encode())
        return client


class UploadTests(ProxyTest):
    def test_a_stalled_upload_is_dropped(self) -> None:
        self.online()
        self.assertLessEqual(proxy.OllamaWoLHandler.timeout or 9_999, 60)
        self.patch(proxy.OllamaWoLHandler, "timeout", 0.3)
        client = self.raw(1_000_000)
        started = time.perf_counter()
        self.assertEqual(client.recv(100), b"")
        self.assertLess(time.perf_counter() - started, 3)
        self.assertEqual(Ollama.bodies, [])

    def test_an_upload_a_byte_at_a_time_is_dropped(self) -> None:
        self.online()
        self.patch(proxy, "UPLOAD_TIMEOUT_SEC", 0.4)
        client = self.raw(1_000_000)
        started = time.perf_counter()
        with contextlib.suppress(OSError):
            while time.perf_counter() - started < 3:
                client.sendall(b"x")
                time.sleep(0.02)
        self.assertLess(time.perf_counter() - started, 2)

    def test_an_upload_cut_short_is_not_forwarded(self) -> None:
        self.online()
        client = self.raw(100)
        client.sendall(b"x" * 50)
        client.shutdown(socket.SHUT_WR)
        self.assertIn(b"400", client.recv(100).split(b"\r\n")[0])
        self.assertEqual(Ollama.bodies, [])

    def test_a_large_body_arrives_whole(self) -> None:
        self.online()
        body = bytes(range(256)) * 20_000
        self.assertEqual(self.request("POST", "/api/chat", body), (200, body))
        self.assertEqual(Ollama.bodies, [body])


class ConcurrencyTests(ProxyTest):
    def test_requests_above_the_limit_are_refused_and_light_ones_are_not(self) -> None:
        self.online()
        self.patch(proxy, "SLOT_WAIT_SEC", 0.1)
        Ollama.gate.clear()
        replies: list[int] = []
        threads = [
            threading.Thread(target=lambda: replies.append(self.request("POST", "/api/chat", b"{}")[0]))
            for _ in range(8)
        ]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + 5
        while len(Ollama.bodies) < 8 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.request("POST", "/api/chat", b"{}")[0], 503)
        with unittest.mock.patch.object(proxy, "target_is_up", lambda timeout=0: False):
            self.assertEqual(self.request("GET", "/api/ps")[0], 200)
        Ollama.gate.set()
        for thread in threads:
            thread.join(10)
        self.assertEqual(replies, [200] * 8)
        self.assertEqual(self.request("POST", "/api/chat", b"{}")[0], 200)

    def test_a_failed_wake_up_is_shared_by_those_who_waited(self) -> None:
        self.offline()
        self.patch(proxy, "WOL_TIMEOUT_SEC", 1)
        sent: list[object] = []
        self.patch(proxy.subprocess, "run", lambda *args, **_options: sent.append(args))
        self.patch(proxy.time, "sleep", lambda _seconds, wait=threading.Event().wait: wait(0.2))
        replies: list[int] = []
        threads = [
            threading.Thread(target=lambda: replies.append(self.request("POST", "/api/chat", b"{}")[0]))
            for _ in range(5)
        ]
        started = time.perf_counter()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        self.assertLess(time.perf_counter() - started, 2.5)
        self.assertEqual(replies, [504] * 5)
        self.assertEqual(len(sent), 1)
        self.assertEqual(self.request("POST", "/api/chat", b"{}")[0], 504)
        self.assertEqual(len(sent), 2)  # a later request tries again

    def test_a_missing_wake_up_tool_is_a_timeout_not_a_crash(self) -> None:
        self.offline()
        self.patch(proxy, "WOL_TIMEOUT_SEC", 0.2)
        self.patch(proxy.subprocess, "run", unittest.mock.Mock(side_effect=FileNotFoundError))
        self.patch(proxy.time, "sleep", lambda _seconds, wait=threading.Event().wait: wait(0.05))
        self.assertEqual(self.request("POST", "/api/chat", b"{}")[0], 504)


class BrokenUpstreamTests(ProxyTest):
    def answer(self, path: str) -> bytes:
        """Everything the proxy sends until it closes the connection."""
        self.patch(proxy, "TARGET_HOST", "127.0.0.1")
        self.patch(proxy, "TARGET_PORT", self.serve(BrokenOllama))
        client = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        self.addCleanup(client.close)
        client.sendall(f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{{}}".encode())
        received = bytearray()
        while chunk := client.recv(65536):
            received += chunk
        return bytes(received)

    def test_a_stream_that_breaks_off_is_cut_and_gets_no_second_answer(self) -> None:
        raw = self.answer("/api/chat")
        self.assertTrue(raw.startswith(b"HTTP/1.1 200"), raw)
        self.assertEqual(raw.count(b"HTTP/1.1"), 1, raw)
        self.assertTrue(raw.endswith(b"5\r\nhello\r\n"), raw)  # no final chunk

    def test_an_answer_that_breaks_off_before_it_is_sent_is_a_502(self) -> None:
        raw = self.answer("/api/generate")
        self.assertTrue(raw.startswith(b"HTTP/1.1 502"), raw)
        self.assertEqual(raw.count(b"HTTP/1.1"), 1, raw)


class CacheTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        patcher = unittest.mock.patch.object(proxy, "CACHE_DIR", self.folder)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_two_requests_can_save_the_cache_at_once(self) -> None:
        replace = os.replace
        sources: list[str] = []

        def meanwhile(source: str, destination: str) -> None:
            sources.append(source)
            if len(sources) == 1:  # another request, between this write and its rename
                proxy.save_cache("tags.json", b"second")
            replace(source, destination)

        with unittest.mock.patch.object(proxy.os, "replace", meanwhile):
            proxy.save_cache("tags.json", b"first")
        self.assertEqual(proxy.load_cache("tags.json", b""), b"first")
        self.assertEqual(os.listdir(self.folder), ["tags.json"])

    def test_a_save_that_fails_leaves_no_file_behind(self) -> None:
        failing = unittest.mock.patch.object(proxy.os, "replace", side_effect=OSError("disk full"))
        with failing, self.assertRaises(OSError):
            proxy.save_cache("tags.json", b"data")
        self.assertEqual(os.listdir(self.folder), [])


class UnitTests(unittest.TestCase):
    def test_the_proxy_runs_without_root_and_with_limits(self) -> None:
        unit = UNIT.read_text(encoding="utf-8")
        settings = dict(line.split("=", 1) for line in unit.splitlines() if "=" in line)
        self.assertNotIn(settings.get("User", "root"), ("root", "0", ""))
        self.assertEqual(settings.get("NoNewPrivileges"), "true")
        self.assertEqual(settings.get("CapabilityBoundingSet"), "")
        self.assertEqual(settings.get("ProtectSystem"), "strict")
        self.assertIn("MemoryMax", settings)
        self.assertIn("TasksMax", settings)


if __name__ == "__main__":
    unittest.main()
