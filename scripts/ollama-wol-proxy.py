#!/usr/bin/env python3
"""Lightweight streaming HTTP proxy that wakes a GPU Ollama host via Wake-on-LAN on demand."""
import contextlib
import http.client
import http.server
import json
import os
import socket
import subprocess
import tempfile
import threading
import time

LISTEN_HOST = os.getenv("WOL_PROXY_HOST", "127.0.0.1")  # Set WOL_PROXY_HOST to docker0 IP in production
LISTEN_PORT = int(os.getenv("WOL_PROXY_PORT", "11435"))
TARGET_HOST = os.getenv("OLLAMA_TARGET_HOST", "192.168.1.20")
TARGET_PORT = int(os.getenv("OLLAMA_TARGET_PORT", "11434"))
TARGET_MAC = os.getenv("OLLAMA_TARGET_MAC", "AA:BB:CC:DD:EE:FF")
BROADCAST_IP = os.getenv("WOL_BROADCAST_IP", "192.168.1.255")
CACHE_DIR = os.getenv("WOL_CACHE_DIR", "/var/lib/ollama-wol-proxy")
WOL_TIMEOUT_SEC = int(os.getenv("WOL_TIMEOUT_SEC", "90"))
MAX_BODY_BYTES = int(os.getenv("WOL_MAX_BODY_BYTES", str(64 * 1024 * 1024)))
# Requests with a body, or that may wake the GPU host, served at the same time.
MAX_REQUESTS = int(os.getenv("WOL_MAX_REQUESTS", "8"))
SLOT_WAIT_SEC = 30
UPLOAD_TIMEOUT_SEC = 120

WAKE_PREFIXES = ("/api/chat", "/api/generate", "/api/embed", "/api/embeddings", "/api/pull", "/v1/")
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
}

wol_lock = threading.Lock()
wol_failed_at = float("-inf")
slots = threading.BoundedSemaphore(MAX_REQUESTS)


def target_is_up(timeout=1.5):
    try:
        with socket.create_connection((TARGET_HOST, TARGET_PORT), timeout=timeout):
            return True
    except OSError:
        return False


def wake_and_wait():
    global wol_failed_at
    arrived = time.monotonic()
    if target_is_up():
        return True
    with wol_lock:
        # The request before this one waited the whole time for nothing: do not start over.
        if wol_failed_at >= arrived:
            return False
        if target_is_up():
            return True
        deadline = time.monotonic() + WOL_TIMEOUT_SEC
        last_sent = float("-inf")
        while time.monotonic() < deadline:
            if time.monotonic() - last_sent >= 10.0:
                try:
                    subprocess.run(["wakeonlan", "-i", BROADCAST_IP, TARGET_MAC], check=False, timeout=5)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    print(f"wakeonlan failed: {type(exc).__name__}", flush=True)
                last_sent = time.monotonic()
            if target_is_up(timeout=1.5):
                return True
            time.sleep(2.0)
        wol_failed_at = time.monotonic()
        return False


def save_cache(name, data):
    os.makedirs(CACHE_DIR, exist_ok=True)
    # A file of its own: requests served at the same time must not share the half-written one.
    fd, tmp = tempfile.mkstemp(dir=CACHE_DIR, prefix=f"{name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, os.path.join(CACHE_DIR, name))
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


def load_cache(name, default_bytes):
    path = os.path.join(CACHE_DIR, name)
    if os.path.exists(path):
        with open(path, "rb") as f:
            return f.read()
    return default_bytes


class OllamaWoLHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30  # seconds without a byte from the client, or without it taking one

    def send_json_bytes(self, status, data, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()

    def read_body(self, length):
        """Read the body as it comes; None if the client stops before the end."""
        body = bytearray()
        deadline = time.monotonic() + UPLOAD_TIMEOUT_SEC
        while len(body) < length:
            chunk = self.rfile.read1(min(65536, length - len(body)))
            if not chunk:
                return None
            body += chunk
            if time.monotonic() > deadline:
                raise TimeoutError("upload took too long")  # http.server closes the connection
        return body

    def handle_request(self):
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            return self.send_json_bytes(400, b'{"error":"Invalid Content-Length header"}')
        if length < 0:
            return self.send_json_bytes(400, b'{"error":"Negative Content-Length header"}')
        if length > MAX_BODY_BYTES:
            return self.send_json_bytes(413, b'{"error":"Request payload too large"}')
        should_wake = any(self.path.startswith(p) for p in WAKE_PREFIXES)
        if not length and not should_wake:
            return self.forward(None, should_wake)
        if not slots.acquire(timeout=SLOT_WAIT_SEC):
            return self.send_json_bytes(503, b'{"error":"Too many requests at the same time"}')
        try:
            body = self.read_body(length) if length else None
            if length and body is None:
                return self.send_json_bytes(400, b'{"error":"Incomplete request body"}')
            return self.forward(body, should_wake)
        finally:
            slots.release()

    def forward(self, body, should_wake):
        path = self.path
        if not target_is_up():
            if not should_wake:
                if path.startswith("/api/tags"):
                    return self.send_json_bytes(200, load_cache("tags.json", b'{"models":[]}'))
                if path.startswith("/api/version"):
                    return self.send_json_bytes(200, load_cache("version.json", b'{"version":"0.0.0"}'))
                if path.startswith("/api/ps"):
                    return self.send_json_bytes(200, b'{"models":[]}')
                if path in ("/", ""):
                    return self.send_json_bytes(200, b"Ollama is running", "text/plain")
                return self.send_json_bytes(503, b'{"error":"GPU node offline"}')

            if not wake_and_wait():
                return self.send_json_bytes(504, b'{"error":"Timed out waiting for GPU node"}')

        fwd_headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP}
        if body is not None:
            fwd_headers["Content-Length"] = str(len(body))

        conn = http.client.HTTPConnection(TARGET_HOST, TARGET_PORT, timeout=300)
        headers_sent = False
        try:
            conn.request(self.command, path, body=body, headers=fwd_headers)
            resp = conn.getresponse()

            if resp.status == 200 and (path.startswith("/api/tags") or path.startswith("/api/version")):
                data = resp.read()
                save_cache("tags.json" if path.startswith("/api/tags") else "version.json", data)
                headers_sent = True
                return self.send_json_bytes(resp.status, data, resp.getheader("Content-Type", "application/json"))

            whole = resp.getheader("Content-Length") is not None and not resp.chunked
            # Read before the status line is queued, so that a failure can still be a clean 502.
            data = resp.read() if whole else b""
            self.send_response(resp.status, resp.reason)
            if resp.getheader("Content-Type"):
                self.send_header("Content-Type", resp.getheader("Content-Type"))
            if whole:
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                headers_sent = True
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                headers_sent = True
                self.end_headers()
                while True:
                    chunk = resp.read1(4096)
                    if not chunk:
                        break
                    self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (OSError, http.client.HTTPException):
            if headers_sent:
                # Part of the answer has gone: closing is the only way left to say it is incomplete.
                self.close_connection = True
            else:
                self.send_json_bytes(502, b'{"error":"Upstream GPU backend error"}')
        finally:
            conn.close()

    do_GET = do_POST = do_HEAD = do_DELETE = handle_request


if __name__ == "__main__":
    http.server.ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), OllamaWoLHandler).serve_forever()
