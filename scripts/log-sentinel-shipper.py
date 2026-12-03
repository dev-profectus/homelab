#!/usr/bin/env python3
"""Incremental host log shipper for log-sentinel Mini-SIEM with Telegram alerts.

Sanitized homelab template:
- Reads /var/log/auth.log and /var/log/ufw.log incrementally (logrotate-safe).
- Runs fast deterministic detection first (use_ai=False); triggers local Ollama
  triage and Telegram notification only on new HIGH/CRITICAL alerts outside cooldown.
- Keeps secrets strictly in /etc/log-sentinel-shipper.env (chmod 600, root:root).
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ENV_FILE = Path("/etc/log-sentinel-shipper.env")
STATE_PATH = Path("/var/lib/log-sentinel-shipper/state.json")
DEFAULT_LOG_FILES = (
    "/var/log/auth.log",
    "/var/log/ufw.log",
    "/data/appdata/caddy/logs/access.json",
    "/data/appdata/adguard/work/data/querylog.json",
)
MAX_INITIAL_BYTES = 65_536
MAX_CHUNK_BYTES = 400_000
MAX_TELEGRAM_CHARS = 3_900

SYNTHETIC_TEST_LOGS = "\n".join(
    [
        "Nov 30 17:00:01 homelab-host sshd[9999]: Failed password for root from 198.51.100.77 port 54321 ssh2",
        "Nov 30 17:00:02 homelab-host sshd[9999]: Failed password for root from 198.51.100.77 port 54322 ssh2",
        "Nov 30 17:00:03 homelab-host sshd[9999]: Failed password for admin from 198.51.100.77 port 54323 ssh2",
        "Nov 30 17:00:04 homelab-host sshd[9999]: Failed password for ubuntu from 198.51.100.77 port 54324 ssh2",
        "Nov 30 17:00:05 homelab-host sshd[9999]: Failed password for root from 198.51.100.77 port 54325 ssh2",
    ]
)


def load_env_file(path: Path) -> None:
    """Load KEY=VALUE pairs from env file without overriding existing env vars."""
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def load_state(path: Path) -> dict[str, Any]:
    """Load persisted file offsets and alert cooldowns."""
    if not path.is_file():
        return {"files": {}, "cooldowns": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"files": {}, "cooldowns": {}}
    if isinstance(data, dict):
        data.setdefault("files", {})
        data.setdefault("cooldowns", {})
        return data
    return {"files": {}, "cooldowns": {}}


def save_state(path: Path, state: dict[str, Any]) -> None:
    """Persist state atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(tmp_path, path)


def read_incremental(log_files: list[str], state: dict[str, Any]) -> str:
    """Read new bytes from each log file safely across log rotations."""
    chunks: list[str] = []
    remaining = MAX_CHUNK_BYTES
    files_state: dict[str, Any] = state["files"]

    for file_str in log_files:
        if remaining <= 0:
            break
        log_path = Path(file_str)
        if not log_path.is_file():
            continue
        try:
            st = log_path.stat()
        except OSError:
            continue

        prev = files_state.get(file_str)
        if not isinstance(prev, dict):
            start_offset = max(0, st.st_size - MAX_INITIAL_BYTES)
        elif prev.get("inode") != st.st_ino or st.st_size < int(prev.get("offset", 0)):
            start_offset = 0
        else:
            start_offset = int(prev.get("offset", 0))

        if st.st_size <= start_offset:
            files_state[file_str] = {"inode": st.st_ino, "offset": st.st_size}
            continue

        to_read = min(st.st_size - start_offset, remaining)
        with log_path.open("rb") as fh:
            fh.seek(start_offset)
            raw = fh.read(to_read)

        if start_offset + len(raw) < st.st_size:
            last_nl = raw.rfind(b"\n")
            if last_nl != -1:
                raw = raw[: last_nl + 1]

        new_offset = start_offset + len(raw)
        files_state[file_str] = {"inode": st.st_ino, "offset": new_offset}
        remaining -= len(raw)

        text = raw.decode("utf-8", errors="replace").strip()
        if text:
            chunks.append(text)

    return "\n".join(chunks)


def post_analyze(
    siem_url: str,
    logs: str,
    *,
    use_ai: bool,
    timeout: int,
    api_key: str = "",
) -> dict[str, Any]:
    """Send raw logs to local log-sentinel /analyze endpoint."""
    parsed = urlparse(siem_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/analyze"

    payload = json.dumps(
        {"source": "auto", "logs": logs, "use_ai": use_ai}
    ).encode("utf-8")

    conn_cls = (
        http.client.HTTPSConnection
        if parsed.scheme == "https"
        else http.client.HTTPConnection
    )
    conn = conn_cls(host, port, timeout=timeout)
    try:
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["X-API-Key"] = api_key
        conn.request(
            "POST",
            path,
            body=payload,
            headers=headers,
        )
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()

    if resp.status >= 300:
        raise RuntimeError(f"log-sentinel HTTP {resp.status}: {body[:200]}")

    result = json.loads(body)
    if not isinstance(result, dict):
        raise RuntimeError("Unexpected non-object response from log-sentinel")
    return result


def send_telegram(token: str, chat_id: str, message: str) -> None:
    """Deliver alert notification to Telegram Bot API over HTTPS."""
    payload = json.dumps(
        {
            "chat_id": chat_id,
            "text": message[:MAX_TELEGRAM_CHARS],
            "disable_web_page_preview": True,
        }
    ).encode("utf-8")

    conn = http.client.HTTPSConnection("api.telegram.org", 443, timeout=15)
    try:
        conn.request(
            "POST",
            f"/bot{token}/sendMessage",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()

    if resp.status >= 300:
        raise RuntimeError(f"Telegram API HTTP {resp.status}: {body[:200]}")


def format_message(
    hostname: str,
    alerts: list[dict[str, Any]],
    ai_summary: str | None,
    *,
    is_test: bool,
) -> str:
    """Format human-readable SOC notification for Telegram."""
    prefix = "[TEST Mini-SOC" if is_test else "[Mini-SOC"
    lines = [f"{prefix} {hostname}] {len(alerts)} alert(s) detected\n"]
    for alert in alerts:
        lines.append(
            f"- [{alert.get('severity')}] {alert.get('rule_id')} -- {alert.get('title')}\n"
            f"  IP: {alert.get('src_ip')} | Source: {alert.get('source')} | Evidence: {alert.get('evidence_count')}\n"
            f"  Detail: {alert.get('detail')}\n"
            f"  MITRE: {alert.get('mitre_technique')} | {alert.get('nis2_reference')}\n"
            f"  Action: {alert.get('recommended_action')}"
        )
    if ai_summary:
        lines.append(f"\nAI Triage (Ollama):\n{ai_summary.strip()}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Ship host logs to log-sentinel Mini-SIEM.")
    parser.add_argument(
        "--test",
        action="store_true",
        help="Run end-to-end test alert (RFC 5737) without altering persisted state.",
    )
    args = parser.parse_args()

    load_env_file(ENV_FILE)

    siem_url = os.getenv("SIEM_URL", "http://127.0.0.1:8095/analyze")
    siem_api_key = os.getenv("SIEM_API_KEY", "").strip()
    log_files_raw = os.getenv("LOG_FILES", ",".join(DEFAULT_LOG_FILES))
    log_files = [item.strip() for item in log_files_raw.split(",") if item.strip()]
    notify_severities = {
        s.strip().upper()
        for s in os.getenv("NOTIFY_SEVERITIES", "HIGH,CRITICAL").split(",")
        if s.strip()
    }
    use_ai_on_alert = os.getenv("USE_AI_ON_ALERT", "true").lower() in ("1", "true", "yes")
    cooldown_sec = int(os.getenv("ALERT_COOLDOWN_SECONDS", "3600"))
    ai_timeout = int(os.getenv("AI_TIMEOUT_SECONDS", "90"))
    tg_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    hostname = socket.gethostname()

    if args.test:
        result = post_analyze(
            siem_url,
            SYNTHETIC_TEST_LOGS,
            use_ai=use_ai_on_alert,
            timeout=ai_timeout if use_ai_on_alert else 15,
            api_key=siem_api_key,
        )
        alerts = result.get("alerts", [])
        msg = format_message(hostname, alerts, result.get("ai_summary"), is_test=True)
        print(msg)
        if tg_token and tg_chat_id:
            send_telegram(tg_token, tg_chat_id, msg)
            print("\n[OK] Test notification delivered to Telegram.")
            return 0
        print(
            "\n[WARN] TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID missing in /etc/log-sentinel-shipper.env",
            file=sys.stderr,
        )
        return 2

    state = load_state(STATE_PATH)
    logs_chunk = read_incremental(log_files, state)
    if not logs_chunk:
        save_state(STATE_PATH, state)
        return 0

    result = post_analyze(siem_url, logs_chunk, use_ai=False, timeout=15, api_key=siem_api_key)
    raw_alerts = result.get("alerts", [])

    now = time.time()
    cooldowns: dict[str, float] = {
        fp: ts for fp, ts in state.get("cooldowns", {}).items() if now - float(ts) < cooldown_sec
    }
    state["cooldowns"] = cooldowns

    new_alerts: list[dict[str, Any]] = []
    for alert in raw_alerts:
        sev = str(alert.get("severity", "")).upper()
        if sev not in notify_severities:
            continue
        fp = f"{alert.get('rule_id')}|{alert.get('src_ip')}"
        if fp in cooldowns:
            continue
        new_alerts.append(alert)

    if new_alerts:
        ai_summary: str | None = None
        if use_ai_on_alert:
            try:
                ai_res = post_analyze(siem_url, logs_chunk, use_ai=True, timeout=ai_timeout, api_key=siem_api_key)
                ai_summary = ai_res.get("ai_summary")
            except (RuntimeError, OSError) as exc:
                ai_summary = f"(AI triage unavailable this cycle: {exc})"

        msg = format_message(hostname, new_alerts, ai_summary, is_test=False)
        if tg_token and tg_chat_id:
            send_telegram(tg_token, tg_chat_id, msg)
        else:
            print(msg, file=sys.stderr)

        for alert in new_alerts:
            fp = f"{alert.get('rule_id')}|{alert.get('src_ip')}"
            cooldowns[fp] = now

    save_state(STATE_PATH, state)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
