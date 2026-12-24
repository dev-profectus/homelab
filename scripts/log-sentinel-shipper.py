#!/usr/bin/env python3
"""Incremental host log shipper for log-sentinel Mini-SIEM with Telegram alerts.

Sanitized homelab template:
- Reads every log incrementally and across rotations. Each log has its own share of a batch,
  lines are never split, and whatever cannot be analysed becomes an alert of its own.
- Runs fast deterministic detection first (use_ai=False); triggers local Ollama
  triage and Telegram notification only on new HIGH/CRITICAL alerts outside cooldown.
- Keeps secrets strictly in /etc/log-sentinel-shipper.env (chmod 600, root:root).
"""

from __future__ import annotations

import argparse
import copy
import http.client
import json
import os
import re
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
# Characters in one batch, shared by the logs. The API accepts 500 000.
MAX_CHUNK_BYTES = 400_000
# Batches in one run: 10 MB of text every five minutes. More than that is an alert.
MAX_BATCHES = 25
# Caddy logs at most about 1 MB of request headers. A longer line is skipped, with an alert.
MAX_RAW_LINE_BYTES = 4 * 1024 * 1024
# Only longer lines are shortened: the headers of a web request are not analysed.
LONG_LINE_CHARS = 4_096
MAX_TELEGRAM_CHARS = 3_900
MAX_ALERT_CHARS = 1_500
MAX_MESSAGES = 10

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


def _warning(title: str, detail: str, action: str, resource: str, address: str = "") -> dict[str, Any]:
    """An alert from the shipper itself: something was written that nobody analysed."""
    return {
        "rule_id": "SHIPPER",
        "severity": "HIGH",
        "source": "shipper",
        "title": title,
        "src_ip": address or "local",
        "evidence_count": 1,
        "detail": detail,
        "mitre_technique": "T1562.006 (Impair Defenses: Indicator Blocking)",
        "nis2_reference": "NIS2 Art. 21(2)(b)",
        "recommended_action": action,
        "resource": resource,
    }


def _rotated_siblings(path: Path) -> list[os.DirEntry[str]]:
    """Uncompressed rotations of a log: 'x.log.1', 'x.log-20261224', 'x-2026-12-24T10-00-00.000.log'."""
    name, stem, suffix = (re.escape(part) for part in (path.name, path.stem, path.suffix))
    rotated = re.compile(
        rf"{name}[.-][\d.-]*\d|{stem}-\d{{4}}-\d\d-\d\dT[\d.-]*\d(?:-[a-z]+)?{suffix}", re.ASCII
    )
    with os.scandir(path.parent) as entries:
        return [e for e in entries if rotated.fullmatch(e.name) and e.is_file(follow_symlinks=False)]


def _segments(path: Path, prev: Any) -> tuple[list[tuple[Path, int, int]], bool]:
    """Return what is left to read as (file, inode, offset), oldest first.

    The flag tells that the file read last time is gone, and with it whatever was added later.
    """
    st = path.stat()
    if not isinstance(prev, dict):
        return [(path, st.st_ino, max(0, st.st_size - MAX_INITIAL_BYTES))], False
    offset = int(prev.get("offset", 0))
    if prev.get("inode") == st.st_ino:
        return [(path, st.st_ino, offset if offset <= st.st_size else 0)], False
    # DirEntry.stat() has no inode on Windows, where the tests may run.
    found = [(Path(entry.path), os.stat(entry.path)) for entry in _rotated_siblings(path)]
    last = next(((p, s) for p, s in found if s.st_ino == prev.get("inode")), None)
    if last is None:
        return [(path, st.st_ino, 0)], True
    newer = [(p, s) for p, s in found if s.st_mtime_ns >= last[1].st_mtime_ns and p != last[0]]
    newer.sort(key=lambda item: item[1].st_mtime_ns)
    return [
        (last[0], last[1].st_ino, offset),
        *((p, s.st_ino, 0) for p, s in newer),
        (path, st.st_ino, 0),
    ], False


def _shorten(line: str) -> tuple[str, str]:
    """Drop from a long line what no rule reads; return it with the client address, if known."""
    # One line for any reader: some also split at characters other than the line feed.
    line = " ".join(line.splitlines()).strip()
    if len(line) <= LONG_LINE_CHARS:
        return line, ""
    if not line.startswith("{"):
        # sshd writes the user name in the middle and the real address at the end.
        return line[: LONG_LINE_CHARS // 2] + line[-LONG_LINE_CHARS // 2 :], ""
    try:
        entry = json.loads(line)
    except (ValueError, RecursionError):
        return line, ""
    if not isinstance(entry, dict):
        return line, ""
    for key in ("resp_headers", "Answer", "OrigAnswer"):
        entry.pop(key, None)
    request = entry.get("request")
    address = ""
    if isinstance(request, dict):
        request.pop("headers", None)
        request.pop("tls", None)
        address = str(request.get("client_ip") or request.get("remote_ip") or "")[:64]
    return json.dumps(entry), address


def _skip_line(handle: Any) -> bool:
    """Move past the rest of a line; False when the file ends first."""
    while part := handle.readline(65_536):
        if part.endswith(b"\n"):
            return True
    return False


def read_log(
    file_str: str, files_state: dict[str, Any], quota: int
) -> tuple[list[str], list[dict[str, Any]], bool]:
    """Read complete new lines of one log, up to ``quota`` characters.

    Returns the lines, the alerts about what could not be read, and whether there is more.
    """
    path = Path(file_str)
    lines: list[str] = []
    warnings: list[dict[str, Any]] = []
    prev = files_state.get(file_str)
    segments, lost = _segments(path, prev)
    if lost:
        warnings.append(
            _warning(
                "Rotated log is gone before it was read",
                f"The file read last time as {file_str} is not in its folder any more, or is "
                "compressed. Lines added to it since then were not analysed.",
                "Keep rotated logs uncompressed for a while ('roll_uncompressed' in Caddy, "
                "'delaycompress' in logrotate) and check for a flood of requests.",
                file_str,
            )
        )

    def too_long(address: str) -> None:
        warnings.append(
            _warning(
                "Log line too long to analyse",
                f"A line of {file_str} was skipped because of its size. Padding a request is a "
                "way to hide it.",
                "Look for the request in the log and block its address if it is not yours.",
                file_str,
                address,
            )
        )

    room = quota
    for index, (segment, inode, offset) in enumerate(segments):
        finished = index < len(segments) - 1  # rotated: nobody writes to it any more
        with segment.open("rb") as handle:
            if os.fstat(handle.fileno()).st_ino != inode:  # rotated just now: look again
                return lines, warnings, True
            if prev is None and offset:  # first run: begin at a whole line
                handle.seek(offset - 1)
                _skip_line(handle)
                offset = handle.tell()
            handle.seek(offset)
            while raw := handle.readline(MAX_RAW_LINE_BYTES):
                if not raw.endswith(b"\n"):
                    if len(raw) == MAX_RAW_LINE_BYTES:
                        if not _skip_line(handle) and not finished:
                            break
                        too_long("")
                        offset = handle.tell()
                        continue
                    if not finished:
                        break  # still being written
                text, address = _shorten(raw.decode("utf-8", errors="replace"))
                if len(text) >= quota:
                    too_long(address)
                elif len(text) >= room:
                    files_state[file_str] = {"inode": inode, "offset": offset}
                    return lines, warnings, True
                elif text:
                    lines.append(text)
                    room -= len(text) + 1
                offset = handle.tell()
        files_state[file_str] = {"inode": inode, "offset": offset}
    return lines, warnings, False


def read_batch(
    log_files: list[str], files_state: dict[str, Any]
) -> tuple[str, list[dict[str, Any]], bool]:
    """Read the next batch. Every log has its share, so noise in one cannot crowd out another."""
    lines: list[str] = []
    warnings: list[dict[str, Any]] = []
    more = False
    quota = MAX_CHUNK_BYTES // max(1, len(log_files))
    for file_str in log_files:
        if not Path(file_str).is_file():
            continue
        try:
            new_lines, new_warnings, unfinished = read_log(file_str, files_state, quota)
        except OSError as exc:
            print(f"[WARN] {file_str}: {exc.strerror or exc}", file=sys.stderr)
            continue
        lines += new_lines
        warnings += new_warnings
        more = more or unfinished
    return "\n".join(lines), warnings, more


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
        # Not as \uXXXX: twelve bytes for one emoji would take a full batch past the size limit.
        {"source": "auto", "logs": logs, "use_ai": use_ai}, ensure_ascii=False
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


def _format_alert(alert: dict[str, Any]) -> str:
    resource = f" | Resource: {alert['resource']}" if alert.get("resource") else ""
    text = (
        f"- [{alert.get('severity')}] {alert.get('rule_id')} -- {alert.get('title')}\n"
        f"  IP: {alert.get('src_ip')} | Source: {alert.get('source')} | Evidence: {alert.get('evidence_count')}{resource}\n"
        f"  Detail: {alert.get('detail')}\n"
        f"  MITRE: {alert.get('mitre_technique')} | {alert.get('nis2_reference')}\n"
        f"  Action: {alert.get('recommended_action')}"
    )
    return text if len(text) <= MAX_ALERT_CHARS else f"{text[:MAX_ALERT_CHARS]}…"


def format_messages(
    hostname: str,
    alerts: list[dict[str, Any]],
    ai_summary: str | None,
    *,
    is_test: bool,
) -> list[tuple[str, list[dict[str, Any]]]]:
    """Split a notification into Telegram messages; each comes with the alerts it shows."""
    prefix = "[TEST Mini-SOC" if is_test else "[Mini-SOC"
    messages: list[tuple[str, list[dict[str, Any]]]] = []
    text, shown = f"{prefix} {hostname}] {len(alerts)} alert(s) detected\n", []
    told = 0
    for alert in alerts:
        block = _format_alert(alert)
        if len(text) + len(block) + 1 > MAX_TELEGRAM_CHARS - 100:
            if len(messages) == MAX_MESSAGES - 2:  # one is left for the summary
                text += f"\n… and {len(alerts) - told} more alert(s), listed in the journal."
                break
            messages.append((text, shown))
            text, shown = f"{prefix} {hostname}] continued\n", []
        text += f"\n{block}"
        shown.append(alert)
        told += 1
    messages.append((text, shown))
    if ai_summary:
        messages.append((f"AI Triage (Ollama):\n{ai_summary.strip()}"[:MAX_TELEGRAM_CHARS], []))
    return messages


def _fingerprint(alert: dict[str, Any]) -> str:
    """What makes an alert a repetition: the rule, the address and the service or user."""
    return f"{alert.get('rule_id')}|{alert.get('src_ip')}|{alert.get('resource') or ''}"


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
        messages = format_messages(hostname, alerts, result.get("ai_summary"), is_test=True)
        print("\n".join(message for message, _ in messages))
        if tg_token and tg_chat_id:
            for message, _ in messages:
                send_telegram(tg_token, tg_chat_id, message)
            print("\n[OK] Test notification delivered to Telegram.")
            return 0
        print(
            "\n[WARN] TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID missing in /etc/log-sentinel-shipper.env",
            file=sys.stderr,
        )
        return 2

    state = load_state(STATE_PATH)
    now = time.time()
    cooldowns: dict[str, float] = {
        fp: ts for fp, ts in state["cooldowns"].items() if now - float(ts) < cooldown_sec
    }
    state["cooldowns"] = cooldowns

    new_alerts: dict[str, dict[str, Any]] = {}
    ai_logs = ""
    failure: Exception | None = None
    more = False
    for _ in range(MAX_BATCHES):
        analysed = copy.deepcopy(state["files"])
        logs, found, more = read_batch(log_files, state["files"])
        if logs:
            try:
                result = post_analyze(siem_url, logs, use_ai=False, timeout=15, api_key=siem_api_key)
            except (RuntimeError, OSError) as exc:
                # Tell what the earlier batches found, and read this one again next time.
                failure, state["files"] = exc, analysed
                break
            found += result.get("alerts", [])
        for alert in found:
            fingerprint = _fingerprint(alert)
            if str(alert.get("severity", "")).upper() in notify_severities and fingerprint not in cooldowns:
                new_alerts.setdefault(fingerprint, alert)
        ai_logs = ai_logs or (logs if new_alerts else "")
        if not more:
            break
    if more and failure is None:
        backlog = _warning(
            "Logs grow faster than they are analysed",
            f"{MAX_BATCHES} batches were not enough for this run. The rest waits for the next one.",
            "Look for a flood of requests or failed logins that may be covering something else.",
            "backlog",
        )
        if _fingerprint(backlog) not in cooldowns:
            new_alerts.setdefault(_fingerprint(backlog), backlog)

    if new_alerts:
        # The worst first: a flood of lesser alerts must not push it out of the notification.
        alerts = sorted(new_alerts.values(), key=lambda alert: alert.get("severity") != "CRITICAL")
        ai_summary: str | None = None
        if use_ai_on_alert and ai_logs:
            try:
                ai_res = post_analyze(siem_url, ai_logs, use_ai=True, timeout=ai_timeout, api_key=siem_api_key)
                ai_summary = ai_res.get("ai_summary")
            except (RuntimeError, OSError) as exc:
                ai_summary = f"(AI triage unavailable this cycle: {exc})"

        for number, (message, shown) in enumerate(format_messages(hostname, alerts, ai_summary, is_test=False)):
            if tg_token and tg_chat_id:
                if number:
                    time.sleep(1)  # Telegram accepts about one message per second in a chat
                send_telegram(tg_token, tg_chat_id, message)
            else:
                print(message, file=sys.stderr)
            for alert in shown:
                cooldowns[_fingerprint(alert)] = now
        for fingerprint in new_alerts.keys() - cooldowns.keys():
            print(f"[WARN] Not sent: {fingerprint}", file=sys.stderr)

    save_state(STATE_PATH, state)
    if failure is not None:
        raise failure
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
