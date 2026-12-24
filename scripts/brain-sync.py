#!/usr/bin/env python3
"""Lint a Markdown knowledge vault and take a local Git snapshot when it is clean.

Sanitized homelab template (stdlib only, no network):
- Frontmatter: every note starts with a YAML-style block holding the required keys;
  ``updated`` is an ISO date that is not in the future.
- Wikilinks: ``[[note]]``, ``[[folder/note|alias]]``, ``[[note#heading]]`` and embeds
  must resolve to a file in the vault.
- Line length: one fact per line, at most ``--max-line`` characters outside code blocks.
- OPSEC: e-mail addresses, MAC addresses, non-documentation IPv6, carrier-grade NAT
  IPv4 (RFC 6598), private key blocks, common API token formats and any term listed
  in an optional deny-list file. Findings never echo the matched text.
- Links: symlinks or junctions that point outside the vault (shown by Obsidian, never
  linted) are findings.
- Snapshot: with ``--snapshot`` and no findings, one local commit of every change outside
  the excluded folders. The names of the files and the text in those that are not notes go
  through the OPSEC rules first. Nothing is ever pushed, and nothing the repository itself
  configures (hooks, filters, signing) is run.

Exit codes: 0 clean, 1 findings, 2 usage or runtime error.
"""

from __future__ import annotations

import argparse
import codecs
import fnmatch
import json
import os
import re
import shutil
import stat
import subprocess  # nosec B404
import sys
from dataclasses import asdict, dataclass, replace
from datetime import UTC, date, datetime
from pathlib import Path

DEFAULT_REQUIRED_KEYS = ("owner", "updated", "tags")
DEFAULT_EXCLUDES = (".git", ".obsidian", ".trash", "node_modules")
DEFAULT_MAX_LINE = 200
# A Markdown note this large is a pasted dump or a mistake; reading it whole would only
# slow every run (and could exhaust memory on a small host).
MAX_NOTE_BYTES = 2 * 1024 * 1024

FENCE = re.compile(r"^\s*(```|~~~)")
INLINE_CODE = re.compile(r"`[^`]*`")
WIKILINK = re.compile(r"!?\[\[([^\[\]|#^]*)(?:[#^][^\[\]|]*)?(?:\|[^\[\]]*)?\]\]")
FRONTMATTER_KEY = re.compile(r"^([A-Za-z0-9_-]+):\s*(.*)$")
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Documentation values (RFC 2606, RFC 3849, RFC 7042) are allowed in examples.
DOC_EMAIL_DOMAIN = re.compile(r"@(?:[a-z0-9-]+\.)*example\.(?:com|net|org)$", re.IGNORECASE)
DOC_IPV6 = re.compile(r"^2001:0?db8:", re.IGNORECASE)
DOC_MAC = re.compile(r"^00[:-]00[:-]5e[:-]00[:-]53[:-]", re.IGNORECASE)
MAC_SHAPE = re.compile(r"[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}")

OPSEC_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "BS101",
        "e-mail address",
        # A local part is at most 64 characters (RFC 5321). Without the bound a long line
        # with no '@' is rescanned from every position; a longer one still matches its tail.
        re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"),
    ),
    ("BS102", "MAC address", re.compile(r"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b")),
    (
        "BS103",
        "IPv6 address",
        re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])"),
    ),
    (
        "BS104",
        "carrier-grade NAT address (RFC 6598)",
        re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"),
    ),
    ("BS105", "private key block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "BS106",
        "API token",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}"
            r"|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{32,}"
            r"|glpat-[A-Za-z0-9_-]{20,})\b"
        ),
    ),
)


@dataclass(frozen=True)
class Finding:
    rule: str
    path: str
    line: int
    message: str


def _is_allowed(rule: str, match: str) -> bool:
    if rule == "BS101":
        return bool(DOC_EMAIL_DOMAIN.search(match))
    if rule == "BS102":
        return bool(DOC_MAC.match(match))
    if rule == "BS103":
        # Times (12:30:45), MAC addresses (BS102), a bare "::" and the documentation prefix
        # are not reported as IPv6.
        groups = [g for g in match.split(":") if g]
        return (
            bool(DOC_IPV6.match(match))
            or bool(MAC_SHAPE.fullmatch(match))
            or len(groups) < 2
            or not re.search(r"[A-Fa-f]|::", match)
        )
    return False


def load_denylist(path: Path | None) -> list[str]:
    """One term per line; blank lines and lines starting with '#' are ignored."""
    if path is None:
        return []
    terms = []
    # utf-8-sig: a byte order mark would otherwise become part of the first term.
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        term = raw.strip()
        if term and not term.startswith("#"):
            terms.append(term.casefold())
    return terms


def _is_excluded(parts: tuple[str, ...], excludes: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(part, pattern) for part in parts for pattern in excludes)


def _is_note_name(name: str) -> bool:
    return name.lower().endswith(".md")


def iter_notes(vault: Path, excludes: tuple[str, ...]) -> list[Path]:
    notes = []
    for path in sorted(p for p in vault.rglob("*") if _is_note_name(p.name)):
        if _is_excluded(path.relative_to(vault).parts, excludes):
            continue
        if path.is_file() and not path.is_symlink():
            notes.append(path)
    return notes


def _is_link(path: Path) -> bool:
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def find_escaping_links(vault: Path, excludes: tuple[str, ...]) -> list[Finding]:
    """Symlinks (and Windows junctions) under the vault whose target lies outside it.

    The lint never follows them, but Obsidian does: their content would be shown and
    synced without being checked. The target is never echoed.
    """
    root = vault.resolve()
    findings: list[Finding] = []
    for current, dirs, files in os.walk(root, followlinks=False):
        here = Path(current)
        dirs[:] = sorted(
            d for d in dirs if not any(fnmatch.fnmatch(d, pattern) for pattern in excludes)
        )
        for name in dirs + sorted(files):
            if any(fnmatch.fnmatch(name, pattern) for pattern in excludes):
                continue
            path = here / name
            if not _is_link(path):
                continue
            try:
                inside = path.resolve().is_relative_to(root)
            except (OSError, RuntimeError):  # unreadable link or symlink loop
                inside = False
            if not inside:
                rel = path.relative_to(root).as_posix()
                findings.append(Finding("BS008", rel, 0, "link points outside the vault"))
    return findings


def build_index(vault: Path, excludes: tuple[str, ...]) -> set[str]:
    """Every link target a note can use: stem, relative path without .md, file names."""
    index: set[str] = set()
    for path in vault.rglob("*"):
        rel = path.relative_to(vault)
        if not path.is_file() or any(
            fnmatch.fnmatch(part, pattern) for part in rel.parts for pattern in excludes
        ):
            continue
        index.add(path.name.casefold())
        if path.suffix.lower() == ".md":
            index.add(path.stem.casefold())
            index.add(rel.with_suffix("").as_posix().casefold())
        else:
            index.add(rel.as_posix().casefold())
    return index


def parse_frontmatter(lines: list[str]) -> tuple[dict[str, str] | None, int]:
    """Return the keys and the number of lines the block takes, or (None, 0)."""
    if not lines or lines[0].strip() != "---":
        return None, 0
    keys: dict[str, str] = {}
    for number, line in enumerate(lines[1:], start=2):
        if line.strip() == "---":
            return keys, number
        match = FRONTMATTER_KEY.match(line)
        if match:
            keys[match[1]] = match[2].strip().strip("'\"")
    return None, 0


def _opsec_findings(
    rel: str, number: int, text: str, denylist: list[str], where: str = "found"
) -> list[Finding]:
    findings = []
    for rule, label, pattern in OPSEC_RULES:
        if any(not _is_allowed(rule, match[0]) for match in pattern.finditer(text)):
            findings.append(Finding(rule, rel, number, f"{label} {where}"))
    folded = text.casefold()
    if any(term in folded for term in denylist):
        findings.append(Finding("BS107", rel, number, f"deny-listed term {where}"))
    return findings


def mask(path: str, denylist: list[str]) -> str:
    """A path fit for the journal: without what the OPSEC rules look for, on one line."""
    for rule, _, pattern in OPSEC_RULES:
        for match in {m[0] for m in pattern.finditer(path) if not _is_allowed(rule, m[0])}:
            path = path.replace(match, "[hidden]")
    for term in denylist:
        path = re.sub(re.escape(term), "[hidden]", path, flags=re.IGNORECASE)
    if any(term in path.casefold() for term in denylist):
        return "[hidden]"
    return "".join(char if char.isprintable() else "\ufffd" for char in path)


def lint_note(
    path: Path,
    vault: Path,
    index: set[str],
    required: tuple[str, ...],
    max_line: int,
    denylist: list[str],
    today: date,
) -> list[Finding]:
    rel = path.relative_to(vault).as_posix()
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_NOTE_BYTES + 1)
    except OSError:
        return [Finding("BS000", rel, 0, "cannot be read")]
    if len(raw) > MAX_NOTE_BYTES:
        limit = MAX_NOTE_BYTES // (1024 * 1024)
        return [Finding("BS006", rel, 0, f"larger than {limit} MiB; not linted")]
    try:
        text = raw.decode("utf-8-sig")  # splitlines() below handles CRLF and CR
    except UnicodeDecodeError:
        return [Finding("BS000", rel, 0, "not valid UTF-8")]
    lines = text.splitlines()
    findings: list[Finding] = []

    keys, body_start = parse_frontmatter(lines)
    if keys is None:
        findings.append(Finding("BS001", rel, 1, "missing or unterminated frontmatter"))
    else:
        for key in required:
            if not keys.get(key):
                findings.append(Finding("BS002", rel, 1, f"frontmatter key '{key}' is missing"))
        updated = keys.get("updated", "")
        if updated:
            try:
                if not ISO_DATE.match(updated):
                    raise ValueError
                if date.fromisoformat(updated) > today:
                    findings.append(Finding("BS003", rel, 1, "'updated' is in the future"))
            except ValueError:
                findings.append(Finding("BS003", rel, 1, "'updated' is not YYYY-MM-DD"))

    in_fence = False
    for number, line in enumerate(lines, start=1):
        if FENCE.match(line):
            in_fence = not in_fence
        findings += _opsec_findings(rel, number, line, denylist)

        if in_fence or FENCE.match(line) or number <= body_start:
            continue
        if max_line and len(line) > max_line and not line.lstrip().startswith("|"):
            findings.append(
                Finding("BS005", rel, number, f"line has {len(line)} characters (max {max_line})")
            )
        for target in WIKILINK.findall(INLINE_CODE.sub("", line)):
            name = target.strip().removesuffix(".md").casefold()
            if name and name not in index:
                findings.append(Finding("BS004", rel, number, "broken wikilink"))
    return findings


def lint_vault(
    vault: Path,
    required: tuple[str, ...] = DEFAULT_REQUIRED_KEYS,
    max_line: int = DEFAULT_MAX_LINE,
    denylist: list[str] | None = None,
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
    today: date | None = None,
) -> tuple[int, list[Finding]]:
    notes = iter_notes(vault, excludes)
    index = build_index(vault, excludes)
    today = today or datetime.now(UTC).date()
    findings: list[Finding] = []
    for note in notes:
        findings += lint_note(note, vault, index, required, max_line, denylist or [], today)
    findings += find_escaping_links(vault, excludes)
    return len(notes), findings


def lint_change(vault: Path, rel: str, denylist: list[str]) -> list[Finding]:
    """Check what a snapshot would record of a file: its name and, unless it is a note, its text.

    The content of attachments (images, PDF, archives) is not read.
    """
    path = vault / rel
    findings = _opsec_findings(rel, 0, rel, denylist, "in the file name")
    try:
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            raw = os.fsencode(os.readlink(path))  # Git records where a link points
        elif not stat.S_ISREG(mode) or _is_note_name(path.name):
            return findings
        else:
            with path.open("rb") as handle:
                raw = handle.read(MAX_NOTE_BYTES + 1)
    except (FileNotFoundError, NotADirectoryError):  # removed: nothing of it is recorded
        return []
    except OSError:
        return [*findings, Finding("BS000", rel, 0, "cannot be read")]
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        text = raw.decode("utf-16", errors="replace")
    elif b"\0" in raw[:8000] or raw.startswith(b"%PDF-"):
        return findings
    else:
        text = raw.decode("utf-8", errors="replace")
    if len(raw) > MAX_NOTE_BYTES:
        limit = MAX_NOTE_BYTES // (1024 * 1024)
        return [*findings, Finding("BS006", rel, 0, f"larger than {limit} MiB; not linted")]
    for number, line in enumerate(text.splitlines(), start=1):
        findings += _opsec_findings(rel, number, line, denylist)
    return findings


# Whoever writes in the vault can also write its .git, and Git runs what is configured there.
# These are switched off for every command ...
GIT_OPTIONS = ("-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false")
# ... and these cannot be, so a repository that has one is refused.
UNSAFE_SETTINGS = re.compile(
    r"(?:filter|hook|include|includeif)\."
    r"|core\.worktree$|extensions\.(?:worktreeconfig|partialclone)$"
    r"|remote\..*\.promisor$|gc\.recentobjectshook$",
    re.IGNORECASE | re.DOTALL,
)


class SnapshotBlocked(Exception):
    """The files to record have findings of their own."""

    def __init__(self, findings: list[Finding]) -> None:
        super().__init__(f"{len(findings)} finding(s)")
        self.findings = findings


def _git(vault: Path, *args: str) -> subprocess.CompletedProcess[str]:
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("git is not installed")
    # Fixed argv, no shell, git only.
    return subprocess.run(  # nosec B603
        [git, "-C", str(vault), *GIT_OPTIONS, *args],
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
        timeout=120,
        check=False,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1"},
    )


def fingerprint(vault: Path, excludes: tuple[str, ...]) -> dict[str, tuple[int, int]]:
    """Size and modification time of every note the lint reads."""
    notes = [note.relative_to(vault).as_posix() for note in iter_notes(vault, excludes)]
    return _fingerprint_of(vault, notes)


def _fingerprint_of(vault: Path, names: list[str]) -> dict[str, tuple[int, int]]:
    prints: dict[str, tuple[int, int]] = {}
    for name in names:
        try:
            info = (vault / name).lstat()
        except OSError:
            continue  # vanished: absent from the print, which is itself a change
        prints[name] = (info.st_size, info.st_mtime_ns)
    return prints


# Markers git leaves in the repository while an operation waits for the user.
IN_PROGRESS = ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply")


def _operation_in_progress(vault: Path) -> str | None:
    """Name of a pending merge/rebase/cherry-pick/revert, or 'conflicts' for unmerged files."""
    for marker in IN_PROGRESS:
        path = _git(vault, "rev-parse", "--git-path", marker).stdout.strip()
        if path and (vault / path).exists():
            return marker
    unmerged = _git(vault, "ls-files", "--unmerged")
    if unmerged.returncode != 0 or unmerged.stdout.strip():
        return "conflicts"
    return None


def _git_names(vault: Path, *args: str) -> list[str]:
    """Run a Git command that lists file names with ``-z``."""
    listed = _git(vault, *args)
    if listed.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {listed.stderr.strip()}")
    return [name for name in listed.stdout.split("\0") if name]


def _staged(vault: Path) -> list[str]:
    """Files the next commit would add or change."""
    return _git_names(
        vault, "diff", "--cached", "--name-only", "--no-renames", "--diff-filter=d", "-z",
        "--no-ext-diff", "--no-textconv",
    )  # fmt: skip


def _check_repository(vault: Path) -> None:
    """Refuse a repository where a snapshot would run or record something unexpected."""
    if _git(vault, "rev-parse", "--is-inside-work-tree").stdout.strip() != "true":
        raise RuntimeError(f"{vault} is not a Git repository (run 'git init' there once)")
    for key in _git_names(vault, "config", "--local", "--no-includes", "--name-only", "-z", "--list"):
        if UNSAFE_SETTINGS.match(key):
            raise RuntimeError(
                f"the vault repository has a '{key.split('.')[0]}' setting that can run commands "
                "or read files elsewhere; remove it from .git/config"
            )
    # The commit acts on the whole repository: a vault nested in a bigger one would record
    # files that were never linted.
    top = _git(vault, "rev-parse", "--show-toplevel").stdout.strip()
    if not top or Path(top).resolve() != vault.resolve():
        raise RuntimeError(
            "the vault must be the top level of its own Git repository (run 'git init' there)"
        )
    # 'git add -A' would mark conflicts resolved, markers and all, and the commit would
    # conclude the user's merge or rebase step for them.
    pending = _operation_in_progress(vault)
    if pending:
        raise RuntimeError(f"a Git operation is in progress ({pending}); finish or abort it first")


def snapshot(
    vault: Path,
    now: datetime | None = None,
    *,
    linted: dict[str, tuple[int, int]] | None = None,
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
    denylist: list[str] | None = None,
) -> str | None:
    """Commit every change outside the excluded folders; return the short hash or None.

    ``linted`` is the :func:`fingerprint` taken before the lint: if a note was written,
    added or removed since, the staged tree is not what was checked and nothing is committed.
    Raises :class:`SnapshotBlocked` when a file name, or a file that is not a note, has findings.
    """
    _check_repository(vault)
    already_staged = _staged(vault)
    if any(_is_excluded(Path(name).parts, excludes) for name in already_staged):
        raise RuntimeError("files in excluded folders are staged; unstage them with 'git reset'")

    paths = ["."]
    for pattern in excludes:
        paths += [f":(exclude,glob)**/{pattern}", f":(exclude,glob)**/{pattern}/**"]
    changed = _git_names(
        vault, "ls-files", "--others", "--modified", "--exclude-standard", "-z", "--", *paths
    )
    changed = sorted({*changed, *already_staged})
    # Git would look inside with the settings of that repository, and record only its commit.
    nested = [name for name in changed if name.endswith("/")]
    for entry in _git_names(vault, "ls-files", "--stage", "-z"):
        if entry.startswith("160000 "):
            nested.append(entry.partition("\t")[2])
    if nested:
        raise RuntimeError(
            f"another Git repository is inside the vault: {mask(nested[0], denylist or [])}; "
            "move it out or add it to --exclude"
        )

    before = _fingerprint_of(vault, changed)
    findings = [finding for name in changed for finding in lint_change(vault, name, denylist or [])]
    if findings:
        raise SnapshotBlocked(findings)

    added = _git(vault, "add", "-A", "--", *paths)
    if added.returncode != 0:
        raise RuntimeError(f"git add failed: {added.stderr.strip()}")
    staged = _staged(vault)
    if (
        not set(staged) <= set(changed)
        or _fingerprint_of(vault, changed) != before
        or (linted is not None and fingerprint(vault, excludes) != linted)
    ):
        raise RuntimeError("files changed while they were linted; nothing committed, run again")
    # Without the filter, because a removal is also a change.
    if _git(vault, "diff", "--cached", "--quiet", "--no-ext-diff", "--no-textconv").returncode == 0:
        return None
    stamp = (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ")
    committed = _git(
        vault,
        "-c",
        "user.name=brain-sync",
        "-c",
        "user.email=brain-sync@localhost",
        "commit",
        "--quiet",
        "--no-verify",
        "--no-gpg-sign",
        "-m",
        f"brain-sync: snapshot {stamp}",
    )
    if committed.returncode != 0:
        raise RuntimeError(f"git commit failed: {committed.stderr.strip()}")
    return _git(vault, "rev-parse", "--short", "HEAD").stdout.strip()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="brain-sync", description=__doc__.splitlines()[0])
    parser.add_argument(
        "--vault",
        type=Path,
        default=os.environ.get("BRAIN_SYNC_VAULT"),
        help="Vault directory (default: $BRAIN_SYNC_VAULT).",
    )
    parser.add_argument("--snapshot", action="store_true", help="Commit the vault when clean.")
    parser.add_argument(
        "--required-keys",
        default=",".join(DEFAULT_REQUIRED_KEYS),
        help="Comma-separated frontmatter keys every note needs.",
    )
    parser.add_argument(
        "--max-line", type=int, default=DEFAULT_MAX_LINE, help="0 disables the check."
    )
    parser.add_argument(
        "--denylist",
        type=Path,
        default=os.environ.get("BRAIN_SYNC_DENYLIST"),
        help="File with private terms to block, one per line (keep it outside the vault).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=list(DEFAULT_EXCLUDES),
        help="Directory or file glob to skip (repeatable).",
    )
    parser.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.vault is None or not Path(args.vault).is_dir():
        print("Error: --vault (or BRAIN_SYNC_VAULT) must be an existing directory", file=sys.stderr)
        return 2
    if args.max_line < 0:
        print("Error: --max-line must be >= 0", file=sys.stderr)
        return 2
    vault = Path(args.vault).resolve()
    required = tuple(k.strip() for k in args.required_keys.split(",") if k.strip())
    try:
        denylist = load_denylist(Path(args.denylist) if args.denylist else None)
    except OSError as exc:
        print(f"Error: cannot read deny-list: {exc.strerror}", file=sys.stderr)
        return 2
    except UnicodeDecodeError:
        print("Error: deny-list is not valid UTF-8", file=sys.stderr)
        return 2

    excludes = tuple(args.exclude)
    before = fingerprint(vault, excludes) if args.snapshot else None
    count, findings = lint_vault(vault, required, args.max_line, denylist, excludes)
    commit = None
    if args.snapshot and not findings:
        try:
            commit = snapshot(vault, linted=before, excludes=excludes, denylist=denylist)
        except SnapshotBlocked as blocked:
            findings = blocked.findings
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
    findings = [replace(finding, path=mask(finding.path, denylist)) for finding in findings]

    if args.format == "json":
        print(
            json.dumps(
                {
                    "notes": count,
                    "findings": [asdict(f) for f in findings],
                    "snapshot": commit,
                },
                indent=2,
            )
        )
    else:
        for f in findings:
            print(f"{f.path}:{f.line}: {f.rule} {f.message}")
        status = "[OK] Lint clean" if not findings else f"[FAIL] {len(findings)} finding(s)"
        print(f"{status} ({count} notes)", end="")
        if args.snapshot and not findings:
            print(f"; snapshot {commit}" if commit else "; nothing to snapshot", end="")
        elif args.snapshot:
            print("; snapshot skipped", end="")
        print()
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
