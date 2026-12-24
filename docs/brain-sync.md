# `brain-sync`: Markdown Vault Lint & Local Git Snapshot

[`scripts/brain-sync.py`](../scripts/brain-sync.py) checks a Markdown knowledge vault (for example one shared by people and AI agents) every 15 minutes and, only when it is clean, records a local Git commit so every change can be reviewed or rolled back. It uses the Python standard library and `git`, opens no network connection and never pushes.

Units: [`systemd/brain-sync.service`](../systemd/brain-sync.service) and [`systemd/brain-sync.timer`](../systemd/brain-sync.timer). The paths and the account in them are placeholders (`/srv/vault`, `VAULT_USER`).

## Rules

| Rule | Check |
| :--- | :--- |
| `BS000` | Note is not valid UTF-8 or cannot be read |
| `BS001` | Missing or unterminated frontmatter block (`---` … `---`) |
| `BS002` | Required frontmatter key missing or empty (default `owner`, `updated`, `tags`; `--required-keys`) |
| `BS003` | `updated` is not `YYYY-MM-DD` or is in the future |
| `BS004` | Wikilink or embed that resolves to no file (`[[note]]`, `[[dir/note\|alias]]`, `[[note#heading]]`, `![[file.png]]`) |
| `BS005` | Line longer than `--max-line` (default 200, `0` disables), outside frontmatter, tables and code blocks |
| `BS006` | Note larger than 2 MiB (reported without reading it whole) |
| `BS008` | Symlink or junction that points outside the vault (Obsidian would show its content unchecked); the target is never printed |
| `BS101` | E-mail address (except `example.com/.net/.org`) |
| `BS102` | MAC address (except the `00:00:5e:00:53:xx` documentation range) |
| `BS103` | IPv6 address (except `2001:db8::/32`); times such as `03:00:12` are ignored |
| `BS104` | Carrier-grade NAT IPv4 (RFC 6598), the range mesh VPNs use for device addresses |
| `BS105` | Private key block |
| `BS106` | GitHub, GitLab, AWS, Slack or OpenAI-style token |
| `BS107` | Term from the optional deny-list file |

OPSEC rules also scan code blocks. Findings give the file, line and rule, never the matched text, so the journal does not repeat a leaked value; in a file name the text is replaced by `[hidden]`. `.git`, `.obsidian`, `.trash` and `node_modules` are skipped (`--exclude` adds more) and never go into a snapshot.

A snapshot also records files that are not notes. Before it does, the OPSEC rules check the names of all new and changed files and the text of those that are not notes (`.env`, `.canvas`, `.txt`, …; up to 2 MiB). The content of attachments such as images, PDF and archives is not read.

Names that must never reach the vault (real host names, personal domains, people) belong in a deny-list file **outside** the vault and this repository, readable only by the service account (`0600`), passed with `BRAIN_SYNC_DENYLIST`.

Exit codes: `0` clean, `1` findings (snapshot skipped), `2` usage or runtime error (for example the vault is not a Git repository).

## Install

```bash
sudo install -o root -g root -m 0755 scripts/brain-sync.py /usr/local/sbin/brain-sync.py
sudo install -o root -g root -m 0644 systemd/brain-sync.service systemd/brain-sync.timer /etc/systemd/system/
sudoedit /etc/systemd/system/brain-sync.service   # replace VAULT_USER and /srv/vault
sudo -u VAULT_USER git -C /srv/vault init          # once
sudo systemctl daemon-reload
sudo systemctl enable --now brain-sync.timer
```

The snapshot is refused (exit code `2`, nothing committed) when the vault is not the top level of its own repository, while a merge, rebase, cherry-pick or revert is in progress or files are unmerged, and when a file is written, added or removed between the lint and `git add -A` (the next run picks it up).

Whoever can write in the vault can usually write its `.git` too, so nothing configured there is run: hooks, the file system monitor and commit signing are switched off, and a repository with `filter.*` (Git LFS, for example), `include.*`, `hook.*` or `core.worktree` settings, or with another repository inside the vault, is refused. Better still, keep `.git` out of the share: `veto files = /.git/` in the Samba share.

The snapshot commit is unsigned, whatever the vault repository sets, and authored as `brain-sync <brain-sync@localhost>`. To take an editor folder recorded by an earlier version out of the vault repository, run `git rm -r --cached .obsidian` there once.

## Verification

1. **Unit syntax and sandbox** (on the host, after install):

   ```bash
   systemd-analyze verify /etc/systemd/system/brain-sync.service /etc/systemd/system/brain-sync.timer
   systemd-analyze security brain-sync.service      # review the exposure score and any unexpected "✗"
   systemctl list-timers brain-sync.timer           # next run within 15 minutes
   ```

2. **Dry run without snapshot** (as the service account):

   ```bash
   sudo -u VAULT_USER /usr/bin/python3 /usr/local/sbin/brain-sync.py --vault /srv/vault
   # [OK] Lint clean (N notes)
   ```

3. **First real run and its result**:

   ```bash
   sudo systemctl start brain-sync.service
   journalctl -u brain-sync.service -n 20 --no-pager   # "[OK] Lint clean (N notes); snapshot <hash>"
   sudo -u VAULT_USER git -C /srv/vault log --oneline -3
   ```

4. **Negative test**: add `[[does-not-exist]]` to a note, start the service again and confirm the journal shows `BS004` and `snapshot skipped`, the unit ends `status=1/FAILURE` and no new commit appears. Remove the link afterwards.

5. **Repository tests** (no dependencies, also run by the Security CI):

   ```bash
   python3 -m unittest discover -s tests -v
   bandit -r scripts/ -ll
   ```

A failed run marks the unit failed, so the usual `OnFailure=` hook or a monitor that watches failed units reports it.
