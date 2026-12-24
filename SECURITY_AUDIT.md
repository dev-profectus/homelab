# Security audit, 2026-12-24

Internal red-team review of the host scripts, the Ansible roles and the Compose templates, starting from version 1.6.0. It looked for
injection, link and race problems in `brain-sync`, ways to hide from the log shipper, resource exhaustion, permissions and leaks.

**Versions up to and including 1.6.0 are affected by the findings below.** They are fixed on `main` and will be part of the next
release, with tests that fail without the fix. A host changes only when the scripts and units are installed on it again.

| Id | Severity | Finding | Fix |
| :- | :------: | :------ | :-- |
| H1 | P1 | Noise in the logs could hide an attack | Every log has its share, lines stay whole, what is skipped is an alert |
| H2 | P2 | Whoever writes in the vault could run commands on the server | Nothing the vault repository configures is run |
| H3 | P2 | Snapshots recorded files that were never checked | Excluded folders stay out, the rest is checked |
| H4 | P2 | The monitoring agent could read the backups and the vault | It mounts an empty folder |
| H5 | P2 | The Wake-on-LAN proxy had no limits and ran as root | Own account, memory ceiling, 8 requests at a time |
| H6 | P3 | Success reported for a backup without the database | The script fails and sends no heartbeat |

## Findings

### H1 · P1 · Noise in the logs could hide an attack
- **Where:** `scripts/log-sentinel-shipper.py`, `scripts/Caddyfile.example`.
- **Effect:** all logs shared one batch per run and the first in the list could take it all. The others were cut in the middle of a
  line, and a line in two pieces matches no rule. What was left of a log when it rotated was never read. With many alerts, those that
  did not fit in the Telegram message were silenced for an hour without having been shown.
- **Fix:** every log has its own share and a run sends up to 25 batches. Lines are never split, and a rotated log is finished before
  the new one. A line too long to analyse, a rotated log that is gone and a backlog are alerts of their own. Alerts continue in further
  messages, the most serious first, and only those that were shown go quiet.

### H2 · P2 · Whoever writes in the vault could run commands on the server
- **Where:** `scripts/brain-sync.py`.
- **Effect:** the snapshot ran `git` in a repository that lives in the shared folder, with the hooks and settings found there. They ran as
  the service account, inside the sandbox of the unit and without network, but able to read the list of private terms.
- **Fix:** hooks, the file system monitor and signing are switched off, and a repository with settings that cannot be switched off
  (filters, includes, another work tree) is refused.

### H3 · P2 · Snapshots recorded files that were never checked
- **Where:** `scripts/brain-sync.py`.
- **Effect:** only notes were checked, but the snapshot took everything: plugin settings with tokens, deleted notes, `.env` files. They
  stayed in the history under a message that said the vault was clean. The message about a broken link also repeated its text, which
  another rule may have just withheld.
- **Fix:** excluded folders are never recorded. The names of new and changed files, and the text of those that are not notes, go
  through the same rules before Git sees them. Messages no longer repeat text from the vault.

### H4 · P2 · The monitoring agent could read the backups and the vault
- **Where:** `scripts/monitoring/docker-compose.example.yml`, `ansible/roles/docker_host/`, `ansible/roles/soc_and_cockpit/`.
- **Effect:** to measure one disk, the agent mounted all of it, with the data of every application. The folder of the
  password vault was also readable by any user of the host.
- **Fix:** the agent mounts an empty folder on that disk, which is enough to measure it. The vault folder is `0700`.

### H5 · P2 · The Wake-on-LAN proxy had no limits and ran as root
- **Where:** `scripts/ollama-wol-proxy.py`, `ansible/roles/wol_proxy/`.
- **Effect:** the memory for a request was reserved before it arrived, without a time limit: five stalled uploads held 336 MB. With the
  GPU host off, waiting requests each started the full wait again, one after the other. Any container on the Docker bridge could do this
  when the proxy listens there.
- **Fix:** bodies are read as they arrive, with a time limit, for 8 requests at a time. Requests that waited together share the result.
  The unit has its own account, no privileges and a memory ceiling.

### H6 · P3 · Success reported for a backup without the database
- **Where:** `scripts/homelab-backup.sh` and its Ansible template.
- **Effect:** a database container that was stopped was treated as one that does not exist: no dump, and a success heartbeat.
- **Fix:** the files are still uploaded, but the script ends with an error and sends no heartbeat. Hosts without that container are not
  affected.

## Checked, without findings

- Shell injection in the scripts, and secrets in the repository or its history.
- Links swapped while `brain-sync` runs: Git records where a link points, never the content behind it.

## Known limits

- The Docker socket proxy of the monitoring stack allows reading containers, and that includes files inside them.
- Counts start again with every batch, so a very slow attack stays below the thresholds.
- `brain-sync` checks the settings of the vault repository before it uses them, not at the same instant. Keep `.git` out of the shared
  folder (`veto files = /.git/` in Samba).
- The systemd units and Ansible roles are checked by the tests and for syntax, not on a real server.
