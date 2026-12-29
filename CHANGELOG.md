# Changelog

All notable changes to this homelab IaC and template repository are documented here.

## [Unreleased]
### Fixed
- The `homelab-cockpit` template tells the app where its two folders are mounted; it showed no host telemetry.
- The monitoring stack that Ansible installs gets the health checks and the read-only filesystems of the example.
- Wake-on-LAN proxy: two requests at once no longer break each other's cache file, and an upstream that fails half way through an answer no longer has a second `502` written into it.

### Changed
- Templates run `log-sentinel` 1.8.1.
- CI scans the Compose templates with the `compose-guard` 1.10.0 GitHub Action, pinned by commit, with an annotation per finding.

## [1.7.2] - 2026-12-28
### Changed
- Templates run `homelab-cockpit` 1.8.0 and `btc-fee-light` 1.8.0.
- CI scans the Compose templates with `compose-guard` 1.9.0 (37 rules). `homelab-cockpit` and `log-sentinel` stay on `docker0` because the host firewall relies on it, so CG037 is an accepted risk for both (`scripts/.compose-guard.yml`).

## [1.7.1] - 2026-12-27
### Changed
- CI retries the Ansible install four times with a longer wait each time.
- CI caches the downloaded Ansible packages between runs.
- Templates run `log-sentinel` 1.8.0, `homelab-cockpit` 1.7.1 and `btc-fee-light` 1.7.1.

## [1.7.0] - 2026-12-26
### Security
- **`base_hardening`** removes Samba firewall rules open to every source, once the LAN and Tailscale rules exist. Until now a broad rule from an earlier setup stayed in force.
- **`base_hardening`** stops when `sshd -T` does not show the hardened values, because another file overrides them.

### Added
- [`docs/host-hardening.md`](docs/host-hardening.md) and [`99-hardening.conf.example`](scripts/sshd/99-hardening.conf.example) for a host set up by hand.

### Changed
- Templates run the 1.7.0 images, and CI scans them with `compose-guard` 1.7.0 (35 rules).
- The Ansible syntax check installs the `ansible` package, which includes `community.general`, and no longer depends on Ansible Galaxy.

## [1.6.1] - 2026-12-24

### Security
Findings of the internal review in [SECURITY_AUDIT.md](SECURITY_AUDIT.md). The scripts and units on a host change only when they are installed again.
- **H1, log shipper:** noise in one log, a rotation or a very large request could keep an attack from being analysed. Every log has its own share, lines are never split, rotated logs are finished, and what cannot be read is an alert. All alerts reach Telegram, in several messages when needed.
- **H2, `brain-sync`:** Git hooks, filters and other settings in the vault repository could run commands as the service account. They are off, or the repository is refused.
- **H3, `brain-sync`:** snapshots recorded files that were never checked. Excluded folders stay out, and the OPSEC rules cover the other text files and the file names. A broken link is no longer repeated in the journal.
- **H4, monitoring:** the Beszel agent could read the whole data disk, dumps included. It now mounts only the empty folder `/data/.beszel`. The Vaultwarden folder is closed to other users of the host.
- **H5, Wake-on-LAN proxy:** no limits, and it ran as root. It now runs with its own account, a memory ceiling, 8 requests at a time and a time limit for uploads. Requests that waited together share a failed wake-up.
- **H6, backup:** with the Nextcloud database container stopped, the dump was skipped and success was reported. The upload still runs, but the script fails and sends no heartbeat.

### Changed
- **Before updating the monitoring stack**, create the folder: `mkdir /data/.beszel` (the Ansible role does it).
- **Caddy template:** rolled access logs stay uncompressed (`roll_uncompressed`), so that the shipper can finish them, and 10 are kept.
- **Self-built images and CI:** templates and documentation use the `1.6.1` images, which fix the findings of the same review in each project; CI scans them with `compose-guard` 1.6.1 (34 rules).
- **`brain-sync`** refuses a vault that uses Git filters (Git LFS, for example) or has another repository inside.

## [1.6.0] - 2026-12-24

### Added
- **Onion relay template** ([`scripts/verochat-onion/`](scripts/verochat-onion/docker-compose.example.yml)): a relay published only as a Tor v3 onion service, on an `internal` network with no route out; Compose, `torrc` and the Tor image file, both services `read_only` with `cap_drop: [ALL]`, 100/100 on `compose-guard`.

### Fixed
- **`brain-sync` and the byte order mark:** a note saved with one was reported as lacking frontmatter, and the first term of a deny-list saved with one never matched.
- **`brain-sync` on a long line without spaces** took quadratic time (about 35 s for 200 kB); the local part of an e-mail address is now bounded to 64 characters.

### Changed
- **Self-built images and CI:** templates and documentation use the `1.6.0` images; CI scans them with `compose-guard` 1.6.0.
- **Caddy DNS-01 moved from DuckDNS to Cloudflare:** the build module is `caddy-dns/cloudflare`, the `Caddyfile`, Ansible and Compose templates use `LAB_DOMAIN` (`lab.example.org`) and `CF_API_TOKEN` (a token scoped to one zone), and the public wildcard record stays DNS-only on `127.0.0.1`.
- **Monitoring template:** `healthcheck` on all four services and `read_only` (with a `noexec,nosuid` `/tmp`) on Uptime Kuma and Beszel; the socket proxy keeps a writable root filesystem, because its entrypoint renders `haproxy.cfg` beside the template, which is now an accepted risk in `scripts/.compose-guard.yml`.
- **Caddy template:** a `healthcheck` on the admin API (loopback, host network) in the Compose example and the Ansible template: 100/100 on `compose-guard`.
- **Documentation:** the server runs 23 containers (was 19), now including `verochat-relay` with its Tailscale sidecar and `verochat-relay-onion` with its Tor container; they are listed in the services table of the README, with the relay limits (`VERO_MAX_REGISTRATIONS=131072`, `VERO_MAX_QUEUES=16384`).

## [1.5.0] - 2026-12-18

### Added
- **`brain-sync`:** sanitized vault governance lint ([`scripts/brain-sync.py`](scripts/brain-sync.py), stdlib only) for a Markdown vault shared by people and AI agents: frontmatter keys and ISO `updated` dates (`BS001`–`BS003`), broken wikilinks and embeds (`BS004`), one fact per line ≤ 200 characters (`BS005`) and OPSEC rules for e-mail, MAC, IPv6 and carrier-grade NAT addresses, private keys, API tokens and a private deny-list (`BS101`–`BS107`). Findings never echo the matched value. With `--snapshot`, a clean vault is committed to its local Git repository; nothing is pushed.
- **`systemd/brain-sync.service` + `.timer`:** every 15 minutes (`Persistent=true`), unprivileged placeholder account, `PrivateNetwork=true`, `ProtectSystem=strict` with write access to the vault only, empty capability set, `@system-service` syscall filter and `UMask=0077`.
- **Tests:** 44 stdlib `unittest` cases for `brain-sync` (`tests/test_brain_sync.py`; `tests/test_brain_sync_robustness.py` for links, file sizes, deny-list and Git state), run by a new step of the Security CI `python-sast` job.

### Fixed
- **`brain-sync` snapshot of a vault nested in a bigger repository** committed the parent's unrelated, unlinted files; the vault must now be the top level of its own repository.
- **`brain-sync` during a merge, rebase, cherry-pick or revert** (or with unmerged files) marked the conflicts resolved and committed them with their markers; the snapshot is now refused.
- **`brain-sync` race between lint and snapshot:** a note written, added or removed after the lint was committed unchecked; the snapshot now aborts and the next run picks it up.
- **`brain-sync` symlinks or junctions pointing outside the vault** were skipped silently, though Obsidian shows their content; they are now findings (`BS008`) and block the snapshot.
- **`brain-sync` oversized notes** were read whole (a 300 MB note took 36 s); notes over 2 MiB are now a finding (`BS006`) read in a bounded chunk, and an unreadable note is a `BS000` finding instead of a traceback.
- **`brain-sync` deny-list that is not UTF-8** ended in a traceback; it is now a usage error (exit `2`).

### Security
- CI: all GitHub Actions are pinned to full commit SHAs (with the version as a comment); the workflow keeps `contents: read`.
- Security CI dogfoods `ghcr.io/dev-profectus/compose-guard:1.5.0` (27 rules, `CG001–CG027`); the self-built templates use the 1.5.0 images.

### Docs
- [`docs/brain-sync.md`](docs/brain-sync.md): rules, install and verification (`systemd-analyze verify`/`security`, dry run, negative test); linked from `SECURITY.md`.
- README: vault governance in the architecture diagram, the services table and a new highlight.

### Security
- **HSTS for Nextcloud:** the `@cloud` block of `scripts/Caddyfile.example` sends `Strict-Transport-Security: max-age=15552000` (180 days).
- **Hardening notes:** README documents the AdGuard Home upstream, DNSSEC and HaGeZi lists, the second-factor baseline of the web services and the dracut `fido2` setting for LUKS2 on Fedora.

## [1.4.0] - 2026-12-15

### Changed
- Service images bumped to the v1.4.0 releases: `log-sentinel:1.4.0` (LS011, HTML report, OpenSSH 9.8+, per-rule metrics), `homelab-cockpit:1.4.0` (sorting, Copy MD, compact view, shortcuts help) and `btc-fee-light:1.4.0` (`GET /api/v1/badge.svg`).
- Security CI dogfoods `ghcr.io/dev-profectus/compose-guard:1.4.0` (25 rules, `CG001–CG025`).
- README synced with the v1.4.0 releases across all self-built components.

### Security
- **CG025 — `tmpfs` mount flags:** every `tmpfs` mount across `scripts/` (`caddy`, `homelab-cockpit`, `log-sentinel`, `vaultwarden`) and the Ansible `caddy-compose.yml.j2` template now explicitly declares `/tmp:noexec,nosuid`.
- `btc-fee-light`, `homelab-cockpit`, `log-sentinel` and `vaultwarden` templates all score **100/100** on `compose-guard` 1.4.0; zero `CG024` or `CG025` findings across the repository.

## [1.3.0] - 2026-12-13

### Changed
- Service images bumped to the v1.3.0 releases: `log-sentinel:1.3.0` (LS009 web exploit payloads, LS010 HTTP 5xx bursts), `homelab-cockpit:1.3.0` (health alerts banner, auto-refresh selector) and `btc-fee-light:1.3.0` (`GET /api/v1/history`).
- Security CI dogfoods `ghcr.io/dev-profectus/compose-guard:1.3.0` (23 rules, `CG001–CG023`).
- README synced with the v1.3.0 releases.

### Security
- **CG021 — CPU limits:** every Compose template (`scripts/` and the `docker_host` Ansible templates) now sets `cpus` (0.25–2.0). Docker refuses a value above the host's CPU count, so lower it on very small hosts.
- **CG023 — Log rotation:** `json-file` with `max-size: 10m` and `max-file: 3` per service, on top of the daemon-wide default.
- `btc-fee-light`, `homelab-cockpit`, `log-sentinel` and `vaultwarden` templates score 100/100. Caddy (no healthcheck) and the monitoring stack (no healthchecks, writable root filesystems) keep their earlier `CG009`/`CG012` findings.

### Upgrade notes
- Recreate existing stacks (`docker compose up -d --force-recreate`) so the limits apply.
- The cockpit collector is not shipped here: if you deployed one, replace it with the `homelab-cockpit` v1.3.0 `collector/cockpit-collector.py`, which reports the backup time as ISO-8601.

## [1.2.0] - 2026-12-12

### Added
- `scripts/btc-fee-light/docker-compose.example.yml`: hardened template for `ghcr.io/dev-profectus/btc-fee-light:1.2.0` (loopback-only port, `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, `mem_limit`, `pids_limit`, healthcheck).

### Changed
- Service images bumped to the v1.2.0 releases: `log-sentinel:1.2.0` (LS001–LS008, SARIF 2.1.0), `homelab-cockpit:1.2.0` (container search, status filters, keyboard shortcuts) and `btc-fee-light:1.2.0` (P2WPKH / P2TR / P2SH-P2WPKH calculator, `GET /api/v1/estimate`).
- Security CI dogfoods `ghcr.io/dev-profectus/compose-guard:1.2.0` (20 rules, `CG001–CG020`) on every push and on the weekly schedule.
- README: architecture diagram, services table and a new "Self-Built Components (v1.2.0)" table synced with the new releases.

### Security
- **CG018 — PIDs limit:** every Compose template (`scripts/` and the `docker_host` Ansible templates) now sets `pids_limit` to bound fork bombs (64–256, 512 for Uptime Kuma's Chromium-based browser monitors).
- **CG020 — Capabilities:** `cap_drop: [ALL]` on every service; Caddy re-adds only `NET_BIND_SERVICE` (binds `:80`/`:443` on the host network) and Uptime Kuma only `CHOWN`/`SETUID`/`SETGID` (its entrypoint chowns `/app/data` and drops to the `node` user).
- **CG019 — sysctls:** no template sets kernel `sysctls`.
- `log-sentinel`, `homelab-cockpit`, `vaultwarden` and `btc-fee-light` templates score 100/100 on `compose-guard` 1.2.0; no template has a `CG018`–`CG020` finding.
