# Changelog

All notable changes to this homelab IaC and template repository are documented here.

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
