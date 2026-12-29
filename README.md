# Self-Hosted Homelab & Hybrid AI Architecture

> Turning a repurposed laptop into a 24/7 Ubuntu server with network-wide DNS filtering, zero-exposed-port internal HTTPS, real-time observability & Telegram alerting, automated encrypted offsite backups, and on-demand RTX 3080 GPU offloading via Wake-on-LAN.

[![Security CI](https://github.com/dev-profectus/homelab/actions/workflows/security.yml/badge.svg)](https://github.com/dev-profectus/homelab/actions/workflows/security.yml)
[![OS](https://img.shields.io/badge/Ubuntu-26.04_LTS-E95420?style=flat-square&logo=ubuntu&logoColor=white)](https://ubuntu.com/)
[![Docker](https://img.shields.io/badge/Docker-23_Containers-2496ED?style=flat-square&logo=docker&logoColor=white)](https://www.docker.com/)
[![Ansible](https://img.shields.io/badge/IaC-Ansible_5_Roles-EE0000?style=flat-square&logo=ansible&logoColor=white)](ansible/README.md)
[![Caddy](https://img.shields.io/badge/TLS-Caddy_DNS--01_HTTPS-1F88C0?style=flat-square&logo=caddy&logoColor=white)](https://caddyserver.com/)
[![Tailscale](https://img.shields.io/badge/VPN-Tailscale_WireGuard-4B32C3?style=flat-square&logo=tailscale&logoColor=white)](https://tailscale.com/)
[![Backups](https://img.shields.io/badge/Backups-Restic_%2B_Rclone_AES--256-2EA44F?style=flat-square)](https://restic.net/)
[![Local AI](https://img.shields.io/badge/Local_AI-Ollama_%2B_Open_WebUI-000000?style=flat-square)](https://ollama.com/)

---

## Why I Built This

Instead of paying for multiple SaaS subscriptions or leaving a power-hungry desktop running 24/7, I designed a **two-tier hybrid homelab**:

1. **Always-On Low-Power Core (`homeserver`):** A repurposed ASUS laptop running Ubuntu 26.04 LTS 24/7 for DNS filtering, internal HTTPS reverse proxy, private cloud, media streaming, NAS storage, observability, lightweight LLMs, and VPN routing.
2. **On-Demand GPU Worker (`workstation`):** A Windows 11 desktop with an **RTX 3080 (10 GB VRAM)** that stays asleep or powered off until I actually send a prompt to a larger LLM — waking up automatically via **Wake-on-LAN** and returning to **S3 Sleep** when idle.

---

## System Architecture

```mermaid
flowchart TB
    Remote["Remote Devices (Laptop / Phone / Tablet)<br/>5G or External Wi-Fi (PWAs & Native Apps)"]
    Router["Wi-Fi 7 Router (MLO)<br/>Zero Port Forwarding | Isolated Guest Subnet"]

    subgraph LAN["Private Home LAN (IPv4 + IPv6)"]
        subgraph Server["24/7 Server (Ubuntu 26.04 LTS — i7-8750H, 16 GB RAM)"]
            TS["Tailscale Subnet Router<br/>+ Split DNS"]
            AG["AdGuard Home<br/>Network-Wide DNS (DoH Quad9) & Rewrites"]
            CD["Caddy Reverse Proxy<br/>Wildcard Let's Encrypt HTTPS (DNS-01)"]
            OW["Open WebUI + Ollama (CPU)"]
            WOL["Custom Python WoL Proxy"]
            MON["Uptime Kuma v2 + Beszel<br/>Unix Socket Metrics & TLS/Backup Checks<br/>via read-only docker-socket-proxy"]
            SOC["log-sentinel Mini-SIEM + Shipper<br/>LS001–LS016 (SSH/UFW/Caddy/AdGuard) + SARIF &amp; HTML"]
            CP["Homelab Cockpit (FastAPI + React)<br/>Zero docker.sock | Authenticated WoL<br/>Sorting, Compact View &amp; Shortcuts"]
            VW["Vaultwarden (Argon2id + FIDO2)<br/>Self-Hosted Password Vault"]
            FEES["btc-fee-light (FastAPI)<br/>Bitcoin Fee Traffic Light + SVG Badge<br/>P2WPKH / P2TR / P2SH Calculator"]
            Core["Nextcloud + MariaDB | Jellyfin<br/>Minecraft (Nebula Mesh) | Bots | Portainer"]
            SMB["Samba NAS"]
            ONION["verochat relay as a Tor onion service<br/>internal network, no way out"]
            VLT["Shared Markdown Vault (people + AI agents)<br/>brain-sync.timer 15 min: OPSEC/Frontmatter/Wikilink Lint<br/>Local Git Snapshot only when clean (no push)"]
            BK["Restic + Rclone<br/>Daily 03:00 Encrypted Backup"]
        end

        subgraph Desktop["On-Demand GPU Node (Ryzen 5600X + RTX 3080 10 GB)"]
            OLGPU["Ollama Boot Service (pre-login)<br/>7B/8B Models 100% VRAM"]
            SLEEP["Auto-Sleep Task (S3)<br/>Only when no user logged in & VRAM idle"]
        end
    end

    Tor["Tor network"]
    Cloud["Cloud Storage (5 TB)<br/>Client-Side AES-256 Encrypted Snapshots"]
    TG["Private Telegram Bot<br/>Downtime, Thermal, Disk & UPS Battery Alerts"]

    Remote -->|"WireGuard Tunnel"| TS
    ONION -.->|"Outbound only, from its Tor container"| Tor
    Router --- LAN
    TS --> CD
    CD --> OW
    CD --> Core
    CD --> MON
    OW --> WOL
    WOL -->|"1. Magic Packet (if offline)<br/>2. Stream Inference"| OLGPU
    BK -->|"Encrypted Deduplicated Blocks"| Cloud
    BK -.->|"Success Push Heartbeat"| MON
    CD --> SOC
    CD --> CP
    CD --> VW
    CD --> FEES
    SOC -->|"HIGH/CRITICAL + AI Triage"| TG
    MON -->|"Real-Time Alerts"| TG
    SMB -->|"Notes edited over SMB"| VLT
```

---

## Hardware & 24/7 Laptop Hygiene

| Node | Hardware | Role |
| :--- | :--- | :--- |
| **Server (24/7)** | Intel i7-8750H (6C/12T), 16 GB RAM, 256 GB SSD (OS) + 1 TB HDD (Data) | Core services, Docker host (23 containers), NAS, DNS, Reverse Proxy, VPN |
| **GPU Workstation** | AMD Ryzen 5 5600X, 32 GB RAM, NVIDIA RTX 3080 (10 GB VRAM) | Development workstation + on-demand LLM inference |
| **Mobile & Remote** | Ryzen 7 5800H Laptop, Flagship Phone (Wi-Fi 7 MLO), Tablet | Remote HTTPS PWAs & native apps via Tailscale Split DNS + SMB |

* **Battery Protection & Built-In UPS:** A custom `systemd` unit pins `/sys/class/power_supply/BAT0/charge_control_end_threshold` to **60%** on every boot (bypassing the battery in AC idle at ~58%). Combined with Beszel's `< 40%` battery alert, the laptop battery doubles as a free **power-outage UPS** with Telegram alerting.
* **Disk & Thermal Monitoring:** `smartmontools` (`smartd`) + Beszel (`hwmon`) track SMART health and temperatures continuously; CPU idles around **46 °C** with ~5 GB / 14 GB RAM used across 23 containers.

---

## Services Stack

| Category | Stack | Purpose |
| :--- | :--- | :--- |
| **Reverse Proxy & TLS** | Caddy (`caddy-dns/cloudflare`) | Internal HTTP/2 & HTTP/3 wildcard HTTPS via Let's Encrypt DNS-01 (zero WAN ports) |
| **Observability & Alerts** | Uptime Kuma v2 + Beszel | Service/TLS monitoring, backup heartbeats, CPU/RAM/thermal/battery metrics & Telegram alerts |
| **Mini-SOC & SIEM** | [log-sentinel](https://github.com/dev-profectus/log-sentinel) + Shipper | Hardened FastAPI Mini-SIEM (LS001–LS016, MITRE/NIS2: sensitive-path probing, DNS tunneling, web exploit payloads, 5xx bursts, OpenSSH 9.8+, SARIF 2.1.0 & HTML reports, per-rule metrics) with incremental 5-min host shipper, local Ollama triage & Telegram alerts |
| **Network & DNS** | AdGuard Home | Network-wide ad/tracker blocking (IPv4 + IPv6 Link-Local DNS, Quad9 DoH) & local DNS rewrites |
| **Remote Access** | Tailscale + Nebula | Private WireGuard Subnet Router + Split DNS (personal devices) & isolated Nebula mesh (Minecraft) |
| **Local AI** | Open WebUI + Ollama | Unified PWA chat UI backed by both 24/7 CPU models and on-demand RTX 3080 models |
| **Private Cloud & Media** | Nextcloud + MariaDB, Jellyfin | Self-hosted file sync and media server behind Caddy HTTPS |
| **Storage** | Samba (SMB) | Structured LAN/Tailscale NAS accessible natively on Windows & Android |
| **Knowledge & Governance** | Markdown vault + [`brain-sync`](docs/brain-sync.md) | Shared notes for people and AI agents, linted every 15 min (frontmatter, wikilinks, OPSEC) and snapshotted to local Git when clean |
| **Control Panel** | [`homelab-cockpit`](https://github.com/dev-profectus/homelab-cockpit) | Full-stack FastAPI + React/TypeScript cockpit (zero `docker.sock`, SMART, Restic, AdGuard, GPU WoL, container search/filters/sorting, compact view, Copy MD & shortcuts help) |
| **Password Vault** | Vaultwarden (Bitwarden) | Self-hosted Argon2id + 2FA/FIDO2 password vault (`SIGNUPS_ALLOWED=false`, `/admin` disabled, SQLite online backup) |
| **Bitcoin Fee Monitor** | [`btc-fee-light`](https://github.com/dev-profectus/btc-fee-light) | Zero-jargon Bitcoin mempool fee traffic light in EUR/USD/sats (15-block trend, Native SegWit / Taproot (P2TR) / Nested SegWit consolidation, `/api/v1/estimate`, Telegram alerts, 100/100 `compose-guard`) |
| **Private Messaging Relay** | `verochat-relay` + `verochat-ts` (Tailscale sidecar) | Relay of the private `verochat` end-to-end encrypted messenger (stores only sealed, fixed-size envelopes in memory, no request logs). Its own userspace Tailscale sidecar is the only way in: `tailscale serve` terminates HTTPS inside the sidecar's network namespace, Funnel is off and nothing is published on the host or the LAN; both containers are `read_only` with `cap_drop: [ALL]`. Its ceilings are raised to `VERO_MAX_REGISTRATIONS=131072` and `VERO_MAX_QUEUES=16384` |
| **Onion Relay** | `verochat-relay-onion` + `verochat-tor` ([template](scripts/verochat-onion/docker-compose.example.yml) / [`torrc`](scripts/verochat-onion/torrc)) | A second, separate relay reachable only as a Tor v3 onion service: it sits on an `internal` network with no route out, Tor runs with `SocksPort 0` and proof-of-work defences, nothing is published on the host, and the address stays private (**100/100** `compose-guard`) |
| **Management & Bots** | Portainer + Docker Compose | Stack orchestration plus 2 custom automation bots |

### Self-Built Components

| Project | Image | Highlights |
| :--- | :--- | :--- |
| [`compose-guard`](https://github.com/dev-profectus/compose-guard) | `ghcr.io/dev-profectus/compose-guard:1.10.0` | 37 CIS/CWE rules (`CG001–CG037`): `--fix` shows and `--write` adds the missing hardening settings, local include files are followed, findings can be GitHub annotations, and a baseline fails only on new ones |
| [`log-sentinel`](https://github.com/dev-profectus/log-sentinel) | `ghcr.io/dev-profectus/log-sentinel:1.8.1` | 16 SIEM rules (`LS001–LS016`): remembers events between runs to catch slow attacks, reads Nginx and Apache access logs, reports credential stuffing (LS016), writes JSON Lines and lists the top source addresses |
| [`homelab-cockpit`](https://github.com/dev-profectus/homelab-cockpit) | `ghcr.io/dev-profectus/homelab-cockpit:1.8.0` | Recent CPU, RAM and disk trend at `GET /api/history`, Mini-SOC alerts by rule with a severity filter and a sanitized Markdown report, and active alerts at `GET /api/alerts` |
| [`btc-fee-light`](https://github.com/dev-profectus/btc-fee-light) | `ghcr.io/dev-profectus/btc-fee-light:1.8.0` | Cost of a typical SegWit, Taproot or legacy transaction at `GET /api/estimate`, opt-in threshold alerts by webhook or Telegram, and the fee trend at `GET /api/history` |

---

## Highlight 1: Hands-Free RTX 3080 Offload (WoL Proxy + Auto-Sleep)

1. **Zero-Dependency Python Streaming Proxy ([`scripts/ollama-wol-proxy.py`](scripts/ollama-wol-proxy.py)):**
   * Caches `/api/tags` and `/api/version` locally so GPU models remain visible in Open WebUI while the desktop is off — background polling never triggers accidental wakeups.
   * On inference requests (`/api/chat`, `/api/generate`, `/v1/*`), if the workstation is offline, it sends a **Wake-on-LAN Magic Packet**, waits until Ollama responds, and streams tokens back in real time.
   * Any container on the Docker bridge can reach it, so it runs without root, serves 8 of those requests at a time and drops stalled uploads.
2. **Pre-Login Windows Boot Service:**
   * A Windows Scheduled Task (`SYSTEM`) launches `ollama serve` at boot with `OLLAMA_FLASH_ATTENTION=1` and `OLLAMA_KEEP_ALIVE=10m`, working even at the lock screen.
3. **Smart Auto-Sleep ([`scripts/check-idle-autosleep.ps1`](scripts/check-idle-autosleep.ps1)):**
   * Runs every 5 minutes and suspends to **S3 Sleep (~2–4 W, ~3 s next wake)** only when:
     1. No interactive user session (`explorer.exe` absent — never interrupts gaming/coding or `Win+L`);
     2. Zero models loaded in VRAM (`/api/ps` empty) and no active TCP connections on Ollama's port;
     3. Two consecutive idle checks (~10 min after VRAM unload).

---

## Highlight 2: Zero-Exposed-Port Internal HTTPS & Observability

* **Wildcard TLS Without Exposing WAN Ports ([`Caddyfile`](scripts/Caddyfile.example) | [`Compose`](scripts/caddy/docker-compose.example.yml) | [`Dockerfile`](scripts/caddy/Dockerfile.example)):**
  * Built from the official `caddy:2-builder` with `github.com/caddy-dns/cloudflare` using Let's Encrypt **DNS-01** (a Cloudflare API token scoped to the one zone: `Zone:Read` + `DNS:Edit`) validation.
  * Public DNS points strictly to `127.0.0.1` (never leaking home WAN or LAN IPs); **AdGuard Home DNS Rewrites** resolve `*.<domain>` inside the LAN, and **Tailscale Split DNS** routes the exact same hostnames over 5G/external Wi-Fi.
  * Enables clean PWAs (Open WebUI, Uptime Kuma, Beszel) and native Android apps (Jellyfin, Nextcloud) with valid trusted certificates everywhere.
* **Observability & Automated Alerting ([`Compose`](scripts/monitoring/docker-compose.example.yml)):**
  * **Beszel + Agent** communicate over a local **Unix socket** (zero extra TCP ports exposed), tracking CPU, RAM, `/`, `/data`, thermals, containers, and battery/UPS status.
  * **Uptime Kuma v2** (bound to `127.0.0.1`) monitors all HTTPS endpoints, TLS certificate expiry, and daily backup heartbeats — firing instant alerts to a private **Telegram** bot.
* **Process, Capability & `tmpfs` Hardening:** Every Compose template sets `pids_limit` (fork-bomb protection), `cap_drop: [ALL]` (re-adding only `NET_BIND_SERVICE` for Caddy and `CHOWN`/`SETUID`/`SETGID` for Uptime Kuma's privilege-dropping entrypoint), and explicit `noexec,nosuid` flags on every `tmpfs` mount — zero `CG018`–`CG035` findings on `compose-guard` 1.10.0.
* **CPU Limits & Log Rotation:** Every Compose template sets `cpus` and `json-file` rotation (3 × 10 MB). Every template has a `healthcheck`, and every root filesystem is `read_only` except the Docker socket proxy's, an accepted risk recorded in `scripts/.compose-guard.yml`.

---

## Highlight 3: Automated Encrypted Offsite Backups

Implemented in [`scripts/homelab-backup.sh`](scripts/homelab-backup.sh) and triggered daily at `03:00` via `systemd` timer (`Nice=10`, `IOSchedulingClass=idle`):

1. Takes consistent database snapshots before backing up: compressed MariaDB dump (`--single-transaction --quick`) and online SQLite backup (`sqlite3.Connection.backup`) of Vaultwarden.
2. Uses **Restic + Rclone** (dedicated OAuth Client ID, `--pack-size 64`, `--tpslimit 2`) to upload deduplicated, **client-side AES-256 encrypted** snapshots.
3. Covers application data, Docker named volumes, Samba shares, and critical `/etc` configs with automated retention (`14 daily / 4 weekly / 6 monthly`) and integrity checks (`restic check`).
4. Sends a **Push Heartbeat** to Uptime Kuma strictly on success (`set -euo pipefail`); a database that could not be dumped (its container is stopped, for example), or any missed or failed night, triggers an immediate Telegram alert.
5. **Verified Disaster-Recovery Drill ([`docs/restic-dr-drill.md`](docs/restic-dr-drill.md)):** Reproducible restore runbook to list recent snapshots (`restic snapshots --latest 5`), confirm `nextcloud-db.sql.gz` and `vaultwarden-db.sqlite3` inside `latest`, restore a file into a root-only `/tmp/restic-drill` staging path, verify integrity via `sha256sum` / `diff -q`, and remove `/tmp/restic-drill`.

---

## Highlight 4: Reproducible Infrastructure as Code (Ansible)

The entire server baseline is codified in [`ansible/`](ansible/README.md) across five idempotent roles validated automatically by `Security CI`:

1. **`base_hardening`:** Ed25519-only OpenSSH, declarative `ufw` rules, Samba SMB3 hardening (`map to guest = never`), `smartd`, `unattended-upgrades`, and the 60% laptop battery threshold unit.
2. **`docker_host`:** Docker Engine + Compose plugin, JSON log rotation, `systemd-resolved` stub disable for AdGuard DNS (`:53`), and Caddy DNS-01 + observability stack templates.
3. **`backups_and_timers`:** `restic` + `rclone`, root-only (`0700`) secret paths, `homelab-backup.timer` (`03:00` daily), and `nextcloud-cron.timer` (`5m`).
4. **`wol_proxy`:** `wakeonlan` helper and `ollama-wol-proxy.service` for on-demand GPU offloading.
5. **`soc_and_cockpit`:** Appdata directories for `log-sentinel`, `homelab-cockpit`, and `vaultwarden` plus hardened `log-sentinel-shipper.timer` (5m) and `cockpit-collector.timer` (30s) units.

---

## Highlight 5: Self-Hosted Mini-SOC (`log-sentinel` + Incremental Shipper)

* **Hardened SIEM Container ([`Compose`](scripts/log-sentinel/docker-compose.example.yml)):** Runs [`ghcr.io/dev-profectus/log-sentinel:1.8.1`](https://github.com/dev-profectus/log-sentinel) bound strictly to `127.0.0.1:8095` behind a Caddy `remote_ip` allowlist (`read_only: true`, `tmpfs: [/tmp:noexec,nosuid]`, `cap_drop: ALL`, `no-new-privileges`, `mem_limit: 256m`, `pids_limit: 128` — **100/100** on `compose-guard` 1.10.0, with `docker0` (`CG037`) as an accepted risk), monitored 24/7 by Uptime Kuma.
* **Zero-Noise Incremental Shipper ([`scripts/log-sentinel-shipper.py`](scripts/log-sentinel-shipper.py)):** Triggered every 5 minutes by a hardened `systemd` timer (`ProtectSystem=strict`, `NoNewPrivileges=true`). Tracks file `inode` + byte offsets and finishes a rotated log before the new one, gives every log its own share of a batch, never splits a line, and reports what it could not read as an alert. It runs fast deterministic analysis (`use_ai: false`) first, and only invokes local Ollama (`llama3.2:3b`) + private Telegram alerts on new `HIGH`/`CRITICAL` findings outside a 1-hour cooldown.

---

## Highlight 6: Governance Lint for a Shared Agent Vault (`brain-sync`)

A Markdown vault on the Samba share is the shared memory of the people and AI coding agents that work on the homelab. Every note names a single `owner` (one writer per file), and a hardened timer keeps it honest:

* **Lint ([`scripts/brain-sync.py`](scripts/brain-sync.py), stdlib only):** required frontmatter keys and ISO `updated` dates, resolvable `[[wikilinks]]` and embeds, one fact per line (≤ 200 characters), and OPSEC rules that block e-mail, MAC, IPv6 and carrier-grade NAT addresses, private keys, API tokens and a private deny-list kept outside the vault. Findings show file, line and rule, never the leaked value.
* **Snapshot:** only a clean vault is committed to its local Git repository, so every agent edit can be diffed and reverted; nothing is pushed.
* **Sandboxed unit ([`systemd/brain-sync.service`](systemd/brain-sync.service) + [`.timer`](systemd/brain-sync.timer)):** every 15 minutes (`Persistent=true`), unprivileged account, `PrivateNetwork=true`, `ProtectSystem=strict` with write access to the vault only, empty capability set and `@system-service` syscall filter.
* **Verified:** 70 stdlib `unittest` cases run in the Security CI; the [verification guide](docs/brain-sync.md#verification) covers `systemd-analyze verify`/`security`, a dry run and a negative test.

---

## Threat Model & Real-World Lessons Learned

* **Zero WAN Attack Surface:** Instead of exposing ports `80`/`443`/`22` or a public VPN endpoint, access to the LAN traverses WireGuard (Tailscale) with Split DNS while the public `*.lab` records at Cloudflare stay DNS-only and pinned to `127.0.0.1`. The one service a stranger could reach is the onion relay, and only with its unpublished address: it opens no port and has no route to the LAN or the Internet.
* **Docker vs. UFW Monitoring Gotcha:** When `uptime-kuma` runs inside a Docker bridge network and probes internal Caddy HTTPS endpoints, `ufw` drops packets from `172.16.0.0/12` to host port `443` unless explicitly allowed.
* **Docker Port Publishing Bypasses UFW:** Ports published as `"9000:9000"` are inserted by Docker into the `nat`/`DOCKER` chains *before* `ufw`'s filter rules, so a `ufw allow from <trusted-ip> to any port 9000` rule does **not** restrict them. Services that sit behind Caddy must publish on loopback only (`"127.0.0.1:9000:9000"`) and rely on Caddy's `remote_ip` allowlist; anything that genuinely needs LAN exposure needs explicit `DOCKER-USER` chain rules ([loopback binding guide](docs/loopback-binding.md), verified with `ss -tlnp`).
* **Container `.env` Rotation Pitfall:** Running `docker restart` does **not** reload updated `.env` values in Docker Compose — token rotation always requires `docker compose up -d --force-recreate`.
* **DevSecOps Self-Audit:** Every push runs **6 automated checks** (`Gitleaks`, `Bandit`, `ShellCheck`, `Trivy`, `Ansible Syntax Check`, and my own [`compose-guard`](https://github.com/dev-profectus/compose-guard) 1.10.0 GitHub Action with 37 rules, `CG001–CG037`) with `contents: read` least privilege, plus stdlib unit tests for the host scripts (`brain-sync`, log shipper, Wake-on-LAN proxy, backup).

---

## Security & Network Hardening

* **Loopback-Only Container Ports:** Every container behind Caddy (Portainer, Open WebUI, observability and internal dashboards) publishes on `127.0.0.1:<port>` only, because Docker's `nat`/`DOCKER-USER` rules bypass `ufw` on the LAN ([guide](docs/loopback-binding.md)).
* **Zero Exposed WAN Ports:** No IPv4/IPv6 port forwarding, DMZ, UPnP, WPS, or WAN ICMP ping enabled on the router.
* **Network Segmentation:** Dedicated Wi-Fi 7 MLO SSID (WPA3), isolated Guest Wi-Fi subnet, and strict Nebula firewall rules allowing friends only TCP `25565` (Minecraft).
* **SSH, Proxy & Host Firewall:** OpenSSH hardened to **hardware-backed FIDO2 keys** (resident `ed25519-sk` with `verify-required` on a daily + separately stored backup token, legacy on-disk keys removed — [guide](docs/ssh-fido2-hardening.md)) with `PasswordAuthentication no` and `PermitRootLogin no` ([SSH and Samba hardening](docs/host-hardening.md)). `ufw` restricts SSH strictly to trusted static IPs and Tailscale CIDR, restricts Caddy (`80/443`) to LAN/Tailscale, and binds local AI proxy ports strictly to `docker0`. Because Docker-published ports bypass `ufw` (see Threat Model), admin UIs such as Portainer are meant to be reached only through Caddy, whose HTTPS route enforces a `remote_ip` allowlist.
* **Container Log Rotation ([`daemon.json`](scripts/docker/daemon.json)):** The Docker daemon defaults to the `json-file` driver with `max-size: 10m` and `max-file: 3` (≤ 30 MB per container), so a chatty or compromised container cannot fill the OS SSD. Copy it to `/etc/docker/daemon.json` (or let the `docker_host` role template it) and `systemctl restart docker`; the limits only apply to containers created afterwards, so recreate existing stacks with `docker compose up -d --force-recreate`.
* **Endpoint Security:** Workstation SMB shares enforce **SMB3 encryption** (`EncryptData = True`) on Private network profiles only with dedicated hidden local credentials.
* **Identity & Hardware MFA:** Critical control-plane accounts (password vault, DNS/proxy admin, code forge, and VPN identity provider) are decoupled from consumer Big-Tech SSO and protected with redundant physical **FIDO2 hardware security keys** alongside open-source E2EE TOTP.
* **Filtering DNS with Validation (AdGuard Home):** the upstream is Quad9 over DoH, secured (threat-blocking) service (`https://dns.quad9.net/dns-query`), with DNSSEC enabled and Cloudflare's security resolver (`https://security.cloudflare-dns.com/dns-query`) as fallback. Blocklists: HaGeZi **Pro** and HaGeZi **Threat Intelligence Feeds**.
* **Web Service Access:** a second factor is mandatory on Nextcloud, Vaultwarden, Uptime Kuma and Open WebUI (WebAuthn where the application supports it, TOTP otherwise). Portainer has **Force Secure cookies** enabled, and Open WebUI stays fully local: no OpenAI API connection and no webhooks.
* **FIDO2 Disk Unlock that Survives Kernel Updates (Fedora client):** with LUKS2 unlocked by a YubiKey, tell dracut to always include the `fido2` module, so the initramfs built for each new kernel can still use the token:

  ```bash
  echo 'add_dracutmodules+=" fido2 "' | sudo tee /etc/dracut.conf.d/fido2.conf
  sudo dracut --force   # rebuild the current initramfs; repeat with --kver for other installed kernels
  ```

  Keep a LUKS2 recovery passphrase enrolled, so a lost token or a broken initramfs does not lock you out.

---

## Disclaimer

All scripts and configurations in this repository are **sanitized templates** using placeholder domains, IPs, MAC addresses, and paths. No real credentials, tokens, certificates, or private network identifiers are stored here.