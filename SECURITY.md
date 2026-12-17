# Security Policy & OPSEC

- All files in this repository are **sanitized templates** using RFC 5737 / placeholder network identifiers. No real tokens, private keys, certificates, or production secrets are ever committed.
- Every push and weekly schedule runs **6 automated DevSecOps checks** (`Gitleaks`, `Bandit`, `ShellCheck`, `Trivy`, `Ansible Syntax Check`, and `compose-guard`).
- Please report any suspected security issue privately via **GitHub Security Advisories**.
- Hardening guides: [hardware FIDO2 SSH (`ed25519-sk`)](docs/ssh-fido2-hardening.md) · [loopback binding for reverse-proxied containers](docs/loopback-binding.md).
- **Vault OPSEC lint:** [`brain-sync`](docs/brain-sync.md) blocks e-mail, MAC, IPv6 and carrier-grade NAT addresses, private keys, API tokens and deny-listed terms in a shared Markdown vault before it is snapshotted; its unit runs without network or privileges, and its tests run in the Security CI (`python -m unittest discover -s tests`). See [Verification](docs/brain-sync.md#verification).
## Secrets at Rest on the Host

Templates and roles in this repository assume the following permissions for anything secret on the server:

| Item | Mode | Notes |
|---|---|---|
| `/data/backups` and dump files | `0700` / `0600` | Created under `umask 077` / `UMask=0077` by the backup unit. |
| Container `.env` files | `0600` | Owned by the account that runs `docker compose`. |
| Mesh-VPN / TLS private keys (e.g. Nebula `*.key`) and invite bundles | `0600` files in a `0700` directory | Never place them in a world-readable SMB share folder; share the bundle once, then tighten permissions. |
| Shipper / collector configs under `/etc` | `0600` root | Mounted or read only by root-owned `systemd` units. |

Quick audit: `find /data -type f -perm /o+rwx -name '*.key'` should return nothing.

## Docker Socket Exception (read-only proxy)

No container mounts `/var/run/docker.sock` except **`docker-socket-proxy`** ([`monitoring` compose](scripts/monitoring/docker-compose.example.yml), mirrored in the `docker_host` Ansible role). It is the single accepted exception:

- Image pinned to `tecnativa/docker-socket-proxy:0.3.0`, socket mounted `:ro`, `mem_limit: 64m`, `no-new-privileges:true`.
- API allowlist: `CONTAINERS=1`, `INFO=1`, `POST=0` (only `GET` on containers/info plus `/version` and `/_ping`; no exec, create, start/stop or delete).
- Exposure: internal `docker-proxy` network for Uptime Kuma (`http://docker-socket-proxy:2375`) and `127.0.0.1:2375` for the host-network Beszel agent (`DOCKER_HOST=tcp://127.0.0.1:2375`). Never publish `2375` on a LAN interface.
- `compose-guard` `CG005` is suppressed **only for this service** in [`scripts/.compose-guard.yml`](scripts/.compose-guard.yml); any other service mounting the socket still fails CI.

`:ro` on the socket does not make the Docker API read-only by itself — the proxy's allowlist does. Treat any new consumer as a review item.
