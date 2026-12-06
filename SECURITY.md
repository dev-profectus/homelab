# Security Policy & OPSEC

- All files in this repository are **sanitized templates** using RFC 5737 / placeholder network identifiers. No real tokens, private keys, certificates, or production secrets are ever committed.
- Every push and weekly schedule runs **6 automated DevSecOps checks** (`Gitleaks`, `Bandit`, `ShellCheck`, `Trivy`, `Ansible Syntax Check`, and `compose-guard`).
- Please report any suspected security issue privately via **GitHub Security Advisories**.
## Secrets at Rest on the Host

Templates and roles in this repository assume the following permissions for anything secret on the server:

| Item | Mode | Notes |
|---|---|---|
| `/data/backups` and dump files | `0700` / `0600` | Created under `umask 077` / `UMask=0077` by the backup unit. |
| Container `.env` files | `0600` | Owned by the account that runs `docker compose`. |
| Mesh-VPN / TLS private keys (e.g. Nebula `*.key`) and invite bundles | `0600` files in a `0700` directory | Never place them in a world-readable SMB share folder; share the bundle once, then tighten permissions. |
| Shipper / collector configs under `/etc` | `0600` root | Mounted or read only by root-owned `systemd` units. |

Quick audit: `find /data -type f -perm /o+rwx -name '*.key'` should return nothing.
