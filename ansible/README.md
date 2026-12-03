# Homelab Infrastructure as Code (Ansible)

Reproducible, idempotent Ansible roles to rebuild and harden the 24/7 Ubuntu homelab server from scratch.

## Quick Start

1. Copy the sanitized example files to gitignored local files:
   ```bash
   cp ansible/inventory/hosts.example.yml ansible/inventory/hosts.yml
   cp ansible/group_vars/all.example.yml ansible/group_vars/all.yml
   ```
2. Edit `hosts.yml` and `all.yml` with your real LAN IPs, MAC address, and SSH username.
3. Run a **dry-run** (`--check --diff`) before applying changes:
   ```bash
   cd ansible
   ansible-playbook -i inventory/hosts.yml site.yml --check --diff
   ```
4. Apply the playbook:
   ```bash
   ansible-playbook -i inventory/hosts.yml site.yml
   ```

## Implemented Roles

- **`base_hardening`**: Ed25519-only OpenSSH config, declarative UFW firewall rules, Samba SMB3 hardening (no guest access), `smartd`, `unattended-upgrades`, and 60% laptop battery charge threshold unit.
- **`docker_host`**: Official Docker Engine + Compose plugin, JSON log rotation, `systemd-resolved` stub disable (for AdGuard DNS on port 53), structured `/data/appdata` layout, and Caddy DNS-01 + Uptime Kuma/Beszel stack templates.
- **`backups_and_timers`**: `restic` + `rclone` setup, root-only (`0700`) secret directories, automated MariaDB dump + AES-256 offsite backup script with Uptime Kuma push heartbeat, `homelab-backup.timer` (`03:00` daily), and `nextcloud-cron.timer` (5-min interval).
- **`wol_proxy`**: `wakeonlan` CLI helper (`/usr/local/bin/acordar-pc`) and `ollama-wol-proxy.service` for hands-free on-demand GPU workstation wakeups.
- **`soc_and_cockpit`**: Appdata layout for `log-sentinel`, `homelab-cockpit`, and `vaultwarden`, plus hardened `log-sentinel-shipper.timer` (5m, 4 log sources + optional `SIEM_API_KEY`) and read-only `cockpit-collector.timer` (30s) systemd units.
