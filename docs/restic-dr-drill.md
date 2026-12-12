# Restic Disaster-Recovery Restore Drill Runbook

An encrypted offsite backup only counts once a real restore has been verified end to end. This short, reproducible drill validates snapshot availability, database dump completeness, and byte-level restore integrity without touching live services.

Run as `root` on the server (using the same root-only credentials configured for [`scripts/homelab-backup.sh`](../scripts/homelab-backup.sh)).

## 1. Load Repository Environment

```bash
umask 077
export RCLONE_CONFIG="/root/.config/rclone/rclone.conf"
export RESTIC_REPOSITORY="rclone:cloud:Backups_Homelab/restic-repo"
export RESTIC_PASSWORD_FILE="/root/.config/restic/password"
export RESTIC_CACHE_DIR="/var/cache/restic"
```

## 2. List Recent Snapshots

Confirm the daily `03:00` timer is producing fresh snapshots under the `homelab` tag:

```bash
restic snapshots --latest 5 --tag homelab
```

## 3. Confirm Consistent Database Dumps Inside `latest`

Verify that both pre-backup database snapshots (`nextcloud-db.sql.gz` and `vaultwarden-db.sqlite3`) are present with non-zero sizes:

```bash
restic ls -l latest /data/backups | grep -E 'nextcloud-db\.sql\.gz|vaultwarden-db\.sqlite3'
```

## 4. Restore One File to an Isolated Staging Directory

Create a root-only temporary directory and restore a single dump file from the encrypted remote repository:

```bash
install -d -m 0700 -o root -g root /tmp/restic-drill
restic restore latest \
  --target /tmp/restic-drill \
  --include /data/backups/vaultwarden-db.sqlite3
```

*(Optionally repeat with `--include /data/backups/nextcloud-db.sql.gz` to drill the MariaDB dump.)*

## 5. Validate Restored Integrity

Compare checksums and byte contents against the local backup dump, and verify format integrity:

```bash
sha256sum /tmp/restic-drill/data/backups/vaultwarden-db.sqlite3 \
          /data/backups/vaultwarden-db.sqlite3

diff -q /tmp/restic-drill/data/backups/vaultwarden-db.sqlite3 \
        /data/backups/vaultwarden-db.sqlite3

# Optional database format verification
python3 -c 'import sqlite3; c=sqlite3.connect("/tmp/restic-drill/data/backups/vaultwarden-db.sqlite3"); print(c.execute("PRAGMA integrity_check;").fetchall()); c.close()'
# If drilling nextcloud-db.sql.gz instead:
# gzip -t /tmp/restic-drill/data/backups/nextcloud-db.sql.gz
```

Expected result: identical SHA-256 hashes, `diff -q` exits `0` with no output, and SQLite returns `[('ok',)]`.

## 6. Clean Up Staging Directory

Always remove temporary unencrypted files immediately after verification:

```bash
rm -rf /tmp/restic-drill
```

## Suggested Cadence

Run this 2-minute drill quarterly (and after any Restic/Rclone credential rotation or major database upgrade) to keep recovery confidence verified.
