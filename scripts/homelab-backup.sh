#!/usr/bin/env bash
set -euo pipefail
# Every dump/temp file must be root-only (0600) from the moment it is created.
umask 077

export RCLONE_CONFIG="/root/.config/rclone/rclone.conf"
export RESTIC_REPOSITORY="rclone:cloud:Backups_Homelab/restic-repo"
export RESTIC_PASSWORD_FILE="/root/.config/restic/password"
export RESTIC_CACHE_DIR="/var/cache/restic"

RESTIC_OPTS=(
  -o "rclone.connections=2"
  -o "rclone.args=serve restic --stdio --drive-chunk-size 64M --tpslimit 2 --tpslimit-burst 2 --retries 10 --low-level-retries 20"
)

install -d -m 0700 -o root -g root /data/backups
failed=0
fail() {
  echo "[ERROR] $*" >&2
  failed=1
}

# 'ps -a': a database whose container is stopped is missing from the backup, not absent.
if ! containers=$(docker ps -a --format '{{.Names}}'); then
  fail "docker does not answer: no dump of nextcloud-db"
elif grep -Fqx 'nextcloud-db' <<< "$containers"; then
  if docker exec nextcloud-db sh -c '
    DUMP_BIN=$(command -v mariadb-dump || command -v mysqldump)
    # Password via environment (MYSQL_PWD), never in argv (visible in host ps).
    MYSQL_PWD="${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:-}}"
    export MYSQL_PWD
    "$DUMP_BIN" --single-transaction --quick -uroot --all-databases
  ' | gzip -c > /data/backups/nextcloud-db.sql.gz.tmp; then
    mv /data/backups/nextcloud-db.sql.gz.tmp /data/backups/nextcloud-db.sql.gz
    chmod 600 /data/backups/nextcloud-db.sql.gz
  else
    rm -f /data/backups/nextcloud-db.sql.gz.tmp
    fail "no dump of nextcloud-db: is its container running?"
  fi
fi

if [ -f /data/appdata/vaultwarden/data/db.sqlite3 ]; then
  rm -f /data/backups/vaultwarden-db.sqlite3.tmp
  python3 -c 'import sqlite3; s=sqlite3.connect("/data/appdata/vaultwarden/data/db.sqlite3"); d=sqlite3.connect("/data/backups/vaultwarden-db.sqlite3.tmp"); s.backup(d); d.close(); s.close()'
  mv /data/backups/vaultwarden-db.sqlite3.tmp /data/backups/vaultwarden-db.sqlite3
  chmod 600 /data/backups/vaultwarden-db.sqlite3
fi

restic "${RESTIC_OPTS[@]}" unlock || true
restic "${RESTIC_OPTS[@]}" backup \
  --tag homelab \
  --pack-size 64 \
  --exclude /data/appdata/nextcloud/db \
  --exclude /data/appdata/jellyfin/cache \
  --exclude '**/node_modules' \
  /data/appdata \
  /data/backups \
  /data/share \
  /var/lib/docker/volumes/portainer_data/_data \
  /var/lib/docker/volumes/open-webui/_data

restic "${RESTIC_OPTS[@]}" forget --keep-daily 14 --keep-weekly 4 --keep-monthly 6 --prune
restic "${RESTIC_OPTS[@]}" check

# The files are safe by now, but a backup without one of the databases is not a success.
if [ "$failed" -ne 0 ]; then
  exit 1
fi

# Push heartbeat to Uptime Kuma only when backup + integrity check succeed
if [ -f /root/.config/restic/kuma-push-url ]; then
  curl -fsS --max-time 10 "$(cat /root/.config/restic/kuma-push-url)" > /dev/null || true
fi