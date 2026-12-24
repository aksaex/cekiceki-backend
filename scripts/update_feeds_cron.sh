#!/usr/bin/env bash
set -euo pipefail

# Jadwal cron mingguan (contoh Minggu 03:00 WITA):
# 0 3 * * 0 /opt/cekiceki/scripts/update_feeds_cron.sh >> /var/log/cekiceki_feeds.log 2>&1

APP_DIR="${APP_DIR:-/opt/cekiceki}"
cd "$APP_DIR"

echo "[$(date -u +%FT%TZ)] Memulai update threat_index.db..."
docker compose run --rm --no-deps --entrypoint python cekiceki \
  -m scripts.build_threat_feeds \
  --fetch-online \
  --out-db /app/data/threat_feeds/threat_index.db \
  --min-exact-urls 5000

# Muat ulang koneksi read-only SQLite setelah inode database diganti atomik
docker compose restart cekiceki
echo "[$(date -u +%FT%TZ)] Update selesai & container cekiceki direstart."
