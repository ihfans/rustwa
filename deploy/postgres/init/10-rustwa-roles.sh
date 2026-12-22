#!/usr/bin/env bash
# Init script image resmi postgres (docker-entrypoint-initdb.d).
# Dijalankan SEKALI saat volume data kosong: membuat role RustWa terpisah
# (prinsip least privilege) dan mengisi password dari Docker secrets.
set -euo pipefail

read_secret() {
  local f="/run/secrets/$1"
  if [[ ! -s "$f" ]]; then
    echo "rustwa-init: secret $f tidak ada/kosong" >&2
    exit 1
  fi
  # Buang newline di akhir.
  tr -d '\r\n' < "$f"
}

psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v migrator_password="$(read_secret db_migrator_password)" \
  -v app_password="$(read_secret db_app_password)" \
  -f /rustwa/roles.sql
