#!/usr/bin/env bash
# Membuat file secret untuk Docker Compose RUSTWA di deploy/compose/secrets/.
# Idempoten: file yang sudah ada TIDAK ditimpa (master key yang hilang/tertimpa
# berarti data terenkripsi tidak bisa dibuka lagi — backup file ini!).
set -euo pipefail
umask 077

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/secrets"
mkdir -p "$dir"
chmod 700 "$dir"

gen() {
  local kind="$2" f="$dir/$1"
  if [[ -s "$f" ]]; then
    echo "  ada   : $f (dibiarkan)"
    return
  fi
  case "$kind" in
    key) openssl rand -base64 32 | tr -d '\n' > "$f" ;;          # 32 byte acak, base64
    pass) openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 40 > "$f" ;;
  esac
  # Container berjalan sebagai UID non-root; Docker Compose (non-swarm) memasang
  # secret file sebagai bind mount, jadi file harus bisa dibaca UID tersebut.
  chmod 644 "$f"
  echo "  dibuat: $f"
}

command -v openssl >/dev/null || { echo "openssl dibutuhkan" >&2; exit 1; }
echo "Membuat secret di $dir"
gen master_key key
gen db_superuser_password pass
gen db_migrator_password pass
gen db_app_password pass
echo "Selesai. Direktori secrets/ di-ignore git; simpan master_key di tempat aman."
