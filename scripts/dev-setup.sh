#!/usr/bin/env bash
# =============================================================================
# RUSTWA — setup lingkungan development lokal.
#
#   scripts/dev-setup.sh            # cek tool, buat DB dev/test, master key, .env, deps web
#   scripts/dev-setup.sh --check    # hanya cek tool
#   scripts/dev-setup.sh --no-web   # lewati pnpm install
#
# Variabel opsional: PGHOST, PGPORT, PGUSER (dipakai psql/createdb),
#                    RUSTWA_DEV_DB (default rustwa_dev), RUSTWA_TEST_DB (default rustwa_test).
# Idempoten: aman dijalankan berulang; tidak menimpa master key / .env yang ada.
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DEV_DB="${RUSTWA_DEV_DB:-rustwa_dev}"
TEST_DB="${RUSTWA_TEST_DB:-rustwa_test}"
CHECK_ONLY=0
SKIP_WEB=0

for arg in "$@"; do
  case "$arg" in
    --check) CHECK_ONLY=1 ;;
    --no-web) SKIP_WEB=1 ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "argumen tidak dikenal: $arg" >&2; exit 2 ;;
  esac
done

if [[ -t 1 ]]; then
  G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; B=$'\033[1m'; N=$'\033[0m'
else
  G=""; Y=""; R=""; B=""; N=""
fi
ok()   { echo "  ${G}✓${N} $*"; }
warn() { echo "  ${Y}!${N} $*"; }
fail() { echo "  ${R}✗${N} $*"; }
step() { echo; echo "${B}== $* ==${N}"; }

# --- 1. Tool -----------------------------------------------------------------
step "Cek tool"
missing=0
need() { # need <cmd> <petunjuk>
  if command -v "$1" >/dev/null 2>&1; then
    ok "$1 ($("$1" --version 2>/dev/null | head -n1 || true))"
  else
    fail "$1 tidak ditemukan — $2"; missing=1
  fi
}
want() { # want <cmd> <petunjuk>  (opsional)
  if command -v "$1" >/dev/null 2>&1; then ok "$1"; else warn "$1 (opsional) — $2"; fi
}
want_cargo() { # want_cargo <subcommand> <crate>
  if command -v "cargo-$1" >/dev/null 2>&1; then ok "cargo $1"; else warn "cargo $1 (opsional) — cargo install --locked $2"; fi
}

need rustup  "https://rustup.rs"
need cargo   "https://rustup.rs"
need node    "Node.js 26 (https://nodejs.org)"
need pnpm    "npm install -g pnpm (versi di web/package.json → packageManager)"
need psql    "PostgreSQL 16 client (brew install postgresql@16 / apt install postgresql-client-16)"
need createdb "PostgreSQL 16 client"
need openssl "openssl"
want docker  "https://docs.docker.com/get-docker/"
want gitleaks "brew install gitleaks"
want_cargo deny cargo-deny
want_cargo audit cargo-audit
want_cargo nextest cargo-nextest
want_cargo sqlx sqlx-cli
want_cargo zigbuild cargo-zigbuild

if [[ -f rust-toolchain.toml ]]; then
  if rustup toolchain install >/dev/null 2>&1; then
    ok "toolchain: $(rustup show active-toolchain 2>/dev/null | head -n1)"
  else
    warn "gagal memasang toolchain dari rust-toolchain.toml"
  fi
fi

if [[ $missing -ne 0 ]]; then
  echo; fail "Tool wajib belum lengkap."; exit 1
fi
[[ $CHECK_ONLY -eq 1 ]] && { echo; ok "Cek selesai."; exit 0; }

# --- 2. Database -------------------------------------------------------------
step "Database PostgreSQL"
if ! psql -X -d postgres -tAc 'select 1' >/dev/null 2>&1; then
  fail "Tidak bisa terhubung ke PostgreSQL (cek PGHOST/PGPORT/PGUSER, service berjalan?)"
  exit 1
fi
pgver="$(psql -X -d postgres -tAc 'show server_version_num')"
if (( pgver < 160000 )); then
  warn "PostgreSQL server $pgver < 16 — RUSTWA menargetkan PostgreSQL 16"
else
  ok "PostgreSQL server $(psql -X -d postgres -tAc 'show server_version')"
fi
for db in "$DEV_DB" "$TEST_DB"; do
  if [[ "$(psql -X -d postgres -tAc "select 1 from pg_database where datname = '$db'")" == "1" ]]; then
    ok "database $db sudah ada"
  else
    createdb "$db"; ok "database $db dibuat"
  fi
done

# --- 3. Master key dev ---------------------------------------------------------
step "Master key development"
umask 077
mkdir -p data
chmod 700 data
if [[ -s data/master_key ]]; then
  ok "data/master_key sudah ada (tidak ditimpa)"
else
  openssl rand -base64 32 | tr -d '\n' > data/master_key
  ok "data/master_key dibuat (32 byte acak, base64)"
fi
chmod 600 data/master_key
ok "izin data/master_key: $(stat -f '%Lp' data/master_key 2>/dev/null || stat -c '%a' data/master_key)"
umask 022

# --- 4. .env -------------------------------------------------------------------
step "File .env"
if [[ -f .env ]]; then
  ok ".env sudah ada (tidak ditimpa)"
elif [[ -f .env.example ]]; then
  pguser="${PGUSER:-$(whoami)}"
  sed \
    -e "s#^DATABASE_URL=.*#DATABASE_URL=postgres://${pguser}@${PGHOST:-localhost}:${PGPORT:-5432}/${DEV_DB}#" \
    -e "s#^RUSTWA_MASTER_KEY_FILE=.*#RUSTWA_MASTER_KEY_FILE=${ROOT}/data/master_key#" \
    .env.example > .env
  chmod 600 .env
  ok ".env dibuat dari .env.example (DATABASE_URL → ${DEV_DB})"
else
  warn ".env.example tidak ada; lewati"
fi

# --- 5. Dependensi web ---------------------------------------------------------
if [[ $SKIP_WEB -eq 0 && -f web/package.json ]]; then
  step "Dependensi web (pnpm)"
  (cd web && pnpm install --frozen-lockfile --ignore-scripts)
  ok "pnpm install selesai"
fi

echo
ok "${B}Setup selesai.${N}"
cat <<EOF

Langkah berikutnya:
  (cd web && pnpm build)                 # build dashboard (di-embed ke binary)
  cargo run -p rustwa-server -- migrate  # migrasi DB dev
  cargo run -p rustwa-server -- serve    # http://127.0.0.1:8080
  Test DB: postgres://${PGUSER:-$(whoami)}@${PGHOST:-localhost}:${PGPORT:-5432}/${TEST_DB}
EOF
