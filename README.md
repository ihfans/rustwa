<p align="center">
  <img src="docs/assets/logo.webp" alt="RustWa - self-hosted WhatsApp gateway in Rust" width="160" />
</p>

<h1 align="center">RustWa</h1>

<p align="center"><strong>Self-hosted WhatsApp gateway, CRM &amp; broadcast campaigns - built in Rust.</strong></p>

<p align="center">
  <a href="https://github.com/ihfans/rustwa/actions/workflows/ci.yml"><img src="https://github.com/ihfans/rustwa/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/rust-1.99%2B-b7410e?logo=rust" alt="Rust 1.99+" />
  <img src="https://img.shields.io/badge/status-pre--alpha-orange" alt="Status: pre-alpha" />
  <a href="https://sumberdev.com/?ref=rustwa&amp;utm_source=badge"><img src="https://img.shields.io/badge/by-sumberdev-0a7cff" alt="by:sumberdev" /></a>
  <a href="https://github.com/ihfans/rustwa/discussions"><img src="https://img.shields.io/badge/GitHub-Discussions-181717?logo=github" alt="GitHub Discussions" /></a>
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#-bahasa-indonesia">Bahasa Indonesia</a>
</p>

**RustWa** is a self-hosted **WhatsApp gateway** and **WhatsApp API** server written in Rust. It gives you one **REST API** for WhatsApp sessions, sending and receiving messages, real-time events and **webhooks**, plus a built-in **CRM** for contacts and **broadcast / bulk messaging with opt-in** consent. It is **multi-tenant** from day one - run it for yourself, for your company, or for many clients as an agency - and it supports both the **official WhatsApp Cloud API** and an (unofficial) **WhatsApp Web multi-device** provider. Self-host it on your own server and keep your data under your control.

> ⚠️ **Pre-alpha.** RustWa is under active development and is **not production ready**. APIs, database schema and configuration will change without notice.

> **Name.** "RustWa" is a working name; the final product name may change.

---

## Features

Legend: ✅ done · 🚧 in progress · 🗓 planned

| Area | Feature | Status |
| --- | --- | --- |
| Core | Single binary `rustwa-server` (Axum), `all` / `api` / `worker` modes | ✅ |
| Core | Health & readiness endpoints | ✅ |
| Core | Durable job queue on PostgreSQL (`FOR UPDATE SKIP LOCKED`, retry, dead-letter) | ✅ |
| Core | Embedded web dashboard: first-run setup, sign-in, members, API keys, active sessions, audit log | ✅ |
| Core | Internationalization: English & Bahasa Indonesia | ✅ |
| Ops | Docker image, Docker Compose, CI quality & security gates | ✅ |
| Identity | Accounts, sessions, API keys, roles & permissions, tenant isolation with PostgreSQL Row-Level Security | ✅ |
| Identity | Tamper-evident audit log with scheduled signed checkpoints, verified from the CLI or the admin console | ✅ |
| Identity | Passkeys (required for platform admins), authenticator apps (TOTP), recovery codes | ✅ |
| Identity | Workspace security policy: require two-step sign-in, idle timeout, session length, IP allowlist | ✅ |
| Identity | Email invitations, password reset, notices for new sign-ins and security changes | ✅ |
| Identity | Per-tenant quotas (members, API keys, WhatsApp sessions, webhooks and media storage so far; message quotas are planned) | 🚧 |
| Security | Envelope encryption for authenticator secrets, session keys and pairing data | ✅ |
| Security | Master key rotation without downtime (`rustwa-server keys rewrap`) | ✅ |
| Messaging | Provider abstraction, capability model and sandbox provider | ✅ |
| Messaging | WhatsApp sessions over the REST API: QR and code pairing, automatic reconnect, crash-safe takeover between workers and a dashboard page with live status (sandbox provider only so far) | 🚧 |
| Messaging | Send and receive messages over the REST API: priorities, bulk requests, `Idempotency-Key`, delivery status, conversations (sandbox provider only so far) | 🚧 |
| Messaging | Media messages: images, videos, audio, stickers and documents, stored on disk or in an S3 bucket, with type checks, optional ClamAV scan and short-lived links (sandbox provider only so far) | 🚧 |
| Messaging | Real-time events over SSE with replay after a reconnect | ✅ |
| Messaging | [Signed webhooks](docs/webhooks.md): retries, delivery history, secret rotation, SSRF protection | ✅ |
| Core | API rate limits per address, person, API key, workspace and WhatsApp session | ✅ |
| Messaging | [Alerts](docs/notifications.md) for disconnected sessions and disabled webhooks: dashboard inbox, email and Telegram | ✅ |
| Providers | Official WhatsApp Cloud API (Meta WhatsApp Business Platform) | 🗓 |
| Providers | WhatsApp Web multi-device (unofficial, isolated behind a feature flag) | 🗓 |
| CRM | Contacts, custom fields, tags, segments, import/export, consent & opt-out | 🗓 |
| Campaigns | Opt-in broadcast campaigns, templates, scheduled & recurring messages, auto-reply | 🗓 |
| Platform | Super Admin console: tenants, suspend and reactivate, quotas, users, audit log (sessions, campaigns and system health are planned) | 🚧 |
| Platform | Optional separate listener for the admin console and metrics (`RUSTWA_ADMIN_BIND`) | ✅ |
| Platform | Abuse monitoring, optional cloud/billing mode | 🗓 |

## Why RustWa

- **Consent-first, honest messaging.** No "anti-ban" promises, ever. RustWa does not build features meant to evade spam detection (number rotation, filter-dodging spintax, device-fingerprint spoofing). Campaigns are for contacts who opted in, and opt-outs are honoured.
- **Self-host your data.** Your contacts, conversations and session keys stay on infrastructure you control. One lightweight Rust binary plus PostgreSQL - no extra services required.
- **Multi-tenant for agencies.** Serve many clients from one installation with tenant isolation enforced both in the application and by PostgreSQL Row-Level Security.
- **API first.** The dashboard is just another API client; anything you can click you can automate.
- **Secure by default.** No default accounts, one-time setup token, localhost-only binding by default, encrypted credentials, tamper-evident audit log and a published [threat model](docs/security/threat-model/README.md).
- **Official and unofficial, clearly separated.** Use the official Cloud API for production; the unofficial Web provider is opt-in and comes with explicit risk warnings.

## Quickstart

### Development

Prerequisites: Rust 1.99+ (pinned via `rust-toolchain.toml`), PostgreSQL 16, Node.js + pnpm.

```bash
# 1. One-time local setup (databases, tools, .env)
./scripts/dev-setup.sh

# 2. Run the server (API + worker + embedded dashboard)
export DATABASE_URL=postgres://localhost/rustwa_dev
cargo run -p rustwa-server -- serve

# 3. (optional) Dashboard with hot reload
pnpm -C web install
pnpm -C web dev
```

Open **http://localhost:8080** (passkeys do not work on a bare IP address). On first start the instance is **locked** and a one-time **setup token** (valid for 1 hour) is printed to the server log - paste it into the dashboard to finish setup. The server binds to `127.0.0.1` by default.

### Docker Compose

See [`deploy/README.md`](deploy/README.md) for running RustWa with Docker Compose (and systemd).

### Quality gates

Run before every pull request (details in [CONTRIBUTING.md](CONTRIBUTING.md)):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
pnpm -C web lint && pnpm -C web typecheck && pnpm -C web test
```

## Architecture

RustWa is a **modular monolith**: a Cargo workspace of focused crates compiled into one `rustwa-server` binary that can run as API, worker, or both. PostgreSQL is the only required dependency - it stores data and also powers the job queue. Messaging providers plug in behind a capability-based abstraction, so unsupported features return a clear error instead of a fake success.

- [Architecture overview](docs/architecture/overview.md)
- [Data model](docs/architecture/data-model.md)
- [Webhooks: delivery rules and how to verify signatures](docs/webhooks.md)
- [Architecture Decision Records (ADRs)](docs/adr/README.md)
- [Threat model](docs/security/threat-model/README.md)

## Roadmap

| Phase | Scope | Status |
| --- | --- | --- |
| 0 | Research & architecture (ADRs, threat model, data model) | 🚧 |
| 1 | Core foundation (server, config, PostgreSQL + migrations, job queue, dashboard shell, i18n, Docker, CI) | ✅ |
| 2 | Identity & multi-tenancy (auth, passkeys, API keys, RBAC, RLS, audit log, encryption) | 🚧 |
| 3 | Provider abstraction + sandbox provider | ✅ |
| 4 | Sessions, messages, events & webhooks | 🚧 |
| 5 | Unofficial WhatsApp Web provider (isolated, feature-flagged) | 🗓 |
| 6 | Contacts, campaigns & history → **MVP** | 🗓 |
| 7 | Official WhatsApp Cloud API provider | 🗓 |
| 8 | Cloud / SaaS mode & billing | 🗓 |
| 9-10 | Ecosystem, production hardening, global readiness | 🗓 |

Follow progress and share ideas in [GitHub Discussions](https://github.com/ihfans/rustwa/discussions).

## ⚠️ Disclaimer - unofficial provider

RustWa is **not affiliated with, endorsed by, or sponsored by WhatsApp or Meta Platforms, Inc.** "WhatsApp" is a trademark of its respective owner; it is used here only to describe compatibility.

RustWa will support two kinds of connections:

- **Official** - Meta's WhatsApp Business Platform (Cloud API). Recommended for production and high-volume messaging.
- **Unofficial** (`web_unofficial`) - a WhatsApp Web multi-device adapter based on a reverse-engineered protocol. Using it may violate WhatsApp's Terms of Service and **your account or number may be blocked**. There is no guarantee of availability or compatibility. It is isolated behind a Cargo feature flag, requires explicit risk acknowledgement, and has global and per-tenant kill switches.

## Security

Please **do not** report vulnerabilities in public issues. Use GitHub **Private Vulnerability Reporting** ("Report a vulnerability" on the [Security tab](https://github.com/ihfans/rustwa/security)) - see [SECURITY.md](SECURITY.md) for the full policy.

## Contributing

<img src="docs/assets/mascot.webp" alt="RustWa mascot" width="180" align="right" />

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) (Conventional Commits, DCO sign-off, quality gates) and the [Code of Conduct](CODE_OF_CONDUCT.md).

- Questions and ideas: [GitHub Discussions](https://github.com/ihfans/rustwa/discussions)
- Bugs and feature requests: [open an issue](https://github.com/ihfans/rustwa/issues/new/choose) using the issue templates
- Changes: see [CHANGELOG.md](CHANGELOG.md)

<br clear="right" />

## License

Source-available under the **SumberDev Attribution License (draft)** - free to use, including commercially, as long as the `by:sumberdev` badge stays visible. See [LICENSE](LICENSE). The license text is a draft and may change before the first release.

Third-party notices: [NOTICE](NOTICE).

---

## 🇮🇩 Bahasa Indonesia

**RustWa** adalah **gateway WhatsApp** dan server **API WhatsApp** yang bisa di-**self-host**, dibuat dengan Rust oleh [SumberDev](https://sumberdev.com). Cocok untuk **UMKM**, **agency**, dan **developer** yang butuh:

- **Kirim pesan massal / blast WhatsApp** - hanya ke kontak yang sudah memberi izin (opt-in), dengan dukungan berhenti berlangganan (opt-out).
- **Kontak pelanggan (CRM ringan)** - field kustom, tag, segmen, impor/ekspor.
- **Auto-reply** dan **jadwal pesan** (sekali atau berulang).
- **REST API & webhook** untuk integrasi dengan aplikasi Anda.
- **Multi-tenant** - satu instalasi untuk banyak klien, data tiap klien terisolasi.
- **Self-host** - data tetap di server Anda sendiri.

**Status:** pre-alpha, belum layak produksi. Fondasi inti (server, health check, antrian job, dashboard awal, bahasa Inggris & Indonesia, Docker, CI) serta akun, passkey, autentikator (TOTP), undangan email, reset kata sandi, API key, peran, isolasi tenant, dan audit log sudah ada. Sesi WhatsApp (termasuk halaman dashboard dengan QR dan status langsung) serta kirim dan terima pesan sudah tersedia, tetapi baru dengan provider sandbox (simulasi, tidak mengirim ke WhatsApp). Pesan media (gambar, video, audio, stiker, dokumen) dan [peringatan sesi terputus](docs/notifications.md) lewat email atau Telegram sudah tersedia. Event real-time (SSE), [webhook bertanda tangan](docs/webhooks.md), dan batas laju API juga sudah ada; fitur lain masih direncanakan.

**Mulai cepat:** `./scripts/dev-setup.sh`, lalu `cargo run -p rustwa-server -- serve`, (opsional) `pnpm -C web dev`, buka http://localhost:8080 dan masukkan token setup yang tercetak di log server. Untuk Docker Compose lihat [`deploy/README.md`](deploy/README.md).

**Penting:** RustWa tidak berafiliasi dengan dan tidak didukung oleh WhatsApp/Meta. Provider WhatsApp Web bersifat **tidak resmi** dan berisiko **akun/nomor diblokir**; untuk produksi dan volume besar gunakan Cloud API resmi. RustWa **tidak** menjual fitur "anti-banned".

**Lisensi:** *source-available* dengan SumberDev Attribution License (draf) - gratis dipakai, termasuk untuk komersial, asalkan badge `by:sumberdev` tetap tampil. Lihat [LICENSE](LICENSE).

**Keamanan:** laporkan celah keamanan secara privat sesuai [SECURITY.md](SECURITY.md) - jangan lewat issue publik. Diskusi & pertanyaan: [GitHub Discussions](https://github.com/ihfans/rustwa/discussions).

<sub>by:sumberdev - <a href="https://sumberdev.com/?ref=rustwa&amp;utm_source=badge" rel="noopener">sumberdev.com</a></sub>
