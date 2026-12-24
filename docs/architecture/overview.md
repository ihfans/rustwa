# Arsitektur RustWa - Ringkasan

> Draf v0.1 (2026-12-22). Keputusan detail ada di [ADR](../adr/README.md). Model data: [data-model.md](data-model.md). Keamanan: [threat model](../security/threat-model/README.md).

## Prinsip

- **Modular monolith** - satu binary `rustwa-server`, crate terpisah per modul (ADR-0001).
- **API first** - dashboard & panel admin hanyalah klien API.
- **PostgreSQL sebagai satu-satunya state** - data, antrian job, lease sesi, event store (ADR-0002, ADR-0006).
- **Multi-tenant by design** - scoping aplikasi + RLS (ADR-0003).
- **Provider bisa diganti** - trait + capability model; unofficial terisolasi (ADR-0005).

## Diagram tingkat tinggi

```mermaid
flowchart TB
  CL["Klien: Dashboard · Panel Super Admin · SDK · MCP · CLI"]
  RP["Reverse proxy (TLS)"]
  subgraph BIN["rustwa-server (satu binary)"]
    API["API layer (Axum)<br/>request-id · rate limit · auth · CSP/HSTS"]
    TC["Tenant context + otorisasi (permission per handler)"]
    subgraph SVC["Application services"]
      SM["Session manager"]
      MS["Messaging"]
      CT["Contacts (CRM)"]
      CP["Campaigns & jadwal"]
      AU["Automation (auto-reply)"]
      AD["Admin console"]
      BL["Billing* (opsional)"]
    end
    JQ["Durable job queue + scheduler (PostgreSQL)"]
    subgraph PRV["Provider adapter layer"]
      PC["Cloud API resmi"]
      PW["Web unofficial<br/>(feature flag · kill switch)"]
      PS["Sandbox"]
    end
    EV["Event processing"]
    WH["Webhook dispatcher"]
    RT["SSE / WebSocket"]
    NT["Notifikasi"]
    WEB["Dashboard tertanam (rust-embed, web/dist)"]
  end
  PG[("PostgreSQL 16 + RLS")]
  OBJ[("Object storage (media)")]
  KMS[["KEK: file / KMS"]]
  META[("Meta Cloud API")]
  WAW[("WhatsApp Web")]
  EXT["Aplikasi eksternal (n8n, Chatwoot, ERP)"]

  CL --> RP --> API --> TC --> SVC
  SVC --> JQ --> PRV
  PC <--> META
  PW <--> WAW
  PRV --> EV
  EV --> WH --> EXT
  EV --> RT --> CL
  EV --> NT
  API --> WEB
  SVC --- PG
  JQ --- PG
  EV --- PG
  SVC --- OBJ
  PRV -. unwrap DEK .- KMS
```

## Mode proses

| Mode | Perintah | Menjalankan | Tidak menjalankan | Kapan dipakai |
| --- | --- | --- | --- | --- |
| `all` (default) | `rustwa-server serve` / `--mode all` | HTTP API, dashboard, SSE/WS, worker job, scheduler, session manager (pemegang lease) | - | Self-host satu server, development |
| `api` | `rustwa-server serve --mode api` | HTTP API, dashboard, SSE/WS, enqueue job | Worker, scheduler, koneksi provider | Scale-out lapisan API di belakang load balancer |
| `worker` | `rustwa-server serve --mode worker` | Worker job, scheduler, session manager, webhook dispatcher, health/metrics | API publik & dashboard | Scale-out pemrosesan & koneksi WhatsApp |

Mode juga bisa diatur lewat konfigurasi `RUSTWA_MODE=all|api|worker` (`rustwa-config`).

Semua instance berbagi PostgreSQL. Koordinasi:

- **Antrian job**: `FOR UPDATE SKIP LOCKED` + lease/visibility timeout (ADR-0002).
- **Lease sesi**: `sessions.lease_owner` + `lease_expires_at`; satu sesi WhatsApp = satu worker pemilik; lease diperpanjang berkala dan diambil alih bila pemilik mati. Lihat "Siklus sesi WhatsApp".
- **Event real-time antar instance**: event dipersist di tabel `events`; `LISTEN/NOTIFY` membangunkan instance `api` yang melayani SSE (cursor `Last-Event-ID`).
- **Graceful shutdown** (SIGTERM/SIGINT): berhenti menerima request/job baru, selesaikan yang berjalan dalam batas waktu, lepaskan lease.

## Siklus sesi WhatsApp

API tidak pernah membuka koneksi. Ia hanya mencatat perintah di baris `sessions` (`desired_state` dan `generation` yang selalu naik) lalu mengirim `NOTIFY rustwa_sessions`. Supervisor di setiap proses worker (`rustwa-session`) yang menjalankannya:

1. **Ambil lease** untuk sesi yang `running` dan sudah waktunya, atau yang ditinggal worker mati. `lease_epoch` naik setiap kali pemilik berganti.
2. **Satu task per sesi, satu percobaan per task.** Task membuka koneksi, menyimpan apa yang dilaporkan provider, dan memperpanjang lease (30 detik, tiap 10 detik). Panic hanya mengakhiri percobaan itu.
3. **Fencing**: setiap tulisan mengunci baris sesi dan mencocokkan pemilik + epoch. Worker yang gagal memperpanjang lease menutup koneksinya sebelum lease habis.
4. **Akhir percobaan** dicatat bersama pelepasan lease: `DISCONNECTED` dengan `next_retry_at` (backoff 2 detik sampai 10 menit, 30 kali berturut-turut, lalu `FAILED`), atau berhenti bila butuh tindakan orang (`AUTHENTICATION_REQUIRED`, `BANNED_OR_LOGGED_OUT`). Perintah API yang lebih baru (`generation` berbeda) selalu menang atas hasil lama.

Kill switch provider dan penangguhan tenant menutup koneksi paling lambat pada perpanjangan lease berikutnya dan tidak dihitung sebagai kegagalan. Setiap perubahan status divalidasi state machine dan menulis satu baris `events` dalam transaksi yang sama. QR dan pairing code lewat database dalam bentuk terenkripsi (DEK tenant), berlaku hitungan detik, dan dihapus begitu pairing selesai.

## Alur pesan keluar (API → provider → status)

```mermaid
sequenceDiagram
  autonumber
  participant C as Klien (API key)
  participant A as API (mode api/all)
  participant DB as PostgreSQL
  participant W as Worker (pemegang lease sesi)
  participant P as Provider (Cloud/Web)
  participant E as Event/Webhook

  C->>A: POST /v1/sessions/{id}/messages (Idempotency-Key)
  A->>A: auth → tenant context → permission message.send → validasi → cek capability
  A->>DB: BEGIN; SET LOCAL app.tenant_id; INSERT messages(status=QUEUED) + INSERT jobs; COMMIT
  A-->>C: 202 {success:true, data:{id:"msg_…", status:"QUEUED"}}
  Note over A,C: Request diterima ≠ pesan terkirim
  W->>DB: dequeue job (SKIP LOCKED, prioritas, fair share)
  W->>W: pastikan lease sesi; unwrap kredensial (DEK) di memori
  W->>P: kirim pesan
  alt diterima provider
    P-->>W: external_message_id
    W->>DB: status=SUBMITTED/ACCEPTED, INSERT message_attempts, INSERT events(message.sent)
  else timeout / hasil tak pasti
    W->>DB: status=UNKNOWN (rekonsiliasi, tanpa retry buta)
  else gagal sementara
    W->>DB: jadwalkan retry (backoff) atau dead-letter
  end
  P-->>W: receipt delivered/read (async)
  W->>DB: update status + INSERT events(message.delivered/read)
  DB-->>E: NOTIFY → SSE ke klien, enqueue webhook_deliveries
  E->>E: kirim webhook (HMAC-SHA256, SSRF guard, retry 8×)
```

Siklus status pesan: `REQUEST_RECEIVED → VALIDATED → QUEUED → PROCESSING → SUBMITTED_TO_PROVIDER → ACCEPTED → SENT → DELIVERED → READ`, atau `FAILED` (dengan `error_code`), plus `UNKNOWN` untuk rekonsiliasi.

## Alur pesan masuk

```mermaid
sequenceDiagram
  autonumber
  participant P as Provider (Web: koneksi worker / Cloud: webhook Meta)
  participant W as Worker / API webhook masuk
  participant DB as PostgreSQL
  participant X as Konsumen (SSE, webhook, auto-reply)

  P->>W: pesan masuk
  Note over W: Cloud: verifikasi X-Hub-Signature-256 (constant-time) · Web: dari sesi ber-lease
  W->>DB: dedupe (external_message_id) · cocokkan contact_identities · upsert conversation
  W->>DB: INSERT messages(direction=inbound) + events(message.received) [satu transaksi]
  DB-->>X: NOTIFY → SSE · webhook_deliveries · job auto-reply (input tak tepercaya)
```

## Alur kampanye (ringkas)

1. Draft → (opsional) persetujuan `campaign.approve` → `scheduled`.
2. Scheduler membuat job `campaign.start` pada `scheduled_at` (zona waktu penerima bila dipilih).
3. Job membangun `campaign_recipients` dari segmen (skip: opt-out, blocklist, consent tidak valid, duplikat).
4. Job pengiriman per batch di antrian prioritas rendah dengan throttling, jam tenang, fair share antar tenant.
5. Auto-pause bila tingkat gagal/laporan abuse melewati ambang; event `campaign.auto_paused`.
6. Laporan dari `campaign_stats`; aksi pakai ulang (duplikat, kirim ulang ke gagal/belum baca/belum balas) membuat kampanye baru dengan `source_campaign_id`.

## Peta crate (target)

| Lapisan | Crate |
| --- | --- |
| Dasar | `rustwa-core` (tipe, error, ID), `rustwa-domain`, `rustwa-config`, `rustwa-i18n`, `rustwa-observability` |
| Data & keamanan | `rustwa-storage` (repository, migrasi, transaksi + `SET LOCAL`), `rustwa-crypto` (envelope encryption), `rustwa-auth`, `rustwa-tenancy` |
| Provider | `rustwa-provider` (trait, capability, registry, sandbox, test kontrak), `rustwa-provider-cloud`, `rustwa-provider-web` (feature flag) |
| Layanan | `rustwa-session`, `rustwa-messaging`, `rustwa-contacts`, `rustwa-campaigns`, `rustwa-scheduler`, `rustwa-automation`, `rustwa-events`, `rustwa-webhooks`, `rustwa-notifications`, `rustwa-jobs`, `rustwa-admin`, `rustwa-licensing`, `rustwa-billing` |
| HTTP | `rustwa-api` (route, middleware, OpenAPI utoipa) |
| Binary | `apps/rustwa-server`, `apps/rustwa-cli`, `apps/rustwa-mcp` |

Status Fase 1 (2026-12-22): ada `rustwa-core`, `rustwa-config`, `rustwa-observability`, `rustwa-storage`, `rustwa-jobs`, `rustwa-api`, `rustwa-i18n`, `apps/rustwa-server`.

## Jalur skalabilitas

1. Satu instance `all` + PostgreSQL (self-host kecil).
2. Pisah `api` × N dan `worker` × M, PostgreSQL dengan replica baca (`rustwa_readonly`).
3. Partisi tabel volume tinggi (`messages`, `events`, `campaign_recipients`) bila data menuntut.
4. Redis/event bus opsional - bukan kebutuhan v1.
