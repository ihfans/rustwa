# Model Data Awal (ERD) - RustWa

> Draf v0.1 (2026-12-22). Ini **model konseptual**: tipe & kolom final ditetapkan di migrasi `migrations/` per fase. Tabel Fase 1 sudah ada di migrasi `20261222000001..3`, tabel identitas Fase 2 di `20261224000001..11` dan `20261224000020` (faktor kedua), tabel provider & sesi Fase 3 di `20261224000060`.

## Aturan umum (ADR-0003/0004/0006/0007)

- PostgreSQL 16 saja (ADR-0006). PK `uuid` berisi **UUIDv7** dibuat aplikasi; prefiks tampilan hanya di API (ADR-0007).
- Semua waktu `timestamptz` (UTC). Nomor telepon E.164.
- **🔒 RLS** = tabel milik tenant; wajib `ENABLE` + `FORCE ROW LEVEL SECURITY` + policy `tenant_id = current_setting('app.tenant_id', true)::uuid`.
  - **🔒\*** = `tenant_id` nullable (record platform). Policy: baris tenant terlihat hanya untuk tenant itu; baris `NULL` hanya lewat jalur platform yang diaudit.
- Indeks komposit **diawali `tenant_id`**; unique constraint menyertakan `tenant_id`.
- **🔐** = kolom terenkripsi envelope (DEK tenant/platform) dengan `key_id` + versi + algoritma (ADR-0004). **#** = disimpan sebagai hash (tidak bisa dibalik).
- jsonb selalu dibatasi ukurannya (CHECK `octet_length`). Soft-delete (`deleted_at`) untuk entitas penting; purge terjadwal tercatat di audit.
- Role `rustwa_app`: DML saja, tanpa `BYPASSRLS`; `audit_logs` hanya `INSERT`.

---

## Fase 1 - Fondasi (sudah dimigrasi)

| Tabel | Milik tenant | Kolom kunci | Catatan |
| --- | --- | --- | --- |
| `jobs` | 🔒\* (nullable) | `queue`, `kind`, `priority` 0-9, `status` (pending/running/succeeded/dead/cancelled), `run_at`, `lease_owner`, `lease_expires_at`, `dedup_key` | Antrian durable (ADR-0002). RLS: dengan konteks tenant hanya baris tenant itu yang terlihat; tanpa konteks semua baris terlihat karena worker bersifat lintas tenant. Payload hanya referensi ID, tanpa secret. |
| `instance_setup` | - (singleton platform) | `status`, `token_hash` #, `token_expires_at`, `setup_session_hash` # | Token setup sekali pakai. |
| `audit_logs` | 🔒\* (nullable) | `actor_type`, `actor_id`, `action`, `resource_*`, `ip`, `prev_hash`, `entry_hash` | Append-only (trigger + GRANT INSERT). Hash chain diaktifkan Fase 2. |

```mermaid
erDiagram
  JOBS {
    uuid id PK
    uuid tenant_id "nullable"
    text queue
    text kind
    smallint priority
    jsonb payload
    text status
    int attempts
    timestamptz run_at
    text lease_owner
    timestamptz lease_expires_at
    text dedup_key
  }
  INSTANCE_SETUP {
    smallint id PK "selalu 1"
    text status
    bytea token_hash "hash"
    timestamptz token_expires_at
  }
  AUDIT_LOGS {
    uuid id PK
    uuid tenant_id "nullable"
    text actor_type
    text actor_id
    text action
    text resource_type
    text resource_id
    inet ip
    bytea prev_hash
    bytea entry_hash
    timestamptz created_at
  }
```

---

## Fase 2 - Identitas, multi-tenancy, kripto, audit

| Tabel | Milik tenant | Kolom kunci / kolom sensitif | Indeks/constraint utama |
| --- | --- | --- | --- |
| `resellers` | - (platform; RLS: hanya jalur platform) | `name`, `status` (branding & lisensi menyusul) | - |
| `tenants` | - (akar tenant; RLS: tenant dan anggotanya hanya membaca, menulis hanya jalur platform) | `reseller_id` FK, `plan_id` FK, `slug`, `status` (active/suspended), `country`, `default_timezone`, `default_locale`, `quota_overrides` (jsonb, menang atas paket) | unique `slug` |
| `plans` | - (platform; semua boleh membaca) | `code`, `quotas` (jsonb: nama kuota ke bilangan bulat, kosong/null = tanpa batas), `is_default` | unique `code`; satu paket default |
| `users` | - (global; RLS: diri sendiri, sesama anggota tenant (baca), tenant yang punya API key buatan orang itu (baca), platform) | `email` (huruf kecil), `password_hash` # (Argon2id), `status`, `locale`, `timezone`, `last_login_at` | unique `email` |
| `user_sessions` | - (milik user; `tenant_id` = tenant aktif, nullable) | `user_id`, `access_hash` #, `refresh_hash` #, `csrf_hash` #, `step_up_expires_at`, `mfa_method` (passkey/totp/recovery_code, null = password saja), `device`, `ip`, `expires_at`, `absolute_expires_at`, `revoked_at`, `revoked_reason` | (`user_id`, `revoked_at`) |
| `user_session_rotated_tokens` | - (platform) | `token_hash` #, `session_id`, `successor_hash` #, `rotated_at` | PK `token_hash` - deteksi pemakaian ulang refresh token |
| `login_throttles` | - (tanpa RLS; hanya hash) | `scope` (`login_client` = akun + jaringan, `login_account`, `login_ip`, `step_up`, `setup_ip`, `mfa`, `reset_ip`, `reset_account`, `invite`), `key_hash` #, `failures`, `window_started_at`, `locked_until` | PK (`scope`, `key_hash`) |
| `passkeys` | - (per user; RLS: diri sendiri, platform) | `credential_id`, `credential` (jsonb: kunci publik, penghitung, flag; tanpa rahasia), `name`, `last_used_at` | unique `credential_id` |
| `user_totp` | - (per user; RLS: diri sendiri, platform) | `secret_encrypted` 🔐, `confirmed_at` (null = belum aktif), `last_used_step` (kode berlaku satu kali) | PK `user_id` |
| `user_recovery_codes` | - (per user; RLS: diri sendiri, platform) | `code_hash` # (80 bit acak), `used_at` | PK (`user_id`, `code_hash`) |
| `auth_challenges` | - (per user; RLS: diri sendiri, platform) | `purpose` (login/step_up/passkey_registration), `token_hash` #, `session_id`, `state`, `expires_at` (10 menit, sekali pakai) | unique `token_hash`; unique (`session_id`, `purpose`) |
| `tenant_memberships` | 🔒 | `tenant_id`, `user_id`, `role` | unique (`tenant_id`, `user_id`) |
| `tenant_invitations` | 🔒 (jalur platform hanya untuk membuka tautan dan mengirim email) | `email` (huruf kecil), `role`, `locale`, `invited_by`, `token_hash` # (null sampai email dikirim), `expires_at` (7 hari), `accepted_at`, `revoked_at` | unique `token_hash`; unique parsial (`tenant_id`, `email`) selama masih terbuka |
| `password_resets` | - (per user; RLS: diri sendiri, platform) | `user_id` (null bila alamat tidak dikenal, agar jejaknya sama), `token_hash` #, `expires_at` (1 jam, sekali pakai) | unique `token_hash` |
| `platform_memberships` | - (platform) | `user_id`, `role` | unique (`user_id`, `role`) |
| `api_keys` | 🔒 | `key_hash` #, `key_prefix`, `permissions`, `allowed_ips`, `created_by` (key milik tenant dan tetap aktif setelah pembuatnya keluar), `expires_at`, `revoked_at` | unique `key_hash`; (`tenant_id`, `revoked_at`); (`tenant_id`, `created_by`) |
| `encryption_keys` | 🔒\* (scope platform/tenant) | `purpose`, `kms_provider`, `kms_key_ref`, `wrapped_dek` 🔐 (dibungkus KEK), `version`, `algorithm`, `status` | (`tenant_id`, `purpose`, `status`) |
| `security_settings` | 🔒 (PK = `tenant_id`) | `ip_allowlist`, `idle_timeout_minutes`, `max_session_hours`, `require_2fa` (SSO wajib & ambang ekspor menyusul bersama fiturnya) | - |
| `audit_checkpoints` | - (platform) | `partition`, `last_entry_id`, `chain_hash`, `signature` | - |
| `approvals` | 🔒\* | `action`, `payload`, `requested_by`, `approved_by`, `status`, `expires_at` | (`tenant_id`, `status`) - 4-eyes |
| `access_grants` | - (platform) | `user_id`, `role`, `reason`, `granted_by`, `expires_at`, `revoked_at` | JIT & break-glass |
| `impersonation_sessions` | 🔒 (terlihat oleh tenant) | `admin_user_id`, `tenant_id`, `reason`, `started_at`, `ended_at` | (`tenant_id`, `started_at`) |

```mermaid
erDiagram
  RESELLERS ||--o{ TENANTS : membawahi
  TENANTS ||--o{ TENANT_MEMBERSHIPS : punya
  USERS ||--o{ TENANT_MEMBERSHIPS : anggota
  USERS ||--o{ PLATFORM_MEMBERSHIPS : peran_platform
  USERS ||--o{ USER_SESSIONS : login
  USERS ||--o{ PASSKEYS : punya
  USERS ||--o| USER_TOTP : punya
  USERS ||--o{ USER_RECOVERY_CODES : punya
  USERS ||--o{ AUTH_CHALLENGES : menunggu
  USERS ||--o{ PASSWORD_RESETS : meminta
  TENANTS ||--o{ TENANT_INVITATIONS : mengundang
  USERS ||--o{ ACCESS_GRANTS : elevasi_JIT
  TENANTS ||--o{ API_KEYS : punya
  TENANTS ||--o{ ENCRYPTION_KEYS : DEK
  TENANTS ||--|| SECURITY_SETTINGS : kebijakan
  TENANTS ||--o{ APPROVALS : "4-eyes"
  TENANTS ||--o{ IMPERSONATION_SESSIONS : diimpersonasi
  USERS ||--o{ IMPERSONATION_SESSIONS : admin
  TENANTS ||--o{ AUDIT_LOGS : jejak

  TENANTS {
    uuid id PK
    uuid reseller_id FK
    text slug UK
    text status
    text default_timezone
    text default_locale
    text data_region
  }
  USERS {
    uuid id PK
    text email UK
    text password_hash "hash"
    text status
  }
  TENANT_MEMBERSHIPS {
    uuid id PK
    uuid tenant_id FK
    uuid user_id FK
    text role
  }
  API_KEYS {
    uuid id PK
    uuid tenant_id FK
    bytea key_hash "hash"
    text key_prefix
    jsonb permissions
    timestamptz expires_at
    timestamptz revoked_at
  }
  ENCRYPTION_KEYS {
    uuid id PK
    uuid tenant_id FK "nullable"
    text purpose
    text kms_provider
    bytea wrapped_dek "wrapped by KEK"
    int version
    text algorithm
    text status
  }
```

---

## Fase 3 - Provider & sesi

| Tabel | Milik tenant | Kolom kunci / sensitif | Indeks/constraint |
| --- | --- | --- | --- |
| `provider_accounts` | 🔒 | `provider_type` (`cloud_official`/`web_unofficial`/`sandbox`), `external_account_id`, `encrypted_credentials` 🔐, `credentials_key_id`, `status` (`active`/`credentials_invalid`/`disabled`), `metadata` (tanpa rahasia), `deleted_at` | (`tenant_id`, `provider_type`, `id`); unique (`tenant_id`, `id`, `provider_type`); unique parsial (`tenant_id`, `provider_type`, `external_account_id`) |
| `sessions` | 🔒 | `provider_account_id`, `provider_type`, `name`, `phone_number`, `status` (13 status, huruf besar), `encrypted_session_reference` 🔐, `session_reference_key_id`, `lease_owner`, `lease_expires_at`, `lease_epoch` (fencing), `desired_state` + `generation` + `logout_requested` (perintah API), `pairing_method`, `pairing_phone`, `encrypted_pairing` 🔐 (QR/kode, hitungan detik), `last_error_code`, `last_error_reason`, `retry_count`, `next_retry_at`, `last_connected_at`, `last_disconnected_at`, `deleted_at` | (`tenant_id`, `status`); (`tenant_id`, `provider_account_id`); FK (`tenant_id`, `provider_account_id`, `provider_type`); unique (`tenant_id`, `id`) |
| `feature_flags` | - (scope global/plan/tenant) | `key`, `scope`, `scope_id`, `value` | PK (`key`, `scope`, `scope_id`) - termasuk **kill switch** provider unofficial. Belum dimigrasi |

Catatan Fase 3:

- FK komposit menjamin sesi hanya menunjuk akun tenant yang sama dengan provider yang sama, dan kolom `*_key_id` hanya menunjuk DEK tenant yang sama (`encryption_keys` mendapat unique (`tenant_id`, `id`)).
- Ciphertext memuat versi format, algoritma, dan `key_id`; kolom `*_key_id` mengulang `key_id` supaya baris mudah dicari saat rotasi DEK. Versi DEK ada di `encryption_keys.version`.
- Penghapusan bersifat soft-delete, tetapi rahasianya langsung dikosongkan (dipaksa CHECK). Akun yang masih dipakai sesi dan sesi dengan lease aktif tidak bisa dihapus.
- `sessions_claim_idx` melayani pencarian lintas tenant oleh supervisor: sesi yang harus dibuka dan lease yang ditinggalkan.

## Fase 4 - Pesan, event, webhook, pemakaian

| Tabel | Milik tenant | Kolom kunci / sensitif | Indeks/constraint |
| --- | --- | --- | --- |
| `conversations` (sudah dimigrasi) | 🔒 | `session_id`, `kind` (`person`/`group`), `address` (nomor E.164 atau ID grup), `display_name` (tak tepercaya), `last_message_id`, `last_message_at`. Rencana: `contact_id`, `status`, `assigned_user_id` | unique (`tenant_id`, `session_id`, `kind`, `address`); (`tenant_id`, `last_message_id`) |
| `messages` (sudah dimigrasi, sekaligus antrian kirim) | 🔒 | `session_id`, `conversation_id`, `direction`, `message_type`, `payload` (saat ini **tidak** terenkripsi per kolom), `sender`, `sender_name`, `reply_to_message_id`, `external_message_id`, `status`, `error_code`, `error_reason`, `priority`, `attempt_count`, `retry_count`, `next_attempt_at`, `ttl_seconds`, `expires_at`, `sent_at`, `delivered_at`, `read_at`, `media_id`. Rencana: `contact_id`, `campaign_id`, enkripsi `payload` opsional per tenant, retensi | unique (`tenant_id`, `conversation_id`, `sender`, `external_message_id`) untuk pesan masuk; (`tenant_id`, `session_id`, `external_message_id`); (`tenant_id`, `id`), juga per sesi dan per percakapan; antrian (`tenant_id`, `session_id`, `priority`, `id`) parsial. Partisi bulanan bila volume menuntut. |
| `message_attempts` (sudah dimigrasi) | 🔒 | `message_id`, `attempt_number`, `status`, `error_code`, `error_reason`, `provider_code` (angka, tanpa teks bebas), `started_at`, `finished_at` | unique (`tenant_id`, `message_id`, `attempt_number`) |
| `idempotency_keys` (sudah dimigrasi) | 🔒 | `key`, `request_hash` (#), `response` (jawaban pertama, memuat isi pesan yang dikirim), `expires_at` (24 jam, lalu dihapus) | unique (`tenant_id`, `key`) |
| `events` (sudah dimigrasi) | 🔒 | `seq` (urutan sisip), `session_id`, `event_type`, `event_version`, `payload` (tanpa secret), `occurred_at` | unique (`tenant_id`, `seq`); (`tenant_id`, `session_id`, `seq`). Urutan pasti hanya di dalam satu sesi; antar sesi `seq` kecil bisa baru terlihat belakangan, penting untuk cursor SSE. `dispatched_at` NULL = belum disebar ke webhook. Retensi 7 hari |
| `event_retention_marks` (sudah dimigrasi) | 🔒 | nomor event tertinggi yang sudah dihapus, per sesi atau tenant | supaya konsumen dengan posisi lama menerima `stream.gap` |
| `webhooks` | 🔒 | `url`, `encrypted_secret` 🔐, `subscribed_events`, `enabled`, `failure_streak` | (`tenant_id`, `enabled`) |
| `webhook_deliveries` | 🔒 | `webhook_id`, `event_id`, `status`, `attempt_count`, `response_code`, `latency_ms`, `next_attempt_at` | (`tenant_id`, `webhook_id`, `created_at`); (`next_attempt_at`) |
| `media_files` (sudah dimigrasi) | 🔒 | `origin` (`upload`/`inbound`), `kind`, `mime_type`, `size_bytes`, `width`, `height`, `file_name` (tak tepercaya), `sha256`, `status` (`PENDING`/`READY`/`DELETING`/`DELETED`), `kept_at`. Isinya di disk atau bucket, bukan di database. Baris dibuat sebelum objek, jadi tidak pernah ada objek tanpa baris. FK `tenants` tanpa cascade supaya objek ikut dibersihkan dulu | (`tenant_id`, `id`); dirujuk `messages.media_id` (FK komposit) |
| `usage_records` | 🔒 | `metric`, `quantity`, `period_start`, `period_end` | (`tenant_id`, `metric`, `period_start`) |
| `notification_channels` (sudah dimigrasi) | 🔒 | `channel_type` (`email`/`telegram`), `events`, `enabled`, `address` (email, tidak terenkripsi), `encrypted_config` 🔐 (token bot dan chat), `destination` (disamarkan), `last_error` | (`tenant_id`, `id`) |
| `notifications` (sudah dimigrasi) | 🔒 | `event_type`, `session_id`, `webhook_id` (tanpa FK), `subject`, `reason` | (`tenant_id`, `id`). Retensi 90 hari |
| `notification_reads` (sudah dimigrasi) | 🔒 | `user_id`, `read_up_to` | PK (`tenant_id`, `user_id`) |
| `session_incidents` (sudah dimigrasi) | 🔒 | `down_since`, `up_since`, `alerted` | PK `session_id`; hanya ditulis monitor sesi |

```mermaid
erDiagram
  TENANTS ||--o{ PROVIDER_ACCOUNTS : punya
  PROVIDER_ACCOUNTS ||--o{ SESSIONS : melayani
  SESSIONS ||--o{ CONVERSATIONS : punya
  SESSIONS ||--o{ MESSAGES : kirim_terima
  CONVERSATIONS ||--o{ MESSAGES : berisi
  MESSAGES ||--o{ MESSAGE_ATTEMPTS : percobaan
  SESSIONS ||--o{ EVENTS : menghasilkan
  TENANTS ||--o{ WEBHOOKS : konfigurasi
  WEBHOOKS ||--o{ WEBHOOK_DELIVERIES : pengiriman
  EVENTS ||--o{ WEBHOOK_DELIVERIES : dikirim
  TENANTS ||--o{ USAGE_RECORDS : pemakaian

  SESSIONS {
    uuid id PK
    uuid tenant_id FK
    uuid provider_account_id FK
    text provider_type
    text status
    bytea encrypted_session_reference "enc"
    text lease_owner
    timestamptz lease_expires_at
  }
  MESSAGES {
    uuid id PK
    uuid tenant_id FK
    uuid session_id FK
    uuid conversation_id FK
    text direction
    text message_type
    jsonb payload
    text status
    smallint priority
    timestamptz expires_at
    text external_message_id
  }
  EVENTS {
    uuid id PK
    uuid tenant_id FK
    uuid session_id FK
    text event_type
    int event_version
    jsonb payload
    timestamptz occurred_at
  }
  WEBHOOKS {
    uuid id PK
    uuid tenant_id FK
    text url
    bytea encrypted_secret "enc"
    bool enabled
    int failure_streak
  }
```

## Fase 5 - Provider web unofficial

Belum ada tabel khusus untuk ini, tetapi `whatsapp-rust` membutuhkan penerapan trait `Backend` (ADR-0008). **Usulan** (belum final, diputuskan saat audit Fase 5):

| Tabel (usulan) | Milik tenant | Catatan |
| --- | --- | --- |
| `provider_web_store` | 🔒 | (`tenant_id`, `session_id`, `namespace`, `key`) → `value` 🔐 (kunci Signal, prekey, app-state, device). Dienkripsi DEK tenant dengan AAD = tenant+session+namespace+key. Hanya diakses worker pemegang lease. Tidak pernah diekspor. |

## Fase 6 - Kontak, kampanye, template, jadwal, otomasi (MVP)

| Tabel | Milik tenant | Kolom kunci / sensitif | Indeks/constraint |
| --- | --- | --- | --- |
| `contacts` | 🔒 | `phone_e164` (nullable), `wa_id`, `name`, `email`, `consent_status`, `status`, `custom_fields` (jsonb tervalidasi), `deleted_at` | **unique parsial (`tenant_id`, `phone_e164`) WHERE `phone_e164` IS NOT NULL AND `deleted_at` IS NULL**; (`tenant_id`, `updated_at`) |
| `contact_identities` | 🔒 | `contact_id`, `type` (phone_e164/wa_id/bsuid/username/email/external), `value`, `provider`, `verified_at` | **unique (`tenant_id`, `type`, `value`)** - pencocokan pesan masuk & dedupe impor |
| `contact_field_definitions` | 🔒 | `key`, `label`, `type`, `options`, `required` | unique (`tenant_id`, `key`) |
| `tags` | 🔒 | `name`, `color` | unique (`tenant_id`, lower(`name`)) |
| `contact_tags` | 🔒 | `contact_id`, `tag_id` | PK (`tenant_id`, `contact_id`, `tag_id`) |
| `segments` | 🔒 | `type` (dynamic/static), `filter_definition`, `cached_count` | - |
| `segment_members` | 🔒 | `segment_id`, `contact_id` (segmen statis) | PK (`tenant_id`, `segment_id`, `contact_id`) |
| `consent_records` | 🔒 | `contact_id`, `status`, `source`, `evidence`, `actor_id` | append-only; (`tenant_id`, `contact_id`, `created_at`) |
| `blocklist_entries` | 🔒\* (NULL = platform) | `phone_e164`, `reason` | (`tenant_id`, `phone_e164`) |
| `contact_imports` | 🔒 | `file_ref`, `mapping`, `consent_basis`, `status`, counter, `report_ref` | (`tenant_id`, `created_at`) |
| `message_templates` | 🔒 | `name`, `category`, `language`, `body`, `variables`, `provider_template_ref`, `provider_status`, `version` | unique (`tenant_id`, `name`, `language`) |
| `message_template_versions` | 🔒 ⚠️ | `template_id`, `version`, `snapshot` | Desain awal tidak mencantumkan `tenant_id` - **rekomendasi: tambahkan `tenant_id`** agar RLS langsung |
| `campaigns` | 🔒 | `session_id`, `template_id`, `message_snapshot`, `audience_definition`, `status`, `throttle_config`, `quiet_hours`, `approval_status`, `source_campaign_id`, `schedule_id`, `risk_score`, `estimated_cost` | (`tenant_id`, `status`, `created_at`) |
| `campaign_recipients` | 🔒 | `campaign_id`, `contact_id`, `phone_e164`, `rendered_variables`, `status`, `skip_reason`, `message_id` | **unique (`campaign_id`, `contact_id`)** (rekomendasi: (`tenant_id`, `campaign_id`, `contact_id`)); (`tenant_id`, `campaign_id`, `status`). Partisi bila perlu. |
| `campaign_stats` | 🔒 ⚠️ | `campaign_id` (PK), counter | Desain awal tanpa `tenant_id` - **rekomendasi: tambahkan `tenant_id`** |
| `schedules` | 🔒 | `type` (cron/interval/contact_date), `cron_expression`, `timezone`, `campaign_blueprint`, `next_run_at` | (`next_run_at`) WHERE status aktif |
| `schedule_runs` | 🔒 | `schedule_id`, `campaign_id`, `run_at`, `status` | unique (`schedule_id`, `run_at`) - cegah run ganda |
| `quick_replies` | 🔒 | `shortcut`, `body` | unique (`tenant_id`, `shortcut`) |
| `auto_reply_rules` | 🔒 | `session_id` (nullable), `match_type`, `pattern` (regex linear, dibatasi), `response`, `priority` | (`tenant_id`, `enabled`, `priority`) |
| `short_links` | 🔒 (resolusi publik lewat `code`) | `campaign_id`, `code`, `target_url`, `click_count` | unique `code` (global). Endpoint redirect publik memakai jalur khusus tanpa konteks tenant. |
| `abuse_reports` | 🔒\* | `campaign_id`, `source`, `phone_e164`, `reason`, `status` | Panel admin |
| `announcements` | - (platform) | `title`, `body` (multi-bahasa), `severity`, `starts_at`, `ends_at` | - |

```mermaid
erDiagram
  CONTACTS ||--o{ CONTACT_IDENTITIES : identitas
  CONTACTS ||--o{ CONTACT_TAGS : diberi
  TAGS ||--o{ CONTACT_TAGS : label
  SEGMENTS ||--o{ SEGMENT_MEMBERS : statis
  CONTACTS ||--o{ SEGMENT_MEMBERS : anggota
  CONTACTS ||--o{ CONSENT_RECORDS : riwayat_consent
  MESSAGE_TEMPLATES ||--o{ MESSAGE_TEMPLATE_VERSIONS : versi
  MESSAGE_TEMPLATES ||--o{ CAMPAIGNS : dipakai
  SESSIONS ||--o{ CAMPAIGNS : mengirim
  CAMPAIGNS ||--o{ CAMPAIGN_RECIPIENTS : target
  CONTACTS ||--o{ CAMPAIGN_RECIPIENTS : penerima
  CAMPAIGN_RECIPIENTS |o--o| MESSAGES : menghasilkan
  CAMPAIGNS ||--|| CAMPAIGN_STATS : ringkasan
  CAMPAIGNS |o--o{ CAMPAIGNS : "source_campaign_id (duplikat/kirim ulang)"
  SCHEDULES ||--o{ SCHEDULE_RUNS : eksekusi
  SCHEDULE_RUNS |o--o| CAMPAIGNS : membuat
  CAMPAIGNS ||--o{ SHORT_LINKS : tautan

  CONTACTS {
    uuid id PK
    uuid tenant_id FK
    text phone_e164 "nullable, unique parsial"
    text name
    text consent_status
    text status
    jsonb custom_fields
    timestamptz deleted_at
  }
  CONTACT_IDENTITIES {
    uuid id PK
    uuid tenant_id FK
    uuid contact_id FK
    text type
    text value
  }
  CAMPAIGNS {
    uuid id PK
    uuid tenant_id FK
    uuid session_id FK
    uuid template_id FK
    text status
    jsonb throttle_config
    uuid source_campaign_id FK "nullable"
    uuid schedule_id FK "nullable"
  }
  CAMPAIGN_RECIPIENTS {
    uuid id PK
    uuid tenant_id FK
    uuid campaign_id FK
    uuid contact_id FK
    text status
    uuid message_id FK "nullable"
  }
```

## Fase 8 - SaaS, billing, lisensi, keamanan operasional

| Tabel | Milik tenant | Catatan |
| --- | --- | --- |
| `plans` | - (platform) | `quotas`, `features`, `prices` (multi-mata uang) |
| `subscriptions` | 🔒 | `plan_id`, `status`, `provider`, `external_id` |
| `invoices` | 🔒 | `amount`, `currency`, `tax`, `status` |
| `licenses` | - (platform) | `licensee`, `type`, `features`, `domains`, `signature` (Ed25519) |
| `security_alerts` | 🔒\* | `type`, `severity`, `details`, `status` |
| `honeytokens` | - (platform, dirahasiakan) | `type`, `ref`, `location` |
| `backup_runs` | - (platform) | `type`, `status`, `checksum`, `verified_at` |

## Fase 10 - Enterprise

| Tabel | Milik tenant | Catatan |
| --- | --- | --- |
| `sso_connections` | 🔒 | `protocol`, `config_encrypted` 🔐, `domains`, `enforce` |
| `scim_tokens` | 🔒 | `token_hash` # |
| `audit_streams` | 🔒 | `type`, `config_encrypted` 🔐, `last_delivered_at` |

---

## Ringkasan kolom terenkripsi & hash

| Tabel.kolom | Perlakuan |
| --- | --- |
| `user_totp.secret_encrypted` | 🔐 DEK platform |
| `provider_accounts.encrypted_credentials` | 🔐 DEK tenant - tidak bisa diekspor |
| `sessions.encrypted_pairing` | 🔐 DEK tenant - hanya lewat `/qr` dan `/pairing-code` untuk pemegang `session.connect`, hilang begitu pairing selesai |
| `sessions.encrypted_session_reference`, `provider_web_store.value` | 🔐 DEK tenant - tidak bisa diekspor, dekripsi hanya di worker pemegang lease |
| `webhooks.encrypted_secret` | 🔐 DEK tenant |
| `notification_channels.config_encrypted`, `sso_connections.config_encrypted`, `audit_streams.config_encrypted` | 🔐 DEK tenant |
| `encryption_keys.wrapped_dek` | Dibungkus KEK |
| `messages.payload`, field kontak sensitif | 🔐 opsional per tenant (rencana, belum ada; butuh blind index bila perlu dicari) |
| `users.password_hash` | Argon2id |
| `api_keys.key_hash`, `scim_tokens.token_hash`, `instance_setup.token_hash` | Hash (SHA-256/HMAC) - token berentropi tinggi |

## Celah / pertanyaan terbuka

1. `message_template_versions` dan `campaign_stats` di desain awal tidak punya `tenant_id` → rekomendasi tambahkan untuk RLS langsung.
2. `campaign_recipients` unique `(campaign_id, contact_id)` - aman karena `campaign_id` sudah unik global, tetapi indeks tetap sebaiknya diawali `tenant_id` untuk query.
3. `users` global (satu user bisa di banyak tenant) → tidak ber-RLS tenant; akses lewat `tenant_memberships`. Perlu kebijakan baca terbatas (user hanya melihat dirinya).
4. `short_links` & halaman opt-out publik butuh jalur resolusi tanpa konteks tenant - rancang fungsi `SECURITY DEFINER` sempit.
5. Kebijakan RLS untuk `jobs` ber-tenant: worker lintas tenant memakai jalur platform; handler job menetapkan `app.tenant_id` dari kolom job sebelum menyentuh data tenant.
