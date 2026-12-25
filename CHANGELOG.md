# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Security fixes are listed under a **Security** heading and cross-referenced with advisories.

## [Unreleased]

### Added

- Project documentation: README, draft SumberDev Attribution License v1.0 (source-available, not yet reviewed by legal counsel), NOTICE, SECURITY policy with RFC 9116 `security.txt` example, CONTRIBUTING (Conventional Commits, DCO, quality gates, two-person review), Code of Conduct (Contributor Covenant 2.1).
- Architecture Decision Records 0001-0008 (modular monolith, PostgreSQL job queue, multi-tenancy with RLS, key hierarchy & envelope encryption, provider abstraction & capability model, PostgreSQL-only v1, UUIDv7 prefixed IDs, `whatsapp-rust` evaluation).
- Initial STRIDE threat model, architecture overview and data model (ERD) documents.
- Phase 1 core foundation: Cargo workspace, `rustwa-server` binary (Axum) with `all` / `api` / `worker` modes, health & readiness endpoints, layered configuration, structured logging, PostgreSQL migrations, durable PostgreSQL job queue, embedded dashboard shell with one-time setup token, i18n (English & Bahasa Indonesia), Docker image & Compose example, CI quality and security gates.
- Identity and multi-tenancy: first admin setup, email and password sign-in (Argon2id, offline common-password check, progressive throttling), rotating dashboard sessions with reuse detection and CSRF protection, step-up confirmation, scoped API keys, central roles and permissions, member management, and tenant suspend/reactivate for platform admins.
- Tenant isolation enforced twice: scoped application queries and PostgreSQL Row-Level Security.
- Envelope encryption library with per-tenant data keys, and a hash-chained audit log with `rustwa-server audit verify` and `audit checkpoint`.
- Second factors: passkeys, authenticator apps (TOTP) and single-use recovery codes, for sign-in and for confirming sensitive actions. Adding or removing one ends all other sessions.
- `GET` and `PATCH /v1/security/settings`: require two-step sign-in, idle timeout, longest session and IP allowlist per workspace. A change that would lock out the person making it is refused.
- `rustwa-server user reset-mfa --email <address>` for someone who lost every second factor.
- Email over SMTP (`RUSTWA_SMTP_URL`, `RUSTWA_SMTP_PASSWORD_FILE`, `RUSTWA_MAIL_FROM`), in English and Bahasa Indonesia, delivered by the job queue with retries.
- Invitations: `POST /v1/users/invite`, list, resend and withdraw, and pages for the invited person to create an account or join with an existing one. Links work once, for 7 days, and only while the sender may still invite. Without a mail server the inviter gets the link to pass on.
- Password reset by email, and `rustwa-server user password-link --email <address>` for instances without a mail server. A reset ends all sessions and keeps second factors.
- Email notices for sign-ins from a new device or network, and for password and second factor changes.
- Dashboard pages for sign-in, setup, members, API keys, active sessions, password change, audit log and admin tenants.
- `RUSTWA_TRUSTED_PROXIES` for the real client address behind a reverse proxy.
- Tenant quotas for platform admins: `GET` and `PATCH /admin/v1/tenants/{id}/quotas` show plan limits, overrides and use, and set or remove an override with a recorded reason.
- `GET /admin/v1/users`, `GET /admin/v1/audit-logs` and `POST /admin/v1/audit-logs/verify`, with pages in the Super Admin console. New permission `platform.user.read`.
- `RUSTWA_ADMIN_BIND` and `RUSTWA_ADMIN_URL`: serve `/admin/v1` and `/metrics` on a separate listener only.
- Master key rotation without downtime: `RUSTWA_SECONDARY_MASTER_KEY_FILE`, `rustwa-server keys status` and `rustwa-server keys rewrap`. Steps are in `docs/security/key-management.md`.
- The worker signs the end of each audit log on a schedule (`RUSTWA_AUDIT_CHECKPOINT_INTERVAL_SECS`, hourly by default).
- Provider abstraction (`rustwa-provider`): capability model, registry, error classes that separate "failed" from "unknown", a contract test suite and a sandbox provider. Storage for provider accounts and WhatsApp sessions with encrypted credentials (`rustwa-session`).
- WhatsApp sessions: `/v1/sessions` to create, list, rename and delete, and `connect`, `disconnect` (optionally unlinking the phone), `restart`, `status`, `qr` and `pairing-code` for each session. Works with API keys. Only the sandbox provider is available so far.
- Session supervisor in the worker: database leases with fencing, reconnect with backoff, takeover of sessions from a worker that disappeared, and a clean handover on shutdown. `RUSTWA_WORKER_MAX_SESSIONS` limits the sessions per worker.
- Durable `events` log. Every change of a session status is recorded in the same transaction. Events are kept for 7 days (`RUSTWA_EVENTS_RETENTION_DAYS`).
- Sending messages: `POST /v1/sessions/{id}/messages` and `/messages/bulk` (up to 100, all or nothing) with priorities, an expiry time, replies and reactions. `GET /v1/messages`, `GET /v1/messages/{id}` with every attempt, and `POST /v1/messages/{id}/retry`. Text, location, contact, buttons, templates and reactions. Only the sandbox provider is available so far.
- `Idempotency-Key` header for sending: repeating a request within 24 hours returns the first answer instead of sending again.
- Message status `UNKNOWN` when nobody can tell whether a message left, for example after a crash. Such a message is never sent again automatically; a retry needs `accept_duplicate`.
- Received messages and delivery reports are stored. `GET /v1/conversations`, `GET /v1/conversations/{id}` and `GET /v1/conversations/{id}/messages`.
- Error code `MESSAGE_EXPIRED`, and `message.*` entries in the event log. They hold IDs only, never contents or phone numbers.
- Live events over SSE: `GET /v1/events` for the whole workspace and `GET /v1/sessions/{id}/events`. A reconnect with `Last-Event-ID` continues where the stream ended. Delivery is at least once: use the `id` of the event to ignore repetitions. `message.*` events need `message.read`.
- Webhooks: `/v1/webhooks` to register HTTPS endpoints for chosen events, with HMAC-SHA256 signatures, secret rotation with an overlap, a test request, the list of deliveries and manual retry. Failed deliveries are repeated up to 8 times over about 9 hours; an endpoint that only fails for 24 hours is disabled. Only public addresses are reached unless `RUSTWA_WEBHOOK_ALLOWED_PRIVATE_NETWORKS` allows more.
- Rate limits for the API per client address, person, API key, workspace and instance, and for queued messages per WhatsApp session (`RUSTWA_RATE_LIMIT_*`). Answers carry `RateLimit-*` headers, and 429 answers `Retry-After`. The counters are kept per API process.
- `GET /v1/providers` lists the providers of the instance and what they can do.
- Dashboard: manage WhatsApp sessions with live status, link a phone by QR code or pairing code, and send a test message. Manage webhooks, their signing secrets and deliveries.
- Tenant quotas `max_sessions` and `max_webhooks`.
- Alerts when a WhatsApp session is disconnected, needs somebody to act, or is back, and when a webhook was turned off: an inbox (`GET /v1/notifications`) and up to 20 email or Telegram channels per workspace (`/v1/notification-channels`). New permission `notification.manage`. See `docs/notifications.md`.
- Dashboard: notifications with a bell in the header, notification channels, and files in the test message.
- Media: `POST /v1/media` uploads a file for a message of type `media`; `GET` and `DELETE /v1/media/{id}`, `GET /v1/media/{id}/content`, and `POST /v1/media/{id}/link` for a signed link of 1 to 60 minutes. The type comes from the contents, and only images, videos, audio, PDF, Office documents without macros and plain text are accepted. Received files are stored the same way; if that fails, the message says why.
- Media storage in the data directory or in an S3 compatible bucket (`RUSTWA_STORAGE_*`), `RUSTWA_MEDIA_MAX_BYTES` (16 MiB by default), and an optional ClamAV check with `RUSTWA_MALWARE_SCAN_URL`. `rustwa-server backup` does not include media files.
- Tenant quota `max_media_bytes`. Files that no message uses are deleted after a day.
- `RUSTWA_PROVIDER_SANDBOX_ENABLED`: the sandbox is on by default, except in production.

### Fixed

- An open dashboard page no longer keeps a login alive that nobody uses: the idle timeout of the workspace counts from the last interaction.
- `GET /v1/ready` checks the database at most once per second, however often it is asked.
- A delivery report that arrived before the provider had answered the send could be lost when the worker stopped at that moment. Both are now stored together.

### Changed

- The server refuses to start when the loaded master keys cannot open every stored encryption key. `RUSTWA_ALLOW_UNREADABLE_KEYS=true` overrides this when a key is lost for good.
- `rustwa-server backup` refuses database roles that are subject to row-level security. Use `rustwa_backup`.
- Connections that do not send complete request headers within 75 seconds are closed.
- `/metrics` answers with a JSON 404 when metrics are disabled, no longer with the dashboard page.
- In production the server refuses to start when its database role is a superuser or has `BYPASSRLS`, because such a role ignores tenant isolation. Use `rustwa_app` from `deploy/postgres/roles.sql`.
- `/admin/v1/*` only accepts sessions signed in with a passkey (`PASSKEY_REQUIRED`), and sessions of platform staff end 8 hours after sign-in.
- `POST /v1/auth/login` answers `mfa_required` with a short-lived token when the account has a second factor. Finish with `POST /v1/auth/login/mfa`.
