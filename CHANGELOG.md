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
- Envelope encryption library with per-tenant data keys (not used by a feature yet), and a hash-chained audit log with `rustwa-server audit verify` and `audit checkpoint`.
- Dashboard pages for sign-in, setup, members, API keys, active sessions, password change, audit log and admin tenants.
- `RUSTWA_TRUSTED_PROXIES` for the real client address behind a reverse proxy.

### Changed

- In production the server refuses to start when its database role is a superuser or has `BYPASSRLS`, because such a role ignores tenant isolation. Use `rustwa_app` from `deploy/postgres/roles.sql`.

### Not available yet

- Passkeys, TOTP, email invitations and password reset. Platform roles are protected by a password only.
