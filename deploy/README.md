# deploy/

RustWa deployment artifacts: container image, Docker Compose stack, PostgreSQL roles and a systemd unit.

| Path | Contents |
| --- | --- |
| `docker/Dockerfile` | Multi-stage, multi-arch image (amd64/arm64): web build (pnpm) → static musl binary (cargo-zigbuild) → `distroless/static`, UID 10001, no shell |
| `compose/docker-compose.yml` | PostgreSQL 16 (no host port, internal network) + one-shot migration (`rustwa_migrator`) + server (`rustwa_app`, `127.0.0.1:8080` only) + optional Caddy (`--profile caddy`) |
| `compose/init-secrets.sh` | Creates the Compose secret files in `compose/secrets/` (git-ignored) |
| `compose/mail.yml` | Optional overlay: password file for a mail server that needs a login |
| `compose/Caddyfile` | Reverse proxy with automatic TLS, security headers, `/metrics` not exposed |
| `postgres/roles.sql` | Separate roles `rustwa_migrator` / `rustwa_app` / `rustwa_readonly` / `rustwa_backup` + default privileges (idempotent) |
| `postgres/init/10-rustwa-roles.sh` | Postgres container init script: runs `roles.sql` with passwords from Docker secrets |
| `systemd/rustwa.service` | Hardened systemd unit (DynamicUser, ProtectSystem=strict, LoadCredential) |

## Docker Compose

```sh
./deploy/compose/init-secrets.sh
docker compose -f deploy/compose/docker-compose.yml up -d --build
# Automatic TLS:
RUSTWA_DOMAIN=wa.example.com RUSTWA_PUBLIC_URL=https://wa.example.com ACME_EMAIL=ops@example.com \
  docker compose -f deploy/compose/docker-compose.yml --profile caddy up -d --build
```

## Multi-arch image build

```sh
docker buildx build -f deploy/docker/Dockerfile --platform linux/amd64,linux/arm64 -t rustwa:dev .
```

## Two-step sign-in

- Passkeys need `RUSTWA_PUBLIC_URL` to be an `https://` address with a host name, or `http://localhost` for local use. An IP address does not work. Passkeys are bound to that host name: after changing it, people have to register new ones.
- The Super Admin panel opens only for sessions signed in with a passkey, so an instance without a proper host name cannot use it.
- Authenticator apps need the master key (`RUSTWA_MASTER_KEY_FILE`).
- Someone lost every passkey and recovery code? Verify who they are, then run this on the server. It removes their second factors, ends all their sessions, and is written to the audit log:

```sh
rustwa-server user reset-mfa --email person@example.com
```

## Email

RustWa sends invitations, password reset links and security notices (new sign-in, password or second factor changed) when a mail server is configured:

```sh
RUSTWA_SMTP_URL=smtp://user@smtp.example.com:587
RUSTWA_SMTP_PASSWORD_FILE=/run/secrets/smtp_password
RUSTWA_MAIL_FROM="RustWa <wa@example.com>"
```

- `smtp://` requires STARTTLS and `smtps://` uses TLS from the start. `smtp://host?tls=none` sends without encryption and refuses a login; use it only for a relay on the same host or private network.
- Set the same values for every process, `api` and `worker`. The worker sends the mail and retries when the server is unreachable.
- With Compose, set `RUSTWA_SMTP_URL` and `RUSTWA_MAIL_FROM` in the environment and add `-f deploy/compose/mail.yml` when the server needs a password.
- Links in emails start with `RUSTWA_PUBLIC_URL`.

Without a mail server, inviting someone shows a link to pass on yourself. For a forgotten password, verify who the person is and create a link on the server. It works once, for 1 hour, and is written to the audit log:

```sh
rustwa-server user password-link --email person@example.com
```

A password reset ends all sessions of the account and does not remove second factors.

## Database roles (PostgreSQL outside Compose)

```sh
psql -v ON_ERROR_STOP=1 -d rustwa \
  -v migrator_password='...' -v app_password='...' -f deploy/postgres/roles.sql
```

Re-run it after migrations if you need to align privileges on existing tables. Append-only
tables (e.g. `audit_logs`) must `REVOKE UPDATE, DELETE, TRUNCATE ... FROM rustwa_app`
in their migration.
