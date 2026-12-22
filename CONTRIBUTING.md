# Contributing to RustWa

Thanks for your interest! RustWa is **pre-alpha**; expect breaking changes. Please read this guide, the [Code of Conduct](CODE_OF_CONDUCT.md) and the [Security Policy](SECURITY.md) before contributing.

## Ground rules

- **Security issues → private report** ([SECURITY.md](SECURITY.md)), never a public issue/PR.
- **No copied code from AGPL projects** (e.g. `oqva-digital/ruwa`) or from projects used only as feature references (Evolution API, WAHA, GOWA, Baileys, whatsmeow). Do not copy code from *any* source without a license review; do not assume every file in a repo shares the same license. Distributed binaries must not include GPL/AGPL code (`cargo deny check` enforces this).
- **No "anti-ban" features.** We do not accept code meant to evade provider spam detection: number rotation to split blasts, spintax meant to fool filters, device-fingerprint spoofing, or anything whose main purpose is to avoid being detected as bulk/unsolicited messaging.
- **No secrets** in code, tests, fixtures, logs or screenshots. `gitleaks` runs in CI.
- Every user-facing string goes through i18n (at least `en` and `id`).
- The **by:sumberdev** badge must stay visible; UI changes must keep the badge tests passing.

## Development setup

```bash
./scripts/dev-setup.sh                 # databases, tools, .env
cargo run -p rustwa-server -- serve    # backend (all mode)
pnpm -C web dev                        # dashboard with hot reload
```

## Commits - Conventional Commits + DCO

We use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/):

```
<type>(<scope>): <summary>

feat(jobs): add dead-letter queue
fix(api): return CAPABILITY_NOT_SUPPORTED instead of 200
docs(adr): add ADR-0003 multi-tenancy with RLS
```

Types: `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `security`, `revert`. Breaking changes: `feat!:` or a `BREAKING CHANGE:` footer. Scope is usually the crate without the `rustwa-` prefix (`core`, `jobs`, `api`, `web`, `deploy`…).

Every commit must be **signed off** under the [Developer Certificate of Origin](https://developercertificate.org/) (DCO):

```bash
git commit -s -m "feat(jobs): add retry backoff"
# adds: Signed-off-by: Your Name <you@example.com>
```

By signing off you certify that you wrote the change or otherwise have the right to submit it under the project license. Signed commits (GPG/SSH) are required on protected branches.

> Open question: a CLA may be required later because of the dual-licensing model (White-label License). Until decided, DCO sign-off is required.

## Quality gates (must pass before review)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace      # or: cargo test --workspace
cargo deny check
pnpm -C web lint && pnpm -C web typecheck && pnpm -C web test && pnpm -C web build
```

CI additionally runs: integration tests (with PostgreSQL), `cargo audit`, `cargo vet`, gitleaks, CodeQL/Semgrep, Trivy, `zizmor` (Actions linting), migration validation (no destructive migration without an expand/contract plan), missing-i18n-key check and badge presence check.

**Never disable or skip a test just to make CI pass.**

## Code conventions (summary)

- `unsafe_code = "forbid"` in every first-party crate. Exceptions require an ADR and a security review.
- Dependencies declared in the root `[workspace.dependencies]`; crates use `foo.workspace = true`.
- New dependencies: justify in the PR (maintainers, activity, security history, size of the transitive tree, `build.rs`/proc-macro).
- Errors: `thiserror` in libraries, `anyhow` only in binaries. Stable English error codes; localized messages.
- IDs: UUIDv7 with display prefixes (`ten_`, `ses_`, `msg_`…). Timestamps UTC (`timestamptz`).
- Tenant-owned data is always tenant-scoped and protected by RLS; `tenant_id` never comes from the request body.
- Every API handler declares its required permission.

Architecture decisions behind these conventions are recorded in [`docs/adr/`](docs/adr/README.md).

## Pull requests

- Keep PRs focused; link the issue / roadmap item.
- Describe *what* and *why*, how it was tested, and any security impact.
- Update docs, OpenAPI annotations, i18n strings, `CHANGELOG.md` (Unreleased) and - if the change adds attack surface (external input, provider, AI, import/export, cross-entity data access) - the threat model in `docs/security/threat-model/`.
- Database changes: forward-only migrations with a rollback plan.

### Two-person review for sensitive areas

Changes touching the following require **approval from two maintainers** (enforced via CODEOWNERS + branch protection), one of whom should be the area's security champion:

- crates `rustwa-crypto`, `rustwa-auth`, `rustwa-tenancy`, `rustwa-provider*`, `rustwa-licensing`;
- `migrations/`;
- install / upgrade scripts and release workflows;
- upgrades of critical dependencies (`whatsapp-rust`, `rustls`, crypto crates, `sqlx`, `axum`).

## Definition of Done

A change is done only when it is functional, tested (unit + integration where relevant), authorization and tenant isolation are checked, errors are handled, logging has no secrets/PII, UI text is localized (en + id), documentation is updated, migrations are compatible, security review matches the risk, the badge is still shown, the threat model is updated if needed, and all CI security gates pass. No mocked production behaviour or fake success responses.

## License of contributions

Contributions are accepted under the project license (see [LICENSE](LICENSE), draft SumberDev Attribution License - source-available).
