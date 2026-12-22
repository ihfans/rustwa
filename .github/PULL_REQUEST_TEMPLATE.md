## Summary / Ringkasan

<!-- What does this change and why? / Apa yang diubah dan kenapa? -->

## Related issue

Closes #

## Checklist

- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass
- [ ] `cargo test --workspace` passes
- [ ] `pnpm -C web lint && pnpm -C web typecheck && pnpm -C web test` pass (if web changed)
- [ ] Tests added/updated for new behavior
- [ ] Tenant isolation & authorization considered (no `tenant_id` from request body)
- [ ] No secrets, tokens, phone numbers or message content in code, logs, or fixtures
- [ ] UI text goes through i18n (en + id); the `by:sumberdev` badge still renders
- [ ] Commits follow Conventional Commits and are signed off (`git commit -s`)
