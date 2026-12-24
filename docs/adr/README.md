# Architecture Decision Records (ADR)

Format: [MADR](https://adr.github.io/madr/) - salin [`0000-template.md`](0000-template.md), beri nomor berikutnya. Bahasa: Indonesia. ADR *Accepted* tidak diedit isinya; buat ADR baru yang men-*supersede*.

| # | Judul | Status |
| --- | --- | --- |
| [0001](0001-modular-monolith.md) | Modular monolith, satu binary, mode `all/api/worker` | Accepted (provisional) |
| [0002](0002-postgres-job-queue.md) | Antrian job PostgreSQL (`FOR UPDATE SKIP LOCKED`) | Accepted (provisional) |
| [0003](0003-multi-tenancy-rls.md) | Multi-tenancy shared-schema + RLS | Accepted (provisional) |
| [0004](0004-key-hierarchy-envelope-encryption.md) | Hierarki kunci & envelope encryption, KMS `file` | Accepted (provisional) |
| [0005](0005-provider-abstraction-capability-model.md) | Abstraksi provider & capability model | Accepted (provisional) |
| [0006](0006-postgresql-only-v1.md) | PostgreSQL saja di v1 | Accepted (provisional) |
| [0007](0007-uuidv7-prefixed-ids.md) | UUIDv7 + prefiks tampilan | Accepted (provisional) |
| [0008](0008-whatsapp-rust-evaluation.md) | Evaluasi `whatsapp-rust` untuk provider unofficial | Proposed |

"Provisional" = berlaku untuk pengembangan sekarang, menunggu review arsitektur Fase 0 dan persetujuan Security Owner (belum ditunjuk).
