# Threat Model RustWa

> **Status: DRAF v0.1 (2026-12-22) - perlu persetujuan Security Owner (belum ditunjuk).** Kriteria keluar Fase 0 mensyaratkan threat model ini disetujui Security Owner.

## Isi

| File | Isi |
| --- | --- |
| [assets.md](assets.md) | Aset kritis (crown jewels) & klasifikasi data |
| [actors.md](actors.md) | Aktor ancaman, motivasi, kemampuan |
| [stride-per-component.md](stride-per-component.md) | Diagram konteks, trust boundary, tabel ancaman STRIDE × mitigasi per komponen |
| [attack-trees.md](attack-trees.md) | Attack tree untuk 3 aset teratas |

## Metodologi

- **STRIDE per komponen**: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege. Setiap komponen dianalisis terhadap keenam kategori; ancaman dicatat dengan ID stabil `T-<KOMPONEN>-<n>`.
- **Attack tree** untuk aset kritis teratas.
- Asumsi **assume breach**: setiap lapisan dianggap bisa jebol; mitigasi dinilai apakah membatasi dampak bila lapisan sebelumnya gagal.
- **Penilaian risiko** kualitatif: Kemungkinan (R/S/T = rendah/sedang/tinggi) × Dampak (R/S/T/K = kritis). Diganti skala kuantitatif bila program keamanan matang.
- **Status mitigasi**: `Rencana` (didesain, belum dibangun), `Sebagian`, `Ada` (sudah diterapkan & teruji), `Diterima` (risiko diterima dengan persetujuan Security Owner).
- Acuan: OWASP ASVS 4/5 (L2, L3 untuk auth/crypto/tenancy), OWASP Top 10 for LLM, OWASP API Security Top 10, CIS Benchmarks.

## Cakupan

**Dalam cakupan:** binary `rustwa-server` (mode all/api/worker), REST API & SSE/WebSocket, dashboard & panel admin (`web/`), PostgreSQL, antrian job, session manager, provider web unofficial (`whatsapp-rust`), provider Cloud API resmi, webhook keluar & masuk, impor/ekspor kontak, media & object storage, AI auto-reply & MCP, CLI, pipeline CI/CD & rilis, backup & restore, deployment self-host (binary/Docker/Compose) dan Cloud SaaS.

**Di luar cakupan (saat ini):** keamanan infrastruktur Meta/WhatsApp, perangkat ponsel pengguna, keamanan endpoint webhook milik tenant, billing pihak ketiga (Stripe/Xendit) selain integrasi kita.

## Asumsi

- Reverse proxy/TLS dikonfigurasi benar (atau RustWa menolak start non-HTTPS di production).
- PostgreSQL tidak terekspos ke internet; role DB terpisah.
- File KEK disimpan dengan izin `0600` di host/secret store terpisah dari backup DB.
- Self-host: operator bertanggung jawab atas patch OS & firewall (panduan disediakan).

## Jadwal review

- Setiap **rilis mayor**.
- Setiap **fitur berisiko tinggi**: provider baru, AI/MCP, billing, impor/ekspor, akses data lintas entitas.
- Setelah setiap insiden keamanan SEV1/SEV2 dan setelah pentest eksternal.
- Minimal **tiap 6 bulan** meskipun tidak ada perubahan besar.

## Log revisi

| Versi | Tanggal | Perubahan | Penyetuju |
| --- | --- | --- | --- |
| 0.1 | 2026-12-22 | Draf awal Fase 0 | - (Security Owner belum ditunjuk) |
| 0.2 | 2026-12-24 | Envelope encryption, hash chain dan checkpoint audit; ancaman T-CRY-* dan batas crypto-shredding | - (Security Owner belum ditunjuk) |
| 0.3 | 2026-12-24 | Lapisan provider, sandbox, tabel `provider_accounts` dan `sessions`; ancaman T-PRV-* | - (Security Owner belum ditunjuk) |
