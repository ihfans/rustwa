# Aset Kritis (Crown Jewels)

> Draf v0.1 - perlu persetujuan Security Owner (belum ditunjuk).

## A. Aset kritis

| ID | Aset | Lokasi | Dampak jika bocor/rusak | Kontrol utama | Prioritas |
| --- | --- | --- | --- | --- | --- |
| A1 | **Kunci sesi WhatsApp (unofficial) & token Meta** | `sessions.encrypted_session_reference`, state `Backend` provider web, `provider_accounts.encrypted_credentials`; memori worker pemegang lease | Pengambilalihan nomor WhatsApp pelanggan; spam/penipuan atas nama mereka | Envelope encryption DEK tenant (ADR-0004), tidak bisa diekspor, didekripsi hanya di worker pemegang lease, `zeroize`, RLS | **1** |
| A2 | **Master key / KEK** | File secret (self-host) / KMS-HSM (Cloud) | Semua kredensial & data terenkripsi bisa dibuka | File `0600` di luar backup DB, tidak pernah dipakai langsung (KEK, kunci checkpoint audit, dan kunci backup adalah turunan terpisah), KMS dengan IAM ketat, rotasi tahunan, 4-eyes untuk rotasi. Prosedur: [key-management.md](../key-management.md) | **2** |
| A3 | **Data kontak & isi pesan** | `contacts`, `contact_identities`, `messages`, `conversations`, `events`, media, file impor/ekspor | Kebocoran data pribadi (UU PDP/GDPR), pemerasan, reputasi | RLS + scoping, enkripsi opsional per tenant, kontrol ekspor (rate limit, 4-eyes > N, watermark), staf tidak bisa baca default | **3** |
| A4 | Kunci tanda tangan lisensi & rilis | Offline/HSM; cosign keyless (OIDC) | Binary palsu ke semua pelanggan (kompromi rantai pasok); lisensi palsu | Tidak pernah di CI (kunci lisensi), SLSA L3, cosign, kunci cadangan offline | 4 |
| A5 | Akun peran platform | `platform_memberships`, `passkeys`, `access_grants` | Kontrol penuh atas semua tenant | Passkey wajib, JIT elevation ≤4 jam, panel admin via zero-trust, break-glass + alert, 4-eyes | 5 |
| A6 | Backup | Object storage immutable di akun terpisah | Pemulihan mustahil saat ransomware; kebocoran massal | Object Lock, kredensial write-only, terenkripsi, verifikasi restore | 6 |
| A7 | Audit log | `audit_logs`, `audit_checkpoints`, salinan WORM | Jejak penyerang hilang; kepatuhan gagal | Hash chain per partisi, trigger append-only, RLS, checkpoint HMAC (salinan luar wajib agar pemotongan terdeteksi), streaming SIEM (rencana) | 7 |

## B. Aset pendukung (sensitif)

| ID | Aset | Catatan |
| --- | --- | --- |
| B1 | API key tenant (`rwk_live_…`) | Disimpan hash; tampil sekali; scope & IP allowlist |
| B2 | Signing secret webhook | Terenkripsi; overlap dua secret saat rotasi |
| B3 | Secret TOTP, recovery code, passkey | TOTP terenkripsi; recovery code di-hash |
| B4 | Token sesi dashboard & refresh token | Cookie httpOnly; rotasi + reuse detection |
| B5 | Token setup sekali pakai | Hanya di log/console, kedaluwarsa 1 jam |
| B6 | Kredensial DB (`rustwa_app`, `rustwa_migrator`) | Migrator tidak dipegang proses aplikasi |
| B7 | QR/pairing code sesi | Hanya ke klien berwenang via SSE/WS; tidak pernah di endpoint publik/log |
| B8 | Config SSO/SCIM token, kanal notifikasi, stream audit | Terenkripsi / hash |
| B9 | Honeytoken | Lokasi dirahasiakan |

## C. Klasifikasi data

| Kelas | Contoh | Aturan |
| --- | --- | --- |
| **Rahasia (Secret)** | A1, A2, A4, B1-B8 | Terenkripsi/hash at-rest, tidak pernah di log/respons/diagnostik, constant-time compare |
| **Pribadi (PII)** | Nomor telepon, nama, email kontak, isi pesan, IP pengguna | RLS, retensi per tenant, akses staf terbatas & tercatat, escape saat ditampilkan |
| **Internal** | Metrik, konfigurasi non-rahasia, ID | Tidak dipublikasikan, boleh di log |
| **Publik** | Dokumentasi, `/v1/version`, badge | - |
