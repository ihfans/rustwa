# STRIDE per Komponen

> Draf v0.1 (2026-12-22) - **perlu persetujuan Security Owner (belum ditunjuk)**. Semua mitigasi berstatus **Rencana** kecuali ditandai lain (proyek masih Fase 1). Kolom K/D = Kemungkinan / Dampak (R rendah, S sedang, T tinggi, K kritis).

## Diagram konteks & trust boundary

```mermaid
flowchart LR
  subgraph Internet["Internet (tidak tepercaya)"]
    U[Pengguna dashboard]
    C[Klien API / SDK / MCP]
    WA[(WhatsApp Web servers)]
    META[(Meta Cloud API)]
    EXT[Endpoint webhook tenant]
    LLM[(Penyedia LLM)]
  end
  subgraph Edge["TB1: Edge"]
    RP[Reverse proxy TLS / WAF]
  end
  subgraph App["TB2: Proses rustwa-server"]
    API[API Axum + auth + tenancy]
    ADM[Panel /admin]
    WRK[Worker: jobs, scheduler, webhook dispatcher]
    SM[Session manager + provider adapters]
  end
  subgraph Data["TB3: Data"]
    PG[(PostgreSQL + RLS)]
    OBJ[(Object storage media)]
    KEK[[File KEK / KMS]]
  end
  subgraph Backup["TB4: Akun backup terpisah"]
    BK[(Backup immutable)]
  end
  subgraph CI["TB5: CI/CD & rilis"]
    GH[GitHub Actions]
    REG[(Registry image/binary)]
  end
  U --> RP --> API
  C --> RP
  RP -. jaringan zero-trust .-> ADM
  META -- webhook masuk --> RP
  API --> PG
  WRK --> PG
  SM --> PG
  SM <--> WA
  SM <--> META
  WRK --> EXT
  WRK --> LLM
  API --> OBJ
  SM --> KEK
  PG --> BK
  GH --> REG
```

Trust boundary: **TB1** internet ↔ edge; **TB2** edge ↔ proses aplikasi (identitas & tenant ditetapkan di sini); **TB3** aplikasi ↔ data (RLS, role DB, KEK); **TB4** produksi ↔ backup (write-only); **TB5** pengembang ↔ artefak rilis.

---

## 1. API publik (Axum, REST, SSE/WebSocket)

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-API-1 | S | Pemalsuan identitas lewat API key curian/bocor di repo publik | S/T | Prefiks `rwk_` untuk secret scanner, hash di DB, scope & IP allowlist, expiry, alert pemakaian dari ASN/negara baru |
| T-API-2 | T | Mass assignment (mis. mengirim `tenant_id`, `status`, `role` di body) | S/T | DTO eksplisit per endpoint (`deny_unknown_fields` bila sesuai), `tenant_id` tidak pernah dari body |
| T-API-3 | R | Aksi tanpa jejak (pengguna menyangkal mengirim kampanye) | S/S | Audit log untuk aksi sensitif dengan `request_id`, aktor, IP, UA |
| T-API-4 | I | Kebocoran detail internal/stack trace/kredensial di error | S/S | Format error standar, `code` stabil, pesan generik, `request_id`; test bahwa error 500 tidak memuat detail |
| T-API-5 | D | DoS: body besar, JSON dalam, slowloris, banjir request | T/S | Batas body/kedalaman/header, timeout baca/tulis, rate limit per IP/pengguna/key/tenant/instance di memori tiap proses (ada, teruji), WAF di Cloud. **Sisa:** banjir dari banyak alamat harus ditahan proxy atau firewall |
| T-API-6 | E | IDOR / broken access control (akses resource tenant lain via ID) | T/K | Scoping repository + RLS (ADR-0003), permission wajib per handler, matriks otorisasi otomatis, UUIDv7 bukan rahasia |
| T-API-7 | T | CSRF terhadap dashboard berbasis cookie | S/T | Cookie `SameSite`, token CSRF, cek `Origin`; API key tidak memakai cookie |
| T-API-8 | I | XSS via data pihak luar (nama kontak, isi pesan) di dashboard | S/T | React escape default, larang `dangerouslySetInnerHTML`, CSP nonce + Trusted Types |
| T-API-9 | T | Race condition: idempotency & kuota (dua request bersamaan) | S/S | Unique constraint `(tenant_id, key)` di `idempotency_keys`, kunci diklaim dalam transaksi yang sama dengan pesannya; hash permintaan mencegah kunci dipakai untuk permintaan lain (ada, teruji dengan permintaan bersamaan) |
| T-API-10 | I | Enumerasi akun via pesan login/reset | S/R | Pesan generik, waktu respons seragam. Permintaan reset untuk alamat tak dikenal menempuh jalur, antrian, dan batas yang sama |

## 2. Autentikasi & sesi pengguna

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-AUTH-1 | S | Credential stuffing / brute force | T/T | Rate limit, penguncian bertahap per akun + jaringan (IPv6 /64) dan per jaringan, batas 200 percobaan/jam per akun, cek password bocor, bot protection (Cloud), 2FA. Risiko tersisa: penyerang dengan minimal 17 jaringan bisa menghabiskan batas per akun dan menahan login baru sampai jendela 1 jam berakhir; sesi yang sudah masuk tidak terganggu |
| T-AUTH-2 | S | Phishing akun platform | S/K | Passkey/WebAuthn wajib untuk peran platform: semua `/admin/v1/*` menolak sesi yang tidak dibuktikan dengan passkey, TOTP dan recovery code tidak cukup, passkey terakhir tidak bisa dihapus, sesi berakhir 8 jam setelah login |
| T-AUTH-3 | S | Pencurian/pemakaian ulang refresh token | S/T | Rotasi + reuse detection (cabut keluarga token), cookie httpOnly/Secure |
| T-AUTH-4 | T | Bypass 2FA lewat alur recovery | R/T | Recovery code sekali pakai (80 bit, hash, batas percobaan per akun), semua perubahan faktor butuh step-up dan masuk audit log, kode TOTP berlaku satu kali. Reset faktor hanya dari host server (`rustwa-server user reset-mfa`), diaudit, dan mengakhiri semua sesi. Setiap perubahan faktor dikabarkan lewat email. Reset password tidak menghapus faktor kedua dan tidak membuat sesi. Risiko tersisa: recovery code + password memberi akses seperti faktor kedua, kecuali ke panel admin sampai passkey baru didaftarkan |
| T-AUTH-5 | R | Penyangkalan login | R/S | Audit login + perangkat/IP/ASN |
| T-AUTH-6 | I | Hash password bocor | R/T | Argon2id parameter kuat, ditinjau tahunan |
| T-AUTH-7 | E | Takeover instance baru oleh bot sebelum setup | T/K | **Token setup sekali pakai** (log, 1 jam), instance terkunci; tanpa akun default |
| T-AUTH-8 | E | Sesi tidak dicabut setelah ganti password/2FA atau offboarding | S/T | Pencabutan otomatis saat password atau faktor kedua berubah, "keluar dari semua perangkat", SCIM deprovisioning ≤5 menit |
| T-AUTH-9 | S | Tautan reset atau undangan bocor (log, referrer, antrian, backup DB) | S/T | Token 256 bit acak di fragmen URL, sekali pakai, reset 1 jam dan undangan 7 hari; DB hanya menyimpan hash, antrian hanya ID, token dibuat sesaat sebelum email dikirim. Reset mengakhiri semua sesi dan dikabarkan lewat email. Risiko tersisa: siapa pun yang menguasai kotak surat dapat mengganti password akun tanpa faktor kedua |
| T-AUTH-10 | E | Anggota yang dikeluarkan kembali lewat undangan yang ia buat sebelumnya | S/T | Undangan hanya berlaku selama pengirimnya masih anggota aktif dengan izin mengundang; peran owner hanya oleh owner; mengundang butuh step-up, dibatasi 50 per jam per tenant, dan diaudit; akun lain tidak bisa menerima |
| T-AUTH-11 | T | Email palsu atau penyisipan header lewat nama workspace/pengirim | S/R | Alamat divalidasi, nama dengan karakter kontrol atau lebih dari 120 karakter ditolak saat disimpan, email teks polos, TLS wajib untuk server email yang butuh login |

## 3. Tenancy & otorisasi

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-TEN-1 | E | Query lupa filter `tenant_id` | S/K | RLS `FORCE` + fail-closed tanpa `app.tenant_id`; test SQL 0 baris; SAST kustom |
| T-TEN-2 | E | `app.tenant_id` bocor antar request di pool koneksi | S/K | Hanya `SET LOCAL` dalam transaksi; test pool |
| T-TEN-3 | E | Role aplikasi punya `BYPASSRLS`/owner tabel | R/K | Role terpisah (`rustwa_app`); `serve` menolak start di produksi bila role superuser/`BYPASSRLS` (peringatan di development); `FORCE ROW LEVEL SECURITY` agar owner tabel ikut dibatasi; test CI |
| T-TEN-4 | I | Reseller membaca isi pesan tenant | S/T | Kebijakan reseller hanya metadata; izin eksplisit tenant |
| T-TEN-5 | E | Jalur worker/admin lintas tenant disalahgunakan | S/K | Fungsi `SECURITY DEFINER` sempit & diaudit; tidak ada endpoint publik ke jalur ini |
| T-TEN-6 | E | Custom role memberi permission platform | R/K | Permission platform tidak bisa ditetapkan ke role tenant (validasi server) |

## 4. Session manager (lease & state machine)

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-SES-1 | T | Dua worker memegang sesi yang sama → kunci Signal korup / pesan ganda | S/T | Lease DB dengan fencing token, perpanjangan berkala, ambil alih hanya setelah kedaluwarsa. Setiap tulisan worker mengunci baris sesi dan mencocokkan pemilik + `lease_epoch`; worker yang gagal memperpanjang menutup koneksi sebelum lease habis (ada, teruji) |
| T-SES-2 | I | QR/pairing code bocor ke pihak tak berwenang | S/K | Hanya lewat `/v1/sessions/{id}/qr` dan `/pairing-code` untuk klien berpermission `session.connect`; di database terenkripsi DEK tenant, berlaku hitungan detik, dihapus begitu pairing selesai (ada, teruji). Event hanya memberi tahu bahwa ada data baru; tidak muncul di `Debug`/log dan kedaluwarsa (ada, teruji) |
| T-SES-3 | D | Panic/loop satu sesi menjatuhkan proses | S/T | Task terisolasi, `catch_unwind` di batas task, `RUSTWA_WORKER_MAX_SESSIONS`, kuota `max_sessions` per tenant (ada, teruji); batas memori per sesi belum ada |
| T-SES-4 | D | Badai reconnect membebani WhatsApp/infrastruktur | S/S | Backoff eksponensial + jitter, 30 kali berturut-turut lalu `FAILED`, lease diambil bertahap (ada) |
| T-SES-5 | R | Penghapusan sesi tanpa jejak | R/S | Soft-delete yang langsung menghapus rahasia (ada); audit dan step-up untuk orang (ada); purge 30 hari (rencana) |

## 4a. Pesan & percakapan

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-MSG-1 | T | Pesan terkirim dua kali karena worker mati atau klien mengulang permintaan | S/T | Status `PROCESSING` ditulis sebelum kirim, sisa worker mati menjadi `UNKNOWN`, fencing lease, `Idempotency-Key` (ada, teruji termasuk `kill -9`) |
| T-MSG-2 | I | Isi pesan atau nomor bocor lewat log, event, atau error | S/T | Tipe `Redacted`, event hanya ID dan kode, error hanya kode stabil (ada, teruji) |
| T-MSG-3 | I | Isi pesan terbaca dari database atau backup yang dicuri | S/T | RLS, role DB terpisah, backup terenkripsi. **Sisa:** `payload` dan jawaban idempotency belum terenkripsi per kolom, retensi belum ada |
| T-MSG-4 | T | Pengirim memakai ulang ID pesan orang lain agar pesannya dianggap duplikat | R/S | Dedupe hanya dalam percakapan dan pengirim yang sama (ada, teruji) |
| T-MSG-5 | D | Pesan masuk yang sengaja rusak (NUL, ID kosong atau raksasa) menghentikan sesi | S/S | Dibersihkan atau dibuang sebelum disimpan (ada, teruji) |
| T-MSG-6 | D | Satu tenant atau kiriman massal menghabiskan kapasitas | T/S | Pengirim per sesi, jatah bersamaan, prioritas, bulk paling banyak 100 per permintaan, batas laju per pemanggil, tenant, dan sesi (ada, teruji). **Sisa:** kuota pesan belum ada |
| T-MSG-7 | E | Membalas, mengulang, atau membaca pesan tenant lain lewat ID | R/K | Scoping tenant + RLS + FK komposit; ID tenant lain diperlakukan sama dengan ID yang tidak ada (ada, teruji) |

## 5. Provider web (unofficial, `whatsapp-rust`)

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-PW-1 | I | Kunci sesi (state Signal) dicuri dari DB/backup | S/K | Backend storage RustWa terenkripsi DEK tenant, tidak bisa diekspor, `zeroize` |
| T-PW-2 | T | Pustaka upstream terkompromi (rilis berbahaya) | R/K | Pin eksak, vendor/mirror, `cargo vet`, review dua orang tiap upgrade, rencana fork (ADR-0008) |
| T-PW-3 | E | Bug memori/parser pada input dari server/peer WhatsApp | S/T | Audit `unsafe`, fuzzing parser biner/protobuf, batas dekompresi, isolasi panic |
| T-PW-4 | I | Log PII/kunci oleh pustaka (feature `tracing-pii`) | S/T | Larang feature di CI, filter target log pustaka |
| T-PW-5 | S | MITM karena TLS dimatikan (feature `danger-skip-tls-verify`) | R/K | Larang feature di CI |
| T-PW-6 | D | Nomor diblokir/protokol berubah | T/S | Penandaan unofficial, persetujuan risiko, kill switch global/tenant/region, migrasi ke Cloud API |
| T-PW-7 | E | Provider unofficial aktif di region/build yang dilarang | R/S | Feature flag Cargo, kill switch per region |

## 5a. Lapisan provider & sandbox

Keputusan desain: [ADR-0005](../../adr/0005-provider-abstraction-capability-model.md).

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-PRV-1 | T | Hasil kirim tak pasti dianggap gagal lalu dikirim ulang (pesan ganda), atau dianggap sukses | S/S | `SendOutcome` tiga arah, timeout dan koneksi putus selalu `Unknown`, dinormalkan di `ProviderConnection` (ada, teruji). Status `UNKNOWN` disimpan, tidak pernah dikirim ulang otomatis, dan diperbaiki oleh laporan pengiriman (ada, teruji) |
| T-PRV-2 | I | Nomor, isi pesan, data pairing, atau kredensial bocor lewat log, error, atau diagnostik | S/T | Tipe `Redacted`/`SecretBytes`, error tanpa teks bebas, diagnostik hanya enum dan penghitung (ada, teruji termasuk log level TRACE) |
| T-PRV-3 | E | Provider yang dimatikan tetap dipakai | S/T | Switch dicek saat connect dan setiap send, tidak terbaca = mati (ada, teruji). Penyimpanan switch dan penutupan koneksi yang sudah terbuka: rencana |
| T-PRV-4 | S | Sandbox disangka pengiriman nyata | S/S | `provider_type: "sandbox"`, `simulated` di diagnostik, ID pesan `sandbox-`, QR dan kode yang jelas palsu, tanpa jaringan; label di dashboard menyusul |
| T-PRV-5 | T/I | Sesi menunjuk akun atau kunci tenant lain; ciphertext dipindah antar baris atau tenant | R/K | RLS `FORCE`, FK komposit, AAD tenant + tabel + kolom + baris (ada, teruji di level SQL) |
| T-PRV-6 | D | Provider menggantung, konsumen event lambat, atau pesan masuk raksasa | S/S | Batas waktu setiap panggilan, kanal event terbatas, penutupan tidak menunggu konsumen, teks, nama, dan emoji masuk dipotong, event dengan ID raksasa dibuang (ada, teruji) |
| T-PRV-7 | I | SSRF lewat URL media | S/T | Media hanya diterima sebagai byte; provider tidak mengambil URL (ada) |

## 6. Provider Cloud API resmi (Meta)

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-PC-1 | I | Token akses Meta bocor | S/K | Terenkripsi DEK, tidak bisa diekspor, tidak di log, rotasi |
| T-PC-2 | S | Webhook Meta palsu (event/status palsu) | S/T | Verifikasi `X-Hub-Signature-256` constant-time, tolak tanpa signature, verify token |
| T-PC-3 | T | Replay webhook masuk | S/S | Dedupe berdasarkan ID event/pesan, cek timestamp |
| T-PC-4 | D | Rate limit/tier Meta terlampaui → kampanye gagal massal | S/S | Throttling per tier, auto-pause, pemantauan quality rating |
| T-PC-5 | I | Biaya tak terduga (denial-of-wallet tenant) | S/S | Estimasi biaya per kampanye, persetujuan, batas anggaran |

## 7. Antrian job (PostgreSQL)

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-JOB-1 | T | Payload job dimanipulasi untuk menjalankan aksi di tenant lain | R/T | Job membawa `tenant_id` yang ditetapkan server; handler menetapkan konteks RLS dari job, bukan dari payload bebas |
| T-JOB-2 | D | Satu tenant memonopoli worker (kampanye besar) | T/S | Prioritas antrian, fair scheduling, batas konkurensi per tenant |
| T-JOB-3 | D | Job beracun (poison) retry tanpa henti | S/S | `max_attempts`, backoff, dead-letter, alert |
| T-JOB-4 | T | Pengiriman ganda setelah crash (at-least-once) | S/S | Idempotency, status `UNKNOWN` untuk rekonsiliasi, tanpa retry buta |
| T-JOB-5 | I | Secret di payload/`last_error` | S/T | Payload hanya referensi ID; redaksi error |
| T-JOB-6 | R | Replay dead-letter massal tanpa jejak | R/S | 4-eyes + audit |

## 8. Webhook keluar & masuk

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-WH-1 | I/E | SSRF: URL webhook ke IP privat/metadata cloud/localhost | T/K | Validasi URL, resolusi DNS sekali per percobaan lalu pin IP, satu alamat tidak publik menggagalkan semuanya, tanpa redirect dan tanpa proxy, dan nama yang tidak ada tidak bisa dibedakan dari nama internal (ada, teruji), egress proxy (Cloud). **Sisa:** jaringan di `RUSTWA_WEBHOOK_ALLOWED_PRIVATE_NETWORKS` terbuka untuk semua tenant |
| T-WH-2 | T | DNS rebinding | S/T | Pin IP hasil validasi untuk koneksi |
| T-WH-3 | S | Penerima tidak bisa memverifikasi asal → webhook palsu ke sistem tenant | S/S | HMAC-SHA256 + timestamp + ID event, panduan verifikasi & anti-replay |
| T-WH-4 | D | Endpoint lambat/mati menahan worker | T/S | Timeout ketat, giliran per tenant dan webhook, paling banyak 100 webhook per tenant, retry terjadwal, auto-disable setelah 24 jam gagal (ada, teruji) |
| T-WH-5 | I | Signing secret bocor | R/S | Terenkripsi, rotasi dengan overlap |
| T-WH-6 | I | Respons body webhook besar disimpan → DoS storage / data sensitif | S/R | Hanya kode status dan latensi yang disimpan; body respons tidak dibaca (ada, teruji) |
| T-WH-7 | I | Isi pesan keluar lewat webhook ke pihak yang tidak berhak membacanya | S/T | Berlangganan `message.*` butuh `message.read`, step-up untuk membuat dan mengubah URL, perubahan masuk audit log. Pengiriman yang tidak lagi dilanggan dibatalkan, dan kirim ulang `message.*` butuh `message.read` (ada, teruji). **Sisa:** webhook tetap aktif setelah pembuatnya keluar dari tenant |
| T-WH-8 | I | Akses dicabut tetapi stream event tetap terbuka | S/S | Akses diperiksa ulang tiap 30 detik, `message.*` butuh `message.read`, jumlah stream dibatasi per pemanggil, tenant, dan proses. Stream dan request latar belakang tidak memperpanjang login yang idle (ada, teruji) |

## 8a. Notifikasi (email & Telegram)

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-NT-1 | I | Token bot Telegram bocor lewat API, log, atau database | S/S | Terenkripsi dengan DEK tenant, tidak pernah dikembalikan, tidak muncul di error, audit log, atau log TRACE (ada, teruji) |
| T-NT-2 | I/E | Koneksi keluar baru disalahgunakan sebagai SSRF | R/S | Host tetap `api.telegram.org`, tanpa redirect dan proxy, root TLS tertanam (ada) |
| T-NT-3 | I | Channel diarahkan ke alamat pihak ketiga | S/S | Izin `notification.manage`, step-up di dashboard, audit log, jeda uji 30 detik (ada). **Sisa:** API key dengan izin itu tidak butuh step-up, dan alamat email disimpan tanpa enkripsi |
| T-NT-4 | D | Semua worker mati, jadi tidak ada peringatan | S/T | Lease basi terdeteksi oleh worker lain (ada, teruji). **Sisa:** pemantauan worker dari luar tetap tugas operator |

## 9. Impor / ekspor kontak

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-IE-1 | D | Zip bomb (xlsx), file raksasa, jutaan baris | S/T | Batas ukuran, baris, rasio dekompresi; parser di task terisolasi dengan batas memori & waktu |
| T-IE-2 | T | CSV/formula injection saat ekspor dibuka di Excel | S/S | Escape sel yang diawali `= + - @ \t \r` |
| T-IE-3 | I | Eksfiltrasi massal oleh orang dalam/akun dicuri | S/K | Rate limit, notifikasi owner, 4-eyes di atas N (default 10.000), link sekali pakai berumur pendek, watermark |
| T-IE-4 | T | Impor tanpa dasar consent untuk blast | T/S | `consent_basis` wajib, default `unknown` tidak bisa dipakai untuk marketing (kebijakan final masih keputusan terbuka) |
| T-IE-5 | E | Path traversal via nama file | R/T | Nama file tidak dipakai sebagai path; simpan dengan ID acak |

## 10. Media & object storage

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-MED-1 | E | Malware/polyglot diunggah lalu disajikan | S/T | Tipe dari magic bytes + allowlist (tanpa HTML, SVG, atau dokumen bermakro), selalu diunduh sebagai lampiran dengan CSP `sandbox` dan `nosniff` (ada, teruji); scan ClamAV opsional yang menolak file bila scanner tidak menjawab (ada). Sisa: domain media terpisah |
| T-MED-2 | I | Akses media tenant lain via URL tebakan | S/T | ID acak, RLS, prefiks tenant di storage, dan tautan bertanda tangan 1 sampai 60 menit yang mati bila file dihapus (ada, teruji). Sisa risiko: siapa pun yang memegang tautan bisa membaca file itu sampai kedaluwarsa, juga dari luar allowlist IP |
| T-MED-3 | D | Decompression/pixel bomb | S/S | Batas 50 megapiksel dan 16.384 piksel per sisi, dibaca dari header; server tidak mendekode gambar (ada, teruji) |
| T-MED-4 | I | Metadata EXIF berisi lokasi | S/R | Belum ada: rencana opsi hapus EXIF per tenant |
| T-MED-5 | D | Banyak unggahan atau unduhan besar menghabiskan memori atau disk | S/T | Batas ukuran per file, 32 file bersamaan per proses dan 8 per tenant, kuota `max_media_bytes`, file tak terpakai dihapus setelah sehari (ada) |
| T-MED-6 | I | Isi file dibaca dari disk, bucket, atau backup yang bocor | R/T | File lokal hanya bisa dibaca akun server (ada). Aplikasi **tidak** mengenkripsi file; andalkan enkripsi disk atau bucket |
| T-MED-7 | E | Path traversal lewat nama file | R/T | Nama tidak pernah menjadi path; objek disimpan dengan ID (ada, teruji) |

## 11. Panel Super Admin

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-ADM-1 | S | Akses panel dari internet publik | S/K | `/admin` hanya via zero-trust/IP allowlist; host/port terpisah opsional |
| T-ADM-2 | E | Penyalahgunaan impersonation | S/T | Terbatas, berbatas waktu, alasan wajib, ditampilkan ke tenant, audit |
| T-ADM-3 | E | Satu admin melakukan aksi destruktif (kill switch global, hapus tenant, rotasi KEK) | R/K | 4-eyes, JIT ≤4 jam, break-glass + alert |
| T-ADM-4 | R | Admin menghapus jejak | R/K | Hash chain per partisi + trigger append-only + `rustwa-server audit verify` (ada); checkpoint HMAC terjadwal di worker (ada); salinan di luar database lewat `audit checkpoint --output` masih tugas operator, dan hanya salinan itu yang membuktikan log ditulis ulang bersama checkpoint-nya |
| T-ADM-5 | I | XSS tersimpan dari data tenant ke admin (privilege tinggi) | S/K | Escape, CSP ketat, Trusted Types |

## 12. AI auto-reply & MCP

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-AI-1 | E | Prompt injection membuat LLM memanggil tool berbahaya | T/T | Tool allowlist, scope tenant + kontak aktif, aksi berdampak butuh konfirmasi manusia |
| T-AI-2 | I | LLM membocorkan data kontak lain/secret | S/T | LLM tanpa kredensial & tanpa akses data lain, filter output, allowlist tautan |
| T-AI-3 | D | Denial-of-wallet (token/putaran tak terbatas) | S/S | Batas token, biaya, putaran per percakapan & tenant |
| T-AI-4 | S | Klien MCP tanpa otorisasi yang tepat | S/T | OAuth 2.1 / API key ber-scope, default read-only, audit per tool call |
| T-AI-5 | I | Data tenant dipakai melatih model penyedia | R/T | DPA, opsi no-training, daftar sub-processor |

## 13. Supply chain & CI/CD

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-SC-1 | T | Crate/paket npm berbahaya atau typosquatting | S/K | cargo-deny/vet/audit, lockfile, `--locked`, npm `ignore-scripts` + cooldown 7 hari, review dependensi baru |
| T-SC-2 | T | Kompromi GitHub Actions (action pihak ketiga, PR fork) | S/K | Actions dipin SHA, permission minimum, workflow ber-secret tidak jalan untuk PR fork, `zizmor` |
| T-SC-3 | S | Binary/image palsu | S/K | cosign + SBOM + provenance (SLSA L3), `install.sh` verifikasi tanda tangan |
| T-SC-4 | I | Secret bocor di repo/log CI | S/T | gitleaks, OIDC ke cloud tanpa secret jangka panjang |
| T-SC-5 | E | Kode berbahaya masuk lewat review lemah | S/T | Branch protection, signed commits, CODEOWNERS, review dua orang untuk crate sensitif |
| T-SC-6 | I | Kunci tanda tangan lisensi dicuri | R/K | Tidak pernah di CI; offline/HSM; rencana kompromi kunci |

## 14. Backup & restore

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-BK-1 | T/D | Ransomware menghapus/mengenkripsi backup | S/K | Object Lock immutable, akun terpisah, kredensial write-only dari produksi |
| T-BK-2 | I | Backup curian dibaca | S/T | Enkripsi backup; data sensitif terenkripsi DEK yang dibungkus KEK, dan KEK tidak ada di backup. Sisa risiko: pemegang backup **dan** master key bisa membuka DEK, termasuk yang sudah di-shred setelah backup dibuat |
| T-BK-3 | D | Backup tidak bisa di-restore saat dibutuhkan | S/K | Restore otomatis terverifikasi (Cloud mingguan), latihan ransomware |
| T-BK-4 | E | Restore ke lingkungan yang masih terkompromi | R/T | Runbook: restore ke lingkungan bersih, rotasi kredensial & KEK |
| T-BK-5 | T | Perubahan diam-diam konfigurasi backup/retensi | R/T | 4-eyes, alert, audit |

## 15. Kunci enkripsi & integritas audit

Prosedur operasi dan batasnya: [key-management.md](../key-management.md).

| ID | STRIDE | Ancaman | K/D | Mitigasi |
| --- | --- | --- | --- | --- |
| T-CRY-1 | T | Ciphertext dipindah ke tenant, tabel, kolom, atau record lain | S/T | AAD mengikat keempatnya plus header; DEK terbungkus diikat ke ID, tenant, kegunaan, dan versinya (ada, teruji) |
| T-CRY-2 | I | Kunci bocor lewat log atau `Debug` | S/K | Tipe kunci tanpa `Debug` yang membocorkan, `zeroize`, error tanpa material kunci (ada) |
| T-CRY-3 | I | Data tenant terhapus dipulihkan dari backup/WAL memakai master key | R/T | Shredding di database aktif (ada). Sisa risiko sampai backup kedaluwarsa atau master key lama dihancurkan |
| T-CRY-4 | D | Master key hilang atau diganti tanpa rewrap | S/K | Sidik jari KEK per DEK memberi error jelas; salinan offline. Server menolak start bila ada DEK yang tidak bisa dibuka; `keys rewrap` mengganti master key dengan kunci lama sebagai kunci sekunder |
| T-CRY-5 | T/R | Entri audit diubah, dihapus, ditukar, atau dipotong | S/T | Hash chain + checkpoint HMAC (ada, teruji). Tanpa salinan checkpoint di luar database, penulis DB penuh bisa menulis ulang log |
| T-CRY-6 | R | Entri audit palsu ditambahkan lewat role aplikasi yang dikuasai | S/S | Diterima untuk saat ini: rantai membuktikan urutan dan keutuhan, bukan kebenaran isi |
| T-CRY-7 | D | Append audit per partisi berjalan bergantian; banjir login gagal memperlambat aksi platform | S/S | Rate limit login; entri audit ditulis dekat commit agar kunci singkat |

---

## Ancaman sisa / keputusan yang dibutuhkan

- Kebijakan kontak `unknown` consent memengaruhi T-IE-4.
- Apakah Cloud mengizinkan provider unofficial memengaruhi T-PW-*.
- Penyedia KMS Cloud memengaruhi T-PW-1, T-PC-1 dan attack tree A2.
- Risiko ToS/pemblokiran nomor (T-PW-6) **tidak bisa dimitigasi secara teknis**; diterima dengan disclosure ke pengguna.
