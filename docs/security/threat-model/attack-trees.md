# Attack Trees - 3 Aset Teratas

> Draf v0.1 - perlu persetujuan Security Owner (belum ditunjuk). Notasi: **[OR]** salah satu cabang cukup; **[AND]** semua cabang dibutuhkan. Setiap daun diberi mitigasi (→) dan ID ancaman terkait di [stride-per-component.md](stride-per-component.md).

## AT-1: Mengambil alih nomor WhatsApp pelanggan (A1 - kunci sesi WA & token Meta)

```
GOAL: Penyerang memakai sesi/nomor WhatsApp tenant
[OR]
├── 1. Mencuri kunci sesi terenkripsi lalu mendekripsinya
│   [AND]
│   ├── 1.1 Mendapat ciphertext [OR]
│   │   ├── 1.1.1 Dump DB via SQL injection          → sqlx query terparameter, SAST (T-API-*)
│   │   ├── 1.1.2 Akses langsung PostgreSQL terekspos → Compose tanpa port DB, pg_hba, doctor (ACT1)
│   │   ├── 1.1.3 Backup dicuri                        → enkripsi backup, akun terpisah (T-BK-2)
│   │   └── 1.1.4 Orang dalam dengan akses DB          → JIT, audit, tanpa akses baca default (ACT5)
│   └── 1.2 Mendapat KEK/DEK [OR]
│       ├── 1.2.1 File KEK ikut ter-backup/terbaca    → KEK di luar backup DB, izin 0600 (AT-2)
│       ├── 1.2.2 KEK di env var/log                   → dilarang; startup cek; redaksi log
│       └── 1.2.3 Kompromi proses worker (RCE)         → lihat cabang 2
├── 2. Membaca kunci dari memori worker pemegang lease
│   [OR]
│   ├── 2.1 RCE via bug parser pesan provider          → audit unsafe, fuzzing, isolasi (T-PW-3)
│   ├── 2.2 Dependensi `whatsapp-rust` terkompromi     → pin, vendor, cargo vet, review 2 orang (T-PW-2)
│   └── 2.3 Akses host/container                       → non-root, read-only FS, drop caps, seccomp
├── 3. Mengekspor kunci lewat fitur produk
│   [OR]
│   ├── 3.1 Endpoint/CLI ekspor sesi                    → TIDAK ADA fitur ekspor (by design)
│   ├── 3.2 Diagnostik/log memuat material kunci        → redaksi, larang `tracing-pii` (T-PW-4)
│   └── 3.3 Admin platform via impersonation            → impersonation tidak memberi akses kunci (T-ADM-2)
├── 4. Membajak proses pairing
│   [OR]
│   ├── 4.1 Mencegat QR/pairing code                    → hanya via SSE/WS ke klien berwenang, kedaluwarsa (T-SES-2)
│   └── 4.2 Tenant jahat membuat sesi di tenant lain (IDOR) → RLS + permission `session.connect` (T-API-6)
└── 5. Mencuri token Meta
    [OR]
    ├── 5.1 Dari DB/backup (lihat 1)
    ├── 5.2 Dari respons API/log                         → tidak pernah dikembalikan; redaksi (T-PC-1)
    └── 5.3 Dari akun Meta Business tenant               → di luar cakupan; edukasi 2FA tenant
```

**Deteksi:** sesi aktif dari dua worker (fencing), lonjakan pengiriman tak biasa per sesi, login sesi WA dari perangkat baru (event provider), honeytoken.

## AT-2: Mendapatkan master key / KEK (A2)

```
GOAL: Penyerang memegang KEK (membuka semua DEK)
[OR]
├── 1. Self-host: membaca file KEK
│   [OR]
│   ├── 1.1 Izin file longgar / file di dalam image   → cek izin saat startup (fail closed), doctor --security
│   ├── 1.2 Path traversal / LFI di aplikasi          → tidak ada endpoint baca file; path dari config saja
│   ├── 1.3 KEK ikut di backup bersama DB             → dokumentasi: simpan terpisah; doctor memperingatkan
│   └── 1.4 Akses root ke host                        → hardening VPS, SSH key-only, patch (operator)
├── 2. Cloud: menyalahgunakan KMS
│   [OR]
│   ├── 2.1 Kredensial IAM bocor (CI, dev)            → OIDC tanpa secret jangka panjang, akun terpisah
│   ├── 2.2 Orang dalam memanggil Decrypt             → JIT, audit KMS, 4-eyes untuk rotasi/kebijakan
│   └── 2.3 Kompromi node aplikasi → pakai identitas node untuk unwrap DEK
│       → batas: hanya DEK, tidak mengekspor KEK; rate limit & alert pola unwrap massal
├── 3. KEK bocor lewat log/env/diagnostik
│   → KEK tidak pernah dari env var biasa, tipe secret tanpa Debug, redaksi
└── 4. Kunci lemah / dapat ditebak
    → dibangkitkan CSPRNG 256-bit oleh `rustwa` (bukan diketik operator)
```

**Respons:** rotasi KEK (rewrap DEK tanpa downtime), rotasi kredensial provider, runbook "kompromi kunci".

## AT-3: Eksfiltrasi data kontak & isi pesan (A3)

```
GOAL: Penyerang memperoleh data kontak/pesan tenant (massal atau tenant lain)
[OR]
├── 1. Akses lintas tenant
│   [OR]
│   ├── 1.1 IDOR di endpoint                         → permission per handler, matriks otorisasi (T-API-6)
│   ├── 1.2 Query tanpa filter tenant                → RLS FORCE fail-closed (T-TEN-1)
│   ├── 1.3 Konteks tenant bocor di pool            → SET LOCAL (T-TEN-2)
│   └── 1.4 Media via URL tebakan                    → signed URL + prefiks tenant (T-MED-2)
├── 2. Menyalahgunakan fitur ekspor sah
│   [AND]
│   ├── 2.1 Mendapat akun/API key dengan `contact.export` [OR]
│   │   ├── credential stuffing / phishing         → 2FA, passkey, rate limit (T-AUTH-1/2)
│   │   └── API key bocor                           → scope, IP allowlist, alert ASN baru (T-API-1)
│   └── 2.2 Lolos kontrol ekspor                     → 4-eyes > N kontak, notifikasi owner, link sekali pakai, watermark (T-IE-3)
├── 3. Dump database / backup (lihat AT-1 cabang 1.1)
│   → data sensitif opsional terenkripsi; backup terenkripsi
├── 4. Orang dalam platform
│   [OR]
│   ├── 4.1 Query langsung ke produksi              → JIT, sesi terekam, tanpa akses baca default
│   └── 4.2 Impersonation                           → terbatas, terlihat tenant, audit (T-ADM-2)
├── 5. Lewat AI auto-reply
│   → prompt injection tidak bisa membaca kontak lain: tool ter-scope kontak aktif (T-AI-1/2)
└── 6. Lewat webhook/integrasi
    [OR]
    ├── 6.1 Tenant mengarahkan webhook ke penyerang (akun dicuri) → audit perubahan webhook, notifikasi
    └── 6.2 SSRF untuk membaca layanan internal      → SSRF guard (T-WH-1)
```

**Deteksi:** lonjakan ekspor/`SELECT` massal, 401/403/404 berurutan (probing IDOR), pelanggaran RLS (alert kritis), honeytoken kontak umpan menerima pesan.
