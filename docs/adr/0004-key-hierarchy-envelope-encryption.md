# ADR-0004: Hierarki kunci & envelope encryption (KEK → DEK per tenant), KMS awal `file`

- **Status:** Accepted (provisional)
- **Tanggal:** 2026-12-22
- **Pengambil keputusan:** Tim engineering RustWa; perlu persetujuan Security Owner (belum ditunjuk)
- **Terkait:** ADR-0003

## Konteks dan Masalah

RustWa menyimpan rahasia bernilai tinggi: kunci sesi WhatsApp (unofficial), token Meta, secret webhook, TOTP, config kanal notifikasi, dan (opsional) isi pesan & field kontak sensitif. Dump database yang dicuri tidak boleh membuka rahasia tersebut. Penghapusan tenant harus bisa dilakukan dengan crypto-shredding. Bagaimana struktur kunci dan abstraksi KMS-nya?

## Pendorong Keputusan

- Assume breach: dump DB tanpa KEK tidak berguna.
- Self-host tanpa KMS cloud harus tetap aman dan mudah.
- Cloud membutuhkan KMS/HSM, BYOK/HYOK untuk Enterprise.
- Crypto agility: algoritma/kunci bisa diganti tanpa migrasi besar.
- Rotasi KEK tanpa downtime (cukup rewrap DEK).

## Opsi yang Dipertimbangkan

1. **Envelope encryption**: KEK (KMS/file) → DEK per tenant (+ DEK platform) → data; KMS provider awal `file`.
2. Satu master key langsung mengenkripsi semua data.
3. Enkripsi tingkat disk/DB saja (TDE, `pgcrypto`).

## Hasil Keputusan

Opsi 1, di crate `rustwa-crypto`.

```
KEK (root)  ── provider KMS: file (self-host, v1) | aws-kms | gcp-kms | vault (nanti)
  └── DEK per tenant (+ DEK platform)  ── disimpan "wrapped" di tabel encryption_keys
        └── data: kredensial provider, sesi WA, secret webhook, TOTP, config kanal,
                  (opsional) isi pesan & field kontak sensitif
```

- **Trait** `KeyManagementProvider { wrap(dek) / unwrap(wrapped) / key_ref() }`; penerapan awal `FileKms`: KEK 256-bit dibaca dari **file secret** (izin `0600`, path dari konfigurasi, mis. `RUSTWA_KEK_FILE`), **bukan** variabel lingkungan biasa. Startup gagal (fail closed) bila file hilang/izin terlalu longgar di mode production.
- **AEAD**: AES-256-GCM atau XChaCha20-Poly1305 dari RustCrypto/`aws-lc-rs` (keputusan final di pengerjaan Fase 2; nonce acak 192-bit memudahkan XChaCha20). AAD mengikat ciphertext ke konteks (`tenant_id`, tabel, kolom, `id` record) untuk mencegah pemindahan ciphertext antar record/tenant.
- **Format ciphertext** (crypto agility): `version || alg_id || key_id || nonce || ciphertext||tag`, atau kolom terpisah `key_id`, `key_version`, `alg`. `key_id` merujuk `encryption_keys.id`.
- Tabel `encryption_keys`: `scope` (platform/tenant), `tenant_id`, `purpose`, `kms_provider`, `kms_key_ref`, `wrapped_dek`, `version`, `algorithm`, `status` (active/retiring/destroyed).
- **Rotasi KEK**: unwrap semua DEK dengan KEK lama, rewrap dengan KEK baru (`rustwa-server keys rewrap`, per kelompok, tanpa downtime). **Rotasi DEK**: DEK baru `active`, lama `retiring`; data dienkripsi ulang bertahap.
- **Crypto-shredding**: hapus tenant/right-to-erasure → DEK tenant `destroyed` (wrapped DEK dihapus) → data di database aktif tidak terbaca lagi. Salinan DEK terbungkus di backup/WAL lama tetap bisa dibuka dengan master key sampai backup itu kedaluwarsa atau semua salinan master key lama dihancurkan (lihat [`key-management.md`](../security/key-management.md)).
- Kunci sesi WhatsApp & token Meta **tidak pernah bisa diekspor**; hanya didekripsi di memori worker pemegang lease sesi, dibungkus `secrecy`/`zeroize`.
- DEK yang sudah di-unwrap boleh di-cache di memori dengan TTL pendek; tidak pernah ditulis ke disk/log.
- Cloud: KMS/HSM (penyedia belum diputuskan); BYOK/HYOK menambah provider KMS per tenant.

### Konsekuensi

- **Baik:** dump DB atau backup curian tanpa KEK tidak membuka rahasia; rotasi KEK murah; crypto-shredding mendukung right to erasure, dengan batas retensi backup di atas.
- **Buruk:** kehilangan file KEK = kehilangan semua data terenkripsi → backup KEK terpisah (offline) wajib didokumentasikan di runbook; server mengecek izin file saat startup.
- **Buruk:** kolom terenkripsi tidak bisa di-query/di-index langsung (perlu blind index/HMAC bila pencarian dibutuhkan, mis. untuk field kontak terenkripsi).
- **Perlu dipantau:** performa unwrap saat banyak tenant aktif (cache DEK).

### Konfirmasi

- Unit test: round-trip enkripsi; AAD salah → gagal; `key_id` tidak dikenal → error; rewrap KEK tidak mengubah plaintext.
- Test: tidak ada secret plaintext di log (`tracing` redaction), tipe secret tidak `Debug`-able secara bocor.
- Review dua orang wajib untuk `rustwa-crypto`.

## Pro dan Kontra Opsi

### Satu master key

- Baik: sederhana.
- Buruk: rotasi = enkripsi ulang seluruh data; tidak ada crypto-shredding per tenant; tidak mendukung BYOK.

### TDE / `pgcrypto` saja

- Baik: transparan bagi aplikasi.
- Buruk: tidak melindungi dari pembaca dengan akses DB (dump via SQL, role aplikasi bocor); kunci `pgcrypto` lewat query bisa bocor ke log server.

## Informasi Lain

Tinjau ulang saat memilih penyedia KMS Cloud dan saat menambah BYOK (Fase 10).
