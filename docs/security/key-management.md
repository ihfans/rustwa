# Operasi Kunci dan Integritas Audit

Untuk operator self-host. Desain: [ADR-0004](../adr/0004-key-hierarchy-envelope-encryption.md).

## Kunci yang ada

Satu file, `RUSTWA_MASTER_KEY_FILE` (base64 dari 32 byte), menjadi asal semua kunci:

| Turunan | Dipakai untuk | Tersimpan di database? |
| --- | --- | --- |
| KEK (HKDF) | Membungkus DEK per tenant dan DEK platform | Tidak, hanya sidik jarinya |
| Kunci checkpoint audit (HKDF) | HMAC checkpoint audit | Tidak, hanya ID-nya |
| Kunci backup (SHA-256 berlabel) | Mengenkripsi file `.rwbk` | Tidak |

DEK tersimpan di `encryption_keys` hanya dalam bentuk terbungkus. DEK platform dibuat saat orang pertama menyiapkan aplikasi autentikator (TOTP); sejak itu kehilangan master key berarti semua orang harus menyiapkan ulang aplikasi autentikatornya.

## Mencadangkan master key

- **Kehilangan file ini berarti kehilangan semua data terenkripsi dan semua backup `.rwbk`.** Tidak ada jalur pemulihan.
- Simpan minimal dua salinan offline (mis. brankas dan password manager organisasi), terpisah dari backup database. Siapa pun yang memegang backup dan master key bisa membaca semuanya.
- Jalankan `rustwa-server backup` dengan role `rustwa_backup`. Role `rustwa_app` tunduk pada RLS, sehingga `pg_dump` dengannya tidak bisa membaca semua tenant.
- Uji salinannya: `rustwa-server backup-decrypt --key-file <salinan> --input <file.rwbk> --output <tujuan>`.
- Simpan master key lama selama masih ada backup atau checkpoint yang dibuat dengannya.

## Mengganti master key (rewrap)

Rewrap membuka setiap DEK dengan KEK lama lalu membungkusnya dengan KEK baru, dalam satu transaksi. Data tidak dienkripsi ulang.

> **Belum ada perintah CLI untuk rewrap.** Fungsinya tersedia sebagai `rustwa_storage::encryption_keys::rewrap_all`. Selama perintahnya belum ada, **jangan mengganti file master key pada instance yang sudah punya baris di `encryption_keys`**: DEK lama tidak akan bisa dibuka. Mengembalikan file lama memulihkannya.

Urutan yang harus dipenuhi perintah itu nanti:

1. Buat backup, dan pastikan salinan master key lama aman.
2. Hentikan semua proses `rustwa-server`. Proses hanya memegang satu KEK; yang masih berjalan dengan KEK lama akan gagal membuka DEK, dan DEK baru buatannya terbungkus KEK lama.
3. Jalankan rewrap dengan kunci lama dan baru. Satu DEK yang gagal membatalkan semuanya, dan mengulang rewrap aman.
4. Ganti file master key, jalankan server, lalu buat checkpoint baru dengan `--key-file <baru> --key-file <lama>`.

Rewrap **tidak** menolong bila penyerang sudah punya KEK lama dan salinan database: mereka sudah bisa membuka DEK-nya. Rotasi juga DEK dan kredensial yang dilindunginya.

## Rotasi DEK dan crypto-shredding

- Rotasi membuat DEK baru untuk data baru. DEK lama berstatus `retiring` dan tetap bisa membaca data lama; data lama belum dienkripsi ulang otomatis.
- Shredding menghapus semua DEK terbungkus milik tenant. Tidak bisa dibatalkan, dan tenant itu tidak bisa lagi mendapat DEK baru.

**Batas shredding.** DEK terbungkus yang dihapus masih ada di backup lama, arsip WAL, dan halaman tabel sampai `VACUUM`. Dengan master key, salinan itu masih bisa dibuka. Data baru benar-benar hilang setelah semua backup dan WAL dari sebelum shredding kedaluwarsa, atau setelah master key diganti dan **semua** salinan master key lama dihancurkan (backup `.rwbk` lama lalu ikut tidak terbaca). Jangan menjanjikan penghapusan dari backup sebelum salah satunya terpenuhi.

## Audit log

```bash
rustwa-server audit verify                                   # rantai + checkpoint di database
rustwa-server audit checkpoint --output /mnt/worm/audit.jsonl
rustwa-server audit verify --checkpoint-file /mnt/worm/audit.jsonl --require-checkpoints
```

`verify` keluar dengan kode bukan nol dan menyebut entri rusak pertama. Tanpa master key, hash chain tetap diperiksa dan keluaran menyatakan checkpoint tidak diperiksa; exit code-nya tetap nol kecuali `--require-checkpoints` dipakai. Gunakan flag itu untuk pemantauan otomatis.

Checkpoint **tidak dibuat otomatis**. Jadwalkan `audit checkpoint` (cron/systemd timer) dan simpan file keluarannya di tempat yang tidak bisa ditulis oleh server database, idealnya WORM/Object Lock.

| Penyerang punya | Yang masih bisa dilakukan tanpa terdeteksi |
| --- | --- |
| Hak role aplikasi (`rustwa_app`) | Menambah entri palsu. Tidak bisa mengubah atau menghapus entri |
| Tulis penuh ke database, tanpa master key | Mengubah atau memotong entri **setelah** checkpoint terakhir. Bila checkpoint di database ikut dihapus dan tidak ada salinan luar, seluruh rantai bisa ditulis ulang |
| Database dan master key | Menulis ulang seluruh log dan menandatangani checkpoint baru. Hanya salinan checkpoint lama di luar jangkauannya yang membuktikan perubahan |

Checkpoint memakai HMAC, bukan tanda tangan kunci publik: siapa pun yang bisa memverifikasinya juga bisa membuatnya. Checkpoint membuktikan integritas bagi operator, bukan bagi pihak ketiga.

Entri yang ditulis sebelum hash chain aktif tidak punya hash dan dilaporkan sebagai `UNVERIFIED`. Hanya jumlahnya yang dijaga; perubahan isinya tidak terdeteksi.
