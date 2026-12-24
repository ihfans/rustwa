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
- Jalankan `rustwa-server backup` dengan role `rustwa_backup` (`DATABASE_URL` berisi role itu). Role lain tunduk pada RLS dan ditolak sebelum `pg_dump` dimulai, sehingga tidak pernah ada backup yang isinya hanya sebagian. Perintah ini butuh `pg_dump` di mesin yang menjalankannya; image Docker RustWa tidak memuatnya.
- Uji salinannya: `rustwa-server backup-decrypt --key-file <salinan> --input <file.rwbk> --output <tujuan>`.
- Simpan master key lama selama masih ada backup atau checkpoint yang dibuat dengannya.

Memulihkan backup ke database baru:

```bash
psql -d <db> -f deploy/postgres/roles.sql              # sebagai superuser
rustwa-server backup-decrypt --input <file.rwbk> --output rustwa.dump [--key-file <kunci saat backup dibuat>]
pg_restore --no-owner --exit-on-error -d <db> rustwa.dump   # sebagai rustwa_migrator
psql -d <db> -f deploy/postgres/roles.sql              # sekali lagi: hak akses tidak ikut di dalam backup
```

`rustwa.dump` tidak terenkripsi; hapus setelah selesai. Bila backup dibuat sebelum master key diganti, DEK di dalamnya masih terbungkus kunci lama: isi `RUSTWA_SECONDARY_MASTER_KEY_FILE` dengan kunci lama, lalu jalankan `rustwa-server keys rewrap`.

## Mengganti master key (rewrap)

Rewrap membuka setiap DEK dengan KEK lama lalu membungkusnya dengan KEK baru. Data tidak dienkripsi ulang, dan server tetap berjalan.

`RUSTWA_SECONDARY_MASTER_KEY_FILE` adalah master key kedua yang **hanya membuka**. DEK baru dan checkpoint baru selalu memakai `RUSTWA_MASTER_KEY_FILE`.

1. Buat backup, buat kunci baru (`openssl rand -base64 32`, izin `0600`), dan cadangkan kedua file.
2. **Siapkan.** Di semua proses: `RUSTWA_MASTER_KEY_FILE` tetap kunci lama, `RUSTWA_SECONDARY_MASTER_KEY_FILE` = kunci baru. Restart satu per satu. Dengan satu proses saja, langkah ini boleh dilewati.
3. **Tukar.** Di semua proses: `RUSTWA_MASTER_KEY_FILE` = kunci baru, `RUSTWA_SECONDARY_MASTER_KEY_FILE` = kunci lama. Restart satu per satu.
4. Jalankan `rustwa-server keys rewrap` dengan konfigurasi yang sama seperti langkah 3.
5. Periksa `rustwa-server keys status`. Bila hasilnya "everything uses the current master key", hapus `RUSTWA_SECONDARY_MASTER_KEY_FILE` dan restart satu per satu.
6. Simpan kunci lama secara offline selama backup lama atau checkpoint lama masih dibutuhkan.

Langkah 2 perlu karena proses yang belum mengenal kunci baru tidak bisa membuka DEK yang dibuat atau dibungkus ulang dengannya. Rewrap tidak bisa melihat proses mana yang masih memakai konfigurasi lama. Proses seperti itu gagal membuka DEK sampai di-restart, dan DEK baru buatannya masih terbungkus kunci lama; `keys status` menampilkannya dan rewrap ulang memperbaikinya.

Sifat `keys rewrap`:

- Berjalan per kelompok 100 DEK, masing-masing satu transaksi. Bila terputus, jalankan lagi: ia melanjutkan sisanya. Menjalankannya dua kali aman.
- Menolak sebelum mengubah apa pun bila ada DEK yang terbungkus master key yang tidak dimuat.
- DEK yang rusak dilaporkan dan dibiarkan, sisanya tetap diproses, dan exit code bukan nol. Jangan buang kunci lama dalam keadaan ini.
- Menandatangani ulang ujung audit log dengan kunci baru, setelah checkpoint lama diperiksa dengan kunci lama.
- Menulis entri audit `encryption_keys.rewrap_started` dan `encryption_keys.rewrap_finished`. Keluaran dan audit hanya memuat sidik jari dan jumlah, bukan kunci.

Server menolak berjalan bila master key yang dimuat tidak bisa membuka semua DEK yang tersimpan. Bila kunci itu memang hilang selamanya, `RUSTWA_ALLOW_UNREADABLE_KEYS=true` tetap menjalankannya; data yang dilindungi kunci itu tetap tidak terbaca, dan DEK aktif yang tidak terbaca belum bisa diganti lewat CLI.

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

Worker membuat checkpoint di database setiap `RUSTWA_AUDIT_CHECKPOINT_INTERVAL_SECS` detik (default 3600, 0 = mati), satu kali per interval berapa pun jumlah worker, dan hanya untuk rantai yang bertambah. Worker hanya memeriksa entri sesudah checkpoint terakhir; perubahan pada entri yang lebih lama ditemukan oleh `audit verify`, jadi jadwalkan juga perintah itu. Rantai yang rusak tidak ditandatangani dan dicatat sebagai error di log; rantai lain tetap berjalan.

Checkpoint di database saja tidak cukup: penulis database penuh bisa menghapusnya. Tetap jadwalkan `audit checkpoint --output` (cron/systemd timer) dan simpan file keluarannya di tempat yang tidak bisa ditulis oleh server database, idealnya WORM/Object Lock. Perintah itu memeriksa seluruh rantai, lalu menambahkan checkpoint terakhir setiap rantai ke file, termasuk yang dibuat worker. Perintah itu menolak menandatangani bila log bertentangan dengan salinan yang sudah ada di file.

Penyerang yang menghapus checkpoint di database lalu menulis ulang log akan mendapat checkpoint baru dari worker pada interval berikutnya. Sejak saat itu database terlihat utuh, juga di panel admin. Worker mencatat peringatan `first checkpoint for an audit log that is not new`, tetapi hanya salinan di luar database yang membuktikannya.

**Setelah master key diganti**, checkpoint lama hanya bisa diperiksa dengan kunci lama. Tanpa kunci itu tanda tangannya dilaporkan `NOT CHECKED`, tetapi isinya tetap dibandingkan dengan rantai. Bila cocok, `--require-checkpoints` tetap lolos selama checkpoint dari kunci baru menjamin entri yang sama. Bila bertentangan, verifikasi gagal; muat kunci lama untuk mengetahui apakah log atau checkpoint itu yang dipalsukan. Untuk memeriksa semuanya: `audit verify --key-file <baru> --key-file <lama>`. Bila checkpoint terakhir ditandatangani kunci yang tidak dimuat, checkpoint baru ditolak; bila kunci itu hilang, `audit checkpoint --accept-unchecked` memulai lagi dari keadaan sekarang.

| Penyerang punya | Yang masih bisa dilakukan tanpa terdeteksi |
| --- | --- |
| Hak role aplikasi (`rustwa_app`) | Menambah entri palsu. Tidak bisa mengubah atau menghapus entri |
| Tulis penuh ke database, tanpa master key | Mengubah atau memotong entri **setelah** checkpoint terakhir. Bila checkpoint di database ikut dihapus dan tidak ada salinan luar, seluruh rantai bisa ditulis ulang |
| Database dan master key | Menulis ulang seluruh log dan menandatangani checkpoint baru. Hanya salinan checkpoint lama di luar jangkauannya yang membuktikan perubahan |

Checkpoint memakai HMAC, bukan tanda tangan kunci publik: siapa pun yang bisa memverifikasinya juga bisa membuatnya. Checkpoint membuktikan integritas bagi operator, bukan bagi pihak ketiga.

Entri yang ditulis sebelum hash chain aktif tidak punya hash dan dilaporkan sebagai `UNVERIFIED`. Hanya jumlahnya yang dijaga; perubahan isinya tidak terdeteksi.
