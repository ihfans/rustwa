# ADR-0005: Abstraksi provider WhatsApp dengan capability model dan isolasi provider unofficial

- **Status:** Accepted (provisional) - bentuk trait final sejak Fase 3 (2026-12-24)
- **Tanggal:** 2026-12-22, diperbarui 2026-12-24
- **Pengambil keputusan:** Tim engineering RustWa
- **Terkait:** ADR-0001, ADR-0008

## Konteks dan Masalah

RustWa mendukung beberapa jalur koneksi: Cloud API resmi Meta, adapter WhatsApp Web multi-device unofficial, sandbox/mock, dan kelak BSP lain/Telegram/email/SMS. Kemampuan tiap provider berbeda (template, tombol interaktif, grup, reaksi). Bagaimana layanan aplikasi (messaging, campaigns, session) tetap tidak bergantung pada provider tertentu, tanpa memberi "sukses palsu" untuk fitur yang tidak didukung?

## Pendorong Keputusan

- Layanan aplikasi tidak boleh tahu detail protokol provider.
- Fitur tak didukung → `CAPABILITY_NOT_SUPPORTED`, bukan sukses palsu.
- Provider unofficial harus terisolasi: crate terpisah, feature flag Cargo, kill switch global & per tenant, dependensinya tidak bocor ke provider resmi.
- Migrasi sesi unofficial → resmi semudah mungkin (kontak/template/riwayat tetap).
- Provider sandbox untuk test & developer.

## Opsi yang Dipertimbangkan

1. **Trait provider + capability set yang dideklarasikan + registry**, setiap provider di crate sendiri, unofficial di balik feature flag.
2. Enum `match provider_type` di setiap layanan.
3. Provider sebagai proses/plug-in eksternal (gRPC/WASM) sejak awal.

## Hasil Keputusan

Opsi 1.

- Crate `rustwa-provider`: trait, tipe netral, registry, sandbox, dan test kontrak. Bentuk final (`BoxFuture` = future ter-box, agar trait bisa dipakai sebagai `dyn` tanpa dependensi tambahan):
  ```rust
  pub trait Provider: Send + Sync {
      fn provider_type(&self) -> ProviderType;       // cloud_official | web_unofficial | sandbox
      fn capabilities(&self) -> CapabilitySet;
      fn connect(&self, request: ConnectRequest) -> BoxFuture<'_, Result<Connected, ProviderError>>;
  }                                                  // Connected = Arc<dyn Connection> + EventStream

  pub trait Connection: Send + Sync {
      fn status(&self) -> ConnectionStatus;
      fn send<'a>(&'a self, message: &'a OutboundMessage) -> BoxFuture<'a, SendOutcome>;
      fn disconnect(&self, mode: DisconnectMode) -> BoxFuture<'_, Result<(), ProviderError>>;
  }

  pub enum SendOutcome { Accepted(Accepted), NotSent(ProviderError), Unknown(UnknownOutcome) }
  ```
- **Hasil kirim bukan `Result`.** `NotSent` hanya bila pesan pasti tidak keluar. Timeout, koneksi putus saat menunggu, atau jawaban tak jelas = `Unknown`, sehingga `?` tidak bisa mengubahnya menjadi gagal atau sukses. `Unknown` tidak pernah di-retry buta; rekonsiliasi lewat `client_ref`/`external_id` pada `DeliveryUpdate`.
- **Siklus hidup koneksi:** `connect` kembali segera setelah koneksi berjalan sendiri; pairing dan kemajuan datang sebagai event. Koneksi berakhir karena `disconnect`, `CancellationToken`, di-drop, atau pihak lain; semua kirim yang tertunda dijawab, dan aliran event selalu ditutup tepat satu `Closed(alasan)` (dijamin `EventStream`, termasuk bila provider panic). Koneksi tidak dipakai ulang.
- **Layanan aplikasi hanya memakai `ProviderRegistry` dan `ProviderConnection`.** Keduanya memeriksa isi pesan, capability, dan kill switch sebelum memanggil provider, dan membatasi waktu setiap panggilan. Dengan begitu aturan ini tidak bergantung pada disiplin tiap adapter.
- **Capability** (nama stabil): `send_text`, `send_media`, `send_location`, `send_contact`, `templates`, `interactive_buttons`, `reactions`, `replies`, `groups`, `receive_messages`, `read_receipts`, `pairing_qr`, `pairing_code`. Fase 4 juga memeriksanya sebelum enqueue dan menampilkannya di API/dashboard.
- **`ProviderError`** hanya memuat kode, alasan statis, kode angka provider, dan waktu tunggu; tidak ada teks bebas, jadi adapter tidak bisa membocorkan nomor, token, atau respons server. Kelasnya:

  | Kelas | Kode |
  | --- | --- |
  | `retryable` | `SESSION_NOT_CONNECTED`, `PROVIDER_RATE_LIMITED`, `PROVIDER_UNAVAILABLE`, `PROVIDER_TIMEOUT` |
  | `permanent` | `PROVIDER_DISABLED`, `CAPABILITY_NOT_SUPPORTED`, `VALIDATION_ERROR`, `SESSION_LOGGED_OUT`, `PROVIDER_AUTH_FAILED`, `MESSAGE_REJECTED`, `RECIPIENT_UNREACHABLE` |
  | `unknown` | `RESULT_UNKNOWN` (HTTP 409, bukan 5xx, karena banyak klien otomatis mengulang 5xx) |

- **Kill switch:** trait `ProviderSwitch` ditanya saat connect dan saat setiap send, dengan tipe provider, tenant, dan sesi. Status yang tidak terbaca dianggap mati (retryable). Mematikan switch tidak menutup koneksi yang sudah terbuka; itu dilakukan supervisor sesi pada perpanjangan lease berikutnya. Penyimpanan switch (global, tenant, region) menyusul.
- **Diagnostik** hanya berisi enum dan penghitung, aman ditampilkan. Data pribadi, isi pesan, data pairing, dan kredensial dibungkus tipe yang `Debug`-nya `[REDACTED]`.
- **Media** diserahkan sebagai byte, tidak pernah sebagai URL, agar provider tidak menjadi jalur SSRF.
- **Sandbox** adalah modul di `rustwa-provider` (tanpa dependensi tambahan), dan hanya aktif bila didaftarkan ke registry. Skenario dipicu nomor `+999...` yang didokumentasikan di modulnya; hasilnya deterministik.
- Registry ada di `rustwa-provider`, bukan `rustwa-session`: ia tidak butuh database. `rustwa-session` memuat repository `provider_accounts` dan `sessions`.
- Crate terpisah: `rustwa-provider-cloud` (Meta Cloud API), `rustwa-provider-web` (unofficial, `whatsapp-rust`).
- `rustwa-provider-web` hanya ter-link bila feature Cargo `provider-web` di `apps/rustwa-server` aktif. Tipe dari `whatsapp-rust` **tidak boleh** muncul di API publik crate lain (adapter menerjemahkan ke tipe netral).
- Penyimpanan state sesi provider (mis. kunci Signal untuk unofficial) lewat trait storage milik RustWa yang mengenkripsi dengan DEK tenant (ADR-0004), bukan file SQLite bawaan pustaka. Kredensial kecil lewat event `CredentialsUpdated`.

### Konsekuensi

- **Baik:** provider baru/mock bisa ditambah tanpa mengubah layanan aplikasi (kriteria keluar Fase 3).
- **Baik:** build tanpa provider unofficial dimungkinkan (mis. untuk region/kepatuhan tertentu).
- **Buruk:** abstraksi bisa menjadi "penyebut terkecil" - fitur khusus provider butuh capability flag + tipe payload opsional.
- **Perlu dipantau:** jangan bocorkan tipe/error pustaka pihak ketiga melewati batas adapter.

### Konfirmasi

- Setiap provider menjalankan `rustwa_provider::contract::run` (feature `test-support`). Sandbox dan satu provider kecil yang hanya ada di test sudah lulus, dengan kode aplikasi yang sama; varian yang sengaja dirusak terbukti ditolak.
- CI membangun `rustwa-server` dengan dan tanpa feature `provider-web`; `cargo tree` tanpa feature tidak memuat `whatsapp-rust`.
- Test: capability tidak didukung → HTTP 422/400 dengan `CAPABILITY_NOT_SUPPORTED`.

## Pro dan Kontra Opsi

### Enum `match` di layanan

- Baik: sederhana di awal.
- Buruk: setiap provider baru menyentuh semua layanan; mustahil memisahkan dependensi unofficial lewat feature flag secara bersih.

### Plug-in eksternal (gRPC/WASM)

- Baik: isolasi proses/crash terkuat.
- Buruk: kompleksitas tinggi di awal; latensi; bisa dipertimbangkan v2 (sistem plugin WASM, v2).

## Informasi Lain

Evaluasi pustaka unofficial: [ADR-0008](0008-whatsapp-rust-evaluation.md).
