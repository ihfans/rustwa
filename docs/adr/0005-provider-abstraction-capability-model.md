# ADR-0005: Abstraksi provider WhatsApp dengan capability model dan isolasi provider unofficial

- **Status:** Proposed (detail trait difinalkan di Fase 3)
- **Tanggal:** 2026-12-22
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

- Crate `rustwa-provider`: trait & tipe netral provider, misalnya (sketsa, bukan final):
  ```rust
  #[async_trait]
  pub trait ProviderAdapter: Send + Sync {
      fn provider_type(&self) -> ProviderType;          // cloud_official | web_unofficial | sandbox
      fn capabilities(&self) -> &CapabilitySet;          // send_text, send_media, templates, groups, reactions,
                                                         // interactive_buttons, read_receipts, pairing_qr, pairing_code, ...
      async fn connect(&self, ctx: SessionCtx) -> Result<ConnectionHandle, ProviderError>;
      async fn send(&self, ctx: SessionCtx, msg: OutboundMessage) -> Result<SubmitResult, ProviderError>;
      // event masuk dialirkan sebagai ProviderEvent netral → dipetakan ke event standar
  }
  ```
- `CapabilitySet` dicek **sebelum** enqueue di layanan aplikasi dan diekspos ke API/dashboard (`GET /v1/sessions/{id}` menyertakan `capabilities`), sehingga UI menyembunyikan fitur tak didukung.
- `ProviderError` dipetakan ke kode error stabil (`CAPABILITY_NOT_SUPPORTED`, `PROVIDER_TIMEOUT`, `PROVIDER_RATE_LIMITED`, `SESSION_LOGGED_OUT`, `RESULT_UNKNOWN`, …). Status provider dipetakan ke siklus hidup pesan standar RustWa; hasil tak pasti → `UNKNOWN` (tidak retry buta).
- **Registry** di `rustwa-session`: memilih adapter berdasarkan `provider_type` sesi; provider yang di-kill-switch atau tidak dikompilasi → error eksplisit.
- Crate terpisah: `rustwa-provider-cloud` (Meta Cloud API), `rustwa-provider-web` (unofficial, `whatsapp-rust`), `rustwa-provider-sandbox` (atau modul di `rustwa-provider` di balik feature `sandbox`).
- `rustwa-provider-web` hanya ter-link bila feature Cargo `provider-web` di `apps/rustwa-server` aktif. Tipe dari `whatsapp-rust` **tidak boleh** muncul di API publik crate lain (adapter menerjemahkan ke tipe netral).
- Penyimpanan state sesi provider (mis. kunci Signal untuk unofficial) lewat trait storage milik RustWa yang mengenkripsi dengan DEK tenant (ADR-0004), bukan file SQLite bawaan pustaka.
- Kill switch: flag global (Super Admin) + per tenant + per region (Cloud) dicek saat connect dan saat send.

### Konsekuensi

- **Baik:** provider baru/mock bisa ditambah tanpa mengubah layanan aplikasi (kriteria keluar Fase 3).
- **Baik:** build tanpa provider unofficial dimungkinkan (mis. untuk region/kepatuhan tertentu).
- **Buruk:** abstraksi bisa menjadi "penyebut terkecil" - fitur khusus provider butuh capability flag + tipe payload opsional.
- **Perlu dipantau:** jangan bocorkan tipe/error pustaka pihak ketiga melewati batas adapter.

### Konfirmasi

- Provider sandbox lulus test kontrak yang sama dengan provider nyata (test suite kontrak bersama).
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
