# ADR-0007: Primary key UUIDv7 dengan prefiks tampilan per tipe di API

- **Status:** Accepted (provisional)
- **Tanggal:** 2026-12-22
- **Pengambil keputusan:** Tim engineering RustWa
- **Terkait:** [Model data](../architecture/data-model.md); ADR-0003

## Konteks dan Masalah

Butuh ID yang unik global (multi-instance, tanpa koordinasi), ramah indeks B-tree, dan mudah dibaca/dikenali di log, API, dan dukungan pelanggan. Contoh format yang diinginkan: `evt_01J...`, `ten_01J...`, `ses_01J...`, `req_01J...`.

## Pendorong Keputusan

- Insert berurutan waktu → indeks tidak terfragmentasi (vs UUIDv4).
- Dibuat di aplikasi tanpa round-trip DB.
- Tipe resource terlihat dari ID (mengurangi salah tempel, membantu secret scanner/debug).
- ID **bukan rahasia** - otorisasi tetap wajib.

## Opsi yang Dipertimbangkan

1. **UUIDv7 di DB (`uuid`) + prefiks tampilan di API** (`ses_<encoded>`).
2. UUIDv4.
3. ULID/KSUID sebagai `text`.
4. Bigserial.

## Hasil Keputusan

Opsi 1.

- Kolom DB: tipe `uuid`, nilai UUIDv7 dibuat aplikasi (crate `uuid` fitur `v7`). Prefiks **tidak** disimpan di DB.
- Representasi eksternal: `<prefix>_<26 karakter Crockford base32 dari 128-bit UUID>` (mis. `ten_01JF…`), sesuai penerapan awal `crates/rustwa-core/src/id.rs`. Encoding tidak boleh diubah setelah API publik.
- Newtype per tipe di `rustwa-core` (mis. `TenantId`, `SessionId`) dengan `Display`/`FromStr`/serde yang memvalidasi prefiks; prefiks salah → `400 INVALID_ID`.
- Daftar prefiks (bisa ditambah, tidak boleh diubah). Yang sudah ada di `IdPrefix` per 2026-12-22: `ten rsl usr ses msg cmp con tpl whk evt req job key aud`; sisanya usulan:

| Prefiks | Entitas | Prefiks | Entitas |
| --- | --- | --- | --- |
| `ten_` | tenant | `rsl_` | reseller |
| `usr_` | user | `mem_` | membership |
| `key_` | API key (record) | `prv_` | provider account (sudah ada) |
| `ses_` | sesi WhatsApp | `cnv_` | conversation (sudah ada) |
| `msg_` | message | `att_` | message attempt |
| `evt_` | event | `whk_` | webhook |
| `med_` | media file | `nch_` | notification channel |
| `ntf_` | notification | | |
| `whd_` | webhook delivery | `job_` | job |
| `aud_` | audit log | `con_` | contact |
| `cid_` | contact identity | `tag_` | tag |
| `seg_` | segment | `imp_` | contact import |
| `tpl_` | template | `cmp_` | campaign |
| `rcp_` | campaign recipient | `sch_` | schedule |
| `req_` | request ID (bukan record DB) | `apr_` | approval |
| `psk_` | passkey (sudah ada) | `inv_` | undangan anggota (sudah ada) |

- Token rahasia memakai format lain yang tidak boleh tertukar dengan ID: API key `rwk_live_…`/`rwk_test_…`, tautan undangan dan reset password `rwlink_…`.

### Konsekuensi

- **Baik:** indeks efisien; ID terbaca; tidak perlu sequence terpusat.
- **Buruk:** UUIDv7 membocorkan waktu pembuatan (milidetik) - dapat diterima; jangan gunakan ID sebagai rahasia/token.
- **Netral:** kolom `uuid` 16 byte, lebih kecil dari `text`.

### Konfirmasi

- Unit test round-trip & validasi prefiks di `rustwa-core`; test bahwa ID tipe A ditolak di endpoint tipe B.
