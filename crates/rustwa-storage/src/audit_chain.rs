//! Hash chain audit log: encoding kanonik, verifikasi, dan checkpoint terautentikasi.
//!
//! Setiap partisi (satu per tenant, satu untuk platform) punya rantai sendiri:
//! `entry_hash = SHA-256(encoding(entri, chain_seq, prev_hash))`. Checkpoint adalah HMAC-SHA256
//! atas ujung rantai, dengan kunci turunan master key yang tidak ada di database.
//!
//! Yang terdeteksi: baris diubah, dihapus, disisipkan, atau ditukar urutannya; ekor dipotong
//! (lewat kepala rantai, atau lewat checkpoint bila kepala ikut dimundurkan); rantai ditulis ulang
//! dari titik sebelum checkpoint.
//!
//! Batasnya:
//! - Penulis database penuh **tanpa** kunci bisa mengubah entri setelah checkpoint terakhir yang
//!   masih tersimpan, dan bisa menghapus checkpoint di database. Simpan salinan checkpoint di luar
//!   database (keluaran `rustwa-server audit checkpoint`) dan verifikasi dengan salinan itu.
//! - Pemegang database **dan** master key bisa menulis ulang semuanya, termasuk checkpoint baru.
//!   Hanya salinan checkpoint lama di luar jangkauannya yang bisa membuktikan hal itu.
//! - Baris sebelum hash chain aktif (hash NULL) tidak bisa diverifikasi; hanya jumlahnya dijaga.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use rustwa_core::new_uuid;
use rustwa_crypto::MacKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

/// Algoritma checkpoint.
pub const CHECKPOINT_ALGORITHM: &str = "hmac-sha256";
const PAGE: i64 = 1000;
/// How soon to ask again while another worker holds the lock.
const LOCK_RETRY: Duration = Duration::from_secs(60);

/// Error operasi rantai (bukan temuan manipulasi; itu ada di [`VerifyReport`]).
#[derive(Debug, thiserror::Error)]
pub enum AuditChainError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    /// RLS aktif tanpa konteks platform: sebagian baris tersembunyi, hasil akan menyesatkan.
    #[error("audit verification needs a platform context; row-level security would hide entries")]
    PlatformContextRequired,
    #[error("no key available to sign audit checkpoints")]
    NoSigningKey,
    /// Checkpoint tidak dibuat di atas rantai yang rusak.
    #[error("audit chain is broken, refusing to sign a checkpoint: {0}")]
    Broken(Break),
    /// Signing now would vouch for history that the old checkpoints might contradict.
    #[error(
        "the last checkpoint of {partition} was signed with key {key_id}, which is not loaded \
         (the master key was probably changed without keeping the old one as secondary)"
    )]
    SigningKeyNotLoaded {
        partition: Partition,
        key_id: String,
    },
}

/// Partisi hash chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Partition {
    Platform,
    Tenant(Uuid),
}

impl Partition {
    /// ID di database: UUID nil untuk platform.
    pub fn id(self) -> Uuid {
        match self {
            Partition::Platform => Uuid::nil(),
            Partition::Tenant(id) => id,
        }
    }

    fn from_id(id: Uuid) -> Self {
        if id.is_nil() {
            Partition::Platform
        } else {
            Partition::Tenant(id)
        }
    }

    /// `prev_hash` entri pertama; berbeda per partisi.
    pub(crate) fn genesis_hash(self) -> [u8; 32] {
        let mut enc = Encoder::new("rustwa-audit-genesis-v1");
        enc.bytes(self.id().as_bytes());
        enc.sha256()
    }
}

impl From<Option<Uuid>> for Partition {
    fn from(tenant_id: Option<Uuid>) -> Self {
        Self::from_id(tenant_id.unwrap_or_default())
    }
}

impl fmt::Display for Partition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Partition::Platform => f.write_str("platform"),
            Partition::Tenant(id) => write!(f, "tenant {id}"),
        }
    }
}

/// Encoding tak ambigu: setiap nilai diawali penanda ada/tidak dan panjang `u64` big-endian.
struct Encoder(Vec<u8>);

impl Encoder {
    fn new(domain: &str) -> Self {
        let mut e = Self(Vec::with_capacity(512));
        e.bytes(domain.as_bytes());
        e
    }

    fn bytes(&mut self, value: &[u8]) {
        self.0.push(1);
        self.0
            .extend_from_slice(&(value.len() as u64).to_be_bytes());
        self.0.extend_from_slice(value);
    }

    fn optional(&mut self, value: Option<&[u8]>) {
        match value {
            Some(v) => self.bytes(v),
            None => self.0.push(0),
        }
    }

    fn int(&mut self, value: i64) {
        self.bytes(&value.to_be_bytes());
    }

    fn time(&mut self, value: OffsetDateTime) {
        self.bytes(&unix_micros(value).to_be_bytes());
    }

    fn sha256(self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }
}

fn unix_micros(t: OffsetDateTime) -> i128 {
    t.unix_timestamp_nanos().div_euclid(1000)
}

/// `timestamptz` hanya menyimpan mikrodetik; potong sebelum di-hash dan disimpan.
pub(crate) fn truncate_to_micros(t: OffsetDateTime) -> OffsetDateTime {
    // Tetap di dalam rentang tipe karena hanya membuang sisa nanodetik.
    OffsetDateTime::from_unix_timestamp_nanos(unix_micros(t) * 1000).unwrap_or(t)
}

/// Isi entri sebagaimana tersimpan di database. `ip` dan `metadata` adalah teks keluaran
/// PostgreSQL (`inet::text`, `jsonb::text`), bukan bentuk yang dikirim aplikasi.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct ChainedEntry {
    pub id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub actor_type: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub reason: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: String,
    pub created_at: OffsetDateTime,
    pub chain_seq: i64,
    pub prev_hash: Vec<u8>,
}

impl ChainedEntry {
    /// Urutan dan jenis bagian adalah format v1: jangan diubah, buat versi baru.
    pub fn hash(&self) -> [u8; 32] {
        let mut e = Encoder::new("rustwa-audit-entry-v1");
        e.int(self.chain_seq);
        e.bytes(&self.prev_hash);
        e.bytes(self.id.as_bytes());
        e.optional(self.tenant_id.as_ref().map(|t| &t.as_bytes()[..]));
        e.bytes(self.actor_type.as_bytes());
        e.optional(self.actor_id.as_deref().map(str::as_bytes));
        e.bytes(self.action.as_bytes());
        e.optional(self.resource_type.as_deref().map(str::as_bytes));
        e.optional(self.resource_id.as_deref().map(str::as_bytes));
        e.optional(self.reason.as_deref().map(str::as_bytes));
        e.optional(self.ip.as_deref().map(str::as_bytes));
        e.optional(self.user_agent.as_deref().map(str::as_bytes));
        e.bytes(self.metadata.as_bytes());
        e.time(self.created_at);
        e.sha256()
    }
}

/// Pernyataan terautentikasi: "partisi P punya entri ke-N dengan hash H".
/// Bentuk JSON-nya stabil dan dimaksudkan untuk disimpan di luar database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow)]
pub struct Checkpoint {
    pub id: Uuid,
    /// UUID tenant, atau UUID nil untuk partisi platform.
    pub partition_id: Uuid,
    pub last_seq: i64,
    pub last_entry_id: Uuid,
    #[serde(with = "hex_bytes")]
    pub chain_hash: Vec<u8>,
    /// Jumlah baris tanpa hash (ditulis sebelum hash chain aktif) pada partisi ini.
    pub unchained_count: i64,
    pub algorithm: String,
    pub key_id: String,
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl Checkpoint {
    fn message(&self) -> Vec<u8> {
        let mut e = Encoder::new("rustwa-audit-checkpoint-v1");
        e.bytes(self.id.as_bytes());
        e.bytes(self.partition_id.as_bytes());
        e.int(self.last_seq);
        e.bytes(self.last_entry_id.as_bytes());
        e.bytes(&self.chain_hash);
        e.int(self.unchained_count);
        e.bytes(self.algorithm.as_bytes());
        e.bytes(self.key_id.as_bytes());
        e.time(self.created_at);
        e.0
    }

    pub fn partition(&self) -> Partition {
        Partition::from_id(self.partition_id)
    }
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        hex::decode(String::deserialize(d)?).map_err(D::Error::custom)
    }
}

/// Jenis kerusakan rantai.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakKind {
    /// Entri dengan nomor ini tidak ada, padahal ada entri sesudahnya.
    MissingEntry,
    /// Isi entri tidak cocok dengan `entry_hash`-nya.
    ModifiedEntry,
    /// `prev_hash` tidak cocok dengan entri sebelumnya: salah satu diubah atau ditukar.
    BrokenLink,
    /// Ekor rantai hilang menurut kepala rantai atau checkpoint.
    TruncatedTail,
    /// Kepala rantai tidak cocok dengan entri terakhir.
    HeadMismatch,
    /// Rantai konsisten tetapi berbeda dari yang dicatat checkpoint: ditulis ulang.
    CheckpointMismatch,
    /// The chain contradicts a checkpoint whose key is not loaded. Either the chain was rewritten
    /// or that checkpoint is forged; the key decides which.
    UncheckedCheckpointMismatch,
    /// Checkpoint sendiri tidak lolos verifikasi MAC.
    InvalidCheckpoint,
    /// Baris tanpa hash bertambah atau berkurang sejak hash chain aktif.
    UnchainedCountChanged,
}

impl BreakKind {
    /// Stable name for the API.
    pub const fn as_str(self) -> &'static str {
        match self {
            BreakKind::MissingEntry => "missing_entry",
            BreakKind::ModifiedEntry => "modified_entry",
            BreakKind::BrokenLink => "broken_link",
            BreakKind::TruncatedTail => "truncated_tail",
            BreakKind::HeadMismatch => "head_mismatch",
            BreakKind::CheckpointMismatch => "checkpoint_mismatch",
            BreakKind::UncheckedCheckpointMismatch => "unchecked_checkpoint_mismatch",
            BreakKind::InvalidCheckpoint => "invalid_checkpoint",
            BreakKind::UnchainedCountChanged => "unchained_count_changed",
        }
    }

    pub const fn describe(self) -> &'static str {
        match self {
            BreakKind::MissingEntry => "entry is missing",
            BreakKind::ModifiedEntry => "entry content does not match its hash",
            BreakKind::BrokenLink => {
                "entry does not link to the previous one (modified or reordered)"
            }
            BreakKind::TruncatedTail => "entries were removed from the end of the chain",
            BreakKind::HeadMismatch => "chain head does not match the last entry",
            BreakKind::CheckpointMismatch => "chain was rewritten after a checkpoint",
            BreakKind::UncheckedCheckpointMismatch => {
                "chain contradicts a checkpoint whose key is not loaded; add that key to find out \
                 which of the two was forged"
            }
            BreakKind::InvalidCheckpoint => "checkpoint signature is invalid",
            BreakKind::UnchainedCountChanged => {
                "number of entries without a hash changed since chaining was enabled"
            }
        }
    }
}

/// Kerusakan pertama pada satu partisi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Break {
    pub partition: Partition,
    /// Nomor entri pertama yang tidak bisa dipercaya; `None` bila menyangkut baris tanpa hash.
    pub seq: Option<i64>,
    /// ID baris, bila barisnya ada.
    pub entry_id: Option<Uuid>,
    pub kind: BreakKind,
}

impl fmt::Display for Break {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.partition)?;
        if let Some(seq) = self.seq {
            write!(f, ", entry #{seq}")?;
        }
        if let Some(id) = self.entry_id {
            write!(f, " (id {id})")?;
        }
        write!(f, ": {}", self.kind.describe())
    }
}

/// Hasil verifikasi satu partisi.
#[derive(Debug, Clone)]
pub struct PartitionReport {
    pub partition: Partition,
    /// Entri yang hash dan sambungannya cocok (sampai kerusakan pertama, bila ada).
    pub verified_entries: i64,
    /// Baris tanpa hash. **Tidak** diverifikasi.
    pub unverified_entries: i64,
    /// Checkpoint yang MAC dan isinya cocok.
    pub checkpoints_verified: usize,
    /// Checkpoint yang tidak bisa diperiksa karena kuncinya tidak tersedia.
    pub checkpoints_unchecked: usize,
    /// Nomor entri tertinggi yang dijamin checkpoint; entri sesudahnya hanya dijaga kepala rantai.
    pub covered_up_to: i64,
    pub broken: Option<Break>,
    /// Keys of the checkpoints that could not be checked.
    pub unchecked_key_ids: BTreeSet<String>,
    unchecked_up_to: i64,
    /// Like `covered_up_to`, counting only checkpoints of the first key.
    signed_up_to: i64,
    tail: Option<Link>,
}

/// An entry as the next one refers to it.
#[derive(Debug, Clone)]
struct Link {
    seq: i64,
    entry_id: Uuid,
    hash: Vec<u8>,
}

/// Hasil verifikasi seluruh audit log. Partisi terurut: platform dulu, lalu ID tenant.
#[derive(Debug, Clone, Default)]
pub struct VerifyReport {
    pub partitions: Vec<PartitionReport>,
}

impl VerifyReport {
    pub fn first_break(&self) -> Option<&Break> {
        self.partitions.iter().find_map(|p| p.broken.as_ref())
    }

    /// Every chain is covered by a checked checkpoint, and no unchecked checkpoint claims more
    /// than that. Older checkpoints of a retired master key may stay unchecked once a checkpoint of a
    /// loaded key covers the same entries: their contents were still compared with the chain.
    pub fn checkpoints_complete(&self) -> bool {
        self.partitions.iter().all(|p| {
            p.unchecked_up_to <= p.covered_up_to && (p.tail.is_none() || p.covered_up_to > 0)
        })
    }
}

async fn ensure_complete_view(conn: &mut PgConnection) -> Result<(), AuditChainError> {
    let visible: bool = sqlx::query_scalar(
        "SELECT NOT (row_security_active('audit_logs') OR row_security_active('audit_checkpoints'))
             OR COALESCE(current_setting('app.platform', true), '') = 'on'",
    )
    .fetch_one(conn)
    .await?;
    if visible {
        Ok(())
    } else {
        Err(AuditChainError::PlatformContextRequired)
    }
}

/// Verifikasi semua partisi. `external` adalah salinan checkpoint dari luar database.
///
/// Checkpoint dengan `key_id` yang tidak ada di `keys` dihitung sebagai tidak diperiksa, bukan
/// lolos, tetapi isinya tetap harus cocok dengan rantai. `keys` boleh memuat kunci lama setelah master key diganti.
///
/// Aman saat server berjalan: checkpoint dibaca lebih dulu, lalu ujung semua rantai diambil dalam
/// satu statement (satu snapshot); entri yang ditambahkan sesudahnya tidak ikut diperiksa.
pub async fn verify(
    conn: &mut PgConnection,
    keys: &[MacKey],
    external: &[Checkpoint],
) -> Result<VerifyReport, AuditChainError> {
    verify_scope(conn, keys, external, None).await
}

/// Like [`verify`], for one partition only. `None` when nothing was ever written to it.
pub async fn verify_one(
    conn: &mut PgConnection,
    keys: &[MacKey],
    partition: Partition,
) -> Result<Option<PartitionReport>, AuditChainError> {
    let report = verify_scope(conn, keys, &[], Some(partition)).await?;
    Ok(report.partitions.into_iter().next())
}

async fn verify_scope(
    conn: &mut PgConnection,
    keys: &[MacKey],
    external: &[Checkpoint],
    only: Option<Partition>,
) -> Result<VerifyReport, AuditChainError> {
    let only = only.map(Partition::id);
    ensure_complete_view(&mut *conn).await?;

    let mut checkpoints: Vec<Checkpoint> = sqlx::query_as(
        "SELECT id, partition_id, last_seq, last_entry_id, chain_hash, unchained_count,
                algorithm, key_id, signature, created_at
         FROM audit_checkpoints WHERE $1::uuid IS NULL OR partition_id = $1",
    )
    .bind(only)
    .fetch_all(&mut *conn)
    .await?;
    for c in external {
        if !checkpoints.contains(c) {
            checkpoints.push(c.clone());
        }
    }
    checkpoints.sort_by_key(|c| c.last_seq);

    let ends: Vec<ChainEnd> = sqlx::query_as(
        "SELECT partition_id,
                COALESCE(h.last_seq, 0) AS head_seq, h.last_hash AS head_hash,
                COALESCE(h.unchained_count, 0) AS expected_unchained,
                COALESCE(r.max_seq, 0) AS max_seq, COALESCE(r.unchained, 0) AS unchained
         FROM (SELECT * FROM audit_chain_heads
               WHERE $1::uuid IS NULL OR partition_id = $1) h
         FULL JOIN (
             SELECT COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)
                        AS partition_id,
                    max(chain_seq) AS max_seq,
                    count(*) FILTER (WHERE chain_seq IS NULL) AS unchained
             FROM audit_logs
             WHERE $1::uuid IS NULL
                OR COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid) = $1
             GROUP BY 1
         ) r USING (partition_id)",
    )
    .bind(only)
    .fetch_all(&mut *conn)
    .await?;
    let mut ends: BTreeMap<Uuid, ChainEnd> =
        ends.into_iter().map(|e| (e.partition_id, e)).collect();
    let ids: BTreeSet<Uuid> = ends
        .keys()
        .copied()
        .chain(checkpoints.iter().map(|c| c.partition_id))
        .collect();

    let mut report = VerifyReport::default();
    for id in ids {
        let own: Vec<&Checkpoint> = checkpoints
            .iter()
            .filter(|c| c.partition_id == id)
            .collect();
        report.partitions.push(
            verify_partition(
                &mut *conn,
                Partition::from_id(id),
                ends.remove(&id).unwrap_or_default(),
                &own,
                keys,
            )
            .await?,
        );
    }
    Ok(report)
}

/// Ujung satu rantai menurut kepala rantai dan menurut baris yang benar-benar ada.
#[derive(Default, sqlx::FromRow)]
struct ChainEnd {
    partition_id: Uuid,
    head_seq: i64,
    head_hash: Option<Vec<u8>>,
    expected_unchained: i64,
    max_seq: i64,
    unchained: i64,
}

#[derive(sqlx::FromRow)]
struct StoredEntry {
    #[sqlx(flatten)]
    entry: ChainedEntry,
    entry_hash: Vec<u8>,
}

async fn verify_partition(
    conn: &mut PgConnection,
    partition: Partition,
    end: ChainEnd,
    checkpoints: &[&Checkpoint],
    keys: &[MacKey],
) -> Result<PartitionReport, AuditChainError> {
    let mut report = PartitionReport {
        partition,
        verified_entries: 0,
        unverified_entries: end.unchained,
        checkpoints_verified: 0,
        checkpoints_unchecked: 0,
        covered_up_to: 0,
        broken: None,
        unchecked_key_ids: BTreeSet::new(),
        unchecked_up_to: 0,
        signed_up_to: 0,
        tail: None,
    };
    let broken = |seq, entry_id, kind| {
        Some(Break {
            partition,
            seq,
            entry_id,
            kind,
        })
    };

    // Checkpoint dulu: yang MAC-nya tidak sah tidak boleh dipakai sebagai acuan.
    // The flag says whether the MAC was checked. Without the key the contents still have to match
    // the chain, or a rewritten log would pass once the old key is retired.
    let mut expected: Vec<(&Checkpoint, bool)> = Vec::new();
    for &c in checkpoints {
        match signing_key(keys, c) {
            None => {
                report.checkpoints_unchecked += 1;
                report.unchecked_key_ids.insert(c.key_id.clone());
                report.unchecked_up_to = report.unchecked_up_to.max(c.last_seq);
                expected.push((c, false));
            }
            Some(k) if k.verify(&c.message(), &c.signature) => expected.push((c, true)),
            Some(_) => {
                report.broken = broken(Some(c.last_seq), None, BreakKind::InvalidCheckpoint);
                return Ok(report);
            }
        }
    }
    if end.unchained != end.expected_unchained
        || expected
            .iter()
            .any(|(c, checked)| *checked && c.unchained_count != end.unchained)
    {
        report.broken = broken(None, None, BreakKind::UnchainedCountChanged);
        return Ok(report);
    }
    if expected
        .iter()
        .any(|(c, _)| c.unchained_count != end.unchained)
    {
        report.broken = broken(None, None, BreakKind::UncheckedCheckpointMismatch);
        return Ok(report);
    }
    let mismatch = |checked| {
        if checked {
            BreakKind::CheckpointMismatch
        } else {
            BreakKind::UncheckedCheckpointMismatch
        }
    };

    let mut expected = expected.into_iter().peekable();
    let mut walk = ChainWalk::from_start(partition);
    loop {
        let (links, problem) = walk.next_page(&mut *conn, end.max_seq).await?;
        for link in &links {
            while let Some((c, checked)) = expected.next_if(|(c, _)| c.last_seq == link.seq) {
                if c.chain_hash != link.hash || c.last_entry_id != link.entry_id {
                    report.broken = broken(Some(link.seq), Some(link.entry_id), mismatch(checked));
                    return Ok(report);
                }
                if !checked {
                    continue;
                }
                report.checkpoints_verified += 1;
                report.covered_up_to = link.seq;
                if keys.first().is_some_and(|k| k.id() == c.key_id) {
                    report.signed_up_to = link.seq;
                }
            }
            report.verified_entries = link.seq;
        }
        if problem.is_some() {
            report.broken = problem;
            return Ok(report);
        }
        let Some(last) = links.into_iter().next_back() else {
            break;
        };
        report.tail = Some(last);
    }

    let seq = walk.seq;
    if end.head_seq > seq || expected.clone().any(|(_, checked)| checked) {
        report.broken = broken(Some(seq + 1), None, BreakKind::TruncatedTail);
    } else if expected.peek().is_some() {
        report.broken = broken(Some(seq + 1), None, mismatch(false));
    } else if end.head_seq != seq || end.head_hash.as_ref().is_some_and(|h| *h != walk.hash) {
        let entry_id = report.tail.as_ref().map(|t| t.entry_id);
        report.broken = broken(Some(seq), entry_id, BreakKind::HeadMismatch);
    }
    Ok(report)
}

fn signing_key<'k>(keys: &'k [MacKey], c: &Checkpoint) -> Option<&'k MacKey> {
    keys.iter()
        .find(|k| k.id() == c.key_id && c.algorithm == CHECKPOINT_ALGORITHM)
}

/// Reads one chain in order and checks every entry against its hash and its predecessor.
struct ChainWalk {
    partition: Partition,
    /// Last good entry, and its hash.
    seq: i64,
    hash: Vec<u8>,
}

impl ChainWalk {
    fn from_start(partition: Partition) -> Self {
        Self {
            partition,
            seq: 0,
            hash: partition.genesis_hash().to_vec(),
        }
    }

    /// The next good entries up to number `end`, and the problem that ended the page early, if
    /// any. No entries and no problem: the end is reached.
    async fn next_page(
        &mut self,
        conn: &mut PgConnection,
        end: i64,
    ) -> Result<(Vec<Link>, Option<Break>), sqlx::Error> {
        let page: Vec<StoredEntry> = sqlx::query_as(
            "SELECT id, tenant_id, actor_type, actor_id, action, resource_type, resource_id,
                    reason, ip::text AS ip, user_agent, metadata::text AS metadata, created_at,
                    chain_seq, prev_hash, entry_hash
             FROM audit_logs
             WHERE COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid) = $1
               AND chain_seq IS NOT NULL AND chain_seq > $2 AND chain_seq <= $3
             ORDER BY chain_seq LIMIT $4",
        )
        .bind(self.partition.id())
        .bind(self.seq)
        .bind(end)
        .bind(PAGE)
        .fetch_all(conn)
        .await?;
        let mut links = Vec::with_capacity(page.len());
        for StoredEntry { entry, entry_hash } in page {
            let expected = self.seq + 1;
            let kind = if entry.chain_seq != expected {
                BreakKind::MissingEntry
            } else if entry.hash().as_slice() != entry_hash {
                BreakKind::ModifiedEntry
            } else if entry.prev_hash != self.hash {
                BreakKind::BrokenLink
            } else {
                self.seq = expected;
                self.hash.clone_from(&entry_hash);
                links.push(Link {
                    seq: expected,
                    entry_id: entry.id,
                    hash: entry_hash,
                });
                continue;
            };
            let problem = Break {
                partition: self.partition,
                seq: Some(expected),
                entry_id: (kind != BreakKind::MissingEntry).then_some(entry.id),
                kind,
            };
            return Ok((links, Some(problem)));
        }
        Ok((links, None))
    }
}

/// Verifikasi seluruh rantai lalu tanda tangani ujung setiap partisi yang belum dijamin
/// checkpoint dengan kunci pertama. Kunci lain hanya untuk memeriksa checkpoint lama.
///
/// Menolak menandatangani bila ada kerusakan, agar manipulasi tidak menjadi "sah".
/// Mengembalikan checkpoint baru; simpan salinannya di luar database setelah commit.
pub async fn create_checkpoints(
    conn: &mut PgConnection,
    keys: &[MacKey],
) -> Result<Vec<Checkpoint>, AuditChainError> {
    create_checkpoints_against(conn, keys, &[]).await
}

/// Like [`create_checkpoints`], also refusing when the chain contradicts a copy kept outside the
/// database.
pub async fn create_checkpoints_against(
    conn: &mut PgConnection,
    keys: &[MacKey],
    external: &[Checkpoint],
) -> Result<Vec<Checkpoint>, AuditChainError> {
    let signing_key = keys.first().ok_or(AuditChainError::NoSigningKey)?;
    let report = verify(&mut *conn, keys, external).await?;
    if let Some(b) = report.first_break() {
        return Err(AuditChainError::Broken(b.clone()));
    }
    let created_at = truncate_to_micros(OffsetDateTime::now_utc());
    let mut created = Vec::new();
    for p in &report.partitions {
        let Some(tail) = p.tail.clone() else {
            continue;
        };
        // Also sign again what only an older key covers, so that the older key can be retired.
        if p.signed_up_to == tail.seq {
            continue;
        }
        created.push(
            sign_checkpoint(
                &mut *conn,
                signing_key,
                p.partition,
                tail,
                p.unverified_entries,
                created_at,
            )
            .await?,
        );
    }
    Ok(created)
}

async fn sign_checkpoint(
    conn: &mut PgConnection,
    key: &MacKey,
    partition: Partition,
    tail: Link,
    unchained_count: i64,
    created_at: OffsetDateTime,
) -> Result<Checkpoint, sqlx::Error> {
    let mut c = Checkpoint {
        id: new_uuid(),
        partition_id: partition.id(),
        last_seq: tail.seq,
        last_entry_id: tail.entry_id,
        chain_hash: tail.hash,
        unchained_count,
        algorithm: CHECKPOINT_ALGORITHM.to_owned(),
        key_id: key.id().to_owned(),
        signature: Vec::new(),
        created_at,
    };
    c.signature = key.tag(&c.message()).to_vec();
    sqlx::query(
        "INSERT INTO audit_checkpoints
            (id, partition_id, last_seq, last_entry_id, chain_hash, unchained_count,
             algorithm, key_id, signature, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(c.id)
    .bind(c.partition_id)
    .bind(c.last_seq)
    .bind(c.last_entry_id)
    .bind(&c.chain_hash)
    .bind(c.unchained_count)
    .bind(&c.algorithm)
    .bind(&c.key_id)
    .bind(&c.signature)
    .bind(c.created_at)
    .execute(conn)
    .await?;
    Ok(c)
}

/// Result of [`advance_checkpoints`].
#[derive(Debug, Default)]
pub struct AdvanceReport {
    pub created: Vec<Checkpoint>,
    /// Chains that were not signed: broken, or last signed with a key that is not loaded.
    pub refused: Vec<AuditChainError>,
    /// Chains signed for the first time.
    pub first_signed: Vec<FirstSigned>,
}

/// A chain without any earlier checkpoint. Normal for a new chain. For an old one it can also mean
/// that somebody deleted its checkpoints and rewrote it.
#[derive(Debug, Clone)]
pub struct FirstSigned {
    pub partition: Partition,
    pub entries: i64,
    pub first_entry_at: OffsetDateTime,
}

/// Sign the end of every chain that grew since its last checkpoint, or whose last checkpoint was
/// signed with another key than the first one.
///
/// Reads only the entries after the last checkpoint, so it stays cheap on a large log. That is
/// enough to sign: the last checkpoint is authenticated and pins all entries before it. Changes
/// to those entries are found by [`verify`], not here. One refused chain does not stop the others.
pub async fn advance_checkpoints(
    conn: &mut PgConnection,
    keys: &[MacKey],
) -> Result<AdvanceReport, AuditChainError> {
    let first = keys.first().ok_or(AuditChainError::NoSigningKey)?;
    ensure_complete_view(&mut *conn).await?;
    let created_at: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *conn)
        .await?;
    // Heads and checkpoints in one statement, so in one snapshot.
    let due: Vec<DueChain> = sqlx::query_as(
        "SELECT p.partition_id, COALESCE(h.last_seq, 0) AS head_seq, h.last_hash AS head_hash,
                COALESCE(h.unchained_count, 0) AS unchained_count, c.id AS checkpoint_id
         FROM (SELECT partition_id FROM audit_chain_heads
               UNION SELECT partition_id FROM audit_checkpoints) p
         LEFT JOIN audit_chain_heads h USING (partition_id)
         LEFT JOIN LATERAL (
             SELECT * FROM audit_checkpoints c WHERE c.partition_id = p.partition_id
             ORDER BY c.last_seq DESC, (c.key_id = $1) DESC, c.created_at DESC LIMIT 1
         ) c ON true
         WHERE (COALESCE(h.last_seq, 0), h.last_hash, $1)
               IS DISTINCT FROM (COALESCE(c.last_seq, 0), c.chain_hash, COALESCE(c.key_id, $1))
         ORDER BY p.partition_id",
    )
    .bind(first.id())
    .fetch_all(&mut *conn)
    .await?;
    let mut report = AdvanceReport::default();
    for chain in due {
        let partition = Partition::from_id(chain.partition_id);
        match verify_growth(&mut *conn, partition, &chain, keys).await {
            Ok(tail) => {
                if chain.checkpoint_id.is_none() {
                    report.first_signed.push(FirstSigned {
                        partition,
                        entries: tail.seq,
                        first_entry_at: first_entry_at(&mut *conn, partition).await?,
                    });
                }
                report.created.push(
                    sign_checkpoint(
                        &mut *conn,
                        first,
                        partition,
                        tail,
                        chain.unchained_count,
                        created_at,
                    )
                    .await?,
                );
            }
            Err(e @ AuditChainError::Database(_)) => return Err(e),
            Err(e) => report.refused.push(e),
        }
    }
    Ok(report)
}

async fn first_entry_at(
    conn: &mut PgConnection,
    partition: Partition,
) -> Result<OffsetDateTime, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT created_at FROM audit_logs
         WHERE COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid) = $1
           AND chain_seq = 1",
    )
    .bind(partition.id())
    .fetch_one(conn)
    .await
}

#[derive(sqlx::FromRow)]
struct DueChain {
    partition_id: Uuid,
    head_seq: i64,
    head_hash: Option<Vec<u8>>,
    unchained_count: i64,
    checkpoint_id: Option<Uuid>,
}

/// Check the entries after the last checkpoint and return the end of the chain.
async fn verify_growth(
    conn: &mut PgConnection,
    partition: Partition,
    chain: &DueChain,
    keys: &[MacKey],
) -> Result<Link, AuditChainError> {
    let broken = |seq, entry_id, kind| {
        Err(AuditChainError::Broken(Break {
            partition,
            seq,
            entry_id,
            kind,
        }))
    };
    let mut walk = ChainWalk::from_start(partition);
    let mut tail = None;
    if let Some(id) = chain.checkpoint_id {
        let c: Checkpoint = sqlx::query_as(
            "SELECT id, partition_id, last_seq, last_entry_id, chain_hash, unchained_count,
                    algorithm, key_id, signature, created_at
             FROM audit_checkpoints WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
        let Some(key) = signing_key(keys, &c) else {
            return Err(AuditChainError::SigningKeyNotLoaded {
                partition,
                key_id: c.key_id,
            });
        };
        if !key.verify(&c.message(), &c.signature) {
            return broken(Some(c.last_seq), None, BreakKind::InvalidCheckpoint);
        }
        if c.unchained_count != chain.unchained_count {
            return broken(None, None, BreakKind::UnchainedCountChanged);
        }
        if chain.head_seq < c.last_seq {
            return broken(Some(chain.head_seq + 1), None, BreakKind::TruncatedTail);
        }
        walk.seq = c.last_seq;
        walk.hash.clone_from(&c.chain_hash);
        tail = Some(Link {
            seq: c.last_seq,
            entry_id: c.last_entry_id,
            hash: c.chain_hash,
        });
    }
    loop {
        let (links, problem) = walk.next_page(&mut *conn, chain.head_seq).await?;
        if let Some(b) = problem {
            return Err(AuditChainError::Broken(b));
        }
        let Some(last) = links.into_iter().next_back() else {
            break;
        };
        tail = Some(last);
    }
    if walk.seq < chain.head_seq {
        return broken(Some(walk.seq + 1), None, BreakKind::TruncatedTail);
    }
    match tail {
        Some(t) if chain.head_hash.as_ref() == Some(&t.hash) => Ok(t),
        t => broken(
            Some(walk.seq),
            t.map(|t| t.entry_id),
            BreakKind::HeadMismatch,
        ),
    }
}

/// Outcome of [`scheduled_checkpoints`].
#[derive(Debug)]
pub enum ScheduledRun {
    Done(AdvanceReport),
    /// Another worker did it, or is doing it. Ask again after this time.
    NotDue(Duration),
}

/// Run [`advance_checkpoints`] at most once per `interval` across all workers. Call it in its own
/// transaction with a platform context: a lock is held until that ends.
pub async fn scheduled_checkpoints(
    conn: &mut PgConnection,
    keys: &[MacKey],
    interval: Duration,
) -> Result<ScheduledRun, AuditChainError> {
    ensure_complete_view(&mut *conn).await?;
    let locked: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock(hashtextextended('rustwa:audit_checkpoints', 0))",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !locked {
        return Ok(ScheduledRun::NotDue(interval.min(LOCK_RETRY)));
    }
    // A new statement after taking the lock, so it sees what the previous holder committed.
    // Checkpoints dated in the future (a clock that was wrong) must not stop the schedule.
    let age: Option<f64> = sqlx::query_scalar(
        "SELECT extract(epoch FROM clock_timestamp() - max(created_at))::float8
         FROM audit_checkpoints WHERE created_at <= clock_timestamp()",
    )
    .fetch_one(&mut *conn)
    .await?;
    let age = age.and_then(|secs| Duration::try_from_secs_f64(secs).ok());
    match age.and_then(|age| interval.checked_sub(age)) {
        Some(rest) if !rest.is_zero() => Ok(ScheduledRun::NotDue(rest)),
        _ => Ok(ScheduledRun::Done(advance_checkpoints(conn, keys).await?)),
    }
}

/// The last checkpoint of every partition signed with the given key, for copies outside the
/// database.
pub async fn latest_checkpoints(
    conn: &mut PgConnection,
    key_id: &str,
) -> Result<Vec<Checkpoint>, AuditChainError> {
    ensure_complete_view(&mut *conn).await?;
    Ok(sqlx::query_as(
        "SELECT DISTINCT ON (partition_id)
                id, partition_id, last_seq, last_entry_id, chain_hash, unchained_count,
                algorithm, key_id, signature, created_at
         FROM audit_checkpoints WHERE key_id = $1
         ORDER BY partition_id, last_seq DESC, created_at DESC",
    )
    .bind(key_id)
    .fetch_all(conn)
    .await?)
}

/// Partitions by the key of their last checkpoint; `None` = never signed. Shows whether an old
/// master key is still needed to go on signing.
pub async fn last_signers(
    conn: &mut PgConnection,
    preferred_key_id: &str,
) -> Result<Vec<(Option<String>, i64)>, AuditChainError> {
    ensure_complete_view(&mut *conn).await?;
    Ok(sqlx::query_as(
        "SELECT c.key_id, count(*) FROM audit_chain_heads h
         LEFT JOIN LATERAL (
             SELECT key_id FROM audit_checkpoints c WHERE c.partition_id = h.partition_id
             ORDER BY c.last_seq DESC, (c.key_id = $1) DESC LIMIT 1
         ) c ON true
         WHERE h.last_seq > 0 GROUP BY 1 ORDER BY 1",
    )
    .bind(preferred_key_id)
    .fetch_all(conn)
    .await?)
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use rustwa_crypto::MasterKey;
    use sqlx::{Connection, PgPool};

    use super::*;
    use crate::audit::{self, ActorType, NewAuditEntry};
    use crate::test_support::TestDb;

    fn key(b: u8) -> MacKey {
        let encoded = base64::engine::general_purpose::STANDARD.encode([b; 32]);
        MasterKey::from_base64(encoded.as_bytes())
            .unwrap()
            .audit_checkpoint_key()
    }

    fn entry(tenant_id: Option<Uuid>, action: &str) -> NewAuditEntry {
        NewAuditEntry {
            tenant_id,
            ..NewAuditEntry::new(ActorType::System, action)
        }
    }

    async fn fill(pool: &PgPool, tenant_id: Option<Uuid>, n: usize) -> Vec<Uuid> {
        let mut ids = Vec::new();
        for i in 0..n {
            let e = entry(tenant_id, &format!("test.{i}"));
            ids.push(audit::insert(pool, &e).await.unwrap());
        }
        ids
    }

    async fn check(pool: &PgPool, keys: &[MacKey], external: &[Checkpoint]) -> VerifyReport {
        let mut conn = pool.acquire().await.unwrap();
        verify(&mut conn, keys, external).await.unwrap()
    }

    async fn first_break(pool: &PgPool, keys: &[MacKey], external: &[Checkpoint]) -> Break {
        check(pool, keys, external)
            .await
            .first_break()
            .cloned()
            .expect("tampering must be detected")
    }

    async fn checkpoint(pool: &PgPool, keys: &[MacKey]) -> Vec<Checkpoint> {
        let mut conn = pool.acquire().await.unwrap();
        create_checkpoints(&mut conn, keys).await.unwrap()
    }

    /// Penyerang dengan akses penulis penuh: trigger dimatikan.
    async fn tamper(pool: &PgPool, sql: &'static str, id: Option<Uuid>) {
        let mut tx = pool.begin().await.unwrap();
        for table in ["audit_logs", "audit_chain_heads", "audit_checkpoints"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE {table} DISABLE TRIGGER USER"
            )))
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        let q = sqlx::query(sql);
        let q = if let Some(id) = id { q.bind(id) } else { q };
        assert!(q.execute(&mut *tx).await.unwrap().rows_affected() > 0);
        for table in ["audit_logs", "audit_chain_heads", "audit_checkpoints"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE {table} ENABLE TRIGGER USER"
            )))
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    #[tokio::test]
    async fn verifies_values_that_postgres_normalizes() {
        let db = TestDb::new().await;
        let tenant = Uuid::now_v7();
        let mut e = entry(Some(tenant), "test.normalize");
        e.ip = Some("::ffff:10.0.0.1".parse().unwrap());
        e.reason = Some("alasan \u{1F512}\n".into());
        e.user_agent = Some(String::new());
        e.metadata = serde_json::json!({
            "zz": 1e16, "a": -0.0, "big": u64::MAX, "f": 1.5e-7, "s": "é\"\\", "n": null,
            "nested": {"bb": [1, 2.0, {}], "a": true}
        });
        // 999 nanodetik di belakang mikrodetik: harus dipotong sebelum di-hash.
        let at = OffsetDateTime::from_unix_timestamp_nanos(1_800_000_000_123_456_999).unwrap();
        let id = audit::insert_at(db.pool(), &e, Some(at)).await.unwrap();
        let before_epoch = OffsetDateTime::from_unix_timestamp_nanos(-1_500).unwrap();
        audit::insert_at(db.pool(), &e, Some(before_epoch))
            .await
            .unwrap();

        let stored: OffsetDateTime =
            sqlx::query_scalar("SELECT created_at FROM audit_logs WHERE id = $1")
                .bind(id)
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(stored.unix_timestamp_nanos(), 1_800_000_000_123_456_000);
        let report = check(db.pool(), &[], &[]).await;
        assert_eq!(report.first_break(), None);
        assert_eq!(report.partitions[0].verified_entries, 2);
        db.cleanup().await;
    }

    #[tokio::test]
    async fn concurrent_appends_form_one_valid_chain_per_partition() {
        let db = TestDb::new().await;
        let tenant = Uuid::now_v7();
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..40 {
            let pool = db.pool().clone();
            tasks.spawn(async move {
                let mut tx = pool.begin().await.unwrap();
                let owner = (i % 2 == 0).then_some(tenant);
                audit::insert(&mut *tx, &entry(owner, "test.concurrent"))
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(3)).await;
                // Sebagian transaksi dibatalkan: tidak boleh meninggalkan lubang.
                if i % 5 == 0 {
                    tx.rollback().await.unwrap();
                } else {
                    tx.commit().await.unwrap();
                }
            });
        }
        // Verifikasi selama append berjalan tidak boleh memberi alarm palsu.
        while !tasks.is_empty() {
            assert_eq!(check(db.pool(), &[], &[]).await.first_break(), None);
            tasks.join_next().await.unwrap().unwrap();
        }
        let report = check(db.pool(), &[], &[]).await;
        assert_eq!(report.first_break(), None);
        let counts: Vec<_> = report
            .partitions
            .iter()
            .map(|p| (p.partition, p.verified_entries))
            .collect();
        assert_eq!(
            counts,
            [(Partition::Platform, 16), (Partition::Tenant(tenant), 16)]
        );
        db.cleanup().await;
    }

    #[tokio::test]
    async fn detects_modified_deleted_and_reordered_rows() {
        let cases: [(&'static str, i64, BreakKind); 5] = [
            (
                "UPDATE audit_logs SET action = 'evil' WHERE id = $1",
                3,
                BreakKind::ModifiedEntry,
            ),
            (
                "UPDATE audit_logs SET created_at = created_at + interval '1 microsecond'
                 WHERE id = $1",
                3,
                BreakKind::ModifiedEntry,
            ),
            (
                "DELETE FROM audit_logs WHERE id = $1",
                3,
                BreakKind::MissingEntry,
            ),
            // Tukar posisi entri 3 dan 4.
            ("swap", 3, BreakKind::ModifiedEntry),
            // Hash diganti: entri itu sendiri tidak cocok lagi.
            (
                "UPDATE audit_logs SET entry_hash = sha256('x') WHERE id = $1",
                3,
                BreakKind::ModifiedEntry,
            ),
        ];
        for (sql, seq, kind) in cases {
            let db = TestDb::new().await;
            let ids = fill(db.pool(), None, 5).await;
            if sql == "swap" {
                // Dua langkah agar tidak menabrak indeks unik chain_seq.
                tamper(
                    db.pool(),
                    "UPDATE audit_logs SET chain_seq = CASE id WHEN $1 THEN 104 ELSE 103 END
                     WHERE chain_seq IN (3, 4)",
                    Some(ids[2]),
                )
                .await;
                tamper(
                    db.pool(),
                    "UPDATE audit_logs SET chain_seq = chain_seq - 100 WHERE chain_seq > 100",
                    None,
                )
                .await;
            } else {
                tamper(db.pool(), sql, Some(ids[2])).await;
            }
            let b = first_break(db.pool(), &[], &[]).await;
            assert_eq!((b.seq, b.kind), (Some(seq), kind), "{sql}");
            db.cleanup().await;
        }
    }

    /// Entri diubah dan hash-nya dihitung ulang dengan benar: sambungan berikutnya putus.
    #[tokio::test]
    async fn detects_a_rehashed_entry_through_the_next_link() {
        let db = TestDb::new().await;
        let ids = fill(db.pool(), None, 4).await;
        rehash(db.pool(), ids[1]).await;
        let b = first_break(db.pool(), &[], &[]).await;
        assert_eq!((b.seq, b.kind), (Some(3), BreakKind::BrokenLink));
        assert_eq!(b.entry_id, Some(ids[2]));
        db.cleanup().await;
    }

    async fn rehash(pool: &PgPool, id: Uuid) {
        let mut e: ChainedEntry = sqlx::query_as(
            "SELECT id, tenant_id, actor_type, actor_id, action, resource_type, resource_id,
                    reason, ip::text AS ip, user_agent, metadata::text AS metadata, created_at,
                    chain_seq, prev_hash FROM audit_logs WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap();
        e.action = "evil".into();
        let sql = format!(
            "UPDATE audit_logs SET action = 'evil', entry_hash = '\\x{}' WHERE id = $1",
            hex::encode(e.hash())
        );
        tamper(pool, sql.leak(), Some(id)).await;
    }

    #[tokio::test]
    async fn detects_truncated_tail() {
        let db = TestDb::new().await;
        let keys = [key(1)];
        fill(db.pool(), None, 5).await;
        let external = checkpoint(db.pool(), &keys).await;
        assert_eq!(external.len(), 1);
        assert!(check(db.pool(), &keys, &[]).await.checkpoints_complete());

        // Kepala rantai masih menunjuk entri 5.
        tamper(
            db.pool(),
            "DELETE FROM audit_logs WHERE chain_seq > 3",
            None,
        )
        .await;
        let b = first_break(db.pool(), &[], &[]).await;
        assert_eq!((b.seq, b.kind), (Some(4), BreakKind::TruncatedTail));

        // Kepala ikut dimundurkan: hanya checkpoint yang tahu.
        tamper(
            db.pool(),
            "UPDATE audit_chain_heads SET last_seq = 3,
                last_hash = (SELECT entry_hash FROM audit_logs WHERE chain_seq = 3)",
            None,
        )
        .await;
        let blind = check(db.pool(), &[], &[]).await;
        let b = blind.first_break().unwrap();
        assert_eq!(
            (b.seq, b.kind),
            (Some(4), BreakKind::UncheckedCheckpointMismatch)
        );
        assert_eq!(blind.partitions[0].checkpoints_unchecked, 1);
        assert!(!blind.checkpoints_complete());
        let b = first_break(db.pool(), &keys, &[]).await;
        assert_eq!((b.seq, b.kind), (Some(4), BreakKind::TruncatedTail));

        // Checkpoint di database ikut dihapus: salinan luar tetap membuktikannya.
        tamper(db.pool(), "DELETE FROM audit_checkpoints", None).await;
        let blind = check(db.pool(), &keys, &[]).await;
        assert_eq!(blind.first_break(), None);
        assert!(!blind.checkpoints_complete());
        let json = serde_json::to_string(&external).unwrap();
        let external: Vec<Checkpoint> = serde_json::from_str(&json).unwrap();
        let b = first_break(db.pool(), &keys, &external).await;
        assert_eq!((b.seq, b.kind), (Some(4), BreakKind::TruncatedTail));
        db.cleanup().await;
    }

    #[tokio::test]
    async fn checkpoints_pin_history_and_cannot_be_forged() {
        let db = TestDb::new().await;
        let keys = [key(1)];
        let ids = fill(db.pool(), None, 3).await;
        checkpoint(db.pool(), &keys).await;
        // Tidak ada entri baru: tidak ada checkpoint baru.
        assert!(checkpoint(db.pool(), &keys).await.is_empty());

        // Rantai konsisten yang ditulis ulang.
        rehash(db.pool(), ids[2]).await;
        tamper(
            db.pool(),
            "UPDATE audit_chain_heads SET last_hash =
                (SELECT entry_hash FROM audit_logs WHERE chain_seq = 3)",
            None,
        )
        .await;
        let b = first_break(db.pool(), &[], &[]).await;
        assert_eq!(
            (b.seq, b.kind),
            (Some(3), BreakKind::UncheckedCheckpointMismatch)
        );
        let b = first_break(db.pool(), &keys, &[]).await;
        assert_eq!((b.seq, b.kind), (Some(3), BreakKind::CheckpointMismatch));
        let mut conn = db.pool().acquire().await.unwrap();
        assert!(matches!(
            create_checkpoints(&mut conn, &keys).await,
            Err(AuditChainError::Broken(_))
        ));
        drop(conn);

        // Checkpoint disesuaikan tanpa kunci.
        tamper(
            db.pool(),
            "UPDATE audit_checkpoints SET chain_hash =
                (SELECT entry_hash FROM audit_logs WHERE chain_seq = 3)",
            None,
        )
        .await;
        let b = first_break(db.pool(), &keys, &[]).await;
        assert_eq!(b.kind, BreakKind::InvalidCheckpoint);
        // Kunci lain: tidak diperiksa, bukan lolos.
        let other = check(db.pool(), &[key(2)], &[]).await;
        assert_eq!(other.first_break(), None);
        assert_eq!(other.partitions[0].checkpoints_unchecked, 1);
        assert!(!other.checkpoints_complete());
        db.cleanup().await;
    }

    async fn advance(pool: &PgPool, keys: &[MacKey]) -> AdvanceReport {
        let mut conn = pool.acquire().await.unwrap();
        advance_checkpoints(&mut conn, keys).await.unwrap()
    }

    #[tokio::test]
    async fn only_chains_that_grew_get_a_new_checkpoint() {
        let db = TestDb::new().await;
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        for owner in [None, Some(a), Some(b)] {
            fill(db.pool(), owner, 2).await;
        }
        let keys = [key(1)];
        assert_eq!(advance(db.pool(), &keys).await.created.len(), 3);
        assert!(advance(db.pool(), &keys).await.created.is_empty());
        fill(db.pool(), Some(a), 1).await;
        let report = advance(db.pool(), &keys).await;
        assert!(report.refused.is_empty());
        assert_eq!(report.created.len(), 1);
        assert_eq!(report.created[0].partition(), Partition::Tenant(a));
        assert_eq!(report.created[0].last_seq, 3);
        let full = check(db.pool(), &keys, &[]).await;
        assert_eq!(full.first_break(), None);
        assert!(full.checkpoints_complete());
        db.cleanup().await;
    }

    #[tokio::test]
    async fn a_refused_chain_does_not_stop_the_others() {
        for (sql, kind) in [
            (
                "UPDATE audit_logs SET action = 'evil' WHERE chain_seq = 4 AND tenant_id = $1",
                BreakKind::ModifiedEntry,
            ),
            (
                "DELETE FROM audit_logs WHERE chain_seq = 4 AND tenant_id = $1",
                BreakKind::MissingEntry,
            ),
            (
                "DELETE FROM audit_logs WHERE chain_seq = 5 AND tenant_id = $1",
                BreakKind::TruncatedTail,
            ),
            (
                "UPDATE audit_chain_heads SET last_seq = 1 WHERE partition_id = $1",
                BreakKind::TruncatedTail,
            ),
            (
                "UPDATE audit_chain_heads SET last_hash = sha256('x') WHERE partition_id = $1",
                BreakKind::HeadMismatch,
            ),
            (
                "UPDATE audit_checkpoints SET chain_hash = sha256('x') WHERE partition_id = $1",
                BreakKind::InvalidCheckpoint,
            ),
            (
                "DELETE FROM audit_chain_heads WHERE partition_id = $1",
                BreakKind::TruncatedTail,
            ),
        ] {
            let db = TestDb::new().await;
            let keys = [key(1)];
            let (bad, good) = (Uuid::now_v7(), Uuid::now_v7());
            for (owner, n) in [(bad, 2), (good, 1)] {
                fill(db.pool(), Some(owner), n).await;
            }
            assert_eq!(advance(db.pool(), &keys).await.created.len(), 2);
            for (owner, n) in [(bad, 3), (good, 1)] {
                fill(db.pool(), Some(owner), n).await;
            }
            tamper(db.pool(), sql, Some(bad)).await;
            let report = advance(db.pool(), &keys).await;
            assert_eq!(report.created.len(), 1, "{sql}");
            assert_eq!(report.created[0].partition(), Partition::Tenant(good));
            assert!(
                matches!(&report.refused[..], [AuditChainError::Broken(b)]
                    if b.kind == kind && b.partition == Partition::Tenant(bad)),
                "{sql}: {:?}",
                report.refused
            );
            db.cleanup().await;
        }
    }

    #[tokio::test]
    async fn a_rewritten_log_contradicts_checkpoints_of_a_retired_key() {
        let db = TestDb::new().await;
        fill(db.pool(), None, 5).await;
        let external = checkpoint(db.pool(), &[key(1)]).await;
        for sql in [
            "ALTER TABLE audit_logs DISABLE TRIGGER USER",
            "ALTER TABLE audit_chain_heads DISABLE TRIGGER USER",
            "ALTER TABLE audit_checkpoints DISABLE TRIGGER USER",
            "DELETE FROM audit_checkpoints",
            "DELETE FROM audit_logs",
            "DELETE FROM audit_chain_heads",
        ] {
            sqlx::query(sql).execute(db.pool()).await.unwrap();
        }
        fill(db.pool(), None, 4).await;

        // Too short, then long enough: the copy outside the database disagrees either way.
        let b = first_break(db.pool(), &[key(2)], &external).await;
        assert_eq!(
            (b.seq, b.kind),
            (Some(5), BreakKind::UncheckedCheckpointMismatch)
        );
        fill(db.pool(), None, 2).await;
        let signed = advance(db.pool(), &[key(2)]).await;
        assert_eq!((signed.created.len(), signed.refused.len()), (1, 0));
        assert_eq!(signed.first_signed[0].entries, 6);
        let b = first_break(db.pool(), &[key(2)], &external).await;
        assert_eq!(
            (b.seq, b.kind),
            (Some(5), BreakKind::UncheckedCheckpointMismatch)
        );
        let b = first_break(db.pool(), &[key(2), key(1)], &external).await;
        assert_eq!(b.kind, BreakKind::CheckpointMismatch);
        db.cleanup().await;
    }

    #[tokio::test]
    async fn checkpoints_continue_across_a_key_change() {
        let db = TestDb::new().await;
        fill(db.pool(), None, 2).await;
        advance(db.pool(), &[key(1)]).await;
        fill(db.pool(), None, 1).await;

        // The new key alone does not vouch for what only the old one can check.
        let report = advance(db.pool(), &[key(2)]).await;
        assert!(report.created.is_empty());
        assert!(matches!(
            report.refused[..],
            [AuditChainError::SigningKeyNotLoaded { .. }]
        ));
        let report = check(db.pool(), &[key(2)], &[]).await;
        assert_eq!(report.first_break(), None);
        assert!(!report.checkpoints_complete());
        assert!(report.partitions[0].unchecked_key_ids.contains(key(1).id()));

        // Both keys: signed again with the new one, once, even if the chain did not grow.
        let both = [key(2), key(1)];
        advance(db.pool(), &[key(1)]).await;
        assert_eq!(advance(db.pool(), &both).await.created.len(), 1);
        assert!(advance(db.pool(), &both).await.created.is_empty());
        assert!(checkpoint(db.pool(), &both).await.is_empty());
        let mut conn = db.pool().acquire().await.unwrap();
        let signers = last_signers(&mut conn, key(2).id()).await.unwrap();
        assert_eq!(signers, [(Some(key(2).id().to_owned()), 1)]);
        drop(conn);

        // From now on the new key is enough, and the old one still verifies its own.
        fill(db.pool(), None, 1).await;
        assert_eq!(advance(db.pool(), &[key(2)]).await.created.len(), 1);
        assert!(
            check(db.pool(), &[key(2)], &[])
                .await
                .checkpoints_complete()
        );
        let all = check(db.pool(), &both, &[]).await;
        assert_eq!(all.partitions[0].checkpoints_unchecked, 0);
        assert_eq!(all.partitions[0].checkpoints_verified, 4);
        db.cleanup().await;
    }

    #[tokio::test]
    async fn legacy_rows_are_reported_as_unverified_and_cannot_be_added() {
        let db = TestDb::new().await;
        fill(db.pool(), None, 2).await;
        let unhashed = "INSERT INTO audit_logs (id, actor_type, action)
                        VALUES (gen_random_uuid(), 'system', 'old')";
        // Setelah migrasi, database menolak baris tanpa hash.
        assert!(sqlx::query(unhashed).execute(db.pool()).await.is_err());

        // Tiru baris yang ditulis sebelum migrasi (tercatat di unchained_count).
        for sql in [
            "ALTER TABLE audit_logs DROP CONSTRAINT audit_logs_chained",
            unhashed,
        ] {
            sqlx::query(sql).execute(db.pool()).await.unwrap();
        }
        let b = first_break(db.pool(), &[], &[]).await;
        assert_eq!((b.seq, b.kind), (None, BreakKind::UnchainedCountChanged));
        tamper(
            db.pool(),
            "UPDATE audit_chain_heads SET unchained_count = 1",
            None,
        )
        .await;
        let report = check(db.pool(), &[], &[]).await;
        assert_eq!(report.first_break(), None);
        assert_eq!(report.partitions[0].verified_entries, 2);
        assert_eq!(report.partitions[0].unverified_entries, 1);
        db.cleanup().await;
    }

    /// Jalankan migrasi rantai di atas data lama yang sebenarnya.
    #[tokio::test]
    async fn migration_counts_existing_rows() {
        let db = TestDb::new().await;
        let mut tx = db.pool().begin().await.unwrap();
        sqlx::raw_sql(
            "DROP TABLE audit_logs, audit_chain_heads, audit_checkpoints CASCADE;
             DROP FUNCTION audit_logs_append_only, audit_chain_heads_guard,
                           audit_checkpoints_append_only;",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::raw_sql(include_str!(
            "../../../migrations/20261222000003_audit_logs.sql"
        ))
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::raw_sql(
            "INSERT INTO audit_logs (id, actor_type, action)
             SELECT gen_random_uuid(), 'system', 'old' FROM generate_series(1, 3)",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::raw_sql(include_str!(
            "../../../migrations/20261224000011_audit_chain.sql"
        ))
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();

        fill(db.pool(), None, 1).await;
        let report = check(db.pool(), &[], &[]).await;
        assert_eq!(report.first_break(), None);
        assert_eq!(report.partitions[0].unverified_entries, 3);
        assert_eq!(report.partitions[0].verified_entries, 1);
        db.cleanup().await;
    }

    #[tokio::test]
    async fn rls_and_guards_apply_to_the_application_role() {
        let db = TestDb::new().await;
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let mut tx = crate::encryption_keys::tests::app_role_tx(&db).await;
        // Append tanpa konteks apa pun diizinkan dan tetap berantai.
        for owner in [None, Some(a), Some(b), Some(b)] {
            audit::insert(&mut *tx, &entry(owner, "test.rls"))
                .await
                .unwrap();
        }
        let count = "SELECT count(*) FROM audit_logs";
        let visible = async |tx: &mut PgConnection| -> i64 {
            sqlx::query_scalar(count).fetch_one(tx).await.unwrap()
        };
        assert_eq!(visible(&mut tx).await, 0);
        assert!(matches!(
            verify(&mut tx, &[], &[]).await,
            Err(AuditChainError::PlatformContextRequired)
        ));

        let set = "SELECT set_config($1, $2, true)";
        let b_text = b.to_string();
        for (name, value, expected) in [
            ("app.tenant_id", b_text.as_str(), 2),
            ("app.tenant_id", "", 0),
            ("app.platform", "on", 4),
        ] {
            sqlx::query(set)
                .bind(name)
                .bind(value)
                .execute(&mut *tx)
                .await
                .unwrap();
            assert_eq!(visible(&mut tx).await, expected, "{name}={value}");
        }
        let report = verify(&mut tx, &[], &[]).await.unwrap();
        assert_eq!(report.first_break(), None);
        assert_eq!(report.partitions.len(), 3);
        assert_eq!(
            create_checkpoints(&mut tx, &[key(1)]).await.unwrap().len(),
            3
        );

        for sql in [
            "UPDATE audit_checkpoints SET last_seq = 9",
            "DELETE FROM audit_chain_heads",
            "UPDATE audit_chain_heads SET last_seq = last_seq - 1",
            "UPDATE audit_chain_heads SET last_seq = last_seq + 1, unchained_count = 5",
            "INSERT INTO audit_chain_heads VALUES (gen_random_uuid(), 7, sha256('x'), 0)",
        ] {
            let mut sp = tx.begin().await.unwrap();
            assert!(sqlx::query(sql).execute(&mut *sp).await.is_err(), "{sql}");
            sp.rollback().await.unwrap();
        }
        // Tidak ada policy UPDATE/DELETE: baris tidak tersentuh sekalipun hak tabel ada.
        for sql in [
            "UPDATE audit_logs SET action = 'x'",
            "DELETE FROM audit_logs",
        ] {
            let done = sqlx::query(sql).execute(&mut *tx).await.unwrap();
            assert_eq!(done.rows_affected(), 0);
        }
        tx.rollback().await.unwrap();
        db.cleanup().await;
    }
}
