use uuid::Uuid;

/// Lokasi logis sebuah nilai terenkripsi. Ikut diautentikasi (AAD), sehingga ciphertext yang
/// dipindahkan ke tenant, tabel, kolom, atau record lain gagal didekripsi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldContext<'a> {
    /// `None` untuk data milik platform.
    pub tenant_id: Option<Uuid>,
    pub table: &'a str,
    pub column: &'a str,
    pub record_id: Uuid,
}

impl FieldContext<'_> {
    /// AAD = domain || header ciphertext || konteks (setiap bagian diawali panjangnya).
    pub(crate) fn to_aad(self, header: &[u8]) -> Vec<u8> {
        let mut out = AadBuilder::new(b"rustwa/field/v1");
        out.bytes(header);
        out.tenant(self.tenant_id);
        out.bytes(self.table.as_bytes());
        out.bytes(self.column.as_bytes());
        out.bytes(self.record_id.as_bytes());
        out.finish()
    }
}

/// Penyusun AAD yang tidak ambigu: setiap bagian diawali panjang `u64` big-endian.
pub(crate) struct AadBuilder(Vec<u8>);

impl AadBuilder {
    pub fn new(domain: &[u8]) -> Self {
        let mut b = Self(Vec::with_capacity(160));
        b.bytes(domain);
        b
    }

    pub fn bytes(&mut self, part: &[u8]) {
        self.0.extend_from_slice(&(part.len() as u64).to_be_bytes());
        self.0.extend_from_slice(part);
    }

    /// Tenant: panjang 0 = platform, panjang 16 = UUID tenant.
    pub fn tenant(&mut self, tenant_id: Option<Uuid>) {
        self.bytes(tenant_id.as_ref().map_or(&[][..], |t| t.as_bytes()));
    }

    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}
