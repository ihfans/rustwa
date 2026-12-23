use uuid::Uuid;

/// Error kripto. Pesan tidak pernah memuat material kunci, plaintext, atau ciphertext.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("cannot read master key file: {0}")]
    MasterKeyFile(#[source] std::io::Error),
    #[error("master key must be base64 that decodes to exactly 32 bytes")]
    MasterKeyFormat,
    #[error("operating system random number generator failed")]
    Random,
    #[error("ciphertext is malformed")]
    Malformed,
    #[error("ciphertext format version {0} is not supported")]
    UnsupportedVersion(u8),
    #[error("ciphertext algorithm {0} is not supported")]
    UnsupportedAlgorithm(u8),
    /// Ciphertext dienkripsi dengan DEK lain.
    #[error("ciphertext belongs to a different key ({0})")]
    WrongKeyId(Uuid),
    /// DEK dibungkus oleh KEK lain (mis. master key sudah diganti tanpa rewrap).
    #[error("data key is wrapped by {found}, but the loaded key is {expected}")]
    KekMismatch { expected: String, found: String },
    /// Konteks milik tenant lain daripada pemilik kunci.
    #[error("encryption context does not belong to the owner of this key")]
    ScopeMismatch,
    #[error("encryption failed")]
    Encrypt,
    /// Tag tidak cocok: kunci salah, AAD salah, atau data diubah. Sengaja tidak dibedakan.
    #[error("decryption failed: wrong key, wrong context or modified data")]
    Decrypt,
}
