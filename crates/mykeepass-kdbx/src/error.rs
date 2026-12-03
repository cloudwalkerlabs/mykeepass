//! Error types for KDBX parsing, decryption, and serialization.

use thiserror::Error;

/// Errors produced while reading, decrypting, or writing KDBX databases.
#[derive(Debug, Error)]
pub enum KdbxError {
    /// Input or output exceeds the supported resource budget.
    #[error("KDBX resource limit exceeded: {0}")]
    ResourceLimit(&'static str),

    /// The input does not begin with the KDBX magic signature bytes.
    #[error("invalid KDBX file signature")]
    InvalidSignature,

    /// The KDBX format version is not supported.
    #[error("unsupported KDBX format version: {0}.{1}")]
    UnsupportedVersion(u16, u16),

    /// A header or binary structure is truncated or malformed.
    #[error("malformed KDBX structure: {0}")]
    MalformedHeader(String),

    /// A required header field is missing.
    #[error("missing required KDBX header field: {0}")]
    MissingHeaderField(&'static str),

    /// The outer header SHA-256 digest did not match (file corruption).
    #[error("KDBX header hash mismatch (file may be corrupted)")]
    HeaderHashMismatch,

    /// Master key verification failed (wrong password/keyfile/challenge-response or tampered header).
    #[error("invalid master credentials or tampered KDBX header")]
    InvalidCredentials,

    /// HMAC or block hash verification failed in the encrypted payload stream.
    #[error("payload integrity check failed: {0}")]
    IntegrityError(String),

    /// Unsupported cipher UUID.
    #[error("unsupported cipher UUID: {0}")]
    UnsupportedCipher(String),

    /// Unsupported KDF UUID or invalid KDF parameters.
    #[error("unsupported or invalid KDF: {0}")]
    InvalidKdf(String),

    /// Unsupported inner random stream algorithm ID.
    #[error("unsupported inner random stream ID: {0}")]
    UnsupportedInnerStream(u32),

    /// Unsupported compression flags value.
    #[error("unsupported compression flags: {0}")]
    UnsupportedCompression(u32),

    /// Keyfile could not be parsed or failed integrity verification.
    #[error("invalid keyfile: {0}")]
    InvalidKeyFile(String),

    /// Challenge-response provider returned an error.
    #[error("challenge-response failed: {0}")]
    ChallengeResponse(String),

    /// Decryption or padding error.
    #[error("decryption failed: {0}")]
    Crypto(String),

    /// Decompression or compression error.
    #[error("compression error: {0}")]
    Compression(String),

    /// XML parsing or serialization error.
    #[error("XML codec error: {0}")]
    Xml(String),

    /// I/O error reading or writing a KDBX file.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
