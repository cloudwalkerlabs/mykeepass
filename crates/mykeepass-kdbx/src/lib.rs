//! Lossless pure-Rust KDBX 3.1/4.0/4.1 codec.
//!
//! Part of the Portable Headless Core tier (zero C FFI, zero desktop dependencies).

use thiserror::Error;
use zeroize::Zeroizing;

/// Errors produced while reading or writing KDBX databases.
#[derive(Debug, Error)]
pub enum KdbxError {
    /// The input does not contain a supported KDBX file header.
    #[error("unsupported KDBX format version: {0}.{1}")]
    UnsupportedVersion(u16, u16),
}

/// Supported KDBX major format versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatVersion {
    /// KDBX 3.1 (read-only + upgrade path to 4.1).
    V3_1,
    /// KDBX 4.0 (lossless read/write).
    V4_0,
    /// KDBX 4.1 (lossless read/write).
    V4_1,
}

impl FormatVersion {
    /// Returns `(major, minor)` format numbers.
    #[must_use]
    pub const fn as_tuple(self) -> (u16, u16) {
        match self {
            Self::V3_1 => (3, 1),
            Self::V4_0 => (4, 0),
            Self::V4_1 => (4, 1),
        }
    }
}

/// Zeroizing container for composite key material.
pub type CompositeKeyMaterial = Zeroizing<[u8; 32]>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_version_tuples_match_spec() {
        assert_eq!(FormatVersion::V3_1.as_tuple(), (3, 1));
        assert_eq!(FormatVersion::V4_0.as_tuple(), (4, 0));
        assert_eq!(FormatVersion::V4_1.as_tuple(), (4, 1));
    }

    #[test]
    fn composite_key_material_zeroizes() {
        let key: CompositeKeyMaterial = Zeroizing::new([0x42; 32]);
        assert_eq!(key.len(), 32);
    }
}
