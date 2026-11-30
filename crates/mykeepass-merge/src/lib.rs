//! Deterministic entry-level KDBX database merger.
//!
//! Part of the Portable Headless Core tier (zero C FFI, zero desktop dependencies).

use mykeepass_kdbx::FormatVersion;
use thiserror::Error;

/// Errors returned when merging two KDBX vaults cannot proceed safely.
#[derive(Debug, Error)]
pub enum MergeError {
    /// The remote vault cannot be merged with the local vault.
    #[error("incompatible vault merge: {0}")]
    Incompatible(String),
}

/// Summary of changes produced by merging two KDBX vaults.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MergeReport {
    /// Number of entries added from the remote vault.
    pub entries_added: usize,
    /// Number of entries updated (with prior versions preserved in history).
    pub entries_updated: usize,
    /// Number of entries removed due to newer tombstones.
    pub entries_deleted: usize,
}

/// Returns the target KDBX format version emitted after a merge.
#[must_use]
pub const fn merged_format_version() -> FormatVersion {
    FormatVersion::V4_1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_targets_kdbx_4_1() {
        assert_eq!(merged_format_version(), FormatVersion::V4_1);
    }
}
