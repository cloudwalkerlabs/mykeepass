//! Portable headless vault service and platform capability traits.
//!
//! Part of the Portable Headless Core tier (zero C FFI, zero desktop dependencies).
//! Desktop and future mobile (`UniFFI`) shells implement the traits defined here.

use mykeepass_kdbx::FormatVersion;
use mykeepass_passkey::KPEX_PASSKEY_PREFIX;
use thiserror::Error;
use zeroize::Zeroizing;

/// Canonical application identifier shared across desktop and packaging layers.
pub const APP_ID: &str = "dev.fanchao.MyKeePass";

/// Default KDBX format version created for new vaults.
pub const DEFAULT_VAULT_FORMAT: FormatVersion = FormatVersion::V4_1;

/// Attribute prefix recognized as WebAuthn passkey metadata.
pub const PASSKEY_ATTRIBUTE_PREFIX: &str = KPEX_PASSKEY_PREFIX;

/// Errors returned by platform capability adapters.
#[derive(Debug, Error)]
pub enum PlatformError {
    /// Requested capability is not available on this host.
    #[error("platform capability unavailable: {0}")]
    Unavailable(String),
    /// The user cancelled an interactive prompt (e.g. biometrics or hardware touch).
    #[error("operation cancelled by user")]
    Cancelled,
    /// Underlying platform adapter failure.
    #[error("platform error: {0}")]
    Backend(String),
}

/// Reads, stores, and deletes named secrets in the OS keychain or keystore.
pub trait SecretStore: Send + Sync {
    /// Reads a secret by logical key, returning `None` if absent.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if the underlying keychain cannot be accessed.
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError>;

    /// Stores or replaces a secret under `key`.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if the secret cannot be persisted.
    fn set_secret(&self, key: &str, secret: &[u8]) -> Result<(), PlatformError>;

    /// Deletes a secret if present.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if deletion fails.
    fn delete_secret(&self, key: &str) -> Result<(), PlatformError>;
}

/// Prompts native OS biometrics (Touch ID, Windows Hello, Secret Service / polkit).
pub trait BiometricGate: Send + Sync {
    /// Returns whether biometric verification is available on this device.
    fn is_available(&self) -> bool;

    /// Requests user verification with the provided human-readable prompt.
    ///
    /// # Errors
    /// Returns [`PlatformError::Cancelled`] or [`PlatformError::Unavailable`] on failure.
    fn verify(&self, reason: &str) -> Result<(), PlatformError>;
}

/// Executes hardware HMAC-SHA1 challenge-response (e.g. `YubiKey` USB or mobile NFC).
pub trait ChallengeResponseProvider: Send + Sync {
    /// Sends `challenge` to the configured hardware slot and returns the 20-byte response.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if no token is present or the challenge fails.
    fn challenge_response(&self, slot: u8, challenge: &[u8]) -> Result<[u8; 20], PlatformError>;
}

/// Writes atomic local snapshots and rolling pre-merge backups.
pub trait BackupStore: Send + Sync {
    /// Persists a named pre-merge vault snapshot.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if the backup cannot be written safely.
    fn save_backup(&self, vault_id: &str, payload: &[u8]) -> Result<(), PlatformError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_id_matches_reverse_dns() {
        assert_eq!(APP_ID, "dev.fanchao.MyKeePass");
        assert_eq!(DEFAULT_VAULT_FORMAT, FormatVersion::V4_1);
        assert_eq!(PASSKEY_ATTRIBUTE_PREFIX, "KPEX_PASSKEY_");
    }
}
