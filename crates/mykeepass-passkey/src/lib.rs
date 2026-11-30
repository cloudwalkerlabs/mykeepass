//! Pure-Rust WebAuthn / FIDO2 passkey engine and `KPEX_PASSKEY_*` attribute codec.
//!
//! Part of the Portable Headless Core tier (zero C FFI, zero desktop dependencies).

use thiserror::Error;
use zeroize::Zeroizing;

/// Standard KeePassXC-compatible custom attribute key prefix for passkeys.
pub const KPEX_PASSKEY_PREFIX: &str = "KPEX_PASSKEY_";

/// Attribute storing the base64url credential ID.
pub const KPEX_PASSKEY_CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";

/// Attribute storing the PEM-encoded private key (protected).
pub const KPEX_PASSKEY_PRIVATE_KEY_PEM: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";

/// Attribute storing the relying party ID (`rpId`).
pub const KPEX_PASSKEY_RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";

/// Attribute storing the account username.
pub const KPEX_PASSKEY_USERNAME: &str = "KPEX_PASSKEY_USERNAME";

/// Attribute storing the base64url user handle.
pub const KPEX_PASSKEY_USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";

/// Attribute storing the backup eligibility flag (`BE`).
pub const KPEX_PASSKEY_FLAG_BE: &str = "KPEX_PASSKEY_FLAG_BE";

/// Zeroizing wrapper for a passkey private key PEM string.
pub type PrivateKeyPem = Zeroizing<String>;

/// Errors produced while encoding, decoding, or signing WebAuthn passkeys.
#[derive(Debug, Error)]
pub enum PasskeyError {
    /// Required `KPEX_PASSKEY_*` attribute is missing from the entry.
    #[error("missing required passkey attribute: {0}")]
    MissingAttribute(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passkey_attribute_names_share_standard_prefix() {
        for key in [
            KPEX_PASSKEY_CREDENTIAL_ID,
            KPEX_PASSKEY_PRIVATE_KEY_PEM,
            KPEX_PASSKEY_RELYING_PARTY,
            KPEX_PASSKEY_USERNAME,
            KPEX_PASSKEY_USER_HANDLE,
            KPEX_PASSKEY_FLAG_BE,
        ] {
            assert!(key.starts_with(KPEX_PASSKEY_PREFIX));
        }
        let pem: PrivateKeyPem = Zeroizing::new(String::new());
        assert_eq!(pem.as_str(), "");
    }
}
