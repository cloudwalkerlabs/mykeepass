//! Pure-Rust WebAuthn / FIDO2 passkey engine and `KPEX_PASSKEY_*` attribute codec.
//!
//! Part of the Portable Headless Core tier (zero C FFI, zero desktop dependencies).

pub mod codec;
pub mod crypto;
pub mod webauthn;

use thiserror::Error;
use zeroize::Zeroizing;

pub use crate::codec::{PasskeyAttributes, PasskeyRecord};
pub use crate::crypto::{COSE_ALG_EDDSA, COSE_ALG_ES256, PasskeyAlgorithm};
pub use crate::webauthn::{
    AssertionRequest, AssertionResponse, RegistrationRequest, RegistrationResponse, create_passkey,
    create_passkey_with_client_data, detect_algorithm, matches_passkey, sign_assertion,
    sign_assertion_with_client_data, validate_rp_id_for_origin, verify_assertion,
};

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
    /// Malformed base64url, JSON, or field encoding.
    #[error("invalid passkey encoding: {0}")]
    InvalidEncoding(String),
    /// Invalid or unsupported browser origin.
    #[error("invalid WebAuthn origin: {0}")]
    InvalidOrigin(String),
    /// Relying Party ID does not match the browser origin or stored credential.
    #[error("relying party ID '{rp_id}' does not match origin '{origin}'")]
    RpIdMismatch {
        /// Requested or stored Relying Party ID.
        rp_id: String,
        /// Browser origin.
        origin: String,
    },
    /// None of the requested COSE algorithms are supported.
    #[error("no supported WebAuthn algorithm in requested list: {0:?}")]
    UnsupportedAlgorithm(Vec<i64>),
    /// Stored private key PEM could not be parsed as P-256 or Ed25519 PKCS#8.
    #[error("invalid passkey private key: {0}")]
    InvalidPrivateKey(String),
    /// CBOR/COSE serialization or deserialization error.
    #[error("CBOR encoding error: {0}")]
    Cbor(String),
    /// Cryptographic key/SPKI operation failed.
    #[error("cryptographic error: {0}")]
    Crypto(String),
    /// Signature verification failed.
    #[error("signature verification failed: {0}")]
    InvalidSignature(String),
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn platform_assertion_signs_trusted_client_hash() -> Result<(), Box<dyn std::error::Error>> {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use sha2::{Digest as _, Sha256};

        let real_client_data = br#"{"type":"webauthn.get","origin":"https://example.com","challenge":"dGVzdA","crossOrigin":true}"#;
        let placeholder = b"{}";
        let (record, registration) = create_passkey_with_client_data(
            &RegistrationRequest {
                origin: "https://example.com".into(),
                rp_id: "example.com".into(),
                rp_name: None,
                user_id: vec![1, 2, 3],
                user_name: "example".into(),
                user_display_name: None,
                challenge_b64url: "dGVzdA".into(),
                pub_key_cred_params: vec![COSE_ALG_ES256],
                cross_origin: false,
                user_verified: true,
            },
            placeholder,
        )?;
        assert_eq!(
            registration.client_data_json_b64url,
            URL_SAFE_NO_PAD.encode(placeholder)
        );

        let request = AssertionRequest {
            origin: "https://example.com".into(),
            rp_id: "example.com".into(),
            challenge_b64url: "dGVzdA".into(),
            cross_origin: false,
            user_verified: true,
        };
        let mut assertion = sign_assertion_with_client_data(
            &record,
            &request,
            placeholder,
            Some(Sha256::digest(real_client_data).into()),
        )?;
        assert!(verify_assertion(&record, &assertion).is_err());
        assertion.client_data_json_b64url = URL_SAFE_NO_PAD.encode(real_client_data);
        verify_assertion(&record, &assertion)?;
        Ok(())
    }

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
    }

    #[test]
    fn es256_registration_attribute_round_trip_and_assertion_verify() -> Result<(), PasskeyError> {
        let reg_req = RegistrationRequest {
            origin: "https://login.github.com".to_owned(),
            rp_id: "github.com".to_owned(),
            rp_name: Some("GitHub".to_owned()),
            user_id: b"user-handle-42".to_vec(),
            user_name: "octocat".to_owned(),
            user_display_name: Some("The Octocat".to_owned()),
            challenge_b64url: "dGVzdC1jaGFsbGVuZ2UtMTIz".to_owned(),
            pub_key_cred_params: vec![COSE_ALG_ES256, COSE_ALG_EDDSA],
            cross_origin: false,
            user_verified: true,
        };

        let (record, reg_resp) = create_passkey(&reg_req)?;
        assert_eq!(reg_resp.public_key_algorithm, COSE_ALG_ES256);
        assert_eq!(detect_algorithm(&record)?, PasskeyAlgorithm::Es256);
        assert!(record.private_key_pem.contains("BEGIN PRIVATE KEY"));

        // Encode to KPEX_PASSKEY_* attributes and decode back
        let attrs = record.to_attributes();
        let mut map = HashMap::<String, String>::new();
        for (k, v) in attrs.plain {
            map.insert(k.to_owned(), v);
        }
        map.insert(
            attrs.protected_private_key.0.to_owned(),
            attrs.protected_private_key.1.to_string(),
        );
        let decoded = PasskeyRecord::from_attributes(|k| map.get(k).map(String::as_str))?;
        assert_eq!(decoded.credential_id, record.credential_id);
        assert_eq!(decoded.relying_party, "github.com");
        assert_eq!(decoded.username, "octocat");
        assert_eq!(decoded.user_handle, b"user-handle-42");
        assert!(decoded.backup_eligible);

        // Sign and verify assertion
        let assert_req = AssertionRequest {
            origin: "https://github.com".to_owned(),
            rp_id: "github.com".to_owned(),
            challenge_b64url: "YXNzZXJ0aW9uLWNoYWxsZW5nZQ".to_owned(),
            cross_origin: false,
            user_verified: true,
        };
        let assertion = sign_assertion(&decoded, &assert_req)?;
        verify_assertion(&decoded, &assertion)?;

        // Tampered signature must fail verification
        let mut tampered = assertion;
        tampered.signature_b64url = "AAAA".to_owned();
        assert!(verify_assertion(&decoded, &tampered).is_err());

        Ok(())
    }

    #[test]
    fn eddsa_registration_and_assertion_verify() -> Result<(), PasskeyError> {
        let reg_req = RegistrationRequest {
            origin: "http://localhost:8080".to_owned(),
            rp_id: "localhost".to_owned(),
            rp_name: None,
            user_id: b"local-user".to_vec(),
            user_name: "dev@localhost".to_owned(),
            user_display_name: None,
            challenge_b64url: "bG9jYWwtY2hhbGxlbmdl".to_owned(),
            pub_key_cred_params: vec![COSE_ALG_EDDSA],
            cross_origin: false,
            user_verified: false,
        };

        let (record, reg_resp) = create_passkey(&reg_req)?;
        assert_eq!(reg_resp.public_key_algorithm, COSE_ALG_EDDSA);
        assert_eq!(detect_algorithm(&record)?, PasskeyAlgorithm::EdDsa);

        let assert_req = AssertionRequest {
            origin: "http://localhost:3000".to_owned(),
            rp_id: "localhost".to_owned(),
            challenge_b64url: "bG9jYWwtYXNzZXJ0".to_owned(),
            cross_origin: false,
            user_verified: false,
        };
        let assertion = sign_assertion(&record, &assert_req)?;
        verify_assertion(&record, &assertion)?;
        Ok(())
    }

    #[test]
    fn origin_and_rp_id_validation_rejects_spoofing() {
        assert!(validate_rp_id_for_origin("https://github.com", "github.com").is_ok());
        assert!(validate_rp_id_for_origin("https://sub.github.com", "github.com").is_ok());
        assert!(validate_rp_id_for_origin("http://localhost:3000", "localhost").is_ok());

        // Spoofed prefix must fail
        assert!(validate_rp_id_for_origin("https://evilgithub.com", "github.com").is_err());
        // Bare TLD must fail
        assert!(validate_rp_id_for_origin("https://github.com", "com").is_err());
        assert!(validate_rp_id_for_origin("https://example.co.uk", "co.uk").is_err());
        assert!(validate_rp_id_for_origin("https://user.github.io", "github.io").is_err());
        assert!(
            validate_rp_id_for_origin("https://github.com/settings?secret=x", "github.com")
                .is_err()
        );
        assert_eq!(
            validate_rp_id_for_origin("https://login.bücher.de", "bücher.de")
                .as_deref()
                .ok(),
            Some("xn--bcher-kva.de"),
        );
        // Non-loopback HTTP must fail
        assert!(validate_rp_id_for_origin("http://github.com", "github.com").is_err());
    }

    #[test]
    fn debug_redacts_private_key() -> Result<(), PasskeyError> {
        let (record, _) = create_passkey(&RegistrationRequest {
            origin: "https://example.com".to_owned(),
            rp_id: "example.com".to_owned(),
            rp_name: None,
            user_id: b"u1".to_vec(),
            user_name: "alice".to_owned(),
            user_display_name: None,
            challenge_b64url: "Y2hhbGxlbmdl".to_owned(),
            pub_key_cred_params: vec![COSE_ALG_ES256],
            cross_origin: false,
            user_verified: false,
        })?;
        let dbg = format!("{record:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("BEGIN PRIVATE KEY"));
        Ok(())
    }
}
