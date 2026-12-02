//! `KPEX_PASSKEY_*` custom attribute codec compatible with KeePassXC, KeePassDX,
//! Strongbox, and KeePassium.

use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

use crate::{
    KPEX_PASSKEY_CREDENTIAL_ID, KPEX_PASSKEY_FLAG_BE, KPEX_PASSKEY_PRIVATE_KEY_PEM,
    KPEX_PASSKEY_RELYING_PARTY, KPEX_PASSKEY_USER_HANDLE, KPEX_PASSKEY_USERNAME, PasskeyError,
    PrivateKeyPem,
};

/// A portable WebAuthn passkey record stored in a KDBX entry via `KPEX_PASSKEY_*` attributes.
#[derive(Clone)]
pub struct PasskeyRecord {
    /// Raw WebAuthn credential identifier bytes.
    pub credential_id: Vec<u8>,
    /// PKCS#8 PEM-encoded private key (zeroized on drop; must be stored protected in KDBX).
    pub private_key_pem: PrivateKeyPem,
    /// Relying Party identifier (`rpId`, e.g. `github.com`).
    pub relying_party: String,
    /// Account username associated with the passkey.
    pub username: String,
    /// Raw WebAuthn user handle bytes (`user.id`).
    pub user_handle: Vec<u8>,
    /// Backup eligibility flag (`BE`).
    pub backup_eligible: bool,
}

impl std::fmt::Debug for PasskeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyRecord")
            .field("credential_id_len", &self.credential_id.len())
            .field("private_key_pem", &"[REDACTED]")
            .field("relying_party", &self.relying_party)
            .field("username", &self.username)
            .field("user_handle_len", &self.user_handle.len())
            .field("backup_eligible", &self.backup_eligible)
            .finish()
    }
}

/// Encoded `KPEX_PASSKEY_*` attributes split cleanly into plain metadata fields
/// and the protected private key PEM so callers never store the private key in plain text.
pub struct PasskeyAttributes {
    /// Non-secret `KPEX_PASSKEY_*` plain string attributes.
    pub plain: Vec<(&'static str, String)>,
    /// Protected private key attribute (`KPEX_PASSKEY_PRIVATE_KEY_PEM`).
    pub protected_private_key: (&'static str, PrivateKeyPem),
}

impl std::fmt::Debug for PasskeyAttributes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyAttributes")
            .field("plain", &self.plain)
            .field(
                "protected_private_key",
                &(self.protected_private_key.0, "[REDACTED]"),
            )
            .finish()
    }
}

impl PasskeyRecord {
    /// Decodes a [`PasskeyRecord`] from an entry's string field lookup function.
    ///
    /// # Errors
    ///
    /// Returns [`PasskeyError::MissingAttribute`] if any required attribute is absent
    /// or [`PasskeyError::InvalidEncoding`] if base64url fields are malformed.
    pub fn from_attributes<'a, F>(mut get_field: F) -> Result<Self, PasskeyError>
    where
        F: FnMut(&str) -> Option<&'a str>,
    {
        let cred_b64 = get_field(KPEX_PASSKEY_CREDENTIAL_ID)
            .filter(|s| !s.trim().is_empty())
            .ok_or(PasskeyError::MissingAttribute(KPEX_PASSKEY_CREDENTIAL_ID))?;
        let pem = get_field(KPEX_PASSKEY_PRIVATE_KEY_PEM)
            .filter(|s| !s.trim().is_empty())
            .ok_or(PasskeyError::MissingAttribute(KPEX_PASSKEY_PRIVATE_KEY_PEM))?;
        let relying_party = get_field(KPEX_PASSKEY_RELYING_PARTY)
            .filter(|s| !s.trim().is_empty())
            .ok_or(PasskeyError::MissingAttribute(KPEX_PASSKEY_RELYING_PARTY))?
            .trim()
            .to_ascii_lowercase();
        let username = get_field(KPEX_PASSKEY_USERNAME)
            .unwrap_or_default()
            .to_owned();
        let user_handle_b64 = get_field(KPEX_PASSKEY_USER_HANDLE).unwrap_or_default();

        let credential_id = decode_b64url_flexible(cred_b64)?;
        let user_handle = if user_handle_b64.trim().is_empty() {
            Vec::new()
        } else {
            decode_b64url_flexible(user_handle_b64)?
        };
        let backup_eligible = parse_flag_be(get_field(KPEX_PASSKEY_FLAG_BE));

        Ok(Self {
            credential_id,
            private_key_pem: Zeroizing::new(pem.to_owned()),
            relying_party,
            username,
            user_handle,
            backup_eligible,
        })
    }

    /// Encodes this record into standard `KPEX_PASSKEY_*` attributes.
    #[must_use]
    pub fn to_attributes(&self) -> PasskeyAttributes {
        PasskeyAttributes {
            plain: vec![
                (KPEX_PASSKEY_CREDENTIAL_ID, self.credential_id_b64url()),
                (KPEX_PASSKEY_RELYING_PARTY, self.relying_party.clone()),
                (KPEX_PASSKEY_USERNAME, self.username.clone()),
                (KPEX_PASSKEY_USER_HANDLE, self.user_handle_b64url()),
                (
                    KPEX_PASSKEY_FLAG_BE,
                    if self.backup_eligible { "1" } else { "0" }.to_owned(),
                ),
            ],
            protected_private_key: (KPEX_PASSKEY_PRIVATE_KEY_PEM, self.private_key_pem.clone()),
        }
    }

    /// Returns the credential ID encoded as unpadded base64url.
    #[must_use]
    pub fn credential_id_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.credential_id)
    }

    /// Returns the user handle encoded as unpadded base64url.
    #[must_use]
    pub fn user_handle_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.user_handle)
    }
}

/// Decodes unpadded or padded base64url (also accepting standard base64 `+`/`/` from older exports).
pub(crate) fn decode_b64url_flexible(input: &str) -> Result<Vec<u8>, PasskeyError> {
    let trimmed = input.trim();
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(trimmed) {
        return Ok(bytes);
    }
    if let Ok(bytes) = URL_SAFE.decode(trimmed) {
        return Ok(bytes);
    }
    let normalized = trimmed.replace('+', "-").replace('/', "_");
    let no_pad = normalized.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(no_pad)
        .map_err(|e| PasskeyError::InvalidEncoding(format!("invalid base64url: {e}")))
}

fn parse_flag_be(raw: Option<&str>) -> bool {
    match raw.map(str::trim) {
        Some("0" | "false" | "FALSE" | "False") => false,
        // Default to backup-eligible (true) for synced KDBX vaults when omitted or "1"/"true".
        _ => true,
    }
}
