//! Pure-Rust WebAuthn registration (`create_passkey`) and assertion (`sign_assertion`) engine.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value as CborValue;
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use url::Url;

use crate::PasskeyError;
use crate::codec::PasskeyRecord;
use crate::crypto::{PasskeyAlgorithm, PasskeyKeyPair};

/// Authenticator data flag: User Present (UP).
const FLAG_UP: u8 = 0x01;
/// Authenticator data flag: User Verified (UV).
const FLAG_UV: u8 = 0x04;
/// Authenticator data flag: Backup Eligible (BE).
const FLAG_BE: u8 = 0x08;
/// Authenticator data flag: Backup State (BS).
const FLAG_BS: u8 = 0x10;
/// Authenticator data flag: Attested Credential Data included (AT).
const FLAG_AT: u8 = 0x40;

/// Fixed 16-byte AAGUID identifying MyKeePass (zero AAGUID for `"none"` attestation).
const MYKEEPASS_AAGUID: [u8; 16] = [0u8; 16];

/// WebAuthn `clientDataJSON` structure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct CollectedClientData<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    challenge: &'a str,
    origin: &'a str,
    cross_origin: bool,
}

/// Request parameters for creating a new WebAuthn passkey.
#[derive(Debug, Clone)]
pub struct RegistrationRequest {
    /// Browser origin (e.g. `https://github.com`).
    pub origin: String,
    /// Relying Party ID (e.g. `github.com`).
    pub rp_id: String,
    /// Relying Party display name, if provided.
    pub rp_name: Option<String>,
    /// Raw WebAuthn `user.id` handle bytes.
    pub user_id: Vec<u8>,
    /// Account username (`user.name`).
    pub user_name: String,
    /// Account display name (`user.displayName`).
    pub user_display_name: Option<String>,
    /// Base64url-encoded challenge from the Relying Party.
    pub challenge_b64url: String,
    /// Ordered COSE algorithm identifiers from `pubKeyCredParams`.
    pub pub_key_cred_params: Vec<i64>,
    /// Whether the request originated from a cross-origin iframe.
    pub cross_origin: bool,
    /// Whether user verification (`UV`) was performed for this request.
    pub user_verified: bool,
}

/// Output of a WebAuthn passkey registration, ready to return to `keepassxc-browser`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationResponse {
    /// Base64url-encoded credential ID (`id` / `rawId`).
    pub credential_id_b64url: String,
    /// Base64url-encoded `clientDataJSON` UTF-8 bytes.
    pub client_data_json_b64url: String,
    /// Base64url-encoded CBOR `attestationObject`.
    pub attestation_object_b64url: String,
    /// Base64url-encoded `authenticatorData`.
    pub authenticator_data_b64url: String,
    /// Base64url-encoded DER `SubjectPublicKeyInfo` (`publicKey`).
    pub public_key_spki_b64url: String,
    /// Selected COSE algorithm identifier (`-7` for ES256, `-8` for `EdDSA`).
    pub public_key_algorithm: i64,
    /// Supported authenticator transports (e.g. `["internal"]`).
    pub transports: Vec<String>,
}

/// Request parameters for signing a WebAuthn authentication assertion.
#[derive(Debug, Clone)]
pub struct AssertionRequest {
    /// Browser origin (e.g. `https://github.com`).
    pub origin: String,
    /// Relying Party ID (e.g. `github.com`).
    pub rp_id: String,
    /// Base64url-encoded challenge from the Relying Party.
    pub challenge_b64url: String,
    /// Whether the request originated from a cross-origin iframe.
    pub cross_origin: bool,
    /// Whether user verification (`UV`) was performed for this request.
    pub user_verified: bool,
}

/// Output of a WebAuthn passkey assertion, ready to return to `keepassxc-browser`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssertionResponse {
    /// Base64url-encoded credential ID (`id` / `rawId`).
    pub credential_id_b64url: String,
    /// Base64url-encoded `clientDataJSON` UTF-8 bytes.
    pub client_data_json_b64url: String,
    /// Base64url-encoded `authenticatorData`.
    pub authenticator_data_b64url: String,
    /// Base64url-encoded signature bytes (DER for ES256, raw 64 bytes for `EdDSA`).
    pub signature_b64url: String,
    /// Base64url-encoded user handle (`userHandle`).
    pub user_handle_b64url: String,
}

/// Validates that `rp_id` is a legal WebAuthn Relying Party ID for `origin`.
///
/// Rules:
/// - `origin` must be `https://...` or loopback `http://localhost` / `http://127.0.0.1` / `http://[::1]`.
/// - Domain IDs are canonicalized to ASCII and must be registrable. A parent RP ID
///   must match a full suffix of the origin host. Loopback addresses require an exact match.
///
/// # Errors
///
/// Returns [`PasskeyError::InvalidOrigin`] or [`PasskeyError::RpIdMismatch`] on failure.
pub fn validate_rp_id_for_origin(origin: &str, rp_id: &str) -> Result<String, PasskeyError> {
    let parsed = parse_origin(origin)?;
    let host = parsed.host().ok_or_else(invalid_origin)?;
    let normalized = normalize_rp_id(rp_id);
    if let Some(normalized) = normalized {
        let allowed = match host {
            url::Host::Domain(domain) if domain != "localhost" => {
                psl::domain_str(&normalized).is_some()
                    && (domain == normalized
                        || domain
                            .strip_suffix(&normalized)
                            .is_some_and(|prefix| prefix.ends_with('.')))
            }
            _ => parsed.host_str() == Some(normalized.as_str()),
        };
        if allowed {
            return Ok(normalized);
        }
    }

    Err(PasskeyError::RpIdMismatch {
        rp_id: rp_id.to_owned(),
        origin: origin.to_owned(),
    })
}

fn invalid_origin() -> PasskeyError {
    PasskeyError::InvalidOrigin(
        "expected a secure origin without URL credentials, path or query".into(),
    )
}

fn parse_origin(origin: &str) -> Result<Url, PasskeyError> {
    let parsed = Url::parse(origin).map_err(|_| invalid_origin())?;
    let loopback = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if (parsed.scheme() == "https" || (parsed.scheme() == "http" && loopback))
        && parsed.host().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.path() == "/"
        && parsed.query().is_none()
        && parsed.fragment().is_none()
    {
        Ok(parsed)
    } else {
        Err(invalid_origin())
    }
}

fn normalize_rp_id(rp_id: &str) -> Option<String> {
    if rp_id.is_empty()
        || rp_id.ends_with('.')
        || rp_id.bytes().any(|b| {
            matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#' | b'%') || b.is_ascii_whitespace()
        })
    {
        return None;
    }
    url::Host::parse(rp_id).ok().map(|host| host.to_string())
}

/// Returns `true` if `record` matches the requested `rp_id` and optional `allow_credential_ids`.
#[must_use]
pub fn matches_passkey(
    record: &PasskeyRecord,
    rp_id: &str,
    allow_credential_ids: &[Vec<u8>],
) -> bool {
    let Some(rp_id) = normalize_rp_id(rp_id) else {
        return false;
    };
    if normalize_rp_id(&record.relying_party).as_deref() != Some(rp_id.as_str()) {
        return false;
    }
    if allow_credential_ids.is_empty() {
        return true;
    }
    allow_credential_ids
        .iter()
        .any(|allowed| allowed == &record.credential_id)
}

/// Generates a new WebAuthn passkey and produces both the storable [`PasskeyRecord`]
/// and the [`RegistrationResponse`] for the browser.
///
/// # Errors
///
/// Returns an error if `origin`/`rp_id` validation fails, no supported algorithm is
/// offered, or key/CBOR encoding fails.
pub fn create_passkey(
    req: &RegistrationRequest,
) -> Result<(PasskeyRecord, RegistrationResponse), PasskeyError> {
    let client_data = client_data_json(
        "webauthn.create",
        &req.challenge_b64url,
        &parse_origin(&req.origin)?.origin().ascii_serialization(),
        req.cross_origin,
    )?;
    create_passkey_with_client_data(req, &client_data)
}

/// Creates a passkey with client data supplied by a platform integration.
/// The caller must authenticate that data's origin before calling this function.
///
/// # Errors
/// Returns an error for an invalid RP scope, unsupported algorithm, or encoding failure.
pub fn create_passkey_with_client_data(
    req: &RegistrationRequest,
    client_data: &[u8],
) -> Result<(PasskeyRecord, RegistrationResponse), PasskeyError> {
    let rp_id = validate_rp_id_for_origin(&req.origin, &req.rp_id)?;
    let alg = PasskeyAlgorithm::negotiate(&req.pub_key_cred_params)?;
    let keypair = PasskeyKeyPair::generate(alg)?;

    let mut credential_id = vec![0u8; 32];
    OsRng.fill_bytes(&mut credential_id);

    let private_key_pem = keypair.to_pkcs8_pem()?;
    let cose_pub = keypair.public_key_cose_cbor()?;
    let spki_der = keypair.public_key_spki_der()?;

    let backup_eligible = true;
    let mut flags = FLAG_UP | FLAG_BE | FLAG_BS | FLAG_AT;
    if req.user_verified {
        flags |= FLAG_UV;
    }
    let auth_data = build_registration_auth_data(&rp_id, flags, &credential_id, &cose_pub)?;

    // Build attestationObject = { "fmt": "none", "attStmt": {}, "authData": bstr(auth_data) }
    let att_obj_value = CborValue::Map(vec![
        (
            CborValue::Text("fmt".to_owned()),
            CborValue::Text("none".to_owned()),
        ),
        (
            CborValue::Text("attStmt".to_owned()),
            CborValue::Map(Vec::new()),
        ),
        (
            CborValue::Text("authData".to_owned()),
            CborValue::Bytes(auth_data.clone()),
        ),
    ]);
    let mut att_obj_cbor = Vec::new();
    ciborium::into_writer(&att_obj_value, &mut att_obj_cbor)
        .map_err(|e| PasskeyError::Cbor(format!("failed to encode attestationObject: {e}")))?;

    let record = PasskeyRecord {
        credential_id,
        private_key_pem,
        relying_party: rp_id,
        username: req.user_name.clone(),
        user_handle: req.user_id.clone(),
        backup_eligible,
    };

    let response = RegistrationResponse {
        credential_id_b64url: record.credential_id_b64url(),
        client_data_json_b64url: URL_SAFE_NO_PAD.encode(client_data),
        attestation_object_b64url: URL_SAFE_NO_PAD.encode(&att_obj_cbor),
        authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth_data),
        public_key_spki_b64url: URL_SAFE_NO_PAD.encode(&spki_der),
        public_key_algorithm: alg.cose_id(),
        transports: vec!["internal".to_owned()],
    };

    Ok((record, response))
}

/// Signs a WebAuthn authentication assertion using an existing [`PasskeyRecord`].
///
/// # Errors
///
/// Returns an error if `origin`/`rp_id` validation fails, the record's RP ID does not
/// match, or the stored private key PEM is invalid.
pub fn sign_assertion(
    record: &PasskeyRecord,
    req: &AssertionRequest,
) -> Result<AssertionResponse, PasskeyError> {
    let client_data = client_data_json(
        "webauthn.get",
        &req.challenge_b64url,
        &parse_origin(&req.origin)?.origin().ascii_serialization(),
        req.cross_origin,
    )?;
    sign_assertion_with_client_data(record, req, &client_data, None)
}

/// Signs an assertion for a platform integration that authenticated the caller.
/// When a trusted client supplies its own hash, it must return its original
/// client data to the relying party.
///
/// # Errors
/// Returns an error for an invalid RP scope or private key.
pub fn sign_assertion_with_client_data(
    record: &PasskeyRecord,
    req: &AssertionRequest,
    client_data: &[u8],
    client_data_hash: Option<[u8; 32]>,
) -> Result<AssertionResponse, PasskeyError> {
    let rp_id = validate_rp_id_for_origin(&req.origin, &req.rp_id)?;
    if normalize_rp_id(&record.relying_party).as_deref() != Some(rp_id.as_str()) {
        return Err(PasskeyError::RpIdMismatch {
            rp_id,
            origin: req.origin.clone(),
        });
    }

    let keypair = PasskeyKeyPair::from_pkcs8_pem(&record.private_key_pem)?;

    let mut flags = FLAG_UP;
    if req.user_verified {
        flags |= FLAG_UV;
    }
    if record.backup_eligible {
        flags |= FLAG_BE | FLAG_BS;
    }

    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(flags);
    auth_data.extend_from_slice(&0u32.to_be_bytes());

    let client_data_hash = client_data_hash.unwrap_or_else(|| Sha256::digest(client_data).into());

    let mut signed_payload = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&client_data_hash);

    let signature = keypair.sign(&signed_payload)?;

    Ok(AssertionResponse {
        credential_id_b64url: record.credential_id_b64url(),
        client_data_json_b64url: URL_SAFE_NO_PAD.encode(client_data),
        authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth_data),
        signature_b64url: URL_SAFE_NO_PAD.encode(&signature),
        user_handle_b64url: record.user_handle_b64url(),
    })
}

fn client_data_json(
    kind: &str,
    challenge: &str,
    origin: &str,
    cross_origin: bool,
) -> Result<Vec<u8>, PasskeyError> {
    serde_json::to_vec(&CollectedClientData {
        kind,
        challenge,
        origin,
        cross_origin,
    })
    .map_err(|e| PasskeyError::InvalidEncoding(format!("clientDataJSON encode error: {e}")))
}

/// Verifies an [`AssertionResponse`] against the originating [`PasskeyRecord`].
///
/// # Errors
///
/// Returns an error if decoding fails or the cryptographic signature is invalid.
pub fn verify_assertion(
    record: &PasskeyRecord,
    response: &AssertionResponse,
) -> Result<(), PasskeyError> {
    let keypair = PasskeyKeyPair::from_pkcs8_pem(&record.private_key_pem)?;
    let auth_data = crate::codec::decode_b64url_flexible(&response.authenticator_data_b64url)?;
    let client_data_json = crate::codec::decode_b64url_flexible(&response.client_data_json_b64url)?;
    let signature = crate::codec::decode_b64url_flexible(&response.signature_b64url)?;

    let client_data_hash = Sha256::digest(&client_data_json);
    let mut payload = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    payload.extend_from_slice(&auth_data);
    payload.extend_from_slice(&client_data_hash);

    keypair.verify(&payload, &signature)
}

/// Detects the [`PasskeyAlgorithm`] of a stored [`PasskeyRecord`].
///
/// # Errors
///
/// Returns [`PasskeyError::InvalidPrivateKey`] if the PEM cannot be parsed.
pub fn detect_algorithm(record: &PasskeyRecord) -> Result<PasskeyAlgorithm, PasskeyError> {
    let keypair = PasskeyKeyPair::from_pkcs8_pem(&record.private_key_pem)?;
    Ok(keypair.algorithm())
}

fn build_registration_auth_data(
    rp_id: &str,
    flags: u8,
    credential_id: &[u8],
    cose_pub: &[u8],
) -> Result<Vec<u8>, PasskeyError> {
    let cred_len = u16::try_from(credential_id.len())
        .map_err(|_| PasskeyError::InvalidEncoding("credential ID exceeds u16::MAX".into()))?;
    let mut auth_data =
        Vec::with_capacity(32 + 1 + 4 + 16 + 2 + credential_id.len() + cose_pub.len());
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(flags);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&MYKEEPASS_AAGUID);
    auth_data.extend_from_slice(&cred_len.to_be_bytes());
    auth_data.extend_from_slice(credential_id);
    auth_data.extend_from_slice(cose_pub);
    Ok(auth_data)
}
