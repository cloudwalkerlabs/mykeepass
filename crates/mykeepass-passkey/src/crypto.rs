//! Pure-Rust WebAuthn cryptographic key generation, COSE encoding, signing, and verification
//! for ES256 (NIST P-256), `EdDSA` (Ed25519), ES384 (NIST P-384), ES512 (NIST P-521),
//! and RS256 (RSA PKCS#1 v1.5 with SHA-256).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ciborium::Value as CborValue;
use ed25519_dalek::{
    SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey,
    pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, EncodePublicKey as _},
};
use p256::ecdsa::{
    DerSignature as P256DerSignature, SigningKey as P256SigningKey,
    VerifyingKey as P256VerifyingKey,
    signature::{Signer as _, Verifier as _},
};
use p256::pkcs8::{LineEnding, PrivateKeyInfoRef};
use p384::ecdsa::{
    DerSignature as P384DerSignature, SigningKey as P384SigningKey,
    VerifyingKey as P384VerifyingKey,
};
use p521::ecdsa::{
    DerSignature as P521DerSignature, SigningKey as P521SigningKey,
    VerifyingKey as P521VerifyingKey,
};
use rand::RngCore as _;
use rand::rngs::OsRng;
use rsa::pkcs1::DecodeRsaPrivateKey as _;
use rsa::pkcs1v15::{
    Signature as RsaSignature, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey,
};
use rsa::sha2::Sha256 as RsaSha256;
use rsa::signature::SignatureEncoding as _;
use rsa::traits::PublicKeyParts as _;
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use zeroize::Zeroizing;

use crate::{PasskeyError, PrivateKeyPem};

/// COSE algorithm identifier for ES256 (ECDSA w/ SHA-256 on NIST P-256).
pub const COSE_ALG_ES256: i64 = -7;

/// COSE algorithm identifier for `EdDSA` (Ed25519).
pub const COSE_ALG_EDDSA: i64 = -8;

/// COSE algorithm identifier for ES384 (ECDSA w/ SHA-384 on NIST P-384).
pub const COSE_ALG_ES384: i64 = -35;

/// COSE algorithm identifier for ES512 (ECDSA w/ SHA-512 on NIST P-521).
pub const COSE_ALG_ES512: i64 = -36;

/// COSE algorithm identifier for RS256 (RSASSA-PKCS1-v1_5 w/ SHA-256).
pub const COSE_ALG_RS256: i64 = -257;

/// Default RSA key size in bits when registering a new RS256 passkey.
const RSA_KEY_BITS: usize = 2048;

/// Minimum accepted RSA modulus bit length for RS256 (RFC 8812 §2 requires >= 2048 bits).
const MIN_RSA_MODULUS_BITS: usize = 2048;

/// Supported WebAuthn signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAlgorithm {
    /// ES256 (ECDSA with SHA-256 over NIST P-256, COSE alg `-7`).
    Es256,
    /// `EdDSA` (Ed25519, COSE alg `-8`).
    EdDsa,
    /// ES384 (ECDSA with SHA-384 over NIST P-384, COSE alg `-35`).
    Es384,
    /// ES512 (ECDSA with SHA-512 over NIST P-521, COSE alg `-36`).
    Es512,
    /// RS256 (RSASSA-PKCS1-v1_5 with SHA-256, COSE alg `-257`).
    Rs256,
}

impl PasskeyAlgorithm {
    /// Returns the COSE algorithm integer identifier.
    #[must_use]
    pub const fn cose_id(self) -> i64 {
        match self {
            Self::Es256 => COSE_ALG_ES256,
            Self::EdDsa => COSE_ALG_EDDSA,
            Self::Es384 => COSE_ALG_ES384,
            Self::Es512 => COSE_ALG_ES512,
            Self::Rs256 => COSE_ALG_RS256,
        }
    }

    /// Selects the first supported algorithm from a WebAuthn `pubKeyCredParams` list.
    ///
    /// Defaults to [`Self::Es256`] if the list is empty.
    ///
    /// # Errors
    ///
    /// Returns [`PasskeyError::UnsupportedAlgorithm`] if the list is non-empty and
    /// contains none of the supported algorithms.
    pub fn negotiate(requested_algs: &[i64]) -> Result<Self, PasskeyError> {
        if requested_algs.is_empty() {
            return Ok(Self::Es256);
        }
        for &alg in requested_algs {
            match alg {
                COSE_ALG_ES256 => return Ok(Self::Es256),
                COSE_ALG_EDDSA => return Ok(Self::EdDsa),
                COSE_ALG_ES384 => return Ok(Self::Es384),
                COSE_ALG_ES512 => return Ok(Self::Es512),
                COSE_ALG_RS256 => return Ok(Self::Rs256),
                _ => {}
            }
        }
        Err(PasskeyError::UnsupportedAlgorithm(requested_algs.to_vec()))
    }
}

/// Loaded private signing key (zeroized on drop).
pub(crate) enum PasskeyKeyPair {
    Es256(P256SigningKey),
    EdDsa(Ed25519SigningKey),
    Es384(P384SigningKey),
    Es512(P521SigningKey),
    Rs256(Box<RsaPrivateKey>),
}

impl PasskeyKeyPair {
    /// Generates a fresh cryptographic keypair using OS randomness.
    pub(crate) fn generate(alg: PasskeyAlgorithm) -> Result<Self, PasskeyError> {
        match alg {
            PasskeyAlgorithm::Es256 => {
                let mut bytes = Zeroizing::new([0u8; 32]);
                loop {
                    OsRng.fill_bytes(&mut *bytes);
                    if let Ok(key) = P256SigningKey::from_slice(&*bytes) {
                        return Ok(Self::Es256(key));
                    }
                }
            }
            PasskeyAlgorithm::EdDsa => {
                let mut bytes = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(&mut *bytes);
                Ok(Self::EdDsa(Ed25519SigningKey::from_bytes(&bytes)))
            }
            PasskeyAlgorithm::Es384 => {
                let mut bytes = Zeroizing::new([0u8; 48]);
                loop {
                    OsRng.fill_bytes(&mut *bytes);
                    if let Ok(key) = P384SigningKey::from_slice(&*bytes) {
                        return Ok(Self::Es384(key));
                    }
                }
            }
            PasskeyAlgorithm::Es512 => {
                let mut bytes = Zeroizing::new([0u8; 66]);
                loop {
                    OsRng.fill_bytes(&mut *bytes);
                    // P-521 order is 521 bits; mask top 7 bits so the value is in range.
                    bytes[0] &= 0x01;
                    if let Ok(key) = P521SigningKey::from_slice(&*bytes) {
                        return Ok(Self::Es512(key));
                    }
                }
            }
            PasskeyAlgorithm::Rs256 => {
                let mut rng = RsaOsRng;
                let key = RsaPrivateKey::new(&mut rng, RSA_KEY_BITS).map_err(|e| {
                    PasskeyError::Crypto(format!("failed to generate RSA-2048 key: {e}"))
                })?;
                Ok(Self::Rs256(Box::new(key)))
            }
        }
    }

    /// Loads a keypair from a PKCS#8, SEC1 (`EC PRIVATE KEY`), or PKCS#1 (`RSA PRIVATE KEY`)
    /// PEM private key string.
    ///
    /// Tolerates single-line or irregularly wrapped PEM payloads (e.g. from password manager
    /// exports that strip newlines) and decodes directly into a preallocated
    /// [`Zeroizing<Vec<u8>>`] so DER bytes are wiped on both success and error.
    pub(crate) fn from_pkcs8_pem(pem: &str) -> Result<Self, PasskeyError> {
        let (label, der_buf, der_len) = decode_pem_zeroizing(pem)?;
        let der = &der_buf[..der_len];

        match label {
            "PRIVATE KEY" => {
                if let Ok(key) = P256SigningKey::from_pkcs8_der(der) {
                    return Ok(Self::Es256(key));
                }
                if let Ok(key) = Ed25519SigningKey::from_pkcs8_der(der) {
                    return Ok(Self::EdDsa(key));
                }
                if let Ok(key) = P384SigningKey::from_pkcs8_der(der) {
                    return Ok(Self::Es384(key));
                }
                if let Ok(key) = P521SigningKey::from_pkcs8_der(der) {
                    return Ok(Self::Es512(key));
                }
                // Only classify PKCS#8 RSA keys as RS256 when the algorithm OID is
                // `rsaEncryption` (1.2.840.113549.1.1.1), rejecting `id-RSASSA-PSS`.
                if let Ok(info) = PrivateKeyInfoRef::try_from(der)
                    && info.algorithm.oid == rsa::pkcs1::ALGORITHM_OID
                    && let Ok(key) = RsaPrivateKey::from_pkcs8_der(der)
                {
                    return validate_rsa_key(key);
                }
            }
            "EC PRIVATE KEY" => {
                if let Ok(secret) = p256::SecretKey::from_sec1_der(der) {
                    return Ok(Self::Es256(P256SigningKey::from(secret)));
                }
                if let Ok(secret) = p384::SecretKey::from_sec1_der(der) {
                    return Ok(Self::Es384(P384SigningKey::from(secret)));
                }
                if let Ok(secret) = p521::SecretKey::from_sec1_der(der) {
                    return Ok(Self::Es512(P521SigningKey::from(secret)));
                }
            }
            "RSA PRIVATE KEY" => {
                if let Ok(key) = RsaPrivateKey::from_pkcs1_der(der) {
                    return validate_rsa_key(key);
                }
            }
            _ => {}
        }

        Err(PasskeyError::InvalidPrivateKey(
            "private key PEM is not a supported ES256 (P-256), EdDSA (Ed25519), ES384 (P-384), ES512 (P-521), or RS256 (RSA) key".into(),
        ))
    }

    /// Exports the private key as a zeroizing PKCS#8 PEM string.
    pub(crate) fn to_pkcs8_pem(&self) -> Result<PrivateKeyPem, PasskeyError> {
        let pem = match self {
            Self::Es256(key) => key.to_pkcs8_pem(LineEnding::LF).map_err(|e| {
                PasskeyError::Crypto(format!("failed to encode P-256 PKCS#8 PEM: {e}"))
            })?,
            Self::EdDsa(key) => key.to_pkcs8_pem(LineEnding::LF).map_err(|e| {
                PasskeyError::Crypto(format!("failed to encode Ed25519 PKCS#8 PEM: {e}"))
            })?,
            Self::Es384(key) => key.to_pkcs8_pem(LineEnding::LF).map_err(|e| {
                PasskeyError::Crypto(format!("failed to encode P-384 PKCS#8 PEM: {e}"))
            })?,
            Self::Es512(key) => key.to_pkcs8_pem(LineEnding::LF).map_err(|e| {
                PasskeyError::Crypto(format!("failed to encode P-521 PKCS#8 PEM: {e}"))
            })?,
            Self::Rs256(key) => key.to_pkcs8_pem(LineEnding::LF).map_err(|e| {
                PasskeyError::Crypto(format!("failed to encode RSA PKCS#8 PEM: {e}"))
            })?,
        };
        Ok(Zeroizing::new(pem.to_string()))
    }

    /// Returns the algorithm of this keypair.
    pub(crate) const fn algorithm(&self) -> PasskeyAlgorithm {
        match self {
            Self::Es256(_) => PasskeyAlgorithm::Es256,
            Self::EdDsa(_) => PasskeyAlgorithm::EdDsa,
            Self::Es384(_) => PasskeyAlgorithm::Es384,
            Self::Es512(_) => PasskeyAlgorithm::Es512,
            Self::Rs256(_) => PasskeyAlgorithm::Rs256,
        }
    }

    /// Encodes the public key as DER `SubjectPublicKeyInfo` (`response.publicKey`).
    pub(crate) fn public_key_spki_der(&self) -> Result<Vec<u8>, PasskeyError> {
        let doc = match self {
            Self::Es256(key) => key.verifying_key().to_public_key_der().map_err(|e| {
                PasskeyError::Crypto(format!("failed to encode P-256 SPKI DER: {e}"))
            })?,
            Self::EdDsa(key) => key.verifying_key().to_public_key_der().map_err(|e| {
                PasskeyError::Crypto(format!("failed to encode Ed25519 SPKI DER: {e}"))
            })?,
            Self::Es384(key) => key.verifying_key().to_public_key_der().map_err(|e| {
                PasskeyError::Crypto(format!("failed to encode P-384 SPKI DER: {e}"))
            })?,
            Self::Es512(key) => key.verifying_key().to_public_key_der().map_err(|e| {
                PasskeyError::Crypto(format!("failed to encode P-521 SPKI DER: {e}"))
            })?,
            Self::Rs256(key) => RsaPublicKey::from(key.as_ref())
                .to_public_key_der()
                .map_err(|e| PasskeyError::Crypto(format!("failed to encode RSA SPKI DER: {e}")))?,
        };
        Ok(doc.as_bytes().to_vec())
    }

    /// Encodes the public key as a CBOR `COSE_Key` map for WebAuthn `attestedCredentialData`.
    pub(crate) fn public_key_cose_cbor(&self) -> Result<Vec<u8>, PasskeyError> {
        let map = match self {
            Self::Es256(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                let x = point
                    .x()
                    .ok_or_else(|| PasskeyError::Crypto("missing P-256 X coordinate".into()))?;
                let y = point
                    .y()
                    .ok_or_else(|| PasskeyError::Crypto("missing P-256 Y coordinate".into()))?;
                ec2_cose_key(COSE_ALG_ES256, 1, x, y)
            }
            Self::EdDsa(key) => {
                let pub_bytes = key.verifying_key().to_bytes();
                CborValue::Map(vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(1.into())),
                    (
                        CborValue::Integer(3.into()),
                        CborValue::Integer(COSE_ALG_EDDSA.into()),
                    ),
                    (
                        CborValue::Integer((-1).into()),
                        CborValue::Integer(6.into()),
                    ),
                    (
                        CborValue::Integer((-2).into()),
                        CborValue::Bytes(pub_bytes.to_vec()),
                    ),
                ])
            }
            Self::Es384(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                let x = point
                    .x()
                    .ok_or_else(|| PasskeyError::Crypto("missing P-384 X coordinate".into()))?;
                let y = point
                    .y()
                    .ok_or_else(|| PasskeyError::Crypto("missing P-384 Y coordinate".into()))?;
                ec2_cose_key(COSE_ALG_ES384, 2, x, y)
            }
            Self::Es512(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                let x = point
                    .x()
                    .ok_or_else(|| PasskeyError::Crypto("missing P-521 X coordinate".into()))?;
                let y = point
                    .y()
                    .ok_or_else(|| PasskeyError::Crypto("missing P-521 Y coordinate".into()))?;
                ec2_cose_key(COSE_ALG_ES512, 3, x, y)
            }
            Self::Rs256(key) => {
                let n = strip_leading_zero_bytes(&key.n().to_be_bytes());
                let e = strip_leading_zero_bytes(&key.e().to_be_bytes());
                CborValue::Map(vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(3.into())),
                    (
                        CborValue::Integer(3.into()),
                        CborValue::Integer(COSE_ALG_RS256.into()),
                    ),
                    (CborValue::Integer((-1).into()), CborValue::Bytes(n)),
                    (CborValue::Integer((-2).into()), CborValue::Bytes(e)),
                ])
            }
        };
        let mut out = Vec::new();
        ciborium::into_writer(&map, &mut out)
            .map_err(|e| PasskeyError::Cbor(format!("failed to encode COSE public key: {e}")))?;
        Ok(out)
    }

    /// Signs a WebAuthn verification payload (`authenticatorData || SHA256(clientDataJSON)`).
    ///
    /// For ECDSA (`ES256`/`ES384`/`ES512`), returns an ASN.1 DER-encoded ECDSA signature.
    /// For `EdDSA`, returns the raw 64-byte Ed25519 signature.
    /// For `RS256`, returns the raw RSASSA-PKCS1-v1_5 signature bytes.
    pub(crate) fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, PasskeyError> {
        match self {
            Self::Es256(key) => {
                let sig: P256DerSignature = key
                    .try_sign(payload)
                    .map_err(|e| PasskeyError::Crypto(format!("ES256 sign failed: {e}")))?;
                Ok(sig.as_bytes().to_vec())
            }
            Self::EdDsa(key) => {
                let sig = key
                    .try_sign(payload)
                    .map_err(|e| PasskeyError::Crypto(format!("EdDSA sign failed: {e}")))?;
                Ok(sig.to_bytes().to_vec())
            }
            Self::Es384(key) => {
                let sig: P384DerSignature = key
                    .try_sign(payload)
                    .map_err(|e| PasskeyError::Crypto(format!("ES384 sign failed: {e}")))?;
                Ok(sig.as_bytes().to_vec())
            }
            Self::Es512(key) => {
                let sig: P521DerSignature = key
                    .try_sign(payload)
                    .map_err(|e| PasskeyError::Crypto(format!("ES512 sign failed: {e}")))?;
                Ok(sig.as_bytes().to_vec())
            }
            Self::Rs256(key) => {
                let signing_key = RsaSigningKey::<RsaSha256>::new(key.as_ref().clone());
                let sig: RsaSignature = signing_key
                    .try_sign(payload)
                    .map_err(|e| PasskeyError::Crypto(format!("RS256 sign failed: {e}")))?;
                Ok(sig.to_vec())
            }
        }
    }

    /// Verifies a signature produced by [`Self::sign`].
    pub(crate) fn verify(&self, payload: &[u8], signature: &[u8]) -> Result<(), PasskeyError> {
        match self {
            Self::Es256(key) => {
                let verifying: &P256VerifyingKey = key.verifying_key();
                let sig = P256DerSignature::from_bytes(signature)
                    .map_err(|e| PasskeyError::InvalidSignature(format!("invalid DER sig: {e}")))?;
                verifying.verify(payload, &sig).map_err(|e| {
                    PasskeyError::InvalidSignature(format!("ES256 verify failed: {e}"))
                })
            }
            Self::EdDsa(key) => {
                let verifying: Ed25519VerifyingKey = key.verifying_key();
                let sig = ed25519_dalek::Signature::from_slice(signature).map_err(|e| {
                    PasskeyError::InvalidSignature(format!("invalid Ed25519 sig: {e}"))
                })?;
                verifying.verify(payload, &sig).map_err(|e| {
                    PasskeyError::InvalidSignature(format!("EdDSA verify failed: {e}"))
                })
            }
            Self::Es384(key) => {
                let verifying: &P384VerifyingKey = key.verifying_key();
                let sig = P384DerSignature::from_bytes(signature)
                    .map_err(|e| PasskeyError::InvalidSignature(format!("invalid DER sig: {e}")))?;
                verifying.verify(payload, &sig).map_err(|e| {
                    PasskeyError::InvalidSignature(format!("ES384 verify failed: {e}"))
                })
            }
            Self::Es512(key) => {
                let verifying: &P521VerifyingKey = key.verifying_key();
                let sig = P521DerSignature::from_bytes(signature)
                    .map_err(|e| PasskeyError::InvalidSignature(format!("invalid DER sig: {e}")))?;
                verifying.verify(payload, &sig).map_err(|e| {
                    PasskeyError::InvalidSignature(format!("ES512 verify failed: {e}"))
                })
            }
            Self::Rs256(key) => {
                let verifying = RsaVerifyingKey::<RsaSha256>::new(RsaPublicKey::from(key.as_ref()));
                let sig = RsaSignature::try_from(signature)
                    .map_err(|e| PasskeyError::InvalidSignature(format!("invalid RSA sig: {e}")))?;
                verifying.verify(payload, &sig).map_err(|e| {
                    PasskeyError::InvalidSignature(format!("RS256 verify failed: {e}"))
                })
            }
        }
    }
}

/// Bridges `rand::rngs::OsRng` (`rand` 0.8) to `rsa::rand_core::TryCryptoRng` (`rand_core` 0.10).
struct RsaOsRng;

impl rsa::rand_core::TryRng for RsaOsRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(OsRng.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(OsRng.next_u64())
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        OsRng.fill_bytes(dest);
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for RsaOsRng {}

fn validate_rsa_key(key: RsaPrivateKey) -> Result<PasskeyKeyPair, PasskeyError> {
    let modulus_bits = rsa_modulus_bits(&key);
    if modulus_bits < MIN_RSA_MODULUS_BITS {
        return Err(PasskeyError::InvalidPrivateKey(format!(
            "RSA key modulus is too small ({modulus_bits} bits; minimum {MIN_RSA_MODULUS_BITS} bits)",
        )));
    }
    Ok(PasskeyKeyPair::Rs256(Box::new(key)))
}

fn rsa_modulus_bits(key: &RsaPrivateKey) -> usize {
    let bytes = strip_leading_zero_bytes(&key.n().to_be_bytes());
    let Some((&first, rest)) = bytes.split_first() else {
        return 0;
    };
    if first == 0 {
        return 0;
    }
    rest.len() * 8 + (8 - first.leading_zeros() as usize)
}

fn ec2_cose_key(alg: i64, crv: i64, x: &[u8], y: &[u8]) -> CborValue {
    CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
        (CborValue::Integer(3.into()), CborValue::Integer(alg.into())),
        (
            CborValue::Integer((-1).into()),
            CborValue::Integer(crv.into()),
        ),
        (
            CborValue::Integer((-2).into()),
            CborValue::Bytes(x.to_vec()),
        ),
        (
            CborValue::Integer((-3).into()),
            CborValue::Bytes(y.to_vec()),
        ),
    ])
}

fn strip_leading_zero_bytes(bytes: &[u8]) -> Vec<u8> {
    let first_non_zero = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    bytes[first_non_zero..].to_vec()
}

/// Decodes a PEM block directly into a preallocated [`Zeroizing<Vec<u8>>`] buffer so
/// that decoded DER bytes are wiped on drop on both success and failure.
///
/// Tolerates single-line or irregularly wrapped PEM payloads (e.g. from password manager
/// exports that strip newlines).
fn decode_pem_zeroizing(raw: &str) -> Result<(&str, Zeroizing<Vec<u8>>, usize), PasskeyError> {
    let invalid = || PasskeyError::InvalidPrivateKey("private key PEM could not be decoded".into());
    let trimmed = raw.trim();
    let after_begin = trimmed.strip_prefix("-----BEGIN ").ok_or_else(invalid)?;
    let label_end = after_begin.find("-----").ok_or_else(invalid)?;
    let label = &after_begin[..label_end];
    if label.is_empty() || label.contains('\n') || label.contains('\r') {
        return Err(invalid());
    }
    let after_header = &after_begin[label_end + 5..];
    let footer = format!("-----END {label}-----");
    let footer_pos = after_header.rfind(&footer).ok_or_else(invalid)?;
    if !after_header[footer_pos + footer.len()..].trim().is_empty() {
        return Err(invalid());
    }
    let body_raw = &after_header[..footer_pos];

    let mut body = Zeroizing::new(String::with_capacity(body_raw.len()));
    for ch in body_raw.chars() {
        if !ch.is_ascii_whitespace() {
            body.push(ch);
        }
    }
    if body.is_empty() {
        return Err(invalid());
    }

    // Allocate the upper bound for base64 decoding inside Zeroizing<Vec<u8>> and keep
    // its full length intact so drop wipes every byte even if decode_slice fails midway.
    let max_decoded_len = body.len().div_ceil(4).saturating_mul(3);
    let mut der_buf = Zeroizing::new(vec![0u8; max_decoded_len]);
    let written = BASE64_STANDARD
        .decode_slice(body.as_bytes(), &mut der_buf)
        .map_err(|_| invalid())?;
    if written == 0 {
        return Err(invalid());
    }
    Ok((label, der_buf, written))
}
