//! Pure-Rust WebAuthn cryptographic key generation, COSE encoding, signing, and verification
//! for ES256 (NIST P-256) and `EdDSA` (Ed25519).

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
use p256::pkcs8::LineEnding;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::{PasskeyError, PrivateKeyPem};

/// COSE algorithm identifier for ES256 (ECDSA w/ SHA-256 on NIST P-256).
pub const COSE_ALG_ES256: i64 = -7;

/// COSE algorithm identifier for `EdDSA` (Ed25519).
pub const COSE_ALG_EDDSA: i64 = -8;

/// Supported WebAuthn signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAlgorithm {
    /// ES256 (ECDSA with SHA-256 over NIST P-256, COSE alg `-7`).
    Es256,
    /// `EdDSA` (Ed25519, COSE alg `-8`).
    EdDsa,
}

impl PasskeyAlgorithm {
    /// Returns the COSE algorithm integer identifier.
    #[must_use]
    pub const fn cose_id(self) -> i64 {
        match self {
            Self::Es256 => COSE_ALG_ES256,
            Self::EdDsa => COSE_ALG_EDDSA,
        }
    }

    /// Selects the first supported algorithm from a WebAuthn `pubKeyCredParams` list.
    ///
    /// Defaults to [`Self::Es256`] if the list is empty.
    ///
    /// # Errors
    ///
    /// Returns [`PasskeyError::UnsupportedAlgorithm`] if the list is non-empty and
    /// contains neither ES256 (`-7`) nor `EdDSA` (`-8`).
    pub fn negotiate(requested_algs: &[i64]) -> Result<Self, PasskeyError> {
        if requested_algs.is_empty() {
            return Ok(Self::Es256);
        }
        for &alg in requested_algs {
            if alg == COSE_ALG_ES256 {
                return Ok(Self::Es256);
            }
            if alg == COSE_ALG_EDDSA {
                return Ok(Self::EdDsa);
            }
        }
        Err(PasskeyError::UnsupportedAlgorithm(requested_algs.to_vec()))
    }
}

/// Loaded private signing key (zeroized on drop).
pub(crate) enum PasskeyKeyPair {
    Es256(P256SigningKey),
    EdDsa(Ed25519SigningKey),
}

impl PasskeyKeyPair {
    /// Generates a fresh cryptographic keypair using OS randomness.
    pub(crate) fn generate(alg: PasskeyAlgorithm) -> Self {
        match alg {
            PasskeyAlgorithm::Es256 => Self::Es256(P256SigningKey::random(&mut OsRng)),
            PasskeyAlgorithm::EdDsa => Self::EdDsa(Ed25519SigningKey::generate(&mut OsRng)),
        }
    }

    /// Loads a keypair from a PKCS#8 PEM private key string.
    pub(crate) fn from_pkcs8_pem(pem: &str) -> Result<Self, PasskeyError> {
        if let Ok(key) = P256SigningKey::from_pkcs8_pem(pem) {
            return Ok(Self::Es256(key));
        }
        if let Ok(key) = Ed25519SigningKey::from_pkcs8_pem(pem) {
            return Ok(Self::EdDsa(key));
        }
        Err(PasskeyError::InvalidPrivateKey(
            "private key PEM is neither supported P-256 (ES256) nor Ed25519 (EdDSA) PKCS#8".into(),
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
        };
        Ok(Zeroizing::new(pem.to_string()))
    }

    /// Returns the algorithm of this keypair.
    pub(crate) const fn algorithm(&self) -> PasskeyAlgorithm {
        match self {
            Self::Es256(_) => PasskeyAlgorithm::Es256,
            Self::EdDsa(_) => PasskeyAlgorithm::EdDsa,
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
        };
        Ok(doc.as_bytes().to_vec())
    }

    /// Encodes the public key as a CBOR `COSE_Key` map for WebAuthn `attestedCredentialData`.
    pub(crate) fn public_key_cose_cbor(&self) -> Result<Vec<u8>, PasskeyError> {
        let map = match self {
            Self::Es256(key) => {
                let point = key.verifying_key().to_encoded_point(false);
                let x = point
                    .x()
                    .ok_or_else(|| PasskeyError::Crypto("missing P-256 X coordinate".into()))?;
                let y = point
                    .y()
                    .ok_or_else(|| PasskeyError::Crypto("missing P-256 Y coordinate".into()))?;
                // COSE_Key for EC2 P-256 ES256:
                // 1 (kty): 2 (EC2)
                // 3 (alg): -7 (ES256)
                // -1 (crv): 1 (P-256)
                // -2 (x): bstr(32)
                // -3 (y): bstr(32)
                CborValue::Map(vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
                    (
                        CborValue::Integer(3.into()),
                        CborValue::Integer(COSE_ALG_ES256.into()),
                    ),
                    (
                        CborValue::Integer((-1).into()),
                        CborValue::Integer(1.into()),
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
            Self::EdDsa(key) => {
                let pub_bytes = key.verifying_key().to_bytes();
                // COSE_Key for OKP Ed25519 EdDSA:
                // 1 (kty): 1 (OKP)
                // 3 (alg): -8 (EdDSA)
                // -1 (crv): 6 (Ed25519)
                // -2 (x): bstr(32)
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
        };
        let mut out = Vec::new();
        ciborium::into_writer(&map, &mut out)
            .map_err(|e| PasskeyError::Cbor(format!("failed to encode COSE public key: {e}")))?;
        Ok(out)
    }

    /// Signs a WebAuthn verification payload (`authenticatorData || SHA256(clientDataJSON)`).
    ///
    /// For ES256, returns an ASN.1 DER-encoded ECDSA signature.
    /// For `EdDSA`, returns the raw 64-byte Ed25519 signature.
    pub(crate) fn sign(&self, payload: &[u8]) -> Vec<u8> {
        match self {
            Self::Es256(key) => {
                let sig: P256DerSignature = key.sign(payload);
                sig.as_bytes().to_vec()
            }
            Self::EdDsa(key) => {
                let sig = key.sign(payload);
                sig.to_bytes().to_vec()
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
        }
    }
}
