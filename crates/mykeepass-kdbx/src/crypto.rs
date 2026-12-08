//! Pure-Rust KDBX cryptographic primitives: ciphers, KDFs, inner streams,
//! HMAC block streams (KDBX 4), and hashed block streams (KDBX 3.1).

use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit};
use argon2::{Algorithm as Argon2Algorithm, Argon2, ParamsBuilder, Version as Argon2Version};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use chacha20::ChaCha20;
use chacha20::cipher::StreamCipher;
use hmac::{Hmac, Mac};
use salsa20::Salsa20;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use twofish::Twofish;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::KdbxError;
use crate::variant_dict::{VariantDictionary, VariantValue};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Twofish256CbcEnc = cbc::Encryptor<Twofish>;
type Twofish256CbcDec = cbc::Decryptor<Twofish>;
type HmacSha256 = Hmac<Sha256>;

/// Default block size for KDBX 4 HMAC block streams (1 MiB).
pub const HMAC_BLOCK_SIZE: usize = 1024 * 1024;

// KDF limits bound the memory and CPU a hostile vault header can demand. They
// must still accept every vault KeePassXC can produce: its default is 64 MiB of
// Argon2 with the iteration count benchmarked to 1 s (up to 5 s) on the saving
// machine, which reaches dozens or hundreds of iterations on fast hardware.
const MAX_ARGON2_MEMORY_BYTES: u64 = 1024 * 1024 * 1024;
/// Total bytes of Argon2 memory filled (memory × iterations).
const MAX_ARGON2_MEMORY_PASSES: u64 = 32 * 1024 * 1024 * 1024;
/// Matches KeePassXC's parallelism spin box maximum.
const MAX_ARGON2_LANES: u32 = 128;
/// Argon2 rounds memory up to at least 8 KiB per lane.
const MIN_ARGON2_MEMORY_PER_LANE: u64 = 8 * 1024;
/// Matches KeePassXC's transform rounds spin box maximum.
const MAX_AES_KDF_ROUNDS: u64 = 1_000_000_000;
static KDF_WORKER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Salsa20 fixed 8-byte IV specified by the KDBX format.
const SALSA20_IV: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

/// AES-256-CBC cipher UUID (`31c1f2e6-bf71-4350-be58-05216afc5aff`).
pub const CIPHER_AES256_UUID: Uuid = Uuid::from_bytes([
    0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF,
]);

/// `ChaCha20` (IETF / RFC 8439) cipher UUID (`d6038a2b-8b6f-4cb5-a524-339a31dbb59a`).
pub const CIPHER_CHACHA20_UUID: Uuid = Uuid::from_bytes([
    0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5, 0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A,
]);

/// Twofish-256-CBC cipher UUID (`ad68f29f-576f-4bb9-a36a-d47af965346c`).
pub const CIPHER_TWOFISH_UUID: Uuid = Uuid::from_bytes([
    0xAD, 0x68, 0xF2, 0x9F, 0x57, 0x6F, 0x4B, 0xB9, 0xA3, 0x6A, 0xD4, 0x7A, 0xF9, 0x65, 0x34, 0x6C,
]);

/// AES-KDF UUID (`c9d9f39a-628a-4460-bf74-0d08c18a4fea`).
pub const KDF_AES_UUID: Uuid = Uuid::from_bytes([
    0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60, 0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F, 0xEA,
]);

/// Argon2d KDF UUID (`ef636ddf-8c29-444b-91f7-a9a403e30a0c`).
pub const KDF_ARGON2D_UUID: Uuid = Uuid::from_bytes([
    0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C,
]);

/// Argon2id KDF UUID (`9e298b19-56db-4773-b23d-fc3ec6f0a1e6`).
pub const KDF_ARGON2ID_UUID: Uuid = Uuid::from_bytes([
    0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6,
]);

/// Outer payload encryption cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    /// AES-256 in CBC mode with PKCS#7 padding (16-byte IV).
    Aes256Cbc,
    /// `ChaCha20` (RFC 8439, 12-byte nonce).
    ChaCha20,
    /// Twofish-256 in CBC mode with PKCS#7 padding (16-byte IV).
    Twofish256Cbc,
}

impl Cipher {
    /// Parses a cipher from its 16-byte KDBX `CipherID` UUID.
    ///
    /// # Errors
    /// Returns [`KdbxError::UnsupportedCipher`] if the UUID is unrecognized.
    pub fn from_uuid_bytes(bytes: &[u8]) -> Result<Self, KdbxError> {
        let uuid = Uuid::from_slice(bytes)
            .map_err(|_| KdbxError::MalformedHeader("CipherID must be 16 bytes".into()))?;
        match uuid {
            CIPHER_AES256_UUID => Ok(Self::Aes256Cbc),
            CIPHER_CHACHA20_UUID => Ok(Self::ChaCha20),
            CIPHER_TWOFISH_UUID => Ok(Self::Twofish256Cbc),
            other => Err(KdbxError::UnsupportedCipher(other.to_string())),
        }
    }

    /// Returns the canonical 16-byte UUID for this cipher.
    #[must_use]
    pub const fn uuid(self) -> Uuid {
        match self {
            Self::Aes256Cbc => CIPHER_AES256_UUID,
            Self::ChaCha20 => CIPHER_CHACHA20_UUID,
            Self::Twofish256Cbc => CIPHER_TWOFISH_UUID,
        }
    }

    /// Returns the required IV/nonce byte length for this cipher.
    #[must_use]
    pub const fn iv_len(self) -> usize {
        match self {
            Self::Aes256Cbc | Self::Twofish256Cbc => 16,
            Self::ChaCha20 => 12,
        }
    }

    /// Encrypts `plaintext` with `key` and `iv`.
    ///
    /// # Errors
    /// Returns [`KdbxError::Crypto`] if `iv` has an invalid length.
    pub fn encrypt(
        self,
        key: &[u8; 32],
        iv: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KdbxError> {
        match self {
            Self::Aes256Cbc => {
                if iv.len() != 16 {
                    return Err(KdbxError::Crypto(
                        "AES-256-CBC requires a 16-byte IV".into(),
                    ));
                }
                let enc = Aes256CbcEnc::new_from_slices(key, iv)
                    .map_err(|e| KdbxError::Crypto(format!("AES init failed: {e}")))?;
                Ok(enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
            }
            Self::Twofish256Cbc => {
                if iv.len() != 16 {
                    return Err(KdbxError::Crypto(
                        "Twofish-256-CBC requires a 16-byte IV".into(),
                    ));
                }
                let enc = Twofish256CbcEnc::new_from_slices(key, iv)
                    .map_err(|e| KdbxError::Crypto(format!("Twofish init failed: {e}")))?;
                Ok(enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
            }
            Self::ChaCha20 => {
                if iv.len() != 12 {
                    return Err(KdbxError::Crypto(
                        "ChaCha20 requires a 12-byte nonce".into(),
                    ));
                }
                let mut cipher = ChaCha20::new_from_slices(key, iv)
                    .map_err(|e| KdbxError::Crypto(format!("ChaCha20 init failed: {e}")))?;
                let mut buf = plaintext.to_vec();
                cipher.apply_keystream(&mut buf);
                Ok(buf)
            }
        }
    }

    /// Decrypts `ciphertext` with `key` and `iv`.
    ///
    /// # Errors
    /// Returns [`KdbxError::Crypto`] if the IV length or PKCS#7 padding is invalid.
    pub fn decrypt(
        self,
        key: &[u8; 32],
        iv: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
        match self {
            Self::Aes256Cbc => {
                if iv.len() != 16 {
                    return Err(KdbxError::Crypto(
                        "AES-256-CBC requires a 16-byte IV".into(),
                    ));
                }
                let dec = Aes256CbcDec::new_from_slices(key, iv)
                    .map_err(|e| KdbxError::Crypto(format!("AES init failed: {e}")))?;
                let plain = dec
                    .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
                    .map_err(|e| KdbxError::Crypto(format!("AES-256-CBC unpadding failed: {e}")))?;
                Ok(Zeroizing::new(plain))
            }
            Self::Twofish256Cbc => {
                if iv.len() != 16 {
                    return Err(KdbxError::Crypto(
                        "Twofish-256-CBC requires a 16-byte IV".into(),
                    ));
                }
                let dec = Twofish256CbcDec::new_from_slices(key, iv)
                    .map_err(|e| KdbxError::Crypto(format!("Twofish init failed: {e}")))?;
                let plain = dec
                    .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
                    .map_err(|e| {
                        KdbxError::Crypto(format!("Twofish-256-CBC unpadding failed: {e}"))
                    })?;
                Ok(Zeroizing::new(plain))
            }
            Self::ChaCha20 => {
                if iv.len() != 12 {
                    return Err(KdbxError::Crypto(
                        "ChaCha20 requires a 12-byte nonce".into(),
                    ));
                }
                let mut cipher = ChaCha20::new_from_slices(key, iv)
                    .map_err(|e| KdbxError::Crypto(format!("ChaCha20 init failed: {e}")))?;
                let mut buf = Zeroizing::new(ciphertext.to_vec());
                cipher.apply_keystream(&mut buf);
                Ok(buf)
            }
        }
    }
}

/// Inner protected-value stream cipher algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerStreamId {
    /// No inner stream encryption (`0`).
    None,
    /// Salsa20 with fixed KDBX IV (`2`).
    Salsa20,
    /// `ChaCha20` with SHA-512 key/nonce derivation (`3`).
    ChaCha20,
}

impl InnerStreamId {
    /// Parses an inner stream algorithm ID from a `u32`.
    ///
    /// # Errors
    /// Returns [`KdbxError::UnsupportedInnerStream`] if unrecognized.
    pub const fn from_u32(value: u32) -> Result<Self, KdbxError> {
        match value {
            0 => Ok(Self::None),
            2 => Ok(Self::Salsa20),
            3 => Ok(Self::ChaCha20),
            other => Err(KdbxError::UnsupportedInnerStream(other)),
        }
    }

    /// Returns the numeric KDBX identifier.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Salsa20 => 2,
            Self::ChaCha20 => 3,
        }
    }

    /// Returns the recommended random key size in bytes for this inner stream.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Salsa20 => 32,
            Self::ChaCha20 => 64,
        }
    }
}

/// Stateful stream cipher used to XOR `<Value Protected="True">` elements in XML order.
pub enum InnerStreamCipher {
    /// Pass-through (no XOR).
    None,
    /// Salsa20 keystream.
    Salsa20(Box<Salsa20>),
    /// `ChaCha20` keystream.
    ChaCha20(Box<ChaCha20>),
}

impl InnerStreamCipher {
    /// Initializes an inner stream cipher from its algorithm ID and raw key bytes.
    ///
    /// # Errors
    /// Returns [`KdbxError::Crypto`] if cipher initialization fails.
    pub fn new(id: InnerStreamId, key_bytes: &[u8]) -> Result<Self, KdbxError> {
        match id {
            InnerStreamId::None => Ok(Self::None),
            InnerStreamId::Salsa20 => {
                let mut key_hash = Zeroizing::new([0u8; 32]);
                key_hash.copy_from_slice(&Sha256::digest(key_bytes));
                let cipher = Salsa20::new_from_slices(&*key_hash, &SALSA20_IV)
                    .map_err(|e| KdbxError::Crypto(format!("Salsa20 init failed: {e}")))?;
                Ok(Self::Salsa20(Box::new(cipher)))
            }
            InnerStreamId::ChaCha20 => {
                let mut hash = Zeroizing::new([0u8; 64]);
                hash.copy_from_slice(&Sha512::digest(key_bytes));
                let cipher = ChaCha20::new_from_slices(&hash[0..32], &hash[32..44])
                    .map_err(|e| KdbxError::Crypto(format!("Inner ChaCha20 init failed: {e}")))?;
                Ok(Self::ChaCha20(Box::new(cipher)))
            }
        }
    }

    /// XORs `data` in-place with the next `data.len()` bytes of the keystream.
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        match self {
            Self::None => {}
            Self::Salsa20(c) => c.apply_keystream(data),
            Self::ChaCha20(c) => c.apply_keystream(data),
        }
    }
}

/// Argon2 variant supported by KDBX 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Argon2Variant {
    /// Argon2d (`ef636ddf-8c29-444b-91f7-a9a403e30a0c`).
    Argon2d,
    /// Argon2id (`9e298b19-56db-4773-b23d-fc3ec6f0a1e6`).
    Argon2id,
}

/// KDF configuration parsed from KDBX 3.1 or KDBX 4 headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdfConfig {
    /// Legacy AES-KDF (used in KDBX 3.1 and optionally KDBX 4).
    Aes {
        /// 32-byte transform seed.
        seed: [u8; 32],
        /// Number of AES-256-ECB encryption rounds.
        rounds: u64,
    },
    /// Argon2d or Argon2id (standard in KDBX 4.0/4.1).
    Argon2 {
        /// Argon2 variant (Argon2d or Argon2id).
        variant: Argon2Variant,
        /// Salt bytes (typically 32 bytes).
        salt: Vec<u8>,
        /// Parallelism (`P`, lanes).
        parallelism: u32,
        /// Memory in bytes (`M`, multiple of 1024).
        memory_bytes: u64,
        /// Iterations (`I`).
        iterations: u64,
        /// Argon2 specification version (`0x10` or `0x13`).
        version: u32,
        /// Optional secret key (`K`).
        secret_key: Option<Vec<u8>>,
        /// Optional associated data (`A`).
        associated_data: Option<Vec<u8>>,
    },
}

impl KdfConfig {
    /// Returns a sensible default KDBX 4.1 Argon2id configuration (64 MiB, 2 iterations, 4 lanes).
    #[must_use]
    pub fn default_argon2id(salt: [u8; 32]) -> Self {
        Self::Argon2 {
            variant: Argon2Variant::Argon2id,
            salt: salt.to_vec(),
            parallelism: 4,
            memory_bytes: 64 * 1024 * 1024,
            iterations: 2,
            version: 0x13,
            secret_key: None,
            associated_data: None,
        }
    }

    /// Returns a fast Argon2id configuration intended for unit/integration tests.
    #[must_use]
    pub fn fast_test_argon2id(salt: [u8; 32]) -> Self {
        Self::Argon2 {
            variant: Argon2Variant::Argon2id,
            salt: salt.to_vec(),
            parallelism: 1,
            memory_bytes: 64 * 1024,
            iterations: 1,
            version: 0x13,
            secret_key: None,
            associated_data: None,
        }
    }

    /// Returns the raw KDF seed/salt bytes (also used as the hardware challenge-response challenge).
    #[must_use]
    pub fn seed(&self) -> &[u8] {
        match self {
            Self::Aes { seed, .. } => seed.as_slice(),
            Self::Argon2 { salt, .. } => salt.as_slice(),
        }
    }

    /// Replaces the KDF seed/salt with fresh random bytes.
    pub fn set_seed(&mut self, new_seed: [u8; 32]) {
        match self {
            Self::Aes { seed, .. } => *seed = new_seed,
            Self::Argon2 { salt, .. } => *salt = new_seed.to_vec(),
        }
    }

    /// Parses a `KdfConfig` from a KDBX 4 `KdfParameters` `VariantDictionary`.
    ///
    /// # Errors
    /// Returns [`KdbxError::InvalidKdf`] if the UUID or required parameters are missing or invalid.
    pub fn from_variant_dict(dict: &VariantDictionary) -> Result<Self, KdbxError> {
        let uuid_bytes = dict
            .get_bytes("$UUID")
            .ok_or_else(|| KdbxError::InvalidKdf("missing $UUID in KdfParameters".into()))?;
        let uuid = Uuid::from_slice(uuid_bytes)
            .map_err(|_| KdbxError::InvalidKdf("$UUID must be 16 bytes".into()))?;

        match uuid {
            KDF_AES_UUID => {
                let seed_bytes = dict
                    .get_bytes("S")
                    .ok_or_else(|| KdbxError::InvalidKdf("AES-KDF missing S parameter".into()))?;
                let seed: [u8; 32] = seed_bytes
                    .try_into()
                    .map_err(|_| KdbxError::InvalidKdf("AES-KDF seed must be 32 bytes".into()))?;
                let rounds = dict
                    .get_u64("R")
                    .ok_or_else(|| KdbxError::InvalidKdf("AES-KDF missing R parameter".into()))?;
                Ok(Self::Aes { seed, rounds })
            }
            KDF_ARGON2D_UUID | KDF_ARGON2ID_UUID => {
                let variant = if uuid == KDF_ARGON2D_UUID {
                    Argon2Variant::Argon2d
                } else {
                    Argon2Variant::Argon2id
                };
                let salt = dict
                    .get_bytes("S")
                    .ok_or_else(|| KdbxError::InvalidKdf("Argon2 missing S (salt)".into()))?
                    .to_vec();
                let parallelism = dict.get_u32("P").ok_or_else(|| {
                    KdbxError::InvalidKdf("Argon2 missing P (parallelism)".into())
                })?;
                let memory_bytes = dict
                    .get_u64("M")
                    .ok_or_else(|| KdbxError::InvalidKdf("Argon2 missing M (memory)".into()))?;
                let iterations = dict
                    .get_u64("I")
                    .ok_or_else(|| KdbxError::InvalidKdf("Argon2 missing I (iterations)".into()))?;
                let version = dict
                    .get_u32("V")
                    .ok_or_else(|| KdbxError::InvalidKdf("Argon2 missing V (version)".into()))?;
                let secret_key = dict.get_bytes("K").map(<[u8]>::to_vec);
                let associated_data = dict.get_bytes("A").map(<[u8]>::to_vec);

                Ok(Self::Argon2 {
                    variant,
                    salt,
                    parallelism,
                    memory_bytes,
                    iterations,
                    version,
                    secret_key,
                    associated_data,
                })
            }
            other => Err(KdbxError::InvalidKdf(format!(
                "unsupported KDF UUID: {other}"
            ))),
        }
    }

    /// Updates or builds a `VariantDictionary` representing this KDF config.
    ///
    /// If `base` is provided, unrecognized extra keys from `base` are preserved losslessly.
    #[must_use]
    pub fn to_variant_dict(&self, base: Option<&VariantDictionary>) -> VariantDictionary {
        let mut dict = base.cloned().unwrap_or_default();
        match self {
            Self::Aes { seed, rounds } => {
                dict.set(
                    "$UUID",
                    VariantValue::Bytes(KDF_AES_UUID.as_bytes().to_vec()),
                );
                dict.set("S", VariantValue::Bytes(seed.to_vec()));
                dict.set("R", VariantValue::UInt64(*rounds));
            }
            Self::Argon2 {
                variant,
                salt,
                parallelism,
                memory_bytes,
                iterations,
                version,
                secret_key,
                associated_data,
            } => {
                let uuid = match variant {
                    Argon2Variant::Argon2d => KDF_ARGON2D_UUID,
                    Argon2Variant::Argon2id => KDF_ARGON2ID_UUID,
                };
                dict.set("$UUID", VariantValue::Bytes(uuid.as_bytes().to_vec()));
                dict.set("S", VariantValue::Bytes(salt.clone()));
                dict.set("P", VariantValue::UInt32(*parallelism));
                dict.set("M", VariantValue::UInt64(*memory_bytes));
                dict.set("I", VariantValue::UInt64(*iterations));
                dict.set("V", VariantValue::UInt32(*version));
                if let Some(k) = secret_key {
                    dict.set("K", VariantValue::Bytes(k.clone()));
                }
                if let Some(a) = associated_data {
                    dict.set("A", VariantValue::Bytes(a.clone()));
                }
            }
        }
        dict
    }

    /// Transforms a 32-byte composite key into a 32-byte transformed key.
    ///
    /// # Errors
    /// Returns [`KdbxError::InvalidKdf`] if KDF parameters are out of range or Argon2 fails.
    pub fn transform(&self, composite_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, KdbxError> {
        match self {
            Self::Aes { seed, rounds } => {
                if *rounds > MAX_AES_KDF_ROUNDS {
                    return Err(KdbxError::ResourceLimit("AES-KDF rounds"));
                }
                let _worker = KDF_WORKER
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Ok(transform_aes_kdf(composite_key, seed, *rounds))
            }
            Self::Argon2 {
                variant,
                salt,
                parallelism,
                memory_bytes,
                iterations,
                version,
                secret_key,
                associated_data,
            } => {
                check_argon2_limits(*memory_bytes, *iterations, *parallelism)?;
                let m_cost_kib = u32::try_from(*memory_bytes / 1024)
                    .map_err(|_| KdbxError::InvalidKdf("Argon2 memory KiB overflows u32".into()))?;
                let t_cost = u32::try_from(*iterations)
                    .map_err(|_| KdbxError::InvalidKdf("Argon2 iterations overflows u32".into()))?;
                let algo = match variant {
                    Argon2Variant::Argon2d => Argon2Algorithm::Argon2d,
                    Argon2Variant::Argon2id => Argon2Algorithm::Argon2id,
                };
                let ver = match *version {
                    0x10 => Argon2Version::V0x10,
                    0x13 => Argon2Version::V0x13,
                    other => {
                        return Err(KdbxError::InvalidKdf(format!(
                            "unsupported Argon2 version: 0x{other:x}"
                        )));
                    }
                };

                let mut params_builder = ParamsBuilder::new();
                params_builder.m_cost(m_cost_kib);
                params_builder.t_cost(t_cost);
                params_builder.p_cost(*parallelism);
                params_builder.output_len(32);
                if let Some(ad) = associated_data
                    && !ad.is_empty()
                {
                    let ad_obj = argon2::AssociatedData::new(ad).map_err(|e| {
                        KdbxError::InvalidKdf(format!("invalid Argon2 associated data: {e}"))
                    })?;
                    params_builder.data(ad_obj);
                }
                let params = params_builder
                    .build()
                    .map_err(|e| KdbxError::InvalidKdf(format!("invalid Argon2 params: {e}")))?;
                let block_count = params.block_count();

                let argon2 = match secret_key.as_deref() {
                    Some(secret) if !secret.is_empty() => {
                        Argon2::new_with_secret(secret, algo, ver, params).map_err(|e| {
                            KdbxError::InvalidKdf(format!("invalid Argon2 secret key: {e}"))
                        })?
                    }
                    _ => Argon2::new(algo, ver, params),
                };

                let mut out = Zeroizing::new([0u8; 32]);
                let _worker = KDF_WORKER
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut blocks = Zeroizing::new(Vec::new());
                blocks
                    .try_reserve_exact(block_count)
                    .map_err(|_| KdbxError::ResourceLimit("Argon2 memory allocation"))?;
                blocks.resize(block_count, argon2::Block::default());
                argon2
                    .hash_password_into_with_memory(composite_key, salt, &mut *out, &mut *blocks)
                    .map_err(|e| KdbxError::InvalidKdf(format!("Argon2 derivation failed: {e}")))?;
                Ok(out)
            }
        }
    }
}

/// Rejects Argon2 parameters whose memory, lanes or total work exceed the limits.
fn check_argon2_limits(memory_bytes: u64, iterations: u64, lanes: u32) -> Result<(), KdbxError> {
    if memory_bytes > MAX_ARGON2_MEMORY_BYTES {
        return Err(KdbxError::ResourceLimit("Argon2 memory"));
    }
    if lanes > MAX_ARGON2_LANES {
        return Err(KdbxError::ResourceLimit("Argon2 parallelism"));
    }
    let effective_memory = memory_bytes.max(MIN_ARGON2_MEMORY_PER_LANE * u64::from(lanes));
    if effective_memory.saturating_mul(iterations) > MAX_ARGON2_MEMORY_PASSES {
        return Err(KdbxError::ResourceLimit("Argon2 work"));
    }
    Ok(())
}

/// Computes KDBX AES-KDF: `SHA256(AES-256-ECB(seed)^rounds(composite_key))`.
fn transform_aes_kdf(
    composite_key: &[u8; 32],
    seed: &[u8; 32],
    rounds: u64,
) -> Zeroizing<[u8; 32]> {
    let cipher = Aes256::new(seed.into());
    let mut left = Zeroizing::new([0u8; 16]);
    let mut right = Zeroizing::new([0u8; 16]);
    left.copy_from_slice(&composite_key[0..16]);
    right.copy_from_slice(&composite_key[16..32]);

    for _ in 0..rounds {
        cipher.encrypt_block((&mut *left).into());
        cipher.encrypt_block((&mut *right).into());
    }

    let mut hasher = Sha256::new();
    hasher.update(*left);
    hasher.update(*right);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Derives the 32-byte master encryption key: `SHA256(master_seed || transformed_key)`.
#[must_use]
pub fn derive_master_key(master_seed: &[u8], transformed_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(master_seed);
    hasher.update(transformed_key);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Derives the 64-byte KDBX 4 base HMAC key: `SHA512(master_seed || transformed_key || 0x01)`.
#[must_use]
pub fn derive_hmac_key_base(master_seed: &[u8], transformed_key: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    let mut hasher = Sha512::new();
    hasher.update(master_seed);
    hasher.update(transformed_key);
    hasher.update([0x01]);
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Derives the 64-byte per-block or header HMAC key: `SHA512(index_le_u64 || hmac_key_base)`.
#[must_use]
pub fn derive_hmac_block_key(block_index: u64, hmac_key_base: &[u8; 64]) -> Zeroizing<[u8; 64]> {
    let mut hasher = Sha512::new();
    hasher.update(block_index.to_le_bytes());
    hasher.update(hmac_key_base);
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Computes the KDBX 4 outer header HMAC-SHA256.
///
/// # Errors
/// Returns [`KdbxError::Crypto`] if HMAC initialization fails (cannot happen for 64-byte keys).
pub fn compute_header_hmac(
    header_bytes: &[u8],
    hmac_key_base: &[u8; 64],
) -> Result<[u8; 32], KdbxError> {
    let key = derive_hmac_block_key(u64::MAX, hmac_key_base);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&*key)
        .map_err(|e| KdbxError::Crypto(format!("HMAC init failed: {e}")))?;
    mac.update(header_bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

/// Constant-time 32-byte digest comparison.
#[must_use]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Encodes `payload` into a KDBX 4 HMAC-SHA256 block stream.
///
/// # Errors
/// Returns [`KdbxError::Crypto`] if HMAC initialization fails or a block exceeds `u32::MAX`.
pub fn encode_hmac_block_stream(
    payload: &[u8],
    hmac_key_base: &[u8; 64],
) -> Result<Vec<u8>, KdbxError> {
    let mut out = Vec::with_capacity(payload.len() + 128);
    let mut block_index: u64 = 0;

    for chunk in payload.chunks(HMAC_BLOCK_SIZE) {
        write_hmac_block(&mut out, block_index, chunk, hmac_key_base)?;
        block_index += 1;
    }

    // Terminating empty block.
    write_hmac_block(&mut out, block_index, &[], hmac_key_base)?;
    Ok(out)
}

fn write_hmac_block(
    out: &mut Vec<u8>,
    block_index: u64,
    data: &[u8],
    hmac_key_base: &[u8; 64],
) -> Result<(), KdbxError> {
    let len_u32 = u32::try_from(data.len())
        .map_err(|_| KdbxError::Crypto("HMAC block length exceeds u32::MAX".into()))?;
    let key = derive_hmac_block_key(block_index, hmac_key_base);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&*key)
        .map_err(|e| KdbxError::Crypto(format!("HMAC init failed: {e}")))?;
    mac.update(&block_index.to_le_bytes());
    mac.update(&len_u32.to_le_bytes());
    mac.update(data);
    let tag = mac.finalize().into_bytes();

    out.extend_from_slice(&tag);
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

/// Verifies and decodes a KDBX 4 HMAC-SHA256 block stream.
///
/// # Errors
/// Returns [`KdbxError::IntegrityError`] if any block is truncated, missing its terminator,
/// or fails HMAC verification.
pub fn decode_hmac_block_stream(
    stream: &[u8],
    hmac_key_base: &[u8; 64],
) -> Result<Vec<u8>, KdbxError> {
    let mut pos = 0;
    let mut block_index: u64 = 0;
    let mut out = Vec::new();

    loop {
        if pos + 36 > stream.len() {
            return Err(KdbxError::IntegrityError(format!(
                "truncated HMAC block header at block {block_index}"
            )));
        }
        let expected_tag: [u8; 32] = stream[pos..pos + 32]
            .try_into()
            .map_err(|_| KdbxError::IntegrityError("invalid HMAC tag slice".into()))?;
        pos += 32;

        let block_len_u32 = u32::from_le_bytes([
            stream[pos],
            stream[pos + 1],
            stream[pos + 2],
            stream[pos + 3],
        ]);
        pos += 4;
        let block_len = block_len_u32 as usize;

        if pos + block_len > stream.len() {
            return Err(KdbxError::IntegrityError(format!(
                "truncated HMAC block payload at block {block_index}"
            )));
        }
        let data = &stream[pos..pos + block_len];
        pos += block_len;

        let key = derive_hmac_block_key(block_index, hmac_key_base);
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&*key)
            .map_err(|e| KdbxError::Crypto(format!("HMAC init failed: {e}")))?;
        mac.update(&block_index.to_le_bytes());
        mac.update(&block_len_u32.to_le_bytes());
        mac.update(data);
        let mut computed_tag = [0u8; 32];
        computed_tag.copy_from_slice(&mac.finalize().into_bytes());

        if !ct_eq_32(&expected_tag, &computed_tag) {
            return Err(KdbxError::IntegrityError(format!(
                "HMAC mismatch at block {block_index}"
            )));
        }

        if block_len == 0 {
            return Ok(out);
        }

        out.extend_from_slice(data);
        block_index += 1;
    }
}

/// Verifies and decodes a KDBX 3.1 hashed block stream.
///
/// # Errors
/// Returns [`KdbxError::IntegrityError`] if block indices, hashes, or boundaries are invalid.
pub fn decode_hashed_block_stream(stream: &[u8]) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
    let mut pos = 0;
    let mut expected_index: u32 = 0;
    let mut out = Zeroizing::new(Vec::new());

    loop {
        if pos + 40 > stream.len() {
            return Err(KdbxError::IntegrityError(format!(
                "truncated KDBX 3.1 hashed block header at block {expected_index}"
            )));
        }
        let block_index = u32::from_le_bytes([
            stream[pos],
            stream[pos + 1],
            stream[pos + 2],
            stream[pos + 3],
        ]);
        pos += 4;
        if block_index != expected_index {
            return Err(KdbxError::IntegrityError(format!(
                "hashed block index mismatch: expected {expected_index}, got {block_index}"
            )));
        }

        let expected_hash: [u8; 32] = stream[pos..pos + 32]
            .try_into()
            .map_err(|_| KdbxError::IntegrityError("invalid hashed block digest slice".into()))?;
        pos += 32;

        let block_len = u32::from_le_bytes([
            stream[pos],
            stream[pos + 1],
            stream[pos + 2],
            stream[pos + 3],
        ]) as usize;
        pos += 4;

        if block_len == 0 {
            if !ct_eq_32(&expected_hash, &[0u8; 32]) {
                return Err(KdbxError::IntegrityError(
                    "final empty KDBX 3.1 hashed block has non-zero hash".into(),
                ));
            }
            return Ok(out);
        }

        if pos + block_len > stream.len() {
            return Err(KdbxError::IntegrityError(format!(
                "truncated KDBX 3.1 hashed block payload at block {block_index}"
            )));
        }
        let data = &stream[pos..pos + block_len];
        pos += block_len;

        let mut actual_hash = [0u8; 32];
        actual_hash.copy_from_slice(&Sha256::digest(data));
        if !ct_eq_32(&expected_hash, &actual_hash) {
            return Err(KdbxError::IntegrityError(format!(
                "SHA-256 mismatch at KDBX 3.1 hashed block {block_index}"
            )));
        }

        out.extend_from_slice(data);
        expected_index = expected_index
            .checked_add(1)
            .ok_or_else(|| KdbxError::IntegrityError("hashed block index overflow".into()))?;
    }
}

/// Computes SHA-256 of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(data));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ciphers_round_trip() -> Result<(), KdbxError> {
        let key = [0x11u8; 32];
        let msg = b"mykeepass pure-rust crypto round trip test payload";

        for (cipher, iv) in [
            (Cipher::Aes256Cbc, vec![0x22u8; 16]),
            (Cipher::Twofish256Cbc, vec![0x33u8; 16]),
            (Cipher::ChaCha20, vec![0x44u8; 12]),
        ] {
            let ct = cipher.encrypt(&key, &iv, msg)?;
            assert_ne!(ct.as_slice(), msg);
            let pt = cipher.decrypt(&key, &iv, &ct)?;
            assert_eq!(pt.as_slice(), msg);
        }
        Ok(())
    }

    #[test]
    fn inner_streams_are_symmetric() -> Result<(), KdbxError> {
        let key = [0x5Au8; 64];
        for id in [
            InnerStreamId::None,
            InnerStreamId::Salsa20,
            InnerStreamId::ChaCha20,
        ] {
            let mut enc = InnerStreamCipher::new(id, &key)?;
            let mut dec = InnerStreamCipher::new(id, &key)?;
            let mut buf = b"super-secret-password-value".to_vec();
            enc.apply_keystream(&mut buf);
            if id != InnerStreamId::None {
                assert_ne!(buf.as_slice(), b"super-secret-password-value");
            }
            dec.apply_keystream(&mut buf);
            assert_eq!(buf.as_slice(), b"super-secret-password-value");
        }
        Ok(())
    }

    #[test]
    fn hmac_block_stream_round_trip_and_tamper_detection() -> Result<(), KdbxError> {
        let key_base = [0x99u8; 64];
        let payload = vec![0xABu8; HMAC_BLOCK_SIZE + 137];
        let encoded = encode_hmac_block_stream(&payload, &key_base)?;
        let decoded = decode_hmac_block_stream(&encoded, &key_base)?;
        assert_eq!(decoded, payload);

        let mut tampered = encoded;
        tampered[40] ^= 0x01;
        assert!(decode_hmac_block_stream(&tampered, &key_base).is_err());
        Ok(())
    }

    #[test]
    fn kdf_argon2id_and_aes_produce_deterministic_keys() -> Result<(), KdbxError> {
        let composite = [0x77u8; 32];
        let salt = [0x33u8; 32];

        let kdf_a2 = KdfConfig::fast_test_argon2id(salt);
        let t1 = kdf_a2.transform(&composite)?;
        let t2 = kdf_a2.transform(&composite)?;
        assert_eq!(*t1, *t2);

        let kdf_aes = KdfConfig::Aes {
            seed: salt,
            rounds: 100,
        };
        let a1 = kdf_aes.transform(&composite)?;
        let a2 = kdf_aes.transform(&composite)?;
        assert_eq!(*a1, *a2);
        assert_ne!(*t1, *a1);
        Ok(())
    }

    #[test]
    fn argon2_limits_accept_keepassxc_benchmarked_settings() {
        const MIB: u64 = 1024 * 1024;
        // KeePassXC default memory with iterations benchmarked on fast hardware.
        for iterations in [10, 17, 33, 100, 512] {
            assert!(check_argon2_limits(64 * MIB, iterations, 4).is_ok());
        }
        assert!(check_argon2_limits(1024 * MIB, 32, 16).is_ok());
        assert!(check_argon2_limits(MIB, 10_000, 2).is_ok());
        assert!(check_argon2_limits(64 * MIB, 2, 128).is_ok());
    }

    #[test]
    fn argon2_limits_reject_excessive_declarations() {
        const MIB: u64 = 1024 * 1024;
        assert!(matches!(
            check_argon2_limits(1024 * MIB + 1024, 1, 1),
            Err(KdbxError::ResourceLimit("Argon2 memory"))
        ));
        assert!(matches!(
            check_argon2_limits(64 * MIB, 1, 129),
            Err(KdbxError::ResourceLimit("Argon2 parallelism"))
        ));
        assert!(matches!(
            check_argon2_limits(64 * MIB, 513, 4),
            Err(KdbxError::ResourceLimit("Argon2 work"))
        ));
        // Tiny declared memory cannot dodge the work limit.
        assert!(matches!(
            check_argon2_limits(0, u64::MAX, 1),
            Err(KdbxError::ResourceLimit("Argon2 work"))
        ));
    }
}
