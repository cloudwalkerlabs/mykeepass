//! Lossless pure-Rust KDBX 3.1/4.0/4.1 codec.
//!
//! Part of the Portable Headless Core tier (zero C FFI, zero desktop dependencies).
//!
//! # Features
//! - Full KDBX 4.0 and 4.1 read and write (Argon2d, Argon2id, AES-KDF;
//!   AES-256-CBC, `ChaCha20`, Twofish-256-CBC; `GZip`; `ChaCha20` & Salsa20 inner streams).
//! - KDBX 3.1 reader with safe upgrade path to KDBX 4.1.
//! - Composite master keys: master password, keyfiles (XML v2.0, XML v1.0,
//!   32-byte raw, 64-byte hex, arbitrary file), and hardware HMAC-SHA1
//!   challenge-response via [`ChallengeResponseKey`].
//! - Lossless XML preservation (`CustomData`, unrecognized XML elements &
//!   attributes, `KPEX_PASSKEY_*`, custom icons, `History`, `DeletedObjects`).
//! - `<Binaries>` attachment pool with SHA-256 deduplication and
//!   unreferenced-blob GC on save.
//! - Atomic local writes via [`atomic_write`].

pub mod atomic;
pub mod crypto;
pub mod error;
pub mod header;
pub mod key;
pub mod model;
mod time;
pub mod variant_dict;
pub mod xml;

use std::io::{Cursor, Read, Write};
use std::path::Path;

use flate2::Compression as FlateCompression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use rand::RngCore;
use zeroize::Zeroizing;

pub use crate::atomic::atomic_write;
pub use crate::crypto::{Argon2Variant, Cipher, InnerStreamId, KdfConfig};
pub use crate::error::KdbxError;
pub use crate::header::{Compression, FormatVersion, UnknownHeaderField};
pub use crate::key::{
    ChallengeResponseKey, CompositeKey, CompositeKeyMaterial, KeyFile, KeyFileFormat,
};
pub use crate::model::{
    AutoType, AutoTypeAssociation, BinaryAttachment, BinaryPool, BinaryRef, CustomData,
    CustomDataItem, CustomIcon, Database, DatabaseConfig, DeletedObject, Entry, EntryString,
    EntryValue, FIELD_NOTES, FIELD_PASSWORD, FIELD_TITLE, FIELD_URL, FIELD_USERNAME, Group,
    MemoryProtection, Meta, Times, XmlElement, XmlNode,
};
pub use crate::time::VaultTime;
pub use crate::variant_dict::{VariantDictionary, VariantValue};

use crate::crypto::{
    InnerStreamCipher, compute_header_hmac, ct_eq_32, decode_hashed_block_stream,
    decode_hmac_block_stream, derive_hmac_key_base, derive_master_key, encode_hmac_block_stream,
    sha256,
};
use crate::header::{
    InnerHeader, InnerHeaderBinary, OuterHeader, parse_outer_header, parse_v4_inner_header,
    write_v4_inner_header, write_v4_outer_header,
};
use crate::xml::{parse_xml, populate_v3_binaries, write_xml};

/// Maximum encrypted vault size accepted by the codec and storage providers.
pub const MAX_VAULT_BYTES: usize = 128 * 1024 * 1024;
const MAX_EXPANDED_BYTES: usize = 256 * 1024 * 1024;

/// Reads a vault file within the same size limit enforced by the codec.
///
/// # Errors
/// Returns I/O errors or an invalid-data error when the file exceeds the limit.
pub fn read_vault_file(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let oversized = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "vault file exceeds the 128 MiB size limit",
        )
    };
    if file.metadata()?.len() > MAX_VAULT_BYTES as u64 {
        return Err(oversized());
    }
    let mut bytes = Vec::new();
    file.take(MAX_VAULT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_VAULT_BYTES {
        return Err(oversized());
    }
    Ok(bytes)
}

/// Options controlling how a [`Database`] is serialized to KDBX bytes.
#[derive(Debug, Clone, Copy)]
pub struct SaveOptions {
    /// When `true` (default), refresh the KDF salt/seed on save.
    ///
    /// Note: if saving with a hardware challenge-response token, refreshing the
    /// KDF salt triggers a fresh challenge against the hardware token.
    pub refresh_kdf_seed: bool,
    /// When `true` (default), deduplicate attachments by SHA-256 and remove
    /// unreferenced blobs before serializing.
    pub gc_binaries: bool,
}

impl Default for SaveOptions {
    fn default() -> Self {
        Self {
            refresh_kdf_seed: true,
            gc_binaries: true,
        }
    }
}

impl Database {
    /// Opens and decrypts a KDBX 3.1, 4.0, or 4.1 database from raw bytes.
    ///
    /// # Errors
    /// Returns [`KdbxError`] if the file signature, headers, integrity checks,
    /// master credentials, compression, or XML payload are invalid.
    pub fn open_bytes(data: &[u8], key: &CompositeKey<'_>) -> Result<Self, KdbxError> {
        if data.len() > MAX_VAULT_BYTES {
            return Err(KdbxError::ResourceLimit("vault file"));
        }
        let (outer, header_end) = parse_outer_header(data)?;
        let header_bytes = &data[..header_end];
        let payload = &data[header_end..];

        match outer.version {
            FormatVersion::V4_0 | FormatVersion::V4_1 => open_v4(outer, header_bytes, payload, key),
            FormatVersion::V3_1 => open_v3(outer, payload, key),
        }
    }

    /// Reads, opens, and decrypts a KDBX database from disk.
    ///
    /// # Errors
    /// Returns [`KdbxError`] on I/O or KDBX decoding failure.
    pub fn open_file(path: &Path, key: &CompositeKey<'_>) -> Result<Self, KdbxError> {
        let bytes = read_vault_file(path)?;
        Self::open_bytes(&bytes, key)
    }

    /// Serializes and encrypts this database into KDBX 4.0 or 4.1 bytes using
    /// default [`SaveOptions`].
    ///
    /// If the database was originally loaded from KDBX 3.1, call
    /// [`Database::upgrade_to_v4_1`] first; attempting to write KDBX 3.1
    /// returns [`KdbxError::UnsupportedVersion`].
    ///
    /// # Errors
    /// Returns [`KdbxError`] if version is unsupported or encryption/serialization fails.
    pub fn to_bytes(&mut self, key: &CompositeKey<'_>) -> Result<Vec<u8>, KdbxError> {
        self.to_bytes_with_options(key, SaveOptions::default())
    }

    /// Serializes and encrypts this database into KDBX 4.0 or 4.1 bytes with
    /// explicit [`SaveOptions`].
    ///
    /// # Errors
    /// Returns [`KdbxError`] if version is unsupported or encryption/serialization fails.
    pub fn to_bytes_with_options(
        &mut self,
        key: &CompositeKey<'_>,
        options: SaveOptions,
    ) -> Result<Vec<u8>, KdbxError> {
        let (major, minor) = self.config.version.as_tuple();
        if major != 4 {
            return Err(KdbxError::UnsupportedVersion(major, minor));
        }

        if options.gc_binaries {
            let _ = self.gc_and_deduplicate_binaries();
        }

        let mut rng = rand::rngs::OsRng;

        if options.refresh_kdf_seed {
            let mut new_seed = [0u8; 32];
            rng.fill_bytes(&mut new_seed);
            self.config.kdf.set_seed(new_seed);
        }

        let mut master_seed = [0u8; 32];
        rng.fill_bytes(&mut master_seed);

        let mut encryption_iv = vec![0u8; self.config.cipher.iv_len()];
        rng.fill_bytes(&mut encryption_iv);

        let mut inner_stream_key = Zeroizing::new(vec![0u8; self.config.inner_stream_id.key_len()]);
        if !inner_stream_key.is_empty() {
            rng.fill_bytes(&mut inner_stream_key);
        }

        let composite_key = key.derive(self.config.kdf.seed())?;
        let transformed_key = self.config.kdf.transform(&composite_key)?;
        let master_key = derive_master_key(&master_seed, &transformed_key);
        let hmac_key_base = derive_hmac_key_base(&master_seed, &transformed_key);

        let outer = OuterHeader {
            version: self.config.version,
            comment: self.config.comment.clone(),
            cipher: self.config.cipher,
            compression: self.config.compression,
            master_seed: master_seed.to_vec(),
            encryption_iv: encryption_iv.clone(),
            kdf: self.config.kdf.clone(),
            kdf_parameters_raw: self.config.kdf_parameters_raw.clone(),
            public_custom_data: self.config.public_custom_data.clone(),
            v3_protected_stream_key: None,
            v3_stream_start_bytes: None,
            v3_inner_stream_id: None,
            unknown_fields: self.config.unknown_outer_fields.clone(),
        };

        let header_bytes = write_v4_outer_header(&outer)?;
        let header_sha256 = sha256(&header_bytes);
        let header_hmac = compute_header_hmac(&header_bytes, &hmac_key_base)?;

        let compressed_payload = self.encode_payload(&inner_stream_key)?;
        let ciphertext =
            self.config
                .cipher
                .encrypt(&master_key, &encryption_iv, &compressed_payload)?;
        let hmac_stream = encode_hmac_block_stream(&ciphertext, &hmac_key_base)?;

        if header_bytes
            .len()
            .saturating_add(64)
            .saturating_add(hmac_stream.len())
            > MAX_VAULT_BYTES
        {
            return Err(KdbxError::ResourceLimit("vault file"));
        }
        let mut file_bytes = Vec::with_capacity(header_bytes.len() + 64 + hmac_stream.len());
        file_bytes.extend_from_slice(&header_bytes);
        file_bytes.extend_from_slice(&header_sha256);
        file_bytes.extend_from_slice(&header_hmac);
        file_bytes.extend_from_slice(&hmac_stream);
        Ok(file_bytes)
    }

    fn encode_payload(&self, inner_stream_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
        let inner_header = InnerHeader {
            stream_id: self.config.inner_stream_id,
            stream_key: Zeroizing::new(inner_stream_key.to_vec()),
            binaries: self
                .binaries
                .as_slice()
                .iter()
                .map(|b| InnerHeaderBinary {
                    protected: b.protected,
                    data: b.data.clone(),
                })
                .collect(),
            unknown_fields: self.config.unknown_inner_fields.clone(),
        };
        let inner_header_bytes = write_v4_inner_header(&inner_header)?;
        let mut inner_stream =
            InnerStreamCipher::new(self.config.inner_stream_id, inner_stream_key)?;
        let xml_bytes = write_xml(
            &self.meta,
            &self.root,
            &self.deleted_objects,
            &self.root_unknown_elements,
            &self.file_unknown_elements,
            self.config.version,
            &mut inner_stream,
        )?;

        xml::validate_xml_shape(&xml_bytes)?;
        if inner_header_bytes.len().saturating_add(xml_bytes.len()) > MAX_EXPANDED_BYTES {
            return Err(KdbxError::ResourceLimit("decompressed vault"));
        }
        let mut plaintext_stream = Zeroizing::new(Vec::with_capacity(
            inner_header_bytes.len() + xml_bytes.len(),
        ));
        plaintext_stream.extend_from_slice(&inner_header_bytes);
        plaintext_stream.extend_from_slice(&xml_bytes);

        Ok(match self.config.compression {
            Compression::None => plaintext_stream,
            Compression::GZip => {
                let mut encoder = GzEncoder::new(Vec::new(), FlateCompression::default());
                encoder
                    .write_all(&plaintext_stream)
                    .map_err(|e| KdbxError::Compression(format!("GZip compression failed: {e}")))?;
                let out = encoder
                    .finish()
                    .map_err(|e| KdbxError::Compression(format!("GZip finish failed: {e}")))?;
                Zeroizing::new(out)
            }
        })
    }

    /// Encrypts and atomically saves this database to `path` via [`atomic_write`].
    ///
    /// # Errors
    /// Returns [`KdbxError`] if serialization, encryption, or atomic disk write fails.
    pub fn save_file(&mut self, path: &Path, key: &CompositeKey<'_>) -> Result<(), KdbxError> {
        let bytes = self.to_bytes(key)?;
        atomic_write(path, &bytes)?;
        Ok(())
    }
}

fn open_v4(
    outer: OuterHeader,
    header_bytes: &[u8],
    payload: &[u8],
    key: &CompositeKey<'_>,
) -> Result<Database, KdbxError> {
    if payload.len() < 64 {
        return Err(KdbxError::MalformedHeader(
            "KDBX 4 payload truncated before header SHA-256 and HMAC".into(),
        ));
    }

    let expected_header_sha: [u8; 32] = payload[0..32]
        .try_into()
        .map_err(|_| KdbxError::MalformedHeader("invalid header SHA-256 slice".into()))?;
    let expected_header_hmac: [u8; 32] = payload[32..64]
        .try_into()
        .map_err(|_| KdbxError::MalformedHeader("invalid header HMAC slice".into()))?;

    let actual_header_sha = sha256(header_bytes);
    if !ct_eq_32(&expected_header_sha, &actual_header_sha) {
        return Err(KdbxError::HeaderHashMismatch);
    }

    let composite_key = key.derive(outer.kdf.seed())?;
    let transformed_key = outer.kdf.transform(&composite_key)?;
    let master_key = derive_master_key(&outer.master_seed, &transformed_key);
    let hmac_key_base = derive_hmac_key_base(&outer.master_seed, &transformed_key);

    let actual_header_hmac = compute_header_hmac(header_bytes, &hmac_key_base)?;
    if !ct_eq_32(&expected_header_hmac, &actual_header_hmac) {
        return Err(KdbxError::InvalidCredentials);
    }

    let encrypted_bytes = decode_hmac_block_stream(&payload[64..], &hmac_key_base)?;
    let decrypted = outer
        .cipher
        .decrypt(&master_key, &outer.encryption_iv, &encrypted_bytes)?;

    let decompressed = decompress_if_needed(&decrypted, outer.compression)?;
    let (inner_header, xml_offset) = parse_v4_inner_header(&decompressed)?;
    let xml_slice = &decompressed[xml_offset..];

    let mut inner_stream =
        InnerStreamCipher::new(inner_header.stream_id, &inner_header.stream_key)?;
    let parsed = parse_xml(xml_slice, &mut inner_stream)?;

    let mut binaries = BinaryPool::new();
    for bin in inner_header.binaries {
        binaries.push_raw(bin.data.to_vec(), bin.protected);
    }

    let config = DatabaseConfig {
        version: outer.version,
        cipher: outer.cipher,
        compression: outer.compression,
        kdf: outer.kdf,
        kdf_parameters_raw: outer.kdf_parameters_raw,
        inner_stream_id: inner_header.stream_id,
        comment: outer.comment,
        public_custom_data: outer.public_custom_data,
        unknown_outer_fields: outer.unknown_fields,
        unknown_inner_fields: inner_header.unknown_fields,
    };

    Ok(Database {
        config,
        meta: parsed.meta,
        root: parsed.root,
        deleted_objects: parsed.deleted_objects,
        binaries,
        root_unknown_elements: parsed.root_unknown_elements,
        file_unknown_elements: parsed.file_unknown_elements,
    })
}

fn open_v3(
    outer: OuterHeader,
    payload: &[u8],
    key: &CompositeKey<'_>,
) -> Result<Database, KdbxError> {
    let expected_start = outer
        .v3_stream_start_bytes
        .as_deref()
        .ok_or(KdbxError::MissingHeaderField("StreamStartBytes"))?;
    let inner_stream_id = outer
        .v3_inner_stream_id
        .ok_or(KdbxError::MissingHeaderField("InnerRandomStreamID"))?;
    let inner_stream_key = outer
        .v3_protected_stream_key
        .as_deref()
        .ok_or(KdbxError::MissingHeaderField("ProtectedStreamKey"))?;

    let composite_key = key.derive(outer.kdf.seed())?;
    let transformed_key = outer.kdf.transform(&composite_key)?;
    let master_key = derive_master_key(&outer.master_seed, &transformed_key);

    let decrypted = outer
        .cipher
        .decrypt(&master_key, &outer.encryption_iv, payload)
        .map_err(|_| KdbxError::InvalidCredentials)?;

    if decrypted.len() < expected_start.len()
        || &decrypted[..expected_start.len()] != expected_start
    {
        return Err(KdbxError::InvalidCredentials);
    }

    let block_payload = decode_hashed_block_stream(&decrypted[expected_start.len()..])?;
    let xml_bytes = decompress_if_needed(&block_payload, outer.compression)?;

    let mut inner_stream = InnerStreamCipher::new(inner_stream_id, inner_stream_key)?;
    let mut parsed = parse_xml(&xml_bytes, &mut inner_stream)?;
    let binaries = populate_v3_binaries(parsed.v3_binaries, &mut parsed.root);

    let config = DatabaseConfig {
        version: FormatVersion::V3_1,
        cipher: outer.cipher,
        compression: outer.compression,
        kdf: outer.kdf,
        kdf_parameters_raw: None,
        inner_stream_id,
        comment: outer.comment,
        public_custom_data: None,
        unknown_outer_fields: outer.unknown_fields,
        unknown_inner_fields: Vec::new(),
    };

    Ok(Database {
        config,
        meta: parsed.meta,
        root: parsed.root,
        deleted_objects: parsed.deleted_objects,
        binaries,
        root_unknown_elements: parsed.root_unknown_elements,
        file_unknown_elements: parsed.file_unknown_elements,
    })
}

fn decompress_if_needed(
    data: &[u8],
    compression: Compression,
) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
    match compression {
        Compression::None => Ok(Zeroizing::new(data.to_vec())),
        Compression::GZip => decompress_gzip(data, MAX_EXPANDED_BYTES),
    }
}

fn decompress_gzip(data: &[u8], limit: usize) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
    let decoder = GzDecoder::new(Cursor::new(data));
    let mut out = Zeroizing::new(Vec::new());
    decoder
        .take(limit as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| KdbxError::Compression(format!("GZip decompression failed: {e}")))?;
    if out.len() > limit {
        return Err(KdbxError::ResourceLimit("decompressed data"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VaultTime;
    use secrecy::SecretString;
    use uuid::Uuid;

    #[test]
    fn resource_limits_reject_excessive_work_before_derivation() -> Result<(), KdbxError> {
        let kdf = KdfConfig::Aes {
            seed: [0; 32],
            rounds: u64::MAX,
        };
        assert!(matches!(
            kdf.transform(&[0; 32]),
            Err(KdbxError::ResourceLimit(_))
        ));
        let mut kdf = KdfConfig::default_argon2id([0; 32]);
        if let KdfConfig::Argon2 { iterations, .. } = &mut kdf {
            *iterations = u64::MAX;
        }
        assert!(matches!(
            kdf.transform(&[0; 32]),
            Err(KdbxError::ResourceLimit(_))
        ));
        let mut encoder = GzEncoder::new(Vec::new(), FlateCompression::default());
        encoder.write_all(b"abcd")?;
        let compressed = encoder.finish()?;
        assert!(matches!(
            decompress_gzip(&compressed, 3),
            Err(KdbxError::ResourceLimit(_))
        ));
        assert_eq!(decompress_gzip(&compressed, 4)?.as_slice(), b"abcd");
        let too_deep = format!("{}{}", "<a>".repeat(129), "</a>".repeat(129));
        assert!(matches!(
            xml::validate_xml_shape(too_deep.as_bytes()),
            Err(KdbxError::ResourceLimit(_))
        ));
        Ok(())
    }

    #[test]
    fn format_version_tuples_match_spec() {
        assert_eq!(FormatVersion::V3_1.as_tuple(), (3, 1));
        assert_eq!(FormatVersion::V4_0.as_tuple(), (4, 0));
        assert_eq!(FormatVersion::V4_1.as_tuple(), (4, 1));
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn kdbx41_full_lossless_round_trip_all_ciphers_and_kdfs() -> Result<(), KdbxError> {
        let configs = [
            (
                Cipher::Aes256Cbc,
                Argon2Variant::Argon2id,
                InnerStreamId::ChaCha20,
                Compression::GZip,
            ),
            (
                Cipher::ChaCha20,
                Argon2Variant::Argon2d,
                InnerStreamId::Salsa20,
                Compression::GZip,
            ),
            (
                Cipher::Twofish256Cbc,
                Argon2Variant::Argon2id,
                InnerStreamId::ChaCha20,
                Compression::None,
            ),
        ];

        for (cipher, variant, inner_stream, compression) in configs {
            let mut cfg = DatabaseConfig::fast_test_v4_1();
            cfg.cipher = cipher;
            cfg.inner_stream_id = inner_stream;
            cfg.compression = compression;
            if let KdfConfig::Argon2 { variant: v, .. } = &mut cfg.kdf {
                *v = variant;
            }
            let mut pcd = VariantDictionary::new();
            pcd.set("MyPublicTag", VariantValue::String("preserved".into()));
            cfg.public_custom_data = Some(pcd);

            let mut db = Database::with_config("Lossless Vault", cfg);
            db.meta.database_description = "Round-trip verification".into();
            db.meta.custom_data.set("MetaPluginKey", "meta-value");
            db.root.custom_data.set(
                "KeePassXC-Browser Settings",
                r#"{"associations":[{"id":"browser-1","key":"base64key"}]}"#,
            );

            // Unknown XML element (including one with Protected="True")
            db.meta.unknown_elements.push(XmlElement {
                name: "CustomVendorExtension".into(),
                attributes: vec![("version".into(), "2".into())],
                children: vec![XmlNode::Text("keep-me".into())],
                protected_value: None,
            });

            // Custom icon
            let icon_uuid = Uuid::new_v4();
            db.meta.custom_icons.push(CustomIcon {
                uuid: icon_uuid,
                data: vec![0x89, 0x50, 0x4E, 0x47],
                name: Some("vault-icon".into()),
                last_modification_time: Some(VaultTime::now()),
                unknown_elements: Vec::new(),
            });

            // Entry with protected password, passkey fields, attachment, history, and unknown XML
            let att_id = db
                .binaries
                .add(b"SSH private key attachment bytes".to_vec(), true);
            let mut entry = Entry::new();
            entry.custom_icon_uuid = Some(icon_uuid);
            entry.set_plain_field(FIELD_TITLE, "GitHub");
            entry.set_plain_field(FIELD_USERNAME, "octocat");
            entry.set_protected_field(FIELD_PASSWORD, SecretString::from("correct-horse-battery"));
            entry.set_plain_field(FIELD_URL, "https://github.com");
            entry.set_plain_field("KPEX_PASSKEY_RELYING_PARTY", "github.com");
            entry.set_plain_field("KPEX_PASSKEY_CREDENTIAL_ID", "cred-12345");
            entry.set_protected_field(
                "KPEX_PASSKEY_PRIVATE_KEY_PEM",
                SecretString::from("-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----"),
            );
            entry.binaries.push(BinaryRef {
                key: "id_ed25519".into(),
                ref_id: att_id,
            });
            entry.custom_data.set("EntryPlugin", "entry-val");
            entry.unknown_elements.push(XmlElement {
                name: "UnknownSecretTag".into(),
                attributes: vec![("Protected".into(), "True".into())],
                children: Vec::new(),
                protected_value: Some(SecretString::from("hidden-plugin-token")),
            });

            // Push history snapshot before modifying password
            entry.push_history_snapshot(10, 6 * 1024 * 1024);
            entry.set_protected_field(FIELD_PASSWORD, SecretString::from("rotated-password-v2"));
            db.root.entries.push(entry);

            // Tombstone
            let deleted_uuid = Uuid::new_v4();
            db.deleted_objects.push(DeletedObject {
                uuid: deleted_uuid,
                deletion_time: VaultTime::now(),
                unknown_elements: Vec::new(),
            });

            let (kf, _) = KeyFile::generate_v2();
            let key = CompositeKey::from_password("master-pass-123").with_key_file(kf.clone());
            let bytes = db.to_bytes(&key)?;

            // Wrong password must fail with InvalidCredentials
            let wrong_key = CompositeKey::from_password("wrong-pass").with_key_file(kf);
            assert!(matches!(
                Database::open_bytes(&bytes, &wrong_key),
                Err(KdbxError::InvalidCredentials)
            ));

            let reopened = Database::open_bytes(&bytes, &key)?;
            assert_eq!(reopened.config.version, FormatVersion::V4_1);
            assert_eq!(reopened.config.cipher, cipher);
            assert_eq!(reopened.config.inner_stream_id, inner_stream);
            assert_eq!(
                reopened
                    .config
                    .public_custom_data
                    .as_ref()
                    .and_then(|d| d.get_string("MyPublicTag")),
                Some("preserved")
            );
            assert_eq!(reopened.meta.database_name, "Lossless Vault");
            assert_eq!(
                reopened.meta.custom_data.get("MetaPluginKey"),
                Some("meta-value")
            );
            assert_eq!(reopened.meta.unknown_elements.len(), 1);
            assert_eq!(
                reopened.meta.unknown_elements[0].name,
                "CustomVendorExtension"
            );
            assert_eq!(reopened.meta.custom_icons.len(), 1);
            assert_eq!(
                reopened.meta.custom_icons[0].name.as_deref(),
                Some("vault-icon")
            );
            assert_eq!(
                reopened.root.custom_data.get("KeePassXC-Browser Settings"),
                Some(r#"{"associations":[{"id":"browser-1","key":"base64key"}]}"#)
            );

            assert_eq!(reopened.root.entries.len(), 1);
            let e = &reopened.root.entries[0];
            assert_eq!(e.title(), Some("GitHub"));
            assert_eq!(e.password(), Some("rotated-password-v2"));
            assert!(e.has_passkey());
            assert_eq!(
                e.get_field("KPEX_PASSKEY_PRIVATE_KEY_PEM")
                    .map(EntryValue::expose),
                Some("-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----")
            );
            assert_eq!(e.history.len(), 1);
            assert_eq!(e.history[0].password(), Some("correct-horse-battery"));
            assert_eq!(e.unknown_elements.len(), 1);
            assert_eq!(
                e.unknown_elements[0]
                    .protected_value
                    .as_ref()
                    .map(secrecy::ExposeSecret::expose_secret),
                Some("hidden-plugin-token")
            );

            assert_eq!(e.binaries.len(), 1);
            let bin = reopened.binaries.get(e.binaries[0].ref_id);
            assert_eq!(
                bin.map(|b| b.data.as_slice()),
                Some(b"SSH private key attachment bytes".as_slice())
            );
            assert_eq!(reopened.deleted_objects.len(), 1);
            assert_eq!(reopened.deleted_objects[0].uuid, deleted_uuid);
        }

        Ok(())
    }
}
