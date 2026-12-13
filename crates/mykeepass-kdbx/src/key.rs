//! Composite master key derivation: master password, keyfiles (XML v2.0,
//! XML v1.0, 32-byte raw, 64-byte hex, arbitrary file), and hardware
//! HMAC-SHA1 challenge-response hooks.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use quick_xml::Reader;
use quick_xml::events::Event;
use rand::RngCore;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::sha256;
use crate::error::KdbxError;

/// Zeroizing container for 32-byte composite key material.
pub type CompositeKeyMaterial = Zeroizing<[u8; 32]>;

/// Hardware HMAC-SHA1 challenge-response hook for composite key derivation.
///
/// Future desktop (USB) and mobile (NFC) adapters can implement this trait
/// or bridge `mykeepass_core::ChallengeResponseProvider` into it.
pub trait ChallengeResponseKey: Send + Sync {
    /// Sends the 32-byte KDF seed (`challenge`) to the configured hardware token
    /// and returns the 20-byte HMAC-SHA1 response.
    ///
    /// # Errors
    /// Returns [`KdbxError::ChallengeResponse`] if the hardware token fails or is absent.
    fn respond(&self, challenge: &[u8]) -> Result<Zeroizing<[u8; 20]>, KdbxError>;
}

/// Detected keyfile format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFileFormat {
    /// `KeePass` 2 XML keyfile v2.0 (hex with 4-byte SHA-256 `Hash` check).
    XmlV2,
    /// `KeePass` 2 XML keyfile v1.0 (base64).
    XmlV1,
    /// Raw 32-byte binary keyfile.
    Raw32,
    /// ASCII 64-byte hexadecimal keyfile.
    Hex64,
    /// Arbitrary file hashed with SHA-256.
    ArbitraryHashed,
}

/// Parsed 32-byte keyfile component with automatic zeroization on drop.
pub struct KeyFile {
    format: KeyFileFormat,
    key: SecretBox<[u8; 32]>,
}

impl std::fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyFile")
            .field("format", &self.format)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl Clone for KeyFile {
    fn clone(&self) -> Self {
        Self {
            format: self.format,
            key: SecretBox::new(Box::new(*self.key.expose_secret())),
        }
    }
}

impl KeyFile {
    /// Parses keyfile bytes supporting XML v2.0, XML v1.0, 32-byte raw, 64-byte hex,
    /// and arbitrary-file SHA-256 fallback.
    ///
    /// # Errors
    /// Returns [`KdbxError::InvalidKeyFile`] if the input looks like a `KeePass` XML
    /// keyfile but is malformed or fails its v2.0 SHA-256 hash verification.
    pub fn parse(bytes: &[u8]) -> Result<Self, KdbxError> {
        if bytes.is_empty() {
            return Err(KdbxError::InvalidKeyFile("keyfile is empty".into()));
        }

        // 1. Check XML keyfile (v1.0 or v2.0).
        if looks_like_xml_keyfile(bytes) {
            return parse_xml_keyfile(bytes);
        }

        // 2. Raw 32-byte binary keyfile.
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(bytes);
            return Ok(Self {
                format: KeyFileFormat::Raw32,
                key: SecretBox::new(Box::new(key)),
            });
        }

        // 3. 64-byte ASCII hexadecimal keyfile.
        if bytes.len() == 64 && bytes.iter().all(u8::is_ascii_hexdigit) {
            let decoded = hex::decode(bytes)
                .map_err(|e| KdbxError::InvalidKeyFile(format!("invalid hex keyfile: {e}")))?;
            let key: [u8; 32] = decoded.try_into().map_err(|_| {
                KdbxError::InvalidKeyFile("hex keyfile must decode to 32 bytes".into())
            })?;
            return Ok(Self {
                format: KeyFileFormat::Hex64,
                key: SecretBox::new(Box::new(key)),
            });
        }

        // 4. Arbitrary file hashed with SHA-256.
        let digest = sha256(bytes);
        Ok(Self {
            format: KeyFileFormat::ArbitraryHashed,
            key: SecretBox::new(Box::new(digest)),
        })
    }

    /// Reads and parses a keyfile from disk.
    ///
    /// # Errors
    /// Returns [`KdbxError::Io`] or [`KdbxError::InvalidKeyFile`].
    pub fn from_file(path: &Path) -> Result<Self, KdbxError> {
        let raw = Zeroizing::new(crate::read_vault_file(path)?);
        Self::parse(&raw)
    }

    /// Generates a fresh cryptographically random `KeePass` XML v2.0 keyfile.
    ///
    /// Returns both the parsed [`KeyFile`] and its serialized XML text (wrapped in [`Zeroizing`]).
    #[must_use]
    pub fn generate_v2() -> (Self, Zeroizing<String>) {
        let mut raw_key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *raw_key);
        let xml = format_xml_v2_keyfile(&raw_key);
        let key_file = Self {
            format: KeyFileFormat::XmlV2,
            key: SecretBox::new(Box::new(*raw_key)),
        };
        (key_file, xml)
    }

    /// Returns the detected keyfile format.
    #[must_use]
    pub const fn format(&self) -> KeyFileFormat {
        self.format
    }

    /// Returns the 32-byte key component.
    #[must_use]
    pub fn key_bytes(&self) -> &[u8; 32] {
        self.key.expose_secret()
    }
}

fn looks_like_xml_keyfile(bytes: &[u8]) -> bool {
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let Ok(text) = std::str::from_utf8(trimmed) else {
        return false;
    };
    let t = text.trim_start();
    (t.starts_with("<?xml") || t.starts_with("<KeyFile")) && t.contains("<KeyFile")
}

#[allow(clippy::too_many_lines)]
fn parse_xml_keyfile(bytes: &[u8]) -> Result<KeyFile, KdbxError> {
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let mut reader = Reader::from_reader(trimmed);
    reader.config_mut().trim_text(false);

    let mut path: Vec<String> = Vec::new();
    let mut version = String::new();
    let mut data_text = Zeroizing::new(String::new());
    let mut data_hash_attr: Option<String> = None;
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if path.as_slice() == ["KeyFile", "Key"] && name == "Data" {
                    for attr in e.attributes() {
                        let attr = attr.map_err(|err| {
                            KdbxError::InvalidKeyFile(format!("invalid XML attribute: {err}"))
                        })?;
                        if attr.key.as_ref() == b"Hash" {
                            let val = attr
                                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                .map_err(|err| {
                                    KdbxError::InvalidKeyFile(format!(
                                        "invalid Hash attribute: {err}"
                                    ))
                                })?
                                .into_owned();
                            data_hash_attr = Some(val);
                        }
                    }
                }
                path.push(name);
            }
            Ok(Event::End(_)) => {
                path.pop();
            }
            Ok(Event::Text(e)) => {
                let text = e
                    .xml10_content()
                    .map_err(|err| KdbxError::InvalidKeyFile(format!("invalid XML text: {err}")))?;
                if path.as_slice() == ["KeyFile", "Meta", "Version"] {
                    version.push_str(&text);
                } else if path.as_slice() == ["KeyFile", "Key", "Data"] {
                    data_text.push_str(&text);
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(KdbxError::InvalidKeyFile(format!(
                    "malformed XML keyfile: {err}"
                )));
            }
        }
        buf.clear();
    }

    let version = version.trim();
    let compact: Zeroizing<String> = Zeroizing::new(
        data_text
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect(),
    );

    if version.starts_with("2.") {
        let decoded = Zeroizing::new(
            hex::decode(compact.as_bytes())
                .map_err(|e| KdbxError::InvalidKeyFile(format!("invalid v2.0 hex data: {e}")))?,
        );
        if decoded.len() != 32 {
            return Err(KdbxError::InvalidKeyFile(format!(
                "v2.0 XML keyfile must contain 32 bytes, got {}",
                decoded.len()
            )));
        }
        let expected_hash_hex = data_hash_attr.ok_or_else(|| {
            KdbxError::InvalidKeyFile("v2.0 XML keyfile missing Hash attribute".into())
        })?;
        let expected_hash = hex::decode(expected_hash_hex.trim()).map_err(|e| {
            KdbxError::InvalidKeyFile(format!("invalid v2.0 Hash attribute hex: {e}"))
        })?;
        let digest = sha256(&decoded);
        if expected_hash.len() != 4 || expected_hash.as_slice() != &digest[..4] {
            return Err(KdbxError::InvalidKeyFile(
                "v2.0 XML keyfile SHA-256 Hash check failed".into(),
            ));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&decoded);
        Ok(KeyFile {
            format: KeyFileFormat::XmlV2,
            key: SecretBox::new(Box::new(key)),
        })
    } else if version.starts_with("1.") {
        let decoded =
            Zeroizing::new(BASE64.decode(compact.as_bytes()).map_err(|e| {
                KdbxError::InvalidKeyFile(format!("invalid v1.0 base64 data: {e}"))
            })?);
        if decoded.len() != 32 {
            return Err(KdbxError::InvalidKeyFile(format!(
                "v1.0 XML keyfile must decode to 32 bytes, got {}",
                decoded.len()
            )));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&decoded);
        Ok(KeyFile {
            format: KeyFileFormat::XmlV1,
            key: SecretBox::new(Box::new(key)),
        })
    } else {
        Err(KdbxError::InvalidKeyFile(format!(
            "unsupported XML keyfile version: {version:?}"
        )))
    }
}

fn format_xml_v2_keyfile(raw_key: &[u8; 32]) -> Zeroizing<String> {
    let digest = sha256(raw_key);
    let hash_hex = hex::encode_upper(&digest[..4]);
    let key_hex = Zeroizing::new(hex::encode_upper(raw_key));
    let line1 = format!(
        "{} {} {} {}",
        &key_hex[0..8],
        &key_hex[8..16],
        &key_hex[16..24],
        &key_hex[24..32]
    );
    let line2 = format!(
        "{} {} {} {}",
        &key_hex[32..40],
        &key_hex[40..48],
        &key_hex[48..56],
        &key_hex[56..64]
    );
    Zeroizing::new(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <KeyFile>\n\
         \t<Meta>\n\
         \t\t<Version>2.0</Version>\n\
         \t</Meta>\n\
         \t<Key>\n\
         \t\t<Data Hash=\"{hash_hex}\">\n\
         \t\t\t{line1}\n\
         \t\t\t{line2}\n\
         \t\t</Data>\n\
         \t</Key>\n\
         </KeyFile>\n"
    ))
}

/// Master credentials used to unlock or save a KDBX database.
///
/// Combines any non-empty subset of master password, keyfile, and hardware
/// HMAC-SHA1 challenge-response provider.
#[derive(Default)]
pub struct CompositeKey<'a> {
    password: Option<SecretString>,
    key_file: Option<KeyFile>,
    challenge_response: Option<&'a dyn ChallengeResponseKey>,
    material: Option<CompositeKeyMaterial>,
}

impl std::fmt::Debug for CompositeKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompositeKey")
            .field("has_password", &self.password.is_some())
            .field("has_key_file", &self.key_file.is_some())
            .field("has_challenge_response", &self.challenge_response.is_some())
            .field("has_material", &self.material.is_some())
            .finish()
    }
}

impl<'a> CompositeKey<'a> {
    /// Creates an empty composite key builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a composite key from a master password alone.
    #[must_use]
    pub fn from_password(password: impl Into<SecretString>) -> Self {
        Self {
            password: Some(password.into()),
            ..Self::default()
        }
    }

    /// Restores a composite key derived from password and/or keyfile components.
    #[must_use]
    pub fn from_material(material: CompositeKeyMaterial) -> Self {
        Self {
            material: Some(material),
            ..Self::default()
        }
    }

    /// Attaches a master password component.
    #[must_use]
    pub fn with_password(mut self, password: impl Into<SecretString>) -> Self {
        self.material = None;
        self.password = Some(password.into());
        self
    }

    /// Attaches a parsed [`KeyFile`] component.
    #[must_use]
    pub fn with_key_file(mut self, key_file: KeyFile) -> Self {
        self.material = None;
        self.key_file = Some(key_file);
        self
    }

    /// Attaches a hardware HMAC-SHA1 challenge-response provider.
    #[must_use]
    pub fn with_challenge_response(mut self, provider: &'a dyn ChallengeResponseKey) -> Self {
        self.material = None;
        self.challenge_response = Some(provider);
        self
    }

    /// Derives the 32-byte composite key material for a given KDF seed.
    ///
    /// Order matches `KeePass` 2 / `KeePassXC`:
    /// `SHA256(SHA256(password) || keyfile_32 || SHA256(challenge_response_20))`.
    ///
    /// # Errors
    /// Returns [`KdbxError::InvalidCredentials`] if no credential component is provided,
    /// or [`KdbxError::ChallengeResponse`] if the hardware token fails.
    pub fn derive(&self, kdf_seed: &[u8]) -> Result<CompositeKeyMaterial, KdbxError> {
        if let Some(material) = &self.material {
            return Ok(material.clone());
        }
        if self.password.is_none() && self.key_file.is_none() && self.challenge_response.is_none() {
            return Err(KdbxError::InvalidCredentials);
        }

        let mut hasher = Sha256::new();

        if let Some(password) = &self.password {
            let pw_hash = Zeroizing::new(sha256(password.expose_secret().as_bytes()));
            hasher.update(*pw_hash);
        }

        if let Some(key_file) = &self.key_file {
            hasher.update(key_file.key_bytes());
        }

        if let Some(cr) = self.challenge_response {
            let response = cr.respond(kdf_seed)?;
            let cr_hash = Zeroizing::new(sha256(&*response));
            hasher.update(*cr_hash);
        }

        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&hasher.finalize());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockChallengeResponse;

    impl ChallengeResponseKey for MockChallengeResponse {
        fn respond(&self, challenge: &[u8]) -> Result<Zeroizing<[u8; 20]>, KdbxError> {
            let digest = sha256(challenge);
            let mut out = [0u8; 20];
            out.copy_from_slice(&digest[..20]);
            Ok(Zeroizing::new(out))
        }
    }

    #[test]
    fn keyfile_v2_generate_and_parse_round_trip() -> Result<(), KdbxError> {
        let (generated, xml) = KeyFile::generate_v2();
        let parsed = KeyFile::parse(xml.as_bytes())?;
        assert_eq!(parsed.format(), KeyFileFormat::XmlV2);
        assert_eq!(parsed.key_bytes(), generated.key_bytes());
        Ok(())
    }

    #[test]
    fn keyfile_v2_rejects_bad_hash() {
        let (_, xml) = KeyFile::generate_v2();
        let tampered = xml.replace("Hash=\"", "Hash=\"00000000\" data-old=\"");
        assert!(KeyFile::parse(tampered.as_bytes()).is_err());
    }

    #[test]
    fn keyfile_v1_raw32_hex64_and_arbitrary_parse() -> Result<(), KdbxError> {
        let raw = [0x42u8; 32];
        let b64 = BASE64.encode(raw);
        let xml_v1 = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{b64}</Data></Key></KeyFile>"
        );
        let kf_v1 = KeyFile::parse(xml_v1.as_bytes())?;
        assert_eq!(kf_v1.format(), KeyFileFormat::XmlV1);
        assert_eq!(kf_v1.key_bytes(), &raw);

        let kf_raw = KeyFile::parse(&raw)?;
        assert_eq!(kf_raw.format(), KeyFileFormat::Raw32);
        assert_eq!(kf_raw.key_bytes(), &raw);

        let hex_str = hex::encode(raw);
        let kf_hex = KeyFile::parse(hex_str.as_bytes())?;
        assert_eq!(kf_hex.format(), KeyFileFormat::Hex64);
        assert_eq!(kf_hex.key_bytes(), &raw);

        let arb = b"arbitrary binary file content for sha256 hashing";
        let kf_arb = KeyFile::parse(arb)?;
        assert_eq!(kf_arb.format(), KeyFileFormat::ArbitraryHashed);
        assert_eq!(kf_arb.key_bytes(), &sha256(arb));
        Ok(())
    }

    #[test]
    fn composite_key_combines_password_keyfile_and_challenge_response() -> Result<(), KdbxError> {
        let (kf, _) = KeyFile::generate_v2();
        let cr = MockChallengeResponse;
        let seed = [0x11u8; 32];

        let pw_only = CompositeKey::from_password("hunter2").derive(&seed)?;
        let pw_kf = CompositeKey::from_password("hunter2")
            .with_key_file(kf.clone())
            .derive(&seed)?;
        let pw_kf_cr = CompositeKey::from_password("hunter2")
            .with_key_file(kf)
            .with_challenge_response(&cr)
            .derive(&seed)?;

        assert_ne!(*pw_only, *pw_kf);
        assert_ne!(*pw_kf, *pw_kf_cr);
        Ok(())
    }
}
