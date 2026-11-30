//! WebDAV authentication (Basic, RFC 7616/2617 Digest, Bearer) and
//! `SecretStore` credential persistence with secret memory hygiene.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use md5::{Digest as _, Md5};
use mykeepass_core::SecretStore;
use mykeepass_sync::SyncError;
use rand::RngCore;
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Authentication scheme for a WebDAV remote endpoint.
///
/// All passwords and bearer tokens are stored in [`SecretString`] and redacted
/// from `Debug` output.
#[derive(Clone, Default)]
pub enum WebDavAuth {
    /// No authentication header sent.
    #[default]
    None,
    /// HTTP Basic authentication (also used for Nextcloud / `OwnCloud` App Passwords).
    Basic {
        /// Account username.
        username: String,
        /// Password or app password.
        password: SecretString,
    },
    /// HTTP Digest authentication (RFC 7616 / RFC 2617: MD5, SHA-256, `-sess`, `qop=auth`).
    Digest {
        /// Account username.
        username: String,
        /// Account password.
        password: SecretString,
    },
    /// Automatic negotiation: responds to `Digest` 401 challenges when advertised,
    /// otherwise sends HTTP Basic credentials.
    Auto {
        /// Account username.
        username: String,
        /// Password or app password.
        password: SecretString,
    },
    /// HTTP Bearer token (`Authorization: Bearer <token>`).
    Bearer(SecretString),
}

impl std::fmt::Debug for WebDavAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("WebDavAuth::None"),
            Self::Basic { username, .. } => f
                .debug_struct("WebDavAuth::Basic")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Digest { username, .. } => f
                .debug_struct("WebDavAuth::Digest")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Auto { username, .. } => f
                .debug_struct("WebDavAuth::Auto")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Bearer(_) => f.write_str("WebDavAuth::Bearer([REDACTED])"),
        }
    }
}

impl WebDavAuth {
    /// Builds an HTTP Basic `Authorization` header value (`Basic <base64>`).
    #[must_use]
    pub fn format_basic_header(username: &str, password: &SecretString) -> Zeroizing<String> {
        let raw = Zeroizing::new(format!("{username}:{}", password.expose_secret()));
        let encoded = Zeroizing::new(BASE64.encode(raw.as_bytes()));
        Zeroizing::new(format!("Basic {}", encoded.as_str()))
    }

    /// Returns the username and password if this auth mode uses username/password credentials.
    #[must_use]
    pub fn user_pass(&self) -> Option<(&str, &SecretString)> {
        match self {
            Self::Basic { username, password }
            | Self::Digest { username, password }
            | Self::Auto { username, password } => Some((username.as_str(), password)),
            Self::None | Self::Bearer(_) => None,
        }
    }

    /// Persists WebDAV credentials in the platform [`SecretStore`] (OS Keychain / Keystore)
    /// under `account_key`.
    ///
    /// # Errors
    /// Returns [`SyncError::Platform`] if the underlying secret store fails.
    pub fn save_to_secret_store(
        &self,
        store: &dyn SecretStore,
        account_key: &str,
    ) -> Result<(), SyncError> {
        let encoded = encode_auth_payload(self);
        store.set_secret(account_key, &encoded)?;
        Ok(())
    }

    /// Loads previously stored WebDAV credentials from the platform [`SecretStore`].
    ///
    /// Returns `Ok(None)` if no secret is stored under `account_key`.
    ///
    /// # Errors
    /// Returns [`SyncError::Platform`] if reading fails or [`SyncError::InvalidConfig`]
    /// if the stored payload is malformed.
    pub fn load_from_secret_store(
        store: &dyn SecretStore,
        account_key: &str,
    ) -> Result<Option<Self>, SyncError> {
        let Some(raw) = store.get_secret(account_key)? else {
            return Ok(None);
        };
        decode_auth_payload(&raw).map(Some)
    }

    /// Deletes stored WebDAV credentials from the platform [`SecretStore`].
    ///
    /// # Errors
    /// Returns [`SyncError::Platform`] if deletion fails.
    pub fn delete_from_secret_store(
        store: &dyn SecretStore,
        account_key: &str,
    ) -> Result<(), SyncError> {
        store.delete_secret(account_key)?;
        Ok(())
    }
}

fn encode_auth_payload(auth: &WebDavAuth) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::new());
    match auth {
        WebDavAuth::None => buf.extend_from_slice(b"none"),
        WebDavAuth::Basic { username, password } => {
            buf.extend_from_slice(b"basic\0");
            buf.extend_from_slice(username.as_bytes());
            buf.push(0);
            buf.extend_from_slice(password.expose_secret().as_bytes());
        }
        WebDavAuth::Digest { username, password } => {
            buf.extend_from_slice(b"digest\0");
            buf.extend_from_slice(username.as_bytes());
            buf.push(0);
            buf.extend_from_slice(password.expose_secret().as_bytes());
        }
        WebDavAuth::Auto { username, password } => {
            buf.extend_from_slice(b"auto\0");
            buf.extend_from_slice(username.as_bytes());
            buf.push(0);
            buf.extend_from_slice(password.expose_secret().as_bytes());
        }
        WebDavAuth::Bearer(token) => {
            buf.extend_from_slice(b"bearer\0");
            buf.extend_from_slice(token.expose_secret().as_bytes());
        }
    }
    buf
}

fn decode_auth_payload(raw: &[u8]) -> Result<WebDavAuth, SyncError> {
    let mut parts = raw.splitn(3, |&b| b == 0);
    let kind = parts
        .next()
        .ok_or_else(|| SyncError::InvalidConfig("empty credential payload".into()))?;

    match kind {
        b"none" => Ok(WebDavAuth::None),
        b"bearer" => {
            let token_bytes = parts
                .next()
                .ok_or_else(|| SyncError::InvalidConfig("missing bearer token".into()))?;
            let token = std::str::from_utf8(token_bytes)
                .map_err(|_| SyncError::InvalidConfig("non-UTF-8 bearer token".into()))?;
            Ok(WebDavAuth::Bearer(SecretString::from(token.to_owned())))
        }
        b"basic" | b"digest" | b"auto" => {
            let user_bytes = parts
                .next()
                .ok_or_else(|| SyncError::InvalidConfig("missing username".into()))?;
            let pass_bytes = parts
                .next()
                .ok_or_else(|| SyncError::InvalidConfig("missing password".into()))?;
            let username = std::str::from_utf8(user_bytes)
                .map_err(|_| SyncError::InvalidConfig("non-UTF-8 username".into()))?
                .to_owned();
            let password = std::str::from_utf8(pass_bytes)
                .map_err(|_| SyncError::InvalidConfig("non-UTF-8 password".into()))?;
            let secret = SecretString::from(password.to_owned());
            match kind {
                b"basic" => Ok(WebDavAuth::Basic {
                    username,
                    password: secret,
                }),
                b"digest" => Ok(WebDavAuth::Digest {
                    username,
                    password: secret,
                }),
                _ => Ok(WebDavAuth::Auto {
                    username,
                    password: secret,
                }),
            }
        }
        _ => Err(SyncError::InvalidConfig(
            "unrecognized stored WebDAV auth scheme".into(),
        )),
    }
}

/// Supported HTTP Digest hash algorithms (RFC 7616 / RFC 2617).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlgorithm {
    /// `MD5`
    Md5,
    /// `MD5-sess`
    Md5Sess,
    /// `SHA-256`
    Sha256,
    /// `SHA-256-sess`
    Sha256Sess,
}

impl DigestAlgorithm {
    fn parse(raw: Option<&str>) -> Result<Self, SyncError> {
        match raw.map(str::to_ascii_uppercase).as_deref() {
            None | Some("MD5") => Ok(Self::Md5),
            Some("MD5-SESS") => Ok(Self::Md5Sess),
            Some("SHA-256") => Ok(Self::Sha256),
            Some("SHA-256-SESS") => Ok(Self::Sha256Sess),
            Some(other) => Err(SyncError::Protocol(format!(
                "unsupported HTTP Digest algorithm: {other}"
            ))),
        }
    }

    const fn header_name(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Md5Sess => "MD5-sess",
            Self::Sha256 => "SHA-256",
            Self::Sha256Sess => "SHA-256-sess",
        }
    }

    fn hash_hex(self, input: &str) -> Zeroizing<String> {
        match self {
            Self::Md5 | Self::Md5Sess => {
                let digest = Md5::digest(input.as_bytes());
                Zeroizing::new(hex::encode(digest))
            }
            Self::Sha256 | Self::Sha256Sess => {
                let digest = Sha256::digest(input.as_bytes());
                Zeroizing::new(hex::encode(digest))
            }
        }
    }

    const fn is_sess(self) -> bool {
        matches!(self, Self::Md5Sess | Self::Sha256Sess)
    }
}

/// Parsed HTTP `WWW-Authenticate: Digest ...` server challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestChallenge {
    /// Protection realm.
    pub realm: String,
    /// Server-issued nonce.
    pub nonce: String,
    /// Optional opaque token to echo back verbatim.
    pub opaque: Option<String>,
    /// Selected hash algorithm.
    pub algorithm: DigestAlgorithm,
    /// Whether the server advertised `qop="auth"`.
    pub qop_auth: bool,
    /// Monotonic nonce count incremented on each request using this challenge.
    pub nonce_count: u32,
}

impl DigestChallenge {
    /// Parses a `Digest` challenge from one or more `WWW-Authenticate` header values.
    ///
    /// Returns `Ok(None)` if no `Digest` scheme is present.
    ///
    /// # Errors
    /// Returns [`SyncError::Protocol`] if a `Digest` challenge is present but
    /// malformed or uses an unsupported algorithm.
    pub fn parse_headers<'a, I>(headers: I) -> Result<Option<Self>, SyncError>
    where
        I: IntoIterator<Item = &'a str>,
    {
        for header in headers {
            if let Some(params_str) = extract_digest_challenge_params(header) {
                let params = parse_auth_params(params_str);
                let realm = params
                    .get("realm")
                    .ok_or_else(|| SyncError::Protocol("Digest challenge missing realm".into()))?
                    .clone();
                let nonce = params
                    .get("nonce")
                    .ok_or_else(|| SyncError::Protocol("Digest challenge missing nonce".into()))?
                    .clone();
                let opaque = params.get("opaque").cloned();
                let algorithm =
                    DigestAlgorithm::parse(params.get("algorithm").map(String::as_str))?;
                let qop_auth = params.get("qop").is_some_and(|qop| {
                    qop.split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("auth"))
                });
                return Ok(Some(Self {
                    realm,
                    nonce,
                    opaque,
                    algorithm,
                    qop_auth,
                    nonce_count: 0,
                }));
            }
        }
        Ok(None)
    }

    /// Computes a fresh `Authorization: Digest ...` header value for `(method, uri)`.
    #[must_use]
    pub fn build_authorization_header(
        &mut self,
        username: &str,
        password: &SecretString,
        method: &str,
        uri: &str,
    ) -> Zeroizing<String> {
        let mut cnonce_bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut cnonce_bytes);
        let cnonce = hex::encode(cnonce_bytes);
        self.build_authorization_header_with_cnonce(username, password, method, uri, &cnonce)
    }

    /// Deterministic variant of [`Self::build_authorization_header`] with an explicit `cnonce`.
    #[must_use]
    pub fn build_authorization_header_with_cnonce(
        &mut self,
        username: &str,
        password: &SecretString,
        method: &str,
        uri: &str,
        cnonce: &str,
    ) -> Zeroizing<String> {
        self.nonce_count = self.nonce_count.saturating_add(1);
        let nc = format!("{:08x}", self.nonce_count);

        let a1_plain = Zeroizing::new(format!(
            "{username}:{}:{}",
            self.realm,
            password.expose_secret()
        ));
        let mut ha1 = self.algorithm.hash_hex(&a1_plain);
        if self.algorithm.is_sess() {
            let sess = Zeroizing::new(format!("{}:{}:{cnonce}", ha1.as_str(), self.nonce));
            ha1 = self.algorithm.hash_hex(&sess);
        }

        let a2 = format!("{method}:{uri}");
        let ha2 = self.algorithm.hash_hex(&a2);

        let response = if self.qop_auth {
            let payload = Zeroizing::new(format!(
                "{}:{}:{nc}:{cnonce}:auth:{}",
                ha1.as_str(),
                self.nonce,
                ha2.as_str()
            ));
            self.algorithm.hash_hex(&payload)
        } else {
            let payload =
                Zeroizing::new(format!("{}:{}:{}", ha1.as_str(), self.nonce, ha2.as_str()));
            self.algorithm.hash_hex(&payload)
        };

        let mut out = format!(
            "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\", algorithm={}",
            escape_quoted(username),
            escape_quoted(&self.realm),
            escape_quoted(&self.nonce),
            escape_quoted(uri),
            response.as_str(),
            self.algorithm.header_name(),
        );
        if self.qop_auth {
            use std::fmt::Write as _;
            let _ = write!(&mut out, ", qop=auth, nc={nc}, cnonce=\"{cnonce}\"");
        }
        if let Some(opaque) = &self.opaque {
            use std::fmt::Write as _;
            let _ = write!(&mut out, ", opaque=\"{}\"", escape_quoted(opaque));
        }
        Zeroizing::new(out)
    }
}

fn escape_quoted(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Locates the `Digest ` scheme inside a `WWW-Authenticate` header (handling
/// headers that also advertise another scheme such as `Basic`).
fn extract_digest_challenge_params(header: &str) -> Option<&str> {
    let bytes = header.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut i = 0;

    while i < bytes.len() {
        let ch = bytes[i];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        if ch == b'"' {
            in_quotes = true;
            i += 1;
            continue;
        }
        let at_boundary = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b',';
        if at_boundary && header[i..].len() >= 7 {
            let prefix = &header[i..i + 7];
            if prefix.eq_ignore_ascii_case("digest ") {
                return Some(header[i + 7..].trim());
            }
        }
        i += 1;
    }
    None
}

/// Parses `key="value", key2=token` auth parameters into lowercase-keyed map.
fn parse_auth_params(input: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        // Skip commas and whitespace.
        while i < chars.len() && (chars[i].is_whitespace() || chars[i] == ',') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }

        // Parse parameter name until `=` or whitespace.
        let key_start = i;
        while i < chars.len() && chars[i] != '=' && chars[i] != ',' && !chars[i].is_whitespace() {
            i += 1;
        }
        let key: String = chars[key_start..i].iter().collect();
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() || chars[i] != '=' {
            // Encountered another auth scheme (e.g. `Basic realm=...`); stop parsing Digest params.
            break;
        }
        i += 1; // skip '='
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }

        let value = if i < chars.len() && chars[i] == '"' {
            i += 1; // skip opening quote
            let mut val = String::new();
            let mut esc = false;
            while i < chars.len() {
                let c = chars[i];
                i += 1;
                if esc {
                    val.push(c);
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    break;
                } else {
                    val.push(c);
                }
            }
            val
        } else {
            let val_start = i;
            while i < chars.len() && chars[i] != ',' && !chars[i].is_whitespace() {
                i += 1;
            }
            chars[val_start..i].iter().collect()
        };

        if !key.is_empty() {
            map.insert(key.to_ascii_lowercase(), value);
        }
    }

    map
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use mykeepass_core::PlatformError;

    use super::*;

    #[derive(Default)]
    struct MemorySecretStore {
        map: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl SecretStore for MemorySecretStore {
        fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
            let guard = self
                .map
                .lock()
                .map_err(|_| PlatformError::Backend("lock poisoned".into()))?;
            Ok(guard.get(key).cloned().map(Zeroizing::new))
        }

        fn set_secret(&self, key: &str, secret: &[u8]) -> Result<(), PlatformError> {
            let mut guard = self
                .map
                .lock()
                .map_err(|_| PlatformError::Backend("lock poisoned".into()))?;
            guard.insert(key.to_owned(), secret.to_vec());
            Ok(())
        }

        fn delete_secret(&self, key: &str) -> Result<(), PlatformError> {
            let mut guard = self
                .map
                .lock()
                .map_err(|_| PlatformError::Backend("lock poisoned".into()))?;
            guard.remove(key);
            Ok(())
        }
    }

    #[test]
    fn digest_auth_matches_rfc2617_test_vector() -> Result<(), SyncError> {
        // RFC 2617 Section 3.5 example vector!
        let header = r#"Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""#;
        let mut challenge = DigestChallenge::parse_headers([header])?
            .ok_or_else(|| SyncError::Protocol("missing challenge".into()))?;

        let authz = challenge.build_authorization_header_with_cnonce(
            "Mufasa",
            &SecretString::from("Circle Of Life"),
            "GET",
            "/dir/index.html",
            "0a4f113b",
        );

        assert!(authz.contains(r#"response="6629fae49393a05397450978507c4ef1""#));
        assert!(authz.contains(r#"opaque="5ccc069c403ebaf9f0171e9517f40e41""#));
        assert!(authz.contains("nc=00000001"));
        Ok(())
    }

    #[test]
    fn digest_auth_supports_sha256_and_combined_header() -> Result<(), SyncError> {
        let header = r#"Basic realm="dav", Digest realm="mykeepass", nonce="n123", algorithm=SHA-256, qop="auth""#;
        let mut challenge = DigestChallenge::parse_headers([header])?
            .ok_or_else(|| SyncError::Protocol("missing challenge".into()))?;
        assert_eq!(challenge.algorithm, DigestAlgorithm::Sha256);
        assert_eq!(challenge.realm, "mykeepass");
        assert!(challenge.qop_auth);

        let authz = challenge.build_authorization_header_with_cnonce(
            "alice",
            &SecretString::from("s3cr3t"),
            "PROPFIND",
            "/dav/vault.kdbx",
            "deadbeef",
        );
        assert!(authz.contains("algorithm=SHA-256"));
        assert!(authz.contains("qop=auth"));
        Ok(())
    }

    #[test]
    fn secret_store_round_trips_webdav_credentials_and_debug_redacts() -> Result<(), SyncError> {
        let store = MemorySecretStore::default();
        let auth = WebDavAuth::Basic {
            username: "alice".into(),
            password: SecretString::from("super-secret-app-password"),
        };
        let dbg = format!("{auth:?}");
        assert!(!dbg.contains("super-secret-app-password"));
        assert!(dbg.contains("[REDACTED]"));

        auth.save_to_secret_store(&store, "webdav:primary")?;
        let loaded = WebDavAuth::load_from_secret_store(&store, "webdav:primary")?
            .ok_or_else(|| SyncError::InvalidConfig("expected stored credentials".into()))?;

        let (user, pass) = loaded
            .user_pass()
            .ok_or_else(|| SyncError::InvalidConfig("expected user_pass".into()))?;
        assert_eq!(user, "alice");
        assert_eq!(pass.expose_secret(), "super-secret-app-password");

        WebDavAuth::delete_from_secret_store(&store, "webdav:primary")?;
        assert!(WebDavAuth::load_from_secret_store(&store, "webdav:primary")?.is_none());
        Ok(())
    }
}
