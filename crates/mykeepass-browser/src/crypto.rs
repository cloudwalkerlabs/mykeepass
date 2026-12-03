//! Pure-Rust `NaCl` `crypto_box` (Curve25519 + `HSalsa20` + `XSalsa20Poly1305`) session
//! encryption wire-compatible with `tweetnacl-js` in `keepassxc-browser`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use crypto_secretbox::aead::{Aead as _, KeyInit as _};
use crypto_secretbox::{Key, Nonce, XSalsa20Poly1305};
use rand::RngCore as _;
use rand::rngs::OsRng;
use salsa20::hsalsa;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::BrowserError;

/// Derives the 32-byte `NaCl` `crypto_box_beforenm` shared key via X25519 + `HSalsa20(shared, 0)`.
fn derive_nacl_box_cipher(their_public: &PublicKey, our_secret: &StaticSecret) -> XSalsa20Poly1305 {
    let shared = our_secret.diffie_hellman(their_public);
    let zero_nonce = [0u8; 16];
    let subkey = Zeroizing::new(hsalsa::<crypto_secretbox::cipher::typenum::U10>(
        Key::from_slice(shared.as_bytes()),
        (&zero_nonce).into(),
    ));
    XSalsa20Poly1305::new(Key::from_slice(subkey.as_slice()))
}

fn generate_x25519_secret() -> StaticSecret {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *bytes);
    StaticSecret::from(*bytes)
}

/// Increment a 24-byte `NaCl` nonce in little-endian unsigned order (matching `libsodium`'s
/// `sodium_increment`, which `keepassxc-browser` expects on every response).
#[must_use]
pub fn increment_nonce(nonce: &[u8; 24]) -> [u8; 24] {
    let mut out = *nonce;
    let mut carry: u16 = 1;
    for byte in &mut out {
        carry += u16::from(*byte);
        *byte = (carry & 0xFF) as u8;
        carry >>= 8;
        if carry == 0 {
            break;
        }
    }
    out
}

/// Decodes a base64-encoded 32-byte Curve25519 public key.
///
/// # Errors
///
/// Returns [`BrowserError::Crypto`] if base64 decoding fails or length is not 32 bytes.
pub fn decode_public_key(b64: &str) -> Result<PublicKey, BrowserError> {
    let bytes = STANDARD
        .decode(b64.trim())
        .map_err(|e| BrowserError::Crypto(format!("invalid public key base64: {e}")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| BrowserError::Crypto("public key must be 32 bytes".into()))?;
    Ok(PublicKey::from(arr))
}

/// Decodes a base64-encoded 24-byte `NaCl` nonce.
///
/// # Errors
///
/// Returns [`BrowserError::Crypto`] if base64 decoding fails or length is not 24 bytes.
pub fn decode_nonce(b64: &str) -> Result<[u8; 24], BrowserError> {
    let bytes = STANDARD
        .decode(b64.trim())
        .map_err(|e| BrowserError::Crypto(format!("invalid nonce base64: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| BrowserError::Crypto("nonce must be 24 bytes".into()))
}

/// Encodes a 24-byte nonce as standard base64.
#[must_use]
pub fn encode_nonce(nonce: &[u8; 24]) -> String {
    STANDARD.encode(nonce)
}

/// Per-connection `NaCl` `crypto_box` session state on the `mykeepass` host side.
pub struct BrowserSession {
    server_secret: StaticSecret,
    server_public: PublicKey,
    client_public: Option<PublicKey>,
    client_id: Option<String>,
    pub(crate) associated: bool,
    used_nonces: std::collections::HashSet<[u8; 24]>,
    pub(crate) vault: Option<std::sync::Arc<dyn crate::protocol::BrowserVaultPort>>,
}

impl std::fmt::Debug for BrowserSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserSession")
            .field("server_secret", &"[REDACTED]")
            .field("server_public", &self.server_public_key_b64())
            .field("has_client_public", &self.client_public.is_some())
            .field("associated", &self.associated)
            .finish_non_exhaustive()
    }
}

impl Default for BrowserSession {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowserSession {
    /// Creates a new session with a fresh ephemeral Curve25519 keypair.
    #[must_use]
    pub fn new() -> Self {
        let server_secret = generate_x25519_secret();
        let server_public = PublicKey::from(&server_secret);
        Self {
            server_secret,
            server_public,
            client_public: None,
            client_id: None,
            associated: false,
            used_nonces: std::collections::HashSet::new(),
            vault: None,
        }
    }

    pub(crate) fn reserve_nonces(&mut self, request: [u8; 24]) -> Option<[u8; 24]> {
        const MAX_NONCES: usize = 32_768;
        let response = increment_nonce(&request);
        if self.used_nonces.len() >= MAX_NONCES
            || self.used_nonces.contains(&request)
            || self.used_nonces.contains(&response)
        {
            return None;
        }
        self.used_nonces.extend([request, response]);
        Some(response)
    }

    /// Returns the server's ephemeral Curve25519 public key as standard base64.
    #[must_use]
    pub fn server_public_key_b64(&self) -> String {
        STANDARD.encode(self.server_public.as_bytes())
    }

    /// Records the client's public key and `clientID` during `change-public-keys`.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserError::Crypto`] if `client_public_key_b64` is invalid.
    pub fn establish_client(
        &mut self,
        client_public_key_b64: &str,
        client_id: String,
    ) -> Result<(), BrowserError> {
        let pk = decode_public_key(client_public_key_b64)?;
        if !self.server_secret.diffie_hellman(&pk).was_contributory() {
            return Err(BrowserError::Crypto("invalid X25519 public key".into()));
        }
        self.client_public = Some(pk);
        self.client_id = Some(client_id);
        Ok(())
    }

    /// Returns the connected `clientID`, if established.
    #[must_use]
    pub fn client_id(&self) -> Option<&str> {
        self.client_id.as_deref()
    }

    /// Decrypts a base64 `message` using the client's public key, server's secret key,
    /// and the base64 `nonce`.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserError::SessionNotEstablished`] if `change-public-keys` has not
    /// completed, or [`BrowserError::Crypto`] if decryption fails.
    pub fn decrypt_message(
        &self,
        ciphertext_b64: &str,
        nonce_b64: &str,
    ) -> Result<(Zeroizing<String>, [u8; 24]), BrowserError> {
        let client_pk = self
            .client_public
            .as_ref()
            .ok_or(BrowserError::SessionNotEstablished)?;
        let nonce_bytes = decode_nonce(nonce_b64)?;
        let ciphertext = STANDARD
            .decode(ciphertext_b64.trim())
            .map_err(|e| BrowserError::Crypto(format!("invalid ciphertext base64: {e}")))?;
        let cipher = derive_nacl_box_cipher(client_pk, &self.server_secret);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = cipher
            .decrypt(nonce, ciphertext.as_slice())
            .map_err(|_| BrowserError::Crypto("crypto_box decryption failed".into()))?;
        let text = String::from_utf8(plaintext).map_err(|error| {
            use zeroize::Zeroize as _;
            error.into_bytes().zeroize();
            BrowserError::Crypto("decrypted payload is not UTF-8".into())
        })?;
        Ok((Zeroizing::new(text), nonce_bytes))
    }

    /// Encrypts `plaintext` with `response_nonce` (typically `increment_nonce(request_nonce)`).
    ///
    /// # Errors
    ///
    /// Returns [`BrowserError::SessionNotEstablished`] or [`BrowserError::Crypto`].
    pub fn encrypt_message(
        &self,
        plaintext: &str,
        response_nonce: &[u8; 24],
    ) -> Result<(String, String), BrowserError> {
        let client_pk = self
            .client_public
            .as_ref()
            .ok_or(BrowserError::SessionNotEstablished)?;
        let cipher = derive_nacl_box_cipher(client_pk, &self.server_secret);
        let nonce = Nonce::from_slice(response_nonce);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|_| BrowserError::Crypto("crypto_box encryption failed".into()))?;
        Ok((STANDARD.encode(ciphertext), encode_nonce(response_nonce)))
    }
}

/// Client-side `NaCl` `crypto_box` helper (mirrors `keepassxc-browser` for integration tests).
pub struct BrowserClientCrypto {
    client_secret: StaticSecret,
    client_public: PublicKey,
    server_public: Option<PublicKey>,
}

impl Default for BrowserClientCrypto {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowserClientCrypto {
    /// Generates a fresh client ephemeral keypair.
    #[must_use]
    pub fn new() -> Self {
        let client_secret = generate_x25519_secret();
        let client_public = PublicKey::from(&client_secret);
        Self {
            client_secret,
            client_public,
            server_public: None,
        }
    }

    /// Returns the client's public key as standard base64.
    #[must_use]
    pub fn public_key_b64(&self) -> String {
        STANDARD.encode(self.client_public.as_bytes())
    }

    /// Stores the server's public key received from `change-public-keys`.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserError::Crypto`] if invalid.
    pub fn set_server_public_key(&mut self, server_public_b64: &str) -> Result<(), BrowserError> {
        self.server_public = Some(decode_public_key(server_public_b64)?);
        Ok(())
    }

    /// Generates a fresh random 24-byte nonce.
    #[must_use]
    pub fn random_nonce() -> [u8; 24] {
        let mut out = [0u8; 24];
        OsRng.fill_bytes(&mut out);
        out
    }

    /// Encrypts a JSON request message for the server.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserError::SessionNotEstablished`] or [`BrowserError::Crypto`].
    pub fn encrypt(&self, plaintext: &str, nonce: &[u8; 24]) -> Result<String, BrowserError> {
        let server_pk = self
            .server_public
            .as_ref()
            .ok_or(BrowserError::SessionNotEstablished)?;
        let cipher = derive_nacl_box_cipher(server_pk, &self.client_secret);
        let ct = cipher
            .encrypt(Nonce::from_slice(nonce), plaintext.as_bytes())
            .map_err(|_| BrowserError::Crypto("client encrypt failed".into()))?;
        Ok(STANDARD.encode(ct))
    }

    /// Decrypts a JSON response message from the server.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserError::SessionNotEstablished`] or [`BrowserError::Crypto`].
    pub fn decrypt(&self, ciphertext_b64: &str, nonce_b64: &str) -> Result<String, BrowserError> {
        let server_pk = self
            .server_public
            .as_ref()
            .ok_or(BrowserError::SessionNotEstablished)?;
        let nonce = decode_nonce(nonce_b64)?;
        let ct = STANDARD
            .decode(ciphertext_b64.trim())
            .map_err(|e| BrowserError::Crypto(format!("invalid ciphertext base64: {e}")))?;
        let cipher = derive_nacl_box_cipher(server_pk, &self.client_secret);
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce), ct.as_slice())
            .map_err(|_| BrowserError::Crypto("client decrypt failed".into()))?;
        String::from_utf8(pt).map_err(|e| BrowserError::Crypto(format!("invalid utf8: {e}")))
    }
}
