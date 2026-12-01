//! Native OS biometric verification ([`BiometricGate`]) and sealed quick-unlock
//! key management (`ChaCha20Poly1305` + [`SecretStore`]).
//!
//! - **macOS:** `LAContext` (`LocalAuthentication.framework` via `localauthentication-rs`,
//!   compatible with self-signed org certificates without Apple Data Protection Keychain
//!   entitlements).
//! - **Windows:** Windows Hello (`Windows::Security::Credentials::UI::UserConsentVerifier`).
//! - **Linux:** `polkit` (`org.freedesktop.PolicyKit1.Authority`) / Secret Service over
//!   pure-Rust `zbus` D-Bus with graceful master-password fallback on headless systems.

use std::path::PathBuf;
use std::sync::Arc;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use mykeepass_core::{BiometricGate, PlatformError, SecretStore};
use rand::RngCore;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Biometric gate that always reports unavailable (useful as a safe fallback and in tests).
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableBiometricGate;

impl BiometricGate for UnavailableBiometricGate {
    fn is_available(&self) -> bool {
        false
    }

    fn verify(&self, _reason: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unavailable(
            "biometric unlock is not available on this host".to_owned(),
        ))
    }
}

/// Configurable in-memory biometric gate for deterministic unit and E2E tests.
#[derive(Debug, Clone, Copy)]
pub struct MockBiometricGate {
    /// Whether biometrics report as available.
    pub available: bool,
    /// Whether [`BiometricGate::verify`] succeeds (`true`) or simulates user cancellation (`false`).
    pub approve: bool,
}

impl BiometricGate for MockBiometricGate {
    fn is_available(&self) -> bool {
        self.available
    }

    fn verify(&self, _reason: &str) -> Result<(), PlatformError> {
        if !self.available {
            return Err(PlatformError::Unavailable(
                "mock biometrics unavailable".into(),
            ));
        }
        if self.approve {
            Ok(())
        } else {
            Err(PlatformError::Cancelled)
        }
    }
}

/// Native desktop [`BiometricGate`] delegating to the host OS biometric / session verifier.
#[derive(Debug, Default, Clone, Copy)]
pub struct DesktopBiometricGate;

impl DesktopBiometricGate {
    /// Creates a new native desktop biometric gate.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl BiometricGate for DesktopBiometricGate {
    fn is_available(&self) -> bool {
        platform_biometric_available()
    }

    fn verify(&self, reason: &str) -> Result<(), PlatformError> {
        platform_biometric_verify(reason)
    }
}

#[cfg(target_os = "macos")]
fn platform_biometric_available() -> bool {
    use localauthentication_rs::{LAPolicy, LocalAuthentication};
    let la = LocalAuthentication::new();
    la.can_evaluate_policy(LAPolicy::DeviceOwnerAuthenticationWithBiometricsOrWatch)
        || la.can_evaluate_policy(LAPolicy::DeviceOwnerAuthentication)
}

#[cfg(target_os = "macos")]
fn platform_biometric_verify(reason: &str) -> Result<(), PlatformError> {
    use localauthentication_rs::{LAPolicy, LocalAuthentication};
    let la = LocalAuthentication::new();
    let policy = if la.can_evaluate_policy(LAPolicy::DeviceOwnerAuthenticationWithBiometricsOrWatch)
    {
        LAPolicy::DeviceOwnerAuthenticationWithBiometricsOrWatch
    } else if la.can_evaluate_policy(LAPolicy::DeviceOwnerAuthentication) {
        LAPolicy::DeviceOwnerAuthentication
    } else {
        return Err(PlatformError::Unavailable(
            "Touch ID / LocalAuthentication is not available on this Mac".into(),
        ));
    };

    if la.evaluate_policy(policy, reason) {
        Ok(())
    } else {
        Err(PlatformError::Cancelled)
    }
}

#[cfg(target_os = "windows")]
fn platform_biometric_available() -> bool {
    use windows::Security::Credentials::UI::{
        UserConsentVerifier, UserConsentVerifierAvailability,
    };
    UserConsentVerifier::CheckAvailabilityAsync()
        .and_then(|op| op.get())
        .is_ok_and(|avail| avail == UserConsentVerifierAvailability::Available)
}

#[cfg(target_os = "windows")]
fn platform_biometric_verify(reason: &str) -> Result<(), PlatformError> {
    use windows::Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier};
    use windows::core::HSTRING;

    if !platform_biometric_available() {
        return Err(PlatformError::Unavailable(
            "Windows Hello is not configured on this device".into(),
        ));
    }
    let prompt = HSTRING::from(reason);
    let result = UserConsentVerifier::RequestVerificationAsync(&prompt)
        .and_then(|op| op.get())
        .map_err(|e| PlatformError::Backend(format!("Windows Hello error: {e}")))?;

    match result {
        UserConsentVerificationResult::Verified => Ok(()),
        UserConsentVerificationResult::Canceled => Err(PlatformError::Cancelled),
        UserConsentVerificationResult::DeviceNotPresent
        | UserConsentVerificationResult::NotConfiguredForUser
        | UserConsentVerificationResult::DisabledByPolicy => Err(PlatformError::Unavailable(
            "Windows Hello is unavailable or disabled by policy".into(),
        )),
        other => Err(PlatformError::Backend(format!(
            "Windows Hello verification failed: {other:?}"
        ))),
    }
}

#[cfg(target_os = "linux")]
fn platform_biometric_available() -> bool {
    run_linux_dbus_check(async {
        let conn = zbus::Connection::system().await.ok()?;
        let dbus = zbus::fdo::DBusProxy::new(&conn).await.ok()?;
        let name = zbus::names::BusName::try_from("org.freedesktop.PolicyKit1").ok()?;
        let has_owner = dbus.name_has_owner(name).await.ok()?;
        Some(has_owner)
    })
    .flatten()
    .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn platform_biometric_verify(reason: &str) -> Result<(), PlatformError> {
    let _ = reason;
    let outcome = run_linux_dbus_check(async {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let conn = zbus::Connection::system()
            .await
            .map_err(|e| PlatformError::Unavailable(format!("system D-Bus unavailable: {e}")))?;
        let proxy = zbus::Proxy::new(
            &conn,
            "org.freedesktop.PolicyKit1",
            "/org/freedesktop/PolicyKit1/Authority",
            "org.freedesktop.PolicyKit1.Authority",
        )
        .await
        .map_err(|e| PlatformError::Unavailable(format!("polkit authority unavailable: {e}")))?;

        let pid = std::process::id();
        let mut subject_details: HashMap<&str, Value<'_>> = HashMap::new();
        subject_details.insert("pid", Value::U32(pid));
        subject_details.insert("start-time", Value::U64(0));
        let subject = ("unix-process", subject_details);

        let details: HashMap<&str, &str> = HashMap::new();
        // Flags: 0x01 = AllowUserInteraction
        let (is_authorized, _is_challenge, _out_details): (bool, bool, HashMap<String, String>) =
            proxy
                .call(
                    "CheckAuthorization",
                    &(subject, "org.freedesktop.policykit.exec", details, 1u32, ""),
                )
                .await
                .map_err(|e| {
                    PlatformError::Unavailable(format!("polkit verification failed: {e}"))
                })?;

        if is_authorized {
            Ok(())
        } else {
            Err(PlatformError::Cancelled)
        }
    });

    match outcome {
        Some(res) => res,
        None => Err(PlatformError::Unavailable(
            "unable to run Linux polkit D-Bus verification".into(),
        )),
    }
}

#[cfg(target_os = "linux")]
fn run_linux_dbus_check<F, T>(fut: F) -> Option<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    // Spawn a dedicated helper thread with a current-thread Tokio runtime so
    // this works safely both inside and outside an existing Tokio runtime.
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        Some(rt.block_on(fut))
    })
    .join()
    .ok()
    .flatten()
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn platform_biometric_available() -> bool {
    false
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn platform_biometric_verify(_reason: &str) -> Result<(), PlatformError> {
    Err(PlatformError::Unavailable(
        "biometric unlock is not supported on this platform".into(),
    ))
}

// -----------------------------------------------------------------------------
// Quick-Unlock Key Sealer (BiometricGate + SecretStore + ChaCha20Poly1305)
// -----------------------------------------------------------------------------

const QUICK_UNLOCK_PREFIX: &str = "quick_unlock:v1:";
const ENVELOPE_MAGIC: &[u8; 4] = b"MKQU";

/// Credentials recovered after a successful biometric quick-unlock verification.
pub struct UnsealedQuickCredentials {
    /// Master password (zeroized on drop).
    pub password: Option<SecretString>,
    /// Optional keyfile path associated with this vault.
    pub keyfile_path: Option<PathBuf>,
}

impl std::fmt::Debug for UnsealedQuickCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnsealedQuickCredentials")
            .field("has_password", &self.password.is_some())
            .field("keyfile_path", &self.keyfile_path)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct SealedPayload {
    password: Option<String>,
    keyfile_path: Option<PathBuf>,
    // Retained only to reject legacy hardware-bound enrollments explicitly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    yubikey_slot: Option<u8>,
}

/// Manages biometric-gated quick-unlock envelopes stored in [`SecretStore`].
///
/// The envelope seals the master password + optional keyfile path using a fresh
/// random 256-bit `ChaCha20Poly1305` key + 96-bit nonce and stores the envelope
/// in the platform keychain (`SecretStore`). Unsealing ALWAYS requires
/// [`BiometricGate::verify`] to succeed first.
#[derive(Clone)]
pub struct QuickUnlockManager {
    secret_store: Arc<dyn SecretStore>,
    biometric_gate: Arc<dyn BiometricGate>,
}

/// Cached host availability and enrollment for one vault key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuickUnlockStatus {
    /// Whether the host supports biometric verification.
    pub available: bool,
    /// Whether a sealed credential was found. False when availability is false,
    /// in which case the keychain lookup is skipped.
    pub enrolled: bool,
}

impl QuickUnlockManager {
    /// Creates a new quick-unlock manager backed by `secret_store` and `biometric_gate`.
    #[must_use]
    pub fn new(secret_store: Arc<dyn SecretStore>, biometric_gate: Arc<dyn BiometricGate>) -> Self {
        Self {
            secret_store,
            biometric_gate,
        }
    }

    /// Queries native availability and keychain enrollment on a blocking worker.
    ///
    /// The async interface lets callers handle deferred completion without
    /// depending on how the underlying native APIs wait. It does not prompt
    /// for biometric verification or unseal credentials.
    ///
    /// # Errors
    /// Returns a keychain error or worker failure. Requires a Tokio runtime.
    pub async fn query_status(
        &self,
        vault_key: String,
    ) -> Result<QuickUnlockStatus, PlatformError> {
        let manager = self.clone();
        tokio::task::spawn_blocking(move || {
            let available = manager.is_biometric_available();
            let enrolled = available
                && manager
                    .secret_store
                    .get_secret(&storage_key(&vault_key))?
                    .is_some();
            Ok(QuickUnlockStatus {
                available,
                enrolled,
            })
        })
        .await
        .map_err(|_| PlatformError::Backend("quick-unlock status worker failed".into()))?
    }

    /// Returns `true` if the host supports biometric quick-unlock.
    #[must_use]
    pub fn is_biometric_available(&self) -> bool {
        self.biometric_gate.is_available()
    }

    /// Returns `true` if `vault_key` currently has a sealed quick-unlock credential stored.
    #[must_use]
    pub fn is_enrolled(&self, vault_key: &str) -> bool {
        self.secret_store
            .get_secret(&storage_key(vault_key))
            .ok()
            .flatten()
            .is_some()
    }

    /// Seals credentials for `vault_key` into [`SecretStore`] after confirming biometrics.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if biometric verification fails or secret storage fails.
    pub fn enroll(
        &self,
        vault_key: &str,
        password: Option<&SecretString>,
        keyfile_path: Option<PathBuf>,
        reason: &str,
    ) -> Result<(), PlatformError> {
        self.biometric_gate.verify(reason)?;

        let payload = SealedPayload {
            password: password.map(|s| s.expose_secret().to_owned()),
            keyfile_path,
            yubikey_slot: None,
        };
        let plaintext =
            Zeroizing::new(serde_json::to_vec(&payload).map_err(|e| {
                PlatformError::Backend(format!("failed to encode quick-unlock: {e}"))
            })?);

        let mut raw_key = Zeroizing::new([0u8; 32]);
        let mut raw_nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut *raw_key);
        rand::rngs::OsRng.fill_bytes(&mut raw_nonce);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*raw_key));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&raw_nonce), plaintext.as_ref())
            .map_err(|e| PlatformError::Backend(format!("quick-unlock encryption failed: {e}")))?;

        // Envelope layout: MAGIC (4) || KEY (32) || NONCE (12) || CIPHERTEXT
        let mut envelope = Zeroizing::new(Vec::with_capacity(4 + 32 + 12 + ciphertext.len()));
        envelope.extend_from_slice(ENVELOPE_MAGIC);
        envelope.extend_from_slice(&*raw_key);
        envelope.extend_from_slice(&raw_nonce);
        envelope.extend_from_slice(&ciphertext);

        self.secret_store
            .set_secret(&storage_key(vault_key), &envelope)
    }

    /// Prompts [`BiometricGate::verify`] and unseals the stored quick-unlock credentials.
    ///
    /// # Errors
    /// Returns [`PlatformError::Cancelled`], [`PlatformError::Unavailable`], or
    /// [`PlatformError::Backend`] if verification fails or no credential is enrolled.
    pub fn unseal(
        &self,
        vault_key: &str,
        reason: &str,
    ) -> Result<UnsealedQuickCredentials, PlatformError> {
        self.biometric_gate.verify(reason)?;

        let envelope = self
            .secret_store
            .get_secret(&storage_key(vault_key))?
            .ok_or_else(|| {
                PlatformError::Unavailable("quick-unlock is not enrolled for this vault".into())
            })?;

        if envelope.len() < 4 + 32 + 12 + 16 || &envelope[..4] != ENVELOPE_MAGIC {
            return Err(PlatformError::Backend(
                "corrupt quick-unlock envelope".into(),
            ));
        }

        let key = Key::from_slice(&envelope[4..36]);
        let nonce = Nonce::from_slice(&envelope[36..48]);
        let ciphertext = &envelope[48..];

        let cipher = ChaCha20Poly1305::new(key);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(nonce, ciphertext)
                .map_err(|_| PlatformError::Backend("quick-unlock decryption failed".into()))?,
        );
        let payload: SealedPayload = serde_json::from_slice(&plaintext).map_err(|e| {
            PlatformError::Backend(format!("corrupt quick-unlock payload JSON: {e}"))
        })?;

        let password = payload.password.map(SecretString::from);
        if payload.yubikey_slot.is_some() {
            return Err(PlatformError::Unavailable(
                "YubiKey quick-unlock is no longer supported; use a compatible password manager for this vault".into(),
            ));
        }

        Ok(UnsealedQuickCredentials {
            password,
            keyfile_path: payload.keyfile_path,
        })
    }

    /// Removes any stored quick-unlock envelope for `vault_key`.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if deletion fails.
    pub fn revoke(&self, vault_key: &str) -> Result<(), PlatformError> {
        self.secret_store.delete_secret(&storage_key(vault_key))
    }
}

fn storage_key(vault_key: &str) -> String {
    format!("{QUICK_UNLOCK_PREFIX}{vault_key}")
}

#[cfg(test)]
mod tests {
    use crate::keychain::MemorySecretStore;

    use super::*;

    #[test]
    fn legacy_quick_unlock_preserves_passwords_and_rejects_hardware_slots()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(MemorySecretStore::new());
        let gate = Arc::new(MockBiometricGate {
            available: true,
            approve: true,
        });
        let mgr = QuickUnlockManager::new(Arc::clone(&store) as Arc<dyn SecretStore>, gate);
        let key = Zeroizing::new([42u8; 32]);
        let nonce = [7u8; 12];
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*key));

        for slot in [None, Some(1), Some(2)] {
            let plaintext = Zeroizing::new(serde_json::to_vec(&serde_json::json!({
                "password": "legacy-password",
                "keyfile_path": null,
                "yubikey_slot": slot,
            }))?);
            let ciphertext = cipher
                .encrypt(Nonce::from_slice(&nonce), plaintext.as_ref())
                .map_err(|_| PlatformError::Backend("test encryption failed".into()))?;
            let mut envelope = Zeroizing::new(ENVELOPE_MAGIC.to_vec());
            envelope.extend_from_slice(&*key);
            envelope.extend_from_slice(&nonce);
            envelope.extend_from_slice(&ciphertext);
            store.set_secret(&storage_key("legacy"), &envelope)?;

            let result = mgr.unseal("legacy", "Unlock");
            if slot.is_some() {
                assert!(matches!(result, Err(PlatformError::Unavailable(message))
                    if message.contains("YubiKey")));
            } else {
                assert_eq!(
                    result?.password.as_ref().map(ExposeSecret::expose_secret),
                    Some("legacy-password")
                );
            }
        }
        Ok(())
    }

    #[test]
    fn quick_unlock_enrolls_unseals_and_respects_biometric_cancellation()
    -> Result<(), PlatformError> {
        let store = Arc::new(MemorySecretStore::new());
        let ok_gate = Arc::new(MockBiometricGate {
            available: true,
            approve: true,
        });
        let mgr = QuickUnlockManager::new(Arc::clone(&store) as Arc<dyn SecretStore>, ok_gate);

        assert!(mgr.is_biometric_available());
        assert!(!mgr.is_enrolled("vault-1"));

        let pw = SecretString::from("my-master-secret");
        mgr.enroll(
            "vault-1",
            Some(&pw),
            Some(PathBuf::from("/tmp/key.keyx")),
            "Enable Quick Unlock",
        )?;
        assert!(mgr.is_enrolled("vault-1"));

        // Denied biometric prompt must NOT unseal.
        let deny_gate = Arc::new(MockBiometricGate {
            available: true,
            approve: false,
        });
        let deny_mgr =
            QuickUnlockManager::new(Arc::clone(&store) as Arc<dyn SecretStore>, deny_gate);
        assert!(matches!(
            deny_mgr.unseal("vault-1", "Unlock"),
            Err(PlatformError::Cancelled)
        ));

        // Approved prompt unseals exact credentials.
        let unsealed = mgr.unseal("vault-1", "Unlock")?;
        assert_eq!(
            unsealed.password.as_ref().map(ExposeSecret::expose_secret),
            Some("my-master-secret")
        );
        assert_eq!(unsealed.keyfile_path, Some(PathBuf::from("/tmp/key.keyx")));

        // Revoke removes stored secret.
        mgr.revoke("vault-1")?;
        assert!(!mgr.is_enrolled("vault-1"));
        Ok(())
    }
}
