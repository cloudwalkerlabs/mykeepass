//! `keepassxc-browser` protocol v1 handler and vault port abstraction.

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mykeepass_core::{PasswordConfig, VaultWorker, generate_password};
use mykeepass_kdbx::{
    Entry, EntryValue, FIELD_PASSWORD, FIELD_TITLE, FIELD_URL, FIELD_USERNAME, Group,
};
use mykeepass_passkey::{
    AssertionRequest, PasskeyRecord, RegistrationRequest, create_passkey, matches_passkey,
    sign_assertion,
};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::warn;
use url::Url;
use uuid::Uuid;
use zeroize::{Zeroize as _, Zeroizing};

use crate::BrowserError;
use crate::approval::{
    ApprovalDecision, ApprovalGate, ApprovalRequest, LoginApprovalSummary, PasskeyCandidate,
    PasskeyDestination,
};
use crate::associations::{
    BrowserAssociation, compute_database_hash, load_associations, upsert_association,
    verify_association,
};
use crate::crypto::{BrowserSession, decode_nonce, encode_nonce, increment_nonce};

struct SensitiveJson(Value);

impl Drop for SensitiveJson {
    fn drop(&mut self) {
        fn wipe(value: &mut Value) {
            match value {
                Value::String(text) => text.zeroize(),
                Value::Array(values) => values.iter_mut().for_each(wipe),
                Value::Object(values) => values.values_mut().for_each(wipe),
                _ => {}
            }
        }
        wipe(&mut self.0);
    }
}

/// Protocol version advertised to `keepassxc-browser` (matches KeePassXC 2.8.0).
pub const PROTOCOL_VERSION: &str = "2.8.0";

/// KeePassXC-Browser error codes.
pub const ERR_DATABASE_NOT_OPENED: u32 = 1;
/// Database hash unavailable.
pub const ERR_DATABASE_HASH_NOT_RECEIVED: u32 = 2;
/// Client public key not received.
pub const ERR_CLIENT_PUBLIC_KEY_NOT_RECEIVED: u32 = 3;
/// Cannot decrypt message.
pub const ERR_CANNOT_DECRYPT_MESSAGE: u32 = 4;
/// Action failed or denied by user.
pub const ERR_ACTION_DENIED_OR_FAILED: u32 = 5;
/// Empty or invalid message.
pub const ERR_EMPTY_MESSAGE: u32 = 6;
/// Incorrect action.
pub const ERR_INCORRECT_ACTION: u32 = 7;
/// Client is not associated / invalid association.
pub const ERR_ASSOCIATION_FAILED: u32 = 8;
/// No matching logins found.
pub const ERR_NO_LOGINS_FOUND: u32 = 15;
/// Passkey operation error (generic top-level error).
pub const ERR_PASSKEY_FAILED: u32 = 17;

/// Passkey response error: credential already exists in `excludeCredentials`.
pub const PASSKEYS_CREDENTIAL_IS_EXCLUDED: u32 = 21;
/// Passkey response error: user canceled the passkey prompt.
pub const PASSKEYS_REQUEST_CANCELED: u32 = 22;
/// Passkey response error: invalid `userVerification` option.
pub const PASSKEYS_INVALID_USER_VERIFICATION: u32 = 23;
/// Passkey response error: missing or empty `publicKey` payload.
pub const PASSKEYS_EMPTY_PUBLIC_KEY: u32 = 24;
/// Passkey response error: invalid origin URL.
pub const PASSKEYS_INVALID_URL_PROVIDED: u32 = 25;
/// Passkey response error: origin not allowed (e.g. cross-origin).
pub const PASSKEYS_ORIGIN_NOT_ALLOWED: u32 = 26;
/// Passkey response error: origin and RP ID do not match.
pub const PASSKEYS_DOMAIN_RPID_MISMATCH: u32 = 28;
/// Passkey response error: no supported COSE signature algorithms offered.
pub const PASSKEYS_NO_SUPPORTED_ALGORITHMS: u32 = 29;
/// Passkey response error: unknown passkey error.
pub const PASSKEYS_UNKNOWN_ERROR: u32 = 31;
/// Passkey response error: missing or invalid WebAuthn challenge.
pub const PASSKEYS_INVALID_CHALLENGE: u32 = 32;
/// Passkey response error: invalid `user.id`.
pub const PASSKEYS_INVALID_USER_ID: u32 = 33;

/// Credential entry returned by `get-logins`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserLoginEntry {
    /// Entry UUID as 32-char lowercase hex (KeePassXC format).
    pub uuid: String,
    /// Entry title (`name`).
    pub name: String,
    /// Username (`login`).
    pub login: String,
    /// Password (serialized only inside encrypted NaCl responses).
    pub password: String,
    /// Entry group name.
    pub group: String,
    /// Extra custom string fields (`stringFields`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub string_fields: Vec<serde_json::Map<String, Value>>,
}

/// Request to save or update a login via `set-login`.
#[derive(Debug, Clone)]
pub struct SetLoginRequest {
    /// Target website URL.
    pub url: String,
    /// Login username.
    pub username: String,
    /// Login password (secret).
    pub password: SecretString,
    /// Optional existing entry UUID to update.
    pub entry_uuid: Option<Uuid>,
    /// Optional target group name.
    pub group_name: Option<String>,
}

/// Group tree node returned by `get-database-groups`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserGroupNode {
    /// Group name.
    pub name: String,
    /// Group UUID as 32-char hex.
    pub uuid: String,
    /// Child groups.
    pub children: Vec<Self>,
}

/// Vault operations required by [`BrowserProtocolHandler`].
///
/// Implemented by [`VaultWorkerBrowserPort`] for production vaults and injectable for tests.
#[async_trait]
pub trait BrowserVaultPort: Send + Sync {
    /// Captures the active vault for the lifetime of a browser session.
    fn pin_session(&self) -> Option<Arc<dyn BrowserVaultPort>> {
        None
    }

    /// Returns whether a captured session may still serve requests.
    fn is_current(&self) -> bool {
        true
    }

    /// Returns `true` if a vault is currently unlocked.
    async fn is_unlocked(&self) -> bool;

    /// Returns the KeePassXC-compatible database hash for the unlocked vault.
    async fn database_hash(&self) -> Result<String, BrowserError>;

    /// Lists all browser associations stored in root group `CustomData`.
    async fn list_associations(&self) -> Result<Vec<BrowserAssociation>, BrowserError>;

    /// Persists a new browser association into root group `CustomData` and saves the vault.
    async fn save_association(&self, assoc: BrowserAssociation) -> Result<(), BrowserError>;

    /// Finds matching login entries for `url` (excluding Recycle Bin).
    async fn find_logins(&self, url: &str) -> Result<Vec<BrowserLoginEntry>, BrowserError>;

    /// Creates or updates a login entry and saves the vault.
    async fn save_login(&self, req: SetLoginRequest) -> Result<Uuid, BrowserError>;

    /// Lists non-recycle-bin groups in the vault.
    async fn list_groups(&self) -> Result<(String, Vec<BrowserGroupNode>), BrowserError>;

    /// Creates a new group under the root group and saves the vault.
    async fn create_group(&self, name: &str) -> Result<(String, Uuid), BrowserError>;

    /// Locks the currently active vault.
    async fn lock_database(&self) -> Result<(), BrowserError>;

    /// Finds matching WebAuthn passkeys for `rp_id` and optional `allow_credential_ids`.
    async fn find_passkeys(
        &self,
        rp_id: &str,
        allow_credential_ids: &[Vec<u8>],
    ) -> Result<Vec<(Uuid, String, PasskeyRecord)>, BrowserError>;

    /// Lists eligible entries and the revision used to validate the user's choice.
    async fn passkey_destinations(
        &self,
        rp_id: &str,
    ) -> Result<(u64, Vec<PasskeyDestination>), BrowserError>;

    /// Stores a newly registered WebAuthn passkey in the vault and saves it.
    async fn save_passkey(
        &self,
        destination: Option<(Uuid, u64)>,
        record: PasskeyRecord,
        title: String,
        url: String,
        group_name: Option<String>,
    ) -> Result<Uuid, BrowserError>;
}

/// Production [`BrowserVaultPort`] backed by an active [`VaultWorker`].
pub struct VaultWorkerBrowserPort {
    worker: Arc<VaultWorker>,
    on_lock: Option<Arc<dyn Fn() + Send + Sync>>,
    is_current: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

impl VaultWorkerBrowserPort {
    /// Wraps an authoritative [`VaultWorker`].
    #[must_use]
    pub fn new(worker: Arc<VaultWorker>) -> Self {
        Self {
            worker,
            on_lock: None,
            is_current: None,
        }
    }

    /// Attaches a callback invoked when the browser triggers `lock-database`.
    #[must_use]
    pub fn with_lock_callback(mut self, cb: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.on_lock = Some(cb);
        self
    }

    /// Checks session validity inside the serialized worker before touching the vault.
    #[must_use]
    pub fn with_session_guard(mut self, is_current: Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
        self.is_current = Some(is_current);
        self
    }

    async fn run<T, F>(&self, operation: F) -> Result<T, mykeepass_core::VaultError>
    where
        T: Send + 'static,
        F: FnOnce(&mut mykeepass_core::VaultService) -> Result<T, mykeepass_core::VaultError>
            + Send
            + 'static,
    {
        let is_current = self.is_current.clone();
        self.worker
            .run(move |vault| {
                if is_current.is_some_and(|check| !check()) {
                    return Err(mykeepass_core::VaultError::Locked);
                }
                operation(vault)
            })
            .await
    }
}

#[async_trait]
impl BrowserVaultPort for VaultWorkerBrowserPort {
    async fn is_unlocked(&self) -> bool {
        self.run(|svc| Ok(svc.is_unlocked())).await.unwrap_or(false)
    }

    async fn database_hash(&self) -> Result<String, BrowserError> {
        self.run(|svc| {
            let db = svc.database()?;
            Ok(compute_database_hash(db))
        })
        .await
        .map_err(|_| BrowserError::VaultLocked)
    }

    async fn list_associations(&self) -> Result<Vec<BrowserAssociation>, BrowserError> {
        self.run(|svc| {
            let db = svc.database()?;
            Ok(load_associations(&db.root.custom_data))
        })
        .await
        .map_err(|_| BrowserError::VaultLocked)
    }

    async fn save_association(&self, assoc: BrowserAssociation) -> Result<(), BrowserError> {
        self.run(move |svc| {
            svc.update_root_custom_data(|custom_data| {
                upsert_association(custom_data, &assoc)
                    .map_err(|e| mykeepass_core::VaultError::InvalidGroupOperation(e.to_string()))
            })?;
            svc.save()?;
            Ok(())
        })
        .await
        .map_err(|e| BrowserError::Protocol(format!("failed to save association: {e}")))
    }

    async fn find_logins(&self, url: &str) -> Result<Vec<BrowserLoginEntry>, BrowserError> {
        let target_host = extract_match_host(url);
        let url_owned = url.to_owned();
        self.run(move |svc| {
            let db = svc.database()?;
            let recycle_uuid = db
                .meta
                .recycle_bin_enabled
                .then_some(db.meta.recycle_bin_uuid);
            let mut results = Vec::new();
            collect_matching_logins(
                &db.root,
                recycle_uuid,
                &url_owned,
                target_host.as_deref(),
                &mut results,
            );
            Ok(results)
        })
        .await
        .map_err(|_| BrowserError::VaultLocked)
    }

    async fn save_login(&self, req: SetLoginRequest) -> Result<Uuid, BrowserError> {
        self.run(move |svc| {
            let uuid = if let Some(existing_uuid) = req.entry_uuid {
                svc.update_entry(existing_uuid, |entry| {
                    entry.set_plain_field(FIELD_USERNAME, req.username.clone());
                    entry.set_protected_field(FIELD_PASSWORD, req.password.clone());
                    if !req.url.trim().is_empty() {
                        entry.set_plain_field(FIELD_URL, req.url.clone());
                    }
                })?;
                existing_uuid
            } else {
                let db = svc.database()?;
                let recycle_uuid = db
                    .meta
                    .recycle_bin_enabled
                    .then_some(db.meta.recycle_bin_uuid);
                let target_group = req
                    .group_name
                    .as_deref()
                    .and_then(|name| find_group_by_name(&db.root, recycle_uuid, name))
                    .unwrap_or(db.root.uuid);

                let title = extract_match_host(&req.url).unwrap_or_else(|| req.url.clone());
                let mut entry = Entry::new();
                entry.set_plain_field(FIELD_TITLE, title);
                entry.set_plain_field(FIELD_USERNAME, req.username);
                entry.set_protected_field(FIELD_PASSWORD, req.password);
                entry.set_plain_field(FIELD_URL, req.url);
                svc.add_entry(target_group, entry)?
            };
            svc.save()?;
            Ok(uuid)
        })
        .await
        .map_err(|e| BrowserError::Protocol(format!("failed to save login: {e}")))
    }

    async fn list_groups(&self) -> Result<(String, Vec<BrowserGroupNode>), BrowserError> {
        self.run(|svc| {
            let db = svc.database()?;
            let recycle_uuid = db
                .meta
                .recycle_bin_enabled
                .then_some(db.meta.recycle_bin_uuid);
            let root_name = db.root.name.clone();
            let children = build_group_nodes(&db.root, recycle_uuid);
            Ok((root_name, children))
        })
        .await
        .map_err(|_| BrowserError::VaultLocked)
    }

    async fn create_group(&self, name: &str) -> Result<(String, Uuid), BrowserError> {
        let name_owned = name.trim().to_owned();
        self.run(move |svc| {
            let root_uuid = svc.database()?.root.uuid;
            let uuid = svc.create_group(root_uuid, name_owned.clone())?;
            svc.save()?;
            Ok((name_owned, uuid))
        })
        .await
        .map_err(|e| BrowserError::Protocol(format!("failed to create group: {e}")))
    }

    async fn lock_database(&self) -> Result<(), BrowserError> {
        if let Some(cb) = &self.on_lock {
            if self.is_current.as_ref().is_some_and(|check| !check()) {
                return Err(BrowserError::VaultLocked);
            }
            cb();
            return Ok(());
        }
        self.run(|svc| {
            svc.lock();
            Ok(())
        })
        .await
        .map_err(|e| BrowserError::Protocol(format!("failed to lock database: {e}")))?;
        Ok(())
    }

    async fn find_passkeys(
        &self,
        rp_id: &str,
        allow_credential_ids: &[Vec<u8>],
    ) -> Result<Vec<(Uuid, String, PasskeyRecord)>, BrowserError> {
        let rp_owned = rp_id.to_owned();
        let allow_owned = allow_credential_ids.to_vec();
        self.run(move |svc| {
            let db = svc.database()?;
            let recycle_uuid = db
                .meta
                .recycle_bin_enabled
                .then_some(db.meta.recycle_bin_uuid);
            let mut out = Vec::new();
            collect_matching_passkeys(&db.root, recycle_uuid, &rp_owned, &allow_owned, &mut out);
            Ok(out)
        })
        .await
        .map_err(|_| BrowserError::VaultLocked)
    }

    async fn passkey_destinations(
        &self,
        rp_id: &str,
    ) -> Result<(u64, Vec<PasskeyDestination>), BrowserError> {
        let rp = rp_id.to_owned();
        self.run(move |svc| {
            let db = svc.database()?;
            let mut rows = Vec::new();
            collect_destinations(&db.root, db.meta.recycle_bin_uuid, &rp, "", &mut rows);
            rows.sort_by(|(a, x), (b, y)| b.cmp(a).then_with(|| x.title.cmp(&y.title)));
            Ok((
                svc.revision().ok_or(mykeepass_core::VaultError::Locked)?,
                rows.into_iter().map(|(_, row)| row).collect(),
            ))
        })
        .await
        .map_err(|_| BrowserError::VaultLocked)
    }

    async fn save_passkey(
        &self,
        destination: Option<(Uuid, u64)>,
        record: PasskeyRecord,
        title: String,
        url: String,
        group_name: Option<String>,
    ) -> Result<Uuid, BrowserError> {
        self.run(move |svc| {
            let add_credential = |entry: &mut Entry| {
                let attrs = record.to_attributes();
                for (k, v) in attrs.plain {
                    entry.set_plain_field(k, v);
                }
                entry.set_protected_field(
                    attrs.protected_private_key.0,
                    SecretString::from(attrs.protected_private_key.1.to_string()),
                );
            };
            if let Some((id, revision)) = destination {
                use mykeepass_core::VaultError;

                let db = svc.database()?;
                if svc.revision() != Some(revision) {
                    return Err(VaultError::InvalidPasskeyDestination(
                        "The vault changed while choosing an entry. Try registering the passkey again.",
                    ));
                }
                let entry = db.find_entry(id).ok_or(VaultError::EntryNotFound(id))?;
                if entry.has_passkey() {
                    return Err(VaultError::InvalidPasskeyDestination(
                        "The selected entry already contains a passkey.",
                    ));
                }
                let bin_uuid = db.meta.recycle_bin_uuid;
                if !bin_uuid.is_nil()
                    && db.find_group(bin_uuid).is_some_and(|bin| bin.find_entry(id).is_some())
                {
                    return Err(VaultError::InvalidPasskeyDestination(
                        "The selected entry is in the Recycle Bin.",
                    ));
                }
                svc.update_entry(id, add_credential)?;
                svc.save()?;
                return Ok(id);
            }
            let (root_uuid, target_group) = {
                let db = svc.database()?;
                let recycle_uuid = db
                    .meta
                    .recycle_bin_enabled
                    .then_some(db.meta.recycle_bin_uuid);
                let existing = group_name
                    .as_deref()
                    .and_then(|name| find_group_by_name(&db.root, recycle_uuid, name));
                (db.root.uuid, existing)
            };
            let target_group = match (target_group, group_name) {
                (Some(uuid), _) => uuid,
                (None, Some(name)) => svc.create_group(root_uuid, name)?,
                (None, None) => root_uuid,
            };
            let mut entry = Entry::new();
            entry.set_plain_field(FIELD_TITLE, title);
            entry.set_plain_field(FIELD_USERNAME, record.username.clone());
            entry.set_plain_field(FIELD_URL, url);
            add_credential(&mut entry);
            let uuid = svc.add_entry(target_group, entry)?;
            svc.save()?;
            Ok(uuid)
        })
        .await
        .map_err(|e| BrowserError::Protocol(format!("failed to save passkey: {e}")))
    }
}

/// Stateful-per-connection `keepassxc-browser` protocol v1 dispatcher.
pub struct BrowserProtocolHandler {
    vault: Arc<dyn BrowserVaultPort>,
    approval: Arc<dyn ApprovalGate>,
    request_unlock: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl BrowserProtocolHandler {
    /// Creates a new protocol handler wired to `vault` and `approval`.
    #[must_use]
    pub fn new(vault: Arc<dyn BrowserVaultPort>, approval: Arc<dyn ApprovalGate>) -> Self {
        Self {
            vault,
            approval,
            request_unlock: None,
        }
    }

    /// Sets the host callback that presents the unlock flow for a browser request.
    #[must_use]
    pub fn with_unlock_request(mut self, request: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.request_unlock = Some(request);
        self
    }

    /// Processes a single incoming JSON frame from `keepassxc-browser` and returns the JSON response.
    pub async fn handle_frame(&self, session: &mut BrowserSession, raw_json: &str) -> Value {
        let owned = std::mem::take(session);
        let shared = Arc::new(tokio::sync::Mutex::new(owned));
        let response = self.handle_frame_shared(&shared, raw_json).await;
        if let Ok(locked) = Arc::try_unwrap(shared) {
            *session = locked.into_inner();
        }
        response
    }

    /// Processes a single incoming JSON frame using a shared session mutex that is
    /// only locked for fast synchronous cryptographic steps and never held across
    /// vault or user-approval awaits.
    pub async fn handle_frame_shared(
        &self,
        session: &Arc<tokio::sync::Mutex<BrowserSession>>,
        raw_json: &str,
    ) -> Value {
        self.handle_frame_shared_with_vault(session, raw_json)
            .await
            .0
    }

    /// Like [`Self::handle_frame_shared`], also returning the pinned vault session
    /// that produced an encrypted non-lock response so the IPC writer can recheck
    /// vault validity immediately before sending.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn handle_frame_shared_with_vault(
        &self,
        session: &Arc<tokio::sync::Mutex<BrowserSession>>,
        raw_json: &str,
    ) -> (Value, Option<Arc<dyn BrowserVaultPort>>) {
        let Ok(envelope) = serde_json::from_str::<Value>(raw_json) else {
            return (
                error_response("", ERR_EMPTY_MESSAGE, "Invalid JSON payload"),
                None,
            );
        };

        let Some(action) = envelope.get("action").and_then(Value::as_str) else {
            return (
                error_response("", ERR_EMPTY_MESSAGE, "Missing action field"),
                None,
            );
        };

        match action {
            "change-public-keys" => {
                let mut guard = session.lock().await;
                *guard = BrowserSession::new();
                let response = Self::handle_change_public_keys(&mut guard, &envelope);
                guard.vault = self.vault.pin_session();
                (response, None)
            }
            "get-databasehash"
            | "associate"
            | "test-associate"
            | "lock-database"
            | "get-logins"
            | "set-login"
            | "generate-password"
            | "get-database-groups"
            | "create-new-group"
            | "passkeys-register"
            | "passkeys-get" => {
                let pinned_vault = {
                    let mut guard = session.lock().await;
                    if guard
                        .vault
                        .as_ref()
                        .is_some_and(|vault| !vault.is_current())
                    {
                        guard.vault = None;
                        guard.associated = false;
                    }
                    if guard.vault.is_none() {
                        guard.vault = self.vault.pin_session();
                    }
                    guard.vault.clone()
                };
                let scoped_vault = pinned_vault
                    .clone()
                    .unwrap_or_else(|| Arc::clone(&self.vault));
                let scoped = Self {
                    vault: scoped_vault,
                    approval: Arc::clone(&self.approval),
                    request_unlock: self.request_unlock.clone(),
                };
                let response = scoped
                    .handle_encrypted_action_shared(session, action, &envelope)
                    .await;
                if let Some(vault) = &pinned_vault
                    && action != "lock-database"
                    && !vault.is_current()
                {
                    return (
                        error_response(action, ERR_DATABASE_NOT_OPENED, "Vault session ended"),
                        None,
                    );
                }
                let vault_guard = (response.get("message").is_some() && action != "lock-database")
                    .then_some(pinned_vault)
                    .flatten();
                (response, vault_guard)
            }
            other => (
                error_response(other, ERR_INCORRECT_ACTION, "Unsupported action"),
                None,
            ),
        }
    }

    fn handle_change_public_keys(session: &mut BrowserSession, envelope: &Value) -> Value {
        let Some(client_pk) = envelope.get("publicKey").and_then(Value::as_str) else {
            return error_response(
                "change-public-keys",
                ERR_CLIENT_PUBLIC_KEY_NOT_RECEIVED,
                "Missing client publicKey",
            );
        };
        let Some(nonce_b64) = envelope.get("nonce").and_then(Value::as_str) else {
            return error_response("change-public-keys", ERR_EMPTY_MESSAGE, "Missing nonce");
        };
        let client_id = envelope
            .get("clientID")
            .and_then(Value::as_str)
            .unwrap_or("unknown-client")
            .to_owned();

        let Ok(req_nonce) = decode_nonce(nonce_b64) else {
            return error_response(
                "change-public-keys",
                ERR_CANNOT_DECRYPT_MESSAGE,
                "Invalid nonce",
            );
        };
        if let Err(err) = session.establish_client(client_pk, client_id) {
            return error_response(
                "change-public-keys",
                ERR_CLIENT_PUBLIC_KEY_NOT_RECEIVED,
                &err.to_string(),
            );
        }

        let resp_nonce = increment_nonce(&req_nonce);
        json!({
            "action": "change-public-keys",
            "version": PROTOCOL_VERSION,
            "publicKey": session.server_public_key_b64(),
            "nonce": encode_nonce(&resp_nonce),
            "success": "true"
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_encrypted_action_shared(
        &self,
        session: &Arc<tokio::sync::Mutex<BrowserSession>>,
        action: &str,
        envelope: &Value,
    ) -> Value {
        let unlocked = self.vault.is_unlocked().await;
        let trigger_unlock = action == "get-databasehash"
            && self.request_unlock.is_some()
            && (envelope.get("triggerUnlock").and_then(Value::as_bool) == Some(true)
                || envelope.get("triggerUnlock").and_then(Value::as_str) == Some("true"));
        if !unlocked && !trigger_unlock {
            return error_response(action, ERR_DATABASE_NOT_OPENED, "Database is locked");
        }

        let Some(ciphertext_b64) = envelope.get("message").and_then(Value::as_str) else {
            return error_response(action, ERR_EMPTY_MESSAGE, "Missing encrypted message");
        };
        let Some(nonce_b64) = envelope.get("nonce").and_then(Value::as_str) else {
            return error_response(action, ERR_EMPTY_MESSAGE, "Missing nonce");
        };

        let (plaintext, resp_nonce, was_associated, client_id, server_pk_snapshot) = {
            let mut guard = session.lock().await;
            if unlocked && !self.vault.is_current() {
                return error_response(action, ERR_DATABASE_NOT_OPENED, "Database is locked");
            }
            let Ok((plaintext, req_nonce)) = guard.decrypt_message(ciphertext_b64, nonce_b64)
            else {
                return error_response(
                    action,
                    ERR_CANNOT_DECRYPT_MESSAGE,
                    "Cannot decrypt message",
                );
            };
            let Some(resp_nonce) = guard.reserve_nonces(req_nonce) else {
                return error_response(
                    action,
                    ERR_CANNOT_DECRYPT_MESSAGE,
                    "Nonce already used or key exchange required",
                );
            };
            (
                plaintext,
                resp_nonce,
                guard.associated,
                guard.client_id().unwrap_or("browser").to_owned(),
                guard.server_public_key_b64(),
            )
        };

        let Ok(payload) = serde_json::from_str::<Value>(&plaintext).map(SensitiveJson) else {
            return error_response(
                action,
                ERR_EMPTY_MESSAGE,
                "Decrypted payload is not valid JSON",
            );
        };

        let payload = &payload.0;
        if payload.get("action").and_then(Value::as_str) != Some(action) {
            return error_response(
                action,
                ERR_INCORRECT_ACTION,
                "Encrypted action does not match the request",
            );
        }
        if !unlocked {
            if let Some(request_unlock) = &self.request_unlock {
                request_unlock();
            }
            return error_response(action, ERR_DATABASE_NOT_OPENED, "Database is locked");
        }
        if !was_associated
            && !matches!(
                action,
                "get-databasehash"
                    | "associate"
                    | "test-associate"
                    | "get-logins"
                    | "passkeys-register"
                    | "passkeys-get"
            )
        {
            return error_response(
                action,
                ERR_ASSOCIATION_FAILED,
                "Verify the browser association first",
            );
        }

        let mut marks_associated = false;
        let inner_result = match action {
            "get-databasehash" => self.cmd_get_databasehash().await,
            "associate" => {
                let result = self.cmd_associate(&client_id, payload).await;
                marks_associated = result.is_ok();
                result
            }
            "test-associate" => {
                let result = self.cmd_test_associate(payload).await;
                marks_associated = result.is_ok();
                result
            }
            "lock-database" => self
                .vault
                .lock_database()
                .await
                .map(|()| json!({"action": action, "version": PROTOCOL_VERSION, "success": "true"}))
                .map_err(|error| (ERR_ACTION_DENIED_OR_FAILED, error.to_string())),
            "get-logins" => {
                let result = self.cmd_get_logins(payload).await;
                marks_associated = result.is_ok();
                result
            }
            "set-login" => self.cmd_set_login(payload).await,
            "generate-password" => self.cmd_generate_password().await,
            "get-database-groups" => self.cmd_get_database_groups().await,
            "create-new-group" => self.cmd_create_new_group(payload).await,
            "passkeys-register" => {
                let result = self.cmd_passkeys_register(payload).await;
                marks_associated = result.is_ok();
                result
            }
            "passkeys-get" => {
                let result = self.cmd_passkeys_get(payload).await;
                marks_associated = result.is_ok();
                result
            }
            _ => Err((ERR_INCORRECT_ACTION, "Unsupported action".to_owned())),
        };

        match inner_result {
            Ok(mut inner_json) => {
                if let Some(obj) = inner_json.as_object_mut() {
                    obj.insert("nonce".to_owned(), Value::String(encode_nonce(&resp_nonce)));
                }
                let inner_json = SensitiveJson(inner_json);
                let Ok(serialized) = serde_json::to_string(&inner_json.0).map(Zeroizing::new)
                else {
                    return error_response(
                        action,
                        ERR_ACTION_DENIED_OR_FAILED,
                        "Failed to serialize response",
                    );
                };
                let mut guard = session.lock().await;
                if guard.server_public_key_b64() != server_pk_snapshot {
                    return error_response(
                        action,
                        ERR_CANNOT_DECRYPT_MESSAGE,
                        "Session key changed before response",
                    );
                }
                if action != "lock-database" && !self.vault.is_current() {
                    return error_response(action, ERR_DATABASE_NOT_OPENED, "Vault session ended");
                }
                if marks_associated {
                    guard.associated = true;
                }
                match guard.encrypt_message(&serialized, &resp_nonce) {
                    Ok((encrypted_b64, nonce_out)) => json!({
                        "action": action,
                        "message": encrypted_b64,
                        "nonce": nonce_out
                    }),
                    Err(e) => error_response(action, ERR_CANNOT_DECRYPT_MESSAGE, &e.to_string()),
                }
            }
            Err((code, msg)) => error_response(action, code, &msg),
        }
    }

    async fn cmd_get_databasehash(&self) -> Result<Value, (u32, String)> {
        let hash = self
            .vault
            .database_hash()
            .await
            .map_err(|_| (ERR_DATABASE_HASH_NOT_RECEIVED, "Vault locked".to_owned()))?;
        Ok(json!({
            "action": "get-databasehash",
            "hash": hash,
            "version": PROTOCOL_VERSION,
            "success": "true"
        }))
    }

    async fn cmd_associate(
        &self,
        client_id: &str,
        payload: &Value,
    ) -> Result<Value, (u32, String)> {
        let id_key = payload
            .get("idKey")
            .and_then(Value::as_str)
            .or_else(|| payload.get("key").and_then(Value::as_str))
            .ok_or_else(|| (ERR_EMPTY_MESSAGE, "Missing idKey".to_owned()))?;
        let client_id = client_id.to_owned();
        let suggested_name = format!("Browser-{}", &client_id[..client_id.len().min(8)]);

        let decision = self
            .approval
            .request_approval(ApprovalRequest::Associate {
                client_id,
                suggested_name: suggested_name.clone(),
            })
            .await;

        let assoc_name = match decision {
            ApprovalDecision::Approved { association_name } => association_name
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(suggested_name),
            ApprovalDecision::ApprovedPasskey { .. } | ApprovalDecision::Denied => {
                return Err((
                    ERR_ACTION_DENIED_OR_FAILED,
                    "Association rejected by user".to_owned(),
                ));
            }
        };

        let assoc = BrowserAssociation {
            id: assoc_name.clone(),
            key: id_key.to_owned(),
        };
        self.vault
            .save_association(assoc)
            .await
            .map_err(|e| (ERR_ACTION_DENIED_OR_FAILED, e.to_string()))?;
        let hash = self
            .vault
            .database_hash()
            .await
            .map_err(|e| (ERR_DATABASE_HASH_NOT_RECEIVED, e.to_string()))?;

        Ok(json!({
            "action": "associate",
            "hash": hash,
            "id": assoc_name,
            "version": PROTOCOL_VERSION,
            "success": "true"
        }))
    }

    async fn cmd_test_associate(&self, payload: &Value) -> Result<Value, (u32, String)> {
        let id = payload
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| (ERR_ASSOCIATION_FAILED, "Missing association id".to_owned()))?;
        let key = payload
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| (ERR_ASSOCIATION_FAILED, "Missing association key".to_owned()))?;

        let associations = self
            .vault
            .list_associations()
            .await
            .map_err(|e| (ERR_DATABASE_NOT_OPENED, e.to_string()))?;
        if !verify_association(&associations, id, key) {
            return Err((ERR_ASSOCIATION_FAILED, "Association not found".to_owned()));
        }

        let hash = self
            .vault
            .database_hash()
            .await
            .map_err(|e| (ERR_DATABASE_HASH_NOT_RECEIVED, e.to_string()))?;
        Ok(json!({
            "action": "test-associate",
            "hash": hash,
            "id": id,
            "version": PROTOCOL_VERSION,
            "success": "true"
        }))
    }

    async fn cmd_get_logins(&self, payload: &Value) -> Result<Value, (u32, String)> {
        let matched_id = self.verify_payload_keys(payload).await?;

        let url = payload
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| (ERR_EMPTY_MESSAGE, "Missing url".to_owned()))?;
        let mut entries = self
            .vault
            .find_logins(url)
            .await
            .map_err(|e| (ERR_DATABASE_NOT_OPENED, e.to_string()))?;
        let mut matched_submit_url: Option<String> = None;
        if let Some(submit_url) = payload
            .get("submitUrl")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(url.trim()))
        {
            let extra = self
                .vault
                .find_logins(submit_url)
                .await
                .map_err(|e| (ERR_DATABASE_NOT_OPENED, e.to_string()))?;
            let before_len = entries.len();
            for entry in extra {
                if !entries.iter().any(|existing| existing.uuid == entry.uuid) {
                    entries.push(entry);
                }
            }
            if entries.len() > before_len {
                matched_submit_url = Some(submit_url.to_owned());
            }
        }

        if entries.is_empty() {
            return Err((ERR_NO_LOGINS_FOUND, "No logins found".to_owned()));
        }

        let approval_entries = entries
            .iter()
            .map(|entry| LoginApprovalSummary {
                title: entry.name.clone(),
                username: entry.login.clone(),
            })
            .collect();

        let decision = self
            .approval
            .request_approval(ApprovalRequest::GetLogins {
                url: url.to_owned(),
                submit_url: matched_submit_url,
                match_count: entries.len(),
                entries: approval_entries,
            })
            .await;
        if !matches!(decision, ApprovalDecision::Approved { .. }) {
            return Err((
                ERR_ACTION_DENIED_OR_FAILED,
                "Login access rejected by user".to_owned(),
            ));
        }

        let hash = self
            .vault
            .database_hash()
            .await
            .map_err(|e| (ERR_DATABASE_HASH_NOT_RECEIVED, e.to_string()))?;
        Ok(json!({
            "action": "get-logins",
            "count": entries.len(),
            "entries": entries,
            "hash": hash,
            "id": matched_id,
            "version": PROTOCOL_VERSION,
            "success": "true"
        }))
    }

    async fn cmd_set_login(&self, payload: &Value) -> Result<Value, (u32, String)> {
        let url = payload
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let username = payload
            .get("login")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let password = SecretString::from(
            payload
                .get("password")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        );
        let entry_uuid = payload
            .get("uuid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .and_then(|s| Uuid::parse_str(s).ok());
        let group_name = payload
            .get("group")
            .and_then(Value::as_str)
            .map(str::to_owned);

        let decision = self
            .approval
            .request_approval(ApprovalRequest::SetLogin {
                url: url.clone(),
                username: username.clone(),
                is_update: entry_uuid.is_some(),
            })
            .await;
        if !matches!(decision, ApprovalDecision::Approved { .. }) {
            return Err((
                ERR_ACTION_DENIED_OR_FAILED,
                "Save login rejected by user".to_owned(),
            ));
        }

        self.vault
            .save_login(SetLoginRequest {
                url,
                username,
                password,
                entry_uuid,
                group_name,
            })
            .await
            .map_err(|e| (ERR_ACTION_DENIED_OR_FAILED, e.to_string()))?;

        let hash = self
            .vault
            .database_hash()
            .await
            .map_err(|e| (ERR_DATABASE_HASH_NOT_RECEIVED, e.to_string()))?;
        Ok(json!({
            "action": "set-login",
            "count": Value::Null,
            "entries": Value::Null,
            "hash": hash,
            "version": PROTOCOL_VERSION,
            "success": "true"
        }))
    }

    async fn cmd_generate_password(&self) -> Result<Value, (u32, String)> {
        let generated = generate_password(&PasswordConfig::default())
            .map_err(|e| (ERR_ACTION_DENIED_OR_FAILED, e.to_string()))?;
        let hash = self
            .vault
            .database_hash()
            .await
            .map_err(|e| (ERR_DATABASE_HASH_NOT_RECEIVED, e.to_string()))?;
        Ok(json!({
            "action": "generate-password",
            "entries": [
                {
                    "login": "generated",
                    "name": "generated",
                    "password": generated.secret.expose_secret()
                }
            ],
            "hash": hash,
            "version": PROTOCOL_VERSION,
            "success": "true"
        }))
    }

    async fn cmd_get_database_groups(&self) -> Result<Value, (u32, String)> {
        let (root_name, groups) = self
            .vault
            .list_groups()
            .await
            .map_err(|e| (ERR_DATABASE_NOT_OPENED, e.to_string()))?;
        Ok(json!({
            "action": "get-database-groups",
            "defaultGroup": root_name,
            "groups": {
                "groups": groups
            },
            "version": PROTOCOL_VERSION,
            "success": "true"
        }))
    }

    async fn cmd_create_new_group(&self, payload: &Value) -> Result<Value, (u32, String)> {
        let group_name = payload
            .get("groupName")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| (ERR_EMPTY_MESSAGE, "Missing groupName".to_owned()))?;
        let (name, uuid) = self
            .vault
            .create_group(group_name)
            .await
            .map_err(|e| (ERR_ACTION_DENIED_OR_FAILED, e.to_string()))?;
        Ok(json!({
            "action": "create-new-group",
            "name": name,
            "uuid": uuid.simple().to_string(),
            "version": PROTOCOL_VERSION,
            "success": "true"
        }))
    }

    #[allow(clippy::too_many_lines)]
    async fn cmd_passkeys_register(&self, payload: &Value) -> Result<Value, (u32, String)> {
        self.verify_payload_keys(payload).await?;
        let (pk, origin, rp_id, uv_mode) = match passkey_context(
            payload,
            "/rp/id",
            "/authenticatorSelection/userVerification",
        ) {
            Ok(ctx) => ctx,
            Err(code) => return Ok(passkey_error_response("passkeys-register", code)),
        };

        let rp_name = pk
            .get("rp")
            .and_then(|rp| rp.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let user_display_name = pk
            .get("user")
            .and_then(|u| u.get("displayName"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let user_name = pk
            .get("user")
            .and_then(|u| u.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| user_display_name.clone())
            .unwrap_or_else(|| "passkey-user".to_owned());
        let user_id_b64 = pk
            .get("user")
            .and_then(|u| u.get("id"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let Ok(user_id) = decode_b64url_any(user_id_b64) else {
            return Ok(passkey_error_response(
                "passkeys-register",
                PASSKEYS_INVALID_USER_ID,
            ));
        };
        let Some(challenge_b64url) = pk
            .get("challenge")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        else {
            return Ok(passkey_error_response(
                "passkeys-register",
                PASSKEYS_INVALID_CHALLENGE,
            ));
        };
        let pub_key_cred_params: Vec<i64> = pk
            .get("pubKeyCredParams")
            .and_then(Value::as_array)
            .map_or_default(|arr| {
                arr.iter()
                    .filter_map(|item| item.get("alg").and_then(Value::as_i64))
                    .collect()
            });

        let exclude_ids = match parse_credential_id_list(pk.get("excludeCredentials")) {
            Ok(ids) => ids,
            Err(code) => return Ok(passkey_error_response("passkeys-register", code)),
        };

        let (revision, destinations) = self
            .vault
            .passkey_destinations(&rp_id)
            .await
            .map_err(|e| (ERR_DATABASE_NOT_OPENED, e.to_string()))?;
        // Mandatory explicit user consent before disclosing exclusion matches or creating a passkey.
        let decision = self
            .approval
            .request_approval(ApprovalRequest::PasskeyRegister {
                destinations: Arc::new(destinations),
                origin: origin.clone(),
                rp_id: rp_id.clone(),
                username: user_name.clone(),
            })
            .await;
        let destination = match decision {
            ApprovalDecision::Approved { .. } => None,
            ApprovalDecision::ApprovedPasskey { entry_uuid } => Some((entry_uuid, revision)),
            ApprovalDecision::Denied => {
                return Ok(passkey_error_response(
                    "passkeys-register",
                    PASSKEYS_REQUEST_CANCELED,
                ));
            }
        };

        if !exclude_ids.is_empty() {
            let existing = self
                .vault
                .find_passkeys(&rp_id, &exclude_ids)
                .await
                .map_err(|e| (ERR_DATABASE_NOT_OPENED, e.to_string()))?;
            if !existing.is_empty() {
                return Ok(passkey_error_response(
                    "passkeys-register",
                    PASSKEYS_CREDENTIAL_IS_EXCLUDED,
                ));
            }
        }

        let reg_req = RegistrationRequest {
            origin: origin.clone(),
            rp_id: rp_id.clone(),
            rp_name: rp_name.clone(),
            user_id,
            user_name: user_name.clone(),
            user_display_name,
            challenge_b64url,
            pub_key_cred_params,
            cross_origin: false,
            user_verified: uv_mode != UserVerificationMode::Discouraged,
        };
        let (record, reg_resp) =
            match tokio::task::spawn_blocking(move || create_passkey(&reg_req)).await {
                Ok(Ok(created)) => created,
                Ok(Err(mykeepass_passkey::PasskeyError::UnsupportedAlgorithm(_))) => {
                    return Ok(passkey_error_response(
                        "passkeys-register",
                        PASSKEYS_NO_SUPPORTED_ALGORITHMS,
                    ));
                }
                Ok(Err(mykeepass_passkey::PasskeyError::RpIdMismatch { .. })) => {
                    return Ok(passkey_error_response(
                        "passkeys-register",
                        PASSKEYS_DOMAIN_RPID_MISMATCH,
                    ));
                }
                Ok(Err(err)) => {
                    warn!(error = %err, %rp_id, "passkeys-register: create_passkey failed");
                    return Ok(passkey_error_response(
                        "passkeys-register",
                        PASSKEYS_UNKNOWN_ERROR,
                    ));
                }
                Err(err) => {
                    warn!(error = %err, %rp_id, "passkeys-register: blocking task failed");
                    return Ok(passkey_error_response(
                        "passkeys-register",
                        PASSKEYS_UNKNOWN_ERROR,
                    ));
                }
            };

        let group_name = payload
            .get("groupName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let title = rp_name.unwrap_or_else(|| rp_id.clone());
        self.vault
            .save_passkey(destination, record, title, origin, group_name)
            .await
            .map_err(|e| (ERR_PASSKEY_FAILED, e.to_string()))?;

        let client_extension_results =
            if pk.pointer("/extensions/credProps").and_then(Value::as_bool) == Some(true) {
                json!({ "credProps": { "rk": true } })
            } else {
                json!({})
            };

        Ok(json!({
            "action": "passkeys-register",
            "response": {
                "authenticatorAttachment": "platform",
                "id": reg_resp.credential_id_b64url,
                "rawId": reg_resp.credential_id_b64url,
                "type": "public-key",
                "response": {
                    "attestationObject": reg_resp.attestation_object_b64url,
                    "authenticatorData": reg_resp.authenticator_data_b64url,
                    "clientDataJSON": reg_resp.client_data_json_b64url,
                    "clientExtensionResults": client_extension_results,
                    "publicKey": reg_resp.public_key_spki_b64url,
                    "publicKeyAlgorithm": reg_resp.public_key_algorithm,
                    "transports": reg_resp.transports
                }
            },
            "version": PROTOCOL_VERSION,
            "success": "true"
        }))
    }

    #[allow(clippy::too_many_lines)]
    async fn cmd_passkeys_get(&self, payload: &Value) -> Result<Value, (u32, String)> {
        self.verify_payload_keys(payload).await?;
        let (pk, origin, rp_id, uv_mode) =
            match passkey_context(payload, "/rpId", "/userVerification") {
                Ok(ctx) => ctx,
                Err(code) => return Ok(passkey_error_response("passkeys-get", code)),
            };

        let Some(challenge_b64url) = pk
            .get("challenge")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        else {
            return Ok(passkey_error_response(
                "passkeys-get",
                PASSKEYS_INVALID_CHALLENGE,
            ));
        };

        let allow_ids = match parse_credential_id_list(pk.get("allowCredentials")) {
            Ok(ids) => ids,
            Err(code) => return Ok(passkey_error_response("passkeys-get", code)),
        };

        let matches = self
            .vault
            .find_passkeys(&rp_id, &allow_ids)
            .await
            .map_err(|e| (ERR_DATABASE_NOT_OPENED, e.to_string()))?;
        if matches.is_empty() {
            return Ok(passkey_error_response("passkeys-get", ERR_NO_LOGINS_FOUND));
        }

        let candidates: Vec<PasskeyCandidate> = matches
            .iter()
            .map(|(uuid, title, rec)| PasskeyCandidate {
                entry_uuid: *uuid,
                title: title.clone(),
                relying_party: rec.relying_party.clone(),
                username: rec.username.clone(),
            })
            .collect();
        let first_match = matches[0].0;
        drop(matches);

        // Mandatory explicit user consent before signing a WebAuthn assertion.
        let decision = self
            .approval
            .request_approval(ApprovalRequest::PasskeyGet {
                origin: origin.clone(),
                rp_id: rp_id.clone(),
                candidates,
            })
            .await;

        let selected_uuid = match decision {
            ApprovalDecision::ApprovedPasskey { entry_uuid } => entry_uuid,
            ApprovalDecision::Approved { .. } => first_match,
            ApprovalDecision::Denied => {
                return Ok(passkey_error_response(
                    "passkeys-get",
                    PASSKEYS_REQUEST_CANCELED,
                ));
            }
        };

        let Some((_, _, record)) = self
            .vault
            .find_passkeys(&rp_id, &allow_ids)
            .await
            .map_err(|e| (ERR_DATABASE_NOT_OPENED, e.to_string()))?
            .into_iter()
            .find(|(uuid, _, _)| *uuid == selected_uuid)
        else {
            return Ok(passkey_error_response("passkeys-get", ERR_NO_LOGINS_FOUND));
        };

        let assert_req = AssertionRequest {
            origin,
            rp_id: rp_id.clone(),
            challenge_b64url,
            cross_origin: false,
            user_verified: uv_mode != UserVerificationMode::Discouraged,
        };
        let assertion =
            match tokio::task::spawn_blocking(move || sign_assertion(&record, &assert_req)).await {
                Ok(Ok(assertion)) => assertion,
                Ok(Err(err)) => {
                    warn!(error = %err, %rp_id, "passkeys-get: sign_assertion failed");
                    return Ok(passkey_error_response(
                        "passkeys-get",
                        PASSKEYS_UNKNOWN_ERROR,
                    ));
                }
                Err(err) => {
                    warn!(error = %err, %rp_id, "passkeys-get: blocking task failed");
                    return Ok(passkey_error_response(
                        "passkeys-get",
                        PASSKEYS_UNKNOWN_ERROR,
                    ));
                }
            };

        Ok(json!({
            "action": "passkeys-get",
            "response": {
                "authenticatorAttachment": "platform",
                "id": assertion.credential_id_b64url,
                "rawId": assertion.credential_id_b64url,
                "type": "public-key",
                "response": {
                    "authenticatorData": assertion.authenticator_data_b64url,
                    "clientDataJSON": assertion.client_data_json_b64url,
                    "clientExtensionResults": {},
                    "signature": assertion.signature_b64url,
                    "userHandle": assertion.user_handle_b64url
                }
            },
            "version": PROTOCOL_VERSION,
            "success": "true"
        }))
    }

    async fn verify_payload_keys(&self, payload: &Value) -> Result<String, (u32, String)> {
        let Some(keys) = payload.get("keys").and_then(Value::as_array) else {
            return Err((
                ERR_ASSOCIATION_FAILED,
                "Missing keys array in request".to_owned(),
            ));
        };
        let associations = self
            .vault
            .list_associations()
            .await
            .map_err(|e| (ERR_DATABASE_NOT_OPENED, e.to_string()))?;

        keys.iter()
            .find_map(|item| {
                let id = item.get("id").and_then(Value::as_str)?;
                let key = item.get("key").and_then(Value::as_str)?;
                verify_association(&associations, id, key).then(|| id.to_owned())
            })
            .ok_or_else(|| {
                (
                    ERR_ASSOCIATION_FAILED,
                    "No valid browser association in keys".to_owned(),
                )
            })
    }
}

pub(crate) fn error_response(action: &str, code: u32, message: &str) -> Value {
    json!({
        "action": action,
        "error": message,
        "errorCode": code.to_string(),
        "version": PROTOCOL_VERSION
    })
}

fn decode_b64url_any(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let normalized = trimmed.replace('+', "-").replace('/', "_");
    let no_pad = normalized.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(no_pad)
        .map_err(|e| format!("base64url decode error: {e}"))
}

fn extract_match_host(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        return parsed.host_str().map(str::to_ascii_lowercase);
    }
    Url::parse(&format!("https://{trimmed}"))
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
}

fn strip_www(host: &str) -> &str {
    host.strip_prefix("www.")
        .filter(|rest| rest.contains('.'))
        .unwrap_or(host)
}

fn urls_match(entry_url: &str, target_url: &str, target_host: Option<&str>) -> bool {
    if entry_url.trim().is_empty() {
        return false;
    }
    if entry_url.eq_ignore_ascii_case(target_url.trim()) {
        return true;
    }
    let Some(t_host) = target_host else {
        return false;
    };
    let Some(e_host) = extract_match_host(entry_url) else {
        return false;
    };
    let e_norm = strip_www(&e_host);
    let t_norm = strip_www(t_host);
    e_norm == t_norm
        || e_norm.ends_with(&format!(".{t_norm}"))
        || t_norm.ends_with(&format!(".{e_norm}"))
}

fn is_additional_url_key(key: &str) -> bool {
    key == "KP2A_URL" || key.starts_with("KP2A_URL_")
}

fn entry_matches_url(entry: &Entry, target_url: &str, target_host: Option<&str>) -> bool {
    if urls_match(entry.url().unwrap_or_default(), target_url, target_host) {
        return true;
    }
    entry.strings.iter().any(|field| {
        is_additional_url_key(&field.key)
            && !field.value.is_protected()
            && urls_match(field.value.expose(), target_url, target_host)
    })
}

fn collect_destinations(
    group: &Group,
    bin: Uuid,
    rp: &str,
    parent: &str,
    rows: &mut Vec<(bool, PasskeyDestination)>,
) {
    if group.uuid == bin {
        return;
    }
    let path = if parent.is_empty() {
        group.name.clone()
    } else {
        format!("{parent} / {}", group.name)
    };
    for entry in group.entries.iter().filter(|e| !e.has_passkey()) {
        let label = |key| {
            entry
                .get_field(key)
                .filter(|v| !v.is_protected())
                .map(EntryValue::expose)
                .filter(|s| !s.is_empty())
        };
        let account = label(FIELD_USERNAME).unwrap_or("No username");
        rows.push((
            entry_matches_url(entry, rp, Some(rp)),
            PasskeyDestination {
                entry_uuid: entry.uuid,
                title: label(FIELD_TITLE).unwrap_or("Untitled").to_owned(),
                detail: format!("{account} · {path} · {:.8}", entry.uuid.to_string()),
            },
        ));
    }
    for child in &group.groups {
        collect_destinations(child, bin, rp, &path, rows);
    }
}

fn collect_matching_logins(
    group: &Group,
    recycle_uuid: Option<Uuid>,
    target_url: &str,
    target_host: Option<&str>,
    out: &mut Vec<BrowserLoginEntry>,
) {
    if Some(group.uuid) == recycle_uuid {
        return;
    }
    for entry in &group.entries {
        if entry_matches_url(entry, target_url, target_host) {
            out.push(BrowserLoginEntry {
                uuid: entry.uuid.simple().to_string(),
                name: entry.title().unwrap_or_default().to_owned(),
                login: entry.username().unwrap_or_default().to_owned(),
                password: entry.password().unwrap_or_default().to_owned(),
                group: group.name.clone(),
                string_fields: Vec::new(),
            });
        }
    }
    for child in &group.groups {
        collect_matching_logins(child, recycle_uuid, target_url, target_host, out);
    }
}

fn passkey_error_response(action: &str, code: u32) -> Value {
    json!({
        "action": action,
        "response": {
            "errorCode": code
        },
        "version": PROTOCOL_VERSION,
        "success": "true"
    })
}

fn parse_credential_id_list(raw: Option<&Value>) -> Result<Vec<Vec<u8>>, u32> {
    match raw {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(credentials) => credentials
            .as_array()
            .ok_or(PASSKEYS_UNKNOWN_ERROR)?
            .iter()
            .map(|item| {
                let id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or(PASSKEYS_UNKNOWN_ERROR)?;
                decode_b64url_any(id).map_err(|_| PASSKEYS_UNKNOWN_ERROR)
            })
            .collect(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UserVerificationMode {
    Required,
    Preferred,
    Discouraged,
}

fn passkey_context<'a>(
    payload: &'a Value,
    rp_field: &str,
    uv_field: &str,
) -> Result<(&'a Value, String, String, UserVerificationMode), u32> {
    let origin = payload
        .get("origin")
        .and_then(Value::as_str)
        .ok_or(PASSKEYS_INVALID_URL_PROVIDED)?;
    let options = payload
        .get("publicKey")
        .filter(|value| value.is_object())
        .ok_or(PASSKEYS_EMPTY_PUBLIC_KEY)?;
    let uv_mode = match options.pointer(uv_field) {
        None | Some(Value::Null) => UserVerificationMode::Preferred,
        Some(Value::String(uv)) if uv.is_empty() || uv == "preferred" => {
            UserVerificationMode::Preferred
        }
        Some(Value::String(uv)) if uv == "required" => UserVerificationMode::Required,
        Some(Value::String(uv)) if uv == "discouraged" => UserVerificationMode::Discouraged,
        Some(_) => return Err(PASSKEYS_INVALID_USER_VERIFICATION),
    };
    if payload.get("crossOrigin").and_then(Value::as_bool) == Some(true) {
        return Err(PASSKEYS_ORIGIN_NOT_ALLOWED);
    }
    let parsed_origin = Url::parse(origin).map_err(|_| PASSKEYS_INVALID_URL_PROVIDED)?;
    let rp_id = match options.pointer(rp_field) {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim()),
        None | Some(Value::Null | Value::String(_)) => parsed_origin.host_str(),
        Some(_) => None,
    }
    .ok_or(PASSKEYS_DOMAIN_RPID_MISMATCH)?;
    let rp_id =
        mykeepass_passkey::validate_rp_id_for_origin(origin, rp_id).map_err(|err| match err {
            mykeepass_passkey::PasskeyError::InvalidOrigin(_) => PASSKEYS_INVALID_URL_PROVIDED,
            _ => PASSKEYS_DOMAIN_RPID_MISMATCH,
        })?;
    Ok((
        options,
        parsed_origin.origin().ascii_serialization(),
        rp_id,
        uv_mode,
    ))
}

fn collect_matching_passkeys(
    group: &Group,
    recycle_uuid: Option<Uuid>,
    rp_id: &str,
    allow_ids: &[Vec<u8>],
    out: &mut Vec<(Uuid, String, PasskeyRecord)>,
) {
    if Some(group.uuid) == recycle_uuid {
        return;
    }
    for entry in &group.entries {
        if !entry.has_passkey() {
            continue;
        }
        match PasskeyRecord::from_attributes(|k| entry.get_field(k).map(EntryValue::expose)) {
            Ok(record) if matches_passkey(&record, rp_id, allow_ids) => {
                out.push((
                    entry.uuid,
                    entry.title().unwrap_or(&record.relying_party).to_owned(),
                    record,
                ));
            }
            Ok(_) => {}
            Err(err) => {
                warn!(
                    entry_uuid = %entry.uuid,
                    error = %err,
                    "collect_matching_passkeys: failed to parse passkey attributes"
                );
            }
        }
    }
    for child in &group.groups {
        collect_matching_passkeys(child, recycle_uuid, rp_id, allow_ids, out);
    }
}

fn build_group_nodes(group: &Group, recycle_uuid: Option<Uuid>) -> Vec<BrowserGroupNode> {
    group
        .groups
        .iter()
        .filter(|g| Some(g.uuid) != recycle_uuid)
        .map(|g| BrowserGroupNode {
            name: g.name.clone(),
            uuid: g.uuid.simple().to_string(),
            children: build_group_nodes(g, recycle_uuid),
        })
        .collect()
}

fn find_group_by_name(group: &Group, recycle_uuid: Option<Uuid>, name: &str) -> Option<Uuid> {
    if Some(group.uuid) == recycle_uuid {
        return None;
    }
    if group.name.eq_ignore_ascii_case(name) {
        return Some(group.uuid);
    }
    for child in &group.groups {
        if let Some(found) = find_group_by_name(child, recycle_uuid, name) {
            return Some(found);
        }
    }
    None
}
