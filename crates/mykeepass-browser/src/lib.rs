//! `keepassxc-browser` `NaCl` `crypto_box` protocol server, local IPC bridge, and
//! Native Messaging manifest installer.
//!
//! Part of the Desktop Shell tier.

pub mod approval;
pub mod associations;
pub mod crypto;
pub mod ipc;
pub mod manifest;
pub mod protocol;

use mykeepass_core::APP_ID;
use mykeepass_passkey::KPEX_PASSKEY_PREFIX;
use thiserror::Error;

pub use crate::approval::{
    ApprovalDecision, ApprovalGate, ApprovalRequest, AutoApproveGate, AutoDenyGate,
    ChannelApprovalGate, LoginApprovalSummary, PasskeyCandidate, PendingApprovalEnvelope,
    display_site_for_url,
};
pub use crate::associations::{
    BrowserAssociation, compute_database_hash, load_associations, remove_association,
    upsert_association, verify_association,
};
pub use crate::crypto::{BrowserClientCrypto, BrowserSession, increment_nonce};
pub use crate::ipc::{
    BrowserIpcServer, MAX_FRAME_BYTES, default_socket_path, read_ipc_frame, write_ipc_frame,
};
pub use crate::manifest::{
    BrowserKind, BrowserManifestStatus, ManifestInstaller, ManifestState, build_manifest_json,
};
pub use crate::protocol::{
    BrowserGroupNode, BrowserLoginEntry, BrowserProtocolHandler, BrowserVaultPort,
    PROTOCOL_VERSION, SetLoginRequest, VaultWorkerBrowserPort,
};

/// Native messaging host identifier expected by the `keepassxc-browser` extension.
pub const NATIVE_MESSAGING_HOST_NAME: &str = "org.keepassxc.keepassxc_browser";

/// Root group `CustomData` key storing browser pairing associations.
pub const BROWSER_SETTINGS_CUSTOM_DATA_KEY: &str = "KeePassXC-Browser Settings";

/// Errors produced by the browser integration IPC server, `NaCl` protocol handler, or manifest installer.
#[derive(Debug, Error)]
pub enum BrowserError {
    /// No unlocked vault is currently available to serve a browser request.
    #[error("vault is locked")]
    VaultLocked,
    /// `change-public-keys` has not been completed for this connection.
    #[error("browser session key exchange not established")]
    SessionNotEstablished,
    /// Cryptographic encryption, decryption, or key decoding error.
    #[error("browser crypto error: {0}")]
    Crypto(String),
    /// Protocol framing or JSON serialization error.
    #[error("browser protocol error: {0}")]
    Protocol(String),
    /// Local IPC transport error.
    #[error("browser IPC error: {0}")]
    Ipc(String),
    /// Native Messaging manifest installation/restoration error.
    #[error("native messaging manifest error: {0}")]
    Manifest(String),
}

/// Returns static metadata identifying this browser protocol host.
#[must_use]
pub const fn host_identity() -> (&'static str, &'static str, &'static str) {
    (APP_ID, NATIVE_MESSAGING_HOST_NAME, KPEX_PASSKEY_PREFIX)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use interprocess::local_socket::GenericFilePath;
    use interprocess::local_socket::ToFsName as _;
    use interprocess::local_socket::tokio::prelude::*;
    use mykeepass_core::{MasterCredentials, VaultService, VaultWorker};
    use mykeepass_kdbx::{
        DatabaseConfig, Entry, FIELD_PASSWORD, FIELD_TITLE, FIELD_URL, FIELD_USERNAME,
    };
    use mykeepass_passkey::{COSE_ALG_ES256, PasskeyRecord, verify_assertion};
    use rand::RngCore as _;
    use secrecy::SecretString;
    use serde_json::{Value, json};

    use super::*;

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let dir = std::env::temp_dir().join(format!(
            "mkp-{prefix}-{:02x}{:02x}{:02x}{:02x}",
            suffix[0], suffix[1], suffix[2], suffix[3]
        ));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn make_unlocked_worker(dir: &std::path::Path) -> Arc<VaultWorker> {
        let mut svc = VaultService::new();
        let creds = MasterCredentials::from_password("browser-test-pass");
        svc.create_with_config(
            "Browser Test Vault",
            DatabaseConfig::fast_test_v4_1(),
            creds,
        );
        let root_uuid = svc.database().map_or_default(|d| d.root.uuid);
        let mut entry = Entry::new();
        entry.set_plain_field(FIELD_TITLE, "Example Login");
        entry.set_plain_field(FIELD_USERNAME, "alice@example.com");
        entry.set_protected_field(FIELD_PASSWORD, SecretString::from("s3cr3t-pw"));
        entry.set_plain_field(FIELD_URL, "https://example.com/login");
        let _ = svc.add_entry(root_uuid, entry);
        let _ = svc.save_as(dir.join("vault.kdbx"));
        Arc::new(VaultWorker::new(Arc::new(tokio::sync::Mutex::new(svc))))
    }

    async fn send_encrypted(
        handler: &BrowserProtocolHandler,
        session: &mut BrowserSession,
        client: &BrowserClientCrypto,
        action: &str,
        payload: &Value,
    ) -> Result<Value, BrowserError> {
        let nonce = BrowserClientCrypto::random_nonce();
        let pt =
            serde_json::to_string(payload).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        let ct = client.encrypt(&pt, &nonce)?;
        let req = json!({
            "action": action,
            "message": ct,
            "nonce": STANDARD.encode(nonce),
            "clientID": "test-client-01"
        });
        let raw_req =
            serde_json::to_string(&req).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        let resp = handler.handle_frame(session, &raw_req).await;
        if let Some(err) = resp.get("error").and_then(Value::as_str) {
            return Err(BrowserError::Protocol(err.to_owned()));
        }
        let resp_msg = resp
            .get("message")
            .and_then(Value::as_str)
            .ok_or_else(|| BrowserError::Protocol("missing encrypted message".into()))?;
        let resp_nonce = resp
            .get("nonce")
            .and_then(Value::as_str)
            .ok_or_else(|| BrowserError::Protocol("missing response nonce".into()))?;
        let decrypted = client.decrypt(resp_msg, resp_nonce)?;
        let parsed: Value =
            serde_json::from_str(&decrypted).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        let expected_nonce = STANDARD.encode(increment_nonce(&nonce));
        if resp_nonce != expected_nonce
            || parsed.get("nonce").and_then(Value::as_str) != Some(expected_nonce.as_str())
        {
            return Err(BrowserError::Protocol(
                "response nonce mismatch in envelope or decrypted payload".into(),
            ));
        }
        Ok(parsed)
    }

    #[test]
    fn host_name_matches_keepassxc_browser() {
        let (app_id, host_name, passkey_prefix) = host_identity();
        assert_eq!(app_id, "dev.fanchao.MyKeePass");
        assert_eq!(host_name, "org.keepassxc.keepassxc_browser");
        assert_eq!(passkey_prefix, "KPEX_PASSKEY_");
    }

    #[test]
    fn browser_session_rejects_weak_keys_and_reused_nonce_pairs() {
        let mut session = BrowserSession::new();
        assert!(
            session
                .establish_client(&STANDARD.encode([0u8; 32]), "test".into())
                .is_err()
        );
        let nonce = [0x42; 24];
        assert_eq!(session.reserve_nonces(nonce), Some(increment_nonce(&nonce)));
        assert!(session.reserve_nonces(nonce).is_none());
        assert!(session.reserve_nonces(increment_nonce(&nonce)).is_none());
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn full_nacl_handshake_logins_groups_passkeys_and_lock() -> Result<(), BrowserError> {
        let dir = temp_test_dir("proto");
        let worker = make_unlocked_worker(&dir);
        let vault_port: Arc<dyn BrowserVaultPort> =
            Arc::new(VaultWorkerBrowserPort::new(Arc::clone(&worker)));
        let handler = BrowserProtocolHandler::new(vault_port, Arc::new(AutoApproveGate));
        let mut session = BrowserSession::new();
        let mut client = BrowserClientCrypto::new();

        // 1. change-public-keys
        let init_nonce = BrowserClientCrypto::random_nonce();
        let handshake_req = json!({
            "action": "change-public-keys",
            "publicKey": client.public_key_b64(),
            "nonce": STANDARD.encode(init_nonce),
            "clientID": "test-client-01"
        });
        let handshake_resp = handler
            .handle_frame(&mut session, &handshake_req.to_string())
            .await;
        assert_eq!(handshake_resp["success"], "true");
        let server_pk = handshake_resp["publicKey"]
            .as_str()
            .ok_or_else(|| BrowserError::Protocol("missing server pk".into()))?;
        client.set_server_public_key(server_pk)?;

        // 2. get-databasehash
        let hash_resp = send_encrypted(
            &handler,
            &mut session,
            &client,
            "get-databasehash",
            &json!({"action": "get-databasehash"}),
        )
        .await?;
        assert_eq!(hash_resp["success"], "true");
        let db_hash = hash_resp["hash"].as_str().unwrap_or_default().to_owned();
        assert_eq!(db_hash.len(), 64);

        // 3. associate
        let id_key = STANDARD.encode([0x42u8; 32]);
        let assoc_resp = send_encrypted(
            &handler,
            &mut session,
            &client,
            "associate",
            &json!({
                "action": "associate",
                "key": client.public_key_b64(),
                "idKey": id_key
            }),
        )
        .await?;
        assert_eq!(assoc_resp["success"], "true");
        assert_eq!(assoc_resp["version"], PROTOCOL_VERSION);
        let assoc_id = assoc_resp["id"].as_str().unwrap_or_default().to_owned();
        assert_ne!(assoc_id, "");

        // 3b. Session is already associated immediately after `associate` (before `test-associate`)
        let groups_after_assoc = send_encrypted(
            &handler,
            &mut session,
            &client,
            "get-database-groups",
            &json!({"action": "get-database-groups"}),
        )
        .await?;
        assert_eq!(groups_after_assoc["success"], "true");

        // 4. test-associate
        let test_assoc = send_encrypted(
            &handler,
            &mut session,
            &client,
            "test-associate",
            &json!({
                "action": "test-associate",
                "id": assoc_id,
                "key": id_key
            }),
        )
        .await?;
        assert_eq!(test_assoc["success"], "true");

        // 5. get-logins
        let logins = send_encrypted(
            &handler,
            &mut session,
            &client,
            "get-logins",
            &json!({
                "action": "get-logins",
                "url": "https://sub.example.com/auth",
                "keys": [{"id": assoc_id, "key": id_key}]
            }),
        )
        .await?;
        assert_eq!(logins["count"], 1);
        assert_eq!(logins["entries"][0]["login"], "alice@example.com");
        assert_eq!(logins["entries"][0]["password"], "s3cr3t-pw");

        // 6. set-login + verify it can be queried back
        let saved = send_encrypted(
            &handler,
            &mut session,
            &client,
            "set-login",
            &json!({
                "action": "set-login",
                "url": "https://newsite.org/login",
                "login": "bob",
                "password": "bob-password-123"
            }),
        )
        .await?;
        assert_eq!(saved["success"], "true");

        let new_logins = send_encrypted(
            &handler,
            &mut session,
            &client,
            "get-logins",
            &json!({
                "action": "get-logins",
                "url": "https://newsite.org",
                "keys": [{"id": assoc_id, "key": id_key}]
            }),
        )
        .await?;
        assert_eq!(new_logins["count"], 1);
        assert_eq!(new_logins["entries"][0]["login"], "bob");

        // 7. generate-password
        let gen_pw = send_encrypted(
            &handler,
            &mut session,
            &client,
            "generate-password",
            &json!({"action": "generate-password"}),
        )
        .await?;
        assert_eq!(gen_pw["success"], "true");
        assert_ne!(
            gen_pw["entries"][0]["password"]
                .as_str()
                .unwrap_or_default(),
            ""
        );

        // 8. create-new-group & get-database-groups
        let grp = send_encrypted(
            &handler,
            &mut session,
            &client,
            "create-new-group",
            &json!({"action": "create-new-group", "groupName": "Browser Imports"}),
        )
        .await?;
        assert_eq!(grp["name"], "Browser Imports");
        let groups = send_encrypted(
            &handler,
            &mut session,
            &client,
            "get-database-groups",
            &json!({"action": "get-database-groups"}),
        )
        .await?;
        assert_eq!(groups["success"], "true");

        // 9. passkeys-register & passkeys-get
        let reg = send_encrypted(
            &handler,
            &mut session,
            &client,
            "passkeys-register",
            &json!({
                "action": "passkeys-register",
                "keys": [{"id": assoc_id, "key": id_key}],
                "origin": "https://github.com",
                "publicKey": {
                    "rp": {"id": "github.com", "name": "GitHub"},
                    "user": {
                        "id": URL_SAFE_NO_PAD.encode(b"octocat-handle"),
                        "name": "octocat",
                        "displayName": "Octocat"
                    },
                    "challenge": URL_SAFE_NO_PAD.encode(b"reg-challenge-1"),
                    "pubKeyCredParams": [{"type": "public-key", "alg": COSE_ALG_ES256}]
                }
            }),
        )
        .await?;
        assert_eq!(reg["success"], "true");
        let cred_id = reg["response"]["id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert_ne!(cred_id, "");

        let assert_resp = send_encrypted(
            &handler,
            &mut session,
            &client,
            "passkeys-get",
            &json!({
                "action": "passkeys-get",
                "keys": [{"id": assoc_id, "key": id_key}],
                "origin": "https://github.com",
                "publicKey": {
                    "rpId": "github.com",
                    "challenge": URL_SAFE_NO_PAD.encode(b"assert-challenge-2"),
                    "allowCredentials": [{"type": "public-key", "id": cred_id}]
                }
            }),
        )
        .await?;
        assert_eq!(assert_resp["success"], "true");
        let auth_data = URL_SAFE_NO_PAD
            .decode(
                assert_resp["response"]["response"]["authenticatorData"]
                    .as_str()
                    .ok_or_else(|| BrowserError::Protocol("missing authenticator data".into()))?,
            )
            .map_err(|error| BrowserError::Protocol(error.to_string()))?;
        assert_eq!(auth_data.get(32).map(|flags| flags & 0x05), Some(0x01));

        // Verify the WebAuthn signature cryptographically against the stored entry!
        let stored_passkeys = worker
            .run(|svc| {
                let db = svc.database()?;
                let mut found = Vec::new();
                for entry in &db.root.entries {
                    if entry.has_passkey()
                        && let Ok(rec) = PasskeyRecord::from_attributes(|k| {
                            entry.get_field(k).map(mykeepass_kdbx::EntryValue::expose)
                        })
                    {
                        found.push(rec);
                    }
                }
                Ok(found)
            })
            .await
            .map_err(|e| BrowserError::Protocol(e.to_string()))?;
        assert_eq!(stored_passkeys.len(), 1);
        let parsed_assertion = mykeepass_passkey::AssertionResponse {
            credential_id_b64url: assert_resp["response"]["id"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            client_data_json_b64url: assert_resp["response"]["response"]["clientDataJSON"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            authenticator_data_b64url: assert_resp["response"]["response"]["authenticatorData"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            signature_b64url: assert_resp["response"]["response"]["signature"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            user_handle_b64url: assert_resp["response"]["response"]["userHandle"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        };
        verify_assertion(&stored_passkeys[0], &parsed_assertion)
            .map_err(|e| BrowserError::Protocol(e.to_string()))?;

        // 10. lock-database -> subsequent calls must fail with locked error
        let lock_resp = send_encrypted(
            &handler,
            &mut session,
            &client,
            "lock-database",
            &json!({"action": "lock-database"}),
        )
        .await?;
        assert_eq!(lock_resp["success"], "true");
        let after_lock = send_encrypted(
            &handler,
            &mut session,
            &client,
            "get-databasehash",
            &json!({"action": "get-databasehash"}),
        )
        .await;
        assert!(after_lock.is_err());

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn passkeys_register_honors_selected_group_name() -> Result<(), BrowserError> {
        let dir = temp_test_dir("pk-group");
        let worker = make_unlocked_worker(&dir);
        let vault_port: Arc<dyn BrowserVaultPort> =
            Arc::new(VaultWorkerBrowserPort::new(Arc::clone(&worker)));
        let handler = BrowserProtocolHandler::new(vault_port, Arc::new(AutoApproveGate));
        let mut session = BrowserSession::new();
        let mut client = BrowserClientCrypto::new();

        // Handshake & associate
        let handshake_req = json!({
            "action": "change-public-keys",
            "publicKey": client.public_key_b64(),
            "nonce": STANDARD.encode(BrowserClientCrypto::random_nonce()),
            "clientID": "pk-group-client"
        });
        let handshake_resp = handler
            .handle_frame(&mut session, &handshake_req.to_string())
            .await;
        let server_pk = handshake_resp["publicKey"]
            .as_str()
            .ok_or_else(|| BrowserError::Protocol("missing server pk".into()))?;
        client.set_server_public_key(server_pk)?;

        let id_key = STANDARD.encode([0x55u8; 32]);
        let assoc_resp = send_encrypted(
            &handler,
            &mut session,
            &client,
            "associate",
            &json!({
                "action": "associate",
                "key": client.public_key_b64(),
                "idKey": id_key
            }),
        )
        .await?;
        let assoc_id = assoc_resp["id"].as_str().unwrap_or_default().to_owned();

        // Create an existing "Passkeys" group
        let created = send_encrypted(
            &handler,
            &mut session,
            &client,
            "create-new-group",
            &json!({"action": "create-new-group", "groupName": "Passkeys"}),
        )
        .await?;
        assert_eq!(created["success"], "true");

        // Register a passkey targeting the existing "Passkeys" group
        let reg_existing = send_encrypted(
            &handler,
            &mut session,
            &client,
            "passkeys-register",
            &json!({
                "action": "passkeys-register",
                "keys": [{"id": assoc_id, "key": id_key}],
                "origin": "https://example.com",
                "groupName": "Passkeys",
                "publicKey": {
                    "rp": {"id": "example.com", "name": "Example"},
                    "user": {
                        "id": URL_SAFE_NO_PAD.encode(b"alice-id"),
                        "name": "alice",
                        "displayName": "Alice"
                    },
                    "challenge": URL_SAFE_NO_PAD.encode(b"challenge-existing"),
                    "pubKeyCredParams": [{"type": "public-key", "alg": COSE_ALG_ES256}]
                }
            }),
        )
        .await?;
        assert_eq!(reg_existing["success"], "true");

        // Register a passkey targeting a group that does not exist yet
        let reg_new = send_encrypted(
            &handler,
            &mut session,
            &client,
            "passkeys-register",
            &json!({
                "action": "passkeys-register",
                "keys": [{"id": assoc_id, "key": id_key}],
                "origin": "https://work.example.org",
                "groupName": "Work Passkeys",
                "publicKey": {
                    "rp": {"id": "work.example.org", "name": "Work"},
                    "user": {
                        "id": URL_SAFE_NO_PAD.encode(b"bob-id"),
                        "name": "bob",
                        "displayName": "Bob"
                    },
                    "challenge": URL_SAFE_NO_PAD.encode(b"challenge-new"),
                    "pubKeyCredParams": [{"type": "public-key", "alg": COSE_ALG_ES256}]
                }
            }),
        )
        .await?;
        assert_eq!(reg_new["success"], "true");

        let (root_passkeys, passkeys_group_users, work_group_users) = worker
            .run(|svc| {
                let db = svc.database()?;
                let root_pk = db.root.entries.iter().filter(|e| e.has_passkey()).count();
                let in_group = |name: &str| -> Vec<String> {
                    db.root
                        .groups
                        .iter()
                        .find(|g| g.name == name)
                        .map_or_default(|g| {
                            g.entries
                                .iter()
                                .filter(|e| e.has_passkey())
                                .filter_map(|e| e.username().map(str::to_owned))
                                .collect()
                        })
                };
                Ok((root_pk, in_group("Passkeys"), in_group("Work Passkeys")))
            })
            .await
            .map_err(|e| BrowserError::Protocol(e.to_string()))?;

        assert_eq!(root_passkeys, 0);
        assert_eq!(passkeys_group_users, vec!["alice"]);
        assert_eq!(work_group_users, vec!["bob"]);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn ipc_server_round_trip_on_isolated_socket() -> Result<(), BrowserError> {
        let dir = temp_test_dir("ipc");
        #[cfg(unix)]
        let socket_path = dir.join("ipc").join("b.sock");
        #[cfg(windows)]
        let socket_path =
            PathBuf::from(format!(r"\\.\pipe\mykeepass-test-{}", uuid::Uuid::new_v4()));
        let worker = make_unlocked_worker(&dir);
        let vault_port = Arc::new(VaultWorkerBrowserPort::new(worker));
        let handler = Arc::new(BrowserProtocolHandler::new(
            vault_port,
            Arc::new(AutoApproveGate),
        ));

        let server = BrowserIpcServer::bind(socket_path.clone(), Arc::clone(&handler))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let parent = socket_path
                .parent()
                .ok_or_else(|| BrowserError::Ipc("test socket has no parent".into()))?;
            let directory = parent
                .symlink_metadata()
                .map_err(|error| BrowserError::Ipc(error.to_string()))?;
            let socket = socket_path
                .symlink_metadata()
                .map_err(|error| BrowserError::Ipc(error.to_string()))?;
            assert_eq!(directory.mode() & 0o777, 0o700);
            assert_eq!(socket.mode() & 0o777, 0o600);
            assert_eq!(directory.uid(), rustix::process::geteuid().as_raw());
            assert_eq!(socket.uid(), directory.uid());
        }
        assert!(BrowserIpcServer::bind(socket_path.clone(), Arc::clone(&handler)).is_err());

        let name = socket_path
            .as_os_str()
            .to_fs_name::<GenericFilePath>()
            .map_err(|e| BrowserError::Ipc(e.to_string()))?;
        let stream = interprocess::local_socket::tokio::Stream::connect(name)
            .await
            .map_err(|e| BrowserError::Ipc(e.to_string()))?;
        let mut reader = &stream;
        let mut writer = &stream;

        let client = BrowserClientCrypto::new();
        let req = json!({
            "action": "change-public-keys",
            "publicKey": client.public_key_b64(),
            "nonce": STANDARD.encode(BrowserClientCrypto::random_nonce()),
            "clientID": "ipc-client"
        });
        write_ipc_frame(&mut writer, &req.to_string()).await?;
        let resp_raw = read_ipc_frame(&mut reader)
            .await?
            .ok_or_else(|| BrowserError::Ipc("unexpected EOF".into()))?;
        let resp: Value =
            serde_json::from_str(&resp_raw).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        assert_eq!(resp["success"], "true");
        assert!(resp["publicKey"].as_str().is_some());

        server.shutdown().await;
        assert!(matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                read_ipc_frame(&mut reader)
            )
            .await,
            Ok(Ok(None) | Err(_))
        ));
        // Shutdown must release the endpoint reservation as well as revoke clients.
        let replacement = BrowserIpcServer::bind(socket_path, handler)?;
        replacement.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn manifest_installer_detects_keepassxc_and_restores_backup() -> Result<(), BrowserError> {
        let dir = temp_test_dir("manifest");
        let home = dir.join("home");
        let config = dir.join("config");
        let proxy_bin = PathBuf::from("/usr/bin/mykeepass-proxy");
        let installer = ManifestInstaller::with_dirs(home, config, proxy_bin);

        // Initially not installed
        let initial = installer.inspect(BrowserKind::Firefox);
        assert_eq!(initial.state, ManifestState::NotInstalled);

        // Seed a fake KeePassXC manifest in the isolated temp dir
        if let Some(parent) = initial.manifest_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let kpxc_manifest = json!({
            "name": NATIVE_MESSAGING_HOST_NAME,
            "path": "/usr/bin/keepassxc-proxy",
            "type": "stdio",
            "allowed_extensions": ["keepassxc-browser@keepassxc.org"]
        });
        let _ = std::fs::write(&initial.manifest_path, kpxc_manifest.to_string());

        // Inspect detects KeePassXC coexistence
        let detected = installer.inspect(BrowserKind::Firefox);
        assert!(matches!(
            detected.state,
            ManifestState::InstalledOther {
                is_keepassxc: true,
                ..
            }
        ));

        // Install backs up KeePassXC and writes MyKeePass
        let after_install = installer.install(BrowserKind::Firefox)?;
        assert_eq!(
            after_install.state,
            ManifestState::InstalledMyKeePass { has_backup: true }
        );
        assert!(installer.backup_path(BrowserKind::Firefox).exists());

        // Uninstall restores the backed-up KeePassXC manifest
        let restored = installer.uninstall_or_restore(BrowserKind::Firefox)?;
        assert!(matches!(
            restored.state,
            ManifestState::InstalledOther {
                is_keepassxc: true,
                ..
            }
        ));
        assert!(!installer.backup_path(BrowserKind::Firefox).exists());

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn protocol_version_matches_latest_keepassxc() {
        assert_eq!(PROTOCOL_VERSION, "2.8.0");
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn failed_test_associate_preserves_session_and_get_logins_authenticates_via_keys()
    -> Result<(), BrowserError> {
        let dir = temp_test_dir("assoc-keys");
        let worker = make_unlocked_worker(&dir);
        // Add a www-prefixed entry to verify subdomain & www matching.
        let _ = worker
            .run(|svc| {
                let root_uuid = svc.database()?.root.uuid;
                let mut entry = Entry::new();
                entry.set_plain_field(FIELD_TITLE, "Acme Portal");
                entry.set_plain_field(FIELD_USERNAME, "bob@acme.test");
                entry.set_protected_field(FIELD_PASSWORD, SecretString::from("acme-pw"));
                entry.set_plain_field(FIELD_URL, "https://www.acme.test");
                let _ = svc.add_entry(root_uuid, entry)?;
                svc.save()
            })
            .await;

        let vault_port: Arc<dyn BrowserVaultPort> =
            Arc::new(VaultWorkerBrowserPort::new(Arc::clone(&worker)));
        let handler = BrowserProtocolHandler::new(vault_port, Arc::new(AutoApproveGate));

        // First session: pair and verify a failed test-associate for another DB doesn't clear session.associated.
        let mut session = BrowserSession::new();
        let mut client = BrowserClientCrypto::new();
        let hs_req = json!({
            "action": "change-public-keys",
            "publicKey": client.public_key_b64(),
            "nonce": STANDARD.encode(BrowserClientCrypto::random_nonce()),
            "clientID": "firefox-multi-db"
        });
        let hs_resp = handler
            .handle_frame(&mut session, &hs_req.to_string())
            .await;
        client.set_server_public_key(hs_resp["publicKey"].as_str().unwrap_or_default())?;

        let id_key = STANDARD.encode([0x55u8; 32]);
        let assoc_resp = send_encrypted(
            &handler,
            &mut session,
            &client,
            "associate",
            &json!({"action": "associate", "key": client.public_key_b64(), "idKey": id_key}),
        )
        .await?;
        let assoc_id = assoc_resp["id"].as_str().unwrap_or_default().to_owned();

        // Testing an unknown/old database association must NOT clear session.associated.
        let stale_err = send_encrypted(
            &handler,
            &mut session,
            &client,
            "test-associate",
            &json!({"action": "test-associate", "id": "OldDB", "key": STANDARD.encode([0x11u8; 32])}),
        )
        .await;
        assert!(stale_err.is_err());

        let groups = send_encrypted(
            &handler,
            &mut session,
            &client,
            "get-database-groups",
            &json!({"action": "get-database-groups"}),
        )
        .await?;
        assert_eq!(groups["success"], "true");

        // Fresh session: send get-logins directly after change-public-keys (no prior test-associate),
        // with the valid key second in `keys`, and query a subdomain of a `www.` entry.
        let mut fresh_session = BrowserSession::new();
        let mut fresh_client = BrowserClientCrypto::new();
        let fresh_handshake_req = json!({
            "action": "change-public-keys",
            "publicKey": fresh_client.public_key_b64(),
            "nonce": STANDARD.encode(BrowserClientCrypto::random_nonce()),
            "clientID": "firefox-direct-logins"
        });
        let fresh_handshake_resp = handler
            .handle_frame(&mut fresh_session, &fresh_handshake_req.to_string())
            .await;
        fresh_client.set_server_public_key(
            fresh_handshake_resp["publicKey"]
                .as_str()
                .unwrap_or_default(),
        )?;

        let logins = send_encrypted(
            &handler,
            &mut fresh_session,
            &fresh_client,
            "get-logins",
            &json!({
                "action": "get-logins",
                "url": "https://login.acme.test/auth",
                "submitUrl": "https://example.com/submit",
                "keys": [
                    {"id": "StaleDB", "key": STANDARD.encode([0x22u8; 32])},
                    {"id": assoc_id, "key": id_key}
                ]
            }),
        )
        .await?;
        assert_eq!(logins["id"].as_str(), Some(assoc_id.as_str()));
        assert_eq!(logins["count"], 2);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn ipc_connection_serves_fast_requests_while_approval_is_pending()
    -> Result<(), BrowserError> {
        let dir = temp_test_dir("ipc-concurrent");
        let socket_path = dir.join("ipc").join("browser.sock");
        let worker = make_unlocked_worker(&dir);
        let id_key = STANDARD.encode([0x66u8; 32]);
        let assoc_id = "Firefox-Concurrent".to_owned();
        let seed_assoc = BrowserAssociation {
            id: assoc_id.clone(),
            key: id_key.clone(),
        };
        let _ = worker
            .run(move |svc| {
                svc.update_root_custom_data(|cd| {
                    upsert_association(cd, &seed_assoc).map_err(|e| {
                        mykeepass_core::VaultError::InvalidGroupOperation(e.to_string())
                    })
                })?;
                svc.save()
            })
            .await;

        let (gate, mut approval_rx) = ChannelApprovalGate::channel(16);
        let vault_port: Arc<dyn BrowserVaultPort> =
            Arc::new(VaultWorkerBrowserPort::new(Arc::clone(&worker)));
        let handler = Arc::new(BrowserProtocolHandler::new(vault_port, Arc::new(gate)));
        let server = BrowserIpcServer::bind(socket_path.clone(), handler)?;

        let name = socket_path
            .as_os_str()
            .to_fs_name::<GenericFilePath>()
            .map_err(|e| BrowserError::Ipc(e.to_string()))?;
        let stream = interprocess::local_socket::tokio::Stream::connect(name)
            .await
            .map_err(|e| BrowserError::Ipc(e.to_string()))?;
        let mut reader = &stream;
        let mut writer = &stream;

        let mut client = BrowserClientCrypto::new();
        let hs_req = json!({
            "action": "change-public-keys",
            "publicKey": client.public_key_b64(),
            "nonce": STANDARD.encode(BrowserClientCrypto::random_nonce()),
            "clientID": "ipc-concurrent-client"
        });
        write_ipc_frame(&mut writer, &hs_req.to_string()).await?;
        let hs_raw = read_ipc_frame(&mut reader)
            .await?
            .ok_or_else(|| BrowserError::Ipc("unexpected EOF".into()))?;
        let hs_resp: Value =
            serde_json::from_str(&hs_raw).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        client.set_server_public_key(hs_resp["publicKey"].as_str().unwrap_or_default())?;

        // 1. Send get-logins which pauses on approval_rx.
        let logins_nonce = BrowserClientCrypto::random_nonce();
        let logins_payload = json!({
            "action": "get-logins",
            "url": "https://example.com/login",
            "keys": [{"id": assoc_id, "key": id_key}]
        });
        let logins_req = json!({
            "action": "get-logins",
            "message": client.encrypt(&logins_payload.to_string(), &logins_nonce)?,
            "nonce": STANDARD.encode(logins_nonce),
            "clientID": "ipc-concurrent-client"
        });
        write_ipc_frame(&mut writer, &logins_req.to_string()).await?;

        let approval_env =
            tokio::time::timeout(std::time::Duration::from_secs(2), approval_rx.recv())
                .await
                .map_err(|_| BrowserError::Ipc("timed out waiting for approval request".into()))?
                .ok_or_else(|| BrowserError::Ipc("approval channel closed".into()))?;

        // 2. While get-logins is STILL awaiting approval, send get-databasehash on the SAME socket.
        let hash_nonce = BrowserClientCrypto::random_nonce();
        let hash_req = json!({
            "action": "get-databasehash",
            "message": client.encrypt(&json!({"action": "get-databasehash"}).to_string(), &hash_nonce)?,
            "nonce": STANDARD.encode(hash_nonce),
            "clientID": "ipc-concurrent-client"
        });
        write_ipc_frame(&mut writer, &hash_req.to_string()).await?;

        let hash_raw = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            read_ipc_frame(&mut reader),
        )
        .await
        .map_err(|_| BrowserError::Ipc("get-databasehash blocked behind pending approval".into()))??
        .ok_or_else(|| BrowserError::Ipc("unexpected EOF".into()))?;
        let hash_resp: Value =
            serde_json::from_str(&hash_raw).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        assert_eq!(hash_resp["action"], "get-databasehash");

        // 3. Approve get-logins and confirm its response arrives.
        let _ = approval_env.respond.send(ApprovalDecision::Approved {
            association_name: None,
        });
        let logins_raw = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            read_ipc_frame(&mut reader),
        )
        .await
        .map_err(|_| BrowserError::Ipc("timed out waiting for get-logins response".into()))??
        .ok_or_else(|| BrowserError::Ipc("unexpected EOF".into()))?;
        let logins_resp: Value =
            serde_json::from_str(&logins_raw).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        assert_eq!(logins_resp["action"], "get-logins");

        // 4. Send another get-logins and disconnect; the pending approval must be cancelled promptly.
        let logins_nonce2 = BrowserClientCrypto::random_nonce();
        let logins_req2 = json!({
            "action": "get-logins",
            "message": client.encrypt(&logins_payload.to_string(), &logins_nonce2)?,
            "nonce": STANDARD.encode(logins_nonce2),
            "clientID": "ipc-concurrent-client"
        });
        write_ipc_frame(&mut writer, &logins_req2.to_string()).await?;
        let approval_env2 =
            tokio::time::timeout(std::time::Duration::from_secs(2), approval_rx.recv())
                .await
                .map_err(|_| BrowserError::Ipc("timed out waiting for second approval".into()))?
                .ok_or_else(|| BrowserError::Ipc("approval channel closed".into()))?;
        drop(stream);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !approval_env2.respond.is_closed() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .map_err(|_| {
            BrowserError::Ipc("pending approval was not cancelled on disconnect".into())
        })?;

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn ipc_preserves_split_frame_across_completion_and_orders_same_action_errors()
    -> Result<(), BrowserError> {
        use tokio::io::AsyncWriteExt as _;

        let dir = temp_test_dir("ipc-split-order");
        let socket_path = dir.join("ipc").join("browser.sock");
        let worker = make_unlocked_worker(&dir);
        let id_key = STANDARD.encode([0x77u8; 32]);
        let assoc_id = "Firefox-Ordering".to_owned();
        let seed_assoc = BrowserAssociation {
            id: assoc_id.clone(),
            key: id_key.clone(),
        };
        let _ = worker
            .run(move |svc| {
                svc.update_root_custom_data(|cd| {
                    upsert_association(cd, &seed_assoc).map_err(|e| {
                        mykeepass_core::VaultError::InvalidGroupOperation(e.to_string())
                    })
                })?;
                svc.save()
            })
            .await;

        let (gate, mut approval_rx) = ChannelApprovalGate::channel(16);
        let vault_port: Arc<dyn BrowserVaultPort> =
            Arc::new(VaultWorkerBrowserPort::new(Arc::clone(&worker)));
        let handler = Arc::new(BrowserProtocolHandler::new(vault_port, Arc::new(gate)));
        let server = BrowserIpcServer::bind(socket_path.clone(), handler)?;

        let name = socket_path
            .as_os_str()
            .to_fs_name::<GenericFilePath>()
            .map_err(|e| BrowserError::Ipc(e.to_string()))?;
        let stream = interprocess::local_socket::tokio::Stream::connect(name)
            .await
            .map_err(|e| BrowserError::Ipc(e.to_string()))?;
        let mut reader = &stream;
        let mut writer = &stream;

        let mut client = BrowserClientCrypto::new();
        let hs_req = json!({
            "action": "change-public-keys",
            "publicKey": client.public_key_b64(),
            "nonce": STANDARD.encode(BrowserClientCrypto::random_nonce()),
            "clientID": "ipc-split-client"
        });
        write_ipc_frame(&mut writer, &hs_req.to_string()).await?;
        let hs_raw = read_ipc_frame(&mut reader)
            .await?
            .ok_or_else(|| BrowserError::Ipc("unexpected EOF".into()))?;
        let hs_resp: Value =
            serde_json::from_str(&hs_raw).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        client.set_server_public_key(hs_resp["publicKey"].as_str().unwrap_or_default())?;

        // 1. Send get-logins #1 where submitUrl adds the match, pausing on approval.
        let l1_nonce = BrowserClientCrypto::random_nonce();
        let l1_payload = json!({
            "action": "get-logins",
            "url": "https://portal.other.test/signin",
            "submitUrl": "https://example.com/login",
            "keys": [{"id": assoc_id, "key": id_key}]
        });
        let l1_req = json!({
            "action": "get-logins",
            "message": client.encrypt(&l1_payload.to_string(), &l1_nonce)?,
            "nonce": STANDARD.encode(l1_nonce),
            "clientID": "ipc-split-client"
        });
        write_ipc_frame(&mut writer, &l1_req.to_string()).await?;

        let approval_env =
            tokio::time::timeout(std::time::Duration::from_secs(2), approval_rx.recv())
                .await
                .map_err(|_| BrowserError::Ipc("timed out waiting for approval".into()))?
                .ok_or_else(|| BrowserError::Ipc("approval channel closed".into()))?;
        assert_eq!(
            approval_env.request,
            ApprovalRequest::GetLogins {
                url: "https://portal.other.test/signin".to_owned(),
                submit_url: Some("https://example.com/login".to_owned()),
                match_count: 1,
                entries: vec![LoginApprovalSummary {
                    title: "Example Login".to_owned(),
                    username: "alice@example.com".to_owned(),
                }],
            }
        );

        // 2. Send get-logins #2 (no matches -> errorCode 15); it must wait behind #1 so
        //    the un-nonced error cannot mis-correlate with #1 in keepassxc-browser.
        let l2_nonce = BrowserClientCrypto::random_nonce();
        let l2_payload = json!({
            "action": "get-logins",
            "url": "https://unmatched.invalid/login",
            "keys": [{"id": assoc_id, "key": id_key}]
        });
        let l2_req = json!({
            "action": "get-logins",
            "message": client.encrypt(&l2_payload.to_string(), &l2_nonce)?,
            "nonce": STANDARD.encode(l2_nonce),
            "clientID": "ipc-split-client"
        });
        write_ipc_frame(&mut writer, &l2_req.to_string()).await?;

        // 3. Write only the first half of a get-databasehash frame, then complete #1 so
        //    an in-flight task finishes while the reader is mid-frame.
        let hash_nonce = BrowserClientCrypto::random_nonce();
        let hash_req = json!({
            "action": "get-databasehash",
            "message": client.encrypt(&json!({"action": "get-databasehash"}).to_string(), &hash_nonce)?,
            "nonce": STANDARD.encode(hash_nonce),
            "clientID": "ipc-split-client"
        })
        .to_string();
        let hash_bytes = hash_req.as_bytes();
        let hash_len = u32::try_from(hash_bytes.len())
            .map_err(|_| BrowserError::Ipc("frame len overflow".into()))?;
        let split_at = hash_bytes.len() / 2;
        writer
            .write_all(&hash_len.to_ne_bytes())
            .await
            .map_err(|e| BrowserError::Ipc(e.to_string()))?;
        writer
            .write_all(&hash_bytes[..split_at])
            .await
            .map_err(|e| BrowserError::Ipc(e.to_string()))?;
        writer
            .flush()
            .await
            .map_err(|e| BrowserError::Ipc(e.to_string()))?;

        // Give the server reader a moment to consume the length prefix + first half.
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;

        // Approve get-logins #1; #1 (success) must arrive before #2 (errorCode 15).
        let _ = approval_env.respond.send(ApprovalDecision::Approved {
            association_name: None,
        });

        let first_raw = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            read_ipc_frame(&mut reader),
        )
        .await
        .map_err(|_| BrowserError::Ipc("timed out waiting for get-logins #1".into()))??
        .ok_or_else(|| BrowserError::Ipc("unexpected EOF".into()))?;
        let first_resp: Value =
            serde_json::from_str(&first_raw).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        assert_eq!(first_resp["action"], "get-logins");
        assert!(first_resp.get("message").is_some());

        let second_raw = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            read_ipc_frame(&mut reader),
        )
        .await
        .map_err(|_| BrowserError::Ipc("timed out waiting for get-logins #2".into()))??
        .ok_or_else(|| BrowserError::Ipc("unexpected EOF".into()))?;
        let second_resp: Value =
            serde_json::from_str(&second_raw).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        assert_eq!(second_resp["action"], "get-logins");
        assert_eq!(second_resp["errorCode"], "15");

        // Now send the remaining bytes of the split get-databasehash frame; it must decode cleanly.
        writer
            .write_all(&hash_bytes[split_at..])
            .await
            .map_err(|e| BrowserError::Ipc(e.to_string()))?;
        writer
            .flush()
            .await
            .map_err(|e| BrowserError::Ipc(e.to_string()))?;

        let third_raw = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            read_ipc_frame(&mut reader),
        )
        .await
        .map_err(|_| BrowserError::Ipc("timed out waiting for split get-databasehash".into()))??
        .ok_or_else(|| BrowserError::Ipc("unexpected EOF".into()))?;
        let third_resp: Value =
            serde_json::from_str(&third_raw).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        assert_eq!(third_resp["action"], "get-databasehash");
        assert!(third_resp.get("message").is_some());

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn ipc_full_per_action_queue_still_serves_other_actions_and_cancels_on_disconnect()
    -> Result<(), BrowserError> {
        let dir = temp_test_dir("ipc-full-queue");
        let socket_path = dir.join("ipc").join("browser.sock");
        let worker = make_unlocked_worker(&dir);
        let id_key = STANDARD.encode([0x88u8; 32]);
        let assoc_id = "Firefox-FullQueue".to_owned();
        let seed_assoc = BrowserAssociation {
            id: assoc_id.clone(),
            key: id_key.clone(),
        };
        let _ = worker
            .run(move |svc| {
                svc.update_root_custom_data(|cd| {
                    upsert_association(cd, &seed_assoc).map_err(|e| {
                        mykeepass_core::VaultError::InvalidGroupOperation(e.to_string())
                    })
                })?;
                svc.save()
            })
            .await;

        let (gate, mut approval_rx) = ChannelApprovalGate::channel(16);
        let vault_port: Arc<dyn BrowserVaultPort> =
            Arc::new(VaultWorkerBrowserPort::new(Arc::clone(&worker)));
        let handler = Arc::new(BrowserProtocolHandler::new(vault_port, Arc::new(gate)));
        let server = BrowserIpcServer::bind(socket_path.clone(), handler)?;

        let name = socket_path
            .as_os_str()
            .to_fs_name::<GenericFilePath>()
            .map_err(|e| BrowserError::Ipc(e.to_string()))?;
        let stream = interprocess::local_socket::tokio::Stream::connect(name)
            .await
            .map_err(|e| BrowserError::Ipc(e.to_string()))?;
        let mut reader = &stream;
        let mut writer = &stream;

        let mut client = BrowserClientCrypto::new();
        let hs_req = json!({
            "action": "change-public-keys",
            "publicKey": client.public_key_b64(),
            "nonce": STANDARD.encode(BrowserClientCrypto::random_nonce()),
            "clientID": "ipc-full-queue-client"
        });
        write_ipc_frame(&mut writer, &hs_req.to_string()).await?;
        let hs_raw = read_ipc_frame(&mut reader)
            .await?
            .ok_or_else(|| BrowserError::Ipc("unexpected EOF".into()))?;
        let hs_resp: Value =
            serde_json::from_str(&hs_raw).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        client.set_server_public_key(hs_resp["publicKey"].as_str().unwrap_or_default())?;

        // Fill all 8 per-action slots for `get-logins`.
        let logins_payload = json!({
            "action": "get-logins",
            "url": "https://example.com/login",
            "keys": [{"id": assoc_id, "key": id_key}]
        });
        for _ in 0..8 {
            let nonce = BrowserClientCrypto::random_nonce();
            let req = json!({
                "action": "get-logins",
                "message": client.encrypt(&logins_payload.to_string(), &nonce)?,
                "nonce": STANDARD.encode(nonce),
                "clientID": "ipc-full-queue-client"
            });
            write_ipc_frame(&mut writer, &req.to_string()).await?;
        }

        // Wait for the first get-logins to reach the approval gate.
        let approval_env =
            tokio::time::timeout(std::time::Duration::from_secs(2), approval_rx.recv())
                .await
                .map_err(|_| BrowserError::Ipc("timed out waiting for approval".into()))?
                .ok_or_else(|| BrowserError::Ipc("approval channel closed".into()))?;

        // Even with all 8 get-logins slots full, a different action still completes immediately.
        let hash_nonce = BrowserClientCrypto::random_nonce();
        let hash_req = json!({
            "action": "get-databasehash",
            "message": client.encrypt(&json!({"action": "get-databasehash"}).to_string(), &hash_nonce)?,
            "nonce": STANDARD.encode(hash_nonce),
            "clientID": "ipc-full-queue-client"
        });
        write_ipc_frame(&mut writer, &hash_req.to_string()).await?;
        let hash_raw = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            read_ipc_frame(&mut reader),
        )
        .await
        .map_err(|_| {
            BrowserError::Ipc("get-databasehash blocked behind full get-logins queue".into())
        })??
        .ok_or_else(|| BrowserError::Ipc("unexpected EOF".into()))?;
        let hash_resp: Value =
            serde_json::from_str(&hash_raw).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        assert_eq!(hash_resp["action"], "get-databasehash");
        assert!(hash_resp.get("message").is_some());

        // Disconnect while the per-action queue is full; the reader must notice EOF
        // immediately and cancel the pending approval.
        drop(stream);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !approval_env.respond.is_closed() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .map_err(|_| {
            BrowserError::Ipc("approval was not cancelled on disconnect with full queue".into())
        })?;

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    struct TestBiometricGate {
        available: bool,
        approve: bool,
    }

    impl mykeepass_core::BiometricGate for TestBiometricGate {
        fn is_available(&self) -> bool {
            self.available
        }

        fn verify(&self, _reason: &str) -> Result<(), mykeepass_core::PlatformError> {
            if !self.available {
                return Err(mykeepass_core::PlatformError::Unavailable(
                    "unavailable".into(),
                ));
            }
            if self.approve {
                Ok(())
            } else {
                Err(mykeepass_core::PlatformError::Cancelled)
            }
        }
    }

    #[test]
    fn display_site_for_url_strips_paths_queries_and_preserves_custom_ports() {
        assert_eq!(
            display_site_for_url(
                "https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fmail.google.com&flowName=GlifWebSignIn#step1"
            ),
            "accounts.google.com"
        );
        assert_eq!(
            display_site_for_url("http://localhost:8080/oauth/authorize?client_id=abc"),
            "localhost:8080"
        );
        assert_eq!(
            display_site_for_url("localhost:8080/oauth/authorize?client_id=abc"),
            "localhost:8080"
        );
        assert_eq!(
            display_site_for_url("https://github.com:443/login?return_to=%2Fsettings"),
            "github.com"
        );
        assert_eq!(
            display_site_for_url("https://user:secret@example.com/private/path"),
            "example.com"
        );
        assert_eq!(display_site_for_url("example.com/login"), "example.com");
        assert_eq!(display_site_for_url("   "), "this site");
        assert_eq!(
            display_site_for_url("file:///Users/alice/secret.html"),
            "this site"
        );
        assert_eq!(
            display_site_for_url("mailto:alice@example.com"),
            "this site"
        );
        assert_eq!(
            display_site_for_url("data:text/html,<script>secret</script>"),
            "this site"
        );
        assert_eq!(
            display_site_for_url("not a valid url /secret/path"),
            "this site"
        );
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn passkeys_flow_supports_required_uv_optional_rpid_credprops_and_encrypted_errors()
    -> Result<(), BrowserError> {
        let dir = temp_test_dir("passkey-uv-errors");
        let worker = make_unlocked_worker(&dir);
        let vault_port: Arc<dyn BrowserVaultPort> =
            Arc::new(VaultWorkerBrowserPort::new(Arc::clone(&worker)));
        let verified_gate: Arc<dyn mykeepass_core::BiometricGate> = Arc::new(TestBiometricGate {
            available: true,
            approve: true,
        });
        let handler =
            BrowserProtocolHandler::new(Arc::clone(&vault_port), Arc::new(AutoApproveGate))
                .with_biometric_gate(verified_gate);

        let mut session = BrowserSession::new();
        let mut client = BrowserClientCrypto::new();
        let hs_req = json!({
            "action": "change-public-keys",
            "publicKey": client.public_key_b64(),
            "nonce": STANDARD.encode(BrowserClientCrypto::random_nonce()),
            "clientID": "passkey-uv-client"
        });
        let hs_resp = handler
            .handle_frame(&mut session, &hs_req.to_string())
            .await;
        client.set_server_public_key(hs_resp["publicKey"].as_str().unwrap_or_default())?;

        let id_key = STANDARD.encode([0x66u8; 32]);
        let assoc_resp = send_encrypted(
            &handler,
            &mut session,
            &client,
            "associate",
            &json!({"action": "associate", "key": client.public_key_b64(), "idKey": id_key}),
        )
        .await?;
        let assoc_id = assoc_resp["id"].as_str().unwrap_or_default().to_owned();

        // 0. Without a biometric gate, userVerification="required" must be rejected with 23
        //    instead of falsely asserting UV.
        let no_uv_handler =
            BrowserProtocolHandler::new(Arc::clone(&vault_port), Arc::new(AutoApproveGate));
        let no_uv_reg = send_encrypted(
            &no_uv_handler,
            &mut session,
            &client,
            "passkeys-register",
            &json!({
                "action": "passkeys-register",
                "keys": [{"id": assoc_id, "key": id_key}],
                "origin": "https://webauthn.io",
                "publicKey": {
                    "rp": {"id": "webauthn.io", "name": "WebAuthn.io"},
                    "user": {
                        "id": URL_SAFE_NO_PAD.encode(b"user-handle-no-uv"),
                        "name": "alice@webauthn.io"
                    },
                    "challenge": URL_SAFE_NO_PAD.encode(b"challenge-no-uv"),
                    "pubKeyCredParams": [{"type": "public-key", "alg": COSE_ALG_ES256}],
                    "authenticatorSelection": { "userVerification": "required" }
                }
            }),
        )
        .await?;
        assert_eq!(no_uv_reg["success"], "true");
        assert_eq!(no_uv_reg["response"]["errorCode"], json!(23));

        // 1. With a verified biometric gate, passkeys-register with userVerification="required",
        //    rp.id=null (fallback to origin host), and extensions.credProps=true succeeds and sets UP+UV.
        let reg = send_encrypted(
            &handler,
            &mut session,
            &client,
            "passkeys-register",
            &json!({
                "action": "passkeys-register",
                "keys": [{"id": assoc_id, "key": id_key}],
                "origin": "https://webauthn.io",
                "publicKey": {
                    "rp": {"id": null, "name": "WebAuthn.io"},
                    "user": {
                        "id": URL_SAFE_NO_PAD.encode(b"user-handle-uv"),
                        "name": "alice@webauthn.io",
                        "displayName": "Alice"
                    },
                    "challenge": URL_SAFE_NO_PAD.encode(b"challenge-uv-123456"),
                    "pubKeyCredParams": [{"type": "public-key", "alg": COSE_ALG_ES256}],
                    "authenticatorSelection": {
                        "residentKey": "required",
                        "userVerification": "required"
                    },
                    "extensions": { "credProps": true }
                }
            }),
        )
        .await?;
        assert_eq!(reg["success"], "true");
        assert_eq!(
            reg["response"]["response"]["clientExtensionResults"]["credProps"]["rk"],
            json!(true)
        );
        let reg_auth_data = URL_SAFE_NO_PAD
            .decode(
                reg["response"]["response"]["authenticatorData"]
                    .as_str()
                    .unwrap_or_default(),
            )
            .map_err(|e| BrowserError::Protocol(e.to_string()))?;
        assert_eq!(reg_auth_data.get(32).map(|f| f & 0x05), Some(0x05));
        let cred_id = reg["response"]["id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert_ne!(cred_id, "");

        // 2a. User denial on passkeys-register with an excluded credential MUST return 22 (canceled),
        //     never disclosing the exclusion match before consent.
        let deny_handler =
            BrowserProtocolHandler::new(Arc::clone(&vault_port), Arc::new(AutoDenyGate));
        let denied_excluded = send_encrypted(
            &deny_handler,
            &mut session,
            &client,
            "passkeys-register",
            &json!({
                "action": "passkeys-register",
                "keys": [{"id": assoc_id, "key": id_key}],
                "origin": "https://webauthn.io",
                "publicKey": {
                    "rp": {"id": "webauthn.io", "name": "WebAuthn.io"},
                    "user": {
                        "id": URL_SAFE_NO_PAD.encode(b"user-handle-uv"),
                        "name": "alice@webauthn.io"
                    },
                    "challenge": URL_SAFE_NO_PAD.encode(b"challenge-uv-excl-deny"),
                    "pubKeyCredParams": [{"type": "public-key", "alg": COSE_ALG_ES256}],
                    "excludeCredentials": [{"type": "public-key", "id": cred_id}]
                }
            }),
        )
        .await?;
        assert_eq!(denied_excluded["success"], "true");
        assert_eq!(denied_excluded["response"]["errorCode"], json!(22));

        // 2b. After approval, passkeys-register with the existing credential in excludeCredentials
        //     returns encrypted passkey errorCode 21 (PASSKEYS_CREDENTIAL_IS_EXCLUDED).
        let excluded = send_encrypted(
            &handler,
            &mut session,
            &client,
            "passkeys-register",
            &json!({
                "action": "passkeys-register",
                "keys": [{"id": assoc_id, "key": id_key}],
                "origin": "https://webauthn.io",
                "publicKey": {
                    "rp": {"id": "webauthn.io", "name": "WebAuthn.io"},
                    "user": {
                        "id": URL_SAFE_NO_PAD.encode(b"user-handle-uv"),
                        "name": "alice@webauthn.io"
                    },
                    "challenge": URL_SAFE_NO_PAD.encode(b"challenge-uv-excl"),
                    "pubKeyCredParams": [{"type": "public-key", "alg": COSE_ALG_ES256}],
                    "excludeCredentials": [{"type": "public-key", "id": cred_id}]
                }
            }),
        )
        .await?;
        assert_eq!(excluded["success"], "true");
        assert_eq!(excluded["response"]["errorCode"], json!(21));

        // 3a. passkeys-get with userVerification="required", rpId="", allowCredentials=null succeeds
        //     when verified and sets UP+UV flags + clientExtensionResults.
        let assertion = send_encrypted(
            &handler,
            &mut session,
            &client,
            "passkeys-get",
            &json!({
                "action": "passkeys-get",
                "keys": [{"id": assoc_id, "key": id_key}],
                "origin": "https://webauthn.io",
                "publicKey": {
                    "rpId": "",
                    "challenge": URL_SAFE_NO_PAD.encode(b"challenge-get-uv"),
                    "userVerification": "required",
                    "allowCredentials": null
                }
            }),
        )
        .await?;
        assert_eq!(assertion["success"], "true");
        assert_eq!(assertion["response"]["id"], cred_id);
        assert_eq!(
            assertion["response"]["response"]["clientExtensionResults"],
            json!({})
        );
        let get_auth_data = URL_SAFE_NO_PAD
            .decode(
                assertion["response"]["response"]["authenticatorData"]
                    .as_str()
                    .unwrap_or_default(),
            )
            .map_err(|e| BrowserError::Protocol(e.to_string()))?;
        assert_eq!(get_auth_data.get(32).map(|f| f & 0x05), Some(0x05));

        // 3b. passkeys-get with userVerification="discouraged" skips biometrics and sets UP only (0x01).
        let discouraged = send_encrypted(
            &handler,
            &mut session,
            &client,
            "passkeys-get",
            &json!({
                "action": "passkeys-get",
                "keys": [{"id": assoc_id, "key": id_key}],
                "origin": "https://webauthn.io",
                "publicKey": {
                    "rpId": "webauthn.io",
                    "challenge": URL_SAFE_NO_PAD.encode(b"challenge-get-discouraged"),
                    "userVerification": "discouraged"
                }
            }),
        )
        .await?;
        assert_eq!(discouraged["success"], "true");
        let disc_auth_data = URL_SAFE_NO_PAD
            .decode(
                discouraged["response"]["response"]["authenticatorData"]
                    .as_str()
                    .unwrap_or_default(),
            )
            .map_err(|e| BrowserError::Protocol(e.to_string()))?;
        assert_eq!(disc_auth_data.get(32).map(|f| f & 0x05), Some(0x01));

        // 4. passkeys-get for a site with no passkeys returns encrypted errorCode 15.
        let missing = send_encrypted(
            &handler,
            &mut session,
            &client,
            "passkeys-get",
            &json!({
                "action": "passkeys-get",
                "keys": [{"id": assoc_id, "key": id_key}],
                "origin": "https://no-passkey.example",
                "publicKey": {
                    "rpId": "no-passkey.example",
                    "challenge": URL_SAFE_NO_PAD.encode(b"challenge-missing"),
                    "userVerification": "required"
                }
            }),
        )
        .await?;
        assert_eq!(missing["success"], "true");
        assert_eq!(missing["response"]["errorCode"], json!(15));

        // 5. User denial on passkeys-get returns encrypted errorCode 22 (PASSKEYS_REQUEST_CANCELED).
        let denied = send_encrypted(
            &deny_handler,
            &mut session,
            &client,
            "passkeys-get",
            &json!({
                "action": "passkeys-get",
                "keys": [{"id": assoc_id, "key": id_key}],
                "origin": "https://webauthn.io",
                "publicKey": {
                    "rpId": "webauthn.io",
                    "challenge": URL_SAFE_NO_PAD.encode(b"challenge-denied"),
                    "userVerification": "required"
                }
            }),
        )
        .await?;
        assert_eq!(denied["success"], "true");
        assert_eq!(denied["response"]["errorCode"], json!(22));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn get_logins_matches_additional_kp2a_url_attributes() -> Result<(), BrowserError> {
        let dir = temp_test_dir("kp2a-url");
        let worker = make_unlocked_worker(&dir);
        let _ = worker
            .run(|svc| {
                let root_uuid = svc.database()?.root.uuid;
                let mut entry = Entry::new();
                entry.set_plain_field(FIELD_TITLE, "Cloudwalker SSO");
                entry.set_plain_field(FIELD_USERNAME, "sso-user@cloudwalker.test");
                entry.set_protected_field(FIELD_PASSWORD, SecretString::from("sso-pass-123"));
                entry.set_plain_field(FIELD_URL, "https://primary.cloudwalker.test/login");
                entry.set_plain_field("KP2A_URL_1", "https://billing.alt-portal.test/signin");
                entry.set_plain_field("KP2A_URL", "https://console.extra-domain.test");
                entry.set_protected_field(
                    "KP2A_URL_2",
                    SecretString::from("https://protected-secret.test"),
                );
                entry.set_plain_field("NotesURL", "https://unrelated-custom-field.test");
                let _ = svc.add_entry(root_uuid, entry)?;
                svc.save()
            })
            .await;

        let vault_port = Arc::new(VaultWorkerBrowserPort::new(Arc::clone(&worker)));
        let handler = BrowserProtocolHandler::new(vault_port, Arc::new(AutoApproveGate));
        let mut session = BrowserSession::new();
        let mut client = BrowserClientCrypto::new();

        // Key exchange + associate
        let cp_req = json!({
            "action": "change-public-keys",
            "publicKey": client.public_key_b64(),
            "nonce": STANDARD.encode(BrowserClientCrypto::random_nonce()),
            "clientID": "kp2a-client"
        });
        let cp_resp = handler
            .handle_frame(&mut session, &cp_req.to_string())
            .await;
        let host_pk = cp_resp["publicKey"]
            .as_str()
            .ok_or_else(|| BrowserError::Protocol("missing publicKey".into()))?;
        client.set_server_public_key(host_pk)?;

        let id_key = BrowserClientCrypto::new();
        let assoc_resp = send_encrypted(
            &handler,
            &mut session,
            &client,
            "associate",
            &json!({
                "action": "associate",
                "key": client.public_key_b64(),
                "idKey": id_key.public_key_b64()
            }),
        )
        .await?;
        let assoc_id = assoc_resp["id"]
            .as_str()
            .ok_or_else(|| BrowserError::Protocol("missing assoc id".into()))?
            .to_owned();
        let keys = json!([{"id": assoc_id, "key": id_key.public_key_b64()}]);

        // Matches KP2A_URL_1
        let resp_1 = send_encrypted(
            &handler,
            &mut session,
            &client,
            "get-logins",
            &json!({
                "action": "get-logins",
                "url": "https://billing.alt-portal.test/account",
                "keys": keys
            }),
        )
        .await?;
        assert_eq!(resp_1["count"], 1);
        assert_eq!(resp_1["entries"][0]["login"], "sso-user@cloudwalker.test");

        // Matches KP2A_URL
        let resp_2 = send_encrypted(
            &handler,
            &mut session,
            &client,
            "get-logins",
            &json!({
                "action": "get-logins",
                "url": "https://console.extra-domain.test/dashboard",
                "keys": keys
            }),
        )
        .await?;
        assert_eq!(resp_2["count"], 1);
        assert_eq!(resp_2["entries"][0]["login"], "sso-user@cloudwalker.test");

        // Does NOT match protected KP2A_URL_2
        let resp_protected = send_encrypted(
            &handler,
            &mut session,
            &client,
            "get-logins",
            &json!({
                "action": "get-logins",
                "url": "https://protected-secret.test",
                "keys": keys
            }),
        )
        .await;
        assert!(
            resp_protected.is_err(),
            "protected KP2A_URL_2 must not match get-logins"
        );

        // Does NOT match unrelated custom field name
        let resp_other = send_encrypted(
            &handler,
            &mut session,
            &client,
            "get-logins",
            &json!({
                "action": "get-logins",
                "url": "https://unrelated-custom-field.test",
                "keys": keys
            }),
        )
        .await;
        assert!(
            resp_other.is_err(),
            "unrelated custom attribute must not match get-logins"
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
