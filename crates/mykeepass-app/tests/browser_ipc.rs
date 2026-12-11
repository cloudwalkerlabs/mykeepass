//! Integration test verifying live `BrowserIpcServer` wiring through
//! `ControllerBrowserVaultPort` across locked -> unlocked -> locked transitions.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use interprocess::local_socket::GenericFilePath;
use interprocess::local_socket::ToFsName as _;
use interprocess::local_socket::tokio::prelude::*;
use mykeepass_app::IsolatedMemorySecrets;
use mykeepass_app::browser_ui::{ControllerBrowserVaultPort, socket_path_for_paths};
use mykeepass_app_model::{
    AppCommand, AppController, AppEvent, AutoSyncConfig, ControllerConfig, EntryDraftInput,
    StorageDestination,
};
use mykeepass_browser::{
    AutoApproveGate, BrowserClientCrypto, BrowserIpcServer, BrowserProtocolHandler, read_ipc_frame,
    write_ipc_frame,
};
use mykeepass_core::SecretStore;
use mykeepass_desktop_config::AppPaths;
use secrecy::SecretString;
use serde_json::{Value, json};

async fn ipc_round_trip(
    stream: &mut interprocess::local_socket::tokio::Stream,
    payload: &Value,
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut reader = &*stream;
    let mut writer = &*stream;
    write_ipc_frame(&mut writer, &payload.to_string()).await?;
    let resp_str = read_ipc_frame(&mut reader)
        .await?
        .ok_or("unexpected EOF from browser IPC server")?;
    Ok(serde_json::from_str(&resp_str)?)
}

async fn send_encrypted(
    stream: &mut interprocess::local_socket::tokio::Stream,
    client: &BrowserClientCrypto,
    action: &str,
    payload: &Value,
) -> Result<Value, Box<dyn std::error::Error>> {
    let nonce = BrowserClientCrypto::random_nonce();
    let ct = client.encrypt(&payload.to_string(), &nonce)?;
    let req = json!({
        "action": action,
        "message": ct,
        "nonce": STANDARD.encode(nonce),
        "clientID": "firefox-test-client"
    });
    let resp = ipc_round_trip(stream, &req).await?;
    if resp.get("error").is_some() {
        return Ok(resp);
    }
    let resp_msg = resp["message"].as_str().ok_or("missing message")?;
    let resp_nonce = resp["nonce"].as_str().ok_or("missing nonce")?;
    let expected_nonce = STANDARD.encode(mykeepass_browser::increment_nonce(&nonce));
    assert_eq!(resp_nonce, expected_nonce);
    let plaintext = client.decrypt(resp_msg, resp_nonce)?;
    let parsed: Value = serde_json::from_str(&plaintext)?;
    assert_eq!(parsed["nonce"].as_str(), Some(expected_nonce.as_str()));
    Ok(parsed)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_browser_ipc_handles_locked_unlocked_and_relocked_vault_transitions()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path().join("data");
    let paths = AppPaths::from_data_dir(data_dir);
    let socket_path = socket_path_for_paths(&paths);

    let secrets: Arc<dyn SecretStore> = Arc::new(IsolatedMemorySecrets::default());
    let mut cfg = ControllerConfig::new(paths, secrets);
    cfg.use_fast_test_kdf = true;
    cfg.auto_sync = AutoSyncConfig {
        enabled: false,
        ..AutoSyncConfig::default()
    };
    let (controller, mut rx) = AppController::with_channel(cfg)?;
    let controller = Arc::new(controller);

    let vault_port = Arc::new(ControllerBrowserVaultPort::new(Arc::clone(&controller)));
    let unlock_requests = Arc::new(AtomicUsize::new(0));
    let callback_requests = Arc::clone(&unlock_requests);
    let handler = Arc::new(
        BrowserProtocolHandler::new(vault_port, Arc::new(AutoApproveGate)).with_unlock_request(
            Arc::new(move || {
                callback_requests.fetch_add(1, Ordering::Relaxed);
            }),
        ),
    );
    let server = BrowserIpcServer::bind(socket_path.clone(), handler)?;

    // Connect as a Firefox keepassxc-browser client via local socket.
    let name = socket_path.as_os_str().to_fs_name::<GenericFilePath>()?;
    let mut stream = interprocess::local_socket::tokio::Stream::connect(name).await?;
    let mut client = BrowserClientCrypto::new();

    // 1. Key exchange works even while the vault is locked.
    let init_nonce = BrowserClientCrypto::random_nonce();
    let hs = ipc_round_trip(
        &mut stream,
        &json!({
            "action": "change-public-keys",
            "publicKey": client.public_key_b64(),
            "nonce": STANDARD.encode(init_nonce),
            "clientID": "firefox-test-client"
        }),
    )
    .await?;
    assert_eq!(hs["success"], "true");
    let server_pk = hs["publicKey"].as_str().ok_or("missing publicKey")?;
    client.set_server_public_key(server_pk)?;

    // 2. While locked, get-databasehash returns errorCode "1" (ERR_DATABASE_NOT_OPENED).
    let locked_resp = send_encrypted(
        &mut stream,
        &client,
        "get-databasehash",
        &json!({"action": "get-databasehash"}),
    )
    .await?;
    assert_eq!(locked_resp["errorCode"], "1");

    // 3. Create & unlock a vault and add a login entry.
    let vault_file = dir.path().join("browser-test.kdbx");
    controller.submit(AppCommand::CreateManagedVault {
        name: "Browser Vault".into(),
        destination: StorageDestination::LocalFile(vault_file),
        password: SecretString::from("browser-pw".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });
    let (vault_id, root_uuid) = match tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await?
        .ok_or("channel closed")?
    {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => (summary.vault_id, summary.workspace.groups[0].uuid),
        other => return Err(format!("unexpected event: {other:?}").into()),
    };

    controller.submit(AppCommand::SaveEntry(EntryDraftInput {
        editing_uuid: None,
        group_uuid: root_uuid,
        title: "Firefox Example".into(),
        username: "alice@example.org".into(),
        password: SecretString::from("hunter2!".to_owned()),
        url: "https://example.org/signin".into(),
        tags: String::new(),
        notes: String::new(),
        custom_fields: Vec::new(),
    }));
    match tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await?
        .ok_or("channel closed")?
    {
        AppEvent::MutationApplied { .. } => {}
        other => return Err(format!("unexpected mutation event: {other:?}").into()),
    }

    // 4. On the SAME connection, get-databasehash, associate, test-associate, and get-logins now succeed!
    let hash_resp = send_encrypted(
        &mut stream,
        &client,
        "get-databasehash",
        &json!({"action": "get-databasehash"}),
    )
    .await?;
    assert_eq!(hash_resp["success"], "true");

    let id_key = STANDARD.encode([0x77u8; 32]);
    let assoc_resp = send_encrypted(
        &mut stream,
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
    let assoc_id = assoc_resp["id"]
        .as_str()
        .ok_or("missing assoc id")?
        .to_owned();

    let test_assoc = send_encrypted(
        &mut stream,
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

    let logins = send_encrypted(
        &mut stream,
        &client,
        "get-logins",
        &json!({
            "action": "get-logins",
            "url": "https://example.org/login",
            "keys": [{"id": assoc_id, "key": id_key}]
        }),
    )
    .await?;
    assert_eq!(logins["count"], 1);
    assert_eq!(logins["entries"][0]["login"], "alice@example.org");
    assert_eq!(logins["entries"][0]["password"], "hunter2!");

    // 5. Lock vault -> subsequent get-databasehash returns errorCode "1" again.
    controller.submit(AppCommand::LockVault);
    loop {
        match tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await?
            .ok_or("channel closed")?
        {
            AppEvent::VaultLocked { .. } => break,
            AppEvent::WorkspaceProjected { .. } | AppEvent::ClipboardUpdated { .. } => {}
            other => return Err(format!("unexpected event during lock: {other:?}").into()),
        }
    }

    let relocked_resp = send_encrypted(
        &mut stream,
        &client,
        "get-databasehash",
        &json!({"action": "get-databasehash"}),
    )
    .await?;
    assert_eq!(relocked_resp["errorCode"], "1");

    assert_eq!(unlock_requests.load(Ordering::Relaxed), 0);
    let nonce = BrowserClientCrypto::random_nonce();
    let unlock_request = json!({
        "action": "get-databasehash",
        "message": client.encrypt(r#"{"action":"get-databasehash"}"#, &nonce)?,
        "nonce": STANDARD.encode(nonce),
        "clientID": "firefox-test-client",
        "triggerUnlock": "true",
    });
    let unlock_response = ipc_round_trip(&mut stream, &unlock_request).await?;
    assert_eq!(unlock_response["errorCode"], "1");
    assert_eq!(unlock_requests.load(Ordering::Relaxed), 1);

    controller.submit(AppCommand::UnlockRegisteredVault {
        vault_id,
        password: SecretString::from("browser-pw"),
        keyfile: None,
        webdav_secret: SecretString::from(""),
        recover: false,
    });
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(10), rx.recv()).await?,
        Some(AppEvent::VaultOpened { result: Ok(_), .. })
    ));
    // The connection keeps its transport keys, but must revalidate its vault association.
    server.notify_vault_status(true);
    let notification = tokio::time::timeout(Duration::from_secs(5), read_ipc_frame(&mut &stream))
        .await??
        .ok_or("missing vault status notification")?;
    assert_eq!(
        serde_json::from_str::<Value>(&notification)?["action"],
        "database-unlocked"
    );
    let needs_association = send_encrypted(
        &mut stream,
        &client,
        "get-database-groups",
        &json!({"action": "get-database-groups"}),
    )
    .await?;
    assert_eq!(needs_association["errorCode"], "8");

    let fresh = send_encrypted(
        &mut stream,
        &client,
        "test-associate",
        &json!({"action": "test-associate", "id": assoc_id, "key": id_key}),
    )
    .await?;
    assert_eq!(fresh["success"], "true");

    server.shutdown().await;
    Ok(())
}
