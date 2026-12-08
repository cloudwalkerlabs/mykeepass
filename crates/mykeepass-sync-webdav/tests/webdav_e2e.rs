//! End-to-end integration tests for `mykeepass-sync-webdav` + `mykeepass-sync`
//! + `mykeepass-merge` against an ephemeral `127.0.0.1:0` WebDAV server.
//!
//! Covers:
//! - Concurrent edits and real HTTP `412 Precondition Failed` retry-with-remerge
//! - Permanent deletions (`DeletedObjects` tombstones) vs resurrection on newer edit
//! - Binary attachment merges (colliding `ref_id = 0` + SHA-256 deduplication)
//! - Offline queue + exponential backoff recovery across server outages (`503`)
//! - Master key mismatch safe abort preserving local vault intact
//! - Basic, Digest (RFC 7616 SHA-256), and Bearer authentication
//! - `TempPutThenMove` atomic upload strategy
//! - Custom root CA pinning over real `rustls` HTTPS on `127.0.0.1:0`

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use jiff::Timestamp;
use mykeepass_core::{BackupStore, LocalBackupStore, MasterCredentials, VaultService};
use mykeepass_kdbx::{DatabaseConfig, Entry, FIELD_PASSWORD, FIELD_TITLE};
use mykeepass_sync::{
    RemoteStorage, SyncAction, SyncConfig, SyncCycleOptions, SyncError, SyncOrchestrator,
    SyncSessionState, SyncStatus, sync_once,
};
use mykeepass_sync_webdav::{UploadStrategy, WebDavAuth, WebDavClient, WebDavConfig};
use secrecy::SecretString;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

// =============================================================================
// Ephemeral 127.0.0.1:0 WebDAV test server (HTTP & HTTPS)
// =============================================================================

#[derive(Clone)]
enum ServerAuth {
    None,
    Basic {
        user: String,
        pass: String,
    },
    Bearer(String),
    DigestSha256 {
        user: String,
        pass: String,
        realm: String,
        nonce: String,
    },
}

struct DavResource {
    bytes: Vec<u8>,
    etag: String,
    last_modified: Timestamp,
    version: u64,
}

struct DavServerState {
    files: Mutex<HashMap<String, DavResource>>,
    auth: ServerAuth,
    unavailable: AtomicBool,
    /// Optional concurrent write injected immediately before the next PUT to trigger real HTTP 412.
    concurrent_inject_before_put: Mutex<Option<(String, Vec<u8>)>>,
    put_412_count: AtomicUsize,
}

impl DavServerState {
    fn new(auth: ServerAuth) -> Arc<Self> {
        Arc::new(Self {
            files: Mutex::new(HashMap::new()),
            auth,
            unavailable: AtomicBool::new(false),
            concurrent_inject_before_put: Mutex::new(None),
            put_412_count: AtomicUsize::new(0),
        })
    }

    fn set_unavailable(&self, down: bool) {
        self.unavailable.store(down, Ordering::SeqCst);
    }

    async fn seed_file(&self, path: &str, bytes: Vec<u8>) -> String {
        let mut files = self.files.lock().await;
        let next_ver = files.get(path).map_or(1, |f| f.version + 1);
        let etag = format!("\"etag-{next_ver}\"");
        files.insert(
            path.to_owned(),
            DavResource {
                bytes,
                etag: etag.clone(),
                last_modified: Timestamp::now(),
                version: next_ver,
            },
        );
        etag
    }

    async fn schedule_concurrent_write_before_next_put(&self, path: &str, bytes: Vec<u8>) {
        *self.concurrent_inject_before_put.lock().await = Some((path.to_owned(), bytes));
    }

    async fn get_file(&self, path: &str) -> Option<Vec<u8>> {
        self.files.lock().await.get(path).map(|f| f.bytes.clone())
    }
}

struct TestDavServer {
    addr: SocketAddr,
    state: Arc<DavServerState>,
    handle: tokio::task::JoinHandle<()>,
}

impl TestDavServer {
    async fn start(auth: ServerAuth) -> Result<Self, Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = DavServerState::new(auth);
        let state_bg = Arc::clone(&state);

        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&state_bg);
                tokio::spawn(async move {
                    let _ = handle_http_connection(stream, st).await;
                });
            }
        });

        Ok(Self {
            addr,
            state,
            handle,
        })
    }

    fn base_url(&self) -> String {
        format!("http://{}/dav/", self.addr)
    }
}

impl Drop for TestDavServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn handle_http_connection<S>(mut stream: S, state: Arc<DavServerState>) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Read headers until `\r\n\r\n`.
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err("headers too large".into());
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().ok_or("missing request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_owned();
    let raw_target = parts.next().ok_or("missing target")?.to_owned();
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(&raw_target)
        .to_owned();

    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    let (status_line, resp_headers, resp_body) =
        dispatch_dav(&state, &method, &path, &headers, body).await;

    let mut wire = format!(
        "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp_body.len()
    );
    for (k, v) in resp_headers {
        use std::fmt::Write as _;
        let _ = write!(&mut wire, "{k}: {v}\r\n");
    }
    wire.push_str("\r\n");

    stream
        .write_all(wire.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !resp_body.is_empty() {
        stream
            .write_all(&resp_body)
            .await
            .map_err(|e| e.to_string())?;
    }
    let _ = stream.shutdown().await;
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn check_auth(
    auth: &ServerAuth,
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
) -> Result<(), (String, Vec<(String, String)>)> {
    let provided = headers.get("authorization").map(String::as_str);
    match auth {
        ServerAuth::None => Ok(()),
        ServerAuth::Basic { user, pass } => {
            let expected = format!("Basic {}", BASE64.encode(format!("{user}:{pass}")));
            if provided == Some(expected.as_str()) {
                Ok(())
            } else {
                Err((
                    "401 Unauthorized".into(),
                    vec![("WWW-Authenticate".into(), r#"Basic realm="testdav""#.into())],
                ))
            }
        }
        ServerAuth::Bearer(token) => {
            let expected = format!("Bearer {token}");
            if provided == Some(expected.as_str()) {
                Ok(())
            } else {
                Err((
                    "401 Unauthorized".into(),
                    vec![(
                        "WWW-Authenticate".into(),
                        r#"Bearer realm="testdav""#.into(),
                    )],
                ))
            }
        }
        ServerAuth::DigestSha256 {
            user,
            pass,
            realm,
            nonce,
        } => {
            let challenge = format!(
                r#"Digest realm="{realm}", nonce="{nonce}", algorithm=SHA-256, qop="auth", opaque="op123""#
            );
            let Some(hdr) = provided.and_then(|h| h.strip_prefix("Digest ")) else {
                return Err((
                    "401 Unauthorized".into(),
                    vec![("WWW-Authenticate".into(), challenge)],
                ));
            };
            let params = parse_simple_digest_params(hdr);
            let p_user = params.get("username").map_or("", String::as_str);
            let server_nonce = params.get("nonce").map_or("", String::as_str);
            let p_nc = params.get("nc").map_or("", String::as_str);
            let client_nonce = params.get("cnonce").map_or("", String::as_str);
            let p_uri = params.get("uri").map_or("", String::as_str);
            let p_resp = params.get("response").map_or("", String::as_str);

            let ha1 = hex::encode(Sha256::digest(format!("{user}:{realm}:{pass}").as_bytes()));
            let ha2 = hex::encode(Sha256::digest(format!("{method}:{p_uri}").as_bytes()));
            let expected_resp = hex::encode(Sha256::digest(
                format!("{ha1}:{nonce}:{p_nc}:{client_nonce}:auth:{ha2}").as_bytes(),
            ));

            if p_user == user && server_nonce == nonce && p_uri == path && p_resp == expected_resp {
                Ok(())
            } else {
                Err((
                    "401 Unauthorized".into(),
                    vec![("WWW-Authenticate".into(), challenge)],
                ))
            }
        }
    }
}

fn parse_simple_digest_params(s: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for part in s.split(',') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            let v = v.trim().trim_matches('"').to_owned();
            map.insert(k.trim().to_ascii_lowercase(), v);
        }
    }
    map
}

#[allow(clippy::too_many_lines)]
async fn dispatch_dav(
    state: &DavServerState,
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body: Vec<u8>,
) -> (String, Vec<(String, String)>, Vec<u8>) {
    if state.unavailable.load(Ordering::SeqCst) {
        return ("503 Service Unavailable".into(), Vec::new(), Vec::new());
    }

    if let Err((status, hdrs)) = check_auth(&state.auth, method, path, headers) {
        return (status, hdrs, Vec::new());
    }

    match method {
        "OPTIONS" => (
            "200 OK".into(),
            vec![
                ("DAV".into(), "1, 2".into()),
                (
                    "Allow".into(),
                    "OPTIONS, PROPFIND, HEAD, GET, PUT, MOVE, DELETE".into(),
                ),
                ("Server".into(), "TestWebDAV/1.0".into()),
            ],
            Vec::new(),
        ),
        "PROPFIND" => {
            let files = state.files.lock().await;
            let Some(res) = files.get(path) else {
                return ("404 Not Found".into(), Vec::new(), Vec::new());
            };
            let last_mod = res
                .last_modified
                .strftime("%a, %d %b %Y %H:%M:%S GMT")
                .to_string();
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>{path}</d:href>
    <d:propstat>
      <d:prop>
        <d:getetag>{}</d:getetag>
        <d:getlastmodified>{last_mod}</d:getlastmodified>
        <d:getcontentlength>{}</d:getcontentlength>
      </d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
</d:multistatus>"#,
                res.etag,
                res.bytes.len()
            );
            (
                "207 Multi-Status".into(),
                vec![(
                    "Content-Type".into(),
                    "application/xml; charset=utf-8".into(),
                )],
                xml.into_bytes(),
            )
        }
        "HEAD" => {
            let files = state.files.lock().await;
            let Some(res) = files.get(path) else {
                return ("404 Not Found".into(), Vec::new(), Vec::new());
            };
            (
                "200 OK".into(),
                vec![
                    ("ETag".into(), res.etag.clone()),
                    (
                        "Last-Modified".into(),
                        res.last_modified
                            .strftime("%a, %d %b %Y %H:%M:%S GMT")
                            .to_string(),
                    ),
                ],
                Vec::new(),
            )
        }
        "GET" => {
            let files = state.files.lock().await;
            let Some(res) = files.get(path) else {
                return ("404 Not Found".into(), Vec::new(), Vec::new());
            };
            (
                "200 OK".into(),
                vec![
                    ("ETag".into(), res.etag.clone()),
                    (
                        "Last-Modified".into(),
                        res.last_modified
                            .strftime("%a, %d %b %Y %H:%M:%S GMT")
                            .to_string(),
                    ),
                    ("Content-Type".into(), "application/octet-stream".into()),
                ],
                res.bytes.clone(),
            )
        }
        "PUT" => {
            // Optionally simulate a concurrent upload from another device right before this PUT!
            let maybe_inject = state.concurrent_inject_before_put.lock().await.take();
            if let Some((inj_path, inj_bytes)) = maybe_inject {
                let _ = state.seed_file(&inj_path, inj_bytes).await;
            }

            let mut files = state.files.lock().await;
            if let Some(if_none_match) = headers.get("if-none-match")
                && if_none_match.trim() == "*"
                && files.contains_key(path)
            {
                state.put_412_count.fetch_add(1, Ordering::SeqCst);
                return ("412 Precondition Failed".into(), Vec::new(), Vec::new());
            }
            if let Some(if_match) = headers.get("if-match") {
                match files.get(path) {
                    Some(existing) if existing.etag == if_match.trim() => {}
                    _ => {
                        state.put_412_count.fetch_add(1, Ordering::SeqCst);
                        return ("412 Precondition Failed".into(), Vec::new(), Vec::new());
                    }
                }
            }

            let existed = files.contains_key(path);
            let next_ver = files.get(path).map_or(1, |f| f.version + 1);
            let etag = format!("\"etag-{next_ver}\"");
            let now = Timestamp::now();
            files.insert(
                path.to_owned(),
                DavResource {
                    bytes: body,
                    etag: etag.clone(),
                    last_modified: now,
                    version: next_ver,
                },
            );
            let status = if existed {
                "204 No Content"
            } else {
                "201 Created"
            };
            (
                status.into(),
                vec![
                    ("ETag".into(), etag),
                    (
                        "Last-Modified".into(),
                        now.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string(),
                    ),
                ],
                Vec::new(),
            )
        }
        "MOVE" => {
            let Some(dest_hdr) = headers.get("destination") else {
                return ("400 Bad Request".into(), Vec::new(), Vec::new());
            };
            let dest_path = url::Url::parse(dest_hdr)
                .map_or_else(|_| dest_hdr.clone(), |u| u.path().to_owned());
            let overwrite_f = headers
                .get("overwrite")
                .is_some_and(|v| v.eq_ignore_ascii_case("f"));

            let mut files = state.files.lock().await;
            if overwrite_f && files.contains_key(&dest_path) {
                return ("412 Precondition Failed".into(), Vec::new(), Vec::new());
            }
            if let Some(condition) = headers.get("if") {
                let expected = files.get(&dest_path).map(|file| format!("[{}]", file.etag));
                if !expected.is_some_and(|etag| condition.contains(&etag)) {
                    return ("412 Precondition Failed".into(), Vec::new(), Vec::new());
                }
            }
            let Some(src) = files.remove(path) else {
                return ("404 Not Found".into(), Vec::new(), Vec::new());
            };
            let next_ver = files
                .get(&dest_path)
                .map_or(src.version + 1, |f| f.version + 1);
            let etag = format!("\"etag-{next_ver}\"");
            let now = Timestamp::now();
            files.insert(
                dest_path,
                DavResource {
                    bytes: src.bytes,
                    etag: etag.clone(),
                    last_modified: now,
                    version: next_ver,
                },
            );
            (
                "201 Created".into(),
                vec![
                    ("ETag".into(), etag),
                    (
                        "Last-Modified".into(),
                        now.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string(),
                    ),
                ],
                Vec::new(),
            )
        }
        "DELETE" => {
            let mut files = state.files.lock().await;
            if files.remove(path).is_some() {
                ("204 No Content".into(), Vec::new(), Vec::new())
            } else {
                ("404 Not Found".into(), Vec::new(), Vec::new())
            }
        }
        _ => ("405 Method Not Allowed".into(), Vec::new(), Vec::new()),
    }
}

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "mykeepass-webdav-e2e-{prefix}-{}",
        uuid::Uuid::new_v4()
    ))
}

// =============================================================================
// Phase 2 Acceptance Tests
// =============================================================================

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn e2e_concurrent_edits_real_http_412_retry_and_history_preservation()
-> Result<(), Box<dyn std::error::Error>> {
    let server = TestDavServer::start(ServerAuth::Basic {
        user: "alice".into(),
        pass: "app-password-123".into(),
    })
    .await?;

    let dir = temp_dir("412-merge");
    std::fs::create_dir_all(&dir)?;
    let local_path = dir.join("vault.kdbx");
    let backup_store = Arc::new(LocalBackupStore::with_default_retention(
        dir.join("backups"),
    ));

    // 1. Create initial vault and sync to WebDAV server.
    let mut svc_a = VaultService::new();
    svc_a.create_with_config(
        "TeamVault",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("master-pw"),
    );
    let root_uuid = svc_a.database()?.root.uuid;
    let mut shared = Entry::new();
    shared.set_plain_field(FIELD_TITLE, "Production SSH");
    shared.set_protected_field(FIELD_PASSWORD, SecretString::from("v1-initial"));
    let shared_uuid = shared.uuid;
    svc_a.add_entry(root_uuid, shared)?;
    svc_a.save_as(&local_path)?;
    let vault_id = svc_a.database_hash_hex()?;

    let client = WebDavClient::new(WebDavConfig::new(server.base_url()).with_auth(
        WebDavAuth::Basic {
            username: "alice".into(),
            password: SecretString::from("app-password-123"),
        },
    ))?;

    let caps = client.test_connection().await?;
    assert!(caps.supports_etag_concurrency);
    assert!(caps.supports_atomic_move);

    let vault_a = Arc::new(Mutex::new(svc_a));
    let mut session_a = SyncSessionState::default();
    let init_outcome = sync_once(
        &vault_a,
        &client,
        "vault.kdbx",
        &mut session_a,
        Some(backup_store.clone()),
        SyncCycleOptions::default(),
    )
    .await?;
    assert_eq!(init_outcome.action, SyncAction::UploadedInitial);

    // 2. Device B downloads v1 and prepares a concurrent edit.
    let v1_bytes = server
        .state
        .get_file("/dav/vault.kdbx")
        .await
        .ok_or("missing v1 on server")?;
    let mut svc_b = VaultService::new();
    svc_b.open_bytes(&v1_bytes, MasterCredentials::from_password("master-pw"))?;
    tokio::time::sleep(Duration::from_millis(15)).await;
    svc_b.update_entry(shared_uuid, |e| {
        e.set_protected_field(FIELD_PASSWORD, SecretString::from("v2-from-device-b"));
    })?;
    let mut b_entry = Entry::new();
    b_entry.set_plain_field(FIELD_TITLE, "DeviceBOnly");
    let b_entry_uuid = b_entry.uuid;
    svc_b.add_entry(root_uuid, b_entry)?;
    let b_bytes = svc_b.export_bytes()?;

    // 3. Device A edits locally; right before A's conditional PUT hits the server,
    //    the server applies Device B's upload -> genuine wire HTTP 412 Precondition Failed!
    tokio::time::sleep(Duration::from_millis(15)).await;
    {
        let mut guard = vault_a.lock().await;
        guard.update_entry(shared_uuid, |e| {
            e.set_protected_field(FIELD_PASSWORD, SecretString::from("v3-from-device-a"));
        })?;
        let mut a_entry = Entry::new();
        a_entry.set_plain_field(FIELD_TITLE, "DeviceAOnly");
        guard.add_entry(root_uuid, a_entry)?;
    }
    server
        .state
        .schedule_concurrent_write_before_next_put("/dav/vault.kdbx", b_bytes)
        .await;

    let outcome = sync_once(
        &vault_a,
        &client,
        "vault.kdbx",
        &mut session_a,
        Some(backup_store.clone()),
        SyncCycleOptions::default(),
    )
    .await?;

    assert_eq!(server.state.put_412_count.load(Ordering::SeqCst), 1);
    assert_eq!(outcome.action, SyncAction::MergedAndUploaded);
    assert_eq!(outcome.merge_report.entries_added, 1);

    // 4. Verify converged vault has both entries + newer password active + older password in history!
    {
        let guard = vault_a.lock().await;
        let db = guard.database()?;
        assert!(db.find_entry(b_entry_uuid).is_some());
        let merged = db.find_entry(shared_uuid).ok_or("missing shared entry")?;
        assert_eq!(merged.password(), Some("v3-from-device-a"));
        assert!(
            merged
                .history
                .iter()
                .any(|h| h.password() == Some("v2-from-device-b")),
            "expected Device B's conflicting password preserved in history"
        );
    }

    // 5. Verify rolling pre-merge backup exists on disk!
    assert!(
        !backup_store.list_backups(&vault_id)?.is_empty(),
        "expected pre-merge backup"
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn e2e_deletions_and_attachment_merges_over_webdav() -> Result<(), Box<dyn std::error::Error>>
{
    let server = TestDavServer::start(ServerAuth::Bearer("tok-secret-999".into())).await?;
    let client = WebDavClient::new(
        WebDavConfig::new(server.base_url())
            .with_auth(WebDavAuth::Bearer(SecretString::from("tok-secret-999"))),
    )?;

    // Seed shared base vault with 2 entries.
    let mut base = VaultService::new();
    base.create_with_config(
        "AttachVault",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("pw-att"),
    );
    let root_uuid = base.database()?.root.uuid;

    let mut e_del = Entry::new();
    e_del.set_plain_field(FIELD_TITLE, "DeleteMe");
    let del_uuid = e_del.uuid;
    base.add_entry(root_uuid, e_del)?;

    let mut e_keep = Entry::new();
    e_keep.set_plain_field(FIELD_TITLE, "KeepMe");
    let keep_uuid = e_keep.uuid;
    base.add_entry(root_uuid, e_keep)?;

    let base_bytes = base.export_bytes()?;
    server
        .state
        .seed_file("/dav/att.kdbx", base_bytes.clone())
        .await;

    // Device A attaches `a.bin` (ref_id 0) and deletes `del_uuid` permanently.
    let mut svc_a = VaultService::new();
    svc_a.open_bytes(&base_bytes, MasterCredentials::from_password("pw-att"))?;
    tokio::time::sleep(Duration::from_millis(15)).await;
    let a_ref = svc_a.attach_file(keep_uuid, "a.bin", b"payload-from-A".to_vec(), true)?;
    assert_eq!(a_ref, 0);
    svc_a.delete_entry(del_uuid, true)?;

    // Device B independently attaches `b.bin` (ALSO ref_id 0!) on a new entry and pushes to WebDAV.
    let mut svc_b = VaultService::new();
    svc_b.open_bytes(&base_bytes, MasterCredentials::from_password("pw-att"))?;
    let mut b_entry = Entry::new();
    b_entry.set_plain_field(FIELD_TITLE, "DeviceBAttachment");
    let b_entry_uuid = b_entry.uuid;
    svc_b.add_entry(root_uuid, b_entry)?;
    let b_ref = svc_b.attach_file(b_entry_uuid, "b.bin", b"payload-from-B".to_vec(), false)?;
    assert_eq!(b_ref, 0);
    server
        .state
        .seed_file("/dav/att.kdbx", svc_b.export_bytes()?)
        .await;

    // Sync Device A -> merges deletion tombstone + remaps colliding binary ref_ids!
    let vault_a = Arc::new(Mutex::new(svc_a));
    let mut session_a = SyncSessionState::default();
    let outcome = sync_once(
        &vault_a,
        &client,
        "att.kdbx",
        &mut session_a,
        None,
        SyncCycleOptions::default(),
    )
    .await?;
    assert_eq!(outcome.action, SyncAction::MergedAndUploaded);

    // Download final bytes from server and verify both attachments + permanent deletion!
    let final_bytes = server
        .state
        .get_file("/dav/att.kdbx")
        .await
        .ok_or("missing final remote vault")?;
    let mut verify = VaultService::new();
    verify.open_bytes(&final_bytes, MasterCredentials::from_password("pw-att"))?;

    assert!(verify.database()?.find_entry(del_uuid).is_none());
    assert!(
        verify
            .database()?
            .deleted_objects
            .iter()
            .any(|d| d.uuid == del_uuid)
    );
    assert_eq!(
        verify.read_attachment(keep_uuid, "a.bin")?.data.as_slice(),
        b"payload-from-A"
    );
    assert!(verify.read_attachment(keep_uuid, "a.bin")?.protected);
    assert_eq!(
        verify
            .read_attachment(b_entry_uuid, "b.bin")?
            .data
            .as_slice(),
        b"payload-from-B"
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn e2e_digest_auth_offline_queue_recovery_and_master_key_mismatch()
-> Result<(), Box<dyn std::error::Error>> {
    let server = TestDavServer::start(ServerAuth::DigestSha256 {
        user: "bob".into(),
        pass: "digest-secret".into(),
        realm: "mykeepass-dav".into(),
        nonce: "nonce-987654321".into(),
    })
    .await?;

    let client = Arc::new(WebDavClient::new(
        WebDavConfig::new(server.base_url())
            .with_auth(WebDavAuth::Digest {
                username: "bob".into(),
                password: SecretString::from("digest-secret"),
            })
            .with_upload_strategy(UploadStrategy::TempPutThenMove),
    )?);

    // Wrong password must fail with SyncError::Unauthorized.
    let bad_client = WebDavClient::new(WebDavConfig::new(server.base_url()).with_auth(
        WebDavAuth::Digest {
            username: "bob".into(),
            password: SecretString::from("wrong-pass"),
        },
    ))?;
    assert!(matches!(
        bad_client.test_connection().await,
        Err(SyncError::Unauthorized(_))
    ));

    // Good Digest client connects and uploads via TempPutThenMove!
    assert!(client.test_connection().await.is_ok());

    let mut svc = VaultService::new();
    svc.create_with_config(
        "DigestVault",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("vault-pw-1"),
    );
    let root_uuid = svc.database()?.root.uuid;
    let vault = Arc::new(Mutex::new(svc));

    let cfg = SyncConfig {
        managed: None,
        remote_path: "digest.kdbx".into(),
        debounce_duration: Duration::from_millis(50),
        poll_interval: Duration::from_secs(60),
        backoff_initial: Duration::from_millis(40),
        backoff_max: Duration::from_millis(160),
        max_conflict_retries: 5,
        merge_options: mykeepass_merge::MergeOptions::default(),
    };
    let handle = SyncOrchestrator::spawn(Arc::clone(&vault), client.clone(), None, cfg);
    let _ = handle.sync_now().await?;

    // Take WebDAV server offline (503) and queue a local edit.
    server.state.set_unavailable(true);
    let queued_uuid = {
        let mut guard = vault.lock().await;
        let mut e = Entry::new();
        e.set_plain_field(FIELD_TITLE, "CreatedOffline");
        guard.add_entry(root_uuid, e)?
    };
    handle.notify_local_change().await;

    let mut rx = handle.subscribe();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if rx.borrow().status == SyncStatus::OfflineBackoff {
                break;
            }
            if rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await?;

    // Restore server -> orchestrator recovers automatically via backoff!
    server.state.set_unavailable(false);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let snap = rx.borrow().clone();
            if snap.status == SyncStatus::Idle && !snap.pending_local_changes {
                break;
            }
            if rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await?;

    let synced_bytes = server
        .state
        .get_file("/dav/digest.kdbx")
        .await
        .ok_or("missing recovered remote file")?;
    let mut verify = VaultService::new();
    verify.open_bytes(
        &synced_bytes,
        MasterCredentials::from_password("vault-pw-1"),
    )?;
    assert!(verify.database()?.find_entry(queued_uuid).is_some());

    // Now replace remote vault with one encrypted under a DIFFERENT master password -> safe abort!
    let mut other_vault = VaultService::new();
    other_vault.create_with_config(
        "DifferentKeyVault",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("completely-different-master-key"),
    );
    server
        .state
        .seed_file("/dav/digest.kdbx", other_vault.export_bytes()?)
        .await;

    let err = handle.sync_now().await;
    assert!(matches!(err, Err(SyncError::MasterKeyMismatch)));
    assert_eq!(handle.snapshot().status, SyncStatus::MasterKeyMismatch);

    // Local vault must still have our entry intact!
    assert!(
        vault
            .lock()
            .await
            .database()?
            .find_entry(queued_uuid)
            .is_some()
    );

    handle.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn e2e_https_custom_root_ca_pinning() -> Result<(), Box<dyn std::error::Error>> {
    // Generate ephemeral self-signed Root CA + leaf certificate for 127.0.0.1.
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = rcgen::KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_pem = ca_cert.pem().into_bytes();

    let leaf_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])?;
    let leaf_key = rcgen::KeyPair::generate()?;
    let leaf_issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &leaf_issuer)?;

    #[expect(
        deprecated,
        reason = "The loopback test uses the same ring provider as the WebDAV client and exercises CA trust"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let server_tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )?;
    let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls_config));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let state = DavServerState::new(ServerAuth::None);
    let state_bg = Arc::clone(&state);

    let server_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = tls_acceptor.clone();
            let st = Arc::clone(&state_bg);
            tokio::spawn(async move {
                if let Ok(tls_stream) = acceptor.accept(tcp).await {
                    let _ = handle_http_connection(tls_stream, st).await;
                }
            });
        }
    });

    let https_url = format!("https://{addr}/dav/");

    // 1. Default client (without pinned custom CA) MUST reject the self-signed HTTPS server!
    let unpinned = WebDavClient::new(WebDavConfig::new(&https_url))?;
    assert!(matches!(
        unpinned.test_connection().await,
        Err(SyncError::Transport(_))
    ));

    // 2. Client with strict custom root CA pinning MUST succeed end-to-end!
    let pinned = WebDavClient::new(
        WebDavConfig::new(&https_url)
            .with_custom_root_ca_pem(ca_pem)
            .pin_custom_root_cas_only(true),
    )?;
    let caps = pinned.test_connection().await?;
    assert!(caps.supports_etag_concurrency);

    let uploaded = pinned
        .upload_atomic(
            "pinned.kdbx",
            b"encrypted-kdbx-payload".to_vec(),
            mykeepass_sync::UploadCondition::IfNoneMatchAny,
        )
        .await?;
    assert!(uploaded.etag.is_some());

    let downloaded = pinned.download("pinned.kdbx").await?;
    assert_eq!(downloaded.bytes, b"encrypted-kdbx-payload");
    assert_eq!(downloaded.metadata.etag, uploaded.etag);

    server_task.abort();
    Ok(())
}

#[test]
fn webdav_config_rejects_insecure_endpoints_and_redacts_credentials() {
    let config = WebDavConfig::new("https://alice:canary@example.org/?token=canary");
    assert!(!format!("{config:?}").contains("canary"));
    assert!(matches!(
        WebDavClient::new(config),
        Err(SyncError::InvalidConfig(_))
    ));
    assert!(matches!(
        WebDavClient::new(WebDavConfig::new("http://example.org/dav/")),
        Err(SyncError::InvalidConfig(_))
    ));
    assert!(matches!(
        WebDavClient::new(
            WebDavConfig::new("https://example.org/dav/").with_accept_invalid_certs(true)
        ),
        Err(SyncError::InvalidConfig(_))
    ));
}

#[tokio::test]
async fn webdav_rejects_redirects_and_oversized_chunked_metadata()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let client = WebDavClient::new(WebDavConfig::new(format!("http://{addr}/")))?;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut buf = [0; 4096];
        loop {
            let received = stream.read(&mut buf).await?;
            if received == 0 || buf[..received].contains(&b'\n') {
                break;
            }
        }
        stream.write_all(
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://other.invalid/canary\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ).await?;
        drop(stream);
        let (mut stream, _) = listener.accept().await?;
        let mut request = Vec::new();
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let size = stream.read(&mut buf).await?;
            if size == 0 {
                return Ok::<_, std::io::Error>(());
            }
            request.extend_from_slice(&buf[..size]);
        }
        stream.write_all(
            b"HTTP/1.1 207 Multi-Status\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        ).await?;
        let chunk = vec![b'x'; 1024 * 1024];
        stream.write_all(b"100000\r\n").await?;
        stream.write_all(&chunk).await?;
        stream.write_all(b"\r\n1\r\nx\r\n0\r\n\r\n").await?;
        Ok(())
    });

    let redirected = client.download("vault.kdbx").await;
    assert!(matches!(redirected, Err(SyncError::InvalidConfig(_))));
    assert!(!format!("{redirected:?}").contains("canary"));
    assert!(
        matches!(client.stat("vault.kdbx").await, Err(SyncError::Protocol(error)) if error.contains("exceeds"))
    );
    server.await??;
    Ok(())
}

/// The exact same merge, durability, and conditional-publication cases run
/// against ordinary local storage and the real loopback WebDAV adapter.
#[allow(clippy::too_many_lines)]
async fn storage_provider_conformance(
    provider: &dyn RemoteStorage,
    target: &str,
    private: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    use mykeepass_sync::UploadCondition;
    let mut local = VaultService::new();
    local.create_with_config(
        "Conformance",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("conformance"),
    );
    let root = local.database()?.root.uuid;
    let mut common = Entry::new();
    common.set_protected_field(FIELD_PASSWORD, SecretString::from("base"));
    let common_id = local.add_entry(root, common)?;
    let mut deleted = Entry::new();
    deleted.times =
        mykeepass_kdbx::Times::now_at((Timestamp::now() - Duration::from_secs(3600)).into());
    let deleted_id = local.add_entry(root, deleted)?;
    local.save_as(private)?;
    let base = std::fs::read(private)?;
    assert!(provider.stat(target).await?.is_none());
    let initial = provider
        .upload_atomic(target, base.clone(), UploadCondition::IfNoneMatchAny)
        .await?;
    assert!(matches!(
        provider
            .upload_atomic(target, base.clone(), UploadCondition::IfNoneMatchAny)
            .await,
        Err(SyncError::Conflict)
    ));
    let mut external = VaultService::new();
    external.open_bytes(&base, MasterCredentials::from_password("conformance"))?;
    external.update_entry(common_id, |entry| {
        entry.set_protected_field(FIELD_PASSWORD, SecretString::from("external-version"));
    })?;
    let mut entry = Entry::new();
    entry.set_plain_field(FIELD_TITLE, "External");
    let external_id = external.add_entry(root, entry)?;
    external.attach_file(
        external_id,
        "external.bin",
        b"external attachment".to_vec(),
        true,
    )?;
    provider
        .upload_atomic(
            target,
            external.export_bytes()?,
            UploadCondition::IfMatch(initial.etag.ok_or("missing revision")?),
        )
        .await?;
    local.update_entry(common_id, |entry| {
        entry.set_protected_field(FIELD_PASSWORD, SecretString::from("offline-version"));
    })?;
    local.delete_entry(deleted_id, true)?;
    let mut entry = Entry::new();
    entry.set_plain_field(FIELD_TITLE, "Offline");
    let offline_id = local.add_entry(root, entry)?;
    local.attach_file(
        offline_id,
        "offline.bin",
        b"offline attachment".to_vec(),
        false,
    )?;
    let vault = Arc::new(Mutex::new(local));
    let mut session = SyncSessionState {
        target_registered: true,
        ..SyncSessionState::default()
    };
    let backup: Arc<dyn BackupStore> = Arc::new(LocalBackupStore::with_default_retention(
        private.with_extension("backups"),
    ));
    sync_once(
        &vault,
        provider,
        target,
        &mut session,
        Some(backup),
        SyncCycleOptions::default(),
    )
    .await?;
    let blob = provider.download(target).await?;
    external.open_bytes(&blob.bytes, MasterCredentials::from_password("conformance"))?;
    assert!(external.database()?.find_entry(deleted_id).is_none());
    assert!(
        external
            .database()?
            .deleted_objects
            .iter()
            .any(|object| object.uuid == deleted_id)
    );
    assert_eq!(
        external
            .read_attachment(external_id, "external.bin")?
            .data
            .as_slice(),
        b"external attachment"
    );
    assert_eq!(
        external
            .read_attachment(offline_id, "offline.bin")?
            .data
            .as_slice(),
        b"offline attachment"
    );
    let common = external
        .database()?
        .find_entry(common_id)
        .ok_or("lost shared entry")?;
    let passwords: Vec<_> = std::iter::once(common)
        .chain(common.history.iter())
        .filter_map(Entry::password)
        .collect();
    assert!(passwords.contains(&"external-version"));
    assert!(passwords.contains(&"offline-version"));
    let bytes = std::fs::read(private)?;
    let mut reopened = VaultService::new();
    reopened.open_file(private, MasterCredentials::from_password("conformance"))?;
    assert!(reopened.database()?.find_entry(external_id).is_some());
    let condition = UploadCondition::IfMatch(blob.metadata.etag.ok_or("missing revision")?);
    // The local revision hashes the file contents, so replaying the existing
    // bytes would leave the revision valid for both writers.
    let first_bytes = external.export_bytes()?;
    let second_bytes = external.export_bytes()?;
    let (first, second) = tokio::join!(
        provider.upload_atomic(target, first_bytes, condition.clone()),
        provider.upload_atomic(target, second_bytes, condition)
    );
    assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
    let meta = provider.stat(target).await?.ok_or("missing storage")?;
    let mut wrong_key = VaultService::new();
    wrong_key.create_with_config(
        "Different key",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("different"),
    );
    let wrong_meta = provider
        .upload_atomic(
            target,
            wrong_key.export_bytes()?,
            UploadCondition::IfMatch(meta.etag.ok_or("no revision")?),
        )
        .await?;
    assert!(matches!(
        sync_once(
            &vault,
            provider,
            target,
            &mut session,
            None,
            SyncCycleOptions::default()
        )
        .await,
        Err(SyncError::MasterKeyMismatch)
    ));
    assert_eq!(std::fs::read(private)?, bytes);
    provider
        .upload_atomic(
            target,
            b"corrupt storage".to_vec(),
            UploadCondition::IfMatch(wrong_meta.etag.ok_or("no revision")?),
        )
        .await?;
    assert!(
        sync_once(
            &vault,
            provider,
            target,
            &mut session,
            None,
            SyncCycleOptions::default()
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(private)?, bytes);
    assert_eq!(provider.download(target).await?.bytes, b"corrupt storage");
    let mut restarted = VaultService::new();
    restarted.open_file(private, MasterCredentials::from_password("conformance"))?;
    assert!(restarted.database()?.find_entry(offline_id).is_some());
    Ok(())
}

async fn acknowledgement_retry(
    provider: &dyn RemoteStorage,
    target: &str,
    root: &std::path::Path,
    binding: mykeepass_core::managed::StorageBinding,
) -> Result<(), Box<dyn std::error::Error>> {
    use mykeepass_core::managed::ManagedVaultStore;
    use mykeepass_sync::managed::ManagedSync;

    let store = ManagedVaultStore::open(root.to_path_buf())?;
    let record = store.allocate("Acknowledgement".into(), binding)?;
    let private = store.working_path(&record.id)?;
    let mut vault = VaultService::new();
    vault.create_with_config(
        "Acknowledgement",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("test"),
    );
    vault.save_as(private.clone())?;
    store.save(&record)?;
    let vault = Arc::new(Mutex::new(vault));
    let registration = private.with_file_name("vault.json");
    let saved_registration = private.with_file_name("vault.json.backup");
    std::fs::rename(&registration, &saved_registration)?;
    std::fs::create_dir(&registration)?;
    let mut state = SyncSessionState::default();
    let sync = ManagedSync {
        store: store.clone(),
        record: record.clone(),
    };
    assert!(
        sync.reconcile(
            &vault,
            provider,
            target,
            &mut state,
            None,
            SyncCycleOptions::default()
        )
        .await
        .is_err()
    );
    assert!(state.pending_upload);
    assert!(
        provider.stat(target).await?.is_some(),
        "publication precedes acknowledgement"
    );
    std::fs::remove_dir(&registration)?;
    std::fs::rename(saved_registration, registration)?;
    assert!(store.pending(&record)?);

    let mut reopened = VaultService::new();
    reopened.open_file(&private, MasterCredentials::from_password("test"))?;
    let vault = Arc::new(Mutex::new(reopened));
    let mut restarted = SyncSessionState::default();
    sync.reconcile(
        &vault,
        provider,
        target,
        &mut restarted,
        None,
        SyncCycleOptions::default(),
    )
    .await?;
    assert!(!restarted.pending_upload);
    let saved_record = store.list()?.pop().ok_or("missing acknowledgement")?;
    assert!(!saved_record.initial_publication);
    assert!(!store.pending(&saved_record)?);
    Ok(())
}

#[tokio::test]
async fn local_and_webdav_share_storage_provider_conformance()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = temp_dir("provider-conformance");
    std::fs::create_dir_all(&directory)?;
    let local = mykeepass_sync::local::LocalFileStorage::coordinated();
    Box::pin(storage_provider_conformance(
        &local,
        &directory.join("external.kdbx").display().to_string(),
        &directory.join("private-local.kdbx"),
    ))
    .await?;
    let local_ack = directory.join("local-ack.kdbx");
    acknowledgement_retry(
        &local,
        &local_ack.display().to_string(),
        &directory.join("local-registry"),
        mykeepass_core::managed::StorageBinding::LocalFile(local_ack.clone()),
    )
    .await?;
    let server = TestDavServer::start(ServerAuth::None).await?;
    let webdav = WebDavClient::new(WebDavConfig::new(server.base_url()))?;
    Box::pin(storage_provider_conformance(
        &webdav,
        "conformance.kdbx",
        &directory.join("private-webdav.kdbx"),
    ))
    .await?;
    acknowledgement_retry(
        &webdav,
        "webdav-ack.kdbx",
        &directory.join("webdav-registry"),
        mykeepass_core::managed::StorageBinding::WebDav {
            base_url: server.base_url(),
            resource: "webdav-ack.kdbx".into(),
            options: std::collections::BTreeMap::new(),
            credential_key: String::new(),
        },
    )
    .await?;
    std::fs::remove_dir_all(directory)?;
    Ok(())
}
