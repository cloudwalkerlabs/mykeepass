use super::*;
use crate::platform::{Cleanup, Clock, FileError, ScopedFile, WriteMode};
use mykeepass_core::MasterCredentials;
use mykeepass_kdbx::{DatabaseConfig, Entry, FIELD_PASSWORD, FIELD_TITLE};
use std::sync::{
    Condvar,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const ENTRY: &str = "00000000-0000-4000-8000-000000000001";
const MUTATION: &str = "synthetic_mutation_00001";
const PASSWORD: &str = "fixture-only-password";

#[derive(Default)]
struct Gate {
    entered: Notify,
    released: Mutex<bool>,
    wake: Condvar,
}
impl Gate {
    fn hit(&self) {
        self.entered.notify_one();
        let mut released = self
            .released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*released {
            released = self
                .wake
                .wait(released)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}
struct Hold(Arc<Gate>);
impl Hold {
    async fn entered(&self) -> TestResult {
        tokio::time::timeout(Duration::from_secs(10), self.0.entered.notified()).await?;
        Ok(())
    }
}
impl Drop for Hold {
    fn drop(&mut self) {
        *self
            .0
            .released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.0.wake.notify_all();
    }
}
#[derive(Default)]
struct MemoryFile {
    data: Mutex<Option<Zeroizing<Vec<u8>>>>,
    fail: AtomicBool,
    read_gate: Mutex<Option<Arc<Gate>>>,
    write_gate: Mutex<Option<Arc<Gate>>>,
    writes: AtomicU64,
}
impl MemoryFile {
    fn snapshot(&self) -> TestResult<Zeroizing<Vec<u8>>> {
        self.data
            .lock()
            .map_err(|_| "file lock")?
            .clone()
            .ok_or_else(|| "no file".into())
    }
    fn gate_read(&self) -> Hold {
        let gate = Arc::new(Gate::default());
        *self
            .read_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::clone(&gate));
        Hold(gate)
    }
    fn gate_write(&self) -> Hold {
        let gate = Arc::new(Gate::default());
        *self
            .write_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::clone(&gate));
        Hold(gate)
    }
}
impl ScopedFile for MemoryFile {
    fn read(&self) -> Result<Zeroizing<Vec<u8>>, FileError> {
        let gate = self.read_gate.lock().map_err(|_| FileError)?.clone();
        if let Some(gate) = gate {
            gate.hit();
        }
        self.data
            .lock()
            .map_err(|_| FileError)?
            .clone()
            .ok_or(FileError)
    }
    fn write_atomic(&self, bytes: &[u8], mode: WriteMode) -> Result<(), FileError> {
        let gate = self.write_gate.lock().map_err(|_| FileError)?.clone();
        if let Some(gate) = gate {
            gate.hit();
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(FileError);
        }
        let mut data = self.data.lock().map_err(|_| FileError)?;
        if mode == WriteMode::CreateNew && data.is_some() {
            return Err(FileError);
        }
        *data = Some(Zeroizing::new(bytes.to_vec()));
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
#[derive(Default)]
struct NativeCleanup {
    fail: AtomicBool,
    gate: Mutex<Option<Arc<Gate>>>,
}
impl Cleanup for NativeCleanup {
    fn finish(&self) -> Result<(), FileError> {
        let gate = self.gate.lock().map_err(|_| FileError)?.clone();
        if let Some(gate) = gate {
            gate.hit();
        }
        if self.fail.load(Ordering::SeqCst) {
            Err(FileError)
        } else {
            Ok(())
        }
    }
}
#[derive(Default)]
struct FakeClock(AtomicU64);
impl crate::platform::Clock for FakeClock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

struct Client {
    engine: Engine,
    replies: HashMap<String, Value>,
    events: Vec<Value>,
    next: u64,
}
impl Client {
    fn start() -> TestResult<Self> {
        Self::config(EngineConfig {
            create_config: DatabaseConfig::fast_test_v4_1(),
            ..EngineConfig::default()
        })
    }
    fn config(config: EngineConfig) -> TestResult<Self> {
        Ok(Self {
            engine: Engine::with_config(config)?,
            replies: HashMap::new(),
            events: Vec::new(),
            next: 0,
        })
    }
    fn submit(&self, id: &str, method: &str, params: Value) -> TestResult {
        let request = Json(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}));
        assert_eq!(
            self.engine.submit(request.0.to_string().as_bytes()),
            Submit::Accepted
        );
        Ok(())
    }
    async fn next_message(&self) -> TestResult<Value> {
        let m = tokio::time::timeout(Duration::from_secs(10), self.engine.receive())
            .await?
            .ok_or("missing response")?;
        Ok(serde_json::from_slice(m.as_bytes())?)
    }
    async fn reply(&mut self, id: &str) -> TestResult<Value> {
        if let Some(reply) = self.replies.remove(id) {
            return Ok(reply);
        }
        loop {
            let value = self.next_message().await?;
            if value["id"] == id {
                return Ok(value);
            }
            if let Some(id) = value["id"].as_str() {
                self.replies.insert(id.into(), value);
            } else {
                self.events.push(value);
            }
        }
    }
    async fn event(&mut self, method: &str) -> TestResult<Value> {
        loop {
            if let Some(index) = self.events.iter().position(|v| v["method"] == method) {
                return Ok(self.events.remove(index));
            }
            let value = self.next_message().await?;
            if let Some(id) = value["id"].as_str() {
                self.replies.insert(id.into(), value);
            } else {
                self.events.push(value);
            }
        }
    }
    async fn call(&mut self, method: &str, params: Value) -> TestResult<Value> {
        let id = format!("c{}", self.next);
        self.next += 1;
        self.submit(&id, method, params)?;
        self.reply(&id).await
    }
    async fn result(&mut self, method: &str, params: Value) -> TestResult<Value> {
        let reply = self.call(method, params).await?;
        reply.get("result").cloned().ok_or_else(|| {
            format!("unexpected error for {method}: {}", reply["error"]["code"]).into()
        })
    }
    async fn negotiate(&mut self) -> TestResult {
        self.result("engine.negotiate",json!({"versions":[1],"capabilities":["engine","vault.basic","entry.reveal","platform.files","transfer.binary"]})).await?;
        Ok(())
    }
    async fn select(&mut self, file: Arc<MemoryFile>, mode: &str) -> TestResult<String> {
        self.submit(
            "select",
            "files.select",
            json!({"mode":mode,"purpose":"vault"}),
        )?;
        let event = self.event("platform.request").await?;
        let operation = event["params"]["payload"]["operationId"]
            .as_str()
            .ok_or("operation")?;
        let handle = self.engine.register_file(operation, file)?;
        let reply = self
            .result(
                "platform.reply",
                json!({"operationId":operation,"outcome":"ok","fileHandle":handle}),
            )
            .await?;
        assert_eq!(reply["accepted"], true);
        assert_eq!(self.reply("select").await?["result"]["fileHandle"], handle);
        Ok(handle)
    }
    async fn unlock(&mut self, file: Arc<MemoryFile>) -> TestResult<String> {
        let handle = self.select(file, "open").await?;
        let result = self
            .result(
                "vault.unlock",
                json!({"fileHandle":handle,"credentials":{"password":PASSWORD}}),
            )
            .await?;
        Ok(result["session"].as_str().ok_or("session")?.into())
    }
    async fn update(
        &mut self,
        session: &str,
        revision: u64,
        id: &str,
        title: &str,
    ) -> TestResult<Value> {
        self.call("entry.update",json!({"mutation":{"session":session,"expectedRevision":revision.to_string(),"mutationId":id},"entryId":ENTRY,"patch":{"title":title}})).await
    }
}

fn seed_file() -> TestResult<Arc<MemoryFile>> {
    let mut vault = VaultService::new();
    vault.create_with_config(
        "Synthetic",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password(PASSWORD),
    );
    let root = vault.database()?.root.uuid;
    let mut entry = Entry::new();
    entry.uuid = uuid::Uuid::parse_str(ENTRY)?;
    entry.set_plain_field(FIELD_TITLE, "Synthetic");
    entry.set_plain_field("UserName", "demo");
    entry.set_plain_field("URL", "https://example.invalid");
    entry.set_plain_field("Notes", "synthetic");
    entry.set_protected_field(FIELD_PASSWORD, "fixture-only-secret");
    vault.add_entry(root, entry)?;
    let file = Arc::new(MemoryFile::default());
    file.write_atomic(&vault.export_bytes()?, WriteMode::CreateNew)?;
    Ok(file)
}
fn error_code(reply: &Value) -> i64 {
    reply["error"]["code"].as_i64().unwrap_or_default()
}
async fn live() -> TestResult<(Client, Arc<MemoryFile>, String)> {
    let file = seed_file()?;
    let mut client = Client::start()?;
    client.negotiate().await?;
    let session = client.unlock(Arc::clone(&file)).await?;
    Ok((client, file, session))
}

#[tokio::test]
async fn real_vault_round_trip_preserves_history_and_protected_fields() -> TestResult {
    let (mut c, file, session) = live().await?;
    let search = c
        .result(
            "entries.search",
            json!({"session":session,"query":"Synthetic","filter":"all","limit":200}),
        )
        .await?;
    assert_eq!(search["entries"][0]["title"], "Synthetic");
    assert!(!search.to_string().contains("fixture-only-secret"));
    let details = c
        .result("entry.details", json!({"session":session,"entryId":ENTRY}))
        .await?;
    assert!(!details.to_string().contains("fixture-only-secret"));
    let reveal = c
        .result(
            "entry.reveal",
            json!({"session":session,"entryId":ENTRY,"field":"Password"}),
        )
        .await?;
    assert_eq!(reveal["value"], "fixture-only-secret");
    let update = c.update(&session, 1, MUTATION, "Changed").await?;
    assert_eq!(update["result"]["committedRevision"], "2");
    let duplicate = c.update(&session, 1, MUTATION, "Changed").await?;
    assert_eq!(update["result"], duplicate["result"]);
    let conflict = c.update(&session, 1, MUTATION, "Other").await?;
    assert_eq!(error_code(&conflict), -32008);
    let status = c
        .result(
            "mutation.status",
            json!({"session":session,"mutationId":MUTATION}),
        )
        .await?;
    assert_eq!(status["receipt"], update["result"]);
    c.result("vault.lock", json!({})).await?;
    let stale = c
        .call(
            "entry.reveal",
            json!({"session":session,"entryId":ENTRY,"field":"Password"}),
        )
        .await?;
    assert_eq!(error_code(&stale), -32003);
    let new_session = c.unlock(Arc::clone(&file)).await?;
    assert_ne!(session, new_session);
    let mut reopened = VaultService::new();
    reopened.open_bytes(
        &file.snapshot()?,
        MasterCredentials::from_password(PASSWORD),
    )?;
    let entry = reopened
        .database()?
        .find_entry(uuid::Uuid::parse_str(ENTRY)?)
        .ok_or("entry")?;
    assert_eq!(entry.title(), Some("Changed"));
    assert_eq!(entry.history.len(), 1);
    assert_eq!(entry.password(), Some("fixture-only-secret"));
    c.result("engine.shutdown", json!({})).await?;
    Ok(())
}

#[tokio::test]
async fn failed_save_recovery_lock_retry_and_no_duplicate_history() -> TestResult {
    let (mut c, file, session) = live().await?;
    file.fail.store(true, Ordering::SeqCst);
    let failed = c.update(&session, 1, MUTATION, "Changed").await?;
    assert_eq!(error_code(&failed), -32007);
    assert_eq!(failed["error"]["data"]["receipt"]["committedRevision"], "2");
    assert_eq!(failed["error"]["data"]["receipt"]["persistedRevision"], "1");
    let duplicate = c.update(&session, 1, MUTATION, "Changed").await?;
    assert_eq!(duplicate["error"], failed["error"]);
    let lock = c.call("vault.lock", json!({})).await?;
    assert_eq!(error_code(&lock), -32007);
    assert_eq!(
        c.result("engine.status", json!({})).await?["state"],
        "cleanupFailed"
    );
    let blocked = c
        .call("entry.details", json!({"session":session,"entryId":ENTRY}))
        .await?;
    assert_eq!(error_code(&blocked), -32003);
    let lock_again = c.call("vault.lock", json!({})).await?;
    assert_eq!(lock_again["error"]["data"]["receipt"]["session"], session);
    file.fail.store(false, Ordering::SeqCst);
    c.result("vault.lock", json!({})).await?;
    let mut reopened = VaultService::new();
    reopened.open_bytes(
        &file.snapshot()?,
        MasterCredentials::from_password(PASSWORD),
    )?;
    let entry = reopened
        .database()?
        .find_entry(uuid::Uuid::parse_str(ENTRY)?)
        .ok_or("entry")?;
    assert_eq!(entry.title(), Some("Changed"));
    assert_eq!(entry.history.len(), 1);
    Ok(())
}

#[tokio::test]
async fn lock_during_unlock_revokes_completion_and_waits_for_worker() -> TestResult {
    let file = seed_file()?;
    let mut c = Client::start()?;
    c.negotiate().await?;
    let handle = c.select(Arc::clone(&file), "open").await?;
    let hold = file.gate_read();
    c.submit(
        "unlock",
        "vault.unlock",
        json!({"fileHandle":handle,"credentials":{"password":PASSWORD}}),
    )?;
    hold.entered().await?;
    c.submit("lock", "vault.lock", json!({}))?;
    let status = c.result("engine.status", json!({})).await?;
    assert_eq!(status["state"], "locking");
    assert!(status["session"].is_null());
    drop(hold);
    assert_eq!(error_code(&c.reply("unlock").await?), -32006);
    assert_eq!(c.reply("lock").await?["result"]["state"], "locked");
    assert_eq!(
        c.result("engine.status", json!({})).await?["state"],
        "locked"
    );
    Ok(())
}

#[tokio::test]
async fn admitted_save_survives_cancel_and_lock_while_control_stays_responsive() -> TestResult {
    let (mut c, file, session) = live().await?;
    let hold = file.gate_write();
    c.submit("edit","entry.update",json!({"mutation":{"session":session,"expectedRevision":"1","mutationId":MUTATION},"entryId":ENTRY,"patch":{"title":"Admitted"}}))?;
    hold.entered().await?;
    let cancel = c
        .result("engine.cancel", json!({"requestId":"edit"}))
        .await?;
    assert_eq!(cancel["outcome"], "admitted");
    let pending = c
        .result(
            "mutation.status",
            json!({"session":session,"mutationId":MUTATION}),
        )
        .await?;
    assert_eq!(pending["state"], "pending");
    c.submit("lock", "vault.lock", json!({}))?;
    assert_eq!(
        c.result("engine.status", json!({})).await?["state"],
        "locking"
    );
    drop(hold);
    assert_eq!(error_code(&c.reply("edit").await?), -32006);
    c.reply("lock").await?;
    let mut reopened = VaultService::new();
    reopened.open_bytes(
        &file.snapshot()?,
        MasterCredentials::from_password(PASSWORD),
    )?;
    assert_eq!(
        reopened
            .database()?
            .find_entry(uuid::Uuid::parse_str(ENTRY)?)
            .and_then(Entry::title),
        Some("Admitted")
    );
    Ok(())
}

#[tokio::test]
async fn cleanup_failure_retries_after_decrypted_data_is_dropped() -> TestResult {
    let cleanup = Arc::new(NativeCleanup::default());
    let mut c = Client::config(EngineConfig {
        cleanup: cleanup.clone(),
        create_config: DatabaseConfig::fast_test_v4_1(),
        ..EngineConfig::default()
    })?;
    c.negotiate().await?;
    c.unlock(seed_file()?).await?;
    let gate = Arc::new(Gate::default());
    *cleanup.gate.lock().map_err(|_| "gate")? = Some(Arc::clone(&gate));
    let hold = Hold(gate);
    c.submit("lock", "vault.lock", json!({}))?;
    hold.entered().await?;
    assert!(!c.engine.shared.vault.run(|v| Ok(v.is_unlocked())).await?);
    cleanup.fail.store(true, Ordering::SeqCst);
    drop(hold);
    assert_eq!(error_code(&c.reply("lock").await?), -32012);
    cleanup.fail.store(false, Ordering::SeqCst);
    assert_eq!(c.result("vault.lock", json!({})).await?["state"], "locked");
    Ok(())
}

#[tokio::test]
async fn create_never_overwrites_and_create_outcomes_expire_on_lock() -> TestResult {
    let mut c = Client::start()?;
    c.negotiate().await?;
    let file = Arc::new(MemoryFile::default());
    let handle = c.select(Arc::clone(&file), "create").await?;
    let params = json!({"fileHandle":handle,"name":"Synthetic","credentials":{"password":PASSWORD},"mutationId":MUTATION});
    let created = c.result("vault.create", params.clone()).await?;
    assert_eq!(created["committedRevision"], "1");
    assert_eq!(created, c.result("vault.create", params.clone()).await?);
    c.result("vault.lock", json!({})).await?;
    assert_eq!(error_code(&c.call("vault.create", params).await?), -32009);
    let original = file.snapshot()?;
    let handle = c.select(Arc::clone(&file), "create").await?;
    let reply=c.call("vault.create",json!({"fileHandle":handle,"name":"Replacement","credentials":{"password":"other"},"mutationId":"synthetic_mutation_00002"})).await?;
    assert_eq!(error_code(&reply), -32603);
    assert_eq!(*original, *file.snapshot()?);
    assert_eq!(
        c.result("engine.status", json!({})).await?["state"],
        "locked"
    );
    Ok(())
}

#[tokio::test]
async fn file_capabilities_validate_generation_role_deadline_and_single_use() -> TestResult {
    let clock = Arc::new(FakeClock::default());
    let mut c = Client::config(EngineConfig {
        clock: clock.clone(),
        create_config: DatabaseConfig::fast_test_v4_1(),
        ..EngineConfig::default()
    })?;
    c.negotiate().await?;
    let invented = c
        .call(
            "vault.unlock",
            json!({"fileHandle":"synthetic_file_handle_001","credentials":{"password":PASSWORD}}),
        )
        .await?;
    assert_eq!(error_code(&invented), -32602);
    c.submit(
        "picker",
        "files.select",
        json!({"mode":"open","purpose":"vault"}),
    )?;
    let event = c.event("platform.request").await?;
    let op = event["params"]["payload"]["operationId"]
        .as_str()
        .ok_or("op")?;
    let file = seed_file()?;
    let handle = c.engine.register_file(op, file.clone())?;
    assert!(c.engine.register_file(op, file.clone()).is_err());
    let cancel = c
        .result(
            "platform.reply",
            json!({"operationId":op,"outcome":"cancelled"}),
        )
        .await?;
    assert_eq!(cancel["accepted"], true);
    assert_eq!(error_code(&c.reply("picker").await?), -32011);
    assert_eq!(
        c.result(
            "platform.reply",
            json!({"operationId":op,"outcome":"ok","fileHandle":handle})
        )
        .await?["accepted"],
        false
    );
    c.submit(
        "expired",
        "files.select",
        json!({"mode":"open","purpose":"vault"}),
    )?;
    let e = c.event("platform.request").await?;
    let id = e["params"]["payload"]["operationId"]
        .as_str()
        .ok_or("operation")?;
    clock.0.store(31, Ordering::SeqCst);
    c.result("engine.status", json!({})).await?;
    assert!(c.engine.register_file(id, file.clone()).is_err());
    assert_eq!(error_code(&c.reply("expired").await?), -32006);
    let handle = c.select(file, "open").await?;
    c.result("vault.lock", json!({})).await?;
    assert_eq!(
        error_code(
            &c.call(
                "vault.unlock",
                json!({"fileHandle":handle,"credentials":{"password":PASSWORD}})
            )
            .await?
        ),
        -32602
    );
    Ok(())
}

#[tokio::test]
async fn keyfile_binary_upload_bounds_consumption_expiry_and_lock_cleanup() -> TestResult {
    let clock = Arc::new(FakeClock::default());
    let mut c = Client::config(EngineConfig {
        clock: clock.clone(),
        create_config: DatabaseConfig::fast_test_v4_1(),
        ..EngineConfig::default()
    })?;
    c.negotiate().await?;
    let begin = c
        .result(
            "transfer.begin",
            json!({"purpose":"keyfile","direction":"upload","bytes":3}),
        )
        .await?;
    let id = begin["transferId"].as_str().ok_or("transfer")?;
    assert_eq!(c.engine.write_binary(id, 0, &[1, 2, 3]), Ok(3));
    assert_eq!(
        c.result("transfer.finish", json!({"transferId":id}))
            .await?["bytes"],
        3
    );
    assert_eq!(
        &*c.engine
            .shared
            .state()
            .transfers
            .consume(id, 0, clock.now())
            .map_err(|_| "consume")?,
        &[1, 2, 3]
    );
    assert!(
        c.engine
            .shared
            .state()
            .transfers
            .consume(id, 0, clock.now())
            .is_err()
    );
    let begin = c
        .result(
            "transfer.begin",
            json!({"purpose":"keyfile","direction":"upload","bytes":3}),
        )
        .await?;
    let id = begin["transferId"].as_str().ok_or("transfer")?;
    assert_eq!(
        c.engine.write_binary(id, 1, &[1]),
        Err(BinaryError::Invalid)
    );
    assert!(!c.engine.shared.state().transfers.0.contains_key(id));
    let begin = c
        .result(
            "transfer.begin",
            json!({"purpose":"keyfile","direction":"upload","bytes":3}),
        )
        .await?;
    let id = begin["transferId"].as_str().ok_or("transfer")?;
    clock.0.store(30, Ordering::SeqCst);
    assert_eq!(
        c.engine.write_binary(id, 0, &[1]),
        Err(BinaryError::Invalid)
    );
    let begin = c
        .result(
            "transfer.begin",
            json!({"purpose":"keyfile","direction":"upload","bytes":3}),
        )
        .await?;
    let id = begin["transferId"].as_str().ok_or("transfer")?;
    c.result("vault.lock", json!({})).await?;
    assert_eq!(
        c.engine.write_binary(id, 0, &[1]),
        Err(BinaryError::Invalid)
    );
    assert!(c.engine.shared.state().transfers.0.is_empty());
    let unsupported=c.call("transfer.begin",json!({"session":"synthetic_session_000001","purpose":"attachmentImport","direction":"upload","bytes":3})).await?;
    assert_ne!(error_code(&unsupported), 0);
    Ok(())
}

#[tokio::test]
async fn protected_standard_fields_cannot_be_searched_or_returned_as_metadata() -> TestResult {
    let (mut c, _file, session) = live().await?;
    c.engine
        .shared
        .vault
        .run(|v| {
            v.update_entry(
                uuid::Uuid::parse_str(ENTRY)
                    .map_err(|_| mykeepass_core::VaultError::WorkerFailed)?,
                |e| {
                    e.set_protected_field("Notes", "hidden-note");
                    e.set_protected_field(FIELD_TITLE, "hidden-title");
                    e.set_protected_field("UserName", "hidden-user");
                },
            )
        })
        .await?;
    for query in [
        "hidden-note",
        "hidden-title",
        "hidden-user",
        "fixture-only-secret",
    ] {
        let result = c
            .result(
                "entries.search",
                json!({"session":session,"query":query,"filter":"all","limit":10}),
            )
            .await?;
        assert_eq!(result["entries"], json!([]));
    }
    let details = c
        .result("entry.details", json!({"session":session,"entryId":ENTRY}))
        .await?;
    let encoded = details.to_string();
    for secret in [
        "hidden-note",
        "hidden-title",
        "hidden-user",
        "fixture-only-secret",
    ] {
        assert!(!encoded.contains(secret));
    }
    Ok(())
}

#[tokio::test]
async fn reserved_control_progress_shutdown_drains_every_accepted_submission() -> TestResult {
    let engine = Engine::unstarted(EngineConfig::default());
    for n in 0..32 {
        let value =
            json!({"jsonrpc":"2.0","id":format!("n{n}"),"method":"no.such.method","params":{}});
        assert_eq!(
            engine.submit(value.to_string().as_bytes()),
            Submit::Accepted
        );
    }
    assert_eq!(
        engine.submit(br#"{"jsonrpc":"2.0","id":"full","method":"no.such.method","params":{}}"#),
        Submit::Backpressure
    );
    assert_eq!(
        engine.submit(br#"{"jsonrpc":"2.0","id":"stop","method":"engine.shutdown","params":{}}"#),
        Submit::Accepted
    );
    let shared = Arc::clone(&engine.shared);
    let actor = tokio::spawn(run(shared));
    let mut count = 0;
    while let Some(_message) =
        tokio::time::timeout(Duration::from_secs(10), engine.receive()).await?
    {
        count += 1;
    }
    assert_eq!(count, 34); // 33 replies plus the final locked event.
    assert_eq!(engine.shared.state().counts, [0, 0]);
    assert_eq!(engine.shared.state().bytes, [0, 0]);
    drop(engine);
    actor.await?;
    Ok(())
}

#[tokio::test]
async fn active_duplicate_ids_reject_at_submit_even_if_first_reply_is_drained() -> TestResult {
    let engine = Engine::unstarted(EngineConfig::default());
    let bytes = br#"{"jsonrpc":"2.0","id":"duplicate","method":"engine.status","params":{}}"#;
    assert_eq!(engine.submit(bytes), Submit::Accepted);
    assert_eq!(engine.submit(bytes), Submit::Accepted);
    let shared = Arc::clone(&engine.shared);
    let actor = tokio::spawn(run(shared));
    let mut replies = Vec::new();
    for _ in 0..2 {
        let m = engine.receive().await.ok_or("reply")?;
        replies.push(serde_json::from_slice::<Value>(m.as_bytes())?);
    }
    assert_eq!(replies.iter().filter(|v| v["id"] == "duplicate").count(), 1);
    assert_eq!(
        replies
            .iter()
            .filter(|v| v["id"].is_null() && error_code(v) == -32600)
            .count(),
        1
    );
    drop(engine);
    actor.await?;
    Ok(())
}
