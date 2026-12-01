//! Execute every M0 scenario against the actual dispatcher. Setup is explicit;
//! only opaque handles, group UUIDs and prelude-relative counters are rebound.
use super::*;

struct Bindings {
    tokens: HashMap<String, String>,
    root: String,
    sequence_offset: i64,
    revision_offset: i64,
}
impl Bindings {
    fn new() -> Self {
        Self {
            tokens: HashMap::new(),
            root: String::new(),
            sequence_offset: 0,
            revision_offset: 0,
        }
    }
    fn bind(&mut self, symbol: &str, actual: &str) {
        self.tokens.insert(symbol.into(), actual.into());
    }
    fn value(&self, value: &Value) -> Value {
        fn visit(bindings: &Bindings, key: &str, value: &Value) -> Value {
            match value {
                Value::String(s) => {
                    if let Some(actual) = bindings.tokens.get(s) {
                        return json!(actual);
                    }
                    if ["groupId", "rootGroupId"].contains(&key) && !bindings.root.is_empty() {
                        return json!(bindings.root);
                    }
                    if key == "sequence"
                        && let Ok(n) = s.parse::<i64>()
                    {
                        return json!((n + bindings.sequence_offset).to_string());
                    }
                    if [
                        "revision",
                        "committedRevision",
                        "persistedRevision",
                        "expectedRevision",
                    ]
                    .contains(&key)
                        && let Ok(n) = s.parse::<i64>()
                    {
                        return json!((n + bindings.revision_offset).to_string());
                    }
                    value.clone()
                }
                Value::Array(a) => Value::Array(a.iter().map(|v| visit(bindings, "", v)).collect()),
                Value::Object(o) => Value::Object(
                    o.iter()
                        .map(|(k, v)| (k.clone(), visit(bindings, k, v)))
                        .collect(),
                ),
                _ => value.clone(),
            }
        }
        visit(self, "", value)
    }
}
fn messages(case: &Value) -> TestResult<&Vec<Value>> {
    case["messages"].as_array().ok_or_else(|| "messages".into())
}
fn fixture_request(case: &Value, method: &str) -> TestResult<Value> {
    messages(case)?
        .iter()
        .find(|m| m["method"] == method)
        .cloned()
        .ok_or_else(|| "fixture request".into())
}
fn expected_reply(case: &Value, id: &str) -> TestResult<Value> {
    messages(case)?
        .iter()
        .find(|m| m["id"] == id && m.get("method").is_none())
        .cloned()
        .ok_or_else(|| "expected response".into())
}
fn expected_event(case: &Value, method: &str) -> TestResult<Value> {
    messages(case)?
        .iter()
        .find(|m| m["method"] == method && m.get("id").is_none())
        .cloned()
        .ok_or_else(|| "expected event".into())
}
fn assert_reply(case: &Value, bindings: &Bindings, id: &str, actual: &Value) -> TestResult {
    assert_eq!(
        *actual,
        bindings.value(&expected_reply(case, id)?),
        "scenario {}",
        case["name"]
    );
    Ok(())
}
fn submit_fixture(
    c: &Client,
    case: &Value,
    bindings: &Bindings,
    method: &str,
) -> TestResult<String> {
    let request = bindings.value(&fixture_request(case, method)?);
    let id = request["id"].as_str().ok_or("id")?;
    c.submit(id, method, request["params"].clone())?;
    Ok(id.into())
}
async fn execute_request(
    c: &mut Client,
    case: &Value,
    bindings: &Bindings,
    method: &str,
) -> TestResult<Value> {
    let id = submit_fixture(c, case, bindings, method)?;
    let reply = c.reply(&id).await?;
    assert_reply(case, bindings, &id, &reply)?;
    Ok(reply)
}
async fn expect_event(
    c: &mut Client,
    case: &Value,
    bindings: &Bindings,
    method: &str,
) -> TestResult<Value> {
    let event = c.event(method).await?;
    assert_eq!(
        event,
        bindings.value(&expected_event(case, method)?),
        "scenario {}",
        case["name"]
    );
    Ok(event)
}

#[tokio::test]
async fn every_shared_scenario_executes_against_the_dispatcher() -> TestResult {
    let corpus: Value =
        serde_json::from_str(include_str!("../../../protocol/v1/fixtures/cases.json"))?;
    for case in corpus["scenarios"].as_array().ok_or("scenarios")? {
        execute_scenario(case).await?;
    }
    Ok(())
}
async fn setup(case: &Value) -> TestResult<(Client, Arc<MemoryFile>, Bindings)> {
    let name = case["name"].as_str().ok_or("name")?;
    let mut c = Client::start()?;
    let mut bindings = Bindings::new();
    let file = seed_file()?;
    if ["negotiate", "unsupported-version", "shutdown"].contains(&name) {
        return Ok((c, file, bindings));
    }
    c.negotiate().await?;
    if ["create", "unlock", "lock-during-unlock"].contains(&name) {
        let file = if name == "create" {
            Arc::new(MemoryFile::default())
        } else {
            file
        };
        let handle = c
            .select(
                file.clone(),
                if name == "create" { "create" } else { "open" },
            )
            .await?;
        bindings.bind("synthetic_file_handle_001", &handle);
        return Ok((c, file, bindings));
    }
    if [
        "platform-user-cancel",
        "scoped-file-selection",
        "binary-upload",
        "transfer-abort",
    ]
    .contains(&name)
    {
        return Ok((c, file, bindings));
    }
    let session = c.unlock(file.clone()).await?;
    bindings.bind("synthetic_session_000001", &session);
    let snapshot = c
        .result("vault.snapshot", json!({"session":session}))
        .await?;
    bindings.root = snapshot["rootGroupId"].as_str().ok_or("root")?.into();
    if ["metadata-search", "details-redact-protected"].contains(&name) {
        bindings.revision_offset = -1;
    }
    Ok((c, file, bindings))
}
async fn execute_scenario(case: &Value) -> TestResult {
    let name = case["name"].as_str().ok_or("name")?;
    let (mut c, file, mut b) = setup(case).await?;
    match name {
        "negotiate" | "unsupported-version" => {
            execute_request(&mut c, case, &b, "engine.negotiate").await?;
        }
        "shutdown" => {
            execute_request(&mut c, case, &b, "engine.shutdown").await?;
        }
        "create" | "unlock" => opening_fixture(case, &mut c, &mut b).await?,
        "metadata-search" => {
            execute_request(&mut c, case, &b, "entries.search").await?;
        }
        "details-redact-protected" => {
            execute_request(&mut c, case, &b, "entry.details").await?;
        }
        "explicit-reveal" | "private-key-export-denied" => {
            execute_request(&mut c, case, &b, "entry.reveal").await?;
        }
        "save-failure-recovery" => {
            file.fail.store(true, Ordering::SeqCst);
            execute_request(&mut c, case, &b, "entry.update").await?;
            file.fail.store(false, Ordering::SeqCst);
            execute_request(&mut c, case, &b, "vault.save").await?;
            let mut reopened = VaultService::new();
            reopened.open_bytes(
                &file.snapshot()?,
                MasterCredentials::from_password(PASSWORD),
            )?;
            assert_eq!(
                reopened
                    .database()?
                    .find_entry(uuid::Uuid::parse_str(ENTRY)?)
                    .ok_or("entry")?
                    .history
                    .len(),
                1
            );
        }
        "duplicate-mutation" => duplicate_fixture(case, &mut c, &file, &b).await?,
        "revision-conflict" => {
            let session = b
                .tokens
                .get("synthetic_session_000001")
                .ok_or("session")?
                .clone();
            c.update(&session, 1, "precondition_mutation_0001", "Existing")
                .await?;
            execute_request(&mut c, case, &b, "entry.update").await?;
        }
        "stale-session" => {
            c.result("vault.lock", json!({})).await?;
            execute_request(&mut c, case, &b, "entry.details").await?;
        }
        "lock-during-unlock" => unlock_race_fixture(case, &mut c, &file, &mut b).await?,
        "lock-during-search" => lock_search(case, &mut c, &mut b).await?,
        "cancel-admitted-save" | "mutation-pending" => {
            admitted_fixture(case, &mut c, &file, &b).await?;
        }
        "platform-user-cancel" | "scoped-file-selection" => {
            platform_fixture(case, &mut c, &file, &mut b).await?;
        }
        "event-overflow" => overflow_fixture(case, &mut c, &mut b).await?,
        "queue-full" => queue_fixture(case, &mut c, &file, &b).await?,
        "binary-upload" => {
            let id = submit_fixture(&c, case, &b, "transfer.begin")?;
            let reply = c.reply(&id).await?;
            let transfer = reply["result"]["transferId"].as_str().ok_or("transfer")?;
            b.bind("synthetic_transfer_00001", transfer);
            assert_reply(case, &b, &id, &reply)?;
            assert_eq!(c.engine.write_binary(transfer, 0, &[1, 2, 3]), Ok(3));
            execute_request(&mut c, case, &b, "transfer.finish").await?;
            let generation = c.engine.shared.state().generation;
            assert_eq!(
                &*c.engine
                    .shared
                    .state()
                    .transfers
                    .consume(transfer, generation, Duration::ZERO)
                    .map_err(|_| "consume")?,
                &[1, 2, 3]
            );
        }
        "transfer-abort" => {
            let begin = c
                .result(
                    "transfer.begin",
                    json!({"purpose":"keyfile","direction":"upload","bytes":3}),
                )
                .await?;
            let transfer = begin["transferId"].as_str().ok_or("transfer")?;
            b.bind("synthetic_transfer_00001", transfer);
            execute_request(&mut c, case, &b, "transfer.abort").await?;
            assert!(c.engine.shared.state().transfers.0.is_empty());
        }
        _ => return Err(format!("unimplemented shared scenario: {name}").into()),
    }
    Ok(())
}
async fn lock_search(case: &Value, c: &mut Client, b: &mut Bindings) -> TestResult {
    b.sequence_offset = i64::try_from(c.engine.shared.state().sequence)? - 2;
    let gate = Arc::new(Gate::default());
    let hold = Hold(Arc::clone(&gate));
    let vault = c.engine.shared.vault.clone();
    let blocker = tokio::spawn(async move {
        vault
            .run(move |_| {
                gate.hit();
                Ok(())
            })
            .await
    });
    hold.entered().await?;
    let id = submit_fixture(c, case, b, "entries.search")?;
    c.result("engine.status", json!({})).await?;
    let lock_id = submit_fixture(c, case, b, "vault.lock")?;
    assert_eq!(
        c.result("engine.status", json!({})).await?["state"],
        "locking"
    );
    drop(hold);
    blocker.await??;
    assert_reply(case, b, &id, &c.reply(&id).await?)?;
    assert_reply(case, b, &lock_id, &c.reply(&lock_id).await?)?;
    expect_event(c, case, b, "vault.locked").await?;
    Ok(())
}
async fn admitted_fixture(
    case: &Value,
    c: &mut Client,
    file: &Arc<MemoryFile>,
    b: &Bindings,
) -> TestResult {
    let session = b.tokens.get("synthetic_session_000001").ok_or("session")?;
    let save = case["name"] == "cancel-admitted-save";
    if save {
        c.update(session, 1, "precondition_mutation_0001", "Prepared")
            .await?;
    }
    let hold = file.gate_write();
    let parent = if save {
        submit_fixture(c, case, b, "vault.save")?
    } else {
        c.submit("pending-write","entry.update",json!({"mutation":{"session":session,"expectedRevision":"1","mutationId":MUTATION},"entryId":ENTRY,"patch":{"title":"Pending"}}))?;
        "pending-write".into()
    };
    hold.entered().await?;
    execute_request(
        c,
        case,
        b,
        if save {
            "engine.cancel"
        } else {
            "mutation.status"
        },
    )
    .await?;
    drop(hold);
    let reply = c.reply(&parent).await?;
    if save {
        assert_reply(case, b, &parent, &reply)?;
    } else {
        assert_eq!(reply["result"]["committedRevision"], "2");
    }
    Ok(())
}
async fn platform_fixture(
    case: &Value,
    c: &mut Client,
    file: &Arc<MemoryFile>,
    b: &mut Bindings,
) -> TestResult {
    let selection = case["name"] == "scoped-file-selection";
    let parent = if selection {
        submit_fixture(c, case, b, "files.select")?
    } else {
        c.submit(
            "native-parent",
            "files.select",
            json!({"mode":"open","purpose":"vault"}),
        )?;
        "native-parent".into()
    };
    let event = c.event("platform.request").await?;
    let operation = event["params"]["payload"]["operationId"]
        .as_str()
        .ok_or("op")?;
    b.bind("synthetic_operation_001", operation);
    assert_eq!(event, b.value(&expected_event(case, "platform.request")?));
    if selection {
        let handle = c.engine.register_file(operation, file.clone())?;
        b.bind("synthetic_file_handle_001", &handle);
    }
    execute_request(c, case, b, "platform.reply").await?;
    let reply = c.reply(&parent).await?;
    if selection {
        assert_reply(case, b, &parent, &reply)?;
    } else {
        assert_eq!(error_code(&reply), -32011);
    }
    Ok(())
}
async fn overflow_fixture(case: &Value, c: &mut Client, b: &mut Bindings) -> TestResult {
    let session = b
        .tokens
        .get("synthetic_session_000001")
        .ok_or("session")?
        .clone();
    c.update(&session, 1, "precondition_mutation_0001", "Changed")
        .await?;
    c.event("vault.changed").await?;
    b.sequence_offset = i64::try_from(c.engine.shared.state().sequence)?;
    {
        let mut s = c.engine.shared.state();
        let generation = s.generation;
        emit(
            &mut s,
            "vault.changed",
            json!({"context":domain::context(&session,2)}),
            Some(generation),
            None,
        );
    }
    expect_event(c, case, b, "vault.changed").await?;
    {
        let mut s = c.engine.shared.state();
        let generation = s.generation;
        for _ in 0..139 {
            emit(
                &mut s,
                "vault.changed",
                json!({"context":domain::context(&session,2)}),
                Some(generation),
                None,
            );
        }
    }
    expect_event(c, case, b, "engine.reconcile").await?;
    execute_request(c, case, b, "engine.status").await?;
    execute_request(c, case, b, "vault.snapshot").await?;
    Ok(())
}
async fn queue_fixture(
    case: &Value,
    c: &mut Client,
    file: &Arc<MemoryFile>,
    b: &Bindings,
) -> TestResult {
    let session = b.tokens.get("synthetic_session_000001").ok_or("session")?;
    let hold = file.gate_write();
    c.submit("blocker","vault.save",json!({"mutation":{"session":session,"expectedRevision":"1","mutationId":"precondition_mutation_0001"}}))?;
    hold.entered().await?;
    for n in 0..16 {
        c.submit(
            &format!("queued{n}"),
            "entry.details",
            json!({"session":session,"entryId":ENTRY}),
        )?;
    }
    c.result("engine.status", json!({})).await?;
    execute_request(c, case, b, "entry.details").await?;
    drop(hold);
    c.reply("blocker").await?;
    for n in 0..16 {
        c.reply(&format!("queued{n}")).await?;
    }
    Ok(())
}

async fn opening_fixture(case: &Value, c: &mut Client, b: &mut Bindings) -> TestResult {
    let name = case["name"].as_str().ok_or("name")?;
    let method = if name == "create" {
        "vault.create"
    } else {
        "vault.unlock"
    };
    let id = submit_fixture(c, case, b, method)?;
    let reply = c.reply(&id).await?;
    b.bind(
        "synthetic_session_000001",
        reply["result"]["session"]
            .as_str()
            .ok_or("published session")?,
    );
    if name == "unlock" {
        b.revision_offset = -1;
    }
    assert_reply(case, b, &id, &reply)?;

    Ok(())
}

async fn duplicate_fixture(
    case: &Value,
    c: &mut Client,
    file: &MemoryFile,
    b: &Bindings,
) -> TestResult {
    for request in messages(case)?.iter().filter(|m| m.get("method").is_some()) {
        let request = b.value(request);
        let id = request["id"].as_str().ok_or("id")?;
        c.submit(id, "entry.update", request["params"].clone())?;
        assert_reply(case, b, id, &c.reply(id).await?)?;
    }
    let mut reopened = VaultService::new();
    reopened.open_bytes(
        &file.snapshot()?,
        MasterCredentials::from_password(PASSWORD),
    )?;
    assert_eq!(
        reopened
            .database()?
            .find_entry(uuid::Uuid::parse_str(ENTRY)?)
            .ok_or("entry")?
            .history
            .len(),
        1
    );

    Ok(())
}

async fn unlock_race_fixture(
    case: &Value,
    c: &mut Client,
    file: &MemoryFile,
    b: &mut Bindings,
) -> TestResult {
    b.sequence_offset = i64::try_from(c.engine.shared.state().sequence)?;
    let hold = file.gate_read();
    let id = submit_fixture(c, case, b, "vault.unlock")?;
    hold.entered().await?;
    let lock_id = submit_fixture(c, case, b, "vault.lock")?;
    assert_eq!(
        c.result("engine.status", json!({})).await?["state"],
        "locking"
    );
    drop(hold);
    assert_reply(case, b, &id, &c.reply(&id).await?)?;
    assert_reply(case, b, &lock_id, &c.reply(&lock_id).await?)?;
    expect_event(c, case, b, "vault.locked").await?;

    Ok(())
}
