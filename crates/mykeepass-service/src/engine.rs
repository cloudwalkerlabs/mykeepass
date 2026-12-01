use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
    thread::JoinHandle,
};

use serde_json::{Value, json};
use tokio::sync::Notify;
use zeroize::Zeroizing;

use crate::{
    model::Command,
    wire::{self, Failure, Request, Text},
};

const JSON_BYTES: usize = 262_144;
// Reserve 64 KiB for the fixed-size control events inside the 16 MiB cap.
const NORMAL_BYTES: usize = 14 * 1024 * 1024 - 64 * 1024;
const CONTROL_BYTES: usize = 2 * 1024 * 1024;

/// Synchronous transport admission. Rejected submissions have no response and
/// no effects; drain reception before retrying backpressure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Submit {
    Accepted,
    Backpressure,
    InvalidSize,
    Stopped,
}

/// Owned UTF-8 JSON message. Drop wipes the allocation. Debug always redacts.
pub struct Message(Zeroizing<Vec<u8>>);
impl Message {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Message([REDACTED])")
    }
}

struct Job {
    bytes: Zeroizing<Vec<u8>>,
    control: bool,
    reserved: usize,
}
struct Reply {
    message: Message,
    control: bool,
    reserved: usize,
    id: Option<Text<1, 128>>,
}
#[derive(Default)]
struct State {
    normal: VecDeque<Job>,
    control: VecDeque<Job>,
    replies: VecDeque<Reply>,
    events: VecDeque<Message>,
    counts: [usize; 2],
    bytes: [usize; 2],
    ids: HashSet<Text<1, 128>>,
    negotiated: bool,
    stopped: bool,
    destroyed: bool,
    sequence: u64,
}
struct Shared {
    state: Mutex<State>,
    work: Notify,
    ready: Notify,
}
impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        // No user callbacks or fallible domain code executes while holding this
        // lock. Poison still permits teardown rather than stranding receivers.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Owns one runtime on a dedicated thread. Construction and destruction belong
/// on a shell lifecycle worker; submission never executes domain work. A single
/// receiver drains replies asynchronously; request slots remain reserved until
/// reception, so a stalled consumer cannot create an unbounded result queue.
pub struct Engine {
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}
impl Engine {
    /// Creates an explicitly owned runtime; no ambient executor is required.
    /// # Errors
    /// Returns a sanitized OS error if the runtime or thread cannot be created.
    pub fn start() -> std::io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            work: Notify::new(),
            ready: Notify::new(),
        });
        let owned = Arc::clone(&shared);
        let worker = std::thread::Builder::new()
            .name("mykeepass-service".into())
            .spawn(move || {
                runtime.block_on(run(&owned));
            })?;
        Ok(Self {
            shared,
            worker: Some(worker),
        })
    }

    /// Copies a bounded message and reserves its terminal response before
    /// returning. Lane routing only inspects a borrowed method string; strict
    /// parsing, validation and dispatch run on the engine thread.
    #[must_use]
    pub fn submit(&self, bytes: &[u8]) -> Submit {
        if bytes.len() > JSON_BYTES {
            return Submit::InvalidSize;
        }
        let control = wire::is_control(bytes);
        let lane = usize::from(control);
        let reserved = bytes.len() + if control { 4096 } else { JSON_BYTES };
        let mut state = self.shared.state();
        if state.stopped || state.destroyed {
            return Submit::Stopped;
        }
        let (count, budget) = if control {
            (8, CONTROL_BYTES)
        } else {
            (32, NORMAL_BYTES)
        };
        if state.counts[lane] >= count || state.bytes[lane] + reserved > budget {
            return Submit::Backpressure;
        }
        state.counts[lane] += 1;
        state.bytes[lane] += reserved;
        let job = Job {
            bytes: Zeroizing::new(bytes.to_vec()),
            control,
            reserved,
        };
        if control {
            state.control.push_back(job);
        } else {
            state.normal.push_back(job);
        }
        drop(state);
        self.shared.work.notify_one();
        Submit::Accepted
    }

    /// Returns the next owned response/event, or None after stopped and drained.
    /// Cancellation of this await does not consume a message or cancel a request.
    pub async fn receive(&self) -> Option<Message> {
        loop {
            // One receiver is the documented transport contract. notify_one
            // retains a permit if the worker completes before this await.
            let notified = self.shared.ready.notified();
            {
                let mut state = self.shared.state();
                if let Some(reply) = state.replies.pop_front() {
                    let lane = usize::from(reply.control);
                    state.counts[lane] -= 1;
                    state.bytes[lane] -= reply.reserved;
                    if let Some(id) = reply.id {
                        state.ids.remove(&id);
                    }
                    return Some(reply.message);
                }
                if let Some(event) = state.events.pop_front() {
                    return Some(event);
                }
                if (state.stopped && state.counts == [0, 0]) || state.destroyed {
                    return None;
                }
            }
            notified.await;
        }
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        self.shared.state().destroyed = true;
        self.shared.work.notify_one();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

async fn run(shared: &Shared) {
    loop {
        let notified = shared.work.notified();
        let job = {
            let mut state = shared.state();
            if state.destroyed {
                return;
            }
            state
                .control
                .pop_front()
                .or_else(|| state.normal.pop_front())
        };
        if let Some(job) = job {
            let request = wire::parse(&job.bytes);
            let mut state = shared.state();
            let (id, message) = match request {
                Ok(request) if state.ids.contains(&request.id) => {
                    (None, error(Failure::new(-32_600, "invalidRequest")))
                }
                Ok(request) => {
                    state.ids.insert(request.id.clone());
                    let id = Some(request.id.clone());
                    let message = if state.stopped {
                        error(Failure {
                            id: id.clone(),
                            code: -32_006,
                            kind: "cancelled",
                        })
                    } else {
                        dispatch(&mut state, request)
                    };
                    (id, message)
                }
                Err(mut failure) => {
                    if let Some(id) = &failure.id
                        && !state.ids.insert(id.clone())
                    {
                        failure = Failure::new(-32600, "invalidRequest");
                    }
                    (failure.id.clone(), error(failure))
                }
            };
            state.replies.push_back(Reply {
                message,
                control: job.control,
                reserved: job.reserved,
                id,
            });
            drop(state);
            shared.ready.notify_one();
        } else {
            notified.await;
        }
    }
}

fn dispatch(state: &mut State, request: Request) -> Message {
    let Request { id, command } = request;
    let fail = |code, kind| {
        error(Failure {
            id: Some(id.clone()),
            code,
            kind,
        })
    };
    let result = match command {
        Command::EngineNegotiate(params) => {
            if state.negotiated {
                return fail(-32_600, "invalidRequest");
            }
            if !params.versions.0.iter().any(|version| version.0 == 1) {
                return fail(-32_001, "unsupportedVersion");
            }
            state.negotiated = true;
            // Engine controls are intrinsic. Advertise no domain capabilities
            // until their complete worker + revocation semantics are available.
            let capabilities: Vec<&str> = if params.capabilities.0.iter().any(|c| c.0 == "engine") {
                vec!["engine"]
            } else {
                vec![]
            };
            json!({"version":1,"capabilities":capabilities,"limits":{
                "jsonBytes":262_144,"normalRequests":32,"controlRequests":8,
                "events":128,"chunkBytes":65_536,"transferBytes":33_554_432}})
        }
        Command::EngineStatus(_) => {
            json!({"state":"locked","session":null,"revision":null,"sequence":state.sequence.to_string()})
        }
        Command::EngineCancel(params) => {
            let outcome = if state.ids.contains(&params.request_id) {
                "completed"
            } else if cancel_queued(state, &params.request_id) {
                "cancelled"
            } else {
                "unknown"
            };
            json!({"outcome":outcome})
        }
        Command::EngineShutdown(_) => {
            // There are no domain/platform workers in this foundation. Queued
            // accepted work is completed as cancelled, never silently dropped.
            state.stopped = true;
            json!({"state":"stopped"})
        }
        Command::VaultLock(_) => {
            let Some(next) = state.sequence.checked_add(1) else {
                state.stopped = true;
                return fail(-32_603, "internal");
            };
            state.sequence = next;
            emit_locked(state);
            json!({"state":"locked","sequence":state.sequence.to_string()})
        }
        _ if !state.negotiated => return fail(-32_002, "notNegotiated"),
        _ => return fail(-32_010, "capabilityMissing"),
    };
    encode(&json!({"jsonrpc":"2.0","id":id.0,"result":result}))
}

fn cancel_queued(state: &mut State, target: &Text<1, 128>) -> bool {
    // Strict parsing prevents cancellation from trusting an invalid envelope or
    // a duplicate key. At most 40 bounded inputs can be inspected.
    for queue in [&mut state.normal, &mut state.control] {
        if let Some(index) = queue
            .iter()
            .position(|job| wire::parse(&job.bytes).is_ok_and(|request| request.id == *target))
            && let Some(job) = queue.remove(index)
        {
            let unique = !state.ids.contains(target);
            if unique {
                state.ids.insert(target.clone());
            }
            let failure = if unique {
                Failure {
                    id: Some(target.clone()),
                    code: -32_006,
                    kind: "cancelled",
                }
            } else {
                Failure::new(-32_600, "invalidRequest")
            };
            state.replies.push_back(Reply {
                message: error(failure),
                control: job.control,
                reserved: job.reserved,
                id: unique.then(|| target.clone()),
            });
            return true;
        }
    }
    false
}

fn emit_locked(state: &mut State) {
    // Never lose responses to event overflow. A single coalesced marker carries
    // the current watermark; lock is authoritative independent of notification.
    if state.events.len() == 128 {
        if let Some(index) = state.events.iter().position(|event| {
            serde_json::from_slice::<Value>(event.as_bytes())
                .is_ok_and(|value| value["method"] == "engine.reconcile")
        }) {
            state.events.remove(index);
        } else {
            state.events.pop_front();
        }
        state.events.push_back(encode(
            &json!({"jsonrpc":"2.0","method":"engine.reconcile","params":{
            "sequence":state.sequence.to_string(),"payload":{"reason":"overflow"}}}),
        ));
    } else {
        state.events.push_back(encode(&json!({"jsonrpc":"2.0","method":"vault.locked","params":{
            "sequence":state.sequence.to_string(),"payload":{"reason":"user","revokedSession":null}}})));
    }
}

fn error(failure: Failure) -> Message {
    let Failure { id, code, kind } = failure;
    encode(
        &json!({"jsonrpc":"2.0","id":id.as_ref().map(|id| &id.0),"error":{
        "code":code,"message":kind,"data":{"kind":kind,"retryable":false}}}),
    )
}
fn encode(value: &Value) -> Message {
    // Current control DTOs have no fallible serializer implementation.
    Message(Zeroizing::new(value.to_string().into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn paused() -> Engine {
        Engine {
            shared: Arc::new(Shared {
                state: Mutex::new(State::default()),
                work: Notify::new(),
                ready: Notify::new(),
            }),
            worker: None,
        }
    }
    fn request(id: &str, method: &str, params: Value) -> Vec<u8> {
        let mut envelope = json!({"jsonrpc":"2.0","id":id,"method":method});
        envelope["params"] = params;
        envelope.to_string().into_bytes()
    }
    async fn receive(engine: &Engine) -> Result<Value, Box<dyn std::error::Error>> {
        let message = tokio::time::timeout(std::time::Duration::from_secs(5), engine.receive())
            .await?
            .ok_or("missing response")?;
        Ok(serde_json::from_slice(message.as_bytes())?)
    }
    fn resume(engine: &Engine) -> tokio::task::JoinHandle<()> {
        let shared = Arc::clone(&engine.shared);
        tokio::spawn(async move { run(&shared).await })
    }

    #[tokio::test]
    async fn executes_shared_control_traces() -> TestResult {
        let corpus: Value =
            serde_json::from_str(include_str!("../../../protocol/v1/fixtures/cases.json"))?;
        for name in ["unsupported-version", "shutdown"] {
            let scenario = corpus["scenarios"]
                .as_array()
                .ok_or("scenarios")?
                .iter()
                .find(|s| s["name"] == name)
                .ok_or("scenario")?;
            let engine = Engine::start()?;
            assert_eq!(
                engine.submit(&serde_json::to_vec(&scenario["messages"][0])?),
                Submit::Accepted
            );
            assert_eq!(receive(&engine).await?, scenario["messages"][1]);
        }
        let engine = Engine::start()?;
        assert_eq!(
            engine.submit(&request(
                "n",
                "engine.negotiate",
                json!({"versions":[1],"capabilities":["engine","vault.basic","unknown"]})
            )),
            Submit::Accepted
        );
        assert_eq!(
            receive(&engine).await?["result"]["capabilities"],
            json!(["engine"])
        );
        assert_eq!(
            engine.submit(&request(
                "n2",
                "engine.negotiate",
                json!({"versions":[1],"capabilities":[]})
            )),
            Submit::Accepted
        );
        assert_eq!(receive(&engine).await?["error"]["code"], -32600);
        assert_eq!(engine.submit(&request("u","vault.unlock",json!({"fileHandle":"synthetic_file_handle_001","credentials":{"password":"fixture-only-password"}}))),Submit::Accepted);
        assert_eq!(receive(&engine).await?["error"]["code"], -32010);
        // Unimplemented capabilities must fail explicitly, without opening a
        // file, asking a native service, or advertising partial vault support.
        assert_eq!(
            engine.submit(&request(
                "f",
                "files.select",
                json!({"mode":"open","purpose":"vault"})
            )),
            Submit::Accepted
        );
        assert_eq!(receive(&engine).await?["error"]["code"], -32010);
        Ok(())
    }

    #[tokio::test]
    async fn saturation_reserves_control_and_shutdown_drains_all_accepted() -> TestResult {
        let engine = paused();
        for index in 0..32 {
            assert_eq!(
                engine.submit(&request(
                    &format!("n{index}"),
                    "engine.negotiate",
                    json!({"versions":[1],"capabilities":[]})
                )),
                Submit::Accepted
            );
        }
        assert_eq!(
            engine.submit(&request(
                "full",
                "engine.negotiate",
                json!({"versions":[1],"capabilities":[]})
            )),
            Submit::Backpressure
        );
        for index in 0..7 {
            assert_eq!(
                engine.submit(&request(&format!("c{index}"), "engine.status", json!({}))),
                Submit::Accepted
            );
        }
        assert_eq!(
            engine.submit(&request("shutdown", "engine.shutdown", json!({}))),
            Submit::Accepted
        );
        assert_eq!(
            engine.submit(&request("control-full", "vault.lock", json!({}))),
            Submit::Backpressure
        );
        let task = resume(&engine);
        let mut replies = Vec::new();
        for _ in 0..40 {
            replies.push(receive(&engine).await?);
        }
        assert_eq!(
            replies
                .iter()
                .filter(|v| v["error"]["code"] == -32006)
                .count(),
            32
        );
        assert_eq!(
            replies
                .iter()
                .filter(|v| v["result"]["state"] == "stopped")
                .count(),
            1
        );
        assert_eq!(
            engine.submit(&request("late", "vault.lock", json!({}))),
            Submit::Stopped
        );
        assert!(engine.receive().await.is_none());
        assert_eq!(engine.shared.state().counts, [0, 0]);
        assert_eq!(engine.shared.state().bytes, [0, 0]);
        drop(engine);
        task.await?;
        Ok(())
    }

    #[tokio::test]
    async fn cancellation_and_duplicate_ids_have_one_terminal_response_per_submission() -> TestResult
    {
        let engine = paused();
        let target = request(
            "target",
            "engine.negotiate",
            json!({"versions":[1],"capabilities":[]}),
        );
        assert_eq!(engine.submit(&target), Submit::Accepted);
        assert_eq!(engine.submit(&target), Submit::Accepted);
        assert_eq!(
            engine.submit(&request(
                "cancel",
                "engine.cancel",
                json!({"requestId":"target"})
            )),
            Submit::Accepted
        );
        let task = resume(&engine);
        let mut replies = Vec::new();
        for _ in 0..3 {
            replies.push(receive(&engine).await?);
        }
        assert_eq!(
            replies
                .iter()
                .filter(|v| v["id"] == "target" && v["error"]["code"] == -32006)
                .count(),
            1
        );
        assert_eq!(
            replies
                .iter()
                .filter(|v| v["id"].is_null() && v["error"]["code"] == -32600)
                .count(),
            1
        );
        assert_eq!(
            replies
                .iter()
                .filter(|v| v["id"] == "cancel" && v["result"]["outcome"] == "cancelled")
                .count(),
            1
        );
        assert!(!engine.shared.state().negotiated);
        drop(engine);
        task.await?;
        Ok(())
    }

    #[tokio::test]
    async fn reserved_slots_survive_stalled_consumers_and_release_on_receive() -> TestResult {
        let engine = paused();
        for index in 0..32 {
            assert_eq!(
                engine.submit(&request(&format!("n{index}"), "no.such.method", json!({}))),
                Submit::Accepted
            );
        }
        let task = resume(&engine);
        // Receive one response only: every other queued or completed request
        // still owns a slot, regardless of scheduling speed.
        let _ = receive(&engine).await?;
        assert_eq!(
            engine.submit(&request("new", "no.such.method", json!({}))),
            Submit::Accepted
        );
        assert_eq!(
            engine.submit(&request("overflow", "no.such.method", json!({}))),
            Submit::Backpressure
        );
        assert_eq!(
            engine.submit(&request("lock", "vault.lock", json!({}))),
            Submit::Accepted
        );
        let mut locked = false;
        for _ in 0..33 {
            let reply = receive(&engine).await?;
            locked |= reply["id"] == "lock";
        }
        assert!(locked);
        let event = receive(&engine).await?;
        assert_eq!(event["method"], "vault.locked");
        assert_eq!(
            event["params"]["payload"],
            json!({"reason":"user","revokedSession":null})
        );
        drop(engine);
        task.await?;
        Ok(())
    }

    #[tokio::test]
    async fn size_budget_and_malformed_input_are_bounded_and_redacted() -> TestResult {
        let engine = paused();
        assert_eq!(
            engine.submit(&vec![b' '; JSON_BYTES + 1]),
            Submit::InvalidSize
        );
        let mut full = request("max", "no.such.method", json!({}));
        full.resize(JSON_BYTES, b' ');
        let mut accepted = 0;
        while engine.submit(&full) == Submit::Accepted {
            accepted += 1;
        }
        assert!(
            accepted < 32 && accepted > 0,
            "byte cap must constrain large messages before slot cap"
        );
        assert_eq!(
            engine.submit(&request("control", "engine.shutdown", json!({}))),
            Submit::Accepted
        );
        let task = resume(&engine);
        for _ in 0..=accepted {
            let _ = receive(&engine).await?;
        }
        assert!(engine.receive().await.is_none());
        drop(engine);
        task.await?;
        let engine = Engine::start()?;
        assert_eq!(engine.submit(br#"{"jsonrpc":"2.0","id":"x","method":"vault.unlock","params":{"password":"NEVER_ECHO"}}"#),Submit::Accepted);
        let message = tokio::time::timeout(std::time::Duration::from_secs(5), engine.receive())
            .await?
            .ok_or("response")?;
        assert!(!String::from_utf8_lossy(message.as_bytes()).contains("NEVER_ECHO"));
        assert_eq!(format!("{message:?}"), "Message([REDACTED])");
        Ok(())
    }

    #[test]
    fn overflow_coalesces_reconciliation_without_losing_responses() -> TestResult {
        let mut state = State::default();
        for sequence in 1..=260 {
            state.sequence = sequence;
            emit_locked(&mut state);
        }
        assert_eq!(state.events.len(), 128);
        let events: Vec<Value> = state
            .events
            .iter()
            .map(|m| serde_json::from_slice(m.as_bytes()))
            .collect::<Result<_, _>>()?;
        assert_eq!(
            events
                .iter()
                .filter(|e| e["method"] == "engine.reconcile")
                .count(),
            1
        );
        let marker = events.last().ok_or("marker")?;
        assert_eq!(marker["params"]["sequence"], "260");
        assert_eq!(marker["params"]["payload"]["reason"], "overflow");
        assert!(state.replies.is_empty());
        Ok(())
    }
}
