use crate::{
    binary::{BinaryError, Transfers},
    domain::{self, Done, Work},
    model::*,
    platform::{EngineConfig, ScopedFile},
    response::{Body, Json, envelope},
    wire::{self, Request, Text},
};
use mykeepass_core::{VaultService, VaultWorker};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
    thread::JoinHandle,
    time::Duration,
};
use tokio::sync::Notify;
use zeroize::Zeroizing;

const JSON_BYTES: usize = 262_144;
const NORMAL_BYTES: usize = 14 * 1024 * 1024 - 64 * 1024;
const CONTROL_BYTES: usize = 2 * 1024 * 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Submit {
    Accepted,
    Backpressure,
    InvalidSize,
    Stopped,
}
/// Owned plaintext buffer. Wiped on drop; never log its contents.
pub struct Message(pub(crate) Zeroizing<Vec<u8>>);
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Queued,
    Admitted,
    Completed,
}
struct Slot {
    control: bool,
    reserved: usize,
    id: Option<Text<1, 128>>,
}
struct Job {
    bytes: Zeroizing<Vec<u8>>,
    slot: Slot,
    duplicate: bool,
    generation: u64,
}
struct Queued {
    request: Request,
    slot: Slot,
    generation: u64,
}
struct Reply {
    message: Message,
    slot: Slot,
    generation: Option<u64>,
}
struct Event {
    message: Message,
    generation: Option<u64>,
    operation: Option<String>,
    reconcile: bool,
}
struct Operation {
    parent: Slot,
    mode: FilesSelectMode,
    purpose: FilesSelectPurpose,
    deadline: Duration,
    generation: u64,
}
struct Grant {
    file: Arc<dyn ScopedFile>,
    operation: String,
    generation: u64,
    selected: bool,
    expires: Duration,
    create: bool,
    vault: bool,
}
struct MutationRecord {
    fingerprint: [u8; 32],
    body: Option<Body>,
    create: bool,
    expired: bool,
}
struct Cursor {
    generation: u64,
    revision: u64,
    signature: [u8; 32],
    offset: usize,
    expires: Duration,
}
#[derive(Default, PartialEq, Eq)]
enum Lifecycle {
    #[default]
    Locked,
    Unlocking,
    Unlocked,
    Locking,
    CleanupFailed,
    ShuttingDown,
}
impl Lifecycle {
    fn name(&self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::Unlocking => "unlocking",
            Self::Unlocked => "unlocked",
            Self::Locking => "locking",
            Self::CleanupFailed => "cleanupFailed",
            Self::ShuttingDown => "shuttingDown",
        }
    }
}
#[derive(Default)]
struct State {
    normal: VecDeque<Job>,
    control: VecDeque<Job>,
    pending: VecDeque<Queued>,
    replies: VecDeque<Reply>,
    events: VecDeque<Event>,
    counts: [usize; 2],
    bytes: [usize; 2],
    ids: HashMap<Text<1, 128>, Phase>,
    negotiated: bool,
    capabilities: Vec<String>,
    stopped: bool,
    destroyed: bool,
    sequence: u64,
    generation: u64,
    lifecycle: Lifecycle,
    session: Option<String>,
    revision: Option<u64>,
    persisted: Option<u64>,
    dirty: bool,
    root: Option<String>,
    active: Option<Active>,
    file: Option<Arc<dyn ScopedFile>>,
    operations: HashMap<String, Operation>,
    grants: HashMap<String, Grant>,
    transfers: Transfers,
    mutations: HashMap<String, MutationRecord>,
    cursors: HashMap<String, Cursor>,
    barriers: Vec<(Slot, bool)>,
    shutdown: bool,
    revoked: Option<String>,
    barrier_needed: bool,
}
struct Active {
    slot: Option<Slot>,
    generation: u64,
    mutation: Option<String>,
    opening: bool,
    write: bool,
    search: Option<[u8; 32]>,
    snapshot: bool,
    candidate: String,
    cancelled: bool,
}
struct Shared {
    state: Mutex<State>,
    work: Notify,
    ready: Notify,
    vault: VaultWorker,
    config: EngineConfig,
    salt: Zeroizing<[u8; 32]>,
}
impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    fn now(&self) -> Duration {
        self.config.clock.now()
    }
}
/// One embedded engine, runtime and authoritative writer. Construct and drop on
/// a lifecycle worker. Exactly one receiver drains messages off the UI thread.
pub struct Engine {
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}
impl Engine {
    /// # Errors
    /// Returns an error if the owned runtime/thread cannot be created.
    pub fn start() -> std::io::Result<Self> {
        Self::with_config(EngineConfig::default())
    }
    /// # Errors
    /// Returns an error if the owned runtime/thread cannot be created.
    pub fn with_config(config: EngineConfig) -> std::io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let mut engine = Self::unstarted(config);
        let shared = Arc::clone(&engine.shared);
        engine.worker = Some(
            std::thread::Builder::new()
                .name("mykeepass-service".into())
                .spawn(move || runtime.block_on(run(shared)))?,
        );
        Ok(engine)
    }
    fn unstarted(config: EngineConfig) -> Self {
        let mut salt = [0; 32];
        salt[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        salt[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State::default()),
                work: Notify::new(),
                ready: Notify::new(),
                vault: VaultWorker::new(Arc::new(tokio::sync::Mutex::new(VaultService::new()))),
                config,
                salt: Zeroizing::new(salt),
            }),
            worker: None,
        }
    }
    /// Copies bounded input and reserves response space. No domain work runs on
    /// the caller. Backpressure has no response or side effects.
    #[must_use]
    pub fn submit(&self, bytes: &[u8]) -> Submit {
        if bytes.len() > JSON_BYTES {
            return Submit::InvalidSize;
        }
        let control = wire::is_control(bytes);
        let lane = usize::from(control);
        let reserved = bytes.len() + if control { 4096 } else { JSON_BYTES };
        let header = wire::header(bytes);
        let mut s = self.shared.state();
        // A failed shutdown barrier keeps the handle available for an explicit
        // control retry; normal work remains suspended throughout recovery.
        if s.stopped || s.destroyed {
            return Submit::Stopped;
        }
        let (count, budget) = if control {
            (8, CONTROL_BYTES)
        } else {
            (32, NORMAL_BYTES)
        };
        if s.counts[lane] >= count || s.bytes[lane] + reserved > budget {
            return Submit::Backpressure;
        }
        s.counts[lane] += 1;
        s.bytes[lane] += reserved;
        let duplicate = header.as_ref().is_some_and(|id| s.ids.contains_key(id));
        let id = if duplicate { None } else { header };
        if let Some(id) = &id {
            s.ids.insert(id.clone(), Phase::Queued);
        }
        let job = Job {
            bytes: Zeroizing::new(bytes.to_vec()),
            slot: Slot {
                control,
                reserved,
                id,
            },
            duplicate,
            generation: s.generation,
        };
        if control {
            s.control.push_back(job);
        } else {
            s.normal.push_back(job);
        }
        drop(s);
        self.shared.work.notify_one();
        Submit::Accepted
    }
    /// Register a grant from a trusted native adapter for a live platform
    /// operation. The engine mints the token; arbitrary JSON never grants access.
    /// No file I/O or callback is performed here.
    /// # Errors
    /// Returns FileError for expired/revoked operations or exhausted grant slots.
    pub fn register_file(
        &self,
        operation_id: &str,
        file: Arc<dyn ScopedFile>,
    ) -> Result<String, crate::platform::FileError> {
        let now = self.shared.now();
        let mut s = self.shared.state();
        let valid = s
            .operations
            .get(operation_id)
            .is_some_and(|op| op.generation == s.generation && op.deadline > now);
        if !valid
            || s.grants.len() + usize::from(s.file.is_some()) >= 8
            || s.grants.values().any(|g| g.operation == operation_id)
        {
            return Err(crate::platform::FileError);
        }
        let op = s
            .operations
            .get(operation_id)
            .ok_or(crate::platform::FileError)?;
        let create = op.mode == FilesSelectMode::Create;
        let vault = op.purpose == FilesSelectPurpose::Vault;
        let id = token("f");
        let generation = s.generation;
        s.grants.insert(
            id.clone(),
            Grant {
                file,
                operation: operation_id.into(),
                generation,
                selected: false,
                expires: now + Duration::from_secs(120),
                create,
                vault,
            },
        );
        Ok(id)
    }
    /// Sequential bounded binary upload. Host bridges call this off the UI
    /// thread; caller retains its bytes and the engine copies into wiping storage.
    /// # Errors
    /// Invalid offsets, sizes, lifetimes or generations discard the transfer.
    pub fn write_binary(&self, id: &str, offset: u64, bytes: &[u8]) -> Result<u64, BinaryError> {
        let now = self.shared.now();
        let mut s = self.shared.state();
        let generation = s.generation;
        s.transfers.write(id, generation, offset, bytes, now)
    }
    /// V1 advertises keyfile uploads only. Downloads require future attachment
    /// authorization DTOs and cannot be opened through this transport.
    /// # Errors
    /// Always returns Invalid until an authorized download purpose is negotiated.
    pub fn read_binary(
        &self,
        _id: &str,
        _offset: u64,
        _max_bytes: u32,
    ) -> Result<Zeroizing<Vec<u8>>, BinaryError> {
        Err(BinaryError::Invalid)
    }
    /// Cancellation of reception neither consumes a message nor cancels a request.
    pub async fn receive(&self) -> Option<Message> {
        loop {
            let notified = self.shared.ready.notified();
            {
                let mut s = self.shared.state();
                if let Some(mut reply) = s.replies.pop_front() {
                    if reply.generation.is_some_and(|g| g != s.generation) {
                        reply.message = message(
                            reply.slot.id.as_ref().map(|id| id.0.as_str()),
                            &Body::failure(-32006, "cancelled"),
                        );
                    }
                    let lane = usize::from(reply.slot.control);
                    s.counts[lane] -= 1;
                    s.bytes[lane] -= reply.slot.reserved;
                    if let Some(id) = reply.slot.id {
                        s.ids.remove(&id);
                    }
                    return Some(reply.message);
                }
                while let Some(event) = s.events.pop_front() {
                    if event.generation.is_none_or(|g| g == s.generation) {
                        return Some(event.message);
                    }
                }
                if s.stopped && s.counts == [0, 0] {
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
pub(crate) fn token(role: &str) -> String {
    format!("{role}_{}", uuid::Uuid::new_v4().simple())
}
fn message(id: Option<&str>, body: &Body) -> Message {
    let bytes = envelope(id, body);
    if bytes.len() > JSON_BYTES {
        return Message(envelope(id, &Body::failure(-32603, "internal")));
    }
    Message(bytes)
}
fn finish(s: &mut State, slot: Slot, body: &Body, generation: Option<u64>) {
    if let Some(id) = &slot.id {
        s.ids.insert(id.clone(), Phase::Completed);
    }
    s.replies.push_back(Reply {
        message: message(slot.id.as_ref().map(|id| id.0.as_str()), body),
        slot,
        generation,
    });
}
fn fail(s: &mut State, slot: Slot, code: i32, kind: &'static str) {
    finish(s, slot, &Body::failure(code, kind), None);
}
fn fingerprint(shared: &Shared, command: &Command) -> [u8; 32] {
    struct Writer(Sha256);
    impl std::io::Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Writer(Sha256::new());
    writer.0.update(*shared.salt);
    let _ = serde_json::to_writer(&mut writer, command);
    writer.0.finalize().into()
}

async fn run(shared: Arc<Shared>) {
    let mut task: Option<tokio::task::JoinHandle<Completion>> = None;
    let mut timer = tokio::time::interval(Duration::from_millis(20));
    loop {
        let notified = shared.work.notified();
        {
            let mut s = shared.state();
            expire(&mut s, shared.now());
            if s.destroyed && !s.shutdown {
                revoke(&mut s, true);
            }
            // Control traffic always precedes ordinary admission, even while a
            // KDF, projection, admitted write or native cleanup is suspended.
            while let Some(job) = s.control.pop_front() {
                ingest(&shared, &mut s, job);
            }
            while let Some(job) = s.normal.pop_front() {
                ingest(&shared, &mut s, job);
            }
            if task.is_none() {
                if s.barrier_needed {
                    task = Some(start_barrier(&shared, &mut s));
                } else if let Some(queued) = s.pending.pop_front() {
                    task = start_domain(&shared, &mut s, queued);
                }
            }
            shared.ready.notify_one();
            if s.destroyed && task.is_none() && !s.barrier_needed {
                return;
            }
        }
        // A rejected queued job may leave another ready to admit; never wait
        // for a notification after already consuming that work notification.
        if task.is_none() && !shared.state().pending.is_empty() {
            continue;
        }
        tokio::select! {
            biased;
            _=notified=>{},
            result=async {match task.as_mut(){Some(t)=>t.await,None=>std::future::pending().await}}=>{
                task=None;
                let mut s=shared.state();
                complete(&mut s,result.unwrap_or(Completion::Failed),shared.now());
                shared.ready.notify_one();
            },
            _=timer.tick()=>{},
        }
    }
}

fn ingest(shared: &Shared, s: &mut State, job: Job) {
    let Job {
        bytes,
        slot,
        duplicate,
        generation,
    } = job;
    if duplicate {
        fail(s, slot, -32600, "invalidRequest");
        return;
    }
    let request = match wire::parse(&bytes) {
        Ok(request) => request,
        Err(failure) => {
            // IDs are trustworthy only after complete envelope validation.
            let mut slot = slot;
            if failure.id.is_none() {
                if let Some(id) = slot.id.take() {
                    s.ids.remove(&id);
                }
            }
            fail(s, slot, failure.code, failure.kind);
            return;
        }
    };
    if s.stopped
        || (s.shutdown
            && !matches!(
                request.command,
                Command::EngineStatus(_)
                    | Command::EngineCancel(_)
                    | Command::EngineShutdown(_)
                    | Command::VaultLock(_)
            ))
    {
        fail(s, slot, -32006, "cancelled");
        return;
    }
    if let Some(id) = &slot.id {
        s.ids.insert(id.clone(), Phase::Admitted);
    }
    match request.command {
        Command::EngineNegotiate(p) => {
            if s.negotiated {
                fail(s, slot, -32600, "invalidRequest");
                return;
            }
            if !p.versions.0.iter().any(|v| v.0 == 1) {
                fail(s, slot, -32001, "unsupportedVersion");
                return;
            }
            s.negotiated = true;
            s.capabilities = p
                .capabilities
                .0
                .iter()
                .map(|c| c.0.as_str())
                .filter(|c| {
                    [
                        "engine",
                        "vault.basic",
                        "entry.reveal",
                        "platform.files",
                        "transfer.binary",
                    ]
                    .contains(c)
                })
                .map(str::to_owned)
                .collect();
            s.capabilities.sort();
            s.capabilities.dedup();
            finish(
                s,
                slot,
                &Body::result(
                    json!({"version":1,"capabilities":s.capabilities,"limits":{"jsonBytes":262144,"normalRequests":32,"controlRequests":8,"events":128,"chunkBytes":65536,"transferBytes":33554432}}),
                ),
                None,
            );
        }
        Command::EngineStatus(_) => finish(
            s,
            slot,
            &Body::result(
                json!({"state":s.lifecycle.name(),"session":s.session,"revision":s.revision.map(|r|r.to_string()),"sequence":s.sequence.to_string()}),
            ),
            None,
        ),
        Command::EngineCancel(p) => {
            let outcome = cancel(s, &p.request_id);
            finish(s, slot, &Body::result(json!({"outcome":outcome})), None);
        }
        Command::EngineShutdown(_) => {
            revoke(s, true);
            s.barriers.push((slot, true));
        }
        Command::VaultLock(_) => {
            revoke(s, false);
            s.barriers.push((slot, false));
        }
        command => {
            if !s.negotiated {
                fail(s, slot, -32002, "notNegotiated");
                return;
            }
            let capability = match &command {
                Command::FilesSelect(_) | Command::PlatformReply(_) => "platform.files",
                Command::TransferBegin(_)
                | Command::TransferFinish(_)
                | Command::TransferAbort(_) => "transfer.binary",
                Command::EntryReveal(_) => "entry.reveal",
                _ => "vault.basic",
            };
            if !s.capabilities.iter().any(|c| c == capability) {
                fail(s, slot, -32010, "capabilityMissing");
                return;
            }
            if generation != s.generation {
                fail(s, slot, -32006, "cancelled");
                return;
            }
            if !matches!(
                command,
                Command::PlatformReply(_) | Command::TransferAbort(_)
            ) && matches!(
                s.lifecycle,
                Lifecycle::Locking | Lifecycle::ShuttingDown | Lifecycle::CleanupFailed
            ) {
                fail(s, slot, -32003, "staleSession");
                return;
            }
            immediate_or_queue(
                shared,
                s,
                Queued {
                    request: Request {
                        id: request.id,
                        command,
                    },
                    slot,
                    generation,
                },
            );
        }
    }
}

fn session_of(command: &Command) -> Option<&str> {
    match command {
        Command::VaultSnapshot(p) => Some(&p.session.0.0),
        Command::EntriesSearch(p) => Some(&p.session.0.0),
        Command::EntryDetails(p) => Some(&p.session.0.0),
        Command::EntryReveal(p) => Some(&p.session.0.0),
        Command::EntryUpdate(p) => Some(&p.mutation.session.0.0),
        Command::VaultSave(p) => Some(&p.mutation.session.0.0),
        Command::MutationStatus(p) => Some(&p.session.0.0),
        Command::TransferBegin(p) => p.session.as_ref().map(|t| t.0.0.as_str()),
        _ => None,
    }
}
fn valid_session(s: &State, session: &str) -> bool {
    s.lifecycle == Lifecycle::Unlocked && s.session.as_deref() == Some(session)
}
fn immediate_or_queue(shared: &Shared, s: &mut State, queued: Queued) {
    let Queued {
        request,
        slot,
        generation,
    } = queued;
    if let Some(session) = session_of(&request.command)
        && !valid_session(s, session)
    {
        fail(s, slot, -32003, "staleSession");
        return;
    }
    match request.command {
        Command::FilesSelect(p) => {
            if s.operations.len() >= 8 || s.grants.len() + usize::from(s.file.is_some()) >= 8 {
                fail(s, slot, -32005, "busy");
                return;
            }
            let operation = token("o");
            let body = json!({"operationId":operation,"session":s.session,"operation":if p.mode==FilesSelectMode::Open{"file.open"}else{"file.create"},"purpose":if p.purpose==FilesSelectPurpose::Vault{"vault"}else{"keyfile"},"deadlineMs":30000});
            s.operations.insert(
                operation.clone(),
                Operation {
                    parent: slot,
                    mode: p.mode,
                    purpose: p.purpose,
                    deadline: shared.now() + Duration::from_secs(30),
                    generation,
                },
            );
            emit(
                s,
                "platform.request",
                body,
                Some(generation),
                Some(operation),
            );
        }
        Command::PlatformReply(p) => platform_reply(s, slot, p, shared.now()),
        Command::TransferBegin(p) => {
            if p.purpose != TransferBeginPurpose::Keyfile
                || p.direction != TransferBeginDirection::Upload
            {
                fail(s, slot, -32010, "capabilityMissing");
                return;
            }
            match s
                .transfers
                .begin(generation, p.bytes.0 as usize, shared.now())
            {
                Ok(id) => finish(
                    s,
                    slot,
                    &Body::result(json!({"transferId":id,"chunkBytes":65536})),
                    Some(generation),
                ),
                Err(_) => fail(s, slot, -32005, "busy"),
            }
        }
        Command::TransferFinish(p) => {
            match s
                .transfers
                .finish(&p.transfer_id.0.0, generation, shared.now())
            {
                Ok(bytes) => finish(
                    s,
                    slot,
                    &Body::result(json!({"transferId":p.transfer_id.0.0,"bytes":bytes})),
                    Some(generation),
                ),
                Err(_) => fail(s, slot, -32013, "transferInvalid"),
            }
        }
        Command::TransferAbort(p) => {
            s.transfers.0.remove(&p.transfer_id.0.0);
            finish(s, slot, &Body::result(json!({"aborted":true})), None);
        }
        Command::MutationStatus(p) => {
            let mut result = Json(json!({"state":"unknown"}));
            if let Some(record) = s.mutations.get(&p.mutation_id.0.0) {
                result.0["state"] = json!(if record.body.is_some() {
                    "completed"
                } else {
                    "pending"
                });
                if let Some(body) = &record.body {
                    if let Ok(value) = serde_json::from_slice(&body.bytes) {
                        result.0[if body.error { "error" } else { "receipt" }] = value;
                    }
                }
            }
            finish(
                s,
                slot,
                &Body::result(std::mem::take(&mut result.0)),
                Some(generation),
            );
        }
        command => {
            if let Some(id) = &slot.id {
                s.ids.insert(id.clone(), Phase::Queued);
            }
            if s.pending.len() >= 16 {
                fail(s, slot, -32005, "busy");
                return;
            }
            s.pending.push_back(Queued {
                request: Request {
                    id: request.id,
                    command,
                },
                slot,
                generation,
            });
        }
    }
}
fn platform_reply(s: &mut State, slot: Slot, p: PlatformReply, now: Duration) {
    let id = &p.operation_id.0.0;
    let valid = s
        .operations
        .get(id)
        .is_some_and(|op| op.generation == s.generation && op.deadline > now);
    if !valid {
        if let Some(handle) = &p.file_handle {
            s.grants
                .retain(|key, g| key != &handle.0.0 || &g.operation != id);
        }
        finish(s, slot, &Body::result(json!({"accepted":false})), None);
        return;
    }
    let Some(op) = s.operations.remove(id) else {
        fail(s, slot, -32603, "internal");
        return;
    };
    let grant = p
        .file_handle
        .as_ref()
        .and_then(|handle| s.grants.get_mut(&handle.0.0))
        .filter(|g| {
            g.operation == *id && g.generation == s.generation && g.expires > now && !g.selected
        });
    let accepted = p.outcome != PlatformReplyOutcome::Ok || grant.is_some();
    if let Some(grant) = grant {
        grant.selected = true;
        grant.expires = now + Duration::from_secs(120);
    }
    finish(s, slot, &Body::result(json!({"accepted":accepted})), None);
    if p.outcome == PlatformReplyOutcome::Ok && accepted {
        finish(
            s,
            op.parent,
            &Body::result(json!({"fileHandle":p.file_handle.as_ref().map(|h|&h.0.0)})),
            Some(op.generation),
        );
    } else {
        s.grants.retain(|_, g| g.operation != *id);
        fail(
            s,
            op.parent,
            if p.outcome == PlatformReplyOutcome::Cancelled {
                -32011
            } else {
                -32603
            },
            if p.outcome == PlatformReplyOutcome::Cancelled {
                "platformCancelled"
            } else {
                "internal"
            },
        );
    }
}
fn cancel(s: &mut State, target: &Text<1, 128>) -> &'static str {
    if let Some(index) = s
        .pending
        .iter()
        .position(|q| q.slot.id.as_ref() == Some(target))
        && let Some(q) = s.pending.remove(index)
    {
        fail(s, q.slot, -32006, "cancelled");
        return "cancelled";
    }
    for index in 0..2 {
        let queue = if index == 0 {
            &mut s.normal
        } else {
            &mut s.control
        };
        if let Some(index) = queue
            .iter()
            .position(|q| q.slot.id.as_ref() == Some(target))
            && let Some(job) = queue.remove(index)
        {
            fail(s, job.slot, -32006, "cancelled");
            return "cancelled";
        }
    }
    if let Some(id) = s
        .operations
        .iter()
        .find(|(_, op)| op.parent.id.as_ref() == Some(target))
        .map(|(id, _)| id.clone())
    {
        cancel_operation(s, &id, -32006, "cancelled");
        return "admitted";
    }
    if let Some(active) = &mut s.active
        && active.slot.as_ref().and_then(|slot| slot.id.as_ref()) == Some(target)
    {
        if !active.write {
            active.cancelled = true;
            if active.opening {
                revoke(s, false);
            }
        }
        return "admitted";
    }
    match s.ids.get(target) {
        Some(Phase::Completed) => "completed",
        Some(_) => "admitted",
        None => "unknown",
    }
}
fn cancel_operation(s: &mut State, id: &str, code: i32, kind: &'static str) {
    if let Some(op) = s.operations.remove(id) {
        s.grants.retain(|_, g| g.operation != id);
        fail(s, op.parent, code, kind);
        emit(s, "platform.cancel", json!({"operationId":id}), None, None);
    }
}
fn expire(s: &mut State, now: Duration) {
    let expired: Vec<_> = s
        .operations
        .iter()
        .filter(|(_, op)| op.deadline <= now)
        .map(|(id, _)| id.clone())
        .collect();
    for id in expired {
        cancel_operation(s, &id, -32006, "cancelled");
    }
    s.grants.retain(|_, g| g.expires > now);
    s.cursors.retain(|_, c| c.expires > now);
    s.transfers.expire(now);
}
fn revoke(s: &mut State, shutdown: bool) {
    if !matches!(s.lifecycle, Lifecycle::Locking | Lifecycle::ShuttingDown) {
        let Some(generation) = s.generation.checked_add(1) else {
            s.stopped = true;
            return;
        };
        s.generation = generation;
        if let Some(session) = s.session.take() {
            s.revoked = Some(session);
        }
        s.cursors.clear();
        s.transfers.0.clear();
        s.grants.clear();
        s.mutations.retain(|_, record| {
            if record.create {
                record.body = None;
                record.expired = true;
                true
            } else {
                false
            }
        });
        s.events.retain(|e| e.generation.is_none());
        while let Some(q) = s.pending.pop_front() {
            fail(s, q.slot, -32006, "cancelled");
        }
        while let Some(job) = s.normal.pop_front() {
            fail(s, job.slot, -32006, "cancelled");
        }
        let ops: Vec<_> = s.operations.keys().cloned().collect();
        for id in ops {
            cancel_operation(s, &id, -32006, "cancelled");
        }
        // Revoke undelivered secret buffers immediately; receive also checks the
        // generation under this same mutex at the actual delivery boundary.
        for reply in &mut s.replies {
            if reply.generation.is_some() {
                reply.message = message(
                    reply.slot.id.as_ref().map(|id| id.0.as_str()),
                    &Body::failure(-32006, "cancelled"),
                );
                reply.generation = None;
            }
        }
    }
    s.shutdown |= shutdown;
    s.lifecycle = if s.shutdown {
        Lifecycle::ShuttingDown
    } else {
        Lifecycle::Locking
    };
    if s.active.as_ref().is_none_or(|a| a.slot.is_some()) {
        s.barrier_needed = true;
    }
}
fn emit(
    s: &mut State,
    method: &str,
    payload: Value,
    generation: Option<u64>,
    operation: Option<String>,
) {
    let Some(next) = s.sequence.checked_add(1) else {
        s.stopped = true;
        return;
    };
    s.sequence = next;
    let mut lost = Vec::new();
    if s.events.len() == 128 {
        if let Some(op) = operation {
            lost.push(op);
        }
        let index = s.events.iter().position(|e| e.reconcile).unwrap_or(0);
        if let Some(event) = s.events.remove(index)
            && let Some(op) = event.operation
        {
            lost.push(op);
        }
        let value = Json(
            json!({"jsonrpc":"2.0","method":"engine.reconcile","params":{"sequence":next.to_string(),"payload":{"reason":"overflow"}}}),
        );
        s.events.push_back(Event {
            message: Message(Zeroizing::new(value.0.to_string().into_bytes())),
            generation: None,
            operation: None,
            reconcile: true,
        });
    } else {
        let value = Json(
            json!({"jsonrpc":"2.0","method":method,"params":{"sequence":next.to_string(),"payload":payload}}),
        );
        s.events.push_back(Event {
            message: Message(Zeroizing::new(value.0.to_string().into_bytes())),
            generation,
            operation,
            reconcile: false,
        });
    }
    for id in lost {
        cancel_operation(s, &id, -32006, "cancelled");
    }
}

fn mutation_of(command: &Command) -> Option<(&str, bool)> {
    match command {
        Command::VaultCreate(p) => Some((&p.mutation_id.0.0, true)),
        Command::EntryUpdate(p) => Some((&p.mutation.mutation_id.0.0, false)),
        Command::VaultSave(p) => Some((&p.mutation.mutation_id.0.0, false)),
        _ => None,
    }
}
fn start_domain(
    shared: &Shared,
    s: &mut State,
    mut q: Queued,
) -> Option<tokio::task::JoinHandle<Completion>> {
    if q.generation != s.generation {
        fail(s, q.slot, -32006, "cancelled");
        return None;
    }
    if let Some(session) = session_of(&q.request.command)
        && !valid_session(s, session)
    {
        fail(s, q.slot, -32003, "staleSession");
        return None;
    }
    let mutation = mutation_of(&q.request.command).map(|(id, create)| (id.to_owned(), create));
    let signature = fingerprint(shared, &q.request.command);
    if let Some((id, _)) = &mutation {
        if let Some(record) = s.mutations.get(id) {
            let body = if record.expired {
                Body::failure(-32009, "outcomeExpired")
            } else if record.fingerprint != signature {
                Body::failure(-32008, "idempotencyConflict")
            } else {
                record
                    .body
                    .clone()
                    .unwrap_or_else(|| Body::failure(-32005, "busy"))
            };
            finish(s, q.slot, &body, (!record.expired).then_some(q.generation));
            return None;
        }
        if s.mutations.len() >= 256 {
            fail(s, q.slot, -32005, "busy");
            return None;
        }
    }
    let opening = matches!(
        q.request.command,
        Command::VaultCreate(_) | Command::VaultUnlock(_)
    );
    if opening && s.lifecycle != Lifecycle::Locked {
        fail(s, q.slot, -32005, "busy");
        return None;
    }
    if !opening && s.lifecycle != Lifecycle::Unlocked {
        fail(s, q.slot, -32003, "staleSession");
        return None;
    }
    let mut keyfile = None;
    if opening {
        let (handle, credentials, create) = match &q.request.command {
            Command::VaultCreate(p) => (&p.file_handle, &p.credentials, true),
            Command::VaultUnlock(p) => (&p.file_handle, &p.credentials, false),
            _ => return None,
        };
        let valid = s.grants.get(&handle.0.0).is_some_and(|g| {
            g.selected
                && g.generation == s.generation
                && g.expires > shared.now()
                && g.vault
                && g.create == create
        });
        if !valid {
            fail(s, q.slot, -32602, "invalidParams");
            return None;
        }
        if let Some(transfer) = &credentials.keyfile_transfer {
            match s
                .transfers
                .consume(&transfer.0.0, s.generation, shared.now())
            {
                Ok(bytes) => keyfile = Some(bytes),
                Err(_) => {
                    fail(s, q.slot, -32013, "transferInvalid");
                    return None;
                }
            }
        }
        if let Some(grant) = s.grants.remove(&handle.0.0) {
            s.file = Some(grant.file);
        }
    }
    let mut offset = 0;
    let mut search = None;
    let mut search_revision = None;
    if let Command::EntriesSearch(p) = &mut q.request.command {
        let cursor = p.cursor.take();
        let signature = fingerprint(shared, &q.request.command);
        if let Some(cursor) = cursor {
            let Some(c) = s.cursors.get(&cursor.0.0).filter(|c| {
                c.generation == s.generation
                    && Some(c.revision) == s.revision
                    && c.signature == signature
                    && c.expires > shared.now()
            }) else {
                fail(s, q.slot, -32602, "invalidParams");
                return None;
            };
            offset = c.offset;
            search_revision = Some(c.revision);
        }
        if s.cursors.len() >= 8 {
            fail(s, q.slot, -32005, "busy");
            return None;
        }
        search = Some(signature);
    }
    if let Some((id, create)) = &mutation {
        s.mutations.insert(
            id.clone(),
            MutationRecord {
                fingerprint: signature,
                body: None,
                create: *create,
                expired: false,
            },
        );
    }
    if let Some(id) = &q.slot.id {
        s.ids.insert(id.clone(), Phase::Admitted);
    }
    let candidate = if opening {
        token("s")
    } else {
        s.session.clone().unwrap_or_default()
    };
    let write = matches!(
        q.request.command,
        Command::VaultCreate(_) | Command::EntryUpdate(_) | Command::VaultSave(_)
    );
    let snapshot = matches!(q.request.command, Command::VaultSnapshot(_));
    let work = Work {
        command: q.request.command,
        session: candidate.clone(),
        file: s.file.clone(),
        keyfile,
        persisted: if opening { None } else { s.persisted },
        config: shared.config.create_config.clone(),
        offset,
        search_revision,
    };
    s.active = Some(Active {
        slot: Some(q.slot),
        generation: q.generation,
        mutation: mutation.map(|m| m.0),
        opening,
        write,
        search,
        snapshot,
        candidate,
        cancelled: false,
    });
    if opening {
        s.lifecycle = Lifecycle::Unlocking;
    }
    let vault = shared.vault.clone();
    Some(tokio::spawn(async move {
        match vault.run(move |vault| Ok(work.execute(vault))).await {
            Ok(done) => Completion::Domain(done),
            Err(_) => Completion::Failed,
        }
    }))
}

enum Completion {
    Domain(Done),
    Barrier {
        body: Body,
        save_failed: bool,
        cleanup_failed: bool,
        file: Option<Arc<dyn ScopedFile>>,
        revision: Option<u64>,
        persisted: Option<u64>,
        dirty: bool,
    },
    Failed,
}
fn start_barrier(shared: &Shared, s: &mut State) -> tokio::task::JoinHandle<Completion> {
    s.barrier_needed = false;
    s.active = Some(Active {
        slot: None,
        generation: s.generation,
        mutation: None,
        opening: false,
        write: true,
        search: None,
        snapshot: false,
        candidate: String::new(),
        cancelled: false,
    });
    let file = s.file.take();
    let persisted = s.persisted;
    let session = s.revoked.clone().unwrap_or_default();
    let vault = shared.vault.clone();
    let cleanup = Arc::clone(&shared.config.cleanup);
    tokio::spawn(async move {
        let saved_file = file.clone();
        let result = vault
            .run(move |v| {
                let mut persisted = persisted;
                if v.is_dirty() {
                    let saved = if let Some(file) = saved_file {
                        v.persist_with(|bytes| {
                            file.write_atomic(bytes, crate::platform::WriteMode::Replace)
                                .map_err(|_| std::io::Error::other("scoped storage failed").into())
                        })
                    } else {
                        Err(mykeepass_core::VaultError::NoPath)
                    };
                    match saved {
                        Ok(revision) => persisted = Some(revision),
                        Err(_) => return Ok((true, v.revision(), persisted, true)),
                    }
                }
                v.lock();
                Ok((false, None, persisted, false))
            })
            .await;
        match result {
            Ok((true, revision, persisted, dirty)) => Completion::Barrier {
                body: Body::failure_receipt(
                    -32007,
                    "saveFailed",
                    Some(domain::receipt(
                        &session,
                        revision.unwrap_or_default(),
                        persisted,
                        dirty,
                    )),
                ),
                save_failed: true,
                cleanup_failed: false,
                file,
                revision,
                persisted,
                dirty,
            },
            Ok((false, revision, persisted, dirty)) => {
                drop(file);
                let failed = tokio::task::spawn_blocking(move || cleanup.finish())
                    .await
                    .map_or(true, |r| r.is_err());
                Completion::Barrier {
                    body: if failed {
                        Body::failure(-32012, "cleanupFailed")
                    } else {
                        Body::result(json!({}))
                    },
                    save_failed: false,
                    cleanup_failed: failed,
                    file: None,
                    revision,
                    persisted,
                    dirty,
                }
            }
            Err(_) => Completion::Failed,
        }
    })
}
fn complete(s: &mut State, completion: Completion, now: Duration) {
    let Some(active) = s.active.take() else {
        return;
    };
    match completion {
        Completion::Domain(mut done) => {
            let live = active.generation == s.generation && !active.cancelled;
            // A revoked write may still have persisted; the next barrier reads
            // the authoritative worker state instead of relying on UI metadata.
            s.revision = done.revision;
            s.persisted = done.persisted;
            s.dirty = done.dirty;
            s.root = done.root;
            if active.opening && live {
                if done.opened {
                    s.lifecycle = Lifecycle::Unlocked;
                    s.session = Some(active.candidate);
                } else {
                    s.lifecycle = Lifecycle::Locked;
                    s.file = None;
                }
            }
            if done.changed {
                s.cursors.clear();
                if live {
                    emit(
                        s,
                        "vault.changed",
                        json!({"context":domain::context(s.session.as_deref().unwrap_or_default(),done.revision.unwrap_or_default())}),
                        Some(s.generation),
                        None,
                    );
                }
            }
            if live && active.snapshot {
                done.body = Body::result(
                    json!({"context":domain::context(s.session.as_deref().unwrap_or_default(),done.revision.unwrap_or_default()),"persistedRevision":s.persisted.map(|r|r.to_string()),"dirty":s.dirty,"sequence":s.sequence.to_string(),"rootGroupId":s.root}),
                );
            }
            if live && let (Some(signature), Some(offset)) = (active.search, done.next_offset) {
                let id = token("c");
                s.cursors.insert(
                    id.clone(),
                    Cursor {
                        generation: s.generation,
                        revision: done.revision.unwrap_or_default(),
                        signature,
                        offset,
                        expires: now + Duration::from_secs(30),
                    },
                );
                if let Ok(value) = serde_json::from_slice::<Value>(&done.body.bytes) {
                    let mut value = Json(value);
                    value.0["nextCursor"] = json!(id);
                    done.body = Body::result(std::mem::take(&mut value.0));
                }
            }
            if live
                && let Some(id) = active.mutation
                && let Some(record) = s.mutations.get_mut(&id)
            {
                record.body = Some(done.body.clone());
            }
            if let Some(slot) = active.slot {
                if live {
                    finish(s, slot, &done.body, Some(active.generation));
                } else {
                    fail(s, slot, -32006, "cancelled");
                }
            }
        }
        Completion::Barrier {
            body,
            save_failed,
            cleanup_failed,
            file,
            revision,
            persisted,
            dirty,
        } => {
            s.file = file;
            s.revision = revision;
            s.persisted = persisted;
            s.dirty = dirty;
            if save_failed || cleanup_failed {
                s.lifecycle = Lifecycle::CleanupFailed;
                let slots = std::mem::take(&mut s.barriers);
                for (slot, _) in slots {
                    finish(s, slot, &body, None);
                }
            } else {
                s.lifecycle = Lifecycle::Locked;
                s.session = None;
                s.revision = None;
                s.persisted = None;
                s.dirty = false;
                s.root = None;
                let revoked = s.revoked.take();
                emit(
                    s,
                    "vault.locked",
                    json!({"reason":if s.shutdown{"shutdown"}else{"user"},"revokedSession":revoked}),
                    None,
                    None,
                );
                let slots = std::mem::take(&mut s.barriers);
                for (slot, shutdown) in slots {
                    let body = if shutdown {
                        Body::result(json!({"state":"stopped"}))
                    } else {
                        Body::result(json!({"state":"locked","sequence":s.sequence.to_string()}))
                    };
                    finish(s, slot, &body, None);
                }
                if s.shutdown {
                    s.stopped = true;
                }
            }
        }
        Completion::Failed => {
            if let Some(slot) = active.slot {
                fail(s, slot, -32603, "internal");
            }
            s.lifecycle = Lifecycle::CleanupFailed;
            s.session = None;
            let slots = std::mem::take(&mut s.barriers);
            for (slot, _) in slots {
                fail(s, slot, -32012, "cleanupFailed");
            }
        }
    }
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
