# Version 1 semantics and ownership

## Envelopes, limits and errors

UTF-8 JSON-RPC 2.0 objects only; no batches, duplicate object keys, BOM, non-finite
numbers or client notifications. Every request has a nonempty string ID unique
for the engine lifetime (client obligation); the engine rejects duplicate active
IDs using its bounded pending table. Unknown fields fail validation. Counter values are u64
encoded as decimal strings (never JSON numbers). Entry/group IDs are canonical
lowercase UUID strings. Session, mutation, operation, cursor, file and transfer
handles are distinct opaque namespaces, generated with at least 128 random bits.
A handle is not a path or a credential. Errors never echo input or OS error text.

| Code | Kind | Meaning / retry rule |
| --- | --- | --- |
| -32700 | parse | Invalid UTF-8/JSON; null response ID |
| -32600 | invalidRequest | Bad envelope, duplicate ID/key, notification, batch, oversize; null ID if untrustworthy |
| -32601 | unknownMethod | Unknown method; no admission |
| -32602 | invalidParams | Bad DTO/handle role; no admission |
| -32603 | internal | Sanitized failure; reconcile before retrying mutations |
| -32001 | unsupportedVersion | No common protocol major |
| -32002 | notNegotiated | Negotiate first |
| -32003 | staleSession | Session revoked/missing; never retry with a new session automatically |
| -32004 | revisionConflict | Refresh; ask user to reconcile edits |
| -32005 | busy | No admission; bounded backoff permitted |
| -32006 | cancelled | Cancelled before admission / secret delivery revoked |
| -32007 | saveFailed | Receipt required; committed edit remains dirty, explicit save retry |
| -32008 | idempotencyConflict | Same mutation ID, different normalized method/params |
| -32009 | outcomeExpired | Cannot prove outcome; reconcile, never blindly replay |
| -32010 | capabilityMissing | Capability absent |
| -32011 | platformCancelled | Native user cancellation; no automatic reprompt |
| -32012 | cleanupFailed | Lock/quit barrier incomplete; retry cleanup |
| -32013 | transferInvalid | Expired, wrong offset, session or size; discard transfer |

Each engine accepts at most 32 normal requests (running + queued), 8 control
requests, 128 queued events, and 256 KiB UTF-8 per message. Per-engine total
queued JSON buffers are capped at 16 MiB. Reserve a response slot at request
admission; refuse with `busy` before admission if unavailable. `submit` returns
one of accepted / backpressure / invalidSize / stopped synchronously without
running domain work; backpressure means no response and no admission. Accepted
submissions receive exactly one terminal JSON response, including invalid input.
The 8 control slots and 2 MiB of the total buffer cap are reserved for control
requests/responses; ordinary traffic cannot consume them. A full control lane
returns transport backpressure, never waits behind a normal job. Drain reception
asynchronously. Never drop command responses to accommodate events.

## Runtime and scheduling

One shell owns one engine handle and one explicitly owned Tokio runtime. Submit
copies bytes into a bounded Rust-owned zeroizing buffer before returning; caller
retains/frees its original. Receive transfers an owned message buffer to the
bridge; release exactly once after decoding off the UI thread. No borrowed native
pointers survive a call. Transport adapters must document each additional copy.
Zeroize Rust plaintext buffers, parsed credentials/patches and failed/cancelled
responses; redact Debug and diagnostics. No raw JSON logging, analytics or crash
attachments. Do not serialize the full database or send master/private keys.

The engine owns the authoritative VaultService, revision, session and writer.
CRUD, save, upgrade and sync commits share the same VaultWorker mutex/order.
KDF, codec, disk, projection and merge work run on bounded blocking workers;
HTTP waits remain async. No native exports or desktop dependencies in the service.
Clients own navigation and temporary forms; clear all presentation data on lock,
sequence gaps, lifecycle teardown and session change. Native adapters own their
single clipboard/tray/keychain resource; no second owner during coexistence.

## Lifecycle and cancellation

States: locked -> unlocking -> unlocked -> locking -> locked; any state may
enter shuttingDown. A failed cleanup remains cleanupFailed, with no readable
vault or secret delivery. One unlock/create at a time; repeated attempts get
busy. Create saves before publishing a session. Unlock/create return a new
session only after worker completion and generation recheck. Failure leaves
locked. Creating uses an explicit file capability and must not overwrite an
existing file without a separately authorized replacement capability.

`vault.lock` is engine-scoped so it can cancel an unlock before a session exists.
Its admission increments the lifecycle generation and revokes secret delivery
immediately, including queued responses, events, cursors, transfers and native
prompts. Convert undelivered secret-bearing responses to cancelled errors with
the same ID. A receive already delivered before revocation cannot be recalled;
client also rejects old sessions. Reads check session at admission **and** delivery.
Drop decrypted vault data on its worker as soon as admitted vault writes finish,
independently of slow clipboard/native cleanup. Successful lock response and
vault.locked event occur only after persistence and ownership-checked clipboard/
platform cleanup. A dirty failed save is not silently discarded: lock returns
saveFailed and retains unsaved engine data inaccessible to reads until explicit
recovery; no successful locked event. Recovery is retrying vault.lock, which
retries persistence then cleanup; no new unlock allowed meanwhile. Failed
clipboard cleanup returns cleanupFailed; retry vault.lock without restoring data.

Cancellation is an acknowledged `engine.cancel` targeting a request ID; dropping
a Kotlin await alone changes no Rust state. Admission is the atomic transition
from queued to running under writer/lifecycle ordering, before any side effect.
Cancel before admission produces cancelled for the original request. Admitted
writes run through their barriers even when cancelled; the cancel result says
admitted. Read results can still be revoked before delivery. No vault mutex is
held across native prompts or network waits. Control messages are processed by a
separate scheduler; a blocked normal response consumer cannot block revocation.

`engine.shutdown` revokes new work and sessions, cancels queued work/transfers/
prompts, orders admitted writes, sync commits and native cleanup, flushes accepted
global settings writes, joins workers, then replies stopped. Failed barriers
return a sanitized error and keep the handle available for shutdown retry.
After stopped is received, destroy joins the runtime and frees buffers. Emergency
process termination offers only existing atomic-save guarantees, not a clean
shutdown. Do not block a UI/main thread waiting for shutdown or native replies.

## Revisions, retries and pagination

`entry.update` applies a patch preserving all unspecified fields, custom XML,
protected fields, history and binary references, and autosaves in the same writer
job. expectedRevision must equal the authoritative current revision; no partial
application on conflict. The receipt distinguishes committedRevision from last
successful persistedRevision (null if never persisted) and dirty status. A failed
save reports saveFailed with that receipt, retains dirty data and the same session;
retry `vault.save` with a fresh mutation ID and current revision. Never retry the
edit with a fresh ID, which would duplicate history.

A mutation ID is unique within an engine lifetime; scope includes method and
session. Duplicate IDs with identical normalized typed params return the original
receipt/error (under a fresh request ID), never reapply side effects. Retain up to
256 outcome records; when full, refuse new mutations with busy before admission.
Do not evict records in an active session. On lock wipe session data/receipts;
old-session requests get staleSession. Create IDs remain known for the engine
lifetime (up to the same cap); after their secret receipt is revoked return
outcomeExpired rather than reopening. No idempotency promise across engine
restart; reopen/reconcile persisted state first. A status request reports pending,
completed with exactly one receipt or error, or unknown. Unknown is not permission
to blindly retry. `vault.unlock` is not a retryable mutation.

Search returns at most 200 metadata rows, never passwords/protected custom values.
Details include only unprotected notes and unprotected fields; protected fields
(including protected notes) omit value entirely.
Passwords are always sensitive even if imported XML omitted its protection flag.
V1 details treats all `KPEX_PASSKEY_*` fields as protected descriptors, and
`entry.reveal` rejects that namespace with capabilityMissing: passkey private key
material never leaves Rust. Protected/password/private-key values cannot influence
ordinary search results. Only negotiated entry.reveal exposes other requested
protected fields. Treat **all**
vault-scoped results as sensitive. Cursor binds session/revision/query/filter/
group, expires after 30s or mutation/lock, at most 8 live cursors per engine. Reject
invalid cursors with invalidParams; restart search to obtain consistent results.

## Event reconciliation

Sequences start at "1", strictly increase per engine for every emitted event,
including events discarded on overflow. Never wrap; stop admitting work before
u64 exhaustion. Responses are correlated by ID, never by event order. Events
contain no secrets beyond minimal session/revision metadata; platform file handles
are still sensitive capabilities. Discard oldest ordinary events on overflow,
retain a coalesced engine.reconcile marker carrying the latest sequence. Lifecycle
revocation is authoritative even if its event is lost. A gap/marker makes clients
clear forms, suspend commands, call engine.status then vault.snapshot for the live
session, and restart paginated projections. Snapshot is captured atomically with
the event sequence watermark; discard buffered events at/below that watermark,
apply later ones in order, repeat reconciliation on another gap. Responses at old
revisions cannot overwrite newer client state. Event loss never loses a mutation
receipt. A reconnect/new engine always renegotiates; sequence restarts there only.

## Native requests and binary lane

Platform operations route via platform.request event + acknowledged platform.reply
control request, with operation ID, optional session, declared capability and
monotonic deadline (maximum 120s). Rust revalidates ID, generation and deadline
before accepting reply; duplicate/late reply returns accepted=false and disposes
returned capabilities. Cancellation emits platform.cancel, releases scoped access
and prevents late side effects. If a platform.request is lost to overflow, cancel
the operation and fail its parent; reconciliation never silently reopens a picker.
`files.select` is the parent request for V1 scoped file selection: it emits
platform.request and awaits a reply without holding the writer. The injected
native FileAccess resolver registers adapter-owned handles, with explicit
read/create permissions and engine generation, before returning them in
platform.reply. Never resolve client-invented tokens or paths. Successful reply
requires fileHandle; cancelled/failed replies must omit it. The select result
returns that validated token to unlock/create; opening a vault retains its file
access for subsequent saves until lock. Unused handles expire after 120s; at most
8 handles live per engine. Selection cancellation fails the parent with
platformCancelled. V1 native operations only choose/create scoped files. Credentials stay Rust-owned;
biometrics/clipboard need separate DTOs before their capabilities are introduced.

Binary bytes never enter JSON/base64. transfer.begin reserves at most 32 MiB per
transfer, 2 transfers and 64 MiB aggregate per engine; chunks at most 64 KiB. The
transport binary API is `write(transferId, offset:u64, ownedBytes)` /
`read(transferId, offset:u64, maxBytes:u32)` with owned-byte results. Offsets are
sequential; acknowledge actual next offset after each chunk; no sparse writes or
retry ambiguity (on interrupted acknowledgement, abort and restart). Calls copy
into zeroizing Rust buffers off UI; bridge releases returned buffers once. Reject
out-of-range/duplicate chunks before allocation. Idle timeout 30s, lifetime 120s.
finish verifies declared byte count, marks immutable, and returns the same token;
abort is idempotent. Completed uploads remain bounded until consumed once by their
owning method or timeout. Keyfile uploads may be pre-session and bind to engine
generation; attachment transfers require current session. Downloads use explicit
scoped file authorization and must be bound to a future attachment export request;
M1 must not advertise attachment transfer purposes until those DTOs exist. Lock,
cancel, timeout and shutdown wipe memory and remove private staged files. Use
private temporary storage, never a caller-supplied path. OS file handles retain
scoped permissions only for the operation and release on every terminal path.

## Inputs to M2 native policy gate

- Prove generated lifecycle + JSON + binary exports obey forbid(unsafe_code);
  no binding choice is approved yet. A failure returns through an ADR.
- Prove main-thread prompt dispatch without holding engine locks, scoped file
  lifetimes on iOS/Android, and exactly-once buffer release on every target.
- Establish whether desktop adapters remain Rust-owned or move to platform hosts;
  exercise one owner for each resource and cleanup retry without UI deadlock.
- Measure JVM/Native string copies; document secrets that cannot be wiped.
- iOS extension writes remain disabled until M5 establishes cross-process
  exclusion; a second in-process engine is not a writer coordination strategy.
