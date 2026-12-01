# Portable service (M1)

The transport-free v1 dispatcher implements M1. Iced remains the application;
native exports, Kotlin bindings and Compose screens begin at M2/M3.

## Ownership and scheduling

`Engine::start()` owns a Tokio runtime on a dedicated thread, a single
`VaultService` and its `VaultWorker`. Construct/drop engines on a shell lifecycle
worker. `Engine::with_config` injects scoped storage cleanup, monotonic time and
creation KDF settings; the default KDF is the production configuration. No paths,
OS resources, HTTP listener or native exports are created by this crate.

`submit(&[u8])` inspects a bounded routing/header hint, reserves correlation and
response capacity, copies accepted input into zeroizing storage and returns
`Accepted`, `Backpressure`, `InvalidSize` or `Stopped`. Full typed decoding runs
on the service thread; no domain work runs on the submitter. `receive().await`
has one transport receiver and transfers an owned `Message` that wipes on drop.
Canceling reception consumes nothing. Accepted requests retain exactly one
terminal response; drain through `None` after successful shutdown.

Controls and native replies run independently of the one active vault job.
KDFs, codecs, persistence, projections and decrypted-data destruction use the
serialized blocking worker. `commit_sync` is the Rust-internal adapter for a
revision-checked, atomic merged commit on that same writer; HTTP and off-lock
merge work belong outside it. It has one pending/running permit and rechecks
session/generation at writer admission and result delivery. It is not an added
wire method or an advertised sync capability.

## Protocol behavior

All 19 registered v1 requests have strict typed DTOs. Unknown fields, duplicate
keys (including nested/escaped keys), notifications, batches, invalid UTF-8,
invalid counter/UUID/token encodings, null optional fields and size/conditional
violations fail with sanitized errors. Unknown capabilities are ignored;
unnegotiated domain calls fail. Successful negotiation occurs only once.

Create/unlock uses a native-selected, registered file capability. The engine
mints operation/file/session/cursor/transfer tokens with 244 random bits and
separate role prefixes. `register_file` is only for trusted host adapters with a
live operation; arbitrary JSON cannot grant access. The injected `ScopedFile`
performs reads and atomic writes on the vault worker. `CreateNew` must reject an
existing target atomically; replacement must implement the host's backup policy.
Scope Drop must be nonblocking, and the injected `Cleanup` barrier must await any
native release/prompt/clipboard cleanup before acknowledging lock/shutdown.
M2 must prove those actual native implementations and scoped lifetimes.

Search returns bounded metadata pages; protected standard/custom fields cannot
influence ordinary results. Details omit protected values. Passwords require
negotiated reveal even when imported XML left them unprotected. Passkey fields
are protected descriptors in v1, and `entry.reveal` rejects `KPEX_PASSKEY_*`:
private keys never leave Rust. The KDBX model wipes and redacts XML-unprotected
entry values too, preserving their original on-disk protection flags.

Updates preserve unspecified fields and create exactly one history snapshot;
autosave happens in the same writer job. Receipts distinguish committed and
persisted revisions. Failed saves retain dirty data; explicit save retry does not
repeat the edit. Up to 256 mutation outcomes are retained without eviction in a
live session. Identical normalized retries return the cached receipt/error;
changed parameters conflict. Lock wipes session outcomes, retains expired create
IDs for the engine lifetime, and never silently replays an unknown outcome.

Lock admission revokes the generation, queued work, prompts, transfers, cursors
and undelivered sensitive buffers immediately. Delivery rechecks that generation.
Admitted writes finish before the barrier. A failed dirty save retains inaccessible
data and the file grant; retry lock to persist it. Decrypted data drops on the
worker before slow native cleanup. Cleanup failure leaves no readable vault and
requires lock retry. Shutdown applies those barriers, rejects new domain work,
completes every accepted request and joins worker work before returning stopped.
Runtime destruction then joins the owned thread. Destroy without successful
shutdown is emergency best effort; it cannot promise recovery from failed storage.

## Bounds and timeouts

- 256 KiB input/output messages; 32 ordinary and 8 control slots remain reserved
  until reception, including completed responses. The vault admission queue has
  16 waiting jobs plus one active job; excess jobs get `busy` before admission.
- 14 MiB ordinary / 2 MiB control JSON budgets include input and reserved response
  bytes. The ordinary budget reserves 64 KiB for 128 fixed-size events. Current
  controls reserve 4 KiB output each. A byte cap can apply before a slot cap.
- Overflow coalesces an `engine.reconcile` watermark without losing responses;
  losing a platform request cancels its parent and releases registered grants.
  Snapshot and status carry reconciliation sequence watermarks.
- At most 8 live file grants (including the active vault); unused grants expire
  after 120s. Native selection operations have a 30s monotonic deadline. Duplicate,
  expired or revoked replies are rejected and late capabilities disposed.
- At most 8 live cursors; bound to session/revision/query/filter/group, expiring
  after 30s, mutation, sync commit or lock. Page size may change between pages.
- Keyfile uploads only: 2 transfers, 32 MiB each / 64 MiB total reserved, 64 KiB
  sequential chunks, 30s idle / 120s total lifetime. Bounds precede allocation;
  interrupted/invalid offsets discard the transfer. Completion is immutable and
  consumed once by create/unlock. Abort/lock/expiry/shutdown wipe owned bytes.
  Attachment purposes/downloads remain unavailable until their DTOs exist.

Owned input/output buffers, typed strings, scratch keys and result values wipe on
drop. Bounded output writers avoid reallocating plaintext. Debug redacts messages
and text; DTOs have no Debug implementation. Serde/codec scratch, allocator copies
and downstream managed strings do not have a deterministic wipe promise. Never
log raw traffic or expose decoder/OS diagnostics in protocol errors.

## Verification

`cargo test -p mykeepass-service --locked` runs 25 focused tests. The conformance
runner executes all 23 shared scenarios, including their actual failure/race
preconditions. It rebinds synthetic opaque handles and parent group UUIDs, and
anchors sequence/revision counters to each explicit setup; all remaining output
is compared against the shared fixtures. Separate tests cover byte/count limits,
256-outcome retention, failed lock recovery, cleanup retry after data destruction,
queued secret revocation, binary keyfiles with real KDBX create/unlock, response
pagination, private-key export denial and sync/lock writer ordering. Full workspace
lossless KDBX and merge tests, Clippy, dependency/license/security boundaries and
`tools/check_protocol.py` remain required.
