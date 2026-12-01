# Portable service: first M1 task

This crate starts M1 from the merged v1 contract. It does not yet implement the
vault vertical slice or satisfy M1 acceptance. Iced remains the application.

## Implemented boundary

- `Engine::start()` owns a current-thread Tokio runtime on a dedicated thread.
  Create/drop the engine on a shell lifecycle worker. No ambient runtime, native
  exports, desktop adapters, filesystem access or OS prompts are required.
- `submit(&[u8])` returns `Accepted`, `Backpressure`, `InvalidSize` or `Stopped`.
  It checks size, inspects a bounded routing hint, copies accepted input into a
  zeroizing buffer and reserves a response slot. It performs no domain work.
- Strict decoding runs on the engine thread. Every registered v1 request has a
  typed DTO. Unknown fields, duplicate keys (including escaped/nested keys),
  notifications, batches, invalid UTF-8, bad counters/UUIDs/tokens, explicit null
  in optional fields, invalid conditional DTOs and out-of-range sizes fail with
  sanitized protocol errors. Token syntax alone does not prove capability role.
- Up to 32 ordinary and 8 control submissions remain outstanding until their
  responses are received. Input and worst-case response bytes are reserved
  together, within 14 MiB ordinary / 2 MiB control budgets. The ordinary budget
  also reserves 64 KiB for the bounded, fixed-size lifecycle event queue. The
  byte budget can apply before the slot limit. Current control responses reserve
  4 KiB each; future control DTOs must preserve or increase that bound.
- `receive().await` is for one transport receiver. It returns owned `Message`
  buffers that wipe on drop; cancelling reception consumes nothing. Replies
  take priority over events. Drain all accepted replies, including after a
  shutdown response, until reception returns `None`. Duplicate active IDs get
  `invalidRequest` with a null ID and do not replace the original response.
- `engine.negotiate`, `engine.status`, `engine.cancel` and `engine.shutdown` run
  without domain capabilities. Only requested `engine` capability is returned;
  unknown/unimplemented capabilities are omitted. Failed version negotiation
  permits another attempt; successful negotiation is allowed once.
- `vault.lock` is permitted before negotiation and implements only the
  already-locked barrier. It emits a sequenced `vault.locked` event. Overflow
  retains at most 128 events with one coalesced `engine.reconcile` watermark.
  Lock/shutdown continue to progress when ordinary response slots are full.
- Cancellation removes queued valid work and acknowledges `cancelled`; a
  completed response still awaiting reception reports `completed`. This initial
  dispatcher has no asynchronous domain operations, so it cannot exercise the
  `admitted` write outcome yet. Received/completed IDs are not retained forever;
  clients must obey the engine-lifetime unique-ID rule.
- Shutdown rejects new submissions and supplies terminal cancellation responses
  for queued valid requests. Drop joins the runtime thread. There are no native,
  persistence, sync or domain workers to join at this stage.

Rust-owned input/output buffers, typed strings and duplicate-key scratch keys
wipe on drop. `Message` and text Debug output redact contents; DTOs intentionally
have no Debug implementation. Serde's internal scratch allocations, allocation
replacements and downstream managed strings do not have a deterministic wipe
promise. No request bodies or decoder/OS error text are logged or echoed in
errors. Request IDs are returned only after envelope validation.

## Verification and next work

`cargo test -p mykeepass-service --locked` checks all shared request fixtures,
all negative message fixtures and registry coverage. It executes the shared
unsupported-version and shutdown traces against the real dispatcher, and tests
capability filtering, cancellation, duplicate active IDs, count/byte saturation,
reserved control progress, response-slot retention, shutdown draining, event
overflow and redaction. This is not execution of the remaining vault/platform/
transfer scenario traces. `tools/check_protocol.py` remains the schema validator.

Before advertising `vault.basic`, integrate one authoritative `VaultWorker`
(shared with sync) and real scoped file capabilities. Add lifecycle generations,
opaque sessions, delivery-time revocation, worker cancellation/admission,
persisted revisions, idempotency receipts and failed-save lock recovery. Current
lock/shutdown behavior must then wait for the actual worker and cleanup barriers;
never reuse the empty-engine result as evidence of those barriers. Extend control
scheduling so an awaited domain job cannot occupy the control loop. Execute the
remaining race/failure fixtures against disposable vaults. Platform operations,
binary transfer ownership/timeouts and their capability negotiation follow with
those owners. M2 waits for the real vault slice; M0 native baseline is still open.
