# 0006. Expose async vault services and serialize blocking persistence on workers

- Status: Accepted
- Date: 2026-12-01

## Context

Vault save and upgrade perform encryption, compression, backup operations and
atomic disk writes. Calling them during Iced updates freezes interaction.
Sync also writes to the same authoritative vault. Independent save tasks must
not race each other or sync commits.

Async APIs are valuable architectural contracts: callers accommodate deferred
completion from the beginning, and implementations can move work onto workers
without redesigning those callers. Correct scheduling is an additional
implementation responsibility.

## Decision

Add a portable async `VaultWorker` service around the authoritative shared vault.
Retain synchronous `VaultService` primitives for execution inside workers and
standalone synchronous consumers. The service awaits the shared Tokio mutex
before dispatching a blocking job, so only one job per vault occupies the
blocking pool and existing sync commits remain serialized with UI persistence.
No desktop dependencies or C FFI are added to the portable core.

Initially migrate desktop save/autosave/upgrade. Permit one outstanding UI save
operation and coalesce further requests using the revision actually persisted.
Keep dirty in-memory data after save failures and allow explicit retry. Invalidate
UI completions on lock or vault change. Lock and quit wait for accepted writes,
including save futures that have not yet been polled and pending newer revisions.
Dispatched blocking jobs run to completion even if their futures are dropped.

## Consequences

Save I/O and crypto leave the UI and async executor threads. Tokio becomes a
direct core dependency, as it already is for portable sync. Callers of the async
service require a Tokio runtime. Acquiring the mutex bounds active blocking
jobs, but does not bound the duration of an individual save or lock's wait for it.

UI CRUD now runs as captured worker commands with autosave in the same job.
Pending commands cancel at lock; admitted commands finish before lock/quit.
Completions preserve newer form input and reject stale sessions. Sync uses the
service for crypto, snapshots and revision-checked commits, with semaphore-bounded
off-lock merge/comparison jobs and async transport. Both share the same vault
mutex. Snapshot/commit revisions, queued mutation cancellation, lock ordering and failed-save recovery have regression coverage.
Desktop projections, native platform operations and startup also have worker
boundaries, documented in the blocking-work audit. Uncontended lock drops the
decrypted database on a worker so large vault destruction stays off the UI.
