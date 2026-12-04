# 0009. Keep a private working copy and synchronize every storage provider through entry-level merge

- Status: Accepted
- Date: 2026-12-02
- Supersedes: ADR 0003's remote-only storage/sync model; its codec and merge decisions remain accepted.

## Context

The original product intent is a managed vault with user-selected storage. The
existing local-file-first design instead opens a user-visible KDBX directly and
adds WebDAV as optional synchronization. That gives local and remote storage
different persistence semantics and makes the user manage a working file.

Local files can also change through another KeePass client or an external sync
tool. Both local and remote storage therefore require the same lossless
entry-level reconciliation rather than unconditional replacement.

## Decision

### Private working copy and selected storage

1. Each registered vault has a stable app-managed identity and an encrypted KDBX
   working copy in the app's private data/state directory. The working copy is
   durable, survives restart/offline use, and is not presented as a user-managed
   file or location to choose. It is not a disposable cache: it may contain
   changes not yet published to storage. Never persist decrypted XML or keys.
2. The user chooses one storage target per vault: **Local file** or **WebDAV**
   for v0.1. The local path or platform-scoped document and WebDAV resource are
   storage targets, distinct from the private working copy. The local target
   remains a normal interoperable KDBX usable by other KeePass clients.
3. Persist the vault identity, display name, provider configuration, scoped
   access grants, last acknowledged storage revision, and pending-sync state.
   Credentials remain in `SecretStore`; unlock material follows existing
   keyfile/biometric policies. Private paths are implementation details.
4. Generalize the existing `RemoteStorage` abstraction to a provider-neutral
   storage contract; retain WebDAV as an adapter and add a local-file adapter.
   Portable Core owns merge and scheduling; platform capabilities provide
   sandboxed document access without assuming every selection has a filesystem
   path. This is planned work, not a claim about current API support.

### One persistence and synchronization workflow

- Accept edits through the serialized vault worker and atomically save the
  encrypted private working copy before reporting **Saved on this device**.
  Durably record pending publication so restart or lock cannot lose that state.
- While unlocked, synchronize on unlock, debounced edits, periodic checks and
  **Sync now** for either provider. Fetch the selected storage's current bytes
  and revision, decrypt and validate, and run the existing deterministic
  entry/group/metadata/attachment merge against the latest private state.
  Identical content may short-circuit work; local storage never bypasses merge.
- Preserve pre-merge encrypted backups, commit the merged private copy atomically,
  then publish the merged encrypted KDBX with the fetched revision as a
  precondition through the provider's documented write guarantees. Reject stale worker completions and rebase concurrent local
  edits through the authoritative writer. A failed publication leaves a durable
  private copy marked pending; do not mark it synchronized until publication is
  acknowledged. Recover an interrupted/ambiguous publication by fetching and
  merging again rather than blindly replaying an overwrite.
- A changed storage revision causes a bounded fetch/merge/publish retry. WebDAV
  uses conditional `PUT`/`MOVE` with ETags; creation uses `If-None-Match: *`.
  Local storage needs revision validation and platform-appropriate coordinated
  atomic replacement (sibling temp file, flush, replace for ordinary paths).
  Atomic replacement alone is not compare-and-swap: specify and test concurrent
  writer guarantees, including limitations with noncooperating external writers.
  Android SAF checks the revision immediately before writing, serializes app
  writes, and verifies the stored bytes after close. A provider that cannot
  complete the required checks returns a recoverable error.
- First attachment to an existing target fetches and validates it before
  establishing the private copy. New-vault publication must be create-only;
  if the destination already exists, offer opening/merging it after validation
  or choosing another target. A target that disappears after registration is
  an error requiring explicit recovery, not permission to recreate it silently.
- Authentication, key mismatch, corrupt KDBX, revoked file permission, missing
  target and offline errors preserve the private copy and pending changes.
  Use existing deterministic conflict rules and history preservation; surface
  merge results and recovery actions without asking users to resolve file copies.
- Lock stops decrypt/merge work and clears presentation secrets. Pending state
  survives lock/quit; accepted private saves finish under existing lifecycle
  guarantees. Quitting does not require storage to be reachable.

### Startup and storage UI

1. Startup loads the managed-vault registry on a worker behind the loading
   screen, then shows a vault chooser with **Create vault** and **Open existing
   vault**. Registered vaults show a display name, **Local file** or **WebDAV**,
   last successful sync, and pending/error status; never expose private paths.
2. Create/Open asks for storage type first. Local uses a native save/open picker;
   WebDAV asks for endpoint, database resource and authentication, with connection
   testing and advanced options. Creating then collects vault name and unlock
   credentials; opening fetches the existing encrypted database and asks for
   its password/keyfile. Download into an encrypted staging file in app data/state,
   validate after unlock, then atomically promote it to the private working copy.
   Handle cancellation, progress and retry throughout; clean up abandoned staging
   files without leaving a broken registered-vault entry.
3. Establish a durable private copy and registry entry before entering the
   workspace. A new vault may remain **Saved on this device — sync pending**
   after failed initial publication, with retry or change-storage actions.
   Opening an uncached existing vault requires a successful initial fetch.
4. Returning users select a registered vault and unlock its private copy without
   waiting for storage. Start reconciliation in the background after unlock;
   offline operation remains available with a visible pending/offline state.
   A missing private copy requires recovery from storage, not creation of an
   empty vault. Restore the selected vault's provider binding, credentials/access
   and durable pending state before scheduling sync; always fetch/merge before
   publishing offline edits. Keep the vault chooser available when remembering
   the last vault.
5. Replace optional **WebDAV Sync** configuration with per-vault **Storage**
   settings for either provider: location, credentials/access repair, connection
   test, **Sync now**, last success, pending changes and actionable errors.
   Distinguish **Saved on this device** from **Synced to storage** in the workspace.
   Explain the private offline copy in plain language without requiring the user
   to manage it. Entry conflicts follow existing history rules for both providers.
6. Changing storage retains the private copy and pending edits, validates the
   new target and merges if it exists, or publishes create-only if it does not.
   Switch the persisted binding only after successful reconciliation/publication;
   leave the previous target untouched. Never replace an existing target blindly.
   Removing a vault registration must explicitly warn if private unsynced changes
   would be deleted; it must not delete the chosen storage target implicitly.

### Pre-release implementation scope

Implement in the current Iced desktop app, extending the Rust storage and vault
services before screens. KMP/Compose work is out of scope for this change; it is
not a prerequisite for the storage correction. Do not describe the historical
Iced implementation as already compliant.

The app is pre-release. No migration of earlier app data, recent-file lists or
WebDAV settings is required. Implement the managed-vault model directly with
fresh app state; do not add legacy compatibility or migration flows. Opening an
existing user-selected KDBX remains a supported primary workflow, as described
above.

## Consequences

- Local file and WebDAV now share persistence, merge, retry and UI semantics.
  Users choose where a vault is stored rather than where the app's working copy
  lives; offline edits remain durable independently of provider availability.
- The existing merger and WebDAV transport remain reusable. A managed-vault
  registry, local provider, durable sync state, recovery flows and new
  service/UI contracts are required; completed historical phases do not satisfy
  this decision by themselves.
- Private encrypted copies and backups consume extra disk space and must follow
  restrictive permissions, retention and secret-memory policies. Local provider
  concurrency guarantees need explicit platform validation; a file watcher is
  only a scheduling hint, not a replacement for fetch/merge/conditional publish.
- Verification must cover both providers, process interruption between commits,
  concurrent writers, offline restart/unlock, lock during sync, lossless conflicts,
  missing targets/copies and access repair, using isolated state and
  ephemeral loopback WebDAV only.

### S1 implementation: local coordination contract

`StorageProvider` is the provider-neutral trait (`RemoteStorage` remains an API
alias). Local creation uses an atomic create-only hard link of flushed sibling
staging. Local replacement takes a persistent sibling advisory lock, checks the
ciphertext digest, flushes staging, checks the digest again and renames. This
serializes cooperating processes and detects external changes observed before
replacement. It **cannot** exclude an external client that ignores the lock and
writes in the final check/rename window. The default local adapter therefore
rejects replacement with a capability error; callers must explicitly select
advisory coordination for ordinary desktop files. WebDAV MOVE requires a
destination-tagged WebDAV `If` condition.

Android SAF uses a persisted read/write grant and SHA-256 revisions. Initial
publication fills an empty document reserved by the system picker. For edits,
the adapter checks the expected digest, writes the bytes, and re-reads the
document to verify it before acknowledging publication. SAF can expose an
incomplete write and permits external changes between the check and the
write. Failed or ambiguous writes keep the encrypted working copy pending.

Private state uses per-vault atomic records and owner-only directories/files on
Unix. Publication acknowledgement contains the exact private ciphertext digest:
any subsequent save is durably pending without a separate metadata-write window.
Windows inherits the user's private app-data ACL; no broader ACL is granted.
