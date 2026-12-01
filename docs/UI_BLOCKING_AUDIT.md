# Desktop blocking-work audit

Audited 2026-12-01 after macOS profiling exposed slow typing and a frozen
unlock window. This is a source call-path audit across the workspace, with
sampling evidence for rendering and unlock. Other findings are confirmed
synchronous call paths, not measured latency claims. The earlier typing
crash did not reproduce; its root cause remains unknown.

## Execution rule

Iced `view`, `update`, subscription construction, and their synchronous
helpers run on the UI thread. They must not perform filesystem I/O,
keychain/clipboard IPC, authentication waits, KDFs, vault codecs, or
database-sized work. A `try_lock` only avoids waiting to acquire a lock;
it does not make the work inside it nonblocking.

Use async APIs at service boundaries for work that can take time or block.
This is an architectural contract: callers must accommodate asynchronous
completion, and implementations can move work onto a worker without
redesigning those callers. Establish this boundary from the beginning,
including for synchronous native APIs wrapped by an async service.

Execution placement is a separate implementation requirement. An `async fn`
or `Task::perform(async { ... })` does not itself move synchronous work to a
worker: that work still occupies the thread polling the future until it
returns. Use a blocking worker for synchronous platform APIs and filesystem
operations, and a bounded worker boundary for crypto, codecs, merging, and
large projections. Use async I/O for network waits. Preserve native
main-thread requirements for window/tray APIs and theme detection; do not
indiscriminately move all platform calls to Tokio.

The portable core may retain synchronous crypto/codec primitives behind
these async service boundaries. Review both the caller-facing contract and
the scheduling implementation: a useful async API can still have a
scheduling bug, and fixing that bug does not diminish the API's value.

## Findings and status

P1 means a direct interactive freeze or executor starvation path that
should be corrected before treating responsiveness as complete. P2 means
startup, scale-dependent, or smaller repeated work. Priorities are engineering
judgment, not crash severity classifications.

| ID | Priority | Trigger and source path | Work and consequence | Status / required change |
| --- | --- | --- | --- | --- |
| UI-01 | P1 | Unlock/create: `state.rs::start_unlock` → `vault_job.rs::UnlockRequest::run` | Keyfile reads/parsing, KDBX read, KDF/decrypt/XML decode, or create/encrypt/atomic save previously ran inside `update`. | **Fixed:** blocking worker owns a private vault; completion carries an operation ID; duplicate submissions are rejected; locking invalidates late results. Recent-vault persistence also uses a worker. |
| UI-02 | P1 | Biometric unlock: same worker → `QuickUnlockManager::unseal` → `BiometricGate::verify` | Native verification can wait for human input; macOS bridge waits on a semaphore, Windows uses synchronous completion, Linux joins a helper thread. Keychain read and keyfile/KDBX work follow. | **Fixed for unlocking:** the whole unseal/open sequence is on the worker. Enrollment/revocation are covered by UI-06. |
| UI-03 | P1 | Save / upgrade / any successful CRUD: `state.rs::request_save`, `start_pending_save`, `after_local_mutation` → `VaultWorker::save/upgrade_and_save` → `VaultService::save/save_as` | Full database encoding, compression, fresh encryption/KDF, existing-file reads, backup creation/pruning, atomic write and fsync. Normal entry/group edits previously triggered this synchronously; `try_lock` did not help. | **Fixed:** async `VaultWorker` serializes persistence, CRUD, attachment removal and history restore on the authoritative mutex. One captured mutation runs at a time and includes autosave in the same worker job; concurrent saves/sync cannot interleave it. Pending commands cancel at lock, admitted mutations/save finish before lock/quit, and generations discard old-session receipts. Newer form edits survive completion, including further edits to a newly created entry. Failed saves keep dirty data for explicit retry. Explicit save/upgrade requests still coalesce by revision. |
| UI-04 | P1 | Rendering: `view/unlock.rs::view` → `can_biometric_quick_unlock_current_path`; `view/modals.rs::settings_modal` → `biometric_gate.is_available` / `is_current_vault_quick_unlock_enrolled` | Native biometric availability checks and keychain/isolated-store reads during view construction. Repeated when typing/rebuilding, even without pressing Unlock. Linux availability checks create/join a helper thread. | **Fixed:** async `QuickUnlockManager::query_status` performs availability and enrollment reads on a blocking worker. Views only read `QuickUnlockStatusCache`. One in-flight query coalesces path changes to the latest key; generation checks reject responses after path changes, lock, re-unlock and settings changes. Initial-path loading, settings opening and enrollment toggles refresh status. Settings shows pending/error states and explicit retry; password typing and redraws reuse the cache. |
| UI-05 | P1 | Attach/export/keyfile generation: `state.rs::start_attachment_import`, `start_attachment_export`, `start_keyfile_generation` | Whole-file reads, attachment copies/hashing, XML keyfile creation and atomic disk writes. Import then triggers UI-03 autosave. File size and storage latency are unbounded by the UI frame budget. | **Fixed:** async `FileService` runs reads, atomic exports and keyfile generation on workers. Dialog tokens capture the entry and session before picking; one active file operation rejects duplicates. Import buffers stay in the worker pipeline, and a cancellation check precedes attachment mutation plus save under the shared vault mutex. Lock cancels uncommitted imports; an active commit finishes before lock acquires the vault. Export/keyfile writes already started finish before lock/quit; stale completions cannot change selection or newer keyfile input. Unlock/create submission waits for the current requested keyfile. Buffers and generated XML are zeroized, including read errors, rejected imports and deduplication. Directory metadata checks around dialogs also run on workers. |
| UI-06 | P1 | Settings biometric toggle: `state.rs::start_quick_unlock_change` → `QuickUnlockManager::change_enrollment` | Synchronous enrollment lookup, human biometric wait, envelope encryption, keychain writes/deletes. | **Fixed:** the async platform service performs fresh lookup, optional human verification, envelope encryption and keychain set/delete on a blocking worker. Commands capture an explicit desired state and vault key, reject duplicates, suspend cached status queries while busy, and refresh status after completion/failure. An atomic operation gate orders session cancellation against write admission: pending prompts/lookups cannot initiate writes after lock; admitted writes finish before lock/quit. Generation checks discard old-session UI results. Temporary serialized passwords also zeroize on drop. |
| UI-07 | P1 | Clipboard copy/clear, timer expiry, lock and quit: `state.rs::copy_to_clipboard`, `handle_tick`, `lock_vault` → `ClipboardState` → async `ClipboardService` → `ClipboardManager` / `ArboardClipboard` | Native clipboard initialization/read/write under a synchronous mutex; auto-clear reads the clipboard to check ownership before clearing. Another clipboard owner can make access slow. | **Fixed:** one dedicated worker owns native clipboard access, serialized copy/clear commands and an autonomous expiry timer. The UI permits one copy and one clear in flight, caches metadata only, and rejects stale generations/sequences. Lock/manual clear revoke queued copies; a copy already in native IPC is followed by ownership-checked clearing. Full lock/quit completion awaits cleanup, but decrypted vault data drops before waiting on clipboard IPC. Clear failures retain ownership for retry; uncertain failed writes retain bounded candidate hashes. Errors are surfaced and prevent quit until retry succeeds. |
| UI-08 | P1 | Settings open/save/test and sync startup: `SettingsModalState::from_config`, `build_webdav_auth_from_modal`, `build_webdav_client_from_config`, `handle_test_webdav_connection`, `handle_save_settings` | Keychain loads/writes, config persistence, custom CA reads, PEM parsing and HTTP client construction occur before async HTTP work. `restart_sync_orchestrator_if_enabled` reaches this on unlock/settings completion. | **Fixed:** a dedicated settings worker performs credential reads/writes, custom CA loading, PEM parsing, client construction and config persistence behind deferred completions. Its bounded queue admits commands before futures are polled and orders settings and recent-vault writes against one worker-owned config. Views read cached credential presence; duplicate saves/tests are rejected. Modal/form and sync generations reject stale lookup, test, picker and startup results. Accepted global settings saves finish across lock; decrypted vault data drops before waiting for settings I/O. Quit also flushes queued config work. Errors preserve the draft for retry. HTTP transport remains async. |
| UI-09 | P1 | Background and manual sync: `sync/engine.rs::try_initial_upload`, `try_direct_local_upload`, `decrypt_remote_and_snapshot_local`, `prepare_merged_upload`, `commit_pull_only`, `commit_after_upload`, and `run_merge_retry_loop` | Async functions directly call export/decrypt/encrypt, database clones, merge and semantic comparisons, backup storage and atomic local writes. This blocks Tokio executor workers, rather than the UI directly. Long vault locks also cause UI `try_lock` operations to fail or silently return. | **Fixed:** sync uses the shared async `VaultWorker` for export, decrypt/snapshot, revision-checked encryption and commit/backup/disk work. Off-lock merge, semantic comparisons and ciphertext copies use a semaphore-bounded blocking pool. Transport remains async and never owns the vault mutex. Owned `Arc` vault/backup handles keep dispatched jobs valid. HTTP 412 retries, pending edits and master-key-mismatch semantics are preserved; lock orders against admitted commits and late uploads cannot reopen a locked vault. |
| UI-10 | P2 | Search, selection, filters, edits, sync revision changes: `state.rs::refresh_snapshot`, `flatten_groups`, `build_entry_detail`; `view/workspace.rs::entry_list_pane` | Synchronous full-vault search and counts, recursive subtree entry counts, protected-value/detail/history projection, and creation of every result row. Search refresh runs on each input change; rows are not virtualized. | **Fixed:** initial projections run on the unlock worker; subsequent projections use one coalesced vault-worker job with form/session generations and a 120ms search debounce. Stale jobs check cancellation before computing and cannot replace newer selections or reopened vaults. Revision caches share immutable group/entry/detail data via `Arc`; counts and group lookup indexes are cached, and subtree counts use one traversal. Entry and group lists construct only viewport rows plus overscan, with fixed row geometry and scroll reset on search/filter changes. A 10,000-entry synthetic debug profile measured 8.6ms cold and 25µs cached locally; these are diagnostic observations, not timing acceptance thresholds. |
| UI-11 | P2 | Startup before/inside Iced boot: `lib.rs::run_gui`, `AppDependencies::desktop`, `MyKeePassApp::boot` | Icon decoding, config reads, tray setup, and up-to-200ms blocking theme detection. Isolated secret-store construction is now lazy and does not read files. | **Fixed:** boot returns a loading screen and starts config loading on a blocking worker. Inputs/writes remain gated until success; corrupt/unreadable config stays intact with an explicit Retry action. Icons decode on workers and install after completion. Linux tray setup (including D-Bus waits) runs on the worker; macOS/Windows native tray handles still initialize on the main thread from decoded pixels. Theme observation registers on main, then awaits initial metadata with an async timeout. No startup path performs a WebDAV keychain read. |
| UI-12 | P1 (observed rendering cost) | Card/modal styles: `theme.rs::card_style`, `modal_card_style` | tiny-skia builds shadow pixel buffers across the entire shadow bounds on redraw. Debug interaction capture spent substantial time here. This is rendering cost rather than an async scheduling defect. | **Fixed:** use existing one-pixel borders and rounded surfaces with no custom shadows, following Ferry. |

Paths in the table are relative to `crates/mykeepass-app/src/` unless a
crate is named explicitly. Platform implementations live in
`crates/mykeepass-platform-desktop/src/`; `VaultService`, search and backup
storage live in `crates/mykeepass-core/src/`.

## Scope and distinctions

- Inspected app boot, every update branch and helper, subscriptions, and
  views; traced blocking effects into platform adapters, core, KDBX,
  merge, sync and WebDAV. Browser, proxy and passkey crates currently
  contain scaffolding rather than live desktop request handlers.
- `RemoteStorage` HTTP methods already use async reqwest/rustls. Native
  file picking uses `rfd::AsyncFileDialog`. Neither needs replacing with
  a synchronous picker or blanket `spawn_blocking` around async networking.
  Path metadata checks around dialogs now use a blocking worker; async
  native dialog handling is retained.
- KDBX codec, merge, search and `LocalBackupStore` are synchronous library
  services; that alone is not a UI-thread violation. The caller chains
  above establish where they run today.
- Small in-memory updates, clipboard/sync metadata polling, the tray's `try_recv`, async mutex acquisition,
  and ordinary bounded password generation are not equivalent to a
  KDF, file access or a native authentication wait. Do not replace cheap
  state changes with unnecessary task traffic.
- All findings in this audit now have explicit worker/scheduling fixes and
  regression coverage. This does not identify the earlier non-reproducing typing
  crash or replace profiling future features and pathological vaults.

## Regression coverage and next work

The unlock regression suite verifies deferred completion, duplicate
rejection, failure/retry, lock-versus-late-completion, and a mock biometric
gate that waits on a worker while the UI processes a timer event. Existing
create/reopen, KDBX 3.1 upgrade, attachments/history and isolated loopback
WebDAV tests cover behavior around the change.

Maintain the shared vault mutex for all callers rather than independently
spawning unordered writes. Keep channel-controlled slow storage, secret-store
and clipboard fakes to prove UI/executor progress without flaky elapsed-time
assertions. Extend lock, stale-completion, ordering and failed-save recovery
coverage with future workflows, and profile representative large vaults.

Persistence regression tests also use a channel-controlled backup store on
Tokio's single-thread executor: while a backup is held, the executor and UI
continue processing events. They cover coalesced save requests, preserved
form input on contention, failed-save/manual-retry recovery, edits after the
saved revision, active and not-yet-polled saves versus lock, stale completions
after re-unlock, and flushing coalesced edits before quit. The later command,
projection and sync regressions cover the completed migration beyond persistence.

Biometric-status tests hold native availability and keychain reads on workers
while a single-thread Tokio executor processes UI events and rebuilds views.
They verify that intermediate paths are coalesced, redraws and password typing
do not repeat platform reads, old-session results for the same vault path are
rejected, read failures stay cached until retry, and enrollment/revocation
refresh cached status. Status queries never request biometric verification.

Local macOS sampling found 59% of main-thread samples inside Argon2 during
the debug unlock capture and 77% inside rendering in a later debug
interaction capture. An optimized Rust build reduced rendering to about
21% of main-thread samples and spent about 70% on a native event wait.
The interaction sequences differed; these proportions identify hot paths
and are not an exact speedup benchmark. A normal release link also failed
in the existing `localauthentication-rs` Swift bridge; optimized Rust with
debug symbols built successfully and was used for that comparison.

File-operation regressions hold reads, backup saves and output writes on
channels while a single-thread executor processes UI events. They cover
captured picker targets, duplicate callbacks, stale pickers and reads across
re-unlock, lock versus an active import save, quit versus a started export,
newer keyfile form input, submission while a keyfile is pending, unpolled keyfile jobs versus lock, read/write failures
and failed-import-save recovery, including a delayed older save completion. Tests use temporary vaults and a file adapter;
no native picker, owner vault or default configuration is accessed.

Enrollment regressions hold lookup, verification, set and delete operations on
workers while a single-thread executor processes UI events. They cover duplicate
rejection, same-path re-unlock versus a late prompt, unpolled commands versus
lock, admitted writes/deletes versus lock/quit, native cancellation, lookup/write/
delete failures and retry, explicit intent when cached status is stale, captured
credential round-tripping, and surfacing an admitted keychain failure during quit.
All keychain and biometric adapters in these tests are isolated memory fakes.

Clipboard regressions hold native writes, ownership reads and clears on a
private worker while UI/executor events continue. They verify a single native
thread, duplicate rejection, unpolled copy cancellation by manual clear,
stale receipts across re-unlock, preservation of user-replaced contents,
autonomous expiry with no UI ticks, vault locking before slow clipboard
cleanup, quit ordering, retry after read/clear failures and uncertain failed
writes. Countdown metadata contains no text contents or ownership hashes.
All clipboard tests inject private memory backends; no owner clipboard is used.

Settings regressions hold credential reads/writes on channels on a single-thread
Tokio executor while timer events, form input and view construction proceed.
They cover eager admission of unpolled saves, duplicate rejection, ordered
recent-vault/config writes, lock/quit versus accepted writes, stale modal/test/
client completions, missing CA files, keychain/config failures and retry. A late
successful save updates global configuration without reopening the old modal.
The existing loopback WebDAV test covers async connection testing and background
startup/upload. All stores, paths and endpoints are isolated.

Sync worker regressions hold a backup on a channel on a single-thread executor,
verify independent event progress and lock ordering, preserve revisions after
backup failure and allow retry, and retain edits made during an upload. Existing
memory and loopback HTTP/HTTPS suites cover conflict retries, offline recovery,
attachment/deletion merges and master-key mismatch.

Mutation regressions queue commands behind a held save, reject duplicate
submissions, preserve newer editor input without duplicate entry insertion,
cancel unpolled commands across re-unlock, and flush admitted mutation/autosave
before quit. Existing GUI tests retain CRUD, attachment/history and failed-save
recovery coverage.

Projection regressions verify cache identity across unchanged revisions and
invalidation after edits, count correctness on a synthetic 10,000-entry vault,
bounded viewport rows including the final entry, coalescing while the vault is
busy, and rejection of old searches across lock/re-unlock. Existing GUI tests
cover selection, filters, history and dirty/save interactions with deferred
projections. Pixel/index conversions are bounded by actual result lengths.

Startup regressions hold config reads on a channel while the single-thread
executor processes timer events and builds the loading view. They verify gating
of premature writes/unlock, duplicate retry rejection, loaded-config seeding of
the ordered writer, explicit launch-path precedence, stale startup completion
rejection and malformed-config preservation/retry. Headless tests inject theme,
tray and memory platform dependencies. Uncontended vault lock also drops the
decrypted database on the vault worker rather than freeing a large vault in the
UI callback. Native window/tray smoke validation remains in Linux CI.
