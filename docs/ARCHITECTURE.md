# Architecture

`mykeepass` is a cross-platform KeePassXC alternative with a pure-Rust portable
engine (`edition = "2024"`, `#![forbid(unsafe_code)]`). Iced remains the current
Linux/macOS/Windows UI. [ADR 0010](adr/0010-slint-desktop-ui.md) selects Slint as
its replacement, using typed Rust APIs and a toolkit-independent Rust controller.
The [desktop migration](SLINT_MIGRATION.md) reaches current feature parity,
qualifies native services/resources/packages, then changes defaults.

KMP/Compose, its dedicated internal JSON-RPC service, native bridge and build/
contract tooling are removed. S0 now has a separate opt-in Slint startup shell
and generated-only view crate; it does not yet open or edit vaults. See the
[implementation handoff](SLINT_PROGRESS.md) for validation and remaining gates.
Mobile apps are deferred; the pure-core and injected-capability boundaries stay
reusable without introducing a cross-language application bridge.

---

## 1. Confirmed Product & Platform Decisions

| Area | Decision |
| --- | --- |
| **GitHub Repo & IDs** | `cloudwalkerlabs/mykeepass`, App ID `dev.fanchao.MyKeePass`, Homebrew `cloudwalkerlabs/tap/mykeepass`, AUR `mykeepass-bin`, APT `mykeepass` |
| **Current Desktop GUI** | `iced` 0.14 with **`tiny-skia` CPU renderer** (no `wgpu`), `iced_fonts` (`lucide`), `ksni`+`zbus` tray on Linux, `tray-icon`+`mundy` on macOS/Windows |
| **Target Desktop UI** | Slint views with direct typed Rust controller/core APIs; winit/software renderer; no application domain ABI or JSON-RPC bridge. Iced remains until S0–S5 parity/qualification/cutover (ADR 0010). |
| **Shipped Binaries (v0.1)** | Desktop GUI (`mykeepass`) + Native Messaging proxy (`mykeepass-proxy`). Core remains modular so `mykeepass-cli` can be added anytime. |
| **KDBX Engine** | Lossless pure-Rust KDBX 4.0/4.1 read/write (+ KDBX 3.1 read) built on RustCrypto + `quick-xml` |
| **Browser Integration** | Direct hook into `keepassxc-browser` via `mykeepass-proxy` + `interprocess` IPC + pure-Rust NaCl `crypto_box`, including **Passkeys/WebAuthn** (`KPEX_PASSKEY_*`) |
| **Vault Storage & Sync** | Private encrypted working copy in app data/state; user-selected local file or WebDAV storage; shared fetch/entry-level merge/conditional atomic publish **while unlocked**; credentials in **OS Keychain** ([ADR 0009](adr/0009-private-working-copy-and-unified-storage-sync.md), implemented in Iced; preserve in Slint) |
| **v0.1 Feature Set** | Core CRUD & search, password/passphrase generator, Keyfiles, File attachments (`<Binaries>`), Browser login autofill + Passkeys/WebAuthn, System tray + auto-lock + timed clipboard auto-clear, OS Biometric quick-unlock |
| **Localization & Signing** | English-only for v0.1 (Fluent `i18n-embed` post-v0.1); macOS signed with org `MACOS_CERT_P12` + `LAContext` Touch ID quick-unlock |
| **Deferred (Post-v0.1)** | TOTP 2FA, additional `RemoteStorage` providers (S3/SFTP/OpenDAL), Android/iOS implementation (future Slint option, not part of the desktop MVP) |
| **Distribution Channels** | Full `cloudwalkerlabs/ferryapp` parity: GitHub Releases (GPG-signed `SHA256SUMS.asc`), GitHub Pages + signed APT repo (`debian:12`/`13`), Homebrew tap, Arch AUR (`mykeepass-bin`), Windows NSIS installer |

---

## 2. Two-Tier Mobile-Ready System Architecture

Async service APIs make callers accommodate deferred completion and allow
implementations to move potentially blocking work off thread without changing
those callers. Execution placement must also be correct: the implementation
must dispatch synchronous crypto and disk work onto workers.

Unlock/create use a blocking worker with a private vault and operation-ID-checked
completion. The portable core's async `VaultWorker` service now handles
save/autosave/upgrade. It acquires the authoritative vault's Tokio mutex before
`spawn_blocking`, limiting blocking-pool occupancy to one job per vault and
serializing writes with existing sync commits. The UI coalesces pending save
requests by revision and invalidates stale completions. Lock and quit wait for
accepted saves before dropping secrets. See
[ADR 0006](adr/0006-async-vault-service-and-worker-scheduling.md).

Biometric availability/enrollment reads use the desktop platform's async
`QuickUnlockManager::query_status` service, which schedules synchronous native
and keychain calls on a blocking worker. Views read a UI-owned status cache.
Only one query is in flight; path changes coalesce to the latest key, while
generations reject responses from earlier paths or vault sessions. Settings
opening, explicit retry and enrollment toggles refresh the cache. Enrollment
and revocation use the async `QuickUnlockManager::change_enrollment` service.
It rechecks the keychain on a blocking worker and applies the captured desired
state, so stale cached status never reverses the user's intent. One enrollment
command stays active until its native work returns. Status queries are suspended
during the change and refreshed on completion, cancellation or failure.

An atomic operation gate orders session cancellation against admission of a
keychain write. Lock cancels pending lookup/prompt work; native prompts may return
later, but cannot initiate a write after cancellation. If a write/delete was
already admitted, it finishes with the captured vault key and lock/quit await
its completion. Generation checks reject old-session UI results. Temporary
credentials stay in secrecy/zeroize containers; serialized password payloads
zeroize on drop.

The desktop's async `FileService` wraps injectable synchronous file adapters
on blocking workers. Attachment dialogs capture the entry and vault session
before picking, and only one file operation is active at a time. Import reads
hold no vault lock; bytes remain zeroized in the worker pipeline. A cancelled
import is discarded before mutation. Attachment mutation and save execute
under the shared vault mutex, so a commit already running finishes before
lock can drop the database. Exports copy attachment bytes on the vault worker
and perform atomic output writes on the file worker. Keyfiles are generated
and written on the file worker; only metadata reaches the UI. Unlock/create
submission waits for a keyfile requested by the current form so it cannot
silently proceed without that credential.

Lock/quit cancel uncommitted file work and wait for exports/keyfile writes
already dispatched. A started atomic write completes at its selected path,
even if its form/session is later invalidated; stale completion cannot replace
newer form input. Async native pickers are retained, with directory metadata
checks moved onto workers. See UI-05 in the blocking-work audit.

The async `ClipboardService` uses a dedicated thread for native handle creation,
all clipboard IPC and handle destruction. It serializes a bounded command queue
and owns the expiry timer, so clearing does not depend on UI ticks. UI state
allows one outstanding copy and one clear and renders only cached metadata.
Queued values use `SecretString`; native reads and ownership hashes zeroize.

Lock/manual clear revoke copy sessions before dispatching cleanup. Unpolled or
queued copies from those sessions cannot write; an already-running native copy
is followed by ownership-checked clearing on the same worker. Generation and
worker sequence checks reject stale UI receipts. Lock drops decrypted vault
data after its persistence/commit barriers, then awaits clipboard cleanup before
reporting full completion or quitting. A slow native clipboard call can delay
cleanup without retaining the decrypted vault or blocking UI/executor threads.

Failed reads/clears retain ownership and are retried by the worker. A failed
native write may have changed the clipboard, so the manager retains previous
and attempted ownership hashes (at most eight) until a successful copy or
verified clear resolves them. At the cap it must resolve ownership before
attempting another write. Content comparisons remain constant-time, and
unrelated user contents are preserved. See UI-07 in the blocking-work audit.

Desktop settings use a dedicated `SettingsWorker` with a bounded nonblocking
command queue and async completion receivers. It owns the latest persisted
configuration and orders settings saves with recent-vault updates, preventing
older snapshots from overwriting newer settings. Commands are admitted before
their returned futures are polled. The worker performs keychain reads/writes,
custom CA reads, PEM parsing, HTTP client construction and config persistence;
HTTP requests continue on async transport. Passwords/tokens remain in secrecy
containers and only credential-presence metadata reaches the form.

One settings save freezes its draft until completion; failures preserve input
for retry. Modal/form and sync generations discard stale status, test, picker
and client completions. Accepted settings writes are global, survive vault lock,
and update current configuration even when their originating modal is gone.
Lock drops decrypted vault data before awaiting settings persistence; quit also
flushes queued configuration work. Startup loading has its own initialization worker boundary.

Initial vault projections are built during unlock on its worker. Subsequent
projections use the authoritative vault worker, permit one active job, coalesce
new input and discard stale generations before work and on completion. Search
input has a 120ms debounce. Revision caches retain shared immutable group,
result and selected-detail projections; changed queries reuse counts and groups,
and selection changes reuse results. Group subtree counts use one traversal.
Entry and group lists use fixed-height viewport windows with overscan and spacer
rows; search/filter changes reset entry scrolling. No full result list is
constructed during rendering.

Boot builds a loading screen without disk/keychain access. A worker reads
configuration; successful completion seeds the ordered settings writer and
recent-vault UI, while malformed/unreadable files remain untouched behind an
explicit Retry action. Unlock/settings writes are gated until initialization
succeeds. Window/tray PNGs decode on workers; Linux tray/D-Bus setup also runs
there. macOS/Windows native tray and window operations retain main-thread setup.
A main-thread `ThemeQuery` registers native observation without waiting; its
initial result uses an async timeout. Test dependencies inject the theme and
never create owner tray/clipboard/keychain state.

UI surfaces use borders without blurred shadows for tiny-skia redraws.
The [desktop blocking-work audit](UI_BLOCKING_AUDIT.md) records the fixes and
regressions for all audited desktop paths. Sync runs synchronous core primitives
through the shared async vault worker and bounds off-lock merge/comparison jobs
with a semaphore. UI mutations also run through that worker. A single captured
command includes its autosave, cancels before admission on lock, and completes before lock/quit
once admitted. UI generations preserve newer drafts and reject stale receipts;
further edits to a newly inserted entry retain its UUID.

The current and target shells share a strict two-tier boundary:

1. **Portable Headless Core Tier (zero desktop dependencies and C FFI):** KDBX,
   passkey, merge, sync, WebDAV and core crates retain RustCrypto/rustls and their
   injected capability traits. One authoritative `VaultWorker` serializes edits,
   autosave and sync commits. No Slint/Iced types or native exports enter this tier.
2. **Platform Shell Tier:** Iced remains working during migration. The planned
   Slint view binds to a safe Rust application model/controller, which calls
   existing workers/services directly. Reuse native desktop adapters through
   core traits. Keep the model free of toolkit/native dependencies so future
   mobile shells can reuse it without a mandatory domain bridge.

The model owns bounded commands/results, session/revision generations, draft
state and delivery invalidation. Direct Rust integration preserves the same
lock/quit persistence and native cleanup barriers; it does not allow synchronous
KDFs, file/native IPC or database-sized projections in callbacks. Slint row models
contain bounded metadata projections, not a second decrypted database. Secret
text/native buffers need explicit lifetime review and clear-on-lock behavior.
See [ADR 0010](adr/0010-slint-desktop-ui.md) and the
[module map and gates](SLINT_MIGRATION.md#rust-integration-and-module-ownership).

The Android shell hosts a single-pane vault workspace in
`mykeepass-slint-mobile-view`. Both shells import credential forms, vault rows,
search, entry presentation, the entry editor, generator, sync status and About from
`crates/mykeepass-slint-shared/ui`. The Android shell owns navigation and drafts.
The controller owns scoped-document and WebDAV onboarding, offline unlock,
private-copy recovery, and serialized edits through `VaultWorker`.

Desktop entry consolidation reviews exactly two entries through the controller.
The first entry retains its identity and group. Unique fields carry over, and
conflicts require an explicit choice. Passkey attributes move together as one
credential. The worker validates the review revision and atomically saves the
merged entry and removal of the second entry, using the vault’s Recycle Bin
setting.

Android supplies scoped keyfiles and attachments, sealed biometric credentials,
and the clipboard. A scoped export selects its destination before the worker
reads attachment bytes. Imports and exports carry the session epoch so that a
late picker result can be dropped after lock. Attachment and storage document
pickers get a bounded focus-loss window. Other background transitions clear
the UI and request flush-and-lock. Android pauses admission of automatic sync
while backgrounded. The per-vault sync gate coordinates manual sync, background
sync, and storage changes. The Android settings page reflects the binding
returned by the durable acknowledgement worker and can switch between a scoped
document and WebDAV while preserving the previous destination.

The former `mykeepass-service` JSON-RPC dispatcher, native bridge and KMP client
are retired. This does not change the external KeePassXC-Browser Native Messaging
protocol. Historical design/evidence is retained in Git, not as an active runtime.

```mermaid
flowchart TB
    subgraph Desktop["Desktop shell tier: Linux / macOS / Windows"]
        Iced["Current Iced desktop (default until cutover)"]
        Slint["Planned Slint view + Rust bindings"]
        Model["Planned safe Rust app model / controller"]
        DesktopOS["Desktop adapters: keychain / biometrics / clipboard / tray"]
        BrowserSrv["Browser integration"]
        Proxy["Native Messaging proxy"]
        Ext["keepassxc-browser extension"]
    end
    subgraph PortableCore["Portable Core: pure Rust, no UI/native dependencies"]
        Core["VaultService / VaultWorker / capability traits"]
        Passkey["Passkey codec / crypto"]
        Sync["Storage / sync orchestration"]
        WebDAV["WebDAV transport + rustls"]
        Merge["Lossless entry-level merge"]
        KDBX["KDBX / RustCrypto"]
    end
    Slint -.->|"typed Rust commands and snapshots"| Model
    Model -.-> Core
    Model -.-> Sync
    Iced --> Core
    Iced --> Sync
    DesktopOS -.->|"implements injected traits"| Core
    Ext <-->|"Native Messaging JSON"| Proxy
    Proxy <-->|"local IPC"| BrowserSrv
    BrowserSrv --> Core
    BrowserSrv --> Passkey
    Core --> KDBX
    Core --> Passkey
    Sync --> Merge
    Sync --> WebDAV
    Merge --> KDBX
```

The Android Slint shell injects Keystore, biometrics, clipboard, and document
adapters into `AppController`. Kotlin owns Android OS APIs and forwards
system Back from nested screens to the Slint event loop. Rust worker threads
call those adapters through JNI, while the controller owns vault operations
and the background flush-and-lock barrier. SAF uses persisted permissions
and SHA-256 revisions. Managed SAF writes check the current revision and
verify the stored bytes after publication. External writers can race the
revision check because SAF offers no atomic conditional replacement.
Android 14 and newer can start a separate Credential Manager passkey activity
from a system picker. It opens a managed private vault on a Rust worker and
shares the managed-vault write lease with the main app.
Shared config, document and picker interfaces, and
touch-first Slint views remain available for an eventual iOS shell. See
[ADR 0011](adr/0011-slint-mobile-shells.md) and the [Android build and verification instructions](../mobile/android/README.md).

---

## 3. Current Cargo Workspace Layout

Slint/controller ownership is described in [SLINT_MIGRATION.md](SLINT_MIGRATION.md).
S0 adds `mykeepass-slint-view` (generated properties/callbacks only) and
`mykeepass-slint-app` (isolated preview composition/startup worker). A shared
`mykeepass-desktop-config` crate owns the existing desktop paths/settings/idle
tracker; `mykeepass-platform-desktop::config` re-exports the same types for Iced.
This lets startup load the same registry/config without linking native services.
The toolkit-independent vault controller is still pending S1.

```text
mykeepass/
├── Cargo.toml                           # Workspace root + [workspace.lints]
├── about.toml                           # cargo-about accepted licenses & targets
├── about.hbs                            # THIRD_PARTY_LICENSES.html template
├── .github/
│   ├── dependabot.yml                   # Weekly cargo (iced grouped) + actions
│   └── workflows/
│       ├── ci.yml                       # PR & main checks
│       └── build.yml                    # Release & OS packaging pipeline
├── packaging/
│   ├── release-key.asc                  # Cloudwalker Labs GPG release public key
│   ├── release_key.sh                   # Ephemeral GNUPGHOME helper
│   ├── linux/                           # .deb, check_deb, apt_repo, check_apt_repo, PKGBUILD, .desktop
│   ├── macos/                           # build_app.sh, Info.plist.in, cask.sh, mykeepass.rb.in
│   └── windows/                         # installer.nsi
├── site/                                # GitHub Pages landing page + apt repo host
├── crates/
│   ├── mykeepass-kdbx/                  # [Core] Lossless KDBX 3.1/4.0/4.1, keyfiles, attachments
│   ├── mykeepass-passkey/               # [Core] Pure-Rust WebAuthn (ES256/EdDSA, CBOR/COSE, KPEX_PASSKEY_*)
│   ├── mykeepass-merge/                 # [Core] Deterministic entry/group/binary/metadata merger
│   ├── mykeepass-sync/                  # [Core] RemoteStorage trait, background sync orchestrator
│   ├── mykeepass-sync-webdav/           # [Core] WebDAV provider (PROPFIND, ETag If-Match, Basic/Digest/Bearer)
│   ├── mykeepass-core/                  # [Core] Vault service, platform traits, search, password generator
│   ├── mykeepass-platform-desktop/      # [Desktop] OS Keychain, Biometrics, Clipboard
│   ├── mykeepass-browser/               # [Desktop] keepassxc-browser NaCl server + interprocess IPC
│   ├── mykeepass-proxy/                 # [Desktop] Minimal standalone Native Messaging proxy binary
│   └── mykeepass-app/                   # [Desktop] Iced tiny-skia GUI, tray, clipboard, manifest installer
└── tests/
    └── fixtures/                        # Real KeePassXC-generated .kdbx test vectors
```

### Platform Injection Traits (`mykeepass-core`)

- `SecretStore`: Read/write/delete named secrets (WebDAV credentials, sealed quick-unlock keys) in the platform keychain.
- `BiometricGate`: Prompt native OS biometrics (macOS Touch ID via `LAContext`, Windows Hello, Linux polkit/Secret Service; future iOS Face ID / Android BiometricPrompt) to unseal a session quick-unlock key.
- `ChallengeResponseProvider`: Retained portable HMAC-SHA1 challenge-response interface for future adapters; no desktop USB implementation is shipped.
- `BackupStore`: Atomic local file write + rolling pre-merge backup snapshots (desktop directory vs future iOS App Groups container / Android app-private storage).

---

## 4. Core Subsystem Designs

### 4.1 Lossless KDBX 4.0/4.1 Codec (`mykeepass-kdbx`)

- **Formats:** Full KDBX 4.0/4.1 read/write (Argon2d, Argon2id, AES-256-CBC, ChaCha20, Twofish; inner stream ChaCha20 & Salsa20; GZip compression); KDBX 3.1 read and safe upgrade to 4.1.
- **Timestamps:** Vault dates use Jiff calendar fields in UTC to cover the full KeePass date range through year 9999. KDBX 4 keeps its little-endian seconds since 0001-01-01, and sync uses Jiff instants with RFC 3339 for persisted sync status.
- **Composite keys:** Master Password + Keyfiles (v1/v2 XML with SHA-256 verification, 32-byte raw, 64-byte hex, arbitrary file hash). The codec also retains Hardware HMAC-SHA1 Challenge-Response hooks for future adapters; the desktop does not supply a hardware-token backend.
- **Lossless round-tripping:** Preserves unrecognized XML elements/attributes, `CustomData` (`KeePassXC-Browser Settings`), `KPEX_PASSKEY_*`, custom icons, `History`, and `DeletedObjects`.
- **File attachments (`<Binaries>`):** Inner header binary pool with SHA-256 deduplication and unreferenced-blob GC on save.
- **Atomic disk writes:** Write to sibling temp file + `sync_all` + atomic rename.

### 4.2 Browser Integration & Passkeys (`mykeepass-browser`, `mykeepass-proxy`, `mykeepass-passkey`)

- **Native Messaging proxy (`mykeepass-proxy`):** Minimal binary reading/writing 4-byte native-endian length-prefixed JSON on `stdin`/`stdout` and relaying over local IPC (`interprocess`: user-private `0600` Unix domain socket on Linux/macOS; user-scoped Named Pipe on Windows).
- **Manifest installer:** Built into Settings to register `org.keepassxc.keepassxc_browser.json` for Firefox, Chrome, Chromium, Brave, Edge, and Vivaldi across Linux/macOS/Windows, with **KeePassXC coexistence detection and backup/restore**.
- **NaCl `crypto_box` protocol:** Pure-Rust Curve25519 + XSalsa20 + Poly1305 (`crypto_box`), wire-compatible with `tweetnacl-js` in `keepassxc-browser`:
  - Pairing & session: `change-public-keys`, `get-databasehash`, `associate`, `test-associate` (associations stored in root group `CustomData` under `KeePassXC-Browser Settings`).
  - Vault lock transitions retain the transport key exchange and require the extension
    to revalidate association against the next vault session. The host announces lock
    and unlock events and opens the unlock flow for an encrypted
    `get-databasehash` request carrying `triggerUnlock`.
  - Credentials: `get-logins`, `set-login`, `generate-password`, `lock-database`, `database-locked`/`database-unlocked`, `get-database-groups`, `create-new-group`.
  - Passkeys use explicit Slint consent for `passkeys-register` and `passkeys-get`.
    Registration can create an entry or attach the credential to an existing live
    entry without passkey fields. The vault worker validates the chosen entry and
    the reviewed revision before saving.
- **Portable Passkey Engine (`mykeepass-passkey`):**
  - Implements the portable `KPEX_PASSKEY_*` schema (`KPEX_PASSKEY_CREDENTIAL_ID`, `KPEX_PASSKEY_PRIVATE_KEY_PEM`, `KPEX_PASSKEY_RELYING_PARTY`, `KPEX_PASSKEY_USERNAME`, `KPEX_PASSKEY_USER_HANDLE`, `KPEX_PASSKEY_FLAG_BE`), compatible with KeePassXC, KeePassDX, Strongbox, and KeePassium.
  - Pure-Rust WebAuthn cryptography: ES256 (`p256`), EdDSA (`ed25519-dalek`), CBOR/COSE (`ciborium`).

### 4.3 Managed Storage & Entry-Level Background Sync (`mykeepass-sync`, `mykeepass-sync-webdav`, `mykeepass-merge`)

**Implemented in the Iced shell (S1–S3):**
[ADR 0009](adr/0009-private-working-copy-and-unified-storage-sync.md) supersedes
the remote-only model. Each vault has a durable encrypted private working copy
in app data/state and one user-selected storage target: local file or WebDAV.
The user does not choose or manage the working-copy path. Accepted edits save
there atomically before publishing to storage; pending publication survives
restart, lock and offline use. The managed-vault registry tracks the provider,
revision and sync status; credentials stay in `SecretStore`.

Both providers fetch and validate current storage, use the existing lossless
entry-level merger, back up and commit the merged private copy, then publish
conditionally and atomically. Revision conflicts re-fetch/re-merge, and failed
publication retains pending edits. `mykeepass-sync::local::LocalFileStorage`
uses content-digest revisions, atomic create-only hard links, and explicit
advisory coordination for replacement. Its default strict mode rejects
replacement without coordination. The desktop opts into the ordinary-file
advisory guarantee: cooperating processes serialize, while noncooperating writes
in the final check/rename window cannot be excluded. Rename alone is never
claimed as arbitrary-writer CAS. Unsupported operations return capability errors. Never silently overwrite
or recreate a missing registered target. The private-copy commit and provider
publication need durable recovery across interruptions, not a distributed atomic
transaction. See [PLAN S1–S3](PLAN.md#s1--managed-vault-persistence-and-provider-contract)
for implementation and acceptance evidence in the current Iced app; Slint must
preserve these semantics for this correction.

`mykeepass-core::managed` owns independent atomic per-vault records and encrypted
working copies. Publication records acknowledge a private ciphertext digest;
subsequent saves are durably pending even if interrupted before metadata writes.
`mykeepass-sync::managed` serializes acknowledgements through the vault worker.
`mykeepass-app::{managed_job,state::managed_ui}` own asynchronous onboarding,
provider restoration, staging validation, registry generations, and Storage
transitions. Private state lives under `AppPaths::managed_dir` in app-local data;
global preferences do not serialize former recent-file or global WebDAV fields.

- **Modular `StorageProvider` trait (`RemoteStorage` API alias):**
  - `test_connection() -> Result<ServerCapabilities, SyncError>`
  - `stat(path) -> Result<Option<RemoteMetadata>, SyncError>` (ETag, Last-Modified, length)
  - `download(path) -> Result<RemoteBlob, SyncError>`
  - `upload_atomic(path, bytes, expected_etag) -> Result<RemoteMetadata, SyncError>`
- **WebDAV provider (`mykeepass-sync-webdav`):**
  - Built on `reqwest` (`rustls-tls`) + `quick-xml` (`PROPFIND`).
  - HTTP Basic, Digest, and Bearer/App-Password auth; optional custom root CA pinning for self-hosted servers (Nextcloud, OwnCloud, Synology, Caddy, rclone).
  - Credentials persisted in OS Keychain via `SecretStore`.
  - Optimistic concurrency with `If-Match: <etag>` (or `If-None-Match: *` on first upload) and optional temp-`PUT` + `MOVE`; HTTP `412 Precondition Failed` triggers bounded re-fetch + re-merge retry.
- **Entry-level deterministic merge (`mykeepass-merge`):**
  - UUID-anchored merging of Entries, Groups, Metadata, CustomIcons, CustomData, and Binary Attachments.
  - Conflicting edits: newer `LastModificationTime` becomes active; older snapshot is **preserved in `Entry.History`** (deduplicated and trimmed to DB history limits — zero data loss).
  - Moves: latest `LocationChanged` wins. Deleted-parent candidates first resolve
    to surviving ancestors on both sides, before deterministic tie-breaking, so
    equal deleted UUIDs with different ancestry cannot move entries/groups again
    on repeated sync or depend on input order.
  - Deletions: `DeletedObjects` tombstones compared against `LastModificationTime` (`DeletionTime > LastModificationTime` keeps deleted; newer edit resurrects and clears stale tombstone).
  - Attachments: binary pools merged by SHA-256 content hash with collision-free `Ref` ID remapping.
  - Master key mismatch: abort merge safely, preserve local vault intact, notify user in UI.
  - Verified with a `proptest` property-based test suite (idempotency, no-loss history, tombstone dominance, attachment ref integrity).
- **Unlocked-only background sync state machine:**
  - Runs on background `tokio` tasks while the vault is unlocked (unlock check, debounced local save ~3s, periodic poll default 2m, manual "Sync Now", exponential backoff on offline/5xx).
  - Saves rolling local pre-merge backups (last 5 snapshots) before atomic local commit.

### 4.4 Desktop Platform & Current Iced GUI (`mykeepass-platform-desktop`, `mykeepass-app`)

**Implemented storage/startup workflow (ADR 0009):** loading → managed-vault
chooser → Create/Open → Local file/WebDAV configuration → create credentials or
unlock → workspace. Existing registered vaults unlock their private copy even
offline and reconcile in the background. Initial open requires fetching the
selected storage; a missing private copy offers recovery. Per-vault **Storage**
settings replace optional WebDAV settings for both providers. Workspace status
distinguishes **Saved on this device**, pending/offline/errors and **Synced to
storage**, with last success and retry. Storage changes validate/merge before
switching the binding. The app is pre-release; no migration of earlier app data
or settings is required. Existing user-selected KDBX files use the normal Open
flow.
These behaviors are implemented in Iced and are required parity for the Slint
replacement. New browser approval screens belong to Slint/product Phase 4; the
UI replacement does not itself claim those unimplemented features.

- **Iced (`tiny-skia`) UI:** Unlock/Create view, 3-pane workspace (Group Tree | Searchable Entry List | Entry Inspector with attachments, passkey indicator, and history diff/restore), Password Generator modal, per-vault Storage status/settings, settings. Browser approval UI is planned separately with product Phase 4.
- **OS Biometric Quick-Unlock:**
  - macOS: `LAContext` (`evaluatePolicy`) gating a sealed quick-unlock key (works cleanly with the org's self-signed `MACOS_CERT_P12` without Apple Developer ID Data Protection Keychain entitlements).
  - Windows: Windows Hello (`UserConsentVerifier`) + DPAPI / Credential Manager.
  - Linux: Secret Service (`zbus`) / polkit session gate with graceful master-password fallback.
- **Hardware-token support (deferred):** Desktop YubiKey controls and USB dependencies are removed. Portable `ChallengeResponseProvider`/`ChallengeResponseKey` interfaces and KDBX composite-key support remain. The desktop supports password/keyfile vaults; vaults requiring hardware challenge-response need a compatible password manager. Legacy hardware-bound biometric enrollments return an explicit unsupported error. See [ADR 0005](adr/0005-defer-desktop-hardware-token-support.md).
- **OS-session vault unlock:** The desktop stores a masked password/keyfile composite
  key in the OS keyring after unlock. A random, zeroizing share stays in the running
  process. Creation, external open and successful biometric unlock can also
  populate the cache when monitoring is enabled. Idle lock clears the workspace
  but permits reopening without a new biometric prompt. Explicit vault lock,
  an OS lock or suspend notification, or process exit revokes access by dropping
  the process share. Keyring deletion runs independently of vault saving and
  clipboard cleanup. An orphaned masked share cannot reopen a vault. The normal unlock
  form is available whenever the cache or monitor is unavailable. Windows enables
  caching on its first native unlock event after app launch. Linux uses the
  current logind session's lock, activity, and sleep events.
- **Tray, Auto-Lock & Clipboard:** `ksni`+`zbus` (Linux), `tray-icon`+`mundy` (macOS/Windows), idle/sleep auto-lock, timed clipboard auto-clear (`arboard` with `wayland-data-control`) verifying clipboard content before clearing.

---

## 5. CI, Security Gates & OS Packaging (`cloudwalkerlabs` Standard)

Modeled directly on `cloudwalkerlabs/ferryapp`:

### 5.1 PR & `main` CI (`.github/workflows/ci.yml`)
- `cargo fmt --all --check`
- `cargo audit --deny unsound`
- `cargo tree` boundary checks (no `lru`/`wgpu`, no `iced`/desktop crates in Portable Core or `mykeepass-proxy`)
- `cargo clippy --workspace --all-targets --locked -- -D warnings` on Linux and macOS.
- `cargo test --workspace --all-targets --locked` on Linux (in a private D-Bus
  and Xvfb session) and macOS (with injected desktop services).
  The headless `iced_test` scenarios use temporary data directories and a loopback WebDAV server.
- `packaging/linux/check_gui.sh` verifies the X11 `WM_CLASS` and `_NET_WM_ICON`
  of the desktop binary in CI and after installing the Debian package.
- Android CI cross-compiles both shipped ABIs with cargo-ndk and assembles the
  debug and instrumentation APKs.
- `licenses` job: `cargo about generate --locked --fail about.hbs -o THIRD_PARTY_LICENSES.html`
- `.github/dependabot.yml`: weekly `cargo` (with `iced*` grouped separately) and `github-actions` updates.

### 5.2 Release & OS Packaging (`.github/workflows/build.yml`)
Triggered on `release: [published]` (`vMAJOR.MINOR.PATCH`) and `workflow_dispatch` (dry-run dev artifacts):

- **macOS Universal (`macos-15`, `MACOSX_DEPLOYMENT_TARGET=12.0`):** `aarch64` + `x86_64` `lipo` universal `MyKeePass.app` (bundling GUI + `mykeepass-proxy` + `THIRD_PARTY_LICENSES.html` + `LICENSE`), signed with `MACOS_CERT_P12` (SHA-256 fingerprint pinned), packaged as `.dmg`, verified via `lipo`, `codesign --verify --deep --strict`, `plutil`, and local Homebrew Cask install/quarantine/uninstall check.
- **Windows x64 (`windows-2025` + NSIS):** Per-user NSIS installer (`%LOCALAPPDATA%\Programs\MyKeePass`, GUI + `mykeepass-proxy.exe` + `THIRD_PARTY_LICENSES.html` + `AppUserModelId` `dev.fanchao.MyKeePass`), verified via silent install (`//S`), smoke tests, and silent uninstall check.
- **Linux `.deb` (`amd64` & `arm64` inside `debian:12` container):** Packages GUI + `mykeepass-proxy` + `.desktop` + icons + licenses; verified in `linux-check` on clean `debian:12` under `Xvfb`.
- **Arch Linux (`archlinux:base-devel`):** Generates `PKGBUILD` repackaging the release `.deb`s, builds as non-root `builder` with `makepkg`, verifies `pacman -U` install + binary smoke tests.
- **Android APK (`arm64-v8a` and `x86_64`):** Gradle packages both release
  libraries and the offline About notices. The build signs and verifies the APK
  with Android SDK tools before publishing it with the release checksums.
- **Signing & Publishing:**
  - `SHA256SUMS` + GPG-signed `SHA256SUMS.asc` (`RELEASE_GPG_KEY`), attached to GitHub Release.
  - Full releases (non-prerelease) publish:
    1. **GitHub Pages + GPG-signed APT repo** (`_site/apt`, verified in Docker on both `debian:12` `gpgv` and `debian:13` `sqv`),
    2. **Homebrew Cask** to `cloudwalkerlabs/homebrew-tap` (`TAP_DEPLOY_KEY`),
    3. **Arch AUR** `mykeepass-bin` (`AUR_SSH_KEY`).
