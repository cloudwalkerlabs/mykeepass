# Handoff

This file is the live starting point for any engineer or agent working on
`mykeepass`. Read [`AGENTS.md`](../AGENTS.md) first for isolation rules and
hard invariants.

## Current status

- **PR #39 macOS hardening qualification:** macOS arm64 passed all 116 workspace tests, strict Clippy, formatting, dependency boundaries, 13 policy tests, audit and license generation. Native private IPC ownership/permissions, connection revocation/rebinding and proxy EOF shutdown passed. Interactive native lifecycle, pasteboard, separate-user access and signed universal package checks remain release gates; see [HARDENING.md](HARDENING.md#verification-on-this-branch).

- **Phase 4 — Browser Integration & Passkeys implemented (`feat/phase-4-browser-passkeys`):**
  - **`mykeepass-passkey`** (Portable Core, pure Rust, zero C FFI / desktop deps):
    WebAuthn ES256 (`p256`) and `EdDSA` (`ed25519-dalek`) key generation,
    CBOR/COSE (`ciborium`) `attestationObject` & `authenticatorData`,
    origin/`rpId` spoofing validation, assertion signing/verification, and
    lossless `KPEX_PASSKEY_*` attribute codec with zeroized protected PEMs.
  - **`mykeepass-browser`**: pure-Rust `NaCl` `crypto_box` (`Curve25519` +
    `XSalsa20` + `Poly1305`) `keepassxc-browser` protocol v1 server (`change-public-keys`,
    `get-databasehash`, `associate`, `test-associate`, `get-logins`, `set-login`,
    `generate-password`, `lock-database`, `get-database-groups`, `create-new-group`,
    `passkeys-register`, `passkeys-get`), root `CustomData["KeePassXC-Browser Settings"]`
    association storage, non-blocking `ApprovalGate`, cross-platform `interprocess`
    local IPC server (`0600` Unix socket / Named Pipe), and Native Messaging
    manifest installer (`Firefox`, `Chrome`, `Chromium`, `Brave`, `Edge`, `Vivaldi`)
    with KeePassXC coexistence detection and atomic backup/restore.
  - **`mykeepass-proxy`**: minimal standalone Native Messaging binary bridging
    4-byte length-prefixed JSON on `stdin`/`stdout` to local IPC with zero UI
    toolkit dependencies.
  - **Slint UI (`mykeepass-slint-view` + `mykeepass-app`)**: Browser Settings tab
    (integration toggle + non-blocking worker manifest installer with KeePassXC
    backup/restore status), live `BrowserIpcServer` lifecycle wired to
    `browser_integration_enabled` across locked/unlocked transitions via
    `ControllerBrowserVaultPort`, and explicit Browser/Passkey Approval modal
    dialog with automatic denial on vault lock.
  - **Sync responsiveness**: `VaultCryptoContext` moves remote KDF/decryption
    and merged KDF/encryption off the authoritative `VaultService` mutex; `sync_once`
    restores the `stat` ETag fast-path seeded from persisted `storage_revision`;
    background `UpToDate` polls skip redundant UI model rebuilds, search input is
    debounced/coalesced, and the software-rendered syncing indicator avoids
    continuous spinner repaints.

- **Slint selected for the desktop replacement (S0–S5 merged into `main`):**
  [ADR 0010](adr/0010-slint-desktop-ui.md) adopts Slint with ordinary Rust API
  integration. Follow [SLINT_MIGRATION.md](SLINT_MIGRATION.md): S0 dependencies,
  licensing/generated-code policy and baselines; S1 managed-vault slice; S2
  editing/tools; S3 storage/native parity; S4 qualification; S5 default cutover.
  S0 foundation merged in PR #16 (`bf5fe07`); continuation is on
  `feat/slint-native-baselines`. See the live
  [implementation log](SLINT_PROGRESS.md) for code, checks, blockers and the
  next ready task. Iced remains the working
  default until every desktop parity/security/resource/release gate passes.
  Mobile implementation is deferred; keep the core/controller boundaries reusable.
  Disposable Slint POCs were reviewed and discarded, not promoted to production.
  S0 continuation PR [#17](https://github.com/cloudwalkerlabs/mykeepass/pull/17)
  adds bounded registry paging, shared native window/startup bindings, isolated
  native smoke captures and corrected/reproducible Iced diagnostics. Actual
  macOS and Linux winit/software startup captures and 20-process Iced startup
  diagnostic reports are retained under `docs/benchmarks/slint-s0/`. Local workspace tests (152 passed), strict Clippy,
  audit, license generation and 13 policy/tool tests pass. The final Linux
  Slint release suite passes in a private display/service-disabled D-Bus session.
  PR #16 Linux/Windows CI passed; #17's new native CI results are tracked in the
  implementation log. The owner waived Windows **resource baselines**, not its
  other gates. **Slint migration S1–S5 is complete** on stacked branches
  `feat/slint-s1-managed-vault` (merged #18), `feat/slint-s2-editing-tools` (PR #19),
  `feat/slint-s3-storage-native` (PR #21), `feat/slint-s4-qualification` (PR #22),
  and `feat/slint-s5-cutover` (`mykeepass-app` cut over to Slint, Iced removed,
  zero `iced`/`wgpu`/`lru` in workspace, `cutover_compat` verified). Use [SLINT_PARITY.md](SLINT_PARITY.md) for the exact
  retained oracle tests, reproduction commands and missing replacement coverage.

- **KMP/Compose retired:** the `kmp/` tree, dedicated Rust JSON-RPC service and
  native bridge, internal contract fixtures/tools, Compose screenshots/benchmark
  script and JVM/Gradle CI jobs are removed. Historical ADRs 0007/0008 are marked
  superseded; their code/evidence remains in Git history. The workspace again
  has no active unsafe exception. The future generated-only Slint exception must
  be implemented/enforced in S0; its exact generated-only view boundary and
  negative policy tests are now present (see SLINT_PROGRESS).

- **Managed vault storage S1–S3 implemented in Iced:**
  [ADR 0009](adr/0009-private-working-copy-and-unified-storage-sync.md) now has
  private encrypted working copies and a stable per-vault registry under local
  app data, shared local-file/WebDAV fetch/merge/conditional publication, durable
  pending acknowledgements, and managed startup/Storage settings. Returning
  vaults unlock offline; missing private copies require explicit validated
  recovery with local-path or WebDAV-access repair before unlock. Settings
  reconcile a destination before switching the binding, and removal preserves user storage while warning about unsynced private changes.
  No legacy app-state migration is required for this pre-release app.
  Slint must preserve this implemented behavior when replacing Iced.
  Local-file replacement has the explicit advisory-coordination limitation
  recorded in ADR 0009; noncooperating simultaneous external writes cannot be
  given filesystem CAS guarantees. Native Linux/Windows qualification remains
  with CI/release validation; local evidence is macOS arm64.

- **Completed:**
  - GitHub repository setup (`cloudwalkerlabs/mykeepass`, default branch
    `main`, squash-only merges), architectural specification, CI & OS
    packaging plan, and agent documentation infrastructure.
  - **Phase 0 — Workspace Scaffolding, CI & Packaging Skeleton:** 10-crate
    two-tier Cargo workspace (`edition = "2024"`, `unsafe_code = "forbid"`,
    strict Clippy), generated vector/platform icon assets, `about.toml` /
    `about.hbs`, Dependabot, `.github/workflows/ci.yml` (fmt, audit,
    two-tier & `lru`/`wgpu` boundary checks, clippy, tests, `cargo-about`,
    packaging script lint), `.github/workflows/build.yml`, `packaging/`
    (Linux `.deb`/APT/Arch, macOS universal `.app`/DMG/Cask, Windows NSIS,
    Cloudwalker Labs GPG release key), and `site/` landing page builder.
  - **Phase 1 — Lossless KDBX 4.0/4.1 Engine & Core Vault:** Pure-Rust
    lossless KDBX 4.0/4.1 codec + KDBX 3.1 reader & upgrade path in
    `crates/mykeepass-kdbx` (Argon2d/Argon2id/AES-KDF, AES-256-CBC/ChaCha20/
    Twofish-256-CBC, ChaCha20/Salsa20 inner stream, GZip, composite keys with
    v1/v2 XML/raw/hex/arbitrary keyfiles & `ChallengeResponseKey`, lossless
    unknown XML/`CustomData`/`KPEX_PASSKEY_*`/`CustomIcons`/`History`/
    `DeletedObjects` preservation, `<Binaries>` SHA-256 deduplication & GC,
    atomic local writes), verified against real KeePassXC 2.8.0 KDBX
    3.1/4.0/4.1 fixtures in `tests/fixtures/`, plus `crates/mykeepass-core`
    `VaultService`, `LocalBackupStore`, ranked search, and CSPRNG
    password/passphrase generator.
  - **Phase 2 — Entry-Level Merge & Background WebDAV Sync:** Pure,
    deterministic entry/group/metadata/icon/custom-data/attachment merger in
    `crates/mykeepass-merge` verified by `proptest` (idempotency, commutativity,
    lossless `Entry.History` preservation, `LocationChanged` moves &
    deterministic cycle-breaking, `DeletedObjects` tombstone dominance &
    resurrection, collision-free `BinaryRef` remapping), async `RemoteStorage`
    trait + `sync_once` engine + unlocked-only `SyncOrchestrator` state machine
    in `crates/mykeepass-sync` (unlock check, debounced local saves, periodic
    polling, manual sync, rolling pre-merge backups via `BackupStore`,
    offline queues + exponential backoff, master-key-mismatch safe abort), and
    pure-Rust `crates/mykeepass-sync-webdav` (`reqwest` + `rustls` +
    `quick-xml`: `PROPFIND`, `If-Match`/`If-None-Match` ETags, `DirectPut` &
    `TempPutThenMove`, Basic/Digest/Auto/Bearer auth with `SecretStore`
    persistence, custom root CA pinning), verified end-to-end against an
    ephemeral `127.0.0.1:0` HTTP/HTTPS WebDAV test server.
  - **Phase 3 — Desktop Platform & Iced (`tiny-skia`) GUI:** Completed on
    `feat/phase-3-desktop-gui`. The desktop adapters cover OS keychain,
    biometric quick-unlock, tray, file dialogs,
    and timed clipboard clearing. The GUI supports vault creation and
    unlock, group and entry management, ranked search and filters,
    attachments, history restore, password and passphrase generation,
    WebDAV settings and live sync, idle auto-lock, and KDBX 3.1 upgrades.
    Headless Iced tests exercise those workflows with isolated vaults and
    loopback WebDAV. The Linux Xvfb smoke test verifies `WM_CLASS` and
    `_NET_WM_ICON` in Rust CI and is wired into the clean Debian install
    check. See the [desktop screenshots](../README.md#desktop-screenshots).
    Local formatting, Clippy, workspace tests, dependency boundaries,
    license generation, and `cargo audit --deny unsound` pass. The audit
    reports eight permitted unmaintained-dependency warnings.

- **Desktop hardware-token support deferred:** Removed YubiKey unlock controls,
  the USB adapter, and `challenge_response`/`nusb`/libusb dependencies after
  the USB backend failed to compile on macOS. Password/keyfile unlock and
  biometric quick-unlock remain supported. Portable challenge-response traits
  and KDBX composite-key support remain available for future adapters. Vaults
  requiring a hardware token must be opened with a compatible password
  manager. See [ADR 0005](adr/0005-defer-desktop-hardware-token-support.md).
  Pull-request CI runs Clippy and workspace tests on Linux; macOS validation
  runs locally to avoid slow hosted macOS queues. macOS release packaging
  remains in the build workflow. Headless tests inject the theme preference
  without calling macOS main-thread-only APIs.

Storage verification includes a shared local/WebDAV conformance scenario for
create collisions, concurrent revisions, conflict history, tombstones,
attachments, persisted reopen, key mismatch, and corrupt storage. Iced tests
cover first launch, provider onboarding, offline restart/unlock, staged recovery,
change-storage, unsynced removal, and cancelling stalled transport on lock.
Existing responsiveness regressions remain required. macOS arm64 validation
passes formatting, strict workspace Clippy, workspace tests, dependency boundaries,
audit (eight permitted warnings), license generation, Protocol v1, and the
desktop regression suite. Historical JVM/Compose checks were retired with KMP.
The Iced suite passes 54 GUI regressions (three opt-in captures ignored). Capture actual tiny-skia
previews with the ignored `capture_managed_storage` test and an isolated
`MYKEEPASS_SCREENSHOT_DIR`.

## Desktop UI polish

The Slint desktop toolbar has a More menu on Linux, Windows, and macOS. It
contains theme switching, About, and Quit on every screen, with New Group and
Password Generator available in the unlocked workspace. macOS also retains its
native menu bar.

The default Iced shell uses warmer neutral surfaces, native sans-serif faces
(Helvetica Neue on macOS, Segoe UI on Windows, system sans-serif elsewhere)
with medium weight, larger text, roomier virtualized rows, and slim rounded
scrollbar thumbs. Search has its own toolbar row and pane widths share available
space. Long URLs and custom values wrap at character boundaries without changing
stored or copied values. Settings opens to General; Sync has a separate tab with
advanced server options collapsed initially. Switching sections retains draft
edits and returns the content scroll position to the top. Cancel discards edits.
The Slint migration preserves these behaviors; default cutover is gated by
[SLINT_MIGRATION.md](SLINT_MIGRATION.md).

UI verification uses isolated `iced_test` fixtures. Run the ignored
`capture_ui_polish` test with `MYKEEPASS_SCREENSHOT_DIR` pointing to a fresh temp
directory for light/dark workspace, minimum-window, and settings previews. The
normal suite covers long custom URL layout at 920, 1240, and 1600 logical pixels,
settings draft retention, advanced-option disclosure, and existing workflows.

## Ground rules

Desktop responsiveness follow-up: see [the blocking-work audit](UI_BLOCKING_AUDIT.md).
Cards and modals now use borders without software-rendered shadows. Password,
keyfile and biometric unlock/create run on blocking workers, reject duplicate
submissions, and discard late results after lock. Save/autosave/upgrade now use
the portable async `VaultWorker` service with serialized writes, revision-based
request coalescing and explicit save errors. Lock, window close and tray quit
wait for accepted saves; late completions are invalidated. CRUD commands now queue asynchronously with captured targets and autosave in
the same serialized worker job. Newer editor input survives completion; pending
commands cancel on lock and admitted commands finish before lock/quit. Biometric availability
and enrollment reads now use an async platform service with one in-flight
query, cached view state and path/session generation checks. Settings supports
status retry; enrollment/revocation refreshes the cache. Attachment import/export
and keyfile generation now use async file workers with captured dialog targets,
session cancellation, one active operation and zeroized buffers. Attachment
commits/save serialize with sync; lock/quit order in-progress writes and reject
stale completions. Directory checks around pickers also run on workers.
Biometric enrollment/revocation now use explicit async commands with busy state,
fresh keychain lookup and session cancellation. Pending prompts cannot write
after lock; admitted keychain writes finish before lock/quit, and old-session
completions cannot update the UI. Completion/failure refreshes cached status.
Clipboard copy, ownership checks, clearing and autonomous expiry now run on one
native worker. The UI caches countdown metadata and bounds outstanding requests.
Lock/manual clear revoke late copies; lock/quit await cleanup while dropping
decrypted vault data independently of clipboard IPC. Ownership survives clear
failures for retry, and failed native writes retain bounded candidate hashes.
Settings open/save/test and sync client preparation now use a dedicated worker
with a bounded queue. Credential access, CA loading, client construction and
config writes run there; recent-vault saves share the same ordered config owner.
Views cache credential presence and generations reject stale modal, picker, test
and sync-startup completions. Accepted global settings writes finish across lock;
quit flushes pending config work, and errors remain visible for retry.
Sync now schedules crypto, snapshots, backup/disk commits and revision checks
through the same async vault worker; off-lock merge/comparison work has a bounded
blocking queue. HTTP transport stays async, and concurrent edits/conflict retry
semantics remain covered by memory and loopback tests.
Vault projections now run on workers with revision caches, coalesced search
requests, cancellation generations and a short search debounce. Group counts
use one traversal; entry/group views render only viewport rows plus overscan.
A synthetic 10,000-entry regression covers cache reuse and invalidation.
Startup now loads configuration and decodes icons on workers behind a loading
screen with safe config-error retry. Theme setup registers on main and awaits
metadata asynchronously. Native tray/window setup retains required thread
placement; Linux tray setup runs on a worker. Uncontended lock drops large vault
data on the worker too. All findings UI-01 through UI-12 in the responsiveness
audit now have fixes and regression coverage.
Keep the responsiveness regression suite as an acceptance requirement for
future desktop features. See
[ADR 0006](adr/0006-async-vault-service-and-worker-scheduling.md).

1. **Follow `cloudwalkerlabs/ferryapp` conventions** for GitHub Actions CI
   (`.github/workflows/ci.yml`), release/packaging automation
   (`.github/workflows/build.yml`), Dependabot (`.github/dependabot.yml`), and
   third-party license checking (`about.toml`, `about.hbs`, `cargo-about`).
2. **Never bypass `#![forbid(unsafe_code)]`** in handwritten workspace code.
   ADR 0010's sole generated-only Slint view exception is enforced by
   `tools/check_slint_policy.py`; its build script still uses `forbid`.
3. **Protect the two-tier boundary.** Portable Core crates
   (`mykeepass-kdbx`, `mykeepass-passkey`, `mykeepass-merge`,
   `mykeepass-sync`, `mykeepass-sync-webdav`, `mykeepass-core`) must stay pure
   Rust with zero C FFI and zero desktop/UI dependencies. Slint uses direct Rust
   APIs; future mobile shells must reuse these boundaries. Desktop/native
   capabilities stay in the shell tier, injected through core traits.
4. **Update docs alongside code.** When you finish a phase, update this file's
   status section; when you introduce a security exception or new architectural
   decision, update [`docs/DEPENDENCY_SECURITY.md`](DEPENDENCY_SECURITY.md) or
   add an ADR in [`docs/adr/`](adr/README.md).

## "Done means" checklist

Every PR must pass the applicable checks below before merge. CI remains the
authoritative Linux display/packaging qualification; local macOS Rust tests use
injected native services and disposable data. Add Slint-specific gates in S0
when its dependencies/code land:

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --all-targets --locked` (run GUI/clipboard tests
      under `env -u WAYLAND_DISPLAY dbus-run-session -- xvfb-run --auto-servernum`)
- [ ] `cargo audit --deny unsound`
- [ ] Dependency boundary checks pass:
  - `lru` (via `wgpu`) is not in the workspace dependency tree
  - `iced` and desktop-only crates are not in Portable Core crates or
    `mykeepass-proxy`
- [ ] `cargo about generate --locked --fail about.hbs -o THIRD_PARTY_LICENSES.html`
- [ ] Relevant docs (`docs/HANDOFF.md`, `docs/ARCHITECTURE.md`, ADRs) updated

## What to build next

With Slint S0–S5 merged to `main` and Phase 4 (Browser Integration & Passkeys)
implemented, the next milestones are:

1. **Remaining interactive platform release gates** tracked in
   [SLINT_PARITY.md](SLINT_PARITY.md) & [HARDENING.md](HARDENING.md#verification-on-this-branch):
   Slint keyboard shortcuts, focus traversal, `accessible-*` annotations, and
   tray/window/idle-lock lifecycle barriers are implemented and tested in CI;
   manual interactive macOS/Windows tray/window, OS screen-reader, native Windows
   IPC ACL, and macOS pasteboard checks remain release-time gates.
2. **[Phase 5 — Full Release Verification & v0.1.0 Launch](PLAN.md#phase-5--full-release-verification--v010-launch)**:
   follow the [pre-release security hardening plan](HARDENING.md) before tagging,
   run full `build.yml` packaging verification (macOS universal DMG + Homebrew
   Cask, Windows NSIS, Debian 12/13 `.deb` + APT repo, Arch `PKGBUILD`),
   security audit (`cargo-audit`, `cargo-geiger`, zeroization review, real
   Nextcloud/Synology WebDAV & live `keepassxc-browser` manual testing), and
   publish `v0.1.0`.
