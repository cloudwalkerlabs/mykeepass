# Handoff

This file is the live starting point for any engineer or agent working on
`mykeepass`. Read [`AGENTS.md`](../AGENTS.md) first for isolation rules and
hard invariants.

## Current status

- **Managed vault storage S1–S3 implemented in Iced:**
  [ADR 0009](adr/0009-private-working-copy-and-unified-storage-sync.md) now has
  private encrypted working copies and a stable per-vault registry under local
  app data, shared local-file/WebDAV fetch/merge/conditional publication, durable
  pending acknowledgements, and managed startup/Storage settings. Returning
  vaults unlock offline; missing private copies require explicit validated
  recovery with local-path or WebDAV-access repair before unlock. Settings
  reconcile a destination before switching the binding, and removal preserves user storage while warning about unsynced private changes.
  No legacy app-state migration is required for this pre-release app.
  KMP stays unchanged for this work.
  Local-file replacement has the explicit advisory-coordination limitation
  recorded in ADR 0009; noncooperating simultaneous external writes cannot be
  given filesystem CAS guarantees. Native Linux/Windows qualification remains
  with CI/release validation; local evidence is macOS arm64.

- **Compose migration M3 implemented (Conditional GO into M4); Iced remains default:**
  [ADR 0007](adr/0007-compose-multiplatform-and-embedded-json-rpc.md) adopts
  shared Compose screens over an embedded Rust JSON-RPC service, and
  [ADR 0008](adr/0008-minimal-audited-ffi-bridge.md) adopts a minimal audited C
  ABI (`cinterop` for iOS) + JNI (Desktop JVM & Android) bridge in shell-tier
  `crates/mykeepass-bridge` with a narrowly scoped `unsafe` exception confined
  to `src/c_abi.rs` and `src/jni_abi.rs` (all Portable Core and existing desktop
  crates stay strictly `unsafe_code = "forbid"`).

  `kmp/compose-ui` delivers the shared responsive Compose Multiplatform vertical
  slice (`VaultAppController`, dark/light MyKeePass theme, compact/medium/expanded
  navigation, keyboard shortcuts, accessibility semantics, and immediate
  presentation-secret wipe on lock) over `kmp/client` (`MyKeePassClient`) and
  strictly frozen Protocol v1 methods. Small platform launchers wire native
  scoped file access in `kmp/desktop-app` (AWT `FileDialog` -> `DesktopScopedFile`
  + `jpackage` DMG), `kmp/android-app` (SAF `ContentResolver` -> `AndroidScopedFile`),
  and `kmp/ios-app` (`UIDocumentPickerViewController` -> `IosScopedFile` +
  `MyKeePassComposeApp.xcframework`).

  Real-Rust M3 verification passed across all three platforms:
  - **Desktop JVM (`aarch64-apple-darwin`, release Rust):** 14/14 `:client:jvmTest`,
    6/6 `:compose-ui:jvmTest`, and `:desktop-app:test` passed, covering
    disposable vault create/lock/reopen, KeePassXC 4.1 lossless edit/save/reopen
    with private-key export denial, XML v2.0 keyfile binary transfer,
    lock-during-in-flight secret clearance, compact phone navigation + `Ctrl+L`
    shortcut, and 10,000-entry search/pagination (**7.84 ms median / 9.23 ms p95**,
    n=20).
  - **Android (`aarch64-linux-android`, `Pixel_8` AVD):** Connected
    `AndroidComposeVerticalSliceTest` passed (`OK (1 test)`, 3.12 s,
    `LiveBridgeCounts(0, 0, 0)`) over packaged `libmykeepass_bridge.so`, plus
    visual unlock & KeePassXC 4.1 workspace verification (`android-app-release-unsigned.apk`
    = **11 MiB**).
  - **iOS (`aarch64-apple-ios` + `aarch64-apple-ios-sim`, `iPhone 17 Pro` Simulator):**
    `MyKeePassComposeApp.xcframework` built for device and simulator slices,
    linked into `kmp/ios-app` via `xcodebuild`, and verified live on Simulator
    for unlock and KeePassXC 4.1 workspace against real `libmykeepass_bridge.a`.
  - **Paired macOS arm64 native baseline & M3 budgets ([`protocol/BUDGETS.md`](../protocol/BUDGETS.md)):**
    Cold startup (992.49 ms p95 vs 321.27 ms Iced), input-to-visible 10k search
    (110.14 ms p95 vs 130.89 ms Iced), peak unlock RSS (411.27 MiB vs 325.25 MiB
    Iced), installed app size (117.29 MiB vs 16.91 MiB Iced), and DMG size
    (60.20 MiB vs 7.20 MiB Iced) all **PASS**. Two memory items stay **OPEN**
    for M4 without weakening budgets: unlocked open-window steady RSS on macOS
    Retina (426.69 MiB vs 350 MiB abs / +127.1 MiB paired over 299.62 MiB Iced)
    and tray-only hidden-window locked RSS (not yet wired in M3). Linux/Windows
    native baselines and physical mobile devices remain open M4/M5/M6 gates.

  Iced remains the working default application until M4 parity, memory/tray-hide
  gates, and M6 qualification pass.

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
required JVM/Compose/desktop tests with JDK 21. The final Iced suite passes
54 GUI regressions (three opt-in captures ignored). Capture actual tiny-skia
previews with the ignored `capture_managed_storage` test and an isolated
`MYKEEPASS_SCREENSHOT_DIR`; reviewed images live under `docs/screenshots/managed-*`.

## Desktop UI polish

The default Iced shell uses warmer neutral surfaces, native sans-serif faces
(Helvetica Neue on macOS, Segoe UI on Windows, system sans-serif elsewhere)
with medium weight, larger text, roomier virtualized rows, and slim rounded
scrollbar thumbs. Search has its own toolbar row and pane widths share available
space. Long URLs and custom values wrap at character boundaries without changing
stored or copied values. Settings opens to General; Sync has a separate tab with
advanced server options collapsed initially. Switching sections retains draft
edits and returns the content scroll position to the top. Cancel discards edits.
The Compose migration scope and default-shell decision remain as described above.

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
2. **Never bypass `#![forbid(unsafe_code)]`** in workspace crates.
3. **Protect the two-tier boundary.** Portable Core crates
   (`mykeepass-kdbx`, `mykeepass-passkey`, `mykeepass-merge`,
   `mykeepass-sync`, `mykeepass-sync-webdav`, `mykeepass-core`,
   `mykeepass-service`) must stay pure
   Rust with zero C FFI and zero desktop-only crates so desktop, iOS and Android
   Compose shells can embed the Rust engine through a small message bridge.
   Native exports stay outside Portable Core.
4. **Update docs alongside code.** When you finish a phase, update this file's
   status section; when you introduce a security exception or new architectural
   decision, update [`docs/DEPENDENCY_SECURITY.md`](DEPENDENCY_SECURITY.md) or
   add an ADR in [`docs/adr/`](adr/README.md).

## "Done means" checklist

Every PR must pass all of the following before merge:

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
- [ ] `python3 tools/check_protocol.py` (install `protocol/requirements.txt` in a virtual environment)
- [ ] `./kmp/gradlew -p kmp :client:jvmTest :compose-ui:jvmTest :desktop-app:test --no-daemon` (Kotlin v1 schema drift, packaged JAR, conformance/stress, and Compose vertical-slice UI tests)
- [ ] Relevant docs (`docs/HANDOFF.md`, `docs/ARCHITECTURE.md`, ADRs) updated

## What to build next

Managed storage S1–S3 is implemented in Iced. Preserve its shared provider
conformance and private-state/lock/recovery regressions in follow-up work, and
complete native Linux/Windows qualification through CI/release validation.
KMP/Compose storage integration remains a separate task, not part of S1–S3.

When resuming the separate Compose migration, start [M4 desktop feature parity](COMPOSE_MIGRATION.md#m4--reach-desktop-feature-parity)
following M3's Conditional GO gate decision. Extend the frozen protocol contract
first (before screen work) for M4 parity features (groups, entry CRUD/move,
generators, attachments, history, WebDAV settings/sync, clipboard, biometrics,
tray lifecycle). Resolve M3's two open memory gates in M4: measure tray-only
hidden-window locked RSS (`<= 200 MiB` target) when disposing the Compose window
on tray minimize, and review macOS/Linux/Windows paired open-window steady RSS
against the 350 MiB absolute target before M6/M7 cutover. Keep Iced as the
working default application until M4 and M6 qualification gates pass.

[Product Phase 4 — Browser Integration & Passkeys](PLAN.md#phase-4--browser-integration--passkeys)
can continue for portable protocol/engine work; new approval UI now targets
Compose per M3's Conditional GO.
