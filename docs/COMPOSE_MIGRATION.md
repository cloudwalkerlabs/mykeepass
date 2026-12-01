# Compose and embedded Rust service migration

Status: M0 contract/parity/budgets committed (isolated macOS arm64 native
baseline completed; Linux/Windows native baselines remain for M4/M6); M1
portable dispatcher and M2 minimal native bridge + typed Kotlin Multiplatform
client verified; **M3 shared Compose vertical slice implemented and verified
across Desktop JVM, Android emulator, and iOS Simulator with a recorded
Conditional GO gate decision into M4** (Iced remains the default application).
Decisions: [ADR 0007](adr/0007-compose-multiplatform-and-embedded-json-rpc.md),
[ADR 0008](adr/0008-minimal-audited-ffi-bridge.md).

## Scope and sequencing

Share application UI across desktop, Android and iOS while retaining the Rust
engine. Keep the current Iced application working until replacement gates pass.
Phases M0–M7 are a separate migration track from the historical product phases
in [PLAN.md](PLAN.md); completed phases 0–3 are not reopened.

Start with M0. M1 follows its contract; M2 follows the portable dispatcher. M3
is the first real three-platform feasibility gate, before extensive screen work.
M4 delivers desktop parity and M5 mobile system integration; M6 qualifies releases
before M7 changes defaults. Browser/passkey engine work from product Phase 4 can
continue independently, but new approval UI targets Compose once M3 passes.
Product Phase 5 release verification must use the selected, qualified desktop UI.
Mobile release is separately gated and does not block desktop solely for parity.

## Rules for agent-sized implementation work

- Each task below is a separate reviewable PR by default. Record its phase,
  prerequisites, changed contracts, evidence and remaining limitations. Do not
  interpret this document as an instruction to spawn agents automatically.
- Read HANDOFF, this plan and the relevant ADR before starting. Use isolated
  worktrees when multiple agents work concurrently; assign file ownership and
  merge the contract owner first. Do not independently invent wire formats.
- Freeze method/schema changes in the contract task before downstream client
  work. Keep shared cross-language fixtures in the contract-owned directory.
  Proposed paths below are planning names, not existing modules.
- Apply AGENTS.md isolation rules to Rust, JVM, simulator and device tests.
  Inject native services in automation; use disposable vault/config locations,
  private GUI sessions and ephemeral loopback WebDAV. Never use real keychain,
  clipboard, browser manifests or personal vaults for automated verification.
- At each phase completion update HANDOFF and this plan with evidence and next
  ready tasks. A blocked gate leaves Iced as the working default; document the
  concrete issue instead of weakening safety or compatibility requirements.

## M0 — Freeze contracts, ownership and budgets

**Prerequisite:** ADR 0007 accepted. **Owner:** service-contract task.

**Progress:** [Protocol v1](../protocol/README.md) freezes the M1 slice and
extension rules, typed DTO schemas, bounded routing/transfer semantics and
cross-language scenario fixtures. CI validates the corpus. The
[parity ledger](../protocol/PARITY.md) and [numerical budgets](../protocol/BUDGETS.md)
are committed. An opt-in release harness measures startup loader/projections,
10,000-entry queries and production-KDF unlock with injected native services.
Native startup/frame delivery, unlock/window/tray memory and installed/download
size remain unmeasured: **M0 acceptance is partial**. No native budget passes are
claimed from headless diagnostics. See the explicit native follow-up methodology.

**Tasks:**

1. Inventory current desktop features and regression requirements into a parity
   checklist, including settings, sync, attachments, history, biometrics,
   clipboard, tray, lock/quit and pending product Phase 4 browser approvals.
2. Specify JSON-RPC methods, DTO schemas, errors, protocol/capability negotiation,
   session/revision fields and request/event/platform-operation envelopes under
   `protocol/`. Define cancellation admission, mutation retry/idempotency,
   event sequencing, bounded queues and overflow reconciliation. Do not use
   notifications for mutations needing an acknowledgement.
3. Specify engine/runtime ownership, transport buffer ownership, platform reply
   routing, shutdown barriers and the bounded binary transfer contract.
4. Measure the existing isolated Iced baseline. Set numerical acceptance budgets
   for command latency, 10,000-entry search, startup, package size, peak unlock
   memory and open-window/tray-only memory, with host/build methodology. Agree
   regression thresholds before interpreting Compose measurements.

**Acceptance:** schema examples include errors, stale sessions, failed saves,
lock races and platform cancellation; Rust/Kotlin generation strategy identified;
parity checklist and numerical budgets are committed. Unresolved native policy
questions are explicit inputs to M2, not assumptions.

## M1 — Build the portable Rust dispatcher

**Prerequisite:** M0 contract merged. **Owner:** Rust-service task.

Sequencing clarification: transport-free M1 work may proceed after the initial
contract is reviewed/merged while M0's isolated native baseline is outstanding.
M0 remains partially complete and M3 must not pass the performance gate without
that baseline. M1 must execute the fixture scenarios, not merely validate JSON.

**Scope:** `crates/mykeepass-service`, existing core worker adapters,
contract fixtures. No native exports or UI dependencies in portable crates.

**Progress:** M1 is implemented. The service owns the authoritative vault worker,
explicit runtime, strict typed parsing, bounded control/normal/result/event lanes,
scoped file grants/platform replies and bounded keyfile uploads. It implements
create/unlock, metadata search/details, negotiated reveal, update/autosave/save,
mutation status/idempotency, opaque sessions, revision checks and delivery-time
revocation. Lock/shutdown await admitted persistence and injected cleanup, retain
failed dirty saves for lock retry, and drop decrypted data before slow native
cleanup. Rust-internal sync commits use that same writer and reject stale revisions.

Twenty-five focused tests execute all 23 shared scenarios with explicit
preconditions and symbolic-handle/counter bindings, plus bounds, cleanup/recovery,
secret redaction, cursor pagination and real KDBX keyfile/create/unlock tests.
The shared corpus now explicitly denies private-key export; imported unprotected
password/private-key values also wipe in memory and cannot leak through search
or details. CI enforces the service's portable boundary. M2 may begin; actual
native file/cleanup adapters, generated bridge code and Kotlin behavior still
require M2 evidence. Attachment purposes, clipboard and biometric DTOs are not
advertised. M0's native baseline remains an independent prerequisite for M3.

**Tasks:** implement typed parsing/validation, dispatch, opaque sessions, bounded
request/result/event routing and explicit worker/runtime integration. Start with
create/unlock, search, details, update/save and lock; extend commands incrementally.
Route sync and mutations through the same authoritative writer. Implement platform
request/reply abstractions, protocol errors and shutdown/cancellation semantics.

**Acceptance:** transport-free tests prove malformed/oversized input rejection,
unknown versions/methods, stale-request rejection, lock during unlock/save/search,
no post-lock secret delivery, failed-save recovery, safe duplicate mutation handling
and queue saturation without deadlocking lock/shutdown. Existing lossless and merge
tests pass. A shared fixture corpus describes observable protocol behavior.

## M2 — Prove the minimal native transport and typed Kotlin client

**Prerequisite:** M1 minimal dispatcher. **Owners:** bridge task, then client task.

**Scope:** shell-tier `crates/mykeepass-bridge`, KMP `kmp/client` module and
Cargo/Gradle/XCFramework build integration. Keep transport details out of Compose screens.

**Progress:** M2 is implemented and verified across Desktop JVM, Android and iOS.
Empirical testing on Rust 1.100.0 (`edition = "2024"`) confirmed that exporting
any unmangled native symbol fails under `unsafe_code = "forbid"`; [ADR 0008](adr/0008-minimal-audited-ffi-bridge.md)
records the bridge comparison and grants a narrowly scoped, CI-enforced
exception solely for `crates/mykeepass-bridge/src/{c_abi,jni_abi}.rs`, choosing
a minimal audited C ABI (`cinterop` for iOS) + JNI (JVM/Android) transport with
opaque handle tables, `catch_unwind` guards and deterministic Rust buffer
zeroization over UniFFI + Gobley.

- **Desktop JVM (`aarch64-apple-darwin`):** 14/14 tests pass, including build-time
  `SchemaDriftTest` against `protocol/v1/`, strict positive/negative fixture
  validation, real KeePassXC v4.1 and XML v2.0 keyfile conformance scenarios,
  main-thread `PlatformFileHandler`, interrupted binary transfer cleanup,
  `PackagedArtifactTest` (fresh child JVM loading `META-INF/native/` from
  `client-jvm.jar`, 1.3 MiB release), 60-cycle lifecycle/cancellation stress
  tests (`LiveBridgeCounts(0, 0, 0)`), and measured release `engine.status`
  round-trip latency of **0.109 ms median / 0.165 ms p95** (n=200).
- **Android (`aarch64-linux-android`):** `client.aar` (1.4 MiB release) packages
  `jni/arm64-v8a/libmykeepass_bridge.so` (2.5 MiB); 5/5 connected
  instrumentation tests pass on `Pixel_8` AVD (Android 17) with real KDBX 4.1
  create/unlock/lock/shutdown and zero leaked handles.
- **iOS (`aarch64-apple-ios` + `aarch64-apple-ios-sim`):** Debug and Release
  `MyKeePassClient.xcframework` assemble cleanly for Xcode; 5/5 real-Rust
  `iosSimulatorArm64Test` tests pass on iOS Simulator over `cinterop` with zero
  leaked handles.
- **Remaining caveats:** managed JVM/Kotlin/Native `String`/`ByteArray` copies
  retain ADR 0007 zeroization limits (temporary Kotlin `ByteArray` buffers are
  wiped where feasible); physical Android/iOS device verification remains an
  open M5/M6 release gate; M0's isolated native Iced baseline remains an open
  prerequisite for M3's performance gate decision.

**Tasks:**

1. Bridge task compares a minimal generated binding surface with alternatives,
   demonstrates engine create/submit/receive/shutdown on desktop JVM, Android
   and iOS device/simulator targets, and documents byte ownership and thread use.
   Prove generated code respects workspace unsafe policy. Stop for a narrowly
   scoped ADR if no candidate can; do not bypass the lint.
2. Client task supplies typed suspend functions, event streams and platform
   handlers from M0 schemas. Map cancellation/errors explicitly. Decode messages
   off the UI thread and redact diagnostic output. Implement bounded binary
   transfers with interrupted-transfer cleanup.
3. Wire Cargo artifacts into Gradle/Xcode with pinned tool versions and a target
   matrix. Prove native loading from packaged artifacts, not only IDE runs.

**Acceptance:** the same protocol fixtures pass in Rust and Kotlin; actual Rust
operations run on all three platforms; repeated lifecycle/cancellation tests show
no leaked handles or stranded waits. Capture bridge/serialization overhead and
secret-copy limitations. This phase does not require a rich UI.

## M3 — Deliver the shared vertical slice and feasibility decision

**Prerequisite:** M2. **Owner:** shared-UI task; platform smoke tasks may run
separately after the shared client contract is stable.

**Scope:** `kmp/compose-ui` (shared Compose Multiplatform screens, theme,
vector icons, and `VaultAppController`), `kmp/desktop-app` (Desktop JVM
launcher + `jpackage` DMG packaging), `kmp/android-app` (Android SAF Compose
host + connected instrumentation test), and `kmp/ios-app` (SwiftUI host
embedding `ComposeUIViewController` + `MyKeePassComposeApp.xcframework`).

**Progress & Recorded Gate Decision (2026-12-02): CONDITIONAL GO into M4**
(Iced remains the working default application until M4/M6 gates pass).

- **Bridge selection confirmed:** [ADR 0008](adr/0008-minimal-audited-ffi-bridge.md)
  minimal audited C ABI (`cinterop` on iOS) + JNI (Desktop JVM & Android) over
  `crates/mykeepass-bridge`, preserving `unsafe_code = "forbid"` in all Portable
  Core and existing desktop crates.
- **Three-platform real-Rust verification:**
  - **Desktop JVM (`aarch64-apple-darwin`, release Rust):** 6/6
    `ComposeVerticalSliceTest` + `DesktopScreenshotCaptureTest` pass: create
    disposable vault -> lock -> reopen; KeePassXC 4.1 fixture search -> hidden
    default password -> explicit reveal/hide -> metadata edit preserving
    untouched password -> save -> lock -> lossless reopen with passkeys,
    attachments, and private-key export denial intact; XML v2.0 keyfile via
    bounded binary transfer; lock-during-in-flight race leaving zero secrets in
    UI state; compact phone navigation + `Ctrl+L` shortcut; and 10,000-entry
    search + cursor pagination (**7.84 ms median / 9.23 ms p95**, n=20).
  - **Android (`aarch64-linux-android`, `Pixel_8` AVD):** Connected
    `AndroidComposeVerticalSliceTest` passed (`OK (1 test)`, 3.12 s,
    `LiveBridgeCounts(0, 0, 0)`) against packaged `libmykeepass_bridge.so`, plus
    visual unlock and KeePassXC 4.1 workspace verification (`android-app-release-unsigned.apk`
    = **11 MiB**).
  - **iOS (`aarch64-apple-ios` + `aarch64-apple-ios-sim`, `iPhone 17 Pro` Simulator):**
    `MyKeePassComposeApp.xcframework` built for both device and simulator slices,
    linked into `kmp/ios-app` via `xcodebuild`, and verified live on iOS
    Simulator for unlock and KeePassXC 4.1 workspace against real
    `libmykeepass_bridge.a`.
  - Visual screenshots captured and reviewed across all three targets under
    `docs/screenshots/m3-compose-*.png`.
- **Paired macOS arm64 budget results ([`protocol/BUDGETS.md`](../protocol/BUDGETS.md)):**
  - **PASS:** command round trip (0.165 ms p95), 10,000-entry search without
    debounce (9.23 ms p95), input-to-visible 10,000-entry search (110.14 ms p95
    vs 130.89 ms Iced), cold packaged startup (992.49 ms ready / 1,116.59 ms
    wall p95 vs 321.27 ms Iced, n=20), peak unlock RSS (411.27 MiB vs 325.25 MiB
    Iced, 1.26x), installed app size (117.29 MiB vs 16.91 MiB Iced), and
    compressed DMG size (60.20 MiB vs 7.20 MiB Iced).
  - **OPEN MEMORY GATES (carried into M4 without weakening budgets):**
    1. *Unlocked open-window steady RSS (30s idle):* Compose measured **426.69 MiB**
       vs Iced **299.62 MiB** (+127.07 MiB delta — passes the +200 MiB paired
       limit, but exceeds the 350 MiB absolute target by 76.7 MiB on macOS
       Retina due to Metal/Skia backing surfaces + JVM native/metaspace + Rust
       arenas).
    2. *Locked tray-only steady RSS (30s idle, hidden window):* Not yet
       measurable because M3 has no tray/window-hide lifecycle (open-window
       locked RSS remained 429.59 MiB Compose / 297.36 MiB Iced). M4 must
       measure real window-disposed tray-resident RSS and either meet `<= 200 MiB`
       or bring an explicit architecture/budget review before M6/M7.
  - **Remaining non-macOS/mobile gates:** Linux (Xvfb/D-Bus) and Windows paired
    native baselines belong to M4/M6; physical Android/iOS device testing
    remains an open M5/M6 release gate.

**Tasks:** create/unlock a disposable vault, search/select, edit/save and lock;
responsive phone/tablet/desktop navigation, keyboard input and basic accessibility.
Keep authoritative vault state in Rust and clear presentation secrets on lock.
Use native scoped file access rather than assuming all selected files have paths.

**Acceptance:** desktop, Android and iOS run the same slice against real Rust;
10,000-entry search stays responsive; lock during in-flight work cannot restore
secrets; saved files reopen in the existing engine and KeePassXC fixtures remain
lossless. Report measurements against M0 budgets, including memory and package
size. A recorded gate decision identifies the bridge choice and any failed target
or budget before expanding screens. Iced remains the default.

## M4 — Reach desktop feature parity

**Prerequisite:** M3 gate passed. **Owners:** UI-feature task and desktop-adapter
task, with distinct shared-screen/platform-adapter files.

**Tasks:**

1. Port groups/entries, generators, keyfiles, attachments, history restore,
   WebDAV settings/status, upgrades and error/retry flows from the parity list.
2. Integrate tray/window lifecycle, biometric quick-unlock, secure storage,
   dialogs and ownership-checked timed clipboard clearing. Reuse existing Rust
   adapters where viable; ensure only one owner for each native resource.
3. Preserve responsiveness and lock/quit guarantees from the blocking-work audit.
   Add browser pairing/approval and manifest UI when product Phase 4 is ready;
   leave its wire protocol/proxy compatible.

**Acceptance:** parity checklist passes on Linux, macOS and Windows with recorded
native smoke evidence; fault/race regressions cover queued commands, sync commits,
clipboard expiry and shutdown. Accessibility/keyboard navigation reviewed.
Memory/startup budgets pass or an explicit architecture revision is required.
No unsupported hardware-token feature is accidentally reintroduced.

## M5 — Integrate mobile credential providers and lifecycle

**Prerequisite:** M3; can overlap M4 once shared interfaces are stable.
**Owners:** Android-provider task; iOS-extension task. Shared protocol changes
return through the contract owner.

**Tasks:**

- Android: autofill and Credential Provider entry points, biometric/Keystore
  integration, scoped files, cold-start unlock/fill, process death and background
  sync scheduling. Validate supported OS/API levels and caller/origin checks.
- iOS: credential-provider extension and independent engine, App Group files,
  secure-storage access groups, biometric policy and app suspension behavior.
  Implement and test cross-process write exclusion/conflict handling before
  allowing app and extension to mutate the same vault. Reuse Rust merge semantics.
- Both: bound KDF/memory use on representative devices; minimize metadata leakage,
  secure secret input/reveal and app-switcher handling. Implement passkey provider
  operations only after product Phase 4's Rust engine support is available.

**Acceptance:** actual OS credential flows succeed on disposable test vaults;
locked/cold-start and cancelled requests fail safely; process termination cannot
corrupt accepted saves; concurrent app/extension writers cannot lose changes.
Passkey tests verify relying-party/caller validation and user approval. Record
physical-device and simulator/emulator evidence separately; unavailable device
coverage stays an open release gate. No dependence on a running main app/server.

## M6 — Qualify CI, security and distribution

**Prerequisites:** M4 for desktop qualification, M5 for mobile qualification.
Build skeleton and dependency inventory can begin after M2.
**Owners:** release/CI task; security/performance review task.

**Tasks:** extend CI for Kotlin/schema drift, Rust/Kotlin contract fixtures,
portable boundaries and per-platform native artifacts. Extend vulnerability and
license inventory to Gradle, bundled JVM and Compose native libraries. Package
Compose with Rust libraries and the desktop Native Messaging proxy; validate
architecture selection, signing/notarization and clean installs. Qualify mobile
signing, extension entitlements and lifecycle within available test environments.
Review secret buffers, diagnostic redaction, binary limits and capability checks.

**Acceptance:** desktop artifact matrix from the current release plan passes;
mobile artifacts build and applicable device gates pass before mobile release.
Record benchmark results against M0 thresholds, compatibility corpus, race tests,
license output and security findings/remediation. No signing credentials or user
state enter source/fixtures. Repository "done means" checks still apply; document
new required Kotlin/native checks and platform-specific verification commands.

## M7 — Cut over and retire duplicated UI code

**Prerequisite:** M6 desktop gates passed and M4 parity signed off in review.
**Owner:** cutover task.

**Tasks:** switch desktop package entry points to Compose, preserve application ID,
configuration and vault compatibility, and validate upgrades using disposable
copies. Keep a documented rollback release path. Update README, screenshots,
architecture/module map, AGENTS and HANDOFF. Remove Iced-specific code/dependencies
only after the replacement is qualified; retain reusable native adapters and
engine/browser modules. Update renderer/dependency guardrails to their final scope.

**Acceptance:** clean install and upgrade scenarios pass on supported desktop
OSes; release contents include required native libraries/proxy/licenses; no dual
writers or duplicate tray/clipboard workers. Mobile publishes only after its own
M5/M6 gates; no publication is authorized by this plan itself.
