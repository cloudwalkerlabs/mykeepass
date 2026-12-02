# Slint desktop migration

Status: direction accepted in [ADR 0010](adr/0010-slint-desktop-ui.md).
The superseded KMP/Compose implementation and disposable Slint POCs are removed
in the planning PR. S0 implementation is now in progress; see
[SLINT_PROGRESS.md](SLINT_PROGRESS.md) for exact code, evidence and next tasks.
**Iced remains the working default.** Android/iOS implementation is out of scope.

## MVP and boundaries

Replace Iced as the main Linux/macOS/Windows application while preserving its
current behavior, lossless vault engine and managed-storage model. This is a
presentation/controller migration, not a rewrite of KDBX, merge, sync or crypto.
Use the latest Iced application on `main` as the parity reference, including
ADR 0009's S1–S3 storage work and responsiveness fixes in
[UI_BLOCKING_AUDIT.md](UI_BLOCKING_AUDIT.md).

The MVP includes every currently supported desktop flow in the parity table
below. Product Phase 4's unimplemented browser/passkey features, mobile apps,
TOTP, hardware tokens and additional storage providers are separate work.
Existing browser/proxy components and KDBX passkey data must keep working.

Each phase is a separate reviewable implementation PR (split further by the
listed work packages when needed). Implement sequential prerequisites; do not
interpret this plan as an instruction to spawn agents. Update HANDOFF with
scenario evidence, measured results, remaining issues and the next ready task.
Do not weaken gates after failures or declare the MVP done at a demo slice.

## Rust integration and module ownership

The following are proposed module boundaries, not existing crates:

| Module | Responsibility | Dependency boundary |
| --- | --- | --- |
| `mykeepass-app-model` | Commands, navigation/form state, operation/session generations, orchestration, bounded presentation snapshots | Safe Rust; existing core APIs/traits; no Slint, Iced, JVM, JNI or desktop native dependencies |
| `mykeepass-slint-view` | `.slint` assets and generated Rust properties/callbacks | Shell tier only; generated-code policy described in ADR 0010 |
| Temporary `mykeepass-slint-app` | Slint event loop, bindings, native service composition, isolated opt-in launcher | Shell tier; calls the Rust model directly; separate binary while Iced remains default |
| Existing `mykeepass-core`, KDBX, merge and sync crates | Authoritative vault, crypto, persistence and shared provider behavior | Portable Core; no UI/native dependencies |
| Existing `mykeepass-platform-desktop` and browser/proxy crates | Desktop capabilities and external browser integration | Shell tier; reused behind existing injected interfaces |

Extract reusable orchestration from Iced incrementally, with tests, rather than
copying its full controller or building a second authority over the same vault.
The toolkit-independent model may live in modules first if a crate split adds
no useful boundary; the dependency constraints above still apply. Keep it in
the application tier until its portable interface is reviewed.

Slint callbacks submit ordinary Rust commands to the model/worker. A bounded
Rust channel is scheduling, not a serialized protocol. Post small results to the
Slint event loop, guarded by operation ID, vault/session epoch and revision.
Use `VaultWorker` and the established storage services for serialized writes;
do not add a synchronous `VaultService` call in a UI callback because it is easy.

One owner controls worker/runtime startup/shutdown. Coalesce search/autosave,
reserve admission/progress for lock/quit, and bound queued projections/native
requests. Accepted writes finish before lock/quit; cancelled or stale work cannot
publish secrets, clipboard content, enrollments or new UI state. Newer drafts
survive older completions. Native main-thread setup retains its affinity.

Generate only metadata projections for lists, page/bound large updates and use
virtualized rows. Never copy the whole decrypted database into a Slint model.
Review text-edit undo/history and focus transitions as well as visible strings
when clearing secret inputs; Slint/native strings cannot be promised to zeroize.

## Desktop parity checklist

Record the existing regression/scenario and replacement test for each row in
the implementation PR. Shared engine/storage tests remain mandatory; the Iced
GUI tests are the behavior oracle until equivalent Slint coverage is in place.

| Area | Required MVP behavior | Acceptance evidence |
| --- | --- | --- |
| Startup and registry | Loading/errors, managed chooser, Create/Open, local-file/WebDAV onboarding, returning vaults and removal warnings | Fresh-state and persisted-state flows; native pickers mocked in automation |
| Vault access | Create/unlock with passwords/keyfiles, generate keyfile, KDBX 3.1 upgrade, wrong-key/corruption errors, manual/idle lock | Real KeePassXC fixtures and disposable production-KDF round trips; lock during unlock rejects late delivery |
| Workspace | Groups/counts, ranked search/filters, selection, list/detail, minimum window, long URLs/custom values, light/dark themes | Virtualized 10,000-entry list; keyboard/focus and layout checks; no secret values in list data |
| Editing | Entry/group create/edit/rename/move/delete, recycle semantics, custom fields/tags, validation, dirty drafts and autosave | Accepted edits persist; history/deleted objects/unknown XML/passkey fields survive reopen; stale completions preserve newer drafts |
| Tools | Password/passphrase generator, attachment import/export/remove, history inspection/restore | Real binary/history round trips; bounded transfers and cleanup/cancellation on lock |
| Managed storage | Private working copies, local/WebDAV reconciliation, offline unlock, durable pending publication, progress/retry, provider change/access repair/removal, validated missing-copy recovery | Existing shared provider conformance, conflict/tombstone/attachment/offline/interruption scenarios through the new controller; local advisory-coordination limit stays explicit |
| Native services | Clipboard copy/ownership-aware expiry/countdown, biometric availability/enroll/revoke/quick-unlock, settings/pickers | Injected services/faults; late copy/enrollment/picker results rejected; required cleanup failures explicit |
| Lifecycle and desktop UX | Tray show/hide/quit, reopen, window close semantics, idle auto-lock, shortcuts, dialogs, accessibility, settings cancel/save and section drafts | Lock/quit while work is in flight; actual native tray/window smoke on each OS; keyboard-only and screen-reader checks |
| Distribution | `mykeepass` and proxy binaries, app identity/icons/data paths, CLI options, licenses and supported packages | Native install/upgrade/launch/uninstall checks and dependency/security gates |

No legacy app-state conversion is added solely for the pre-release UI migration.
Keep current managed storage/data paths and compatibility with existing KDBX
files; cutover must not lose the registry, private copy or pending sync state.

## S0 — Establish production dependencies and policy

**Prerequisite:** this decision/cleanup PR.

1. Pin Slint and its compiler/build tooling; default features off, desktop winit
   plus software renderer and reviewed accessibility/platform features. Review
   the active normal/build/dev graphs on every target for C/native dependencies,
   licenses, `wgpu` and `lru`. Portable Core remains toolkit-free.
2. Establish the generated-only view boundary and CI's exact allowlist. All other
   workspace crates continue inheriting `forbid(unsafe_code)`. Ban handwritten
   unsafe and application ABI exports in the view crate; retain lint enforcement
   for generated crate build scripts/handwritten source. Document the actual
   compiler output/allowance rather than making a blanket `unsafe` exception.
3. Implement the narrowly scoped royalty-free license/notice handling selected
   in ADR 0010; prove `cargo-about --fail` works and attribution is reachable from
   the top-level About menu in installed builds. Preserve MIT project source.
4. Add an opt-in real desktop shell with `--data-dir`, production KDF defaults
   and injected native services in tests. Keep package defaults on Iced.
5. Inventory current Iced scenarios/screenshots, capture fresh paired native
   Iced resource baselines on macOS/Linux/Windows, and freeze measurement setup.
   Reuse `migration_baseline.rs`, `isolated_iced_bench.rs` and the synthetic-vault
   generator; their headless diagnostics alone do not qualify a native window.

**Gate:** shell builds on all three desktop OSes; the exact dependency/license
and generated-code boundaries are enforceable; tests use fresh directories and
mock services; resource baselines and parity mapping are recorded. No mobile
SDKs, generated bridge artifacts or JVM/Gradle tooling return to desktop CI.

## S1 — Deliver the managed-vault vertical slice through direct Rust APIs

**Prerequisite:** S0.

Extract the first tested model/controller path from Iced: startup registry,
create/open onboarding, returning offline unlock, workspace search/list/detail,
lock and reopen. Use the real private-copy/registry/provider services and
production credentials/KDFs, not the demo's cheap synthetic engine. Support
injected local/WebDAV providers from the start; advanced storage settings follow
in S3. Build the view bindings with explicit loading/error/busy states,
virtualized rows, keyboard focus, light/dark theme and minimum-window layouts.

**Gate:** isolated local and loopback-WebDAV flows establish/reopen a real
managed KDBX; bad credentials/corruption/cancellation fail safely; locking during
unlock/search revokes late UI output; a 10,000-entry search stays responsive.
Controller tests invoke typed Rust APIs without a JSON schema or native bridge.
This is a vertical slice, not the desktop MVP or a default-shell switch.

## S2 — Reach vault editing and tools parity

**Prerequisite:** S1.

Port in reviewable packages: (a) groups/navigation/search filters, (b) entry
CRUD/move/delete/custom fields and draft/autosave behavior, (c) generators and
keyfiles/KDBX upgrades, (d) attachments and history. Reuse the existing worker
and persistence services. Preserve unknown XML, history, tombstones, binaries,
KeePassXC browser settings and `KPEX_PASSKEY_*` values. Keep passkey private keys
out of presentation/reveal/export APIs even when imported XML marks them plain.

**Gate:** every corresponding parity scenario has controller plus Slint view
coverage; real fixture edit/save/reopen is lossless; attachment buffers clean up;
accepted writes survive lock/quit and newer drafts survive stale completions.

## S3 — Complete managed storage and native desktop parity

**Prerequisite:** S2 (independent native adapter work may start after S1).

Port (a) storage status/settings/access repair/provider change/removal/recovery,
(b) clipboard and biometric settings/operations, and (c) tray/window/idle lock,
shortcuts, native pickers, theme and general settings. Reuse the same unified
fetch/merge/private-commit/conditional-publish pipeline for local files and
WebDAV. Retain offline queues, durable acknowledgements and fault recovery.
Do not regress existing cancellation/admission barriers to simplify callbacks.

**Gate:** the complete parity table passes with fake native services and
loopback transports. Fault tests cover stalled I/O/native calls, saturated
queues, conflict retry, concurrent edits, session changes and quit/lock cleanup.
Perform native tray/window/picker/biometric availability smoke per OS in isolated
state. No owner clipboard, keychain, browser manifests or real vault is used in
automation. There is no mobile requirement in this gate.

## S4 — Qualify releases, security, resources and desktop UX

**Prerequisite:** S3.

Add required Slint controller/layout/regression jobs while retaining useful
engine tests. Qualify release builds on Linux, macOS and Windows, including
Linux X11/Wayland behavior and app ID/icon smoke. Review keyboard traversal,
shortcuts, focus after dialogs, scaling, text/IME input, screen readers, minimum
window and long-value layouts. Preview actual rendered output; programmatic
callback tests alone do not qualify input or accessibility.

Package candidate artifacts alongside the Iced reference using disposable data
locations. Verify macOS universal app/DMG/Homebrew, Windows NSIS and Linux
Debian/Arch/desktop entries as currently supported. Review secret memory/text
undo, logs/errors/crash surfaces, clipboard cleanup, dependency audits/licenses
and platform-native runtime requirements. Never benchmark Cargo or compare debug
Slint with release Iced. Apply the resource gates below without waivers.

**Gate:** all parity, release-install, security/license and native resource/UX
checks pass on all three OSes. Evidence names revision, hardware, renderer,
features, OS, samples and known limitations. A failure keeps Iced as default.

## S5 — Cut over desktop defaults and remove Iced

**Prerequisite:** S4's recorded acceptance evidence.

Move the qualified Slint composition root into the existing `mykeepass-app`
entry point, preserving the `mykeepass` command, app ID, CLI options, registry,
private vaults and pending sync state. Switch packaging/CI references and smoke
checks atomically. Validate a persisted Iced-created managed state opening under
Slint with pending/offline changes, then a normal installed upgrade/reopen.

Remove Iced UI/dependencies, duplicated launchers and obsolete GUI-specific
tests only after their scenario coverage and baseline evidence are retained in
the Slint suite/docs. Do not retain two production controllers. Keep the
engine/platform/proxy tests and the no-UI dependency rule for the proxy. Retain
the previous release/tag as rollback reference; rollback must preserve user data
and storage semantics, not open two writers against one private vault.

**MVP done:** default desktop packages launch Slint on all supported OSes; the
parity table and all gates pass; Iced and KMP/bridge integration dependencies are
absent; native data/recovery behavior is unchanged; HANDOFF/architecture/build
instructions describe the shipped state. Android/iOS are still future work.

## Session qualification scope (2026-12-02)

The owner explicitly waived the **Windows resource baseline** for this
continuation. Capture paired native baselines on macOS/Linux; keep Windows
compilation, parity, packaging, security and native UX requirements. This is a
baseline-scope exception, not acceptance of unmeasured performance or a waiver
of any numerical ceiling. Linux validation uses an authorized SSH desktop host;
keep its address and private staging paths out of tracked files.

## Resource gates

Carry forward the numerical desktop limits from the retired migration budgets;
they are ceilings, not measured Slint performance. Both the absolute and paired
limits must pass (use the stricter limit). Record any proposed change as a new
architecture decision before interpreting results; do not relax a failing run.

| Metric | Absolute limit | Maximum paired regression from Iced |
| --- | --- | --- |
| Non-I/O typed Rust command round trip p95 | 10 ms | +5 ms |
| Changed-query search, 10,000 entries p95 | 100 ms | +25 ms |
| Input-to-visible search p95 | 250 ms | +50 ms |
| Cold packaged startup p95 | 2,000 ms | +1,000 ms |
| Peak unlock RSS, 10k entries / 64 MiB Argon2id | 512 MiB | 2x Iced peak |
| Unlocked open-window steady RSS | 350 MiB | +200 MiB |
| Locked tray-only steady RSS | 200 MiB | +150 MiB |
| Installed desktop application size | 250 MiB | +220 MiB |
| Compressed desktop download size | 150 MiB | +130 MiB |
| Production-KDF unlock p95 | 1,000 ms | +25% plus 25 ms |

Measure command submit-to-typed-receipt, exclude search debounce for engine
search and bound each returned page to 200 rows. Input-to-visible includes
search debounce, projection, binding/layout and frame delivery. Cold startup is
process launch to usable chooser/unlock, 20 fresh processes. Use at least 20
samples for latency distributions, report median/p95 and cold/warm distinctions,
and sample peak process-tree RSS at intervals no longer than 10 ms. Steady memory
is 30 seconds idle after unlock or completed lock plus tray hide. Include all
bundled helpers/native libraries/proxy/licenses in size and process accounting;
exclude OS-shared libraries from installed size. Use identical vault/KDF, host,
power state, signing and compression treatment for paired release runs.

I/O/native operations have no 10 ms completion promise; UI callbacks/control
admission must stay below 16 ms p95 under fault injection. No admitted lock/quit
may deadlock behind saturated normal work. Cleanup failures remain visible.
The POCs' synthetic KDF, debug timings/APK size and Android snapshots are not
production measurements. Historical Iced/Compose evidence remains in Git history;
recapture the Iced baseline after the managed-storage changes before comparison.

## Future mobile option

Keep controllers toolkit-independent, Portable Core free of desktop/native
imports and OS capabilities injected. Avoid desktop-only assumptions about
layout, pointer input and file locations in shared presentation work. Desktop
screens and domain controllers may later support Slint mobile shells, but do
not add mobile targets/toolchains, autofill/passkey extensions, background-sync
promises or platform ABI exports now. A future mobile plan must qualify device
lifecycle, scoped files/secure storage, independent credential-extension engines,
cross-process writer coordination, touch/IME/accessibility and physical-device
KDF/memory budgets separately. It does not gate desktop MVP completion.
