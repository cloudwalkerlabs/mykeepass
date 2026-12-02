# Slint implementation log and next handoff

This is the implementation companion to [SLINT_MIGRATION.md](SLINT_MIGRATION.md).
The migration is **not complete**. Keep Iced as the package/default binary until
S0–S4's acceptance evidence exists; do not infer completion from a screenshot.

## Starting revision and scope

- Started 2026-12-02 from fetched `origin/main` **67c2576** on
  `feat/slint-desktop`, merging it into the existing planning worktree.
- Continuation started 2026-12-02 from freshly fetched `origin/main` **e1d3608**
  (merged PR #17; Windows native smoke CI run `46874060114` passed).
- **S1 implemented** on `feat/slint-s1-managed-vault`:
  - Added toolkit-independent `crates/mykeepass-app-model` (`forbid(unsafe_code)`,
    strict Clippy, zero UI/native dependencies) with `AppController`,
    revision-cached `ProjectionCache`, bounded 200-row `WorkspacePage`,
    shared local-file & WebDAV provider resolution, session/operation epoch
    guards, and passkey private-key exclusion (even when imported XML marks it plain).
  - Wired `mykeepass-slint-view` (`ui/app.slint`) and `mykeepass-slint-app`
    with Startup/Registry, Create/Open Onboarding (Local + WebDAV), Returning
    Vault Unlock (with missing-copy recovery toggle), and 3-pane Unlocked
    Workspace (Groups, virtualized Entry List, Detail Inspector with explicit
    password reveal, long-URL `char-wrap`, light/dark themes, 920×620 minimum layout).
  - Controller tests (`controller_s1.rs`, 6 tests) cover production-KDF local
    create/lock/offline reopen, loopback WebDAV open + offline return,
    KeePassXC KDBX 3.1 fixture, plain passkey private-key exclusion,
    lock-during-unlock late-delivery revocation, and 10,000-entry search.
  - Software-rendered screenshots retained under `docs/screenshots/slint-s1-*.png`
    (`onboarding-create`, `unlock`, `workspace-light`, `workspace-dark`, `workspace-minimum`).
- **S2 implemented** on stacked branch `feat/slint-s2-editing-tools` (based on `feat/slint-s1-managed-vault`):
  - Added `mykeepass-app-model::editing` and serialized `VaultWorker` mutation
    commands for group CRUD, entry CRUD/move/delete/recycle, lossless custom
    field/passkey preservation, password & passphrase generation, atomic
    zeroized v2 XML keyfile generation, KDBX 3.1 → 4.1 upgrade, zeroized
    attachment import/export/remove, and history inspection/restore.
  - Added Slint Entry Editor, `+ Group` bar, KDBX 3.1 upgrade banner,
    Attachments remove & History restore controls, and Password/Passphrase
    Generator modal overlay.
  - Controller tests (`controller_s2.rs`) and rendered screenshots
    (`docs/screenshots/slint-s2-*.png`: `entry-editor`, `generator`,
    `history-attachments`, `legacy-upgrade`) pass.
- **S3 implemented** on stacked branch `feat/slint-s3-storage-native` (based on `feat/slint-s2-editing-tools`):
  - Added `mykeepass-app-model::services` (`ClipboardPort`, SHA-256
    ownership-aware `ClipboardTracker`, `MemoryClipboardPort`,
    `BiometricQuickUnlockStatus`) with zero desktop native crate coupling.
  - Added `SyncNow`, `ChangeStorageBinding` (reconcile-before-switch),
    `RemoveRegisteredVault` (unsynced warning preserving external storage),
    `CopyToClipboard` (autonomous expiry), `ClearClipboard` (retry on failure),
    `LoadSettings`/`SaveSettings`, and async `CheckBiometricStatus`/`EnrollBiometric`/`RevokeBiometric`.
  - Added Slint Settings modal (General + Storage & Sync tabs, collapsed
    advanced WebDAV options), Copy buttons, and metadata-only clipboard banner.
  - Controller tests (`controller_s3.rs`, 3 tests including fault-injected
    clipboard clear failure/retry) and rendered screenshots
    (`docs/screenshots/slint-s3-*.png`: `settings-general`, `settings-storage`,
    `clipboard-status`) pass.
- **S4 qualification implemented** on stacked branch `feat/slint-s4-qualification` (based on `feat/slint-s3-storage-native`):
  - Added release qualification harness `crates/mykeepass-slint-app/examples/slint_bench.rs`
    and recorded Linux x86_64 release measurements in `docs/benchmarks/slint-s4/linux-qualification.json`:
    - Non-I/O typed Rust command round-trip (n=50): p50 **0.083 ms**, p95 **0.148 ms** (budget ≤ 10 ms)
    - Changed-query 10,000-entry search (n=50, 200-row pages): p50 **4.223 ms**, p95 **7.310 ms** (budget ≤ 100 ms)
    - Production-KDF unlock (n=20, 64 MiB Argon2id): p50 **208.525 ms**, p95 **214.257 ms** (budget ≤ 1,000 ms)
    - Peak unlock RSS (`VmHWM`, 10k entries / 64 MiB Argon2id): **190.96 MiB** (budget ≤ 512 MiB)
    - Unstripped release binary size (`mykeepass-slint`): **39 MiB** (budget ≤ 250 MiB)
  - Fixed X11 softbuffer `alpha = 0` normalization in `native_smoke.rs` and
    captured real Linux release winit/software window evidence under
    `tools/run_isolated_desktop.sh` (`docs/screenshots/slint-s4-native-linux-release.png`).
  - Wired `mykeepass-app-model` into CI's all-target UI/native-free boundary
    check and Windows Slint CI test job.
- **S5 cutover implemented** on stacked branch `feat/slint-s5-cutover` (based on `feat/slint-s4-qualification`):
  - Moved the Slint composition root into `crates/mykeepass-app` (`mykeepass`
    binary), preserving `dev.fanchao.MyKeePass`, CLI flags (`--data-dir`,
    `--vault`, `--minimized`, `--help`, `--version`), and managed storage paths.
  - Added `crates/mykeepass-app/tests/cutover_compat.rs` verifying that
    persisted Iced-created managed state with pending offline changes unlocks
    and publishes cleanly under Slint (and fixed `initial_publication`
    preservation on offline returning unlock).
  - Removed the temporary `crates/mykeepass-slint-app` crate and all `iced` /
    `iced_fonts` / `iced_test` dependencies from the workspace.
  - CI now enforces `ZERO iced/wgpu/lru` across the workspace dependency tree.
  - Final shipped desktop screenshot retained at `docs/screenshots/slint-s5-shipped-desktop.png`.
- Continuation PR: [#16 — Slint S0 foundation and screenshots](https://github.com/cloudwalkerlabs/mykeepass/pull/16)
  (merged into `bf5fe07`). Previous branch: `feat/slint-desktop`.
  Continue from `feat/slint-native-baselines`; finish the S0 exit list.
- No production vaults, keychain, clipboard, provider endpoints or native
  messaging manifests are used by the preview/tests.

- Continuation PR: [#17 — registry paging, native smoke and baseline evidence](https://github.com/cloudwalkerlabs/mykeepass/pull/17)
  (draft). All commits are on `feat/slint-native-baselines`.

## Stop checkpoint — owner requested pause (2026-12-02)

All continuation work is committed on `feat/slint-native-baselines`, draft
PR #17. The isolated Linux staging, private display session and temporary
portal mount were removed; no remote task build/test process remains running.
The final macOS native 10k production-KDF diagnostic finished: 20 unlock frame
acknowledgements, median **260.070 ms**, p95 **269.409 ms**; each process also ran
50 changed-query searches. [Raw samples](benchmarks/slint-s0/macos-vault-diagnostic.json)
record capture overhead and overlapping local compilation/testing. These are
unpackaged diagnostics, not accepted resource measurements.

Next agent:
1. Read PR #17 CI; fix any failures and review Windows native PNG artifact.
2. Finish S0 resource measurement: paired protocol, sampled process-tree peak
   RSS, 30-second unlocked and locked tray-only steady memory, installed sizes,
   packaged startup, native/installed attribution. Windows resource baseline
   alone is waived by the owner. Existing startup/frame-ack/headless diagnostics
   must not be relabelled as those gates.
3. After S0 acceptance, extract the existing managed/vault/projection worker path
   into the toolkit-independent model and implement S1. Follow S2–S5 sequentially;
   keep Iced default until qualification. No S1–S5 code has landed in this PR.

## Current implementation

- Separate `mykeepass-slint-view` and opt-in `mykeepass-slint-app` crates.
- View code is generated from `.slint` through pinned `slint-build`.
  The fixed source wrapper uses `deny(unsafe_code)`; only generated macro
  expansions may apply local unsafe allowances. Generated `unwrap`/`expect`/
  `panic` lint allowances are confined to the fixed generated module. Build
  script and all other crates retain `forbid` and workspace Clippy rules.
- `tools/check_slint_policy.py` checks the exact view wrapper/build script,
  Rust source allowlist, view manifest, version/features and other manifests.
  Requires Python 3.11+ (local macOS: `python3.14`). CI invokes it.
- The preview requires `--data-dir <DISPOSABLE_DIRECTORY>`. Startup loads the
  existing `AppPaths` config and managed registry on one bounded worker.
  Loading/error/retry and empty/returning registry views are implemented;
  **vault creation/unlock/editing are not yet implemented**. No fake action
  buttons are presented. Registry snapshots page at 200 records per event-loop delivery. Paging and
  retry share the single bounded startup worker; the view never reads disk.
  Pages clamp after removal, and invalid negative requests fail explicitly.
- `AboutSlint` is available through Help → About MyKeePass and the About button.
- No default/packaging cutover. No portable engine code changes.
- Extracted the unchanged desktop config/path/idle types into
  `mykeepass-desktop-config`. Existing platform callers re-export the same
  definitions. Startup needs no native-service linkage. This also avoids a
  macOS link collision between Slint 1.16.1's muda 0.18 and the current native
  tray's muda 0.20 in the preview. **Before S3 links native tray services into
  Slint, resolve these upstream version collisions** (do not suppress duplicate
  Objective-C symbols). A native `cargo build`, not just `check`, must verify it.

## Dependency findings (do not lose these)

Slint **1.19.1** compiled locally with `std`, `compat-1-18`, `backend-winit`,
`renderer-software`, `accessibility`, defaults off. Its unconditional
Apple-non-macOS backend dependency enables Skia defaults and WGPU 30 when
`cargo tree --target all` unifies targets. Actual desktop graphs did not select
WGPU, but the existing stronger all-target gate failed. Do not weaken that gate.
1.17/1.18 have the same Apple backend edge. Pin **1.16.1**, whose Skia default
is softbuffer without WGPU, and recheck the complete graph/audit before accepting.
This avoids vendoring or a custom upstream fork; upgrading needs another graph
review. Desktop runtime is explicitly winit/software regardless of env defaults.

`cargo-about 0.9.2 --fail` accepts scoped LicenseRef clarifications but warns
that custom LicenseRef text is missing from automatic output. `about.hbs` now
explicitly includes the reviewed complete royalty-free text and package list;
the policy checker verifies the appendix/hash and scoped acceptance. The HTML
generation passes and contains the notice. The global license list is unchanged.

## Continuation checkpoint (2026-12-02)

- Latest main `bf5fe07` includes PR #16 with all four CI jobs passing.
- Owner waived Windows **resource baselines**; all other Windows gates remain.
  The session scope is recorded in SLINT_MIGRATION. An authorized Linux SSH
  host has Rust, fontconfig/Wayland/XKB/D-Bus headers, Xvfb and process sampling.
- Registry pagination replaces the 200-vault startup failure. Tests cover 201
  records, deterministic order, bounded delivery, invalid/oversized page
  requests and shrinking/empty registries. Rendered pointer tests cover pager
  admission and disabled endpoints; minimum-size screenshots are retained.
- Iced native benchmark now waits for a redraw after the matching projection,
  then a screenshot receipt. `*_FRAME_ACK_MS` includes capture overhead; it
  does not claim physical input-to-visible timing. Locked idle still has an
  open window and must not be reported as tray-only memory. Benchmark password
  storage now uses `SecretString`. Release build and strict Clippy pass.
- Reusable `tools/capture_iced_startup.py` records at least 20 fresh native
  processes with raw samples/metadata and explicit limitations. Four regression
  tests cover percentile boundaries, invalid distributions, marker validation
  and distinct disposable data paths; all 13 tool tests pass.
- Native smoke example now shares real launcher window setup/startup binding,
  sets the existing app ID, captures actual winit/software pixels and writes
  PNG on its worker with create-new output. macOS native capture passes. Linux
  and Windows CI now run this independently of the offscreen view tests.
- `tools/run_isolated_desktop.sh` disables D-Bus service activation as well as
  isolating X11/runtime/data/config/cache. Initial Linux capture exposed portal
  activation and a temporary document mount; both are cleaned up. Repeat via
  this tighter wrapper before accepting Linux evidence. The repeated run now
  passes cleanly without portal activation: [raw Linux startup samples](benchmarks/slint-s0/linux-startup.json),
  20 fresh native release processes, i7-6820HQ / AC, median **110.0565 ms**,
  p95 **111.975 ms**. Initial portal-affected measurements are discarded.
- Retained native startup diagnostic raw report:
  [macOS](benchmarks/slint-s0/macos-startup.json), 20 fresh processes at
  `f545150`, M3 Max / 36 GiB / AC: median **351.2395 ms**, p95 **370.677 ms**.
  This is unpackaged frame-acknowledged startup, **not** the packaged gate.
- Reviewed [native macOS](screenshots/slint-s0-native-macos.png),
  [paged registry](screenshots/slint-s0-registry-pages.png) and
  [minimum pager](screenshots/slint-s0-registry-pages-minimum.png). Native
  snapshot excludes OS title/menu chrome; the app contents are actual winit
  software output. [Native Linux](screenshots/slint-s0-native-linux.png) also
  passes on the isolated X11/software backend; Windows native CI is pending.
- The headless production-KDF diagnostic now takes 20 unlock samples to match
  the minimum distribution protocol; it remains explicitly headless.
- Screenshot harness now advances a fake platform clock after rendering so
  disabled/enabled button transitions settle before capture; minimum-window
  evidence was regenerated and visually checked.
- Running the retained opt-in headless baseline exposed a stale task driver:
  it dropped the registry follow-up after config load. It now drives both
  stages before asserting readiness. Release diagnostic passes: startup n=20
  p95 0.338 ms; changed-query 10k search n=50 p95 1.216 ms; typed worker
  receipt n=200 p95 0.012 ms; production-KDF unlock n=20 p95 114.816 ms.
  These headless values do **not** satisfy native window/resource gates.
- Final Linux Slint release tests pass (all 5 tests) under the service-disabled
  private display wrapper. Local workspace tests pass (152 plus 4 opt-in
  ignores), strict workspace Clippy passes after factoring the diagnostic task
  driver, audit passes with 12 existing warnings, offline license generation
  passes and all-target graph has no `wgpu`/`lru`.
- S0 paging suite: 5 tests pass (including rendered pointer delivery), policy
  checker and all 9 policy tests pass. Native measurements are next.

## Verification and next work

### CI follow-up (2026-12-02)

Run `46868899018` passed license generation and packaging lint, but Linux
Clippy could not compile `yeslogic-fontconfig-sys`: `pkg-config` could not find
`fontconfig.pc`. The Slint software renderer's Linux font stack needs development
headers in addition to the runtime fonts used by Iced. CI now installs
`libfontconfig1-dev` and `fonts-dejavu-core` explicitly. Release packaging still
builds only the default Iced app/proxy, so its build dependencies are unchanged.
Run [46869456472](https://github.com/cloudwalkerlabs/mykeepass/actions/runs/46869456472)
passed Rust, Slint Windows build/isolated tests, licenses and packaging lint
before PR #16 merged. Linux/Windows compilation is confirmed; this does not
establish native launch, baselines or installed attribution.

### Verified checkpoint: `c1f3321` (2026-12-02)

Local host: macOS 27.2 arm64, Rust 1.100.0; Slint 1.16.1,
winit/software selected in the launcher, fluent style. Tests use injected
offscreen `MinimalSoftwareWindow`, never native clipboard/keychain/display.

| Check | Result |
| --- | --- |
| `cargo fmt --all --check` / `git diff --check` | Pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Pass |
| `cargo test --workspace --all-targets --locked` | 151 passed, 4 opt-in tests ignored; includes 54 retained Iced GUI regressions |
| Final rendered-view check after palette/list layout fixes | Pass; screenshots regenerated and visually inspected |
| `cargo build -p mykeepass-slint-app --locked`; `mykeepass-slint --help` | Pass, no duplicate native menu symbols in the isolated preview |
| `python3.14 tools/check_slint_policy.py`; unittest discovery under `tools` | Pass; 9 policy tests |
| `cargo audit --deny unsound` | Pass, 12 allowed unmaintained warnings; no vulnerability/unsound ignore added |
| All-target normal/build/dev graph | No `wgpu` or `lru` |
| Six portable-core crates and proxy normal all-target graphs | No Slint/Iced/native adapters/desktop config |
| `cargo about generate --locked --offline --fail about.hbs ...` | Pass, expected custom LicenseRef warnings; verified complete explicit notice in generated HTML |
| Linux/Windows compilation/tests | CI configured; results pending at this checkpoint |
| Native three-OS baseline, accessibility and installed attribution | Pending; offscreen screenshots do not satisfy these gates |

Reviewed [welcome](screenshots/slint-s0-welcome.png),
[returning registry](screenshots/slint-s0-registry.png),
[AboutSlint](screenshots/slint-s0-about.png),
[dark minimum window](screenshots/slint-s0-minimum-dark.png) and remaining
`slint-s0-*` PNGs are from the real software rasterizer at 1×, 1100×740 or
920×620. These show S0 startup only. No resource budget has been measured or
declared passed. Capture reproduction and scenario mapping are in
[SLINT_PARITY.md](SLINT_PARITY.md).

### S0 exit checklist

- [x] Pin/review software-only desktop dependencies; keep stronger all-target bans.
- [x] Confine generated code and generated Clippy allowances; add fail-closed CI checks.
- [x] Scope royalty-free acceptance, verify/bundle notice, expose AboutSlint.
- [x] Opt-in launcher, bounded startup worker, shared config/path identity and isolated tests.
- [x] Inventory retained scenarios and reproducible rendered screenshots.
- [x] Confirm Linux/Windows CI build and isolated-test results (run 46869456472).
- [x] Confirm macOS/Linux native software shell launch and retain reviewed screenshots.
- [ ] Confirm Windows native smoke CI and review its PNG artifact.
- [ ] Capture paired native Iced baseline on all three OSes using the fixed
  protocol, production KDF and isolated session/data. Record revision, hardware,
  renderer, features, power state, sample distributions, RSS and size.
- [ ] Installed attribution/native runtime review and baseline evidence accepted.

**S0 is not accepted yet. S1–S5 are not started.** The next agent should finish
the unchecked S0 gates, then perform the existing-controller extraction below.
Do not rename this preview as the production app or remove the Iced oracle.

- Initial 1.19.1 `cargo check -p mykeepass-slint-app` passed on macOS arm64.
- Initial Clippy caught generated `unwrap` calls; scoped generated-module
  allowance added. Re-run after selecting the final pin.
- Tests use temp directories; include fresh state, malformed config and a
  returning registration with missing private copy and unavailable provider.
- Slint 1.16.1 check passes. `cargo audit --deny unsound` passes with 12 allowed
  unmaintained warnings (up from the earlier documented eight). `cargo tree
  --workspace --target all --locked -e normal,build,dev` contains no `wgpu`/`lru`.
- Policy checker and nine negative/positive security-boundary tests pass.
- CI adds Windows shell build/isolated tests/software screenshot artifacts;
  Linux workspace CI covers these crates; macOS validation remains local.

Next, finish S0's graph/license/lint checks, software-rendered screenshot and
layout harness, CI desktop build coverage, and parity mapping. Capture paired
native Iced resource baselines on **all three OSes** per the fixed measurement
protocol; neither mock/headless images nor Cargo timings satisfy that gate.
Record exact results here as checks complete. Only then start S1 by extracting
the existing `managed_job`/`vault_job` path and projection worker from Iced into
the toolkit-independent model; avoid copying a second production controller.
The parity oracle is `crates/mykeepass-app/tests/gui_e2e.rs`, plus
`startup_tests.rs`, `settings_tests.rs`, `migration_baseline.rs`, the shared
managed storage conformance and responsiveness tests.

The explicit per-area [scenario mapping](SLINT_PARITY.md) now identifies the
retained oracle tests, actual S0 coverage and pending replacement work.

S2 must port CRUD/drafts/generators/keyfiles/upgrades/attachments/history; S3
must port storage settings/recovery/native services/lifecycle; S4 qualifies all
three OSes and resources; S5 alone switches defaults and removes Iced. The
acceptance table and numerical budgets in SLINT_MIGRATION remain unchanged.
