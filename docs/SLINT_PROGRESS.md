# Slint implementation log and next handoff

This is the implementation companion to [SLINT_MIGRATION.md](SLINT_MIGRATION.md).
The migration is **not complete**. Keep Iced as the package/default binary until
S0–S4's acceptance evidence exists; do not infer completion from a screenshot.

## Starting revision and scope

- Started 2026-12-02 from fetched `origin/main` **67c2576** on
  `feat/slint-desktop`, merging it into the existing planning worktree.
- S0 implementation is in progress. S1–S5 remain pending.
- No production vaults, keychain, clipboard, provider endpoints or native
  messaging manifests are used by the preview/tests.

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
  buttons are presented. Registry snapshots currently cap at 200 records and
  report an explicit error above that cap; S1 needs registry paging.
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

## Verification and next work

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
