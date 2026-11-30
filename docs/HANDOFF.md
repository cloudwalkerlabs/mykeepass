# Handoff

This file is the live starting point for any engineer or agent working on
`mykeepass`. Read [`AGENTS.md`](../AGENTS.md) first for isolation rules and
hard invariants.

## Current status

- **Completed:** GitHub repository setup (`cloudwalkerlabs/mykeepass`, default
  branch `main`, squash-only merges), architectural specification, CI & OS
  packaging plan, and agent documentation infrastructure.
- **Next milestone:** **Phase 0 — Workspace Scaffolding, CI & Packaging
  Skeleton** (see [`docs/PLAN.md`](PLAN.md#phase-0--workspace-scaffolding-ci--packaging-skeleton)).

## Ground rules

1. **Follow `cloudwalkerlabs/ferryapp` conventions** for GitHub Actions CI
   (`.github/workflows/ci.yml`), release/packaging automation
   (`.github/workflows/build.yml`), Dependabot (`.github/dependabot.yml`), and
   third-party license checking (`about.toml`, `about.hbs`, `cargo-about`).
2. **Never bypass `#![forbid(unsafe_code)]`** in workspace crates.
3. **Protect the two-tier boundary.** Portable Core crates
   (`mykeepass-kdbx`, `mykeepass-passkey`, `mykeepass-merge`,
   `mykeepass-sync`, `mykeepass-sync-webdav`, `mykeepass-core`) must stay pure
   Rust with zero C FFI and zero desktop-only crates so future native iOS and
   Android apps can embed them via `UniFFI`.
4. **Update docs alongside code.** When you finish a phase, update this file's
   status section; when you introduce a security exception or new architectural
   decision, update [`docs/DEPENDENCY_SECURITY.md`](DEPENDENCY_SECURITY.md) or
   add an ADR in [`docs/adr/`](adr/README.md).

## "Done means" checklist

Once the Cargo workspace and CI workflows are in place (Phase 0+), every PR
must pass all of the following before merge:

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

## What to build next (Phase 0)

1. Convert the root starter crate into the 10-crate Cargo workspace defined in
   [`docs/ARCHITECTURE.md`](ARCHITECTURE.md#3-cargo-workspace-layout) with
   `[workspace.lints]` (`unsafe_code = "forbid"`, strict clippy).
2. Add `about.toml`, `about.hbs`, `.github/dependabot.yml`,
   `.github/workflows/ci.yml`, and `.github/workflows/build.yml` modeled on
   `cloudwalkerlabs/ferryapp`.
3. Add the `packaging/` skeleton (`release-key.asc`, `release_key.sh`, Linux
   `.deb`/APT/Arch scripts, macOS universal `.app`/DMG/Homebrew Cask scripts,
   Windows NSIS installer) and initial `site/` landing page skeleton.
4. Verify `ci.yml` passes green on `main` via a PR.
