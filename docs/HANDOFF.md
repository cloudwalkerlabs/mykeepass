# Handoff

This file is the live starting point for any engineer or agent working on
`mykeepass`. Read [`AGENTS.md`](../AGENTS.md) first for isolation rules and
hard invariants.

## Current status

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
- **Next milestone:** **Phase 1 — Lossless KDBX 4.0/4.1 Engine & Core Vault**
  (see [`docs/PLAN.md`](PLAN.md#phase-1--lossless-kdbx-4041-engine--core-vault)).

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
- [ ] Relevant docs (`docs/HANDOFF.md`, `docs/ARCHITECTURE.md`, ADRs) updated

## What to build next (Phase 1)

1. Implement the pure-Rust lossless KDBX 4.0/4.1 parser & writer (plus KDBX 3.1
   reader) in `crates/mykeepass-kdbx` using RustCrypto (`argon2`, `aes`,
   `chacha20`, `twofish`, `salsa20`, `sha2`, `hmac`) and `quick-xml`.
2. Implement composite key derivation (master password, keyfiles v1/v2 XML /
   32-byte raw / 64-byte hex / arbitrary file, and `ChallengeResponseProvider`
   hook) with `secrecy` / `zeroize` secret memory hygiene.
3. Implement lossless XML preservation (`CustomData`, unrecognized elements,
   `KPEX_PASSKEY_*`, custom icons, `History`, `DeletedObjects`) and `<Binaries>`
   attachment pool with SHA-256 deduplication and GC.
4. Implement `crates/mykeepass-core` vault service, search, password/passphrase
   generator, and atomic local saves, verified against real KeePassXC KDBX 4.1
   fixture databases in `tests/fixtures/`.
