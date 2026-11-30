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
- **Next milestone:** **Phase 2 — Entry-Level Merge & Background WebDAV Sync**
  (see [`docs/PLAN.md`](PLAN.md#phase-2--entry-level-merge--background-webdav-sync)).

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

## What to build next (Phase 2)

1. Implement the pure, deterministic entry/group/metadata/attachment merger in
   `crates/mykeepass-merge` with `proptest` property tests verifying
   idempotency, lossless history preservation, `LocationChanged` moves,
   `DeletedObjects` tombstone dominance, and collision-free binary `Ref`
   remapping.
2. Define the async `RemoteStorage` trait and unlocked-only background sync
   state machine in `crates/mykeepass-sync` (unlock check, debounced save,
   periodic poll, manual sync, rolling pre-merge backups via `BackupStore`,
   exponential backoff, master-key-mismatch safe abort).
3. Implement `crates/mykeepass-sync-webdav` (`reqwest` + `rustls` +
   `quick-xml`): `PROPFIND`, `If-Match` / `If-None-Match` ETags,
   Basic/Digest/Bearer auth, custom root CA pinning, and `412 Precondition
   Failed` retry-with-remerge.
4. Verify end-to-end against an ephemeral `127.0.0.1:0` WebDAV test server for
   concurrent edits, 412 retries, deletions, attachment merges, offline queues,
   and master key mismatch handling.
