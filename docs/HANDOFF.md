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
- **In progress (WIP checkpoint on `feat/phase-3-desktop-gui`):** **Phase 3 — Desktop Platform & Iced (`tiny-skia`) GUI**
  (see [`docs/PLAN.md`](PLAN.md#phase-3--desktop-platform--iced-tiny-skia-gui)).
  - **Done in this checkpoint:**
    - `crates/mykeepass-platform-desktop`: OS Keychain (`keyring` with pure-Rust `crypto-rust`) + isolated `FileSecretStore`/`MemorySecretStore`, native OS `BiometricGate` (macOS `LAContext`, Windows Hello `UserConsentVerifier`, Linux `polkit` D-Bus) + `ChaCha20Poly1305` `QuickUnlockManager`, USB `YubiKey` HMAC-SHA1 `ChallengeResponseProvider` (`challenge_response` with pure-Rust `nusb` on Linux/macOS and `rusb` on Windows), timed `ClipboardManager` (`arboard` + `wayland-data-control`) with SHA-256 content-match verification before auto-clear, `TrayController` (`ksni` on Linux, `tray-icon`+`mundy` on macOS/Windows), async `DesktopFileDialog` (`rfd` XDG portal / native), atomic `AppConfig` + `--data-dir` isolation + `IdleTracker` (12 unit tests passing).
    - `crates/mykeepass-app`: Iced 0.14 (`tiny-skia`, zero `wgpu`/zero `lru`) desktop app with CLI (`--version`, `--help`, `--data-dir`, `--vault`), window icon & Linux `WM_CLASS`, Unlock/Create screen (recent vaults, keyfile browse & `.keyx` generation, YubiKey slots, Biometric Quick-Unlock), 3-pane workspace (Group Tree CRUD, ranked Searchable Entry List + Passkey/Attachment/Recycle Bin filters, Entry Inspector with view/edit, custom fields, copy + auto-clear countdown, file attachments, `<History>` viewer & restore), Password/Diceware Passphrase Generator modal, WebDAV Sync & Security Settings modal + live status pill & background `SyncOrchestrator` integration, KDBX 3.1->4.1 upgrade prompt, and idle auto-lock.
  - **Remaining to finish Phase 3:**
    1. Add headless `iced_test` E2E test suite in `crates/mykeepass-app/tests/gui_e2e.rs` covering create/open vault, group/entry CRUD, history viewer & restore, attachments, ranked search & filters, password/passphrase generator modal, WebDAV sync settings & live sync against ephemeral `127.0.0.1:0` server, idle auto-lock, and KDBX 3.1 upgrade.
    2. Add `Xvfb` GUI smoke test (verifying `WM_CLASS=dev.fanchao.MyKeePass` and `_NET_WM_ICON` under `env -u WAYLAND_DISPLAY dbus-run-session -- xvfb-run --auto-servernum` with a temp `--data-dir`) and wire the same check into `packaging/linux/check_deb.sh`.
    3. Capture desktop GUI screenshots (Unlock/Create, 3-pane Workspace, Password Generator modal, WebDAV Sync Settings modal) via `iced_test::Simulator::snapshot` (or `Xvfb`) and add them to `README.md` and the PR description.
    4. Run full "Done means" verification (`cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --all-targets --locked` under `xvfb-run`/`dbus-run-session`, `cargo audit`, `cargo tree` boundary checks, `cargo-about` license check) and mark Phase 3 complete.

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

## What to build next (Phase 3)

1. Implement desktop platform adapters in `crates/mykeepass-platform-desktop`:
   OS Keychain (`keyring`), Biometric Quick-Unlock (`LAContext` on macOS,
   Windows Hello on Windows, Secret Service / polkit on Linux), YubiKey
   HMAC-SHA1 challenge-response (`challenge_response` crate), system tray
   (`ksni`+`zbus` on Linux, `tray-icon`+`mundy` on macOS/Windows), timed
   clipboard auto-clear (`arboard` with `wayland-data-control`), and file
   dialogs (`rfd`).
2. Build the Iced (`tiny-skia`) GUI in `crates/mykeepass-app`: Unlock/Create
   screen, 3-pane workspace (Group Tree, Searchable Entry List, Entry Inspector
   with file attachments and history viewer/restore), Password Generator modal,
   WebDAV Sync settings + live status indicator, and idle/sleep auto-lock.
3. Add headless `iced_test` E2E tests and `Xvfb` smoke tests while verifying
   zero `wgpu` / `lru` dependency selection.
