# Implementation Plan

Detailed phased roadmap for `cloudwalkerlabs/mykeepass`. See
[`docs/ARCHITECTURE.md`](ARCHITECTURE.md) for module designs and
[`docs/HANDOFF.md`](HANDOFF.md) for current progress and the "done means"
checklist.

## Active migration track

[ADR 0007](adr/0007-compose-multiplatform-and-embedded-json-rpc.md) selects Compose
Multiplatform over an embedded Rust JSON-RPC service. Follow
[COMPOSE_MIGRATION.md](COMPOSE_MIGRATION.md) phases M0–M7 for the active work,
agent task boundaries, prerequisites and gates. Historical phases 0–3 remain
completed; Iced remains available until desktop parity and release qualification.
Phase 4 engine/protocol work may proceed alongside migration; its new approval UI
targets Compose after M3. Phase 5 must qualify the selected desktop UI. Mobile
release has separate M5/M6 gates.

---

## Phase 0 — Workspace Scaffolding, CI & Packaging Skeleton

**Goal:** Establish the 10-crate workspace, compiler/lint/license/boundary
guardrails, and full `cloudwalkerlabs/ferryapp`-style GitHub Actions CI and
packaging skeleton so every subsequent phase ships with green CI from day one.

- Convert root starter crate into the 10-crate Cargo workspace (`Portable Core`
  tier + `Desktop` tier) with `edition = "2024"` and `[workspace.lints]`
  (`unsafe_code = "forbid"`, strict Clippy).
- Add `about.toml`, `about.hbs`, `.github/dependabot.yml`, and
  `.github/workflows/ci.yml` (fmt, audit, dependency boundary checks, clippy,
  test, `cargo-about` license check).
- Add `.github/workflows/build.yml`, `packaging/` scripts (Linux `.deb` +
  `check_deb` + APT repo + Arch `PKGBUILD`, macOS universal `.app`/DMG/Cask,
  Windows NSIS, `release-key.asc` + `release_key.sh`), and initial `site/`
  skeleton.
- **Acceptance criteria:** `ci.yml` passes green on a PR; `workflow_dispatch`
  dry-run of `build.yml` produces verified placeholder packages across Linux
  (`amd64`/`arm64`), macOS universal, and Windows x64.

---

## Phase 1 — Lossless KDBX 4.0/4.1 Engine & Core Vault

**Crates:** `mykeepass-kdbx`, `mykeepass-core`

- Implement KDBX 4.0/4.1 parser & writer + KDBX 3.1 reader using pure-Rust
  RustCrypto (`argon2`, `aes`, `chacha20`, `twofish`, `salsa20`, `sha2`,
  `hmac`) and `quick-xml`.
- Implement composite key derivation: master password, keyfiles (v1/v2 XML,
  32-byte raw, 64-byte hex, arbitrary file), and `ChallengeResponseProvider`
  trait hook.
- Implement lossless XML preservation (`CustomData`, unknown elements,
  `KPEX_PASSKEY_*`, custom icons, `History`, `DeletedObjects`) and `<Binaries>`
  file attachment pool with SHA-256 deduplication and GC.
- Implement `mykeepass-core` vault service, platform trait definitions
  (`SecretStore`, `BiometricGate`, `ChallengeResponseProvider`, `BackupStore`),
  search, password/passphrase generator, and atomic local saves.
- **Acceptance criteria:** Round-trip tests pass against real KeePassXC KDBX
  4.1 fixture databases (with attachments, history, tombstones, browser
  associations, and passkeys) with zero metadata loss.

---

## Phase 2 — Entry-Level Merge & Background WebDAV Sync

**Crates:** `mykeepass-merge`, `mykeepass-sync`, `mykeepass-sync-webdav`

- Implement pure, deterministic entry/group/metadata/attachment merger in
  `mykeepass-merge` with `proptest` property tests verifying idempotency,
  lossless history preservation, move (`LocationChanged`) resolution, tombstone
  dominance, and collision-free binary `Ref` remapping.
- Define `RemoteStorage` trait and unlocked-only background sync state machine
  in `mykeepass-sync` (unlock check, debounced save, periodic poll, manual
  sync, rolling pre-merge backups, exponential backoff, master-key-mismatch
  safe abort).
- Implement `mykeepass-sync-webdav` (`reqwest` + `rustls` + `quick-xml`):
  `PROPFIND`, `If-Match` / `If-None-Match` ETags, Basic/Digest/Bearer auth,
  custom root CA pinning, `412 Precondition Failed` retry-with-remerge.
- **Acceptance criteria:** Integration tests against an ephemeral `127.0.0.1:0`
  WebDAV test server pass for concurrent edits, 412 retries, deletions,
  attachment merges, offline queues, and master key mismatch handling.

---

## Phase 3 — Desktop Platform & Iced (`tiny-skia`) GUI

**Crates:** `mykeepass-platform-desktop`, `mykeepass-app`

- Implement desktop platform adapters: OS Keychain (`keyring`), Biometric
  Quick-Unlock (`LAContext` on macOS, Windows Hello on Windows, Secret Service
  on Linux),
  system tray (`ksni`+`zbus` on Linux, `tray-icon`+`mundy` on macOS/Windows),
  timed clipboard auto-clear (`arboard`), and file dialogs (`rfd`).
- Build the Iced (`tiny-skia`) UI: Unlock/Create screen, 3-pane workspace
  (Group Tree, Searchable Entry List, Entry Inspector with file attachments and
  history viewer/restore), Password Generator modal, WebDAV Sync settings +
  live status indicator, and auto-lock.
- **Deferred:** Desktop YubiKey support and USB dependencies were removed;
  retain the portable challenge-response interfaces for possible future
  adapters ([ADR 0005](adr/0005-defer-desktop-hardware-token-support.md)).
- **Acceptance criteria:** Headless `iced_test` E2E tests and `Xvfb` smoke
  tests pass; resident memory stays lightweight with zero `wgpu` dependency.

---

## Phase 4 — Browser Integration & Passkeys

**Crates:** `mykeepass-passkey`, `mykeepass-browser`, `mykeepass-proxy`

- Implement portable `mykeepass-passkey` (WebAuthn ES256/EdDSA, CBOR/COSE,
  `KPEX_PASSKEY_*` custom attribute codec).
- Implement `mykeepass-proxy` (minimal Native Messaging binary) and
  `mykeepass-browser` (`interprocess` IPC + pure-Rust NaCl `crypto_box`
  protocol supporting pairing, `get-logins`, `set-login`, `generate-password`,
  `lock-database`, `passkeys-register`, `passkeys-get`).
- Add Compose approval screens after migration M3 (pairing, login access,
  passkey create/sign-in) and a Settings Native Messaging manifest installer
  (Linux/macOS/Windows) with
  KeePassXC coexistence detection and backup/restore.
- **Acceptance criteria:** Protocol integration tests cover full NaCl
  handshake, credential autofill, and WebAuthn passkey registration/assertion;
  manual test succeeds against the real `keepassxc-browser` extension.

---

## Phase 5 — Full Release Verification & v0.1.0 Launch

- Run full `build.yml` verification across macOS universal DMG + Homebrew Cask,
  Windows NSIS install/uninstall, Debian 12/13 `.deb` + APT repo, and Arch
  Linux `PKGBUILD`.
- Complete security audit pass (`cargo-audit`, `cargo-geiger`, memory
  zeroization review, real Nextcloud/Synology WebDAV testing).
- Tag and publish `v0.1.0` to GitHub Releases, GitHub Pages + APT repo,
  `cloudwalkerlabs/homebrew-tap`, and AUR `mykeepass-bin`.

---

## Phase 6+ — Post-v0.1 Expansion

- **Mobile Apps:** The previous separate SwiftUI/Android shell plan is replaced
  by [migration M0–M7](COMPOSE_MIGRATION.md): shared Compose UI, a minimal embedded
  message bridge, iOS AutoFill/Passkey extension and Android Autofill/Credential
  Provider integration. Implementation starts on the active migration track;
  mobile distribution remains subject to its own qualification gates.
- **Additional Features:** TOTP 2FA codes & browser TOTP autofill, Fluent
  `i18n-embed` localization, standalone `mykeepass-cli`, and additional
  `RemoteStorage` providers (S3, SFTP, OpenDAL cloud backends).
