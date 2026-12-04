# Implementation Plan

Detailed phased roadmap for `cloudwalkerlabs/mykeepass`. See
[`docs/ARCHITECTURE.md`](ARCHITECTURE.md) for module designs and
[`AGENTS.md`](../AGENTS.md#done-means-checklist) for the "done means"
checklist.

## Immediate priority — Slint desktop replacement

[ADR 0010](adr/0010-slint-desktop-ui.md) selects Slint with direct Rust APIs.
Follow [SLINT_MIGRATION.md](SLINT_MIGRATION.md) S0–S5 for production dependency
policy, managed-vault slice, editing/storage/native parity, release qualification
and default cutover. The MVP replaces Iced on Linux/macOS/Windows with its current
behavior, including the managed-storage foundation below. Mobile implementation
is deferred; keep the portable-core/controller boundary reusable. KMP/Compose,
its native bridge and dedicated internal JSON-RPC service/tooling are retired.
Iced remains the working default until the replacement gates pass.

## Completed foundation — Managed vault storage and unified sync (Iced)

[ADR 0009](adr/0009-private-working-copy-and-unified-storage-sync.md) corrects the
storage model: the app always edits a private encrypted working copy in its
data/state directory, and the user chooses **Local file** or **WebDAV** storage.
Both providers always use the same fetch → entry-level merge → conditional atomic
publish workflow. S1–S3 below are implemented in the current Iced app after the
historical Phases 1–3. The Slint replacement must preserve this behavior. macOS arm64 provides
the current local verification evidence; native Linux/Windows qualification
remains with CI/release checks. See ADR 0009 for the ordinary-file advisory
coordination guarantee and its noncooperating-writer limitation.

### S1 — Managed vault persistence and provider contract

**Implemented:** per-vault atomic registry, owner-only private directories/files
on Unix, ciphertext acknowledgement digests, `StorageProvider` (`RemoteStorage`
alias), local create-only/coordinated replacement, and strict conditional WebDAV.

- Add a stable vault registry and private encrypted working copies, isolated from
  user-selected storage paths. Persist provider binding, revision, last success
  and pending publication state durably; keep credentials in `SecretStore`.
- Generalize `RemoteStorage` into a provider-neutral contract and add the local
  file adapter alongside WebDAV. Specify revision/precondition, create-only,
  conditional atomic replacement and capability-error semantics. Validate local
  concurrent-writer guarantees; temp-file rename alone is not compare-and-swap.
- Keep crypto, file access and registry work on workers under ADR 0006, with one
  authoritative writer and existing stale-completion/lock protections.
- **Acceptance:** isolated registry/private-copy creation, permissions, atomic
  save and restart recovery tests pass. Provider conformance tests cover missing
  targets, create collisions, revision changes and unsupported coordination; no
  path falls back to unconditional overwrite.

### S2 — Reconcile every provider and recover pending work

**Implemented:** shared mandatory fetch/merge, pre-publication private commit and
backup, bounded revision retry, durable acknowledgement, and missing-target
protection. The same provider conformance scenario runs against local files and
loopback WebDAV; interruption/restart and worker-ordering regressions also pass.

- Save accepted edits to the private KDBX first, then fetch/validate storage,
  merge using the existing lossless algorithm, back up and atomically commit the
  merged private state, and conditionally publish. Re-fetch/re-merge on revision
  conflicts, including edits arriving during synchronization.
- Schedule on unlock, debounced edits, periodic checks and manual sync for local
  and WebDAV alike. Preserve pending state across offline operation, lock, quit
  and interrupted/ambiguous publication; distinguish local save from sync success.
- Preserve all copies on key mismatch/corruption or missing/inaccessible storage;
  never silently recreate a previously registered target. Reuse conflict-history,
  tombstone, metadata and attachment preservation rules for both providers.
- **Acceptance:** run the same merge/concurrency suite for local and loopback
  WebDAV: external edits, conflict retry, simultaneous local edits, history,
  tombstones, attachments, offline restart, key mismatch, revoked access and
  interruption before/after each private commit/publication boundary. Lock/quit
  tests prove durable accepted edits and rejection of stale completions.

### S3 — Iced startup and storage settings

**Implemented:** registry chooser, storage-before-credentials onboarding,
validated encrypted staging, offline returning unlock, missing-copy recovery,
per-vault Storage repair/change, status/retry, removal confirmation, and
cancellation of stalled storage-change transport on lock. Screenshots use the
isolated ignored `capture_managed_storage` test.

- Startup: loading → managed-vault chooser (**Create vault** / **Open existing
  vault**) → **Local file** / **WebDAV** → native path picker or server/resource/
  credentials → create credentials or existing-vault unlock → workspace. Show
  progress, cancellation, validation errors and retry at each asynchronous step.
  The three primary paths are:

  1. **Create new:** ask where to store it, create the private database, then
     upload/publish it to that target with a create-only precondition.
  2. **Open existing:** ask where it is stored, download into encrypted staging
     in app data/state, unlock/validate, then promote to the private working copy
     and register it. Clean up cancelled/failed staging without broken recents.
  3. **Previously opened:** open the corresponding private database, restore
     that vault's provider/access and pending state, and start background sync
     after unlock. Fetch/merge before publishing any offline edits.
- Establish the private copy before entering the workspace. Existing uncached
  vaults require an initial fetch; new vaults can remain durably saved with
  initial publication pending. Return visits unlock the private copy immediately
  and reconcile in the background, including offline startup. A missing private
  copy offers recovery from storage rather than an empty vault.
- Replace optional WebDAV Sync settings with per-vault **Storage** settings for
  either provider, including location, connection/access repair, **Sync now**,
  last success, pending/error status and retry. Show **Saved on this device**
  separately from **Synced to storage**; do not expose the private working path.
- Changing storage merges with an existing destination or publishes create-only
  to an absent destination before switching the binding. Preserve the previous
  target. Removing a registration warns before deleting private unsynced changes
  and never implicitly deletes the user's storage target.
- The app is pre-release: implement against fresh app state without migrating
  earlier recent-file/WebDAV configurations or adding legacy compatibility.
  Opening existing user-selected KDBX databases remains part of the normal flow.
- **Acceptance:** isolated `iced_test` flows cover first launch, create/open on
  both providers, existing-target collision, returning offline unlock, missing
  private-copy recovery, auth/key/access failure, sync status, change-storage,
  and removal warnings. Include responsive loading and lock-during-sync
  regressions; test WebDAV only on `127.0.0.1:0`.

## Desktop migration and product sequencing

The active UI track is [Slint S0–S5](SLINT_MIGRATION.md), not the retired Compose
M0–M7 plan. Historical product phases 0–3 remain completed. Phase 4 engine/browser
work may proceed independently; its new approval UI targets Slint. Unimplemented
Phase 4 features are separate from current-desktop parity. Phase 5 release
verification must qualify the Slint desktop packages after cutover. Mobile apps
remain future product scope and do not gate the desktop MVP.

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

**Historical scope:** completed remote-only implementation; ADR 0009 and S1–S3
above add the required private working copy and local/WebDAV provider parity.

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

**Historical scope:** completed file-first UI; S3 above replaces its startup and
optional WebDAV settings with the managed-vault/storage workflow.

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
- Add Slint approval screens on the replacement desktop shell (pairing, login access,
  passkey create/sign-in) and a Settings Native Messaging manifest installer
  (Linux/macOS/Windows) with
  KeePassXC coexistence detection and backup/restore.
- **Acceptance criteria:** Protocol integration tests cover full NaCl
  handshake, credential autofill, and WebAuthn passkey registration/assertion;
  manual test succeeds against the real `keepassxc-browser` extension.

---

## Phase 5 — Full Release Verification & v0.1.0 Launch

- Complete ADR 0009 / S1–S3 storage and startup acceptance gates
  before release qualification.

- Run full `build.yml` verification across macOS universal DMG + Homebrew Cask,
  Windows NSIS install/uninstall, Debian 12/13 `.deb` + APT repo, and Arch
  Linux `PKGBUILD`.
- Complete security audit pass (`cargo-audit`, `cargo-geiger`, memory
  zeroization review, real Nextcloud/Synology WebDAV testing).
- Tag and publish `v0.1.0` to GitHub Releases, GitHub Pages + APT repo,
  `cloudwalkerlabs/homebrew-tap`, and AUR `mykeepass-bin`.

---

## Phase 6+ — Post-v0.1 Expansion

- **Mobile Apps (planned — [ADR 0011](adr/0011-slint-mobile-shells.md), [MOBILE_PLAN.md](MOBILE_PLAN.md)):**
  Android-first Slint mobile shell distributed via GitHub Releases (signed APK),
  reusing Portable Core and `mykeepass-app-model` directly in Rust with thin
  native OS glue for Keystore, `BiometricPrompt`, SAF scoped documents, and
  clipboard security. Shared abstractions (`mykeepass-app-config`,
  `StorageBinding::PlatformDocument`, `FilePickerPort`, touch-first
  `mykeepass-slint-mobile-view`) stay iOS-compatible so an iOS shell can be
  plugged in later without refactoring. OS Autofill and Passkey extensions are
  deferred to mobile v2.
- **Additional Features:** TOTP 2FA codes & browser TOTP autofill, Fluent
  `i18n-embed` localization, standalone `mykeepass-cli`, and additional
  `RemoteStorage` providers (S3, SFTP, OpenDAL cloud backends).
