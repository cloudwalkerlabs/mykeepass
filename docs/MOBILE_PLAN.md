# Mobile Implementation Plan (Android-First, iOS-Compatible)

Detailed phased plan for bringing `mykeepass` to mobile under
[ADR 0011](adr/0011-slint-mobile-shells.md).

## 1. Scope & Product Decisions

| Area | Decision |
| --- | --- |
| **UI Architecture** | **Slint** (`1.16.1+`) for the main mobile app, calling `mykeepass-app-model` and Portable Core directly in Rust. Thin native Kotlin glue strictly for OS APIs (Keystore, `BiometricPrompt`, SAF, `ClipboardManager`, `FLAG_SECURE`, lifecycle). |
| **Initial Platform** | **Android first** (`mykeepass-android` `cdylib` + `mobile/android/` Gradle/Kotlin shell). |
| **iOS Strategy** | **Do not hook up iOS builds, Xcode projects, or iOS releases yet.** Keep every shared crate, trait, storage binding, and mobile Slint view **iOS-compatible** so an iOS shell (`mykeepass-ios` + Swift OS glue) can be added later without core/model refactoring. |
| **Mobile v1 Scope** | Core vault MVP (unlock, create, browse/search, CRUD, password/passphrase generator, attachments, history, biometric quick-unlock, auto-lock, clipboard auto-clear) + **WebDAV sync** + **scoped local/cloud files** (Android SAF; iOS Document Picker interface-ready). |
| **Distribution (v1)** | **GitHub Releases only** (signed Android APK + `SHA256SUMS.asc`). No Google Play AAB, F-Droid, or iOS TestFlight/App Store pipelines in v1. |
| **Deferred to v2** | Native OS Autofill (`AutofillService` / `ASCredentialProviderViewController`), OS Passkeys (`CredentialProviderService` / iOS Passkey extension), and wiring up the iOS shell + release pipeline. |

---

## 2. Target Architecture & Crate Boundaries

```mermaid
flowchart TB
    subgraph MobileShell["Mobile Shell Tier (Android v1; iOS plugs in later)"]
        SlintMobile["mykeepass-slint-mobile-view<br/>(Touch-first .slint views, generated-only)"]
        AndroidApp["mykeepass-android<br/>(cdylib + android_main + narrow JNI glue)"]
        AndroidOS["Android OS APIs<br/>Keystore · BiometricPrompt · SAF · Clipboard · FLAG_SECURE"]
        FutureIos["Future: mykeepass-ios + Swift OS glue<br/>(Not wired in v1; same model & view contracts)"]
    end

    subgraph SharedModel["Toolkit-Independent App Tier (100% Safe Rust, forbid unsafe)"]
        AppConfig["mykeepass-app-config<br/>(Extracted from mykeepass-desktop-config; no dirs dep)"]
        AppModel["mykeepass-app-model<br/>(AppController, VaultWorker orchestration, DocumentStorageFactory, FilePickerPort)"]
    end

    subgraph PortableCore["Portable Core (100% Pure Rust, zero C FFI, forbid unsafe)"]
        Core["mykeepass-core<br/>(VaultService, VaultWorker, SecretStore, BiometricGate, BackupStore)"]
        Sync["mykeepass-sync + mykeepass-sync-webdav<br/>(ManagedSync, StorageProvider, rustls)"]
        Merge["mykeepass-merge<br/>(Deterministic entry-level merge)"]
        Kdbx["mykeepass-kdbx + mykeepass-passkey<br/>(Lossless KDBX 4.0/4.1, RustCrypto)"]
    end

    AndroidApp --> SlintMobile
    AndroidApp --> AppModel
    AndroidApp <-->|"Narrow audited JNI"| AndroidOS
    FutureIos -.-> SlintMobile
    FutureIos -.-> AppModel
    AppModel --> AppConfig
    AppModel --> Core
    AppModel --> Sync
    Sync --> Merge
    Core --> Kdbx
    Merge --> Kdbx
```

### Key Shared Refactors (Platform-Neutral & iOS-Ready)

1. **`mykeepass-app-config` extraction**:
   - Move `AppConfig`, `AppPaths`, `ThemePreference`, `WebDavSyncSettings`, and
     `IdleTracker` out of `mykeepass-desktop-config` into a platform-agnostic
     `mykeepass-app-config` crate with **no `dirs` dependency**.
   - `mykeepass-desktop-config` re-exports those types and keeps desktop
     `AppPaths::resolve` (via `dirs`).
   - Mobile shells construct `AppPaths` from platform-provided directories:
     - **Android (v1):** `AndroidApp::internal_data_path()` (`Context.getFilesDir()`).
     - **Future iOS:** App Group container URL
       (`group.dev.fanchao.MyKeePass`) with `NSURLIsExcludedFromBackupKey`,
       ready for v2 AutoFill extensions without data migration.

2. **Scoped Document Storage (`StorageBinding::PlatformDocument`)**:
   - Add a provider-neutral variant to `mykeepass-core::managed::StorageBinding`:
     `PlatformDocument { id: String, display_name: String, provider_hint: String }`.
   - Inject a `DocumentStorageFactory` trait into `mykeepass-app-model` that
     turns a `PlatformDocument` binding into an `Arc<dyn StorageProvider>`:
     - **Android (v1):** SAF `content://` URI with `takePersistableUriPermission`
       and `ContentResolver` I/O. SAF checks the SHA-256 revision immediately
       before writing and verifies the stored bytes after closing the stream.
       These checks provide best-effort conditional publication. An external
       writer can still race the check or observe an incomplete write.
     - **Future iOS:** Security-scoped bookmark resolved with
       `startAccessingSecurityScopedResource` + `NSFileCoordinator` (supporting
       iCloud Drive, Files.app, OneDrive, Google Drive).
   - Both use the `mykeepass-sync::managed::ManagedSync` pipeline for the
     private encrypted working copy, fetch, merge, and provider-specific
     conditional publication. Failed or unverified publication leaves the
     encrypted working copy pending.

3. **Injected `FilePickerPort` trait**:
   - Add a platform-neutral async/callback `FilePickerPort` in
     `mykeepass-app-model` for selecting/creating scoped vault documents,
     importing keyfiles, importing/exporting attachments (`<Binaries>`), and
     importing custom root CA PEM certificates — streaming bytes directly into
     zeroized buffers on workers without assuming raw filesystem paths.

4. **Shared Responsive Slint UI + Thin Shell Views (`mykeepass-slint-view` & `mykeepass-slint-mobile-view`)**:
   - **Share core UI modules instead of duplicating pages:** Starting in M2,
     extract reusable responsive `.slint` modules (brand theme tokens, SVG icons,
     presentation structs like `VaultRow`/`EntryRow`/`GroupRow`, buttons/cards,
     Vault Chooser, Unlock, Onboarding, Entry List, Entry Detail, Entry Editor,
     Generator panel, Storage/Settings panel, and About panel) into a shared
     Slint library directory imported by **both** `mykeepass-slint-view` and
     `mykeepass-slint-mobile-view`.
   - **Thin shell-specific wrappers only:**
     - `mykeepass-slint-view` (desktop) wraps Settings, Generator, About, and
       Browser Approval in native multi-window `Dialog`s, enables the Browser
       Native Messaging tab, and uses the `fluent` style.
     - `mykeepass-slint-mobile-view` (mobile, generated-only with
       `unsafe_code = "deny"` enforced by `tools/check_slint_policy.py`) hosts
       the same shared responsive pages inside a single `Window` with Slint's
       built-in `Window.safe-area-insets` and `Window.virtual-keyboard-size`
       (plus optional `top-inset`/`bottom-inset`/`keyboard-height`/`back-requested`
       overrides), renders Settings/Generator/About as full-screen pages/sheets,
       hides desktop-only Browser IPC, uses the same `fluent` widget style, and
       enforces touch target sizes (≥44 px).

---

## 3. Native OS Capabilities & iOS Compatibility Notes

| Capability | Trait / Port | Android Implementation (v1) | Future iOS Compatibility Notes (Not Wired in v1) |
| --- | --- | --- | --- |
| **Secret Storage** | `SecretStore` | Android Keystore (`AES/GCM/NoPadding` hardware-backed key) encrypting a private blob in `filesDir` (avoiding deprecated `EncryptedSharedPreferences`). | Keychain Services (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) in shared Keychain Access Group. |
| **Biometric Quick-Unlock** | `BiometricGate` + sealed key | `BiometricPrompt` (`BIOMETRIC_STRONG`) authorizing a Keystore `Cipher` (`setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`). | Keychain item with `SecAccessControl` (`.biometryCurrentSet`) + `LAContext` Face ID / Touch ID. |
| **Scoped Files** | `StorageProvider` via `DocumentStorageFactory` | SAF document picker, persisted URI grants, SHA-256 revisions, and best-effort conditional writes with read-back verification. | `UIDocumentPickerViewController` + security-scoped bookmarks + `NSFileCoordinator`. |
| **Keyfile / Attachment / CA Pickers** | `FilePickerPort` | SAF open/create streams into zeroized worker buffers. | `UIDocumentPickerViewController` + export sheet. |
| **Clipboard Auto-Clear** | `ClipboardPort` | `ClipboardManager` with `ClipDescription.EXTRA_IS_SENSITIVE = true` (API 33+) + ownership hash check + `clearPrimaryClip()` (API 28+). | `UIPasteboard.general.setItems(..., options: [.localOnly: true, .expirationDate: ...])`. |
| **Screen Privacy & Lifecycle** | Shell lifecycle hooks | `FLAG_SECURE` on `Window` (blocks screenshots & recents thumbnails); `android:allowBackup="false"`; `onPause`/`onStop` flushes admitted saves and arms auto-lock. | Privacy overlay blur in `sceneWillResignActive`; `beginBackgroundTask` flush; `NSURLIsExcludedFromBackupKey`. |

---

## 4. Phased Implementation Roadmap (M0–M5)

Each milestone is a reviewable PR (or focused PR series) with explicit exit
gates. Desktop CI, tests, and `tools/check_slint_policy.py` must stay green on
every PR.

### M0 — Workspace Decoupling, Policy & Android Vertical Feasibility ✅
**Goal:** Prepare shared crates for mobile without breaking desktop, and prove
a real Slint Android shell calling `mykeepass-app-model`.

- [x] 1. Extract `mykeepass-app-config` from `mykeepass-desktop-config`; remove
  `dirs` from `mykeepass-app-model`.
- [x] 2. Add `StorageBinding::PlatformDocument` in `mykeepass-core::managed` and
  `DocumentStorageFactory` + `FilePickerPort` in `mykeepass-app-model` (with
  fake-provider integration tests in `tests/platform_document.rs`).
- [x] 3. Scaffold `crates/mykeepass-slint-mobile-view`, `crates/mykeepass-android`
  (`cdylib` + `rlib` with `backend-android-activity-06`), and `mobile/android/`
  (Gradle + Kotlin `NativeActivity` shell with `FLAG_SECURE` and
  `android:allowBackup="false"`).
- [x] 4. Extend `tools/check_slint_policy.py`, `tools/test_slint_policy.py`,
  `.github/workflows/ci.yml`, and `about.toml` to enforce the generated-only
  mobile view boundary, narrow audited OS-glue allowlist (`src/android_entry.rs`)
  in `mykeepass-android`, and reviewed Slint Android backend/renderer licenses
  (`i-slint-backend-android-activity`, `i-slint-renderer-skia`).
- [x] 5. **Android renderer spike:** Verified that Slint `1.16.1`'s
  `backend-android-activity-06` (`i-slint-backend-android-activity`)
  unconditionally uses **`i-slint-renderer-skia`** (`skia-safe` + `skia-bindings`,
  MIT-licensed, OpenGL ES / Vulkan with CPU fallback) with **zero `wgpu`** and
  **zero `lru`** in the workspace dependency tree, while desktop (`mykeepass-app`)
  stays strictly on `backend-winit` + `renderer-software`. Built and verified
  `libmykeepass_android.so` for `arm64-v8a` (38.7 MB stripped debug) and
  `x86_64` (44.5 MB stripped debug) packaged into `app-debug.apk` (81 MB debug
  fat APK). Verified on a read-only Android 16 (Pixel 7 `x86_64`) emulator:
  cold launch (~1.1 s), `Window.safe-area-insets` + light status-bar icons,
  Material password `LineEdit` + Android IME soft keyboard input, and end-to-end
  KDBX 4.1 vault creation & registry reload via `AppController` (verification
  screenshots attached to the M0 PR).

**Exit Gate:** Android debug APK builds cleanly with `MobileAppWindow` wired to
`AppController`; all desktop CI checks, `check_slint_policy.py`, and boundary
checks pass.

---

### M1 — Android Native OS Adapters
**Goal:** Implement and test all Android platform capabilities behind the
injected traits.

- [x] Hardware-backed Android Keystore AES-GCM for named secrets. Sealed
  biometric credentials use per-vault keys and require strong system biometric
  authentication for each encryption and decryption operation on Android 11+.
- [x] Sensitive Android clipboard entries with ownership tokens and SHA-256
  checks. Clipboard cleanup retries on return to the foreground when Android
  previously withheld clipboard access.
- [x] SAF pickers for vaults, keyfiles, attachments, and custom CA PEM files.
  Vault reads use persisted grants and SHA-256 revisions over bounded streams.
- [x] Slint's Android backend forwards system insets and IME geometry. The
  Android shell retains `FLAG_SECURE` and disables Android backup. Backgrounding
  clears the password field and requests the controller's flush-and-lock
  barrier. A transient biometric prompt can pause the activity, while a stop
  triggers the barrier and cancels the prompt.
- [x] Managed SAF publication checks the SHA-256 revision before writing,
  serializes app writes, and verifies the resulting document. Initial
  publication can fill the empty document reserved by Android's create
  picker. The Android API leaves a race with external writers and cannot
  guarantee atomic replacement. [Android ContentResolver reference](https://developer.android.com/reference/android/content/ContentResolver)

**Exit gate pending.** Loopback WebDAV and local-file provider conformance
remain covered by the workspace suite. Android instrumentation covers
clipboard ownership, screen privacy, document picking, bounded reads,
best-effort conditional publication, and biometric prompt cancellation.
The isolated Android 16 emulator verifies software-key refusal.
A physical device with hardware-backed Keystore is still needed to qualify
the hardware key round trip and cancellation using a `CryptoObject`.
See the [Android verification instructions](../mobile/android/README.md).

---

### M2 — Shared Responsive Slint UI & Core Vault MVP (Onboarding, Unlock, Browse, Search, Copy)
**Goal:** Extract shared responsive `.slint` pages/components from desktop
`app.slint` so desktop and mobile share the same core UI, and complete the
read-only + onboarding + unlock flow on Android.

1. **Shared `.slint` Component & Page Extraction:** Split reusable tokens
   (`docs/BRAND.md` light/dark palette), icons, presentation structs, and
   responsive pages (Vault Chooser, Unlock, Onboarding, Entry List, Entry
   Detail) out of `crates/mykeepass-slint-view/ui/app.slint` into shared `.slint`
   modules imported by both `mykeepass-slint-view` (desktop) and
   `mykeepass-slint-mobile-view` (mobile), keeping desktop tests/screenshots
   green.
2. **Vault Chooser & Onboarding:** Reuse the shared Create/Open vault & Unlock
   pages with a platform-mode switch for WebDAV or Device/Cloud File (Android
   SAF / future iOS Document Picker) -> master password + optional keyfile ->
   returning offline unlock and missing private-copy recovery.
3. **Biometric Quick-Unlock:** Enrollment toggle, biometric unlock prompt on
   returning unlock, graceful fallback to master password on cancel or biometric
   invalidation.
4. **Workspace:** Reuse the shared responsive single-pane Entry List
   (`ENTRY_PAGE_SIZE`, 120ms debounced search, group filter drawer/sheet,
   Recycle Bin indicator, passkey & attachment badges) and Entry Detail
   (tap-to-reveal password, one-tap copy with expiry countdown banner, custom
   fields, tags, notes, URL launch, read-only passkey metadata without exposing
   `KPEX_PASSKEY_PRIVATE_KEY_PEM`), with `Window.safe-area-insets` /
   `Window.virtual-keyboard-size` and light/dark theme handling.

Both shells use the vault chooser actions and registry, unlock heading,
credential forms, entry results, and credential detail from
`crates/mykeepass-slint-shared/ui`. The shared slate buttons have a compact
face and a 44 px touch target on Android. It binds SAF documents and zeroized keyfile
bytes to the same controller used for desktop vault operations. Returning
unlock uses the encrypted private copy. Recovery downloads and validates a
replacement before registering it. A validated import or recovery records the
downloaded ciphertext digest and provider revision as its synchronization
baseline.

The workspace presents one pane at a time and debounces search for 120 ms.
The controller projects up to 200 entries per page and filters protected
passkey material from the view. Passwords enter the view only on reveal.
Biometric enrollment seals the verified password of a password-only vault.
Cancellation or an invalidated seal leaves password unlock available. The
Android window keeps `FLAG_SECURE` throughout these flows.

The isolated Pixel 7 run verified SAF and loopback WebDAV import of the
full KeePassXC fixture, entry search, clipboard copy, lock, and WebDAV reopen
after restart with the connection removed. Both imported private copies matched
the original ciphertext. The secure APK also passed SAF, clipboard and screen
privacy instrumentation. Hardware-backed biometric qualification remains open.

**Exit Gate:** Real KeePassXC 4.1 fixture vaults (with attachments, history,
browser settings, passkeys) unlock, search, copy, lock, and reopen offline and
via WebDAV on Android emulator/device. See the
[Android verification instructions](../mobile/android/README.md).

---

### M3 — Full Editing, Generator, Attachments & History
**Goal:** Full vault authoring parity with desktop core features.

1. Reuse the shared responsive Entry & Group Editor components (create, edit,
   rename, move, delete, custom fields plain & protected, tags, recycle-bin
   restore/empty, dirty-draft protection, debounced autosave via `VaultWorker`).
2. Reuse the shared Password & Passphrase Generator panel
   (`mykeepass-core::generator`) presented as an in-window sheet/page on mobile
   (and as `GeneratorDialog` on desktop).
3. Attachments (`<Binaries>` import/export/remove via `FilePickerPort` with
   zeroized worker buffers and cancellation on lock), Entry History viewer &
   restore, keyfile generation, and KDBX 3.1 -> 4.1 upgrade.

Android exposes entry and group editing, Recycle Bin restore to a selected
group, and permanent deletion with confirmation. The editor keeps input as a
draft until Save. Accepted edits persist to the private copy through the
serialized worker. Publishing to the configured storage remains a separate
action. Mobile uses the desktop generator panel in a full-screen page and
supports copying a generated secret or applying it to an entry draft.

Attachments and generated keyfiles use scoped documents. Export asks for a
destination before reading attachment bytes. Pending selections are invalidated
on lock. Entry history can be inspected and restored, and legacy vaults can be
upgraded to KDBX 4.1 in the private copy.

**Exit Gate:** Edit/save/reopen round-trips verify lossless preservation of
unknown XML, `CustomData`, `KeePassXC-Browser Settings`, `KPEX_PASSKEY_*`,
`History`, `DeletedObjects`, and `<Binaries>`.

---

### M4 — Managed Storage Settings, Sync Polish & Mobile Hardening
**Goal:** Complete ADR 0009 storage UX, offline/conflict resilience, and
device qualification.

1. Reuse the shared Storage & Sync and About panels (presented as in-window
   pages on mobile and `SettingsDialog`/`AboutDialog` on desktop; desktop-only
   Browser Native Messaging tab hidden on mobile): **Saved on this device** vs
   **Synced to storage**, last sync timestamp, pending/offline/error badges,
   **Sync now** / **Retry**, WebDAV credential repair, SAF permission re-grant,
   storage provider switching (merge or create-only before switching), and vault
   removal warnings.
2. Foreground unlocked background sync (unlock check, debounced save, periodic
   poll while active, exponential backoff).
3. Security & UX hardening: lock-during-unlock/sync/backgrounding tests,
   `FLAG_SECURE` and zero-secret `logcat` audit, TalkBack accessibility and font
   scaling checks, and physical-device budgets (10k-entry search p95 < 150 ms;
   production 64 MiB Argon2id unlock without OOM on 3–4 GB RAM Android hardware;
   measured peak RSS & cold startup recorded in `docs/MOBILE_PARITY.md`).

Android now shows device-save and storage-sync status, the last successful sync,
and actions to retry, repair, or switch the binding. Re-select an existing copy
of the same vault to renew Android document access or merge before switching.
A new document or absent WebDAV resource uses conditional first publication.
The old target remains in place. Removing a registration warns before deleting
pending private edits. While the app is foregrounded and unlocked, the shared
scheduler checks after unlock and after saved edits, polls periodically, and
backs off after failure. Existing entry drafts are checked against their
source revision before saving.

**Exit Gate:** All offline-restart, conflict-merge, security, accessibility, and
physical-device checks pass and are documented in `docs/MOBILE_PARITY.md`.

---

### M5 — Android CI, Signing & GitHub Releases Packaging
**Goal:** Automated Android verification and signed APK releases on GitHub
Releases.

1. **PR CI (`.github/workflows/ci.yml`):**
   - Cross-compile `mykeepass-android` (`aarch64-linux-android`,
     `x86_64-linux-android`, and `armv7-linux-androideabi` if needed) via
     `cargo-ndk` on Linux runners.
   - Run `cargo test` for `mykeepass-app-config` and `mykeepass-app-model`
     (including fake `PlatformDocument` provider tests),
     `tools/check_slint_policy.py`, `cargo audit --deny unsound`, and
     `cargo about`.
2. **Release Pipeline (`.github/workflows/build.yml`):**
   - Build release APK signed with repository keystore secrets, bundling
     `THIRD_PARTY_LICENSES.html` (including the Slint royalty-free notice)
     accessible from Settings -> About.
   - Attach signed APK to GitHub Releases alongside `SHA256SUMS` /
     `SHA256SUMS.asc`.

PR CI builds `arm64-v8a` and `x86_64`, assembles the debug and instrumentation
APKs, and verifies the app APK's signature, alignment, bundled libraries and
notices. The existing workspace CI covers the shared config and model tests
and dependency gates. The Build workflow signs the universal APK with the
repository keystore and adds it to the release checksum manifest. The bundled
notices are available offline from the mobile About page.

**Exit gate pending.** Configure the Android signing secrets, dispatch the
Build workflow, and verify installation on a physical Android device. See the
[Android release instructions](../mobile/android/README.md#build-a-signed-apk-for-github-releases).

---

## 5. Future Work (Post-v1)

- **iOS Shell & Release:** Add `crates/mykeepass-ios` (`staticlib` + Slint
  `backend-winit`, qualifying `renderer-skia` vs `renderer-software`),
  `mobile/ios/` Swift OS adapters (App Group container, shared Keychain Access
  Group, `LAContext`, `UIDocumentPickerViewController` + `NSFileCoordinator`,
  `UIPasteboard` with `.localOnly` + `.expirationDate`), and macOS Xcode CI /
  TestFlight packaging.
- **Mobile v2 Credential Extensions:** Android `AutofillService` +
  `CredentialProviderService` (Jetpack Credential Manager for Passkeys) and iOS
  `ASCredentialProviderViewController` reusing `mykeepass-core` and
  `mykeepass-passkey`.
