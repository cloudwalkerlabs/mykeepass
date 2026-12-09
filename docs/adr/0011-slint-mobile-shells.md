# 0011. Adopt Slint for mobile shells with Android-first delivery and iOS-compatible boundaries

- Status: Accepted
- Date: 2026-12-04
- Preserves: ADR 0002's portable-core boundary, ADR 0006's worker/write ordering, ADR 0009's managed storage semantics, and ADR 0010's direct-Rust Slint integration and generated-view policy.

## Context

Desktop `mykeepass` now ships on Slint (`mykeepass-app`, `mykeepass-app-model`,
`mykeepass-slint-view`) with direct typed Rust calls into Portable Core. Extending
`mykeepass` to mobile requires choosing a UI strategy, scoped document storage
contract, OS-glue boundary, and initial platform delivery scope.

Key constraints for mobile:

1. **Direct Rust reuse without a domain bridge:** As established in ADR 0010,
   maintaining a cross-language JSON-RPC service or domain ABI duplicates models
   and build complexity. Slint lets a mobile shell call `mykeepass-app-model` and
   Portable Core directly in Rust.
2. **Android-first shipping, iOS-compatible design:** The initial mobile release
   targets **Android via GitHub Releases** (signed APK). An iOS build/release
   pipeline (Xcode, Apple Developer signing, TestFlight/App Store) is not hooked
   up yet, but every shared abstraction introduced for mobile must remain
   iOS-compatible so an iOS shell can be added later without refactoring Portable
   Core, `mykeepass-app-model`, or the storage schema.
3. **Scoped mobile file access:** Mobile sandboxes do not permit arbitrary
   filesystem `PathBuf` access to user-selected cloud or external files. Android
   uses Storage Access Framework (SAF) `content://` URIs with persistable
   permissions; iOS uses `UIDocumentPickerViewController` security-scoped
   bookmarks with `NSFileCoordinator`.
4. **Minimal OS glue:** Even with Slint rendering the UI, mobile OS security and
   platform APIs (Android Keystore, `BiometricPrompt`, SAF `ContentResolver`,
   `ClipboardManager` with `EXTRA_IS_SENSITIVE`, `FLAG_SECURE`; and later iOS
   Keychain, `LAContext`, `NSFileCoordinator`, `UIPasteboard`, App Groups) must
   be bridged through narrow native glue.

## Decision

### 1. Slint for the main mobile UI, native glue strictly for OS APIs

Adopt **Slint** for the main mobile application UI, calling
`mykeepass-app-model` and Portable Core directly in Rust. Keep native Kotlin
(Android) — and later Swift (iOS) — strictly limited to thin OS capability
adapters and lifecycle hooks. Do not reintroduce a cross-language domain bridge
or JSON-RPC service.

Add a dedicated generated-only mobile shell view crate (`mykeepass-slint-mobile-view`)
subject to the same strict generated-only `deny(unsafe_code)` policy and
`tools/check_slint_policy.py` enforcement as `mykeepass-slint-view`. Rather than
duplicating pages across platforms, extract shared responsive `.slint` modules
(brand tokens, SVG icons, presentation structs, and core vault/onboarding/editor/generator/settings
pages) imported by **both** `mykeepass-slint-view` (desktop multi-window `Dialog`s +
Browser IPC tab) and `mykeepass-slint-mobile-view` (single-window mobile navigation,
`Window.safe-area-insets`, touch sizing, and platform-picker switches).

### 2. Android-first delivery via GitHub Releases; iOS-compatible boundaries

- **Initial delivery (v1):** Implement, qualify, and ship **Android** (`mykeepass-android`
  `cdylib` + Gradle/Kotlin shell in `mobile/android/`) as a signed APK attached
  to **GitHub Releases** (no Google Play, F-Droid, or iOS App Store/TestFlight
  packaging in v1).
- **iOS compatibility guardrails:** Do not add Xcode projects, iOS CI jobs, or
  iOS release signing yet, **but** design all shared mobile abstractions so iOS
  plugs in cleanly later:
  - Decouple platform-agnostic config/paths into `mykeepass-app-config` (removing
    desktop `dirs` from `mykeepass-app-model`).
  - Use provider-neutral `StorageBinding::PlatformDocument` and an injected
    `DocumentStorageFactory` + `FilePickerPort` rather than Android-specific URI
    types in shared crates.
  - Keep `mykeepass-slint-mobile-view` free of Android-only assumptions (pass
    safe-area insets, keyboard height, and back-navigation events via generic
    properties/callbacks).
  - Keep OS Autofill and Passkey credential provider extensions deferred to
    mobile v2, while preserving clean `mykeepass-core` / `mykeepass-passkey`
    boundaries (and documenting iOS App Group + shared Keychain Access Group
    requirements for when iOS is wired up).

### 3. Narrow, audited OS-glue `unsafe` containment

- **Portable Core** (`mykeepass-kdbx`, `mykeepass-passkey`, `mykeepass-merge`,
  `mykeepass-sync`, `mykeepass-sync-webdav`, `mykeepass-core`),
  `mykeepass-app-config`, and `mykeepass-app-model` retain
  `unsafe_code = "forbid"`, zero C FFI, and zero UI/mobile dependencies.
- `mykeepass-android` requires `#[unsafe(no_mangle)] fn android_main` (for
  `slint`'s `backend-android-activity-06`) and narrow JNI calls to Kotlin OS
  adapters. Confine any required `unsafe` FFI/JNI entry points to an explicitly
  allowlisted, audited OS-glue module inside `mykeepass-android` enforced by
  `tools/check_slint_policy.py`. The Android entry module promotes the borrowed
  Activity reference to an owned JNI global reference while the original
  `AndroidApp` remains live. The adapters use safe JNI calls from workers.
  No handwritten `unsafe` is permitted anywhere else in the workspace.

### 4. Licensing and renderer guardrails

- **M0 renderer qualification result:** Slint `1.16.1`'s
  `backend-android-activity-06` (`i-slint-backend-android-activity`)
  unconditionally uses `i-slint-renderer-skia` (`skia-safe` + `skia-bindings`,
  MIT-licensed) on Android, while desktop (`mykeepass-app`) remains strictly on
  `backend-winit` + `renderer-software`. Retain the workspace-wide no-`wgpu`
  and no-`lru` guardrails.
- Update `about.toml`, `about.hbs`, and `tools/check_slint_policy.py` for any
  reviewed Slint mobile backend crates under `LicenseRef-Slint-Royalty-free-2.0`,
  and expose `AboutSlint` and bundled `THIRD_PARTY_LICENSES.html` from the mobile
  Settings -> About screen.

## Consequences

- Mobile shares the authoritative vault engine, lossless KDBX 4.x codec,
  deterministic merger, WebDAV transport, and `AppController` directly in Rust.
- Android ships first with a lean GitHub Releases pipeline and zero iOS CI/signing
  overhead until iOS is prioritized.
- When iOS is added later, `mykeepass-app-config`, `mykeepass-app-model`,
  `StorageBinding::PlatformDocument`, `FilePickerPort`, and
  `mykeepass-slint-mobile-view` are already in place — requiring only the thin
  `mykeepass-ios` + Swift OS adapter shell and Xcode packaging.
- Native OS Autofill and Passkey extensions remain separate v2 work because both
  Android (`AutofillService` / `CredentialProviderService`) and iOS
  (`ASCredentialProviderViewController`) require platform-native extension UIs
  and dedicated memory/lifecycle qualification.

## Android passkey provider

The Android v2 passkey integration registers a public-key provider with
Credential Manager on Android 14 and newer. The system picker opens a private
Kotlin activity that can start without the Slint activity or an unlocked
session. The provider returns generic picker entries and shows accounts only
after vault unlock. Native requests require a verified Digital Asset Links
statement. Browser requests require a release signing certificate on the
provider's allowlist and an origin that matches the requested RP scope.

The activity runs each request on a worker using the existing Rust KDBX and
WebAuthn implementations. The provider and the main app share an exclusive
managed-vault lease. Registration saves the encrypted private copy before
returning success. The normal foreground sync cycle publishes that edit when
the vault is next opened.
