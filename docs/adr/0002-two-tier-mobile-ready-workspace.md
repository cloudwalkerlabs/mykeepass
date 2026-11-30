# 0002. Separate a zero-C-FFI portable core from desktop adapters for future mobile apps

- Status: Accepted
- Date: 2026-12-01

## Context

Although v0.1 targets Linux, macOS, and Windows desktops, the project plans to
support native iOS (SwiftUI + AutoFill/Passkey Credential Provider) and Android
(Jetpack Compose + AutofillService + Credential Manager) apps later. Mixing
desktop UI, IPC, USB, or keychain dependencies into vault, crypto, passkey, or
sync crates would make mobile reuse expensive and fragile.

## Decision

Organize the Cargo workspace into two strict tiers:

1. **Portable Headless Core Tier:** `mykeepass-kdbx`, `mykeepass-passkey`,
   `mykeepass-merge`, `mykeepass-sync`, `mykeepass-sync-webdav`, and
   `mykeepass-core`. These crates must remain 100% pure Rust with zero C FFI
   (RustCrypto + `rustls`) and zero desktop dependencies. Platform capabilities
   (`SecretStore`, `BiometricGate`, `ChallengeResponseProvider`, `BackupStore`)
   are injected through traits defined in `mykeepass-core`.
2. **Platform Shell Tier:** Desktop crates (`mykeepass-platform-desktop`,
   `mykeepass-browser`, `mykeepass-proxy`, `mykeepass-app`) today, and a thin
   `mykeepass-ffi` (`UniFFI`) crate for Swift/Kotlin mobile apps later.

## Consequences

- CI verifies via `cargo tree` that desktop crates (`iced`, `ksni`,
  `tray-icon`, `rfd`, `arboard`, `interprocess`, USB crates) never enter any
  Portable Core crate.
- Adding native iOS and Android shells later reuses the KDBX codec, passkey
  engine, entry-level merger, and WebDAV sync orchestrator verbatim without
  C cross-compilation headaches.
- Platform-specific code (such as `LAContext` Touch ID on macOS or YubiKey USB
  vs mobile NFC) stays cleanly isolated behind traits.
