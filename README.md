# MyKeePass

A cross-platform desktop KeePassXC alternative written in pure Rust (`edition = "2024"`, `#![forbid(unsafe_code)]`) for Linux, macOS, and Windows, with a portable headless core designed for future native mobile apps.

## Highlights (v0.1 Target)

- **Lossless KDBX 4.0 / 4.1 engine** (+ KDBX 3.1 read) built on pure-Rust RustCrypto primitives, preserving KeePassXC custom metadata, history, tombstones, keyfiles, and file attachments.
- **Native WebDAV automatic background sync** with deterministic entry-level merging, ETag `If-Match` concurrency control, rolling pre-merge backups, and a modular `RemoteStorage` trait for future remote backends.
- **Drop-in `keepassxc-browser` integration** via a lightweight Native Messaging proxy (`mykeepass-proxy`) and pure-Rust NaCl `crypto_box` protocol, supporting both logins and **Passkeys / WebAuthn** (`KPEX_PASSKEY_*`).
- **Lightweight native desktop UI** in [`iced`](https://iced.rs) (`tiny-skia` renderer), with system tray, auto-lock, timed clipboard auto-clear, and OS biometric quick-unlock.
- **Mobile-ready architecture**: Portable Core crates have zero C FFI and zero desktop dependencies so native iOS (SwiftUI) and Android (Jetpack Compose) apps can share the core via `UniFFI`.

## Status

The KDBX vault engine, WebDAV sync, and desktop interface are implemented. See the [project handoff](docs/HANDOFF.md) for milestone and verification status.

Desktop YubiKey challenge-response support is deferred. Vaults requiring a
hardware token must be opened with a compatible password manager. The portable
interfaces remain available for future adapters; see [ADR 0005](docs/adr/0005-defer-desktop-hardware-token-support.md).

## Desktop screenshots

| Create a vault | Browse and edit entries |
| --- | --- |
| ![Create Vault form](docs/screenshots/create-vault-tiny-skia.png) | ![Three-pane vault workspace](docs/screenshots/workspace-tiny-skia.png) |
| **Generate a password or passphrase** | **Configure WebDAV sync** |
| ![Password and passphrase generator](docs/screenshots/generator-tiny-skia.png) | ![WebDAV sync and security settings](docs/screenshots/webdav-settings-tiny-skia.png) |

## Documentation

- [`AGENTS.md`](AGENTS.md) — Instructions and isolation rules for AI coding agents
- [`docs/HANDOFF.md`](docs/HANDOFF.md) — Current status, verification checklist, and next milestone
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Detailed system, sync, browser, CI, and packaging architecture
- [`docs/PLAN.md`](docs/PLAN.md) — Phased implementation roadmap
- [`docs/DEPENDENCY_SECURITY.md`](docs/DEPENDENCY_SECURITY.md) — Security, zero-`unsafe`, and license policies
- [`docs/adr/README.md`](docs/adr/README.md) — Architecture Decision Records

## License

MIT — see [`LICENSE`](LICENSE).
