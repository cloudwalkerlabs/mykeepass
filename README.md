# MyKeePass

A cross-platform desktop KeePassXC alternative written in pure Rust (`edition = "2024"`, zero handwritten `unsafe`) for Linux, macOS, and Windows, with a portable headless core designed for future native mobile apps.

## Highlights

- **Lossless KDBX 4.0 / 4.1 engine** (+ KDBX 3.1 read & upgrade) built on pure-Rust RustCrypto primitives, preserving KeePassXC custom metadata, `CustomIcons`, `History`, `DeletedObjects`, keyfiles, and deduplicated file attachments.
- **Managed vaults & automatic background sync** with offline-first private working copies, deterministic entry-level merging, native WebDAV sync (`If-Match` ETags, rolling pre-merge backups, custom CA pinning), local-file sync, and a modular `RemoteStorage` trait.
- **Drop-in `keepassxc-browser` integration & Passkeys** via a lightweight Native Messaging proxy (`mykeepass-proxy`) and pure-Rust NaCl `crypto_box` protocol, supporting logins, WebAuthn **Passkeys** (`KPEX_PASSKEY_*`, ES256 / EdDSA), one-click browser manifest installation with KeePassXC backup/restore, and explicit per-request approval dialogs.
- **Lightweight native desktop UI in [Slint](https://slint.dev)** (`winit` + CPU software renderer, zero `wgpu` / `lru`), with responsive wide/medium/compact layouts, light and dark themes, system tray integration, auto-lock, timed clipboard auto-clear, and OS biometric quick-unlock.
- **Two-tier portable architecture**: Portable Core crates (`mykeepass-kdbx`, `mykeepass-passkey`, `mykeepass-merge`, `mykeepass-sync`, `mykeepass-sync-webdav`, `mykeepass-core`) stay 100% pure Rust with zero C FFI and zero desktop/UI dependencies, keeping future native mobile shells clean.

## Desktop screenshots

| Vault workspace (light) | Vault workspace (dark) |
| --- | --- |
| ![Three-pane vault workspace in light mode](docs/screenshots/workspace-light.png) | ![Three-pane vault workspace in dark mode](docs/screenshots/workspace-dark.png) |
| **WebDAV storage & sync** | **Browser integration (`keepassxc-browser`)** |
| ![WebDAV storage and sync settings](docs/screenshots/webdav-settings.png) | ![Browser integration and Native Messaging manifest settings](docs/screenshots/browser-settings.png) |
| **Password & passphrase generator** | **WebAuthn Passkey approval** |
| ![Password and Diceware passphrase generator](docs/screenshots/generator.png) | ![WebAuthn Passkey sign-in approval dialog](docs/screenshots/passkey-approval.png) |

## Status

The lossless KDBX engine, managed local/WebDAV storage with entry-level sync,
Slint desktop interface (which has replaced the earlier Iced shell), and
`keepassxc-browser` + WebAuthn Passkey integration are implemented.

We are currently preparing for the **`v0.1.0`** release — closing remaining
cross-OS lifecycle/parity items and verifying desktop release packaging
(macOS universal DMG / Homebrew Cask, Windows NSIS, Debian `.deb` / APT, Arch
`PKGBUILD`). See [`docs/HANDOFF.md`](docs/HANDOFF.md) and
[`docs/SLINT_PARITY.md`](docs/SLINT_PARITY.md) for current milestones and gates.

Desktop YubiKey challenge-response support is deferred. Vaults requiring a
hardware token must be opened with a compatible password manager. The portable
interfaces remain available for future adapters; see
[ADR 0005](docs/adr/0005-defer-desktop-hardware-token-support.md).

## Building from source

Requires a recent Rust toolchain (`edition = "2024"`).

```sh
# Build the desktop app and Native Messaging proxy
cargo build --release -p mykeepass-app -p mykeepass-proxy

# Launch the desktop app (pass --data-dir to isolate test data)
cargo run -p mykeepass-app -- --data-dir /tmp/mykeepass-dev

# Run the workspace test suite
cargo test --workspace --all-targets --locked
```

## Documentation

- [`AGENTS.md`](AGENTS.md) — Instructions and isolation rules for AI coding agents
- [`docs/HANDOFF.md`](docs/HANDOFF.md) — Current status, verification checklist, and next milestone
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Detailed system, sync, browser, CI, and packaging architecture
- [`docs/SLINT_MIGRATION.md`](docs/SLINT_MIGRATION.md) — Desktop Slint architecture, policy, and cutover record
- [`docs/SLINT_PARITY.md`](docs/SLINT_PARITY.md) — Remaining desktop parity & lifecycle checklist
- [`docs/PLAN.md`](docs/PLAN.md) — Phased implementation roadmap
- [`docs/DEPENDENCY_SECURITY.md`](docs/DEPENDENCY_SECURITY.md) — Security, zero-`unsafe`, and license policies
- [`docs/adr/README.md`](docs/adr/README.md) — Architecture Decision Records

## License

MIT — see [`LICENSE`](LICENSE).
