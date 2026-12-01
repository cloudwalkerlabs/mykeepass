# Dependency & Security Policy

This document records the security, zero-`unsafe`, license, and dependency
audit rules enforced by CI for `cloudwalkerlabs/mykeepass`.

## 1. Zero `unsafe` in Workspace Crates

Root `Cargo.toml` enforces:

```toml
[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
pedantic = { level = "warn", priority = -1 }
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
dbg_macro = "deny"
```

Every crate authored in this workspace contains **zero `unsafe` code**, with
one narrowly scoped shell-tier exception recorded in
[ADR 0008](adr/0008-minimal-audited-ffi-bridge.md) for the native FFI export
modules of `crates/mykeepass-bridge` (`src/c_abi.rs` and `src/jni_abi.rs`).
All Portable Core crates and all existing Desktop Shell crates remain strictly
`unsafe_code = "forbid"`.

### Dependency transparency
Lower-level desktop/OS dependencies (`tokio`, `interprocess`, `arboard`,
`keyring`, `ksni`/`tray-icon`, `rfd`) internally invoke OS APIs via `unsafe`,
which is unavoidable on desktop platforms. To minimize native/FFI risk:

- **All cryptography is pure Rust** (RustCrypto: `argon2`, `aes`, `chacha20`,
  `twofish`, `salsa20`, `sha2`, `hmac`, `crypto_box`, `p256`, `ed25519-dalek`).
  No OpenSSL or libsodium C FFI.
- **All TLS is pure Rust** (`rustls`, with pure-Rust / ring crypto backend;
  avoid `aws-lc-rs` CMake/NASM build requirements on Windows).
- **Portable Core crates have zero C FFI** so mobile cross-compilation and
  auditing stay clean.
- **No desktop USB dependency is shipped.** YubiKey support is deferred
  ([ADR 0005](adr/0005-defer-desktop-hardware-token-support.md)); the portable
  challenge-response interfaces remain dependency-free.

## 2. Renderer Guardrail (`tiny-skia`, no `wgpu` / `lru`)

`mykeepass-app` builds `iced` with `default-features = false` and `tiny-skia`
enabled (matching `cloudwalkerlabs/ferryapp`):

1. Keeps tray-resident memory around ~35 MB instead of ~270 MB (Vulkan/Mesa/LLVM
   stay resident after closing a `wgpu` window).
2. Prevents pulling in `lru` (`RUSTSEC-2026-0253`), which CI explicitly blocks
   via `cargo tree --workspace --target all --locked`.

## 3. Secret Memory Hygiene

- Wrap master keys, passwords, protected KDBX XML values, passkey private key
  PEMs, WebDAV passwords, and NaCl private keys in `secrecy::SecretBox` /
  `SecretString` (`ZeroizeOnDrop`).
- Attachment read buffers and generated keyfile XML stay in `Zeroizing`
  containers on workers; only completion metadata reaches the UI. Attachment
  ingress also zeroizes buffers on invalid-entry errors and binary-pool
  deduplication.
- Biometric enrollment requests carry passwords in `SecretString`; their
  temporary serialized password payloads and envelopes zeroize on drop.
  Session cancellation is ordered atomically against keychain write admission;
  lock/quit await admitted writes, while cancelled prompts cannot initiate writes.
- Never log secret values via `tracing`; `Secret*` types format as `[REDACTED]`.
- Drop and zeroize the decrypted vault immediately upon lock.
- Clipboard auto-clear must verify that the clipboard still holds our copied
  secret before clearing it, and set OS concealed/transient hints where
  supported. Clipboard IPC and expiry run on a dedicated worker; queued values
  are `SecretString` and UI receipts contain metadata only. Session revocation
  and ordered cleanup prevent late copies after lock/quit. Read/clear failures
  retain ownership for retry. Failed writes retain up to eight possible
  ownership hashes; further copies first resolve that uncertainty rather than
  dropping a possibly owned secret.

## 4. Automated Audit & License Gates

- **`cargo-audit --deny unsound`** runs on every PR in `.github/workflows/ci.yml`.
  Any narrowly scoped temporary ignore **must** be documented in the table
  below with its rationale, mitigation, and removal criteria.
- **`cargo-about`** (`about.toml` + `about.hbs`) runs on every PR and generates
  `THIRD_PARTY_LICENSES.html`, which is bundled into every OS package. Accepted
  licenses match `cloudwalkerlabs/ferryapp` (permissive licenses + `MPL-2.0`).

## 5. Active Audit Exceptions

*None yet.*

## 6. Planned Compose and JSON-RPC Boundary

[ADR 0007](adr/0007-compose-multiplatform-and-embedded-json-rpc.md) retains the
Rust engine and changes the target application shell. No implementation or
security exception is introduced by that decision. Existing Iced tiny-skia and
Cargo dependency guardrails remain active during migration; Compose renderer,
JVM and native dependencies need their own license/vulnerability inventory and
measured resource budgets before release qualification.

Native exports belong to the shell-tier bridge (`crates/mykeepass-bridge`),
never existing Portable Core crates. Under
[ADR 0008](adr/0008-minimal-audited-ffi-bridge.md), `crates/mykeepass-bridge`
uses `#![deny(unsafe_code)]` with per-item `#[allow(unsafe_code)]` restricted
to `src/c_abi.rs` and `src/jni_abi.rs`, mandatory `// SAFETY:` comments,
`catch_unwind` panic boundaries and opaque handle tables; CI enforces this
boundary. Engine crypto/TLS remains RustCrypto/rustls.

Secret-bearing JSON adds plaintext copies. Redact all protocol diagnostics;
zeroize Rust-owned buffers/parsed secrets where feasible, including error paths.
Never claim deterministic erasure for Kotlin strings or parser/OS copies. Keep
keys/full vault state in Rust, return list metadata by default and make secret
reveal/edit/fill explicit. Enforce session invalidation on queued output, bounded
messages/transfers and platform capabilities. JSON-RPC is not an isolation or
authentication boundary. Native platform buffers also need an explicit lifetime
review. See migration M0–M6 for verification gates, including iOS cross-process
writer coordination and mobile credential-provider entry points.

## M1 portable service secret boundary

`mykeepass-service` remains pure Rust with zero native exports/desktop adapters.
Owned JSON buffers, typed strings and result values wipe on drop; output uses
bounded writers without plaintext reallocations. Parser/codec scratch and future
managed client strings retain the ADR 0007 limitations. Correlation IDs are only
trusted after envelope validation, and errors never contain input or OS text.

Imported XML may omit `Protected` on a password or private-key value. KDBX
`EntryValue::Plain` now uses `Zeroizing<String>` and redacts Debug while preserving
its original XML protection flag and canonical merge encoding. V1 search does
not match password/private-key values, details classifies passwords and passkey
attributes as protected, and reveal rejects the passkey namespace. Passkey
private keys stay Rust-owned regardless of the stored XML flag. The shared
private-key denial scenario and real-engine regression tests enforce this.
No unsafe, renderer, TLS, crypto or dependency-policy exception is introduced.
