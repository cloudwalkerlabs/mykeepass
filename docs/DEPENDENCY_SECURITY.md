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

All current workspace crates inherit `unsafe_code = "forbid"`; there are no
active workspace exceptions. The KMP native bridge and its ADR 0008 exception
are retired in [ADR 0010](adr/0010-slint-desktop-ui.md).

The Slint plan anticipates one generated-only shell crate with `deny` so Slint's
local generated allowances can compile. This PR adds no Slint dependency or
exception. S0 must implement the precise generated-source boundary and CI
allowlist together. Handwritten app/controller/native adapter code and every
Portable Core crate keep `forbid`; no handwritten unsafe blocks or application
ABI exports are authorized by the Slint decision.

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

## 6. Slint desktop implementation gates

[ADR 0010](adr/0010-slint-desktop-ui.md) selects Slint with direct Rust APIs.
[Slint S0](SLINT_MIGRATION.md#s0--establish-production-dependencies-and-policy)
must pin/review the actual normal/build/dev dependency graph, generated-code
boundary and native backend features before broad UI implementation. Use winit
and software rendering with default features disabled; `wgpu` and `lru` remain
banned and no UI/native dependency enters Portable Core. Native dependencies
inside a UI toolkit do not waive RustCrypto/rustls or pure-core constraints.

The intended Slint license route is the royalty-free application license with
top-level About-dialog attribution, as specified in ADR 0010. Record exact
version/license text, scoped `cargo-about` handling, bundled notices and packaged
attribution in S0. The current permissive/MPL allowlist stays unchanged until
that dependency is added; do not silently relicense project source or broadly
accept GPL/custom licenses.

Typed Rust commands do not eliminate concurrency/secret-copy risks. Review Slint
text inputs, undo state, reveal/edit fields, stale models, native buffers and
logs/crash paths. Keep keys/full vault state in Rust, project metadata by default,
and never reveal/export passkey private keys. Revoke late secret/native delivery
on lock/vault changes and preserve accepted-write plus clipboard/keychain cleanup
barriers. Do not claim deterministic zeroization of Slint or OS text buffers.

Imported XML may omit `Protected` on a password or private-key value. The retained
KDBX `EntryValue::Plain` uses `Zeroizing<String>` and redacted Debug while
preserving the original XML protection flag and canonical merge encoding. Those
core protections survive retirement of the JSON-RPC service. Slint's future
controller/view tests must cover password/private-key exclusion from lists/search
and passkey private-key denial, including imported fields marked plain.
