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

All workspace crates except `mykeepass-slint-view` inherit
`unsafe_code = "forbid"`. The KMP native bridge and its ADR 0008 exception
are retired in [ADR 0010](adr/0010-slint-desktop-ui.md).

`mykeepass-slint-view` alone uses `deny` so Slint/vtable's generated macro
expansions can apply local unsafe allowances. Its handwritten `src/lib.rs` is
an exact, CI-checked wrapper around `slint::include_modules!()`; the compiler
writes bindings under Cargo's `OUT_DIR`. Its `build.rs` retains `forbid`.
No handwritten unsafe or application ABI exports are permitted. The generated
module also allows `clippy::unwrap_used`, `expect_used` and `panic`: Slint 1.16.1
emits these calls in generated ownership/property bindings. The allowances
apply only inside the fixed module, never to its build script or controllers.
`tools/check_slint_policy.py` rejects additional Rust files, symlinks, changed
wrappers/build script, expanded manifest targets/dependencies, altered feature
pins and lint exceptions elsewhere. Negative policy tests exercise these gates.
All handwritten app/controller/native adapter code and Portable Core keep
workspace `forbid` and strict Clippy.

### Dependency transparency
Lower-level desktop/OS dependencies (`tokio`, `interprocess`, `arboard`,
`keyring`, `ksni`/`tray-icon`, `rfd`) internally invoke OS APIs via `unsafe`,
which is unavoidable on desktop platforms. To minimize native/FFI risk:

- **All cryptography is pure Rust** (RustCrypto: `argon2`, `aes`, `chacha20`,
  `twofish`, `salsa20`, `sha2`, `hmac`, `crypto_box`, `p256`, `p384`, `p521`,
  `rsa`, `ed25519-dalek`).
  No OpenSSL or libsodium C FFI.
- **All TLS is pure Rust** (`rustls`, with pure-Rust / ring crypto backend;
  avoid `aws-lc-rs` CMake/NASM build requirements on Windows).
- **Portable Core crates have zero C FFI** so mobile cross-compilation and
  auditing stay clean.
- **Session notifications** use `rightkit-power` in the macOS/Windows desktop
  adapter and `zbus` with logind on Linux. Neither enters the portable core.
- **No desktop USB dependency is shipped.** YubiKey support is deferred
  ([ADR 0005](adr/0005-defer-desktop-hardware-token-support.md)); the portable
  challenge-response interfaces remain dependency-free.

### Native session notification review (PR #71)

Reviewed the registry sources for `rightkit-power` 0.1.0 (`lib.rs`, `macos.rs`,
`windows.rs`) and checked both RightKit archive SHA-256 hashes against
`Cargo.lock`. Neither crate has a build script. Keep the workspace pin and
repeat this review when either locked version changes.

- `Power::spawn` queues events under a mutex and wakes the desktop adapter.
  The callback captures only a Tokio notifier. The crate logs event and
  power state metadata. The notification path uses no network, filesystem,
  child process, or keyring operations.
- On macOS, retained observer tokens cover workspace sleep/wake and distributed
  screen lock/unlock notifications. Drop removes the observers. The adapter
  assumes an unlocked session at startup. These notifications do not establish
  identity or provide a reliable initial state.
- On Windows, a window thread handles current-session WTS messages. Power
  callbacks use a raw pointer backed by an `Arc`. Teardown relies on native
  callback unregistration and joining the window thread. Suspend and end-session
  acknowledgement waits are bounded. The adapter enables caching only after an
  unlock event and ignores resume alone.
- Registration failures can be logged without surfacing to the caller. In
  particular, Windows lock monitoring can work while suspend monitoring fails.
  A missed event can leave a cache usable until the next revocation. Verify
  actual lock, suspend, and resume behavior on each desktop before release.
- The transitive `rightkit-child-process` 0.5.17 review covered its manifest,
  exports and the power assertion interface. Only the unused `keep_awake`
  method calls that interface. This was not a full audit of process management.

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
- Revoke vault access immediately on lock. The worker drops decrypted state after admitted vault writes finish. If persistence fails, the detached worker keeps the dirty vault solely for retry and blocks opening another vault until recovery completes. The UI clears secrets and reports the failure.
- Clipboard auto-clear must verify that the clipboard still holds our copied
  secret before clearing it, and set OS concealed/transient hints where
  supported. Clipboard IPC and expiry run on a dedicated worker; queued values
  are `SecretString` and UI receipts contain metadata only. Session revocation
  and ordered cleanup prevent late copies after lock/quit. Read/clear failures
  retain ownership for retry. Failed writes retain up to eight possible
  ownership hashes; further copies first resolve that uncertainty rather than
  dropping a possibly owned secret.
- Selected passwords stay in a session-bound Rust secret until reveal or edit. Clipboard operations use that secret directly. Individual field projections exclude passkey private keys, including imported unprotected attributes. Encrypted KDBX files preserve these attributes for lossless reopening.

The [hardening plan](HARDENING.md) records vault resource limits, verified WebDAV
transport requirements and the remaining native release qualification.

## 4. Automated Audit & License Gates

- **`cargo-audit --deny unsound`** runs on every PR in `.github/workflows/ci.yml`.
  Any narrowly scoped temporary ignore **must** be documented in the table
  below with its rationale, mitigation, and removal criteria.
- **`cargo-about`** (`about.toml` + `about.hbs`) runs on every PR and generates
  `THIRD_PARTY_LICENSES.html`, which is bundled into every OS package. Accepted
  global licenses match `cloudwalkerlabs/ferryapp` (permissive + `MPL-2.0`).
  Only the explicitly named Slint packages may use the royalty-free 2.0
  application license; see below.

## 5. Active Audit Exceptions

*None yet.*

## 6. Slint desktop implementation gates

[ADR 0010](adr/0010-slint-desktop-ui.md) selects Slint with direct Rust APIs.
S0 pins Slint/compiler/build to **1.16.1**, defaults off, with `std`,
`compat-1-2`, `backend-winit`, `renderer-software`, `accessibility`. The launcher
explicitly selects winit/software. The full normal/build/dev all-target graph
passes the existing `wgpu`/`lru` bans. Slint 1.19.1 was rejected because its
Apple-non-macOS backend enables Skia/WGPU defaults in that graph. Do not change
the gate to hide that edge. See [SLINT_PROGRESS](SLINT_PROGRESS.md).
Actual Linux/macOS/Windows graphs also need review; desktop-native dependencies
(fontconfig, DBus, X11/Wayland, platform Objective-C/Windows APIs) stay in the
shell tier. The all-target union additionally includes upstream iOS Skia; it
is not selected on supported desktops. No mobile toolchain/target is added.
Native dependencies do not waive RustCrypto/rustls or pure-core constraints.

Only the nine explicitly named Slint runtime/macro packages in `about.toml`
may use `LicenseRef-Slint-Royalty-free-2.0`. Clarifications pin the upstream
text SHA-256 to `5167f5056e850419106ab6265efbdca7cba4d99c849d1445ca0bbf6a1e2315fe`.
The unchanged text is in [docs/licenses](licenses/LicenseRef-Slint-Royalty-free-2.0.md).
The view exposes `AboutSlint` through Help → About MyKeePass. Installed
attribution remains a release qualification requirement.

`cargo-about 0.9.2 --fail` accepts the custom license but omits custom LicenseRef
text from automatic output and emits warnings. `about.hbs` therefore includes
the complete verified text and covered package list explicitly. The policy
checker verifies that appendix matches the reviewed text and custom acceptance
cannot escape those packages. Existing packaging already bundles the generated
HTML. The global permissive/MPL list and MIT project source remain unchanged;
GPL and other custom license classes are not broadly accepted.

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
