# 0008. Adopt a minimal audited C ABI and JNI bridge with a narrowly scoped unsafe exception

- Status: Superseded by [ADR 0010](0010-slint-desktop-ui.md)
- Date: 2026-12-01

> Historical record: the KMP/Compose implementation, dedicated service/bridge
> and associated tooling are retired. Follow ADR 0010 and the Slint desktop plan.

## Context

[ADR 0007](0007-compose-multiplatform-and-embedded-json-rpc.md) embeds
`mykeepass-service` in-process across Desktop JVM, Android and iOS without HTTP
listeners, localhost sockets or mobile child processes. Compose migration
phase M2 requires proving a minimal native transport across all three targets
while respecting workspace `unsafe_code = "forbid"`, or returning with a
narrowly scoped ADR if no candidate can satisfy the lint.

Empirical verification on Rust 1.100.0 (`edition = "2024"`) confirms that
exporting any unmangled native symbol fails under `unsafe_code = "forbid"`:

```text
error: usage of the unsafe `no_mangle` attribute
  = note: requested on the command line with `-F unsafe-code`
```

This compiler rule applies to every in-process Rust FFI candidate:

1. **UniFFI (with Gobley KMP bindings):** `uniffi::setup_scaffolding!()` and
   `#[uniffi::export]` expand to `#[unsafe(no_mangle)]` / `#[no_mangle]`
   exports and `unsafe` scaffolding blocks (`FfiConverter`, `RustBuffer`,
   foreign callback bridges) inside the bridge crate.
2. **Minimal C ABI (`cinterop` for iOS) + JNI (JVM and Android):** requires
   `#[unsafe(no_mangle)] extern "C"` / `extern "system"` entry points and
   raw-pointer / callback boundary conversions.
3. **Diplomat:** emits `#[no_mangle]` C exports and `unsafe` conversions inside
   the bridge crate.
4. **Out-of-process IPC (stdin/stdout or Unix socket):** cannot run in-process
   on iOS, where child process spawning is prohibited, and contradicts ADR
   0007's embedded mobile design.

Because no in-process native export can compile under `unsafe_code = "forbid"`,
M2 requires a narrowly scoped policy decision and an explicit transport choice.

## Decision

### 1. Narrowly scoped `unsafe` exception for `crates/mykeepass-bridge`

Retain `unsafe_code = "forbid"` in root `Cargo.toml` for every Portable Core
crate (`mykeepass-kdbx`, `mykeepass-passkey`, `mykeepass-merge`,
`mykeepass-sync`, `mykeepass-sync-webdav`, `mykeepass-core`,
`mykeepass-service`) and every existing Desktop Shell crate
(`mykeepass-platform-desktop`, `mykeepass-browser`, `mykeepass-proxy`,
`mykeepass-app`).

Grant a narrowly scoped exception **only** to the new shell-tier crate
`crates/mykeepass-bridge`:

- `crates/mykeepass-bridge` sets `#![deny(unsafe_code)]` at the crate root and
  permits `#[allow(unsafe_code)]` **only** on items inside its dedicated thin
  ABI export modules (`src/c_abi.rs` and `src/jni_abi.rs`). All handle-table,
  service-wiring and adapter logic outside those two files remains 100% safe
  Rust.
- Every `unsafe` block and `#[unsafe(no_mangle)]` item carries a `// SAFETY:`
  comment stating its ABI invariants.
- Every extern entry point catches panics with `std::panic::catch_unwind` and
  converts them into sanitized error codes so Rust panics never unwind across
  FFI.
- Engine instances and C-ABI outbound message buffers are addressed by
  monotonic opaque `u64` handles backed by `Arc` / `Mutex` tables rather than
  exposing raw heap pointers for caller deallocation. Duplicate frees or calls
  after destroy return sanitized errors or no-ops instead of causing
  use-after-free or double-free.
- CI enforces that:
  - No workspace crate other than `mykeepass-bridge` opts out of
    `unsafe_code = "forbid"`.
  - No `unsafe` appears in `mykeepass-bridge` outside `src/c_abi.rs` and
    `src/jni_abi.rs`.
  - No Portable Core crate depends on `mykeepass-bridge` or `jni`.

### 2. Minimal audited C ABI + JNI transport over UniFFI + Gobley

Adopt a minimal audited C ABI (`crates/mykeepass-bridge/include/mykeepass_bridge.h`)
for Kotlin/Native `cinterop` on iOS (and direct C/Rust verification) paired
with direct JNI exports (`jni` crate, MIT/Apache-2.0) for Desktop JVM and
Android, rather than UniFFI + Gobley:

- **Fixed ~10-function transport surface:** Engine lifecycle (`create`,
  `destroy`), synchronous `submit`, blocking `receive`, owned C buffer release
  (`buffer_free`), trusted host `ScopedFile` registration (`register_file`),
  binary upload/download (`write_binary`, `read_binary`), and handle-leak
  diagnostics (`live_counts`). Application methods evolve solely in the
  versioned JSON-RPC contract without expanding the FFI surface.
- **Deterministic Rust-side secret zeroization:** On C ABI, `mykeepass_buffer_free`
  drops `mykeepass_service::Message` (`Zeroizing<Vec<u8>>`), wiping Rust's
  outbound plaintext buffer deterministically. On JNI, Rust copies the message
  into the returned JVM `jbyteArray` and immediately drops `Message` before
  returning. By contrast, UniFFI converts `Vec<u8>` via `RustBuffer` whose
  `rustbuffer_free` drops a plain non-zeroizing `Vec<u8>`.
- **Smaller supply chain and build stability:** Avoids JNA
  (`net.java.dev.jna` + `libjnidispatch`), UniFFI's proc-macro/bindgen stack
  and third-party Gradle FFI plugins (Gobley) that lag behind Gradle 9, AGP
  and Kotlin Multiplatform releases. Uses first-party Kotlin/Native `cinterop`
  on iOS and standard JVM/Android JNI.
- **Auditable boundary:** Roughly 200 lines of hand-reviewed FFI glue replace
  thousands of lines of opaque generated `unsafe` scaffolding.

### 3. Buffer ownership, threading and secret-copy limits

- **`submit`:** Synchronously copies bounded input bytes into Rust's
  `Zeroizing<Vec<u8>>` and returns `Accepted`, `Backpressure`, `InvalidSize`,
  or `Stopped`. Caller retains ownership of its input buffer. No KDF, disk or
  vault work runs on the caller thread.
- **`receive`:** Runs on a dedicated background I/O thread (never the UI/main
  thread) and blocks until a message is ready or the engine stops/destroys.
  On C ABI, callers copy/decode the returned slice and release the handle
  exactly once via `mykeepass_buffer_free`; duplicate releases are harmless
  no-ops. On JNI, Rust zeroizes its `Message` immediately after allocating the
  JVM `ByteArray`.
- **Host callbacks (`ScopedFile`, `Cleanup`):** Rust calls `ScopedFile::read`
  and `ScopedFile::write_atomic` only on its serialized blocking vault worker,
  and `Cleanup::finish` outside the vault mutex. `ScopedFile::drop` invokes
  only a nonblocking release notification; asynchronous release completion is
  awaited by `Cleanup::finish`. Native file pickers run on the platform main
  thread in response to `platform.request` events without holding engine locks.
- **Managed memory limitations:** JVM `ByteArray`/`String` and Kotlin/Native
  `ByteArray`/`String` copies cannot promise deterministic erasure under GC or
  runtime copying. Kotlin clears temporary `ByteArray` buffers where feasible
  and discards presentation state on lock, reconciliation and shutdown, per
  ADR 0007.

## Consequences

- M2 can build and verify real embedded Rust execution across Desktop JVM,
  Android and iOS while keeping Portable Core and existing desktop crates
  strictly `unsafe_code = "forbid"`.
- `crates/mykeepass-bridge/include/mykeepass_bridge.h` must remain aligned with
  `src/c_abi.rs` (checked by iOS `cinterop` and Rust tests).
- Kotlin Multiplatform maintains two small `actual` transport implementations
  (JNI shared by Desktop JVM + Android; `cinterop` for iOS) behind one shared
  `commonMain` transport interface and typed client.
- Any future need to expand `unsafe` beyond `crates/mykeepass-bridge`'s thin
  ABI export modules requires a new ADR.
