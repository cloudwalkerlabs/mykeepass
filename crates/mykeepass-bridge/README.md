# Native bridge (M2)

`mykeepass-bridge` is the thin shell-tier FFI adapter around `mykeepass-service`
defined by [ADR 0008](../../docs/adr/0008-minimal-audited-ffi-bridge.md).

## Surface and ownership

- **C ABI (`include/mykeepass_bridge.h`, `src/c_abi.rs`):** consumed by
  Kotlin/Native `cinterop` on iOS (`staticlib`) and direct native tests.
- **JNI (`src/jni_abi.rs`):** consumed by Desktop JVM and Android (`cdylib`),
  compiled on `not(target_os = "ios")`.
- **Safe core (`src/lib.rs`):** `#![deny(unsafe_code)]` with opaque monotonic
  `u64` handle tables for engines and C-ABI outbound buffers plus atomic live
  resource counters (`live_counts`).

### Byte ownership and zeroization

- `submit` copies caller input synchronously into Rust `Zeroizing<Vec<u8>>`
  without executing domain work on the caller thread. Caller retains its input
  buffer.
- `receive` blocks on a dedicated background I/O thread (never the UI/main
  thread) using `Engine::receive_blocking` (condition variable wakeup, zero
  polling).
  - On C ABI, `mykeepass_engine_receive` stores `Message(Zeroizing<Vec<u8>>)`
    behind an opaque buffer handle; `mykeepass_buffer_free` removes and drops
    it, deterministically zeroizing Rust's buffer (idempotent on duplicate or
    zero handles).
  - On JNI, `nativeReceive` copies `Message` into a JVM `ByteArray` and drops
    the Rust `Message` before returning.
- `ScopedFile` and `Cleanup` host callbacks run only on Rust's blocking vault
  worker / barrier path; `ScopedFile::drop` notifies nonblocking release only.
  If registration fails, host callback state is disposed before returning.
- Managed JVM/Kotlin/Native `ByteArray`/`String` copies do not have
  deterministic wipe guarantees; Kotlin clients clear temporary `ByteArray`
  buffers where feasible and clear presentation state on lock/shutdown.
