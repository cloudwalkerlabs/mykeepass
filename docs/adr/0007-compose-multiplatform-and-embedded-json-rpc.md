# 0007. Share a Compose Multiplatform UI over an embedded Rust JSON-RPC service

- Status: Superseded by [ADR 0010](0010-slint-desktop-ui.md)
- Date: 2026-12-01
- Supersedes: the long-term UI choice in ADR 0001 and the future SwiftUI/domain-object UniFFI shell plan in ADR 0002; their existing Iced renderer and portable-core constraints remain applicable during migration.

> Historical record: the KMP/Compose implementation, dedicated service/bridge
> and associated tooling are retired. Follow ADR 0010 and the Slint desktop plan.

## Context

Desktop, Android and iOS need a maintainable application UI over the existing
lossless KDBX engine, deterministic merger and WebDAV sync implementation.
Separate Iced, SwiftUI and Android UIs duplicate presentation work. Rewriting
all components in Kotlin would remove the Rust boundary but require rebuilding
and revalidating storage compatibility, merge semantics and secret handling.

A broad object-oriented FFI exposes language-specific ownership, type mappings,
callbacks and binding-generator compatibility to ordinary application work.
A message boundary concentrates that complexity into a small transport adapter.
JSON adds allocations and plaintext copies, but the expected interactive command
volume makes it a reasonable starting point, subject to measurements.

## Decision

Adopt Kotlin Multiplatform with Compose Multiplatform for shared desktop,
Android and iOS application screens. Retain Rust ownership of the authoritative
vault, KDBX codec, cryptography, merge, persistence and sync ordering. Kotlin
owns navigation, forms and presentation state; native adapters own OS integration.
Implement the migration in gated phases in [the historical migration plan](https://github.com/cloudwalkerlabs/mykeepass/blob/631315f34b2bdeb1777fe2a4fdceffddf615fe2c/docs/COMPOSE_MIGRATION.md).
This ADR approves the direction, not a claim that the new clients exist or a
waiver of the gates. Keep the working Iced app until desktop parity is verified.

### Message contract and transport

Use JSON-RPC 2.0 for internal commands, responses and events. The protocol is
independent of transport. Initial mobile and desktop Compose clients embed Rust
in-process: no HTTP listener, localhost port, resident daemon or mobile child
process is required. A future desktop subprocess transport is a separate decision.
The existing KeePassXC-Browser protocol and Native Messaging proxy remain separate.

Expose an opaque engine lifecycle plus message submission and message reception.
Use a bounded outbound queue with asynchronous waiting or bounded draining; do
not require per-domain native callbacks or busy polling. The exact bridge tool
is selected by a desktop/Android/iOS feasibility gate. A minimal UniFFI surface
is allowed if it satisfies that gate; JSON does not eliminate native-library
packaging, ownership rules or platform glue.

Keep dispatch and typed Rust request/result models in a portable service crate;
keep native exports and platform dependencies in a shell-tier bridge crate.
Preserve zero C FFI and zero desktop dependencies in existing Portable Core
crates. Workspace `unsafe_code = "forbid"` remains in force: prove the chosen
binding generator works under the policy, including generated scaffolding, or
return with a specific ADR proposal; do not silently allow unsafe exports.

Provide a typed suspending Kotlin client so screens do not construct JSON or
inspect arbitrary maps. Maintain versioned schemas, generated/validated Kotlin
models and shared success/error fixtures. Negotiate protocol version and
capabilities at startup. Unknown methods, invalid parameters and unsupported
versions fail explicitly. Do not send secrets in error details.

### Application semantics

- Use operation-sized methods such as `vault.unlock`, `entries.search`,
  `entry.update`, `vault.lock` and `sync.start`, rather than database-node RPCs.
  Method names are illustrative until the contract phase freezes them.
- Require opaque session identifiers on vault-scoped requests and events. Use
  expected revisions for mutations where necessary and return committed/persisted
  revision information. Reject stale sessions in Rust as well as Kotlin.
- Retain explicit worker scheduling and serialized writes from ADR 0006. Message
  submission must not execute KDFs, disk I/O or large projections on caller or
  UI threads. Own the Tokio runtime explicitly across engine start/shutdown.
- Distinguish request correlation IDs from idempotency keys. Define cancellation
  and retry per method: cancelling a Kotlin await does not roll back an admitted
  write. Repeated mutations must not silently duplicate an operation.
- Lock revokes pending session work and secret delivery, waits for admitted
  persistence and required cleanup, and invalidates queued stale responses.
  Do not report full lock completion before the established barriers finish.
- Events carry session/revision/sequence information. Bound queues, define
  overflow recovery with resnapshot/reconciliation, and reserve progress for
  lock/shutdown and platform replies. Do not silently drop command responses.
- Platform work uses an asynchronous request/reply channel with capability
  checks, cancellation and bounded lifetimes. Never hold a vault lock while
  awaiting biometrics or a native picker. Native main-thread requirements apply.

### Secrets, binary transfers and mobile lifecycle

Keep master keys, passkey private keys and the complete decrypted database in
Rust. Search/list responses contain metadata; secret reveal/edit/fill is explicit.
Rust-owned plaintext message buffers and temporary parsed values must be redacted
and zeroized where feasible, including failure/cancellation paths. Kotlin strings,
JSON parser copies and OS-supplied buffers cannot be promised deterministic
zeroization; minimize their lifetime and clear UI state on lock. Never log, trace,
persist, or include raw message bodies in crash/analytics reports.

Use JSON for commands and metadata. Define a bounded binary transfer path for
attachments/keyfiles, with ownership, session binding, cancellation and cleanup;
avoid database-sized base64 messages. Native file selections may be scoped handles
or streams, not necessarily filesystem paths, on mobile.

Embed the Rust engine independently in the iOS application and credential-provider
extension; never assume the app is running or shares its in-memory engine. Use
App Group storage and appropriate secure-storage access groups with an explicit
cross-process writer/conflict strategy before enabling writes from both processes.
In-process mutexes alone do not coordinate those writers. Android autofill and
credential-provider entry points must also handle cold starts, process death and
locked vaults. Mobile background sync is lifecycle-constrained and must not depend
on a permanent process or timer. Hardware-token support stays deferred (ADR 0005).

### Release and policy gates

Existing Iced builds keep tiny-skia and existing dependency bans. Compose uses
its own renderer/runtime; its JVM/Skia/native dependency surface, licenses, startup,
package size and window/tray memory require separate review and measured budgets.
The tiny-skia memory figures are not promises for Compose. Retain pure-Rust engine
crypto/TLS and add Kotlin/Gradle/native dependency auditing and license reporting.
No UI cutover or default package change occurs before the plan's parity gates.

## Consequences

Application features can evolve through a typed, language-neutral contract without
expanding the native bridge for each domain type. The Rust compatibility corpus
and concurrency tests remain useful; UI maintenance can be shared across devices.

Costs include JSON copies, schema evolution, queue/cancellation semantics,
platform request/reply plumbing, a second build ecosystem and native artifact
packaging. A transport boundary simplifies FFI but is not a security boundary or
an OS abstraction. Mobile autofill, secure storage and file coordination remain
platform-specific. Deterministic wiping of managed secrets remains limited.

## Alternatives considered

- **All Kotlin:** simpler language/tooling story, but requires revalidating the
  established storage/merge engine and changes the secret-memory model.
- **Broad typed UniFFI object API:** avoids JSON encoding but couples domain API
  evolution to bindings, lifetimes and Kotlin/Native generator support.
- **Separate native UIs:** retains platform-native UI choices but duplicates
  application presentation work.
- **Local HTTP server or mandatory daemon:** adds endpoint security and process
  lifecycle concerns without solving mobile extension independence.

## References

- [JSON-RPC 2.0 specification](https://www.jsonrpc.org/specification)
- [Compose platform support](https://kotlinlang.org/docs/multiplatform/supported-platforms.html)
- [Compose desktop distributions](https://kotlinlang.org/docs/multiplatform/compose-native-distribution.html)
- [Apple app extensions and shared data](https://developer.apple.com/documentation/technologyoverviews/app-extensions)
- [Android credential providers](https://developer.android.com/identity/sign-in/credential-provider)
- [Kotlin/Native memory management](https://kotlinlang.org/docs/native-memory-manager.html)
