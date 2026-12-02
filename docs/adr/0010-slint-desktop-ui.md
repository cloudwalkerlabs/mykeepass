# 0010. Replace Iced with a Slint desktop UI using direct Rust APIs

- Status: Accepted
- Date: 2026-12-02
- Supersedes: the target UI architecture in ADRs 0001 and 0007, and the application bridge direction and unsafe exception in ADR 0008.
- Preserves: ADR 0002's portable-core boundary, ADR 0006's worker/write ordering, and ADR 0009's managed storage semantics.

## Context

The owner selected Slint after reviewing disposable desktop and Android POCs.
Both used one Rust controller and ordinary `VaultService` calls to unlock,
search, rename/save, lock and reopen synthetic KDBX data. This establishes API
feasibility; it does not establish desktop feature parity, production secret
handling, accessibility, performance budgets or mobile readiness. All POC
source, APKs, generated artifacts and temporary exceptions are discarded.

The reason for this choice is direct Rust integration. The previous Compose
route needed Kotlin models, JSON-RPC schemas, JNI/C exports, handle ownership,
library packaging and two build ecosystems for ordinary application work.
Slint compiles declarative views into Rust types with typed properties and
callbacks. A Rust controller can use the existing engine without that domain
bridge. Slint still uses native OS interfaces internally; this is not a claim
of zero native code throughout the desktop dependency graph.

## Decision

Adopt Slint for the Linux, macOS and Windows desktop UI. The initial MVP replaces
the working Iced application at desktop feature parity. Iced remains the default
until the [Slint migration gates](../SLINT_MIGRATION.md) pass; no default binary
or package change occurs in this planning/cleanup PR.

Remove the superseded KMP/Compose tree, its dedicated `mykeepass-bridge` and
`mykeepass-service` crates, internal JSON-RPC schemas/fixtures/tools, Compose
benchmarks/screenshots, Gradle/JVM jobs and their unused dependencies now.
Restore the all-workspace zero-unsafe enforcement without the old bridge
exception. Preserve the vault/storage/security fixes in Portable Core, the
working Iced app, browser protocol/proxy and reusable Iced baseline harnesses.
Historical ADRs remain, marked superseded; Git history retains the retired work.

### Application architecture

- Use a toolkit-independent Rust application model/controller with typed
  commands, results and presentation snapshots. It calls existing core APIs and
  `VaultWorker` directly; no JSON-RPC, native application ABI, opaque handle
  table, localhost server, daemon or foreign-language client is required.
- Keep the authoritative decrypted vault, credentials, merge and persistence in
  Rust. Use one worker/runtime owner and serialized writes. Direct API access
  does not permit KDFs, filesystem/native IPC, codecs, projections or large
  database drops in Slint callbacks. Reserve control progress for lock/shutdown,
  reject stale completions and preserve accepted-save/cleanup barriers.
- Views own navigation/forms and small presentation models. Project list
  metadata on workers, bound updates and virtualize rows. Reveal/edit/fill
  secrets only explicitly; passkey private keys never become UI fields. Clear
  secret input/reveal/edit state and stale models on lock/vault changes. Slint
  strings, text-edit history and native buffers do not promise zeroization;
  minimize and review their lifetimes rather than claiming Rust alone fixes it.
- Retain existing native desktop services, injecting capabilities through the
  established traits. Keep main-thread window/tray setup where required and
  asynchronous waits/IPC on their appropriate workers. Preserve managed private
  copies, offline unlock, validated recovery and unified local/WebDAV merge and
  conditional publication from ADR 0009.
- Keep app ID, `mykeepass` binary name, data locations and supported desktop
  distributions stable at cutover. Browser Native Messaging and its external
  JSON/NaCl protocol remain separate and unchanged by the internal UI choice.

### Dependencies, licensing and generated code

Start with Slint's winit backend and software renderer, default features off,
subject to native qualification on all three desktop OSes. Retain the no-`wgpu`
and no-`lru` guards. No UI toolkit/native dependency may enter Portable Core.
Pin and review the selected Slint version/features in S0; the POC's version is
feasibility evidence, not automatic approval of its whole dependency graph.

The intended distribution route is Slint's royalty-free application license,
with `AboutSlint` in an About dialog accessible from the top-level application
menu. S0 must record the exact version/license text, add narrowly scoped
`cargo-about` license handling and bundled notices, and verify attribution in
packaged apps. Existing project source remains MIT; do not silently select GPL
or broadly permit new license classes. No license allowlist change is made here
because this PR adds no Slint dependency. See the upstream
[license text](https://github.com/slint-ui/slint/blob/master/LICENSES/LicenseRef-Slint-Royalty-free-2.0.md).

The POC found that Slint's generated vtable code has local unsafe allowances
incompatible with `forbid(unsafe_code)`. S0 must confine generated bindings to a
single shell-tier `mykeepass-slint-view` crate with crate-level `deny`, permit
only Slint-generated code to use its local allowances, and add CI enforcement
for that exact boundary in the same PR. No handwritten unsafe blocks or domain
FFI exports are authorized. Handwritten controller/platform code and all
Portable Core crates retain `forbid`. This is a planned implementation exception;
the current workspace, after removing the old bridge, has no exceptions.

### Mobile remains a future option

Do not implement or package Android/iOS apps, SDK/NDK/Xcode integrations,
credential providers or mobile CI in this MVP. Preserve pure-Rust Portable Core,
toolkit-independent controllers, injected OS capabilities and adaptable Slint
views so a later mobile project can reuse them. Mobile lifecycle, secure file
access, autofill/passkey extensions, cross-process coordination and physical
device budgets require their own future scope and qualification; they do not
block desktop cutover and are not promised by the POC.

## Consequences

Application UI work stays in the Rust ecosystem and avoids maintaining a
cross-language domain bridge. The cost is rebuilding presentation and porting
behavioral coverage from the current Iced app, reviewing Slint licensing and
generated unsafe, and qualifying native integration and resources again.
Slint is not assumed to be lighter or faster without paired release evidence.

The roadmap is desktop-first: groundwork, managed-vault vertical slice, editing
parity, storage/native parity, qualification, then cutover/removal of Iced. New
browser/passkey approval UI targets Slint, but unimplemented product features
are not silently added to the replacement MVP. Existing compatibility and
security gates remain binding; a failed gate keeps Iced as the working default.
