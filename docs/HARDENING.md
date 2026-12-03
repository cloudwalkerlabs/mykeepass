# Pre-release security hardening

Scope covers the desktop app, portable vault and sync code, browser bridge, and release pipeline. The plan is based on a source review of `fix/windows-browser-ipc-ci` at `2b41783`. Findings below describe code and coverage observed during planning. Runtime behavior and platform-specific protections still need verification.

Protect decrypted vault contents, passkey private keys, WebDAV credentials, and the integrity and recoverability of saved vaults. Treat browser traffic, imported files, and remote responses as untrusted inputs. Test the local IPC boundary against other OS users and treat same-user clients as callers that still need protocol authorization and approval. A compromised OS or an attacker who can inspect the unlocked process is outside this plan’s protection model.

## P0 · Release blockers, in implementation order

### 1. Revoke sessions on lock, quit, and browser disable

**Browser IPC implemented.** Connections are tracked and revoked during listener shutdown. Each browser session pins a vault, and the worker rejects admissions after revocation. IPC now limits connections, incomplete frames, writes, and outstanding approvals. Unix endpoints live in private directories protected by a per-endpoint lock. Windows uses an owner-only pipe ACL. Local IPC and protocol tests passed in isolation. Native macOS and Windows verification remains open.

**Desktop lifecycle implemented.** Manual and idle lock, browser and tray lock, and quit use the same controller barrier. Exit waits for vault persistence, admitted exports, and clipboard cleanup. On save failure, access stays revoked while the detached vault remains available only to the retry worker. Clipboard cleanup can be retried after the vault is dropped. Linux application tests cover a held write, save retry, and clipboard cleanup failure. Native endpoint and desktop entry-point qualification remain open.

The original IPC listener enforced a 4 MiB frame limit. Accepted connections ran in detached tasks beyond listener shutdown, and Unix socket permission setup logged a warning on failure and continued. The native proxy now exits when either endpoint closes. The browser regression verifies that locking and reopening invalidates the connection’s prior authorization until a fresh key exchange and association check. [IPC listener](../crates/mykeepass-browser/src/ipc.rs) · [Controller](../crates/mykeepass-app-model/src/controller.rs) · [Slint parity](SLINT_PARITY.md)

- Track and cancel accepted connections on disable and quit. Bind each authorized vault operation and approval to its vault session, checking again at the point of secret delivery or mutation admission. Bound concurrent connections and pending approvals, and apply deadlines to incomplete frames while preserving normal extension reconnects.
- Verify restrictive socket parent permissions and a Windows named-pipe access policy that matches the intended user boundary. Fail startup if the endpoint cannot be secured. Verify that stale endpoint cleanup cannot remove an active instance’s endpoint.
- Use one lifecycle barrier for manual and idle lock, window close when configured to quit, app quit, and tray quit. Revoke disclosure promptly, order admitted writes before vault teardown, surface save errors with recovery or retry, and surface clipboard cleanup errors before exit. Check that clearing the clipboard still preserves external content.
- **Gate** — A connected client loses access on disable, after locking and reopening, and on vault switch. Pending approvals cannot authorize a later session. Admission, save, and clipboard races have deterministic tests with injected workers. Test actual endpoint access and quit entry points on Linux, macOS, and Windows.

### 2. Bound work on imported and remote data

**Vault and transport limits implemented.** Encrypted files and GET responses are limited to 128 MiB. PROPFIND is limited to 1 MiB. Decompressed input and legacy attachment expansion share a 256 MiB budget, with limits on XML nesting and event count. The codec serializes KDF execution and limits Argon2 to 256 MiB, 32 iterations, 16 lanes, and 1 GiB of memory passes, and AES-KDF to 20 million rounds. Argon2 scratch memory is zeroized after use. These are fixed compatibility limits for this release. The writer checks output against the reopen limits. Large desktop resource qualification remains open.

The original KDBX codec accepted up to 4 GiB for Argon2 and executed the declared AES-KDF round count. Vault and legacy attachment decompression read into growing buffers, and WebDAV buffered GET and PROPFIND bodies. [KDF](../crates/mykeepass-kdbx/src/crypto.rs) · [Vault codec](../crates/mykeepass-kdbx/src/lib.rs) · [XML codec](../crates/mykeepass-kdbx/src/xml.rs) · [WebDAV client](../crates/mykeepass-sync-webdav/src/client.rs)

- Define explicit limits for file and response bytes, aggregate decompressed output and attachments, XML nesting and sizes, and KDF memory and work. Set values from KeePassXC fixtures, representative large vaults, and the supported desktop resource budget. Give oversized inputs a recoverable error and decide during implementation whether unusually expensive local vaults need an explicit opt-in.
- Enforce limits before allocation or derivation and while reading or decompressing. Apply them consistently to local files, managed recovery, and WebDAV. Bound concurrent expensive jobs. Check write-side compatibility so the app cannot silently save a vault that its own normal reopen path will reject.
- **Gate** — Boundary tests cover KDBX 3.1, 4.0, and 4.1, combined expansion budgets, excessive KDF declarations, and streamed responses without a declared length. Rejected inputs preserve the last usable copy. Existing fixtures and large supported vaults pass lossless round-trip and responsiveness checks.

### 3. Secure WebDAV transport defaults

**Implemented.** Production endpoints require verified HTTPS. The client rejects redirects, URL credentials, queries, and fragments. Plain HTTP remains available for literal loopback addresses with proxies disabled. Existing insecure profiles require connection repair and can still unlock from their private copy. The desktop form accepts a PEM root certificate for self-hosted servers. Client diagnostics omit credentials and endpoint URLs. Nextcloud and Synology qualification requires disposable accounts on those services.

The original client verified certificates by default and also permitted HTTP, an invalid-certificate option, and up to five redirects. Its debug representation included the configured URL. [WebDAV client](../crates/mykeepass-sync-webdav/src/client.rs) · [Provider setup](../crates/mykeepass-app-model/src/provider.rs)

- Require verified HTTPS for credentialed production sync and preserve custom-root support for self-hosted servers. Define an explicit policy for redirects and WebDAV writes that rejects downgrades and cross-origin destinations. Handle existing insecure profiles with a visible configuration error and a way to repair the connection while retaining offline access. Keep loopback HTTP available for isolated tests.
- Reject URL-embedded credentials. Review diagnostics and user-visible errors for authorization headers, passwords, token-bearing URLs and response bodies. Sanitize request errors before they reach logs or UI.
- **Gate** — Ephemeral loopback tests verify custom roots, invalid certificates, downgrade and cross-origin rejection, credential redaction, and conditional writes for both upload strategies. Exercise self-hosted compatibility with disposable accounts and vaults during manual release qualification.

## P1 · Complete before the release candidate

### 4. Verify passkey authorization and secret handling

**Protocol safeguards implemented.** Passkey requests require a verified browser association and matching keys. RP IDs use canonical ASCII hostnames and the Public Suffix List. Approval checks use the canonical origin, and assertions recheck that the selected credential is still present after approval. The bridge rejects reused nonces, weak X25519 peer keys, and mismatched encrypted actions. Approval indicates user presence, so the bridge rejects requests that require separate user verification. Live extension qualification remains open. [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/) · [KeePassXC-Browser protocol client](https://github.com/keepassxreboot/keepassxc-browser/blob/develop/keepassxc-browser/background/keepass.js)

**Desktop secret handling implemented.** Selected passwords stay in a session-bound Rust secret until an explicit reveal or edit. Clipboard copies go directly from Rust to the ownership tracker. Generator output is cleared when the dialog closes, and stale completions are rejected. The native adapters request supported clipboard-history exclusions. Slint and OS-managed text buffers have platform-dependent lifetimes.

- Review origin canonicalization, RP ID and public-suffix rules, user verification flags, request replay handling, and approval binding against WebAuthn requirements and the supported KeePassXC-Browser protocol. The original RP ID suffix branch checked for a dot and a host suffix match. Include valid subdomains, IDNs, loopback, and imported passkeys in the compatibility matrix. [WebAuthn validation](../crates/mykeepass-passkey/src/webauthn.rs) · [Browser protocol](../crates/mykeepass-browser/src/protocol.rs)
- Trace secret ownership through browser responses, Slint edit/reveal fields, clipboard, keychain, and tracing. Minimize plaintext copies and clear UI-held secrets when the relevant dialog or vault session ends. Preserve private-key exclusion from search, previews, clipboard and exports of individual fields, including imported fields marked plain. Document Slint and OS buffer assumptions and the behavior of encrypted vault exports. [Secret handling policy](DEPENDENCY_SECURITY.md#3-secret-memory-hygiene)
- **Gate** — Disposable extension sessions verify registration, assertion and approval denial. Controller and view tests cover stale delivery after lock, and representative diagnostics contain no canary credentials or private keys. Any confirmed authorization or disclosure flaw becomes a P0 item.

### 5. Verify storage recovery and release artifacts

**Recovery and release gates implemented.** Local-file and WebDAV conformance now exercise a failed registry acknowledgement, restart, and preservation of the private copy after a corrupt remote write. CI and release actions are pinned to commit SHAs, and checkout credentials are not persisted. The release job verifies the detached signature with the bundled public key and checks each artifact before upload. Debian 12 and 13 jobs exercise install and uninstall. The reporting address is documented in [SECURITY.md](../SECURITY.md).

**Release qualification still required.** Run native macOS and Windows endpoint and desktop lifecycle checks, a live KeePassXC-Browser passkey session, and the Nextcloud and Synology compatibility checks with disposable accounts. Verify signed CI packages and an upgrade from an available previous installer before publishing.

- Extend the existing shared storage conformance tests to cover interrupted replacement, failed sync acknowledgement, corrupt newer remote state, and restart from the last usable encrypted copy. Preserve pending local changes and document the existing advisory coordination limit for external local-file writers. [Managed storage ADR](adr/0009-private-working-copy-and-unified-storage-sync.md)
- Run the dependency, handwritten-unsafe, renderer, tier and licensing gates. Review new advisory results against policy. Review release action pins, job permissions and signing credential scope. Verify the signing and checksum chain starting from packages produced in CI, and exercise isolated install, upgrade, and uninstall for the supported packages. Add a security disclosure contact through the project’s chosen reporting channel. [CI](../.github/workflows/ci.yml) · [Release workflow](../.github/workflows/build.yml)

## Release decision

Land the three P0 items as separate changes with targeted tests and review. Record the P1 findings, residual risks, and Linux, macOS, and Windows qualification results before tagging. Run the full handoff checklist, including the workspace test suite under an isolated display and D-Bus session. Use fresh app data, synthetic vaults and credentials, test-only Native Messaging manifest directories, and ephemeral loopback services in automated verification. Preserve pure-Rust Portable Core boundaries, the generated-only Slint exception, lossless KDBX 4 handling, and the UI worker model throughout. [Handoff checklist](HANDOFF.md#done-means-checklist)

## Verification on this branch

- Linux passed the 116-test isolated workspace suite, strict Clippy, formatting, dependency boundary checks, and 13 policy tool tests. Native X11 window identity, an app-to-proxy handshake, private Unix endpoint permissions, and proxy exit on browser EOF passed with disposable app data.
- The browser and proxy cross-checked for Windows x64 and macOS arm64. Native qualification on those systems remains open.
- The final RustSec audit passed with 12 maintenance warnings allowed by policy. The yanked `pin-project-lite` version was replaced. License generation passed with the documented Slint license-file warnings. A disposable GPG test verified the checksum signature and rejected an altered artifact.
