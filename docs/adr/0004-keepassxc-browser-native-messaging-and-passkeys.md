# 0004. Hook into keepassxc-browser via Native Messaging, NaCl crypto_box, and KPEX_PASSKEY_*

- Status: Accepted
- Date: 2026-12-01

## Context

Building and maintaining custom browser extensions across Chrome, Firefox,
Edge, and Brave — including DOM form detection, iframe handling, WebAuthn
interception, and extension store review pipelines — is a large separate
product. The open-source `keepassxc-browser` extension already solves this
across all major browsers using a documented Native Messaging + NaCl
`crypto_box` protocol and portable `KPEX_PASSKEY_*` database attributes.

## Decision

1. Ship a minimal standalone Native Messaging binary (`mykeepass-proxy`) that
   bridges 4-byte length-prefixed JSON on `stdin`/`stdout` to `mykeepass-app`
   over user-private local IPC (`interprocess`: `0600` Unix domain socket on
   Linux/macOS; user-scoped Named Pipe on Windows).
2. Implement the `keepassxc-browser` protocol in `mykeepass-browser` using
   pure-Rust `crypto_box` (Curve25519 + XSalsa20 + Poly1305), persisting
   browser associations in root group `CustomData` (`KeePassXC-Browser
   Settings`) and providing a built-in Settings manifest manager with KeePassXC
   coexistence backup/restore.
3. Implement WebAuthn passkeys (`passkeys-register` / `passkeys-get`) in the
   portable `mykeepass-passkey` crate using pure-Rust ES256/EdDSA + CBOR/COSE
   and the standard `KPEX_PASSKEY_*` custom attributes.

## Consequences

- Users get battle-tested autofill and passkeys across Chrome, Firefox, Brave,
  Edge, and Vivaldi from v0.1 without maintaining browser extensions.
- Browser pairings and passkeys stored inside `.kdbx` sync automatically over
  WebDAV and interoperate with KeePassXC, KeePassDX, Strongbox, and KeePassium.
- `mykeepass-proxy` stays small and fast (CI enforces no `iced` dependency).
- Native mobile apps can reuse `mykeepass-passkey` directly for iOS and Android
  passkey providers.
- For desktop browser passkeys, the unlocked vault provides user verification
  when WebAuthn requests it. Registration and assertion still require the
  browser approval dialog and do not invoke OS biometrics.
