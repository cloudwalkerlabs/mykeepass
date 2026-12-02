# Architecture decision records

Each record is one decision: its context, the decision, and its
consequences. Accepted records don't change; a later decision supersedes
them instead.

| # | Decision | Status |
| --- | --- | --- |
| [0001](0001-native-ui-in-iced-with-tiny-skia.md) | Build the desktop UI in Rust with iced and the tiny-skia renderer | Accepted |
| [0002](0002-two-tier-mobile-ready-workspace.md) | Separate a zero-C-FFI portable core from desktop adapters for future mobile apps | Accepted |
| [0003](0003-lossless-kdbx4-and-entry-level-webdav-sync.md) | Build a lossless KDBX 4.0/4.1 codec with modular WebDAV entry-level background sync | Accepted |
| [0004](0004-keepassxc-browser-native-messaging-and-passkeys.md) | Hook into keepassxc-browser via Native Messaging, NaCl crypto_box, and KPEX_PASSKEY_* | Accepted |
| [0005](0005-defer-desktop-hardware-token-support.md) | Defer desktop hardware-token support while retaining portable interfaces | Accepted |
| [0006](0006-async-vault-service-and-worker-scheduling.md) | Expose async vault services and serialize blocking persistence on workers | Accepted |
| [0007](0007-compose-multiplatform-and-embedded-json-rpc.md) | Share a Compose Multiplatform UI over an embedded Rust JSON-RPC service | Accepted |
| [0008](0008-minimal-audited-ffi-bridge.md) | Adopt a minimal audited C ABI and JNI bridge with a narrowly scoped unsafe exception | Accepted |
| [0009](0009-private-working-copy-and-unified-storage-sync.md) | Keep a private working copy and synchronize local/WebDAV storage through entry-level merge | Accepted |

ADR 0007 supersedes the long-term UI/mobile shell choices in ADRs 0001 and
0002; the original records remain unchanged as historical decisions.

ADR 0009 supersedes the remote-only storage/sync model in ADR 0003. Its lossless
codec and deterministic merge decisions remain accepted; the original record
remains unchanged as historical context.

Template for new records:

```markdown
# NNNN. Title in the imperative

- Status: Proposed | Accepted | Superseded by NNNN
- Date: YYYY-MM-DD

## Context
## Decision
## Consequences
```
