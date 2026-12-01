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

Template for new records:

```markdown
# NNNN. Title in the imperative

- Status: Proposed | Accepted | Superseded by NNNN
- Date: YYYY-MM-DD

## Context
## Decision
## Consequences
```
