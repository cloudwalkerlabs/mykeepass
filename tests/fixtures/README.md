# KeePassXC Test Fixtures

Real `.kdbx` test vectors written by `keepassxc-cli 2.8.0` for verifying
lossless KDBX 3.1, 4.0, and 4.1 interoperability.

| File | Version | Cipher / KDF | Credentials | Contents |
| --- | --- | --- | --- | --- |
| `keepassxc-v41-full.kdbx` | KDBX 4.1 | AES-256-CBC / Argon2id | Password: `test-master-password` | Nested groups, `CustomIcons` (with KDBX 4.1 `Name`), `CustomData` (`KeePassXC-Browser Settings`, meta/entry custom data), `KPEX_PASSKEY_*` (including protected private key PEM), `<History>`, `<Binaries>` attachments, `<DeletedObjects>` tombstones |
| `keepassxc-v41-keyfile.kdbx` | KDBX 4.0 | ChaCha20 / Argon2id | Password: `keyfile-pass-42` + Keyfile: `keepassxc-v41.keyx` | Password + KeePass XML v2.0 keyfile composite key verification |
| `keepassxc-v31-legacy.kdbx` | KDBX 3.1 | AES-256-CBC / AES-KDF | Password: `legacy-v31-pass` | Legacy KDBX 3.1 database with Salsa20 inner stream, `<History>`, and `<Meta><Binaries>` attachment (verifies 3.1 read and safe upgrade to 4.1) |
