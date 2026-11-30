# 0003. Build a lossless KDBX 4.0/4.1 codec with modular WebDAV entry-level background sync

- Status: Accepted
- Date: 2026-12-01

## Context

Users rely on seamless multi-device synchronization alongside existing KeePass
clients (KeePassXC, KeePassDX, Strongbox). Existing Rust KDBX libraries such as
`keepass-rs` reconstruct XML on write and can silently drop unrecognized
KeePassXC custom attributes (browser associations, passkeys, plugin metadata).
Meanwhile, file-level cloud syncing frequently produces conflict copies and
requires external sync scripts.

## Decision

1. Implement a lossless pure-Rust KDBX 4.0/4.1 codec (`mykeepass-kdbx`, plus
   KDBX 3.1 read) on RustCrypto + `quick-xml` that preserves unrecognized XML
   fields, `CustomData`, `KPEX_PASSKEY_*`, `History`, `DeletedObjects`, and
   `<Binaries>` file attachments.
2. Implement a pure, deterministic entry-level merge engine (`mykeepass-merge`)
   verified by `proptest`: UUID identity, `LastModificationTime` winner with
   older versions preserved in `Entry.History`, `LocationChanged` moves,
   `DeletedObjects` tombstone dominance, and SHA-256 deduplicated attachment
   merging.
3. Abstract remote transport behind an async `RemoteStorage` trait in
   `mykeepass-sync` with a day-one WebDAV implementation
   (`mykeepass-sync-webdav` on `reqwest` + `rustls`) using `If-Match` ETags and
   `412 Precondition Failed` retry-with-remerge loops.
4. Run automatic background sync only while the vault is unlocked (so
   entry-level merge can decrypt and reconcile), store WebDAV credentials in
   the OS Keychain (`SecretStore`), and retain rolling local pre-merge backups.

## Consequences

- Safe, lossless interoperability with KeePassXC and mobile KeePass clients.
- Future remote storage providers (S3, SFTP, OpenDAL cloud backends) plug into
  `RemoteStorage` without touching the merge or sync scheduler code.
- Higher upfront investment in `mykeepass-kdbx` compared to wrapping
  `keepass-rs`, offset by full control over security hygiene and round-trip
  fidelity.
