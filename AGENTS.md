# Agent instructions

Engineering invariants, isolation rules, and the PR verification checklist for
`mykeepass`.

## Documentation map

| Document | Purpose |
| --- | --- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | System architecture, two-tier mobile-ready boundary, module map, sync/merge, browser protocol, CI & OS packaging |
| [`docs/SLINT_MIGRATION.md`](docs/SLINT_MIGRATION.md) | Desktop Slint architecture, direct Rust integration, parity and cutover record |
| [`docs/SLINT_PARITY.md`](docs/SLINT_PARITY.md) | Desktop parity and platform verification checklist |
| [`docs/HARDENING.md`](docs/HARDENING.md) | Pre-release security hardening record and qualification gates |
| [`docs/PLAN.md`](docs/PLAN.md) | Phased implementation roadmap and acceptance criteria |
| [`docs/MOBILE_PLAN.md`](docs/MOBILE_PLAN.md) | Android-first, iOS-compatible Slint mobile implementation plan (M0–M5) |
| [`docs/DEPENDENCY_SECURITY.md`](docs/DEPENDENCY_SECURITY.md) | Zero-`unsafe` policy, dependency audit rules (`cargo-audit`, `cargo-about`), and renderer/TLS guardrails |
| [`docs/adr/README.md`](docs/adr/README.md) | Architecture Decision Records explaining why foundational choices were made |
| [`docs/BRAND.md`](docs/BRAND.md) | Logo meaning, icon sources and the light/dark colour palette |

Keep these documents up to date when architecture, milestones, or security
exceptions change. Do not create untracked scratch plans in the repo root; put
active engineering docs under `docs/` and record major architectural shifts as
new ADRs under `docs/adr/`. Do not commit PR/verification screenshots to the
repository — attach them directly to the pull request using `gh pr create --attach`
or `gh pr edit --attach` instead (only keep README/brand screenshots under
`docs/screenshots/` when intentionally updating README visuals).

## Non-negotiable engineering invariants

1. **Zero handwritten `unsafe` in workspace crates.** Root `Cargo.toml` enforces
   `unsafe_code = "forbid"` alongside strict Clippy lints (`unwrap_used`,
   `expect_used`, `panic`, `dbg_macro` denied in workspace crates). ADR 0010's
   sole generated-only `mykeepass-slint-view` boundary uses `deny` with exact
   source/manifest checks in `tools/check_slint_policy.py`; its build script
   and all handwritten application code retain `forbid`.
2. **Two-tier mobile-ready boundary.** Portable Core crates
   (`mykeepass-kdbx`, `mykeepass-passkey`, `mykeepass-merge`,
   `mykeepass-sync`, `mykeepass-sync-webdav`, `mykeepass-core`) must stay
   100% pure Rust with **zero C FFI** and **zero desktop dependencies** (no
   `iced`, `slint`, `ksni`, `tray-icon`, `rfd`, `arboard`, `interprocess`, `keyring`,
   or USB crates). Inject OS capabilities through traits in `mykeepass-core`.
3. **Pure-Rust crypto & TLS.** Use RustCrypto crates and `rustls` — do not
   introduce OpenSSL or libsodium C FFI.
4. **Existing Iced uses `tiny-skia` (never `wgpu`).** Keep tray-resident memory
   small and avoid pulling `lru` (`RUSTSEC-2026-0253`). The planned Slint desktop
   shell follows ADR 0010 and `docs/SLINT_MIGRATION.md` with winit/software
   rendering and the same no-`wgpu`/no-`lru` guardrails.
5. **Lossless KDBX 4.0/4.1 round-tripping.** Never silently drop unrecognized
   XML fields, `CustomData` (including `KeePassXC-Browser Settings`),
   `KPEX_PASSKEY_*` attributes, `History`, `DeletedObjects`, or `<Binaries>`.
6. **Secret memory hygiene.** Wrap passwords, master keys, protected XML
   values, passkey private keys, and NaCl secret keys in `secrecy` / `zeroize`
   types so they redact in logs and zeroize on drop.
7. **UI and executor responsiveness.** Never perform filesystem I/O, keychain
   or clipboard IPC, biometric waits, KDFs, vault codecs, or database-sized
   computation in Iced `view`/`update` or Slint UI callbacks. `async` and
   `try_lock` do not make synchronous work nonblocking. Use explicit workers, serialize
   writes, and reject stale completions after lock or vault changes. Keep
   thread-affine native window/tray setup on its required thread. Follow
   [`docs/UI_BLOCKING_AUDIT.md`](docs/UI_BLOCKING_AUDIT.md) for existing debt.
   Use bordered surfaces without blurred shadows under tiny-skia.

## Isolate every run

Multiple agents may work here concurrently in separate git worktrees, and the
owner may run real password managers (including KeePassXC or `mykeepass`) on
the same machine. Anything you run must never touch real user state or
collide with another session:

- **Vault & config data.** Always pass a fresh `mktemp -d` directory (e.g.,
  `--data-dir "$dir/data"`) when launching the app or tests. Never read or
  modify the owner's default config dir, real `.kdbx` files, or OS Keychain
  entries. Keep socket parent paths short (under `/tmp`) to stay below the
  107-byte Unix domain socket path limit. Clean up temp dirs when done.
- **Browser Native Messaging manifests.** Never overwrite the owner's real
  browser native messaging manifests (`~/.mozilla/native-messaging-hosts/`,
  `~/.config/google-chrome/NativeMessagingHosts/`, etc.) in tests or ad-hoc
  runs. Point manifest installer tests at a temporary directory.
- **WebDAV & network tests.** Always bind mock/test WebDAV servers to
  `127.0.0.1:0` (ephemeral loopback port). Never connect to real WebDAV
  endpoints during automated tests.
- **Display, D-Bus, and clipboard.** Run GUI and clipboard tests under a
  private session with Wayland unset so tests never touch the owner's tray,
  notifications, or real clipboard:

  ```sh
  env -u WAYLAND_DISPLAY \
    dbus-run-session -- xvfb-run --auto-servernum \
    cargo test --workspace --all-targets --locked
  ```

- **Processes.** Track the exact PIDs you spawn and terminate only those —
  never run `pkill -f <pattern>`.

## "Done means" checklist

Every PR must pass the applicable checks below before merge:

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --all-targets --locked` (run GUI/clipboard tests
      under `env -u WAYLAND_DISPLAY dbus-run-session -- xvfb-run --auto-servernum`)
- [ ] `python3 tools/check_slint_policy.py` and `python3 -m unittest discover -s tools -p 'test_*.py'`
- [ ] `cargo audit --deny unsound`
- [ ] Dependency boundary checks pass:
  - `lru`, `wgpu`, and `iced` are not in the workspace dependency tree
  - desktop/UI crates are not in Portable Core crates, `mykeepass-app-model`, or
    `mykeepass-proxy`
- [ ] `cargo about generate --locked --fail about.hbs -o THIRD_PARTY_LICENSES.html`
- [ ] Relevant docs (`docs/ARCHITECTURE.md`, ADRs, etc.) updated

## Worktrees

Each git worktree maintains its own `target/` directory, so the first build in
a new worktree will compile dependencies from scratch.
