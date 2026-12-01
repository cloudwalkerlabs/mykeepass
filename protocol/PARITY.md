# Desktop parity acceptance ledger

All Compose checkboxes are open. Evidence references the current Iced source and
regressions, not a claim of Compose support. M4 must record Linux/macOS/Windows
native smoke results alongside these checks. UI-01–12 refer to
[the blocking-work audit](../docs/UI_BLOCKING_AUDIT.md).

| Compose gate | Existing behavior and required regression | Iced evidence | Target |
| --- | --- | --- | --- |
| [ ] | Create/open password and keyfile vaults; recent files; KDBX 3.1 upgrade; duplicate unlock rejected | `vault_job.rs`, `gui_e2e.rs` create/unlock tests, UI-01/02 | M3 slice / M4 keyfiles and upgrade |
| [ ] | Group create/rename/move/delete; recycle bin and tombstones; entry CRUD/move | `state.rs`, `mutation_job.rs`, core CRUD tests | M4 |
| [ ] | Ranked search, group/filter scoping, passkeys/attachment/recycle filters, virtualized 10,000-row list | `projection_job.rs`, `view/workspace.rs`, UI-10 | M3 search / M4 filters |
| [ ] | Detail view and explicit secret reveal; preserve unknown/custom protected fields | `view/inspector.rs`, KDBX lossless fixture suite | M3 / M4 custom fields |
| [ ] | Edit/autosave/manual save; serialized writes; dirty failed-save retry; newer editor input survives completions | `mutation_job.rs`, `VaultWorker`, UI-03 | M3 / M4 fault flows |
| [ ] | Attach import/export/remove with captured entry; cancellation; atomic exports and zeroized buffers | `file_job.rs`, GUI attachment tests, UI-05 | M4 |
| [ ] | Entry history inspect/restore; lossless XML, CustomData, passkeys, binaries, DeletedObjects | GUI history tests; KDBX fixtures and merge properties | M4 |
| [ ] | Password/passphrase generation; keyfile generation; native scoped files | generator modal, core generator tests, UI-05 | M4 |
| [ ] | Settings theme/idle lock/clipboard timeout; WebDAV auth, CA, test/save/error/retry; recent config writes | `settings_job.rs`, `settings_tests.rs`, UI-08 | M4 |
| [ ] | Background/manual WebDAV sync, offline/retry/status, ETag conflicts, backup, no late commit after lock | sync loopback tests and UI-09 | M4 |
| [ ] | Biometric availability cache, explicit enrollment/revocation, cancelled prompt and admitted-write barriers | `quick_unlock_status.rs`, `quick_unlock_change.rs`, UI-04/06 | M4 |
| [ ] | Single clipboard owner, autonomous timeout, ownership preservation, late copy cleanup and retry | `clipboard_state.rs`, GUI clipboard tests, UI-07 | M4 |
| [ ] | Tray show/hide/lock/quit, window close/minimize, startup and theme thread affinity | `main.rs`, `startup_job.rs`, UI-11/12; Linux window/icon smoke | M4 |
| [ ] | Lock/idle/quit revoke stale work, wait admitted saves and native cleanup, never repopulate secrets | `gui_e2e.rs` races, startup/settings regressions | M3 / M4 native barriers |
| [ ] | Keyboard focus/shortcuts, resize, accessibility, error recovery | `gui_e2e.rs`, native manual review needed | M3 / M4 |
| [ ] | Pairing/browser approval/manifest UI and origin validation | Product Phase 4 pending; separate Native Messaging protocol | After Phase 4 engine, M4 |

No parity requirement to restore deferred hardware-token support (ADR 0005).
M5 mobile provider/extension behavior is an additional gate, not desktop parity.
Source paths above are under `crates/mykeepass-app/src/` unless named otherwise;
GUI regressions are `crates/mykeepass-app/tests/gui_e2e.rs`. Native keychain,
clipboard, real vaults and browser manifests must never enter automated evidence.
