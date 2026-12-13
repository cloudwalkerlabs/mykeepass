# Desktop parity tracking

This table maps the accepted migration checklist to the current Iced oracle.
It records implementation coverage, **not acceptance** of a partial replacement.
All names below are tests in `crates/mykeepass-app/tests/gui_e2e.rs` unless a
different file is named. Keep the Iced regressions until the mapped Slint
controller **and rendered/input** scenarios pass, including injected faults.

| Area | Iced/shared oracle | Slint replacement status |
| --- | --- | --- |
| Startup/registry | `startup_tests::{held_startup_load_keeps_ui_responsive_and_blocks_premature_writes, malformed_startup_config_is_preserved_and_retry_keeps_explicit_vault_path}`; `managed_vault_offline_restart_recovery_and_removal_warning` | S0 startup projection tests cover disposable fresh state, malformed config, returning registration with missing private copy/provider. Rendered test covers loading/error/registry and bounded paging, with real pointer clicks and disabled pager endpoints. Onboarding/removal remain S1/S3. |
| Access/lock | `create_and_reopen_vault_after_idle_lock`, `unlock_worker_keeps_ui_responsive_and_rejects_duplicates`, `lock_discards_late_unlock_completion`, `unlock_worker_failure_allows_retry` | **S1 implemented** in `mykeepass-app-model` (`tests/controller_s1.rs`) + `mykeepass-slint-app` (`tests/view.rs`): local & loopback-WebDAV create/open/reopen, production KDF defaults, KeePassXC KDBX 3.1 fixture, wrong-key/missing-copy errors, duplicate-submission rejection, lock-during-unlock late-delivery revocation, secret clearing on lock. |
| Groups/search/detail | `ranks_search_results`, `filters_and_inspects_passkeys_from_keepassxc`, `search_projection_coalesces_input_and_rejects_results_after_lock`, `long_custom_urls_wrap_within_the_inspector_at_supported_widths`; `projection_job` synthetic 10k cache tests | **S1 implemented**: revision-cached `ProjectionCache`, 3-pane Slint workspace, virtualized bounded 200-row list, ranked search & quick filters (All/Passkeys/Attachments/Recycle Bin), 10,000-entry search test, long URL `char-wrap`, passkey private-key exclusion (even when marked plain), light/dark/920×620 rendered screenshots. |
| CRUD/drafts/autosave | `manage_groups_entries_history_and_attachments`, `mutation_worker_preserves_newer_editor_input_and_lock_waits_for_admitted_save`, `lock_cancels_unpolled_mutations_and_discards_old_session_receipts`, `failed_autosave_keeps_changes_and_manual_save_can_retry`, `mutation_after_saved_revision_schedules_another_autosave` | **S2 implemented** in `mykeepass-app-model` (`editing.rs`, `controller_s2.rs`) + Slint UI: group create/rename/delete, entry create/edit/move/delete/recycle, tags, per-field Reveal/Hide, Edit and confirmed Delete in desktop entry details (covered by `tests/custom_fields.rs`), lossless passkey/history/binary preservation, serialized `VaultWorker` autosave, epoch-guarded completions. |
| Generators/keyfiles/upgrade | `generates_password_and_applies_passphrase`, `upgrades_legacy_vault_and_reopens_it`, `keyfile_generation_keeps_ui_responsive_and_does_not_replace_newer_form_input`, `stale_keyfile_picker_and_unpolled_generation_do_not_write_after_lock` | **S2 implemented**: worker-offloaded password & Diceware passphrase generator modal (`slint-s2-generator.png`), atomic zeroized v2 XML keyfile generation & unlock test, KDBX 3.1 → 4.1 upgrade banner & reopen test (`slint-s2-legacy-upgrade.png`). |
| Attachments/history | `manage_groups_entries_history_and_attachments`, `attachment_import_captures_picker_entry_and_keeps_executor_responsive`, `attachment_read_and_picker_from_an_old_session_cannot_mutate_reopened_vault`, `attachment_commit_finishes_its_save_before_lock_drops_the_vault`, `attachment_export_captures_entry_and_quit_waits_for_started_atomic_write`, `attachment_and_keyfile_failures_allow_retry_without_losing_dirty_changes` | **S2 implemented**: zeroized worker attachment import/export/remove round-trip with session-epoch cancellation, history snapshot inspection & restore (`slint-s2-history-attachments.png`). |
| Managed storage | `managed_create_collision_and_change_storage_merges_before_switching`, `managed_webdav_create_open_auth_failure_and_offline_return`, `managed_lock_cancels_unreachable_storage_change_without_waiting_for_network`, `managed_vault_offline_restart_recovery_and_removal_warning`; `mykeepass-sync` shared local/WebDAV conformance | **S3 implemented** (`controller_s3.rs` + Slint Storage & Sync tab): `SyncNow` unified local/WebDAV reconcile, `ChangeStorageBinding` reconcile-before-switch, `RemoveRegisteredVault` unsynced warning preserving external user storage (`slint-s3-settings-storage.png`). |
| Clipboard | `clipboard_copy_keeps_ui_responsive_and_lock_clears_late_native_write`, `clipboard_ownership_read_keeps_ui_responsive_and_preserves_user_content`, `clipboard_cleanup_wait_does_not_keep_the_vault_decrypted`, `clipboard_expiry_runs_without_ui_ticks_and_metadata_never_contains_contents`, `clipboard_clear_failures_preserve_ownership_and_prevent_quit_until_retry`, `clipboard_failed_writes_track_both_possible_values_and_retry_clear` | **S3 implemented** (`services.rs` + `controller_s3.rs`): injected `ClipboardPort`, SHA-256 ownership-aware `ClipboardTracker`, autonomous expiry timer, lock cleanup after dropping vault, clear-failure ownership retention + retry, metadata-only banner (`slint-s3-clipboard-status.png`). |
| Biometrics | `biometric_prompt_waits_on_worker_while_ui_handles_events`, `biometric_status_keeps_views_and_executor_responsive_and_coalesces_paths`, `enrollment_waits_keep_ui_responsive_and_lock_cancels_before_keychain_write`, `admitted_enrollment_write_finishes_before_lock_and_uses_captured_credentials`, `revocation_runs_on_worker_and_quit_waits_for_admitted_delete`, `quit_surfaces_admitted_keychain_failure_instead_of_exiting` | **S3 implemented** (`controller_s3.rs`): injected `BiometricGate`, async status check, epoch-guarded enroll/revoke, Settings UI (`slint-s3-settings-general.png`). |
| Settings | `settings_sections_preserve_edits_and_hide_advanced_options`; all `settings_tests.rs` worker/fault/stale-modal tests | **S3 implemented** (`controller_s3.rs` + Slint Settings modal): General + Storage & Sync tabs, draft retention across tabs, collapsed advanced WebDAV disclosure, Cancel discards edits, serialized `AppConfig` load/save. |
| Lifecycle/cleanup | `idle_lock_waits_for_the_shared_vault`, `locking_during_a_save_waits_for_write_and_discards_its_ui_completion`, `quit_flushes_coalesced_newer_edits_before_exit`, `quit_waits_for_admitted_mutation_and_its_autosave`, `clipboard_quit_waits_for_native_clear_before_exit_and_ignores_late_copy_receipt` | Manual and idle lock, tray lock/toggle/quit, window close-to-tray (including hiding secondary dialogs), and app quit route through the controller cleanup barrier. Keyboard shortcuts (`Ctrl/Cmd+F`, `Ctrl/Cmd+L`, `Ctrl/Cmd+N`, `Ctrl/Cmd+,`, `Escape`), visible focus rings, `FocusScope` Tab/Space/Return traversal, and Slint `accessible-role`/`accessible-label`/`accessible-action-default` annotations cover all custom interactive controls and icon-only buttons, verified in `tests/view.rs` on Linux and Windows CI. Interactive macOS/Windows native tray/window and OS screen-reader smoke checks remain manual release gates. |
| Distribution/resources | `packaging/linux/check_gui.sh`; existing packaging/release scripts; `migration_baseline::isolated_iced_baseline` plus `examples/isolated_iced_bench.rs` | **S4 Linux release qualified** (`docs/benchmarks/slint-s4/linux-qualification.json`, `slint-s4-native-linux-release.png`): command p95 0.148 ms (≤10 ms), 10k search p95 7.310 ms (≤100 ms), prod-KDF unlock p95 214.257 ms (≤1000 ms), peak RSS 190.96 MiB (≤512 MiB), release binary 39 MiB (≤250 MiB). CI enforces `mykeepass-app-model` boundary and runs S1–S3 tests on Linux & Windows. |

## Screenshot inventory and reproduction

Only the README's current screenshots are kept in `docs/screenshots/`;
earlier milestone captures remain in Git history. Ignored
Iced capture scenarios are `capture_managed_storage`, `capture_ui_polish`, and
`capture_readme_screenshots`. Always use a fresh `MYKEEPASS_SCREENSHOT_DIR`.

The Slint test uses the actual `.slint` view and `MinimalSoftwareWindow` with
the software rasterizer. It never opens a display or invokes platform services.
It captures loading, empty welcome, AboutSlint, dark welcome, 920×620 minimum,
returning registry and startup error. Registry names are labelled disposable
fixtures; there is no decrypted vault in these screenshots.

```sh
shots=$(mktemp -d /tmp/mkp-slint-XXXXXX)
MYKEEPASS_SCREENSHOT_DIR="$shots" cargo test -p mykeepass-slint-app --test view --locked
# Inspect the actual PNGs before copying selected evidence into docs/screenshots.
```

These images demonstrate software rendering and layout. They do **not** establish
native window performance, production-KDF timings, lifecycle or accessibility
parity. S0's paired native Iced baseline and S4's three-OS qualification remain
open; use the fixed measurement protocol in SLINT_MIGRATION, never Cargo timings
or a headless diagnostic as a substitute.

## Native startup diagnostics

Build the release benchmark directly (do not time Cargo), then capture at least
20 fresh processes using the checked-in runner:

```sh
cargo build -p mykeepass-app --example isolated_iced_bench --release --locked
python3 tools/capture_iced_startup.py \
  --binary target/release/examples/isolated_iced_bench \
  --revision "$(git rev-parse HEAD)" --hardware '<model, CPU, RAM>' \
  --power-state '<AC/battery and power mode>' --output /tmp/fresh-startup-report.json
```

On Linux prefix the Python command with `tools/run_isolated_desktop.sh`. It
creates fresh X11/runtime/data/config/cache paths, unsets Wayland, and creates
a D-Bus session with **no activation directories**. Default session configs can
still activate system portal helpers/FUSE mounts despite an isolated bus. The runner creates separate
fresh app data for every process, rejects missing/duplicate markers, records raw
samples and nearest-rank p95, and refuses to overwrite a report.

`*_FRAME_ACK_MS` waits for the matching projection, a following redraw, then
screenshot readback. These values include capture overhead and typed-message
dispatch; they do not measure physical keyboard-to-display latency. The runner
also records total process lifetime separately from timing inside `main`.
No claim of OS cache flushing or installed/signed-package startup is made.
The steady benchmark still uses no native tray and keeps a locked window open;
its locked RSS is not the tray-only acceptance metric.


Native Slint smoke uses the same `native_window`/`apply_startup` path as the
preview, selects winit/software explicitly and sets the existing desktop app
ID. It waits for startup, allows native painting, reads back an actual native
window snapshot and encodes the PNG on its worker. No native services or vaults
are opened. A 15-second worker receipt timeout and CI step timeout bound failure.
Run `cargo build -p mykeepass-slint-app --example native_smoke --locked`, then:

```sh
smoke=$(mktemp -d /tmp/mkp-slint-smoke.XXXXXX)
# Prefix with tools/run_isolated_desktop.sh on Linux.
target/debug/examples/native_smoke --data-dir "$smoke/data" --output "$smoke/native.png"
# Inspect native.png, retain evidence, then remove "$smoke".
```

PNG output uses create-new semantics. A native snapshot demonstrates a real
backend/window launch and software render; the fixed capture delay is never a
startup performance sample. Linux and Windows CI retain these native images
separately from the injected offscreen layouts.
