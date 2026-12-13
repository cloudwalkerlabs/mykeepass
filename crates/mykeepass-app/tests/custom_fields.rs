//! End-to-end desktop Slint + `AppController` tests for custom attribute editing.
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mykeepass_app::{DialogWindows, IsolatedMemorySecrets, handle_event, wire_callbacks};
use mykeepass_app_model::{
    AppCommand, AppController, AppEvent, ControllerConfig, CustomFieldInput, EntryDraftInput,
    StorageDestination,
};
use mykeepass_desktop_config::AppPaths;
use mykeepass_slint_view::AppWindow;
use secrecy::SecretString;
use slint::Model;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use uuid::Uuid;

struct HeadlessPlatform;
impl Platform for HeadlessPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
    }
}

fn recv_event(
    rx: &std::sync::mpsc::Receiver<AppEvent>,
    predicate: impl Fn(&AppEvent) -> bool,
) -> Result<AppEvent, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or("Timed out waiting for AppEvent")?;
        let ev = rx.recv_timeout(remaining)?;
        if predicate(&ev) {
            return Ok(ev);
        }
    }
}

#[allow(clippy::too_many_lines)]
#[test]
fn desktop_editor_loads_edits_preserves_and_clears_custom_attributes()
-> Result<(), Box<dyn std::error::Error>> {
    slint::platform::set_platform(Box::new(HeadlessPlatform))?;
    let dir = std::env::temp_dir().join(format!("mkp-custom-fields-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir)?;

    let paths = AppPaths::from_data_dir(dir.join("data"));
    let (tx, rx) = std::sync::mpsc::channel();
    let mut config =
        ControllerConfig::new(paths.clone(), Arc::new(IsolatedMemorySecrets::default()));
    config.use_fast_test_kdf = true;
    config.auto_sync.enabled = false;
    let controller = Arc::new(AppController::new(
        config,
        Arc::new(move |ev| {
            let _ = tx.send(ev);
        }),
    )?);
    let ui = AppWindow::new()?;
    let dialogs = Rc::new(DialogWindows::default());
    wire_callbacks(&ui, &controller, &dialogs, &paths);

    // 1. Create a vault and wait for VaultOpened.
    let vault_path = dir.join("vault.kdbx");
    controller.submit(AppCommand::CreateManagedVault {
        name: "Custom Fields Test".into(),
        destination: StorageDestination::LocalFile(vault_path),
        password: SecretString::from("test-master-pass".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });
    let opened = recv_event(&rx, |ev| matches!(ev, AppEvent::VaultOpened { .. }))?;
    let root_group_uuid = match &opened {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => {
            summary
                .workspace
                .groups
                .first()
                .ok_or("missing root group")?
                .uuid
        }
        other => return Err(format!("unexpected open event: {other:?}").into()),
    };
    handle_event(&ui, &controller, &dialogs, opened);

    // 2. Seed an entry with one plain URL custom attribute and one protected custom attribute.
    controller.submit(AppCommand::SaveEntry(EntryDraftInput {
        editing_uuid: None,
        group_uuid: root_group_uuid,
        title: "Cloudwalker Portal".into(),
        username: "dev@cloudwalker.test".into(),
        password: SecretString::from("initial-secret-pw".to_owned()),
        url: "https://portal.cloudwalker.test".into(),
        tags: "work".into(),
        notes: "Seeded entry".into(),
        custom_fields: vec![
            CustomFieldInput {
                key: "KP2A_URL_1".into(),
                value: SecretString::from("https://sso.cloudwalker.test".to_owned()),
                protected: false,
            },
            CustomFieldInput {
                key: "RecoveryCode".into(),
                value: SecretString::from("CW-9482-7710".to_owned()),
                protected: true,
            },
        ],
    }));
    let saved_seed = recv_event(&rx, |ev| matches!(ev, AppEvent::MutationApplied { .. }))?;
    handle_event(&ui, &controller, &dialogs, saved_seed);

    // Verify detail view masks the protected custom field value while showing the plain one.
    let detail_fields = ui.get_detail_custom_fields();
    assert_eq!(detail_fields.row_count(), 2);
    let f0 = detail_fields.row_data(0).ok_or("missing detail field 0")?;
    let f1 = detail_fields.row_data(1).ok_or("missing detail field 1")?;
    assert_eq!(f0.key.as_str(), "KP2A_URL_1");
    assert_eq!(f0.value.as_str(), "https://sso.cloudwalker.test");
    assert!(!f0.is_protected);
    assert_eq!(f1.key.as_str(), "RecoveryCode");
    assert!(
        f1.value.is_empty(),
        "protected detail field must stay masked"
    );
    assert!(f1.is_protected);

    ui.invoke_toggle_field_reveal(0);
    assert_eq!(ui.get_revealed_field(), -1);
    ui.invoke_toggle_field_reveal(1);
    assert_eq!(ui.get_revealed_field(), 1);
    assert_eq!(ui.get_revealed_value(), "CW-9482-7710");
    assert!(
        detail_fields
            .row_data(1)
            .ok_or("missing row")?
            .value
            .is_empty()
    );
    ui.invoke_toggle_field_reveal(1);
    assert!(ui.get_revealed_value().is_empty());
    ui.invoke_toggle_field_reveal(1);
    ui.invoke_start_field_edit(1, true);
    assert!(ui.get_revealed_value().is_empty());
    assert!(ui.get_deleting_field());
    assert_eq!(ui.get_editor_custom_fields().row_count(), 1);
    ui.invoke_cancel_edit_entry();
    assert!(!ui.get_deleting_field());
    assert_eq!(ui.get_detail_custom_fields().row_count(), 2);

    // 3. Start editing: editor must receive real values for BOTH plain and protected fields.
    ui.invoke_start_edit_entry();
    assert!(ui.get_editing_entry());
    let editor_fields = ui.get_editor_custom_fields();
    assert_eq!(editor_fields.row_count(), 2);
    let ef0 = editor_fields.row_data(0).ok_or("missing editor field 0")?;
    let ef1 = editor_fields.row_data(1).ok_or("missing editor field 1")?;
    assert_eq!(ef0.key.as_str(), "KP2A_URL_1");
    assert_eq!(ef0.value.as_str(), "https://sso.cloudwalker.test");
    assert!(!ef0.is_protected);
    assert_eq!(ef1.key.as_str(), "RecoveryCode");
    assert_eq!(ef1.value.as_str(), "CW-9482-7710");
    assert!(ef1.is_protected);

    // 4. Edit KP2A_URL_1, add KP2A_URL_2, add and remove a temporary field, then save.
    ui.invoke_change_editor_custom_field(
        0,
        "KP2A_URL_1".into(),
        "https://auth.cloudwalker.test/login".into(),
        false,
    );
    ui.invoke_add_editor_custom_field();
    ui.invoke_change_editor_custom_field(
        2,
        "KP2A_URL_2".into(),
        "https://billing.cloudwalker.test".into(),
        false,
    );
    ui.invoke_add_editor_custom_field();
    ui.invoke_change_editor_custom_field(3, "TempField".into(), "drop-me".into(), false);
    ui.invoke_remove_editor_custom_field(3);
    assert_eq!(ui.get_editor_custom_fields().row_count(), 3);

    ui.invoke_save_entry_draft();
    let saved_edit = recv_event(&rx, |ev| matches!(ev, AppEvent::MutationApplied { .. }))?;
    handle_event(&ui, &controller, &dialogs, saved_edit);

    assert!(!ui.get_editing_entry());
    assert_eq!(
        ui.get_editor_custom_fields().row_count(),
        0,
        "editor custom fields must clear after save"
    );

    // 5. Re-enter edit mode to prove all three custom fields (including protected RecoveryCode)
    // persisted cleanly through KDBX.
    ui.invoke_start_edit_entry();
    let reloaded = ui.get_editor_custom_fields();
    assert_eq!(reloaded.row_count(), 3);
    let r0 = reloaded.row_data(0).ok_or("missing reloaded field 0")?;
    let r1 = reloaded.row_data(1).ok_or("missing reloaded field 1")?;
    let r2 = reloaded.row_data(2).ok_or("missing reloaded field 2")?;
    assert_eq!(r0.key.as_str(), "KP2A_URL_1");
    assert_eq!(r0.value.as_str(), "https://auth.cloudwalker.test/login");
    assert!(!r0.is_protected);
    assert_eq!(r1.key.as_str(), "RecoveryCode");
    assert_eq!(r1.value.as_str(), "CW-9482-7710");
    assert!(r1.is_protected);
    assert_eq!(r2.key.as_str(), "KP2A_URL_2");
    assert_eq!(r2.value.as_str(), "https://billing.cloudwalker.test");
    assert!(!r2.is_protected);

    // 6. Cancel editing must clear editor custom fields.
    ui.invoke_cancel_edit_entry();
    assert!(!ui.get_editing_entry());
    assert_eq!(ui.get_editor_custom_fields().row_count(), 0);

    // Focused edits and confirmed deletions use the same save path.
    ui.invoke_start_field_edit(1, false);
    assert_eq!(ui.get_editing_field(), 1);
    ui.invoke_change_editor_custom_field(1, "Backup".into(), "updated".into(), true);
    ui.invoke_save_entry_draft();
    let saved = recv_event(&rx, |ev| matches!(ev, AppEvent::MutationApplied { .. }))?;
    handle_event(&ui, &controller, &dialogs, saved);
    assert_eq!(ui.get_editing_field(), -1);
    ui.invoke_toggle_field_reveal(1);
    assert_eq!(ui.get_revealed_value(), "updated");

    ui.invoke_start_field_edit(0, true);
    ui.invoke_save_entry_draft();
    let saved = recv_event(&rx, |ev| matches!(ev, AppEvent::MutationApplied { .. }))?;
    handle_event(&ui, &controller, &dialogs, saved);
    let remaining = ui.get_detail_custom_fields();
    assert_eq!(remaining.row_count(), 2);
    let backup = remaining.row_data(0).ok_or("missing backup")?;
    assert_eq!(backup.key, "Backup");
    assert!(backup.is_protected && backup.value.is_empty());
    assert_eq!(
        remaining.row_data(1).ok_or("missing URL")?.key,
        "KP2A_URL_2"
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
