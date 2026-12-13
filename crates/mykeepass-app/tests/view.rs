//! Real Slint software rendering with no display, tray, keychain or clipboard.
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use mykeepass_app::{
    DialogWindows, FEEDBACK_AUTO_DISMISS_DURATION, apply_workspace_page, clear_workspace_secrets,
    idle_lock_due, idle_lock_elapsed, reset_idle_activity, show_transient_feedback,
    tray_status_from_ui,
};
use mykeepass_app_model::{ProjectionCache, ProjectionRequest};
use mykeepass_core::{MasterCredentials, VaultService};
use mykeepass_kdbx::{
    DatabaseConfig, Entry, EntryValue, FIELD_NOTES, FIELD_PASSWORD, FIELD_TITLE, FIELD_URL,
    FIELD_USERNAME,
};
use mykeepass_slint_view::{
    AboutDialog, AppWindow, BrowserApprovalDialog, CustomFieldRow, GeneratorDialog, SettingsDialog,
    VaultRow,
};
use secrecy::SecretString;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Key, Platform, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, Model, PhysicalSize, Rgb8Pixel, SharedPixelBuffer, VecModel};
use zeroize::Zeroizing;

thread_local! {
    static RENDER_TIME: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    static LAST_WINDOW: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
}

struct IsolatedDisplay;
impl Platform for IsolatedDisplay {
    fn duration_since_start(&self) -> Duration {
        RENDER_TIME.get()
    }

    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        LAST_WINDOW.with(|slot| *slot.borrow_mut() = Some(window.clone()));
        Ok(window)
    }
}

fn take_last_window() -> Result<Rc<MinimalSoftwareWindow>, Box<dyn std::error::Error>> {
    LAST_WINDOW
        .with(|slot| slot.borrow().clone())
        .ok_or_else(|| "No window adapter created".into())
}

fn render(window: &MinimalSoftwareWindow, width: u32, height: u32) -> SharedPixelBuffer<Rgb8Pixel> {
    window.set_size(PhysicalSize::new(width, height));
    slint::platform::update_timers_and_animations();
    let mut buffer = SharedPixelBuffer::new(width, height);
    window.request_redraw();
    window.draw_if_needed(|renderer| {
        renderer.render(buffer.make_mut_slice(), width as usize);
    });
    RENDER_TIME.set(RENDER_TIME.get() + Duration::from_secs(1));
    slint::platform::update_timers_and_animations();
    window.request_redraw();
    window.draw_if_needed(|renderer| {
        renderer.render(buffer.make_mut_slice(), width as usize);
    });
    buffer
}

fn capture(
    name: &str,
    pixels: &SharedPixelBuffer<Rgb8Pixel>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(directory) = std::env::var_os("MYKEEPASS_SCREENSHOT_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory)?;
        image::save_buffer(
            directory.join(format!("slint-{name}.png")),
            pixels.as_bytes(),
            pixels.width(),
            pixels.height(),
            image::ColorType::Rgb8,
        )?;
    }
    Ok(())
}

fn click(ui: &AppWindow, x: f32, y: f32) {
    let position = slint::LogicalPosition::new(x, y);
    for event in [
        WindowEvent::PointerMoved { position },
        WindowEvent::PointerPressed {
            position,
            button: slint::platform::PointerEventButton::Left,
        },
        WindowEvent::PointerReleased {
            position,
            button: slint::platform::PointerEventButton::Left,
        },
    ] {
        ui.window().dispatch_event(event);
    }
}

fn press(ui: &AppWindow, key: Key) {
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
}

fn press_ctrl(ui: &AppWindow, ch: &str) {
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: ch.into() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: ch.into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
}

fn type_text(ui: &AppWindow, text: &str) {
    for ch in text.chars() {
        let s: slint::SharedString = ch.to_string().into();
        ui.window()
            .dispatch_event(WindowEvent::KeyPressed { text: s.clone() });
        ui.window()
            .dispatch_event(WindowEvent::KeyReleased { text: s });
    }
}

fn plain(value: &str) -> EntryValue {
    EntryValue::Plain(Zeroizing::new(value.to_owned()))
}

fn protected(value: &str) -> EntryValue {
    EntryValue::Protected(SecretString::from(value.to_owned()))
}

#[test]
#[allow(clippy::too_many_lines)]
fn software_layouts_about_and_s1_workspace() -> Result<(), Box<dyn std::error::Error>> {
    slint::platform::set_platform(Box::new(IsolatedDisplay))?;
    let ui = AppWindow::new()?;
    let window = take_last_window()?;
    ui.show()?;

    // 1. S0 startup states
    let loading = render(&window, 1100, 740);
    capture("loading", &loading)?;
    ui.set_busy(false);
    let welcome = render(&window, 1100, 740);
    assert_ne!(loading.as_bytes(), welcome.as_bytes());
    capture("welcome", &welcome)?;

    // The software backend draws the macOS-only menu in the client area.
    let native_menu_offset = if cfg!(target_os = "macos") { 40.0 } else { 0.0 };
    let startup_more = (1040.0, 45.0 + native_menu_offset);
    let about_y = 120.0 + native_menu_offset;
    let about_opened = Rc::new(Cell::new(false));
    let about_flag = Rc::clone(&about_opened);
    ui.on_open_about(move || about_flag.set(true));

    click(&ui, startup_more.0, startup_more.1);
    let welcome_menu = render(&window, 1100, 740);
    assert_ne!(welcome.as_bytes(), welcome_menu.as_bytes());
    capture("more-actions-startup", &welcome_menu)?;

    press(&ui, Key::Escape);
    click(&ui, 940.0, about_y);
    assert!(!about_opened.get(), "Escape must dismiss More actions");

    click(&ui, startup_more.0, startup_more.1);
    press(&ui, Key::Tab);
    press(&ui, Key::Return);
    assert!(ui.get_dark(), "Theme switching must work from the keyboard");
    ui.set_dark(false);

    click(&ui, startup_more.0, startup_more.1);
    click(&ui, 940.0, about_y);
    assert!(about_opened.get(), "About must be reachable from More");

    // Native AboutDialog renders cleanly as its own Dialog window
    let about_dlg = AboutDialog::new()?;
    let about_win = take_last_window()?;
    about_dlg.show()?;
    let about = render(&about_win, 520, 340);
    capture("about", &about)?;
    about_dlg.hide()?;

    ui.set_dark(true);
    let dark = render(&window, 1100, 740);
    assert_ne!(welcome.as_bytes(), dark.as_bytes());
    capture("welcome-dark", &dark)?;
    ui.set_dark(false);

    ui.set_error("Disposable config.json is unreadable".into());
    let error = render(&window, 1100, 740);
    assert_ne!(welcome.as_bytes(), error.as_bytes());
    capture("startup-error", &error)?;
    ui.set_error("".into());

    let minimum = render(&window, 920, 620);
    capture("minimum", &minimum)?;
    ui.set_dark(true);
    let minimum_dark = render(&window, 920, 620);
    assert_ne!(minimum.as_bytes(), minimum_dark.as_bytes());
    capture("minimum-dark", &minimum_dark)?;
    ui.set_dark(false);

    let rows = Rc::new(slint::VecModel::from(vec![
        VaultRow {
            id: "v1".into(),
            name: "Personal · disposable fixture".into(),
            provider: "Local file".into(),
            offline_present: true,
            pending: false,
        },
        VaultRow {
            id: "v2".into(),
            name: "Shared · disposable fixture".into(),
            provider: "WebDAV".into(),
            offline_present: true,
            pending: true,
        },
    ]));
    ui.set_vaults(rows.into());
    let registry = render(&window, 1100, 740);
    assert_ne!(welcome.as_bytes(), registry.as_bytes());
    capture("registry", &registry)?;

    let paged = Rc::new(RefCell::new(Vec::new()));
    let paged_log = Rc::clone(&paged);
    ui.on_change_page(move |page| paged_log.borrow_mut().push(page));
    ui.set_registry_pages(2);
    let registry_paged = render(&window, 1100, 740);
    assert_ne!(registry.as_bytes(), registry_paged.as_bytes());
    capture("registry-pages", &registry_paged)?;
    let registry_paged_min = render(&window, 920, 620);
    capture("registry-pages-minimum", &registry_paged_min)?;
    ui.invoke_change_page(1);
    assert_eq!(*paged.borrow(), vec![1]);

    // 2. S1 Onboarding Create screen
    ui.set_screen("onboarding".into());
    ui.set_onboarding_create(true);
    ui.set_onboarding_webdav(false);
    ui.set_form_vault_name("Personal Vault".into());
    ui.set_form_local_path("/tmp/disposable/personal.kdbx".into());
    let onboarding = render(&window, 1160, 760);
    assert_ne!(welcome.as_bytes(), onboarding.as_bytes());
    capture("s1-onboarding-create", &onboarding)?;

    let shorter_onboarding = render(&window, 1160, 620);
    let form_region = 500 * onboarding.width() as usize;
    assert!(
        onboarding.as_slice()[..form_region] == shorter_onboarding.as_slice()[..form_region],
        "The local form controls must stay in place when the window height changes"
    );

    ui.set_onboarding_webdav(true);
    let webdav_top = render(&window, 1160, 520);
    ui.window().dispatch_event(WindowEvent::PointerScrolled {
        position: slint::LogicalPosition::new(500.0, 340.0),
        delta_x: 0.0,
        delta_y: -500.0,
    });
    let webdav_scrolled = render(&window, 1160, 520);
    assert!(
        webdav_top.as_bytes() != webdav_scrolled.as_bytes(),
        "The WebDAV form must scroll when it exceeds the window height"
    );

    // 3. S1 Returning vault Unlock screen
    ui.set_screen("unlock".into());
    ui.set_selected_vault_name("Personal · disposable fixture".into());
    ui.set_selected_vault_provider("Local file".into());
    ui.set_selected_vault_missing_copy(false);
    let unlock = render(&window, 1160, 760);
    capture("s1-unlock", &unlock)?;

    // 4. S1 Unlocked 3-pane Workspace populated from a real VaultService projection
    let mut vault = VaultService::new();
    vault.create_with_config(
        "Personal Vault",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::new().with_password(SecretString::from("demo-pass".to_owned())),
    );
    let root_uuid = vault.database()?.root.uuid;
    let work_uuid = vault.create_group(root_uuid, "Work")?;
    let finance_uuid = vault.create_group(root_uuid, "Finance")?;

    // Entry 1: GitHub Passkey with long URL, attachment, and custom field
    let mut github = Entry::new();
    github.set_field(FIELD_TITLE, plain("GitHub Cloudwalker"));
    github.set_field(FIELD_USERNAME, plain("dev@cloudwalkerlabs.example"));
    github.set_field(FIELD_PASSWORD, protected("S3cur3-Passphrase-42!"));
    github.set_field(
        FIELD_URL,
        plain("https://github.com/organizations/cloudwalkerlabs/settings/security/very-long-wrapped-endpoint-path-for-layout-verification"),
    );
    github.set_field(
        FIELD_NOTES,
        plain("Primary developer account with WebAuthn passkey and recovery codes."),
    );
    github.tags = "work; passkey; git".into();
    github.set_field("KPEX_PASSKEY_RELYING_PARTY", plain("github.com"));
    github.set_field(
        "KPEX_PASSKEY_USERNAME",
        plain("dev@cloudwalkerlabs.example"),
    );
    github.set_field(
        "KPEX_PASSKEY_CREDENTIAL_ID",
        plain("Y3JlZC1pZC0wMTIzNDU2Nzg5"),
    );
    github.set_field("Recovery Hint", plain("Stored in offline safe #2"));
    github.set_field("Recovery Code", protected("demo-only"));
    let gh_uuid = vault.add_entry(work_uuid, github)?;
    vault.attach_file(gh_uuid, "recovery-codes.txt", vec![b'A'; 2048], false)?;
    vault.update_entry(gh_uuid, |e| {
        e.set_field(FIELD_PASSWORD, protected("S3cur3-Passphrase-42-Rotated!"));
    })?;

    // Entry 2: Finance bank login
    let mut bank = Entry::new();
    bank.set_field(FIELD_TITLE, plain("Pacific Credit Union"));
    bank.set_field(FIELD_USERNAME, plain("member-90421"));
    bank.set_field(FIELD_PASSWORD, protected("Bank-Secret-99!"));
    bank.set_field(FIELD_URL, plain("https://banking.pacific.example"));
    vault.add_entry(finance_uuid, bank)?;

    let mut cache = ProjectionCache::default();
    let page = ProjectionRequest::initial().build_page(&vault, &mut cache)?;

    ui.set_vault_provider_label("Local file".into());
    ui.set_sync_state("synced".into());
    ui.set_sync_label("Synced".into());
    ui.set_sync_detail("Up to date · 14:32".into());
    ui.set_notice("Vault unlocked".into());
    apply_workspace_page(&ui, &page);
    ui.set_screen("workspace".into());

    assert!(ui.get_has_selected_entry());
    assert!(
        !ui.get_detail_entry_uuid().is_empty(),
        "Auto-selected entry must populate detail-entry-uuid so Delete works immediately"
    );
    assert!(!ui.get_detail_password_revealed());
    assert!(ui.get_detail_password().is_empty());

    capture("custom-fields", &render(&window, 1200, 960))?;
    ui.set_revealed_field(1);
    ui.set_revealed_value("demo-only".into());
    apply_workspace_page(&ui, &page);
    assert_eq!(ui.get_revealed_field(), -1);
    assert!(ui.get_revealed_value().is_empty());
    let ws_light = render(&window, 1160, 760);
    assert!(ui.get_layout_wide());
    assert!(!ui.get_layout_medium());
    assert!(!ui.get_layout_compact());
    let tray_unlocked = tray_status_from_ui(&ui);
    assert!(tray_unlocked.unlocked);
    assert_eq!(tray_unlocked.sync_label, "Synced");
    capture("s1-workspace-light", &ws_light)?;

    let generator_opened = Rc::new(Cell::new(false));
    let generator_flag = Rc::clone(&generator_opened);
    ui.on_open_generator(move || generator_flag.set(true));
    click(&ui, 1110.0, 28.0 + native_menu_offset);
    let ws_menu = render(&window, 1160, 760);
    assert_ne!(ws_light.as_bytes(), ws_menu.as_bytes());
    capture("more-actions-workspace-light", &ws_menu)?;
    click(&ui, 1000.0, 103.0 + native_menu_offset);
    assert!(generator_opened.get(), "More must open the generator");

    // A lock or navigation must dismiss the open workspace popup.
    generator_opened.set(false);
    click(&ui, 1110.0, 28.0 + native_menu_offset);
    ui.set_screen("unlock".into());
    let _ = render(&window, 1160, 760);
    ui.set_screen("workspace".into());
    let _ = render(&window, 1160, 760);
    click(&ui, 1000.0, 103.0 + native_menu_offset);
    assert!(!generator_opened.get());

    ui.set_mutating(true);
    let ws_deleting = render(&window, 1160, 760);
    assert_ne!(ws_light.as_bytes(), ws_deleting.as_bytes());
    capture("workspace-deleting", &ws_deleting)?;

    ui.set_mutating(false);
    let dialogs = DialogWindows::default();
    show_transient_feedback(&ui, &dialogs, "Sync complete · Already up to date");
    assert_eq!(
        ui.get_workspace_feedback().as_str(),
        "Sync complete · Already up to date"
    );
    let ws_deleted = render(&window, 1160, 760);
    assert_ne!(ws_deleting.as_bytes(), ws_deleted.as_bytes());
    capture("workspace-deleted-feedback", &ws_deleted)?;

    // Advance virtual render clock past FEEDBACK_AUTO_DISMISS_DURATION and verify auto-dismiss.
    RENDER_TIME.set(RENDER_TIME.get() + FEEDBACK_AUTO_DISMISS_DURATION);
    slint::platform::update_timers_and_animations();
    assert!(
        ui.get_workspace_feedback().is_empty(),
        "Transient completion notice must auto-dismiss after timeout"
    );

    ui.set_sync_state("syncing".into());
    ui.set_sync_label("Syncing…".into());
    ui.set_sync_detail("Checking & reconciling with storage…".into());
    let ws_syncing = render(&window, 1160, 760);
    assert_ne!(ws_light.as_bytes(), ws_syncing.as_bytes());
    capture("s1-workspace-syncing", &ws_syncing)?;

    ui.set_sync_state("error".into());
    ui.set_sync_label("Sync failed".into());
    ui.set_sync_detail("WebDAV server unreachable (connection refused)".into());
    ui.set_error("Sync failed: WebDAV server unreachable (connection refused)".into());
    let ws_sync_err = render(&window, 1160, 760);
    assert_ne!(ws_syncing.as_bytes(), ws_sync_err.as_bytes());
    capture("s1-workspace-sync-error", &ws_sync_err)?;

    ui.set_error("".into());
    ui.set_sync_state("synced".into());
    ui.set_sync_label("Synced".into());
    ui.set_sync_detail("Up to date · 14:32".into());

    ui.set_dark(true);
    let ws_dark = render(&window, 1160, 760);
    assert_ne!(ws_light.as_bytes(), ws_dark.as_bytes());
    capture("s1-workspace-dark", &ws_dark)?;

    ui.set_dark(false);
    let ws_min = render(&window, 920, 620);
    assert!(ui.get_layout_medium());
    assert!(!ui.get_layout_wide());
    assert!(!ui.get_layout_compact());
    capture("s1-workspace-minimum", &ws_min)?;

    // 4b. Responsive desktop layouts (medium 2-pane + drawer, compact single-pane list/detail + drawer)
    let ws_medium = render(&window, 860, 680);
    assert!(ui.get_layout_medium());
    capture("responsive-medium", &ws_medium)?;

    ui.set_sidebar_drawer_open(true);
    let ws_medium_drawer = render(&window, 860, 680);
    assert_ne!(ws_medium.as_bytes(), ws_medium_drawer.as_bytes());
    capture("responsive-medium-drawer", &ws_medium_drawer)?;
    ui.set_sidebar_drawer_open(false);

    let ws_compact_list = render(&window, 600, 680);
    assert!(ui.get_layout_compact());
    assert!(!ui.get_layout_medium());
    assert!(!ui.get_layout_wide());
    capture("responsive-compact-list", &ws_compact_list)?;

    ui.set_compact_show_detail(true);
    let ws_compact_detail = render(&window, 600, 680);
    assert_ne!(ws_compact_list.as_bytes(), ws_compact_detail.as_bytes());
    capture("responsive-compact-detail", &ws_compact_detail)?;

    ui.set_sidebar_drawer_open(true);
    let ws_compact_drawer = render(&window, 600, 680);
    assert_ne!(ws_compact_detail.as_bytes(), ws_compact_drawer.as_bytes());
    capture("responsive-compact-drawer", &ws_compact_drawer)?;
    ui.set_sidebar_drawer_open(false);

    ui.set_dark(true);
    let ws_compact_dark = render(&window, 600, 680);
    assert_ne!(ws_compact_detail.as_bytes(), ws_compact_dark.as_bytes());
    capture("responsive-compact-dark", &ws_compact_dark)?;
    click(&ui, 550.0, 28.0 + native_menu_offset);
    let compact_menu = render(&window, 600, 680);
    assert_ne!(ws_compact_dark.as_bytes(), compact_menu.as_bytes());
    capture("more-actions-workspace-dark", &compact_menu)?;
    click(&ui, 440.0, 71.0 + native_menu_offset);
    assert!(ui.get_show_new_group_input());
    assert!(
        ui.get_sidebar_drawer_open(),
        "New Group must reveal the sidebar on narrow windows"
    );
    ui.set_show_new_group_input(false);
    ui.set_sidebar_drawer_open(false);
    ui.set_dark(false);
    ui.set_compact_show_detail(false);

    // 5. S2 Editing & Tools rendered states
    let hist_shot = render(&window, 1160, 760);
    capture("s2-history-attachments", &hist_shot)?;

    ui.set_editing_entry(true);
    ui.set_editor_is_new(false);
    ui.set_editor_title("GitHub Cloudwalker".into());
    ui.set_editor_username("dev@cloudwalkerlabs.example".into());
    ui.set_editor_password("S3cur3-Passphrase-42-Rotated!".into());
    ui.set_editor_url("https://github.com/organizations/cloudwalkerlabs".into());
    ui.set_editor_tags("work; passkey; git".into());
    ui.set_editor_notes("Primary developer account with WebAuthn passkey.".into());
    ui.set_editor_custom_fields(
        Rc::new(VecModel::from(vec![
            CustomFieldRow {
                key: "KP2A_URL_1".into(),
                value: "https://sso.cloudwalkerlabs.example/login".into(),
                is_protected: false,
            },
            CustomFieldRow {
                key: "Recovery Code".into(),
                value: "CW-9482-7710".into(),
                is_protected: true,
            },
        ]))
        .into(),
    );
    ui.set_editing_field(1);
    let field_edit = render(&window, 1000, 660);
    capture("custom-field-edit", &field_edit)?;
    ui.set_deleting_field(true);
    let field_delete = render(&window, 1000, 660);
    assert_ne!(field_edit.as_bytes(), field_delete.as_bytes());
    capture("custom-field-delete", &field_delete)?;
    ui.set_deleting_field(false);
    ui.set_editing_field(-1);
    let editor_shot = render(&window, 1160, 1060);
    assert_ne!(hist_shot.as_bytes(), editor_shot.as_bytes());
    capture("s2-entry-editor", &editor_shot)?;
    ui.set_dark(true);
    let editor_dark_shot = render(&window, 1160, 1060);
    assert_ne!(editor_shot.as_bytes(), editor_dark_shot.as_bytes());
    capture("s2-entry-editor-dark", &editor_dark_shot)?;
    ui.set_dark(false);
    ui.set_editing_entry(false);

    // 5c. Native GeneratorDialog window
    let gen_dlg = GeneratorDialog::new()?;
    let gen_win = take_last_window()?;
    gen_dlg.set_generator_passphrase(true);
    gen_dlg.set_generator_output("copper-velvet-harbor-quartz-lantern-74".into());
    gen_dlg.set_generator_entropy("84 bits entropy".into());
    gen_dlg.show()?;
    let gen_shot = render(&gen_win, 620, 300);
    capture("s2-generator", &gen_shot)?;
    gen_dlg.hide()?;

    // 5d. Legacy KDBX 3.1 upgrade banner
    ui.set_vault_is_legacy(true);
    ui.set_vault_format("KDBX 3.1".into());
    let legacy_shot = render(&window, 1160, 760);
    capture("s2-legacy-upgrade", &legacy_shot)?;
    ui.set_vault_is_legacy(false);
    ui.set_vault_format("KDBX 4.1".into());

    // 6. S3 Storage, Clipboard & Native SettingsDialog window
    ui.set_clipboard_owned(true);
    ui.set_clipboard_banner("Password copied · auto-clears in 30s".into());
    let clip_shot = render(&window, 1160, 760);
    capture("s3-clipboard-status", &clip_shot)?;
    ui.set_clipboard_owned(false);
    ui.set_clipboard_banner("".into());

    let settings_dlg = SettingsDialog::new()?;
    let settings_win = take_last_window()?;
    settings_dlg.set_settings_tab(0);
    settings_dlg.set_biometric_available(true);
    settings_dlg.set_biometric_enrolled(false);
    settings_dlg.set_biometric_status("Biometrics available · not enrolled for this vault".into());
    settings_dlg.set_vault_provider_label("Local file".into());
    settings_dlg.set_sync_state("pending".into());
    settings_dlg.set_sync_label("Pending sync".into());
    settings_dlg.set_sync_detail("Local changes waiting to sync".into());
    settings_dlg.show()?;
    let settings_gen = render(&settings_win, 640, 500);
    capture("s3-settings-general", &settings_gen)?;

    settings_dlg.set_dark(true);
    let settings_dark = render(&settings_win, 640, 500);
    assert_ne!(settings_gen.as_bytes(), settings_dark.as_bytes());
    capture("s3-settings-general-dark", &settings_dark)?;
    settings_dlg.set_dark(false);

    settings_dlg.set_settings_tab(1);
    settings_dlg.set_settings_active_is_webdav(true);
    settings_dlg.set_settings_webdav_url("https://dav.example.internal/files".into());
    settings_dlg.set_settings_webdav_path("vault.kdbx".into());
    settings_dlg.set_settings_webdav_user("alice".into());
    settings_dlg.set_settings_webdav_ca_path("/tmp/dav-test-root.pem".into());
    let settings_storage = render(&settings_win, 640, 640);
    assert_ne!(settings_gen.as_bytes(), settings_storage.as_bytes());
    capture("s3-settings-storage", &settings_storage)?;

    settings_dlg.set_settings_active_is_webdav(false);
    settings_dlg.set_settings_new_storage_path("/tmp/disposable/cloud-sync/personal.kdbx".into());
    let settings_storage_local = render(&settings_win, 640, 640);
    assert_ne!(
        settings_storage.as_bytes(),
        settings_storage_local.as_bytes()
    );
    capture("s3-settings-storage-local", &settings_storage_local)?;

    // 7. Phase 4 Browser Settings tab inside native SettingsDialog
    {
        let temp = tempfile::tempdir()?;
        let installer = mykeepass_browser::ManifestInstaller::with_dirs(
            temp.path().join("home"),
            temp.path().join("config"),
            std::path::PathBuf::from("/usr/bin/mykeepass-proxy"),
        );
        let ff_path = installer.manifest_path(mykeepass_browser::BrowserKind::Firefox);
        if let Some(parent) = ff_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(
            &ff_path,
            r#"{"name":"org.keepassxc.keepassxc_browser","path":"/usr/bin/keepassxc-proxy","type":"stdio"}"#,
        )?;
        let _ = installer.install(mykeepass_browser::BrowserKind::Chrome)?;
        let statuses = installer.inspect_all();
        mykeepass_app::browser_ui::apply_manifest_statuses(&settings_dlg, &statuses);
        settings_dlg.set_settings_browser_enabled(true);
        settings_dlg.set_settings_tab(2);
        let settings_browser = render(&settings_win, 640, 500);
        assert_ne!(settings_storage.as_bytes(), settings_browser.as_bytes());
        capture("p4-browser-settings", &settings_browser)?;
    }
    settings_dlg.hide()?;

    render_merge_review()?;

    // 7b. Phase 4 Native BrowserApprovalDialog & queue resolution
    {
        let approval_dlg = BrowserApprovalDialog::new()?;
        let approval_win = take_last_window()?;

        // Pairing dialog (Associate): concise copy, no raw client ID, unstretched buttons
        let assoc_req = mykeepass_browser::ApprovalRequest::Associate {
            client_id: "very-long-random-client-id-should-not-appear".to_owned(),
            suggested_name: "Firefox".to_owned(),
        };
        mykeepass_app::browser_ui::present_approval_dialog(&approval_dlg, &assoc_req);
        assert!(approval_dlg.get_approval_show_name());
        assert_eq!(approval_dlg.get_approval_approve_label(), "Approve");
        assert_eq!(approval_dlg.get_approval_deny_label(), "Ignore");
        assert!(
            !approval_dlg
                .get_approval_detail()
                .contains("very-long-random-client-id"),
            "Pairing dialog should not display raw client IDs"
        );
        approval_dlg.show()?;
        let pairing_dialog = render(&approval_win, 500, 320);
        capture("p4-pairing-approval", &pairing_dialog)?;
        approval_dlg.hide()?;

        // Secret request dialog (GetLogins): shows domain only (never full URL/query) + login summaries
        let login_req = mykeepass_browser::ApprovalRequest::GetLogins {
            url: "https://accounts.example.com/v3/signin/identifier?continue=https%3A%2F%2Fmail.example.com&token=secret123".to_owned(),
            submit_url: None,
            match_count: 2,
            entries: vec![
                mykeepass_browser::LoginApprovalSummary {
                    title: "Example Mail".to_owned(),
                    username: "alice@example.com".to_owned(),
                },
                mykeepass_browser::LoginApprovalSummary {
                    title: "Work Account".to_owned(),
                    username: "alice.work@example.com".to_owned(),
                },
            ],
        };
        mykeepass_app::browser_ui::present_approval_dialog(&approval_dlg, &login_req);
        let login_detail = approval_dlg.get_approval_detail().to_string();
        assert!(
            login_detail.contains("accounts.example.com"),
            "Login approval should show target site host: {login_detail}"
        );
        assert!(
            !login_detail.contains("identifier") && !login_detail.contains("token=secret123"),
            "Login approval must not dump full URL path or query parameters: {login_detail}"
        );
        assert!(!approval_dlg.get_approval_options_selectable());
        assert_eq!(approval_dlg.get_approval_approve_label(), "Share");
        assert_eq!(approval_dlg.get_approval_deny_label(), "Deny");
        assert_eq!(
            slint::Model::row_count(&approval_dlg.get_approval_options()),
            2
        );
        approval_dlg.show()?;
        let login_dialog = render(&approval_win, 500, 320);
        capture("p4-login-approval", &login_dialog)?;
        approval_dlg.hide()?;

        // Passkey selection dialog (PasskeyGet)
        let cand_uuid = uuid::Uuid::from_bytes([0x22; 16]);
        let register = mykeepass_browser::ApprovalRequest::PasskeyRegister {
            origin: "https://example.org".into(),
            rp_id: "example.org".into(),
            username: "alex@example.org".into(),
            destinations: std::sync::Arc::new(vec![
                mykeepass_browser::PasskeyDestination {
                    entry_uuid: uuid::Uuid::new_v4(),
                    title: "Example account".into(),
                    detail: "alex@example.org · Personal / Logins · 152db162".into(),
                },
                mykeepass_browser::PasskeyDestination {
                    entry_uuid: uuid::Uuid::new_v4(),
                    title: "Example team".into(),
                    detail: "team@example.org · Work · 6ca218a1".into(),
                },
            ]),
        };
        mykeepass_app::browser_ui::present_approval_dialog(&approval_dlg, &register);
        assert!(approval_dlg.get_approval_options_selectable());
        assert_eq!(approval_dlg.get_approval_selected(), 0);
        assert_eq!(approval_dlg.get_approval_options().row_count(), 3);
        approval_dlg.set_approval_selected(1);
        approval_dlg.show()?;
        capture("passkey-destination", &render(&approval_win, 500, 365))?;
        approval_dlg.hide()?;

        let mut no_destinations = register;
        if let mykeepass_browser::ApprovalRequest::PasskeyRegister { destinations, .. } =
            &mut no_destinations
        {
            *destinations = std::sync::Arc::default();
        }
        mykeepass_app::browser_ui::present_approval_dialog(&approval_dlg, &no_destinations);
        let options = approval_dlg.get_approval_options();
        assert_eq!(options.row_count(), 1);
        assert_eq!(
            options
                .row_data(0)
                .ok_or("Missing new-entry option")?
                .sublabel,
            "No eligible existing entries in this vault"
        );

        let req = mykeepass_browser::ApprovalRequest::PasskeyGet {
            origin: "https://github.com".to_owned(),
            rp_id: "github.com".to_owned(),
            candidates: vec![mykeepass_browser::PasskeyCandidate {
                entry_uuid: cand_uuid,
                title: "GitHub Passkey Login".to_owned(),
                relying_party: "github.com".to_owned(),
                username: "octocat".to_owned(),
            }],
        };
        mykeepass_app::browser_ui::present_approval_dialog(&approval_dlg, &req);
        assert!(approval_dlg.get_approval_options_selectable());
        assert_eq!(approval_dlg.get_approval_approve_label(), "Sign In");
        assert_eq!(approval_dlg.get_approval_deny_label(), "Cancel");
        approval_dlg.show()?;
        let passkey_dialog = render(&approval_win, 500, 320);
        capture("p4-passkey-approval", &passkey_dialog)?;
        approval_dlg.hide()?;

        let queue = Rc::new(RefCell::new(
            mykeepass_app::browser_ui::BrowserApprovalQueue::default(),
        ));
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        mykeepass_app::browser_ui::BrowserApprovalQueue::enqueue(
            &queue,
            &ui,
            mykeepass_browser::PendingApprovalEnvelope {
                request: req,
                respond: tx,
            },
        );
        queue.borrow_mut().approve_active();
        assert_eq!(
            rx.try_recv()?,
            mykeepass_browser::ApprovalDecision::ApprovedPasskey {
                entry_uuid: cand_uuid
            }
        );

        let (tx2, mut rx2) = tokio::sync::oneshot::channel();
        mykeepass_app::browser_ui::BrowserApprovalQueue::enqueue(
            &queue,
            &ui,
            mykeepass_browser::PendingApprovalEnvelope {
                request: mykeepass_browser::ApprovalRequest::Associate {
                    client_id: "firefox-123".to_owned(),
                    suggested_name: "Firefox".to_owned(),
                },
                respond: tx2,
            },
        );
        queue.borrow_mut().deny_all();
        assert_eq!(rx2.try_recv()?, mykeepass_browser::ApprovalDecision::Denied);
    }

    // 8. Continuous virtualized entry list exposes >200 entries without Prev/Next paging
    let mut many_vault = VaultService::new();
    many_vault.create_with_config(
        "Large Vault",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::new().with_password(SecretString::from("test-pass".to_owned())),
    );
    let many_root = many_vault.database()?.root.uuid;
    for idx in 0..250 {
        let mut e = Entry::new();
        e.set_field(FIELD_TITLE, plain(&format!("Account {idx:03}")));
        e.set_field(FIELD_USERNAME, plain(&format!("user{idx}@example.com")));
        e.set_field(FIELD_PASSWORD, protected("secret-pass"));
        many_vault.add_entry(many_root, e)?;
    }
    let mut many_cache = ProjectionCache::default();
    let many_page = ProjectionRequest::initial().build_page(&many_vault, &mut many_cache)?;
    apply_workspace_page(&ui, &many_page);
    assert_eq!(
        slint::Model::row_count(&ui.get_entries()),
        250,
        "Virtualized entry list must expose all matching rows continuously without Prev/Next paging"
    );

    // 9. Keyboard shortcuts, keyboard-only traversal/activation, and idle-lock parity
    {
        ui.set_screen("workspace".into());
        ui.set_editing_entry(false);
        ui.set_sidebar_drawer_open(false);
        ui.set_show_new_group_input(false);
        ui.set_busy(false);
        ui.set_mutating(false);
        ui.set_search_query("".into());
        let _ = render(&window, 1200, 760);

        // Give focus inside the workspace FocusScope via Tab, then exercise shortcuts.
        press(&ui, Key::Tab);
        let _ = render(&window, 1200, 760);

        let created = Rc::new(Cell::new(false));
        let created_cb = Rc::clone(&created);
        ui.on_start_new_entry(move || created_cb.set(true));
        press_ctrl(&ui, "n");
        assert!(created.get(), "Ctrl+N must trigger start-new-entry");

        let settings_opened = Rc::new(Cell::new(false));
        let settings_cb = Rc::clone(&settings_opened);
        ui.on_open_settings(move || settings_cb.set(true));
        press_ctrl(&ui, ",");
        assert!(settings_opened.get(), "Ctrl+, must open settings");

        // Escape dismisses editing, new-group input, and sidebar drawer in priority order.
        let edit_cancelled = Rc::new(Cell::new(false));
        let edit_cb = Rc::clone(&edit_cancelled);
        ui.on_cancel_edit_entry(move || edit_cb.set(true));
        ui.set_editing_entry(true);
        press(&ui, Key::Escape);
        assert!(
            edit_cancelled.get(),
            "Escape must cancel active entry editing"
        );
        ui.set_editing_entry(false);

        let group_cancelled = Rc::new(Cell::new(false));
        let group_cb = Rc::clone(&group_cancelled);
        ui.on_cancel_new_group(move || group_cb.set(true));
        ui.set_show_new_group_input(true);
        press(&ui, Key::Escape);
        assert!(group_cancelled.get(), "Escape must cancel new-group input");
        ui.set_show_new_group_input(false);

        ui.set_sidebar_drawer_open(true);
        press(&ui, Key::Escape);
        assert!(
            !ui.get_sidebar_drawer_open(),
            "Escape must close the collapsible sidebar drawer"
        );

        // Ctrl+F focuses the search LineEdit so subsequent typing updates search_query.
        press_ctrl(&ui, "f");
        let _ = render(&window, 1200, 760);
        type_text(&ui, "acct");
        assert_eq!(
            ui.get_search_query().as_str(),
            "acct",
            "Ctrl+F must focus the search input for immediate keyboard filtering"
        );

        // Keyboard-only filter activation: Tab through focusable sidebar items and activate with Space.
        let filter_selected = Rc::new(Cell::new(-1i32));
        let filter_cb = Rc::clone(&filter_selected);
        ui.on_select_filter(move |idx| filter_cb.set(idx));
        let entry_selected = Rc::new(RefCell::new(String::new()));
        let entry_cb = Rc::clone(&entry_selected);
        ui.on_select_entry(move |uuid| *entry_cb.borrow_mut() = uuid.to_string());

        // Traverse focusable controls in the workspace and verify keyboard focus + activation.
        for _ in 0..30 {
            press(&ui, Key::Tab);
            press(&ui, Key::Space);
            if filter_selected.get() >= 0 && !entry_selected.borrow().is_empty() {
                break;
            }
        }
        assert!(
            filter_selected.get() >= 0,
            "Tab + Space must activate a focusable sidebar filter row"
        );
        assert!(
            !entry_selected.borrow().is_empty(),
            "Tab + Space must activate a focusable entry list row"
        );
        let focus_shot = render(&window, 1200, 760);
        capture("a11y-workspace-focus", &focus_shot)?;

        // Ctrl+L locks the vault from anywhere in the workspace.
        let locked = Rc::new(Cell::new(false));
        let lock_cb = Rc::clone(&locked);
        ui.on_lock_vault(move || lock_cb.set(true));
        press_ctrl(&ui, "l");
        assert!(locked.get(), "Ctrl+L must trigger vault lock");

        // Idle lock boundary conditions.
        assert!(!idle_lock_elapsed(0, Duration::from_secs(599)));
        assert!(!idle_lock_elapsed(5, Duration::from_secs(299)));
        assert!(idle_lock_elapsed(5, Duration::from_secs(300)));
        reset_idle_activity();
        assert!(!idle_lock_due(1));
    }

    // Locking clears all secrets, responsive navigation flags, and models from the Slint view.
    ui.set_sidebar_drawer_open(true);
    ui.set_compact_show_detail(true);
    clear_workspace_secrets(&ui);
    ui.set_screen("startup".into());
    assert!(!ui.get_has_selected_entry());
    assert!(ui.get_detail_entry_uuid().is_empty());
    assert!(!ui.get_editing_entry());
    assert!(ui.get_editor_password().is_empty());
    assert_eq!(ui.get_editor_custom_fields().row_count(), 0);
    assert!(ui.get_detail_password().is_empty());
    assert!(!ui.get_detail_password_revealed());
    assert!(!ui.get_sidebar_drawer_open());
    assert!(!ui.get_compact_show_detail());
    let tray_locked = tray_status_from_ui(&ui);
    assert!(!tray_locked.unlocked);
    assert_eq!(tray_locked.sync_label, "Locked");

    ui.hide()?;
    Ok(())
}

fn render_merge_review() -> Result<(), Box<dyn std::error::Error>> {
    let mut vault = VaultService::new();
    vault.create_with_config(
        "Demo",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("demo"),
    );
    let root = vault.database()?.root.uuid;
    let mut first = Entry::new();
    first.set_plain_field(FIELD_TITLE, "Example account");
    first.set_plain_field(FIELD_USERNAME, "alex@example.org");
    first.set_plain_field(FIELD_URL, "https://example.org/login");
    let mut second = Entry::new();
    second.set_plain_field(FIELD_TITLE, "Example passkey");
    second.set_plain_field(FIELD_USERNAME, "alex@example.org");
    second.set_plain_field(FIELD_URL, "https://example.org");
    let keep = vault.add_entry(root, first)?;
    let remove = vault.add_entry(root, second)?;
    let dialog = mykeepass_slint_view::MergeDialog::new()?;
    let window = take_last_window()?;
    mykeepass_app::merge_ui::populate(&dialog, vault.preview_merge(keep, remove)?);
    assert_eq!(dialog.get_remaining(), 2);
    dialog.invoke_choose(0, 0);
    assert_eq!(dialog.get_remaining(), 2);
    dialog.invoke_choose(0, 2);
    dialog.invoke_choose(0, 1);
    assert_eq!(dialog.get_remaining(), 1);
    dialog.invoke_choose(1, 2);
    assert_eq!(dialog.get_remaining(), 0);
    dialog.show()?;
    capture("merge-review", &render(&window, 580, 460))?;
    dialog.hide()?;
    Ok(())
}
