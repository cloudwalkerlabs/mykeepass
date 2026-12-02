//! Real Slint software rendering with no display, tray, keychain or clipboard.
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use mykeepass_app::{apply_workspace_page, clear_workspace_secrets};
use mykeepass_app_model::{ProjectionCache, ProjectionRequest};
use mykeepass_core::{MasterCredentials, VaultService};
use mykeepass_kdbx::{
    DatabaseConfig, Entry, EntryValue, FIELD_NOTES, FIELD_PASSWORD, FIELD_TITLE, FIELD_URL,
    FIELD_USERNAME,
};
use mykeepass_slint_view::{AppWindow, VaultRow};
use secrecy::SecretString;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use slint::{ComponentHandle, PhysicalSize, Rgb8Pixel, SharedPixelBuffer};
use zeroize::Zeroizing;

thread_local! {
    static RENDER_TIME: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

struct IsolatedDisplay(Rc<MinimalSoftwareWindow>);
impl Platform for IsolatedDisplay {
    fn duration_since_start(&self) -> Duration {
        RENDER_TIME.get()
    }

    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.0.clone())
    }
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
        slint::platform::WindowEvent::PointerPressed {
            position,
            button: slint::platform::PointerEventButton::Left,
        },
        slint::platform::WindowEvent::PointerReleased {
            position,
            button: slint::platform::PointerEventButton::Left,
        },
    ] {
        ui.window().dispatch_event(event);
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
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(IsolatedDisplay(window.clone())))?;
    let ui = AppWindow::new()?;
    ui.show()?;

    // 1. S0 startup states
    let loading = render(&window, 1100, 740);
    capture("loading", &loading)?;
    ui.set_busy(false);
    let welcome = render(&window, 1100, 740);
    assert_ne!(loading.as_bytes(), welcome.as_bytes());
    capture("welcome", &welcome)?;

    // Top toolbar About button opens AboutSlint
    click(&ui, 1034.0, 94.0);
    assert!(
        ui.get_about_visible(),
        "About button must be reachable by pointer"
    );
    let about = render(&window, 1100, 740);
    assert_ne!(welcome.as_bytes(), about.as_bytes());
    capture("about", &about)?;
    ui.set_about_visible(false);

    ui.set_dark(true);
    let dark = render(&window, 1100, 740);
    assert_ne!(welcome.as_bytes(), dark.as_bytes());
    capture("welcome-dark", &dark)?;
    capture("minimum-dark", &render(&window, 920, 620))?;

    ui.set_dark(false);
    let rows = vec![
        VaultRow {
            id: "11111111-1111-4111-8111-111111111111".into(),
            name: "Personal · disposable fixture".into(),
            provider: "Local file · offline copy".into(),
            offline_present: true,
            pending: false,
        },
        VaultRow {
            id: "22222222-2222-4222-8222-222222222222".into(),
            name: "Shared · disposable fixture".into(),
            provider: "WebDAV · offline copy".into(),
            offline_present: true,
            pending: true,
        },
    ];
    ui.set_vaults(Rc::new(slint::VecModel::from(rows)).into());
    capture("registry", &render(&window, 1100, 740))?;
    capture("minimum", &render(&window, 920, 620))?;

    ui.set_registry_pages(2);
    let pages = Rc::new(RefCell::new(Vec::new()));
    let observed = pages.clone();
    ui.on_change_page(move |page| observed.borrow_mut().push(page));
    capture("registry-pages", &render(&window, 1100, 740))?;
    for (x, expected) in [(75.0, Vec::new()), (1039.0, vec![1])] {
        click(&ui, x, 655.0);
        assert_eq!(*pages.borrow(), expected);
    }
    ui.set_registry_page(1);
    render(&window, 1100, 740);
    click(&ui, 1039.0, 655.0);
    assert_eq!(*pages.borrow(), [1]);
    click(&ui, 75.0, 655.0);
    assert_eq!(*pages.borrow(), [1, 0]);
    capture("registry-pages-minimum", &render(&window, 920, 620))?;

    ui.set_error("Invalid registry data. Repair the disposable fixture and retry.".into());
    let error = render(&window, 1100, 740);
    assert_ne!(welcome.as_bytes(), error.as_bytes());
    capture("startup-error", &error)?;
    ui.set_error("".into());

    // 2. S1 Onboarding Create screen
    ui.set_screen("onboarding".into());
    ui.set_onboarding_create(true);
    ui.set_onboarding_webdav(false);
    ui.set_form_vault_name("Personal Vault".into());
    ui.set_form_local_path("/tmp/disposable/personal.kdbx".into());
    let onboarding = render(&window, 1160, 760);
    assert_ne!(welcome.as_bytes(), onboarding.as_bytes());
    capture("s1-onboarding-create", &onboarding)?;

    // 3. S1 Returning vault Unlock screen
    ui.set_screen("unlock".into());
    ui.set_selected_vault_name("Personal · disposable fixture".into());
    ui.set_selected_vault_provider("Local file · offline copy".into());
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
        plain("Y3JlZC1pZC0wMTIzNDU2Nzg5YWJjZGVm"),
    );
    github.set_field(
        "KPEX_PASSKEY_PRIVATE_KEY_PEM",
        plain("-----BEGIN PRIVATE KEY-----MUST_NOT_APPEAR-----END PRIVATE KEY-----"),
    );
    github.set_field("Recovery Hint", plain("Stored in offline safe #2"));
    let github_uuid = vault.add_entry(work_uuid, github)?;
    // Update once to generate a real history snapshot for S2 inspector rendering.
    vault.update_entry(github_uuid, |entry| {
        entry.set_field(FIELD_PASSWORD, protected("S3cur3-Passphrase-42-Rotated!"));
    })?;
    vault.attach_file(github_uuid, "recovery-codes.txt", vec![b'x'; 2048], false)?;

    // Entry 2: Banking login
    let mut bank = Entry::new();
    bank.set_field(FIELD_TITLE, plain("Pacific Credit Union"));
    bank.set_field(FIELD_USERNAME, plain("member-90421"));
    bank.set_field(FIELD_PASSWORD, protected("Bank-Secret-99"));
    bank.set_field(FIELD_URL, plain("https://banking.pacific.example/login"));
    vault.add_entry(finance_uuid, bank)?;

    let mut cache = ProjectionCache::default();
    let page = ProjectionRequest::initial().build_page(&vault, &mut cache)?;

    ui.set_vault_provider_label("Local file · offline copy".into());
    ui.set_notice("Vault unlocked".into());
    apply_workspace_page(&ui, &page);
    ui.set_screen("workspace".into());

    assert!(ui.get_has_selected_entry());
    assert!(!ui.get_detail_password_revealed());

    let ws_light = render(&window, 1160, 760);
    capture("s1-workspace-light", &ws_light)?;

    ui.set_dark(true);
    let ws_dark = render(&window, 1160, 760);
    assert_ne!(ws_light.as_bytes(), ws_dark.as_bytes());
    capture("s1-workspace-dark", &ws_dark)?;

    ui.set_dark(false);
    let ws_min = render(&window, 920, 620);
    capture("s1-workspace-minimum", &ws_min)?;

    // 5. S2 Editing & Tools rendered states
    // 5a. History & Attachments inspector
    let hist_shot = render(&window, 1160, 760);
    capture("s2-history-attachments", &hist_shot)?;

    // 5b. Entry editor panel
    ui.set_editing_entry(true);
    ui.set_editor_is_new(false);
    ui.set_editor_title("GitHub Cloudwalker".into());
    ui.set_editor_username("dev@cloudwalkerlabs.example".into());
    ui.set_editor_password("S3cur3-Passphrase-42-Rotated!".into());
    ui.set_editor_url("https://github.com/organizations/cloudwalkerlabs".into());
    ui.set_editor_tags("work; passkey; git".into());
    ui.set_editor_notes("Primary developer account with WebAuthn passkey.".into());
    let editor_shot = render(&window, 1160, 760);
    assert_ne!(hist_shot.as_bytes(), editor_shot.as_bytes());
    capture("s2-entry-editor", &editor_shot)?;

    // 5c. Password & Passphrase Generator modal
    ui.set_generator_visible(true);
    ui.set_generator_passphrase(true);
    ui.set_generator_output("copper-velvet-harbor-quartz-lantern-74".into());
    ui.set_generator_entropy("84 bits entropy".into());
    let gen_shot = render(&window, 1160, 760);
    assert_ne!(editor_shot.as_bytes(), gen_shot.as_bytes());
    capture("s2-generator", &gen_shot)?;
    ui.set_generator_visible(false);
    ui.set_editing_entry(false);

    // 5d. Legacy KDBX 3.1 upgrade banner
    ui.set_vault_is_legacy(true);
    ui.set_vault_format("KDBX 3.1".into());
    let legacy_shot = render(&window, 1160, 760);
    capture("s2-legacy-upgrade", &legacy_shot)?;
    ui.set_vault_is_legacy(false);
    ui.set_vault_format("KDBX 4.1".into());

    // 6. S3 Storage, Clipboard & Settings rendered states
    ui.set_clipboard_owned(true);
    ui.set_clipboard_banner("Password copied · auto-clears in 30s".into());
    let clip_shot = render(&window, 1160, 760);
    capture("s3-clipboard-status", &clip_shot)?;
    ui.set_clipboard_owned(false);
    ui.set_clipboard_banner("".into());

    ui.set_settings_visible(true);
    ui.set_settings_tab(0);
    ui.set_biometric_available(true);
    ui.set_biometric_enrolled(false);
    ui.set_biometric_status("Biometrics available · not enrolled for this vault".into());
    let settings_gen = render(&window, 1160, 760);
    capture("s3-settings-general", &settings_gen)?;

    ui.set_settings_tab(1);
    ui.set_settings_show_advanced(false);
    ui.set_settings_new_storage_path("/tmp/disposable/cloud-sync/personal.kdbx".into());
    let settings_storage = render(&window, 1160, 760);
    assert_ne!(settings_gen.as_bytes(), settings_storage.as_bytes());
    capture("s3-settings-storage", &settings_storage)?;

    // 7. Phase 4 Browser Settings tab (manifest installer with KeePassXC coexistence)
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
        mykeepass_app::browser_ui::apply_manifest_statuses(&ui, &statuses);
        ui.set_settings_browser_enabled(true);
        ui.set_settings_tab(2);
        let settings_browser = render(&window, 1160, 760);
        assert_ne!(settings_storage.as_bytes(), settings_browser.as_bytes());
        capture("p4-browser-settings", &settings_browser)?;
    }
    ui.set_settings_visible(false);

    // 7b. Phase 4 Passkey Sign-In Approval Modal & queue resolution
    {
        let mut queue = mykeepass_app::browser_ui::BrowserApprovalQueue::default();
        let cand_uuid = uuid::Uuid::from_bytes([0x22; 16]);
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        queue.enqueue(
            &ui,
            mykeepass_browser::PendingApprovalEnvelope {
                request: mykeepass_browser::ApprovalRequest::PasskeyGet {
                    origin: "https://github.com".to_owned(),
                    rp_id: "github.com".to_owned(),
                    candidates: vec![mykeepass_browser::PasskeyCandidate {
                        entry_uuid: cand_uuid,
                        title: "GitHub Passkey Login".to_owned(),
                        relying_party: "github.com".to_owned(),
                        username: "octocat".to_owned(),
                    }],
                },
                respond: tx,
            },
        );
        assert!(ui.get_browser_approval_visible());
        let passkey_modal = render(&window, 1160, 760);
        capture("p4-passkey-approval", &passkey_modal)?;

        queue.approve_active(&ui);
        assert!(!ui.get_browser_approval_visible());
        let decision = rx.try_recv()?;
        assert_eq!(
            decision,
            mykeepass_browser::ApprovalDecision::ApprovedPasskey {
                entry_uuid: cand_uuid
            }
        );

        // Pending approval must be denied on lock
        let (tx2, mut rx2) = tokio::sync::oneshot::channel();
        queue.enqueue(
            &ui,
            mykeepass_browser::PendingApprovalEnvelope {
                request: mykeepass_browser::ApprovalRequest::Associate {
                    client_id: "firefox-123".to_owned(),
                    suggested_name: "Firefox".to_owned(),
                },
                respond: tx2,
            },
        );
        queue.deny_all(&ui);
        assert!(!ui.get_browser_approval_visible());
        assert_eq!(rx2.try_recv()?, mykeepass_browser::ApprovalDecision::Denied);
    }

    // Locking clears all secrets and models from the Slint view.
    clear_workspace_secrets(&ui);
    assert!(!ui.get_has_selected_entry());
    assert!(!ui.get_editing_entry());
    assert!(ui.get_editor_password().is_empty());
    assert!(ui.get_generator_output().is_empty());
    assert!(ui.get_detail_password().is_empty());
    assert!(!ui.get_detail_password_revealed());

    ui.hide()?;
    Ok(())
}
