//! MyKeePass desktop application entry point (Slint).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::cell::{Cell, RefCell};
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use mykeepass_app::cli::{CliCommand, VERSION, help_text, parse_args};
use mykeepass_app::{
    DialogWindows, clear_workspace_secrets, handle_event, handle_tray_action, idle_lock_due,
    native_window, show_and_focus_window, track_idle_activity, tray_status_from_ui, wire_callbacks,
};
use mykeepass_app_model::{
    AppCommand, AppController, ClipboardPort, ControllerConfig, sha256_text,
};
use mykeepass_desktop_config::resolve_desktop_paths;
use mykeepass_platform_desktop::clipboard::{ArboardClipboard, ClipboardBackend as _};
use mykeepass_platform_desktop::{
    DesktopBiometricGate, TRAY_ICON_PNG, TRAY_ICON_TEMPLATE_PNG, TrayAction, TrayController,
    TrayStatus, build_secret_store, decode_png_rgba,
};
use secrecy::{ExposeSecret as _, SecretString};
use slint::{CloseRequestResponse, ComponentHandle, Timer, TimerMode};

#[derive(Default)]
struct DesktopClipboard(ArboardClipboard);

impl ClipboardPort for DesktopClipboard {
    fn write_secret(&self, secret: &SecretString) -> Result<(), String> {
        self.0
            .set_text(secret.expose_secret())
            .map_err(|error| error.to_string())
    }

    fn read_text_sha256(&self) -> Result<Option<[u8; 32]>, String> {
        self.0
            .get_text()
            .map(|text| text.map(|text| sha256_text(&text)))
            .map_err(|error| error.to_string())
    }

    fn clear(&self) -> Result<(), String> {
        self.0.clear().map_err(|error| error.to_string())
    }
}

thread_local! {
    static ACTIVE_DIALOGS: RefCell<Option<Rc<DialogWindows>>> = const { RefCell::new(None) };
    static ACTIVE_TRAY: RefCell<Option<TrayController>> = const { RefCell::new(None) };
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let launch = match parse_args(&args) {
        Ok(CliCommand::Version) => {
            println!("mykeepass {VERSION}");
            return ExitCode::SUCCESS;
        }
        Ok(CliCommand::Help) => {
            println!("{}", help_text());
            return ExitCode::SUCCESS;
        }
        Ok(CliCommand::RunGui(opts)) => opts,
        Err(err) => {
            eprintln!("error: {err}\n\n{}", help_text());
            return ExitCode::from(2);
        }
    };

    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();

    if let Err(err) = run_gui(launch) {
        eprintln!("mykeepass failed: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn spawn_tray_async(
    ui: &mykeepass_slint_view::AppWindow,
    tray_active: &Rc<Cell<bool>>,
    start_hidden: bool,
) {
    let weak = ui.as_weak();
    let tray_active_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tray_active_flag_worker = Arc::clone(&tray_active_flag);
    let tray_active_ui = Rc::clone(tray_active);

    // Sync the AtomicBool -> Rc<Cell<bool>> inside the event loop callback below.
    let _ = std::thread::Builder::new()
        .name("mykeepass-tray-init".to_owned())
        .spawn(move || {
            let png = if cfg!(target_os = "macos") {
                TRAY_ICON_TEMPLATE_PNG
            } else {
                TRAY_ICON_PNG
            };
            let decoded = match decode_png_rgba(png) {
                Ok(icon) => icon,
                Err(err) => {
                    tracing::warn!(error = %err, "failed to decode tray icon PNG");
                    return;
                }
            };

            #[cfg(target_os = "linux")]
            let linux_tray = match TrayController::spawn_with_icon(&TrayStatus::default(), decoded)
            {
                Ok(ctrl) => ctrl,
                Err(err) => {
                    tracing::debug!(error = %err, "Linux tray init failed");
                    None
                }
            };

            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = weak.upgrade() else { return };
                let initial_status = tray_status_from_ui(&ui);

                #[cfg(target_os = "linux")]
                let controller = linux_tray.inspect(|ctrl| ctrl.update_status(&initial_status));

                #[cfg(not(target_os = "linux"))]
                let controller = match TrayController::spawn_with_icon(&initial_status, decoded) {
                    Ok(ctrl) => ctrl,
                    Err(err) => {
                        tracing::debug!(error = %err, "Desktop tray init failed");
                        None
                    }
                };

                let has_tray = controller.is_some();
                tray_active_flag_worker.store(has_tray, std::sync::atomic::Ordering::Release);
                ACTIVE_TRAY.with(|slot| {
                    *slot.borrow_mut() = controller;
                });
                if has_tray {
                    // Refresh status once after the native status bar finishes
                    // initial layout so macOS NSStatusItem's TrayTarget subview
                    // updates its frame from any initial 0x0 size.
                    let weak_refresh = ui.as_weak();
                    Timer::single_shot(Duration::from_millis(250), move || {
                        if let Some(ui) = weak_refresh.upgrade() {
                            let status = tray_status_from_ui(&ui);
                            ACTIVE_TRAY.with(|slot| {
                                if let Some(tray) = slot.borrow().as_ref() {
                                    tray.update_status(&status);
                                }
                            });
                        }
                    });
                }
                if !has_tray && start_hidden {
                    show_and_focus_window(&ui);
                }
            });
        });

    // Keep the Rc<Cell<bool>> synchronized with the tray init flag on window close.
    let tray_active_for_close = tray_active_ui;
    let tray_flag_for_close = tray_active_flag;
    let weak = ui.as_weak();
    ui.window().on_close_requested(move || {
        let keep_in_background = cfg!(target_os = "macos")
            || tray_active_for_close.get()
            || tray_flag_for_close.load(std::sync::atomic::Ordering::Acquire);
        if keep_in_background {
            if !cfg!(target_os = "macos") {
                tray_active_for_close.set(true);
            }
            ACTIVE_DIALOGS.with(|slot| {
                if let Some(dialogs) = slot.borrow().as_ref() {
                    dialogs.hide_all();
                }
            });
            mykeepass_app::hide_macos_app_for_background();
            CloseRequestResponse::HideWindow
        } else {
            if let Some(ui) = weak.upgrade() {
                ui.invoke_quit_app();
            }
            CloseRequestResponse::KeepWindowShown
        }
    });
}

#[allow(clippy::too_many_lines)]
fn run_gui(launch: mykeepass_app::cli::LaunchOptions) -> Result<(), Box<dyn std::error::Error>> {
    let ui = native_window()?;
    track_idle_activity(ui.window());
    let paths = resolve_desktop_paths(launch.data_dir);
    let paths_for_ui = paths.clone();
    let dialogs = Rc::new(DialogWindows::for_paths(&paths));
    ACTIVE_DIALOGS.with(|slot| {
        *slot.borrow_mut() = Some(Rc::clone(&dialogs));
    });

    let weak = ui.as_weak();
    let controller_slot: Arc<OnceLock<Weak<AppController>>> = Arc::new(OnceLock::new());
    let slot_for_sink = Arc::clone(&controller_slot);

    let secrets = build_secret_store(&paths);
    let mut config = ControllerConfig::new(paths, secrets);
    if !config.paths.is_isolated() {
        config.clipboard = Some(Arc::new(DesktopClipboard::default()));
        config.biometrics = Some(Arc::new(DesktopBiometricGate::new()));
    }
    let controller = Arc::new(AppController::new(
        config,
        Arc::new(move |event| {
            let weak = weak.clone();
            let slot = Arc::clone(&slot_for_sink);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                if let Some(ctrl) = slot.get().and_then(Weak::upgrade) {
                    ACTIVE_DIALOGS.with(|dialogs_cell| {
                        if let Some(dialogs) = dialogs_cell.borrow().as_ref() {
                            handle_event(&ui, &ctrl, dialogs, event);
                        }
                    });
                }
            });
        }),
    )?);
    let _ = controller_slot.set(Arc::downgrade(&controller));
    if !paths_for_ui.is_isolated()
        && let Some(handle) = controller.runtime_handle()
    {
        let owner = Arc::downgrade(&controller);
        handle.spawn(async move {
            if let Err(error) =
                mykeepass_platform_desktop::session_lock::watch_session_unlock(move |unlocked| {
                    if let Some(controller) = owner.upgrade() {
                        controller.set_os_session_unlocked(unlocked);
                    }
                })
                .await
            {
                tracing::debug!(%error, "OS session monitoring unavailable");
            }
        });
    }

    if let Some(vault_path) = launch.vault_path {
        ui.set_onboarding_create(false);
        ui.set_onboarding_webdav(false);
        ui.set_form_local_path(vault_path.display().to_string().into());
        ui.set_screen("onboarding".into());
    }

    wire_callbacks(&ui, &controller, &dialogs, &paths_for_ui);

    let tray_active = Rc::new(Cell::new(false));
    spawn_tray_async(&ui, &tray_active, launch.start_minimized);

    // Poll system tray actions and mirror live lock/sync state to the tray tooltip/menu.
    let tray_timer = Timer::default();
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(&controller);
        let last_status = RefCell::new(TrayStatus::default());
        #[cfg(target_os = "macos")]
        mykeepass_app::sync_macos_activation_state();
        tray_timer.start(TimerMode::Repeated, Duration::from_millis(150), move || {
            let Some(ui) = weak.upgrade() else { return };
            ACTIVE_DIALOGS.with(|slot| {
                if let Some(dialogs) = slot.borrow().as_ref() {
                    dialogs.prune_closed_browser_approvals();
                }
            });
            #[cfg(target_os = "macos")]
            {
                let became_active = mykeepass_app::poll_macos_activation_edge();
                if became_active && !ui.window().is_visible() {
                    let approval_active = ACTIVE_DIALOGS.with(|slot| {
                        slot.borrow()
                            .as_ref()
                            .is_some_and(|dialogs| dialogs.has_active_browser_approval())
                    });
                    if !approval_active {
                        show_and_focus_window(&ui);
                    }
                }
            }
            if ui.get_screen().as_str() == "workspace" {
                if ctrl.active_vault().is_none() {
                    clear_workspace_secrets(&ui);
                    ui.set_screen("startup".into());
                    ui.set_busy_message("Locking vault…".into());
                    ui.set_busy(true);
                    ACTIVE_DIALOGS.with(|slot| {
                        if let Some(dialogs) = slot.borrow().as_ref() {
                            dialogs.deny_browser_approvals();
                            dialogs.hide_all();
                        }
                    });
                } else if idle_lock_due(ui.get_settings_idle_mins().parse().unwrap_or(15)) {
                    ctrl.submit(AppCommand::IdleLockVault);
                }
            }
            let mut actions = Vec::new();
            let current_status = tray_status_from_ui(&ui);
            ACTIVE_TRAY.with(|slot| {
                if let Some(tray) = slot.borrow().as_ref() {
                    while let Some(action) = tray.try_recv() {
                        actions.push(action);
                    }
                    let mut prev = last_status.borrow_mut();
                    if *prev != current_status {
                        tray.update_status(&current_status);
                        *prev = current_status;
                    }
                }
            });
            for action in actions {
                if matches!(action, TrayAction::ToggleWindow) {
                    let was_visible = ui.window().is_visible();
                    handle_tray_action(&ui, &ctrl, action);
                    if was_visible && !ui.window().is_visible() {
                        ACTIVE_DIALOGS.with(|slot| {
                            if let Some(dialogs) = slot.borrow().as_ref() {
                                dialogs.hide_all();
                            }
                        });
                        mykeepass_app::hide_macos_app_for_background();
                    }
                } else {
                    handle_tray_action(&ui, &ctrl, action);
                }
            }
        });
    }

    controller.submit(AppCommand::LoadStartup { page: 0 });

    if !launch.start_minimized {
        ui.show()?;
    }

    let result = slint::run_event_loop_until_quit();
    tray_timer.stop();
    ACTIVE_TRAY.with(|slot| {
        *slot.borrow_mut() = None;
    });
    dialogs.shutdown_browser_bridge();
    dialogs.hide_all();
    ACTIVE_DIALOGS.with(|slot| {
        *slot.borrow_mut() = None;
    });
    drop(dialogs);
    drop(ui);
    if let Ok(ctrl) = Arc::try_unwrap(controller) {
        ctrl.shutdown(Duration::from_secs(5));
    }
    result?;
    Ok(())
}
