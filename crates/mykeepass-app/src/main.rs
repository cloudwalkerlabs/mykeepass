//! MyKeePass desktop application entry point (Slint).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::cell::RefCell;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use mykeepass_app::cli::{CliCommand, VERSION, help_text, parse_args};
use mykeepass_app::{DialogWindows, handle_event, native_window, wire_callbacks};
use mykeepass_app_model::{AppCommand, AppController, ControllerConfig};
use mykeepass_desktop_config::AppPaths;
use mykeepass_platform_desktop::build_secret_store;
use slint::ComponentHandle;

thread_local! {
    static ACTIVE_DIALOGS: RefCell<Option<Rc<DialogWindows>>> = const { RefCell::new(None) };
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

fn run_gui(launch: mykeepass_app::cli::LaunchOptions) -> Result<(), Box<dyn std::error::Error>> {
    let ui = native_window()?;
    let dialogs = Rc::new(DialogWindows::default());
    ACTIVE_DIALOGS.with(|slot| {
        *slot.borrow_mut() = Some(Rc::clone(&dialogs));
    });

    let weak = ui.as_weak();
    let controller_slot: Arc<OnceLock<Arc<AppController>>> = Arc::new(OnceLock::new());
    let slot_for_sink = Arc::clone(&controller_slot);

    let paths = AppPaths::resolve(launch.data_dir);
    let paths_for_ui = paths.clone();
    let secrets = build_secret_store(&paths);
    let controller = Arc::new(AppController::new(
        ControllerConfig::new(paths, secrets),
        Arc::new(move |event| {
            let weak = weak.clone();
            let slot = Arc::clone(&slot_for_sink);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                if let Some(ctrl) = slot.get() {
                    ACTIVE_DIALOGS.with(|dialogs_cell| {
                        if let Some(dialogs) = dialogs_cell.borrow().as_ref() {
                            handle_event(&ui, ctrl, dialogs, event);
                        }
                    });
                }
            });
        }),
    )?);
    let _ = controller_slot.set(Arc::clone(&controller));

    if let Some(vault_path) = launch.vault_path {
        ui.set_onboarding_create(false);
        ui.set_onboarding_webdav(false);
        ui.set_form_local_path(vault_path.display().to_string().into());
        ui.set_screen("onboarding".into());
    }

    wire_callbacks(&ui, &controller, &dialogs, &paths_for_ui);
    controller.submit(AppCommand::LoadStartup { page: 0 });

    let result = ui.run();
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
