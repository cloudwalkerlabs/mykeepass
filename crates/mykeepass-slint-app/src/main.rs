//! Isolated opt-in launcher; packaging continues to launch Iced.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use mykeepass_app_model::{AppCommand, AppController, ControllerConfig};
use mykeepass_desktop_config::AppPaths;
use mykeepass_slint_app::{IsolatedMemorySecrets, handle_event, native_window, wire_callbacks};
use slint::ComponentHandle;

fn data_dir(args: &[String]) -> Result<Option<PathBuf>, String> {
    match args {
        [flag] if flag == "--help" || flag == "-h" => Ok(None),
        [flag, path] if flag == "--data-dir" && !path.is_empty() => Ok(Some(path.into())),
        _ => Err("The migration preview requires --data-dir <DISPOSABLE_DIRECTORY>".into()),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let Some(root) = data_dir(&args)? else {
        println!(
            "mykeepass-slint --data-dir <DISPOSABLE_DIRECTORY>\nOpt-in migration preview; Iced remains the default."
        );
        return Ok(());
    };

    let ui = native_window()?;
    let weak = ui.as_weak();
    let controller_slot: Arc<OnceLock<Arc<AppController>>> = Arc::new(OnceLock::new());
    let slot_for_sink = Arc::clone(&controller_slot);

    let paths = AppPaths::resolve(Some(root));
    let secrets = Arc::new(IsolatedMemorySecrets::default());
    let controller = Arc::new(AppController::new(
        ControllerConfig::new(paths, secrets),
        Arc::new(move |event| {
            let weak = weak.clone();
            let slot = Arc::clone(&slot_for_sink);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                if let Some(ctrl) = slot.get() {
                    handle_event(&ui, ctrl, event);
                }
            });
        }),
    )?);
    let _ = controller_slot.set(Arc::clone(&controller));

    wire_callbacks(&ui, &controller);
    controller.submit(AppCommand::LoadStartup { page: 0 });

    let result = ui.run();
    drop(ui);
    drop(controller);
    result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launcher_requires_explicit_isolation() {
        assert!(data_dir(&[]).is_err());
        assert!(data_dir(&["--data-dir".into()]).is_err());
        assert!(data_dir(&["--data-dir".into(), String::new()]).is_err());
        assert_eq!(data_dir(&["--help".into()]), Ok(None));
        assert_eq!(
            data_dir(&["--data-dir".into(), "/tmp/disposable".into()]),
            Ok(Some("/tmp/disposable".into()))
        );
    }
}
