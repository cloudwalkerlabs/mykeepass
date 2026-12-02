//! Isolated opt-in launcher; packaging continues to launch Iced.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::mpsc::{TrySendError, sync_channel};

use mykeepass_slint_app::load_startup_page;
use mykeepass_slint_view::{AppWindow, VaultRow};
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
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .select()?;
    let ui = AppWindow::new()?;
    let weak = ui.as_weak();
    let (requests, receiver) = sync_channel::<i32>(1);
    let worker = std::thread::Builder::new()
        .name("slint-startup".into())
        .spawn(move || {
            while let Ok(page) = receiver.recv() {
                let snapshot = load_startup_page(root.clone(), page);
                if weak
                    .upgrade_in_event_loop(move |ui| {
                        ui.set_busy(false);
                        match snapshot {
                            Ok(snapshot) => {
                                ui.set_error("".into());
                                ui.set_dark(snapshot.dark);
                                ui.set_registry_page(snapshot.page);
                                ui.set_registry_pages(snapshot.pages);
                                let rows: Vec<_> = snapshot
                                    .vaults
                                    .into_iter()
                                    .map(|(name, provider)| VaultRow {
                                        name: name.into(),
                                        provider: provider.into(),
                                    })
                                    .collect();
                                ui.set_vaults(std::rc::Rc::new(slint::VecModel::from(rows)).into());
                            }
                            Err(error) => ui.set_error(error.into()),
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        })?;
    let weak = ui.as_weak();
    let retry = requests.clone();
    ui.on_retry(move || {
        if let Some(ui) = weak.upgrade() {
            request_page(&ui, &retry, ui.get_registry_page());
        }
    });
    let weak = ui.as_weak();
    let pages = requests.clone();
    ui.on_change_page(move |page| {
        if let Some(ui) = weak.upgrade() {
            request_page(&ui, &pages, page);
        }
    });
    requests.try_send(0)?;
    let result = ui.run();
    // Drop the callback's sender before joining. The join happens after the UI
    // event loop ends, so filesystem completion cannot block an active window.
    drop(ui);
    drop(requests);
    worker.join().map_err(|_| "Startup worker failed")?;
    result?;
    Ok(())
}

// One in-flight worker request: page/retry callbacks only submit bounded work.
fn request_page(ui: &AppWindow, requests: &std::sync::mpsc::SyncSender<i32>, page: i32) {
    if ui.get_busy() {
        return;
    }
    match requests.try_send(page) {
        Ok(()) => {
            ui.set_error("".into());
            ui.set_busy(true);
        }
        Err(TrySendError::Full(_)) => {}
        Err(TrySendError::Disconnected(_)) => {
            ui.set_error("Startup worker stopped; restart the preview".into());
        }
    }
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
