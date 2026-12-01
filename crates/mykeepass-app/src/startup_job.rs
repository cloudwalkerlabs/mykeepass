//! Deferred config and bitmap loading; native handle creation stays thread-affine.
use crate::state::Message;
use iced::{Task, window};
#[cfg(not(target_os = "linux"))]
use mykeepass_platform_desktop::DecodedIcon;
use mykeepass_platform_desktop::{
    AppConfig, TRAY_ICON_PNG, TRAY_ICON_TEMPLATE_PNG, WINDOW_ICON_PNG, decode_png_rgba,
};
#[cfg(target_os = "linux")]
use mykeepass_platform_desktop::{TrayController, TrayStatus};
use std::sync::{Arc, Mutex};

#[derive(Default)]
pub(crate) struct StartupState {
    pub loaded: bool,
    pub active: Option<u64>,
    pub next_id: u64,
    pub error: Option<String>,
}

pub(crate) fn load_config(path: &std::path::Path) -> Result<AppConfig, String> {
    AppConfig::load(path).map_err(|e| e.to_string())
}

pub(crate) fn config_task(
    id: u64,
    path: std::path::PathBuf,
    loader: impl FnOnce(&std::path::Path) -> Result<AppConfig, String> + Send + 'static,
) -> Task<Message> {
    Task::perform(
        async move {
            tokio::task::spawn_blocking(move || loader(&path))
                .await
                .unwrap_or_else(|_| Err("Startup worker failed; try again".into()))
        },
        move |result| Message::StartupConfigLoaded(id, result),
    )
}

pub(crate) struct NativeAssets {
    pub window_icon: window::Icon,
    #[cfg(not(target_os = "linux"))]
    pub tray_icon: DecodedIcon,
    #[cfg(target_os = "linux")]
    pub tray: Option<TrayController>,
}

/// One-consumer native startup result. Cloning messages shares fixed bitmaps and
/// native metadata rather than duplicating handles or invoking native APIs.
#[derive(Clone)]
pub struct NativeStartup(pub(crate) Arc<Mutex<Option<NativeAssets>>>);
impl std::fmt::Debug for NativeStartup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeStartup")
    }
}
impl NativeStartup {
    pub(crate) fn load() -> Result<Self, String> {
        let decoded = decode_png_rgba(WINDOW_ICON_PNG).map_err(|e| e.to_string())?;
        let window_icon = window::icon::from_rgba(decoded.rgba, decoded.width, decoded.height)
            .map_err(|e| e.to_string())?;
        let png = if cfg!(target_os = "macos") {
            TRAY_ICON_TEMPLATE_PNG
        } else {
            TRAY_ICON_PNG
        };
        let decoded = decode_png_rgba(png).map_err(|e| e.to_string())?;
        #[cfg(target_os = "linux")]
        let assets = NativeAssets {
            window_icon,
            tray: TrayController::spawn_with_icon(&TrayStatus::default(), decoded)
                .map_err(|e| e.to_string())?,
        };
        #[cfg(not(target_os = "linux"))]
        let assets = NativeAssets {
            window_icon,
            tray_icon: decoded,
        };
        Ok(Self(Arc::new(Mutex::new(Some(assets)))))
    }
}
