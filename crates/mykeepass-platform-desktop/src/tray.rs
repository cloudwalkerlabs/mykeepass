//! Cross-platform system tray icon & menu (`ksni` on Linux, `tray-icon` + `mundy`
//! on macOS/Windows) plus PNG RGBA icon decoding helpers.

use std::sync::mpsc;

use mykeepass_core::PlatformError;

/// Embedded PNG bytes for the desktop application window icon.
pub const WINDOW_ICON_PNG: &[u8] = include_bytes!("../../../assets/window_icon.png");

/// Embedded PNG bytes for the color system tray icon (Linux / Windows).
pub const TRAY_ICON_PNG: &[u8] = include_bytes!("../../../assets/tray_icon.png");

/// Embedded PNG bytes for the macOS monochrome template tray icon.
pub const TRAY_ICON_TEMPLATE_PNG: &[u8] = include_bytes!("../../../assets/tray_icon_template.png");

/// User actions emitted by the system tray icon or its context menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    /// Bring the main window to the foreground / unhide it.
    ShowWindow,
    /// Toggle the main window: bring to front if hidden/minimized/unfocused, or
    /// hide to the tray if already visible and focused.
    ToggleWindow,
    /// Immediately lock the currently unlocked vault.
    LockVault,
    /// Trigger an immediate WebDAV sync cycle.
    SyncNow,
    /// Quit the application cleanly.
    Quit,
}

/// Decoded RGBA8 bitmap data for window and tray icons.
#[derive(Debug, Clone)]
pub struct DecodedIcon {
    /// Pixel buffer in RGBA8 byte order (`width * height * 4` bytes).
    pub rgba: Vec<u8>,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

/// Decodes a PNG byte slice into RGBA8 pixels.
///
/// # Errors
/// Returns [`PlatformError::Backend`] if the PNG payload is invalid.
pub fn decode_png_rgba(png_bytes: &[u8]) -> Result<DecodedIcon, PlatformError> {
    let img = image::load_from_memory_with_format(png_bytes, image::ImageFormat::Png)
        .map_err(|e| PlatformError::Backend(format!("failed to decode PNG icon: {e}")))?
        .to_rgba8();
    let (width, height) = img.dimensions();
    Ok(DecodedIcon {
        rgba: img.into_raw(),
        width,
        height,
    })
}

/// Live state reflected in the system tray tooltip and menu items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayStatus {
    /// Whether a vault is currently unlocked.
    pub unlocked: bool,
    /// Human-readable sync state summary (e.g. `"Synced"`, `"Syncing..."`).
    pub sync_label: String,
}

impl Default for TrayStatus {
    fn default() -> Self {
        Self {
            unlocked: false,
            sync_label: "Locked".to_owned(),
        }
    }
}

/// Unhides and activates the macOS application so its window or approval dialog
/// comes to the foreground even when another app (such as Firefox) is focused.
///
/// Must be called on the main thread; no-op on non-macOS platforms.
pub fn activate_macos_app() {
    #[cfg(target_os = "macos")]
    {
        if let Some(mtm) = objc2::MainThreadMarker::new() {
            let app = objc2_app_kit::NSApplication::sharedApplication(mtm);
            app.unhide(None);
            #[allow(deprecated)]
            app.activateIgnoringOtherApps(true);
        }
    }
}

/// Hides the macOS application after its main window is closed to the background,
/// returning focus to the previously active app so a subsequent Dock icon click
/// triggers reactivation.
///
/// Must be called on the main thread; no-op on non-macOS platforms.
pub fn hide_macos_app() {
    #[cfg(target_os = "macos")]
    {
        if let Some(mtm) = objc2::MainThreadMarker::new() {
            let app = objc2_app_kit::NSApplication::sharedApplication(mtm);
            app.hide(None);
        }
    }
}

/// Returns whether the macOS application is currently the active foreground app.
///
/// Always returns `false` on non-macOS platforms.
#[must_use]
pub fn is_macos_app_active() -> bool {
    #[cfg(target_os = "macos")]
    {
        objc2::MainThreadMarker::new()
            .is_some_and(|mtm| objc2_app_kit::NSApplication::sharedApplication(mtm).isActive())
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Detects the OS dark-mode preference on macOS/Windows via `mundy` (returns
/// `None` on Linux where Iced's `linux-theme-detection` handles it natively).
#[must_use]
pub fn detect_system_dark_mode() -> Option<bool> {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        use mundy::{ColorScheme, Interest, Preferences};
        let prefs = Preferences::once_blocking(
            Interest::ColorScheme,
            std::time::Duration::from_millis(200),
        )?;
        match prefs.color_scheme {
            ColorScheme::Dark => Some(true),
            ColorScheme::Light => Some(false),
            ColorScheme::NoPreference => None,
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Async initial theme query. Construct on the native main thread; polling and
/// the optional platform wait do not block that thread.
pub struct ThemeQuery {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    stream: mundy::PreferencesStream,
}
impl ThemeQuery {
    /// Registers thread-affine native preference observation without waiting.
    #[must_use]
    pub fn on_main_thread() -> Self {
        Self {
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            stream: mundy::Preferences::stream(mundy::Interest::ColorScheme),
        }
    }
    /// Awaits initial theme metadata, with a bounded async timeout.
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    pub async fn read(self) -> Option<bool> {
        use futures_core::Stream as _;
        let mut stream = Box::pin(self.stream);
        let initial = std::future::poll_fn(|cx| stream.as_mut().poll_next(cx));
        match tokio::time::timeout(std::time::Duration::from_millis(200), initial)
            .await
            .ok()
            .flatten()?
            .color_scheme
        {
            mundy::ColorScheme::Dark => Some(true),
            mundy::ColorScheme::Light => Some(false),
            mundy::ColorScheme::NoPreference => None,
        }
    }

    /// Returns an immediately ready future where no native theme query is needed.
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    pub fn read(self) -> impl std::future::Future<Output = Option<bool>> {
        std::future::ready(None)
    }
}

/// Active desktop system tray controller.
///
/// Degrades gracefully in headless environments (e.g. `Xvfb` without a
/// `StatusNotifierWatcher`): [`TrayController::spawn`] returns `Ok(None)` when
/// no tray host is present.
pub struct TrayController {
    rx: mpsc::Receiver<TrayAction>,
    #[cfg(target_os = "linux")]
    handle: ksni::blocking::Handle<LinuxTray>,
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    icon: tray_icon::TrayIcon,
    #[cfg(target_os = "windows")]
    menu_ids: DesktopMenuIds,
}

impl std::fmt::Debug for TrayController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrayController").finish_non_exhaustive()
    }
}

impl TrayController {
    /// Spawns the platform system tray icon if supported by the current session.
    ///
    /// Returns `Ok(None)` if no tray daemon / watcher is available (such as under
    /// `Xvfb` or a minimal window manager).
    ///
    /// # Errors
    /// Returns [`PlatformError::Backend`] only on unexpected internal decoding errors.
    pub fn spawn(initial_status: &TrayStatus) -> Result<Option<Self>, PlatformError> {
        let png = if cfg!(target_os = "macos") {
            TRAY_ICON_TEMPLATE_PNG
        } else {
            TRAY_ICON_PNG
        };
        Self::spawn_with_icon(initial_status, decode_png_rgba(png)?)
    }

    /// Creates native tray handles from a worker-decoded bitmap. Call on the
    /// main thread on macOS/Windows; Linux setup may run on a worker.
    ///
    /// # Errors
    /// Returns a platform error if native icon creation fails.
    pub fn spawn_with_icon(
        initial_status: &TrayStatus,
        decoded: DecodedIcon,
    ) -> Result<Option<Self>, PlatformError> {
        #[cfg(target_os = "linux")]
        {
            Ok(spawn_linux_tray(initial_status.clone(), decoded))
        }
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            spawn_desktop_tray(initial_status, decoded)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = (initial_status, decoded);
            Ok(None)
        }
    }

    /// Updates the tray tooltip and enabled menu actions to match vault/sync state.
    pub fn update_status(&self, status: &TrayStatus) {
        #[cfg(target_os = "linux")]
        {
            let _ = self.handle.update(|tray| {
                tray.status = status.clone();
            });
        }
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            let tooltip = if status.unlocked {
                format!("MyKeePass — Unlocked ({})", status.sync_label)
            } else {
                "MyKeePass — Locked".to_owned()
            };
            let _ = self.icon.set_tooltip(Some(tooltip));
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = status;
        }
    }

    /// Polls for any pending [`TrayAction`] without blocking.
    #[must_use]
    pub fn try_recv(&self) -> Option<TrayAction> {
        #[cfg(target_os = "macos")]
        {
            while let Ok(event) = tray_icon::TrayIconEvent::receiver().try_recv() {
                if matches!(
                    event,
                    tray_icon::TrayIconEvent::Click {
                        button: tray_icon::MouseButton::Left | tray_icon::MouseButton::Right,
                        button_state: tray_icon::MouseButtonState::Down,
                        ..
                    }
                ) {
                    return Some(TrayAction::ToggleWindow);
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            while let Ok(event) = tray_icon::TrayIconEvent::receiver().try_recv() {
                if matches!(
                    event,
                    tray_icon::TrayIconEvent::Click {
                        button: tray_icon::MouseButton::Left,
                        button_state: tray_icon::MouseButtonState::Up,
                        ..
                    }
                ) {
                    return Some(TrayAction::ToggleWindow);
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            while let Ok(event) = tray_icon::menu::MenuEvent::receiver().try_recv() {
                if event.id == self.menu_ids.show {
                    return Some(TrayAction::ShowWindow);
                }
                if event.id == self.menu_ids.lock {
                    return Some(TrayAction::LockVault);
                }
                if event.id == self.menu_ids.sync {
                    return Some(TrayAction::SyncNow);
                }
                if event.id == self.menu_ids.quit {
                    return Some(TrayAction::Quit);
                }
            }
        }
        self.rx.try_recv().ok()
    }
}

#[cfg(target_os = "linux")]
struct LinuxTray {
    tx: mpsc::Sender<TrayAction>,
    status: TrayStatus,
    icon_argb: Vec<ksni::Icon>,
}

#[cfg(target_os = "linux")]
impl ksni::Tray for LinuxTray {
    fn id(&self) -> String {
        mykeepass_core::APP_ID.to_owned()
    }

    fn title(&self) -> String {
        if self.status.unlocked {
            format!("MyKeePass ({})", self.status.sync_label)
        } else {
            "MyKeePass (Locked)".to_owned()
        }
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.icon_argb.clone()
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send(TrayAction::ToggleWindow);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::{MenuItem, StandardItem};

        vec![
            StandardItem {
                label: "Show MyKeePass".into(),
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::ShowWindow);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Lock Vault".into(),
                enabled: self.status.unlocked,
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::LockVault);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Sync Now".into(),
                enabled: self.status.unlocked,
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::SyncNow);
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Quit".into(),
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::Quit);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

#[cfg(target_os = "linux")]
fn spawn_linux_tray(initial_status: TrayStatus, decoded: DecodedIcon) -> Option<TrayController> {
    use ksni::blocking::TrayMethods as _;

    let argb = rgba_to_argb32(decoded.rgba);
    let icon = ksni::Icon {
        width: i32::try_from(decoded.width).unwrap_or(0),
        height: i32::try_from(decoded.height).unwrap_or(0),
        data: argb,
    };

    let (tx, rx) = mpsc::channel();
    let tray = LinuxTray {
        tx,
        status: initial_status,
        icon_argb: vec![icon],
    };

    match tray.spawn() {
        Ok(handle) => Some(TrayController { rx, handle }),
        Err(err) => {
            tracing::debug!(error = %err, "Linux SNI system tray unavailable; continuing without tray");
            None
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn rgba_to_argb32(mut rgba: Vec<u8>) -> Vec<u8> {
    for pixel in rgba.as_chunks_mut::<4>().0 {
        pixel.rotate_right(1);
    }
    rgba
}

#[cfg(target_os = "windows")]
struct DesktopMenuIds {
    show: tray_icon::menu::MenuId,
    lock: tray_icon::menu::MenuId,
    sync: tray_icon::menu::MenuId,
    quit: tray_icon::menu::MenuId,
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn spawn_desktop_tray(
    initial_status: &TrayStatus,
    decoded: DecodedIcon,
) -> Result<Option<TrayController>, PlatformError> {
    use tray_icon::{Icon, TrayIconBuilder};

    let icon = Icon::from_rgba(decoded.rgba, decoded.width, decoded.height)
        .map_err(|e| PlatformError::Backend(format!("invalid tray icon bitmap: {e}")))?;

    let tooltip = if initial_status.unlocked {
        format!("MyKeePass — Unlocked ({})", initial_status.sync_label)
    } else {
        "MyKeePass — Locked".to_owned()
    };

    let mut builder = TrayIconBuilder::new().with_tooltip(tooltip).with_icon(icon);

    // On Windows, attach the full muda context menu (Win32 HMENU has no ObjC
    // class collision). On macOS, Slint 1.16.1 links muda 0.18 for MenuBar
    // while tray-icon 0.25 links muda 0.20; both register Objective-C classes
    // named `MudaMenuItem` / `MudaMenuDelegate` with incompatible ivar layouts,
    // so instantiating tray-icon's muda menu on macOS would panic at runtime.
    // Instead, macOS uses a monochrome template status-bar icon whose click
    // brings the window to front, alongside the native macOS MenuBar.
    #[cfg(target_os = "windows")]
    let menu_ids = {
        use tray_icon::menu::{Menu, MenuItem, PredefinedMenuItem};

        let show_item = MenuItem::new("Show MyKeePass", true, None);
        let lock_item = MenuItem::new("Lock Vault", true, None);
        let sync_item = MenuItem::new("Sync Now", true, None);
        let quit_item = MenuItem::new("Quit", true, None);

        let ids = DesktopMenuIds {
            show: show_item.id().clone(),
            lock: lock_item.id().clone(),
            sync: sync_item.id().clone(),
            quit: quit_item.id().clone(),
        };

        let menu = Menu::new();
        let _ = menu.append(&show_item);
        let _ = menu.append(&lock_item);
        let _ = menu.append(&sync_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&quit_item);
        builder = builder.with_menu(Box::new(menu));
        ids
    };

    #[cfg(target_os = "macos")]
    {
        builder = builder
            .with_icon_as_template(true)
            .with_menu_on_left_click(false);
    }

    let (_tx, rx) = mpsc::channel();
    match builder.build() {
        Ok(tray_icon) => Ok(Some(TrayController {
            rx,
            icon: tray_icon,
            #[cfg(target_os = "windows")]
            menu_ids,
        })),
        Err(err) => {
            tracing::debug!(error = %err, "system tray unavailable; continuing without tray");
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_icon_conversion_reuses_rgba_storage() {
        let rgba = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let allocation = rgba.as_ptr();
        let argb = super::rgba_to_argb32(rgba);
        assert_eq!(argb, [4, 1, 2, 3, 8, 5, 6, 7]);
        assert_eq!(argb.as_ptr(), allocation);
    }

    #[test]
    fn embedded_window_and_tray_icons_decode_as_rgba_pngs() -> Result<(), PlatformError> {
        let win = decode_png_rgba(WINDOW_ICON_PNG)?;
        assert!(win.width >= 32 && win.height >= 32);
        assert_eq!(win.rgba.len(), (win.width * win.height * 4) as usize);

        let tray = decode_png_rgba(TRAY_ICON_PNG)?;
        assert!(tray.width >= 16 && tray.height >= 16);
        assert_eq!(tray.rgba.len(), (tray.width * tray.height * 4) as usize);

        let tmpl = decode_png_rgba(TRAY_ICON_TEMPLATE_PNG)?;
        assert!(tmpl.width >= 16 && tmpl.height >= 16);
        Ok(())
    }
}
