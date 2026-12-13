//! Desktop OS capability adapters implementing [`mykeepass_core`] traits and
//! desktop shell services (Linux, macOS, Windows).
//!
//! Part of the Desktop Shell tier — never imported by Portable Core crates or
//! `mykeepass-proxy`.

pub mod biometrics;
pub mod clipboard;
/// Shared config types, re-exported for existing desktop callers.
pub mod config {
    pub use mykeepass_desktop_config::*;
}
pub mod dialogs;
pub mod files;
pub mod keychain;
#[cfg(target_os = "linux")]
pub mod session_lock;
#[cfg(any(target_os = "macos", target_os = "windows"))]
#[path = "session_lock_native.rs"]
pub mod session_lock;
pub mod tray;

pub use crate::biometrics::{
    DesktopBiometricGate, MockBiometricGate, QuickUnlockChange, QuickUnlockEnrollment,
    QuickUnlockManager, QuickUnlockOperation, QuickUnlockStatus, UnavailableBiometricGate,
    UnsealedQuickCredentials,
};
pub use crate::clipboard::{
    ArboardClipboard, ClipboardBackend, ClipboardEvent, ClipboardManager, ClipboardOutcome,
    ClipboardService, ClipboardSession, ClipboardSnapshot, ClipboardTickOutcome, ClipboardUpdate,
    MemoryClipboard,
};
pub use crate::config::{
    AppConfig, AppPaths, DEFAULT_AUTO_LOCK_MINUTES, DEFAULT_CLIPBOARD_CLEAR_SECONDS, IdleTracker,
    MAX_RECENT_VAULTS, ThemePreference, WebDavAuthKind, WebDavSyncSettings, WebDavUploadMode,
};
pub use crate::dialogs::DesktopFileDialog;
pub use crate::files::{FileAccess, FileService, LocalFiles};
pub use crate::keychain::{
    FileSecretStore, MemorySecretStore, OsKeychainSecretStore, build_secret_store,
};
pub use crate::tray::{
    DecodedIcon, TRAY_ICON_PNG, TRAY_ICON_TEMPLATE_PNG, ThemeQuery, TrayAction, TrayController,
    TrayStatus, WINDOW_ICON_PNG, activate_macos_app, decode_png_rgba, detect_system_dark_mode,
    hide_macos_app, is_macos_app_active,
};

#[cfg(test)]
mod tests {
    use mykeepass_core::{BiometricGate, PlatformError};

    use super::*;

    #[test]
    fn unavailable_biometric_gate_reports_unavailable() {
        let gate = UnavailableBiometricGate;
        assert!(!gate.is_available());
        assert!(matches!(
            gate.verify("Unlock vault"),
            Err(PlatformError::Unavailable(_))
        ));
    }
}
