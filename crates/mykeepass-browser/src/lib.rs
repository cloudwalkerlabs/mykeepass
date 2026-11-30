//! `keepassxc-browser` `NaCl` `crypto_box` protocol server and local IPC bridge.
//!
//! Part of the Desktop Shell tier.

use mykeepass_core::APP_ID;
use mykeepass_passkey::KPEX_PASSKEY_PREFIX;
use thiserror::Error;

/// Native messaging host identifier expected by the `keepassxc-browser` extension.
pub const NATIVE_MESSAGING_HOST_NAME: &str = "org.keepassxc.keepassxc_browser";

/// Root group `CustomData` key storing browser pairing associations.
pub const BROWSER_SETTINGS_CUSTOM_DATA_KEY: &str = "KeePassXC-Browser Settings";

/// Errors produced by the browser integration IPC server or `NaCl` protocol handler.
#[derive(Debug, Error)]
pub enum BrowserError {
    /// No unlocked vault is currently available to serve a browser request.
    #[error("vault is locked")]
    VaultLocked,
}

/// Returns static metadata identifying this browser protocol host.
#[must_use]
pub const fn host_identity() -> (&'static str, &'static str, &'static str) {
    (APP_ID, NATIVE_MESSAGING_HOST_NAME, KPEX_PASSKEY_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_name_matches_keepassxc_browser() {
        let (app_id, host_name, passkey_prefix) = host_identity();
        assert_eq!(app_id, "dev.fanchao.MyKeePass");
        assert_eq!(host_name, "org.keepassxc.keepassxc_browser");
        assert_eq!(passkey_prefix, "KPEX_PASSKEY_");
    }
}
