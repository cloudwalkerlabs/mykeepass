//! Native Messaging manifest installer for `org.keepassxc.keepassxc_browser.json`
//! across Firefox, Chrome, Chromium, Brave, Edge, and Vivaldi (Linux/macOS/Windows),
//! with KeePassXC coexistence detection and atomic backup/restore.

use std::path::{Path, PathBuf};

use mykeepass_kdbx::atomic_write;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{BrowserError, NATIVE_MESSAGING_HOST_NAME};

/// Filename of the Native Messaging host manifest.
pub const MANIFEST_FILENAME: &str = "org.keepassxc.keepassxc_browser.json";

/// Backup suffix used when preserving an existing (e.g. KeePassXC) manifest.
pub const BACKUP_SUFFIX: &str = ".mykeepass-backup";

/// Official `keepassxc-browser` Firefox extension ID.
pub const FIREFOX_EXTENSION_ID: &str = "keepassxc-browser@keepassxc.org";

/// Official `keepassxc-browser` Chromium/Chrome/Edge extension origins.
pub const CHROMIUM_ALLOWED_ORIGINS: &[&str] = &[
    "chrome-extension://oboonakemofpalcgghocfoadofidjkkk/",
    "chrome-extension://pdffhmdngciaglkoonimfcmckehcpafo/",
];

/// Supported desktop browsers for Native Messaging integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BrowserKind {
    /// Mozilla Firefox.
    Firefox,
    /// Google Chrome.
    Chrome,
    /// Chromium.
    Chromium,
    /// Brave Browser.
    Brave,
    /// Microsoft Edge.
    Edge,
    /// Vivaldi.
    Vivaldi,
}

impl BrowserKind {
    /// All supported browsers in display order.
    pub const ALL: &'static [Self] = &[
        Self::Firefox,
        Self::Chrome,
        Self::Chromium,
        Self::Brave,
        Self::Edge,
        Self::Vivaldi,
    ];

    /// Human-readable browser name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Firefox => "Firefox",
            Self::Chrome => "Google Chrome",
            Self::Chromium => "Chromium",
            Self::Brave => "Brave",
            Self::Edge => "Microsoft Edge",
            Self::Vivaldi => "Vivaldi",
        }
    }

    /// Returns `true` if this browser uses Firefox's `allowed_extensions` manifest schema.
    #[must_use]
    pub const fn is_firefox_schema(self) -> bool {
        matches!(self, Self::Firefox)
    }

    /// Returns the standard per-user Native Messaging Hosts directory relative to `home` / `config`.
    #[must_use]
    pub fn default_manifest_dir(self, home_dir: &Path, config_dir: &Path) -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            let _ = config_dir;
            let app_support = home_dir.join("Library").join("Application Support");
            match self {
                Self::Firefox => app_support.join("Mozilla").join("NativeMessagingHosts"),
                Self::Chrome => app_support
                    .join("Google")
                    .join("Chrome")
                    .join("NativeMessagingHosts"),
                Self::Chromium => app_support.join("Chromium").join("NativeMessagingHosts"),
                Self::Brave => app_support
                    .join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("NativeMessagingHosts"),
                Self::Edge => app_support
                    .join("Microsoft Edge")
                    .join("NativeMessagingHosts"),
                Self::Vivaldi => app_support.join("Vivaldi").join("NativeMessagingHosts"),
            }
        }
        #[cfg(target_os = "windows")]
        {
            let _ = home_dir;
            match self {
                Self::Firefox => config_dir
                    .join("MyKeePass")
                    .join("NativeMessagingHosts")
                    .join("firefox"),
                Self::Chrome => config_dir
                    .join("MyKeePass")
                    .join("NativeMessagingHosts")
                    .join("chrome"),
                Self::Chromium => config_dir
                    .join("MyKeePass")
                    .join("NativeMessagingHosts")
                    .join("chromium"),
                Self::Brave => config_dir
                    .join("MyKeePass")
                    .join("NativeMessagingHosts")
                    .join("brave"),
                Self::Edge => config_dir
                    .join("MyKeePass")
                    .join("NativeMessagingHosts")
                    .join("edge"),
                Self::Vivaldi => config_dir
                    .join("MyKeePass")
                    .join("NativeMessagingHosts")
                    .join("vivaldi"),
            }
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            match self {
                Self::Firefox => home_dir.join(".mozilla").join("native-messaging-hosts"),
                Self::Chrome => config_dir
                    .join("google-chrome")
                    .join("NativeMessagingHosts"),
                Self::Chromium => config_dir.join("chromium").join("NativeMessagingHosts"),
                Self::Brave => config_dir
                    .join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("NativeMessagingHosts"),
                Self::Edge => config_dir
                    .join("microsoft-edge")
                    .join("NativeMessagingHosts"),
                Self::Vivaldi => config_dir.join("vivaldi").join("NativeMessagingHosts"),
            }
        }
    }
}

/// Detected state of a browser's Native Messaging manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestState {
    /// No manifest is currently installed.
    NotInstalled,
    /// Manifest is installed and points to `mykeepass-proxy`.
    InstalledMyKeePass {
        /// Whether a previous (e.g. KeePassXC) manifest backup is available to restore.
        has_backup: bool,
    },
    /// Another password manager's manifest (such as KeePassXC) is installed.
    InstalledOther {
        /// Existing binary path configured in the manifest.
        existing_path: String,
        /// `true` if the existing manifest appears to belong to KeePassXC.
        is_keepassxc: bool,
    },
}

/// Summary status for a single browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserManifestStatus {
    /// Target browser.
    pub browser: BrowserKind,
    /// Full manifest file path.
    pub manifest_path: PathBuf,
    /// Current installation state.
    pub state: ManifestState,
}

/// Native Messaging manifest installer with injectable root directories so tests
/// never touch real user browser profiles.
#[derive(Debug, Clone)]
pub struct ManifestInstaller {
    home_dir: PathBuf,
    config_dir: PathBuf,
    proxy_binary: PathBuf,
}

impl ManifestInstaller {
    /// Creates an installer targeting custom `home_dir` and `config_dir` (for isolated tests).
    #[must_use]
    pub fn with_dirs(home_dir: PathBuf, config_dir: PathBuf, proxy_binary: PathBuf) -> Self {
        Self {
            home_dir,
            config_dir,
            proxy_binary,
        }
    }

    /// Creates an installer using the current user's standard directories and resolved `mykeepass-proxy` path.
    #[must_use]
    pub fn system_default(proxy_binary: PathBuf) -> Self {
        let home_dir = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let config_dir = dirs::config_dir().unwrap_or_else(|| home_dir.join(".config"));
        Self {
            home_dir,
            config_dir,
            proxy_binary,
        }
    }

    /// Returns the manifest path for `browser`.
    #[must_use]
    pub fn manifest_path(&self, browser: BrowserKind) -> PathBuf {
        browser
            .default_manifest_dir(&self.home_dir, &self.config_dir)
            .join(MANIFEST_FILENAME)
    }

    /// Returns the backup path for `browser`.
    #[must_use]
    pub fn backup_path(&self, browser: BrowserKind) -> PathBuf {
        browser
            .default_manifest_dir(&self.home_dir, &self.config_dir)
            .join(format!("{MANIFEST_FILENAME}{BACKUP_SUFFIX}"))
    }

    /// Inspects the installation state of all supported browsers.
    #[must_use]
    pub fn inspect_all(&self) -> Vec<BrowserManifestStatus> {
        BrowserKind::ALL
            .iter()
            .copied()
            .map(|b| self.inspect(b))
            .collect()
    }

    /// Inspects the installation state of a single browser.
    #[must_use]
    pub fn inspect(&self, browser: BrowserKind) -> BrowserManifestStatus {
        let manifest_path = self.manifest_path(browser);
        let backup_path = self.backup_path(browser);
        let has_backup = backup_path.exists();

        let state = match std::fs::read_to_string(&manifest_path) {
            Ok(content) => {
                let existing_path = serde_json::from_str::<Value>(&content)
                    .ok()
                    .and_then(|v| v.get("path").and_then(Value::as_str).map(str::to_owned))
                    .unwrap_or_default();
                if existing_path == self.proxy_binary.to_string_lossy()
                    || existing_path.contains("mykeepass-proxy")
                {
                    ManifestState::InstalledMyKeePass { has_backup }
                } else {
                    let is_keepassxc = existing_path.to_ascii_lowercase().contains("keepassxc");
                    ManifestState::InstalledOther {
                        existing_path,
                        is_keepassxc,
                    }
                }
            }
            Err(_) => ManifestState::NotInstalled,
        };

        BrowserManifestStatus {
            browser,
            manifest_path,
            state,
        }
    }

    /// Installs the `mykeepass-proxy` Native Messaging manifest for `browser`.
    ///
    /// If an existing manifest pointing to another binary (such as `keepassxc-proxy`)
    /// is present, it is backed up atomically before replacement so it can be restored later.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserError::Manifest`] if directory creation or atomic write fails.
    pub fn install(&self, browser: BrowserKind) -> Result<BrowserManifestStatus, BrowserError> {
        let manifest_path = self.manifest_path(browser);
        let backup_path = self.backup_path(browser);

        if let Some(parent) = manifest_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                BrowserError::Manifest(format!("failed to create manifest directory: {e}"))
            })?;
        }

        // Coexistence protection: back up any existing non-MyKeePass manifest before overwriting.
        if let ManifestState::InstalledOther { .. } = self.inspect(browser).state
            && let Ok(existing_bytes) = std::fs::read(&manifest_path)
        {
            atomic_write(&backup_path, &existing_bytes).map_err(|e| {
                BrowserError::Manifest(format!("failed to back up existing manifest: {e}"))
            })?;
        }

        let json_val = build_manifest_json(browser, &self.proxy_binary);
        let bytes = serde_json::to_vec_pretty(&json_val)
            .map_err(|e| BrowserError::Manifest(format!("failed to serialize manifest: {e}")))?;
        atomic_write(&manifest_path, &bytes)
            .map_err(|e| BrowserError::Manifest(format!("failed to write manifest: {e}")))?;

        Ok(self.inspect(browser))
    }

    /// Uninstalls the MyKeePass manifest for `browser`, restoring any backed-up KeePassXC
    /// manifest if present.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserError::Manifest`] if filesystem removal or restore fails.
    pub fn uninstall_or_restore(
        &self,
        browser: BrowserKind,
    ) -> Result<BrowserManifestStatus, BrowserError> {
        let manifest_path = self.manifest_path(browser);
        let backup_path = self.backup_path(browser);

        if backup_path.exists() {
            let backup_bytes = std::fs::read(&backup_path).map_err(|e| {
                BrowserError::Manifest(format!("failed to read manifest backup: {e}"))
            })?;
            atomic_write(&manifest_path, &backup_bytes).map_err(|e| {
                BrowserError::Manifest(format!("failed to restore manifest backup: {e}"))
            })?;
            std::fs::remove_file(&backup_path).map_err(|e| {
                BrowserError::Manifest(format!("failed to remove restored backup file: {e}"))
            })?;
        } else if manifest_path.exists() {
            std::fs::remove_file(&manifest_path)
                .map_err(|e| BrowserError::Manifest(format!("failed to remove manifest: {e}")))?;
        }

        Ok(self.inspect(browser))
    }
}

/// Builds the JSON manifest object for `browser` pointing to `proxy_binary`.
#[must_use]
pub fn build_manifest_json(browser: BrowserKind, proxy_binary: &Path) -> Value {
    let path_str = proxy_binary.to_string_lossy().into_owned();
    if browser.is_firefox_schema() {
        json!({
            "name": NATIVE_MESSAGING_HOST_NAME,
            "description": "MyKeePass integration with native messaging support",
            "path": path_str,
            "type": "stdio",
            "allowed_extensions": [FIREFOX_EXTENSION_ID]
        })
    } else {
        json!({
            "name": NATIVE_MESSAGING_HOST_NAME,
            "description": "MyKeePass integration with native messaging support",
            "path": path_str,
            "type": "stdio",
            "allowed_origins": CHROMIUM_ALLOWED_ORIGINS
        })
    }
}
