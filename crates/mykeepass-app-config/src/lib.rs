//! Platform-agnostic application paths, non-secret JSON configuration persistence,
//! and idle auto-lock tracking.
//!
//! This crate intentionally has no `dirs` or desktop-environment dependencies so
//! desktop, Android, and future iOS shells can supply their own platform directories.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use mykeepass_core::PlatformError;
use mykeepass_kdbx::atomic_write;
use serde::{Deserialize, Serialize};

/// Maximum number of recent vault paths remembered in config.
pub const MAX_RECENT_VAULTS: usize = 8;

/// Default idle auto-lock timeout in minutes.
pub const DEFAULT_AUTO_LOCK_MINUTES: u64 = 15;

/// Default clipboard auto-clear timeout in seconds.
pub const DEFAULT_CLIPBOARD_CLEAR_SECONDS: u64 = 25;

/// Resolved filesystem locations for config, rolling backups, and optional isolated secret store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    /// Root directory for configuration and metadata.
    pub config_dir: PathBuf,
    /// Directory where rolling pre-save / pre-merge vault backups are stored.
    pub backup_dir: PathBuf,
    /// Private encrypted working copies and registry, in app-local data.
    pub managed_dir: PathBuf,
    /// Path to the JSON configuration file.
    pub config_file: PathBuf,
    /// When `--data-dir` (or isolated test mode) is specified, secrets use an isolated local file
    /// store at this path instead of touching the host's real OS Keychain / Keystore.
    pub isolated_secrets_file: Option<PathBuf>,
}

impl AppPaths {
    /// Constructs strictly isolated paths inside `data_dir`.
    ///
    /// ALL state (config, backups, managed copies, and secrets) stays inside
    /// `data_dir` so tests and development runs never touch real user config or
    /// OS Keychain / Keystore entries.
    #[must_use]
    pub fn from_data_dir(data_dir: PathBuf) -> Self {
        let config_file = data_dir.join("config.json");
        let backup_dir = data_dir.join("backups");
        let managed_dir = data_dir.join("vaults");
        let isolated_secrets_file = Some(data_dir.join("secrets.json"));
        Self {
            config_dir: data_dir,
            backup_dir,
            managed_dir,
            config_file,
            isolated_secrets_file,
        }
    }

    /// Constructs non-isolated paths from platform-provided application directories.
    ///
    /// Desktop shells resolve `config_dir` and `data_dir` via `mykeepass-desktop-config`;
    /// Android supplies `Context.getFilesDir()`, and future iOS shells supply the shared
    /// App Group container URL (`group.dev.fanchao.MyKeePass`).
    #[must_use]
    pub fn from_app_dirs(config_dir: PathBuf, data_dir: &Path) -> Self {
        let config_file = config_dir.join("config.json");
        let backup_dir = data_dir.join("backups");
        let managed_dir = data_dir.join("vaults");
        Self {
            config_dir,
            backup_dir,
            managed_dir,
            config_file,
            isolated_secrets_file: None,
        }
    }

    /// Returns `true` when running in isolated `--data-dir` mode.
    #[must_use]
    pub const fn is_isolated(&self) -> bool {
        self.isolated_secrets_file.is_some()
    }
}

/// UI color theme preference.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemePreference {
    /// Follow the operating system's light/dark theme.
    #[default]
    System,
    /// Always use the light theme.
    Light,
    /// Always use the dark theme.
    Dark,
}

impl ThemePreference {
    /// All selectable options for UI pickers.
    pub const ALL: &'static [Self] = &[Self::System, Self::Light, Self::Dark];
}

impl std::fmt::Display for ThemePreference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::System => f.write_str("System"),
            Self::Light => f.write_str("Light"),
            Self::Dark => f.write_str("Dark"),
        }
    }
}

/// Selected WebDAV authentication scheme (passwords/tokens are NEVER stored in config JSON).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebDavAuthKind {
    /// No authentication.
    None,
    /// Auto-negotiate Digest / Basic (recommended).
    #[default]
    Auto,
    /// HTTP Basic authentication / App Password.
    Basic,
    /// HTTP Digest authentication (MD5 / SHA-256).
    Digest,
    /// HTTP Bearer token.
    Bearer,
}

impl WebDavAuthKind {
    /// All selectable auth schemes for UI pickers.
    pub const ALL: &'static [Self] = &[
        Self::Auto,
        Self::Basic,
        Self::Digest,
        Self::Bearer,
        Self::None,
    ];
}

impl std::fmt::Display for WebDavAuthKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Auto => f.write_str("Auto (Digest / Basic)"),
            Self::Basic => f.write_str("Basic / App Password"),
            Self::Digest => f.write_str("Digest"),
            Self::Bearer => f.write_str("Bearer Token"),
        }
    }
}

/// Selected WebDAV atomic upload strategy.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebDavUploadMode {
    /// Direct conditional `PUT` with `If-Match` / `If-None-Match: *`.
    #[default]
    DirectPut,
    /// Write to sibling temporary file then WebDAV `MOVE`.
    TempPutThenMove,
}

impl WebDavUploadMode {
    /// All selectable upload strategies for UI pickers.
    pub const ALL: &'static [Self] = &[Self::DirectPut, Self::TempPutThenMove];
}

impl std::fmt::Display for WebDavUploadMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DirectPut => f.write_str("Direct PUT (ETag If-Match)"),
            Self::TempPutThenMove => f.write_str("Temp PUT + MOVE"),
        }
    }
}

/// Non-secret WebDAV sync settings persisted in `config.json`.
///
/// Passwords and bearer tokens are stored exclusively in [`mykeepass_core::SecretStore`]
/// under `credential_key`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebDavSyncSettings {
    /// Whether automatic background WebDAV sync is enabled.
    pub enabled: bool,
    /// Base URL of the WebDAV collection (e.g. `https://cloud.example.com/remote.php/dav/files/alice/`).
    pub base_url: String,
    /// Relative path to the `.kdbx` vault on the WebDAV server (e.g. `vault.kdbx`).
    pub remote_path: String,
    /// Selected authentication scheme.
    pub auth_kind: WebDavAuthKind,
    /// Username (when using Basic, Digest, or Auto).
    pub username: String,
    /// Atomic upload strategy.
    pub upload_strategy: WebDavUploadMode,
    /// Optional path to a PEM-encoded custom root CA certificate.
    pub custom_ca_path: Option<PathBuf>,
    /// Trust ONLY the configured custom root CA certificate.
    pub pin_custom_ca_only: bool,
    /// Legacy persisted option. When set, the connection requires repair.
    pub accept_invalid_certs: bool,
    /// Periodic background polling interval in seconds (default 300s = 5m).
    pub poll_interval_secs: u64,
    /// Logical key inside [`mykeepass_core::SecretStore`] holding the WebDAV password/token.
    pub credential_key: String,
}

impl std::fmt::Debug for WebDavSyncSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavSyncSettings")
            .field("enabled", &self.enabled)
            .field("auth_kind", &self.auth_kind)
            .field("upload_strategy", &self.upload_strategy)
            .finish_non_exhaustive()
    }
}

impl Default for WebDavSyncSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: String::new(),
            remote_path: "vault.kdbx".to_owned(),
            auth_kind: WebDavAuthKind::Auto,
            username: String::new(),
            upload_strategy: WebDavUploadMode::DirectPut,
            custom_ca_path: None,
            pin_custom_ca_only: false,
            accept_invalid_certs: false,
            poll_interval_secs: 300,
            credential_key: "webdav:primary".to_owned(),
        }
    }
}

/// Non-secret application configuration stored in `<config_dir>/config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    /// Recently opened vault file paths (most recent first).
    #[serde(skip)]
    pub recent_vaults: Vec<PathBuf>,
    /// Most recently opened vault path.
    #[serde(skip)]
    pub last_vault: Option<PathBuf>,
    /// Idle auto-lock timeout in minutes (`0` disables idle auto-lock).
    pub auto_lock_minutes: u64,
    /// Clipboard auto-clear delay in seconds (`0` disables auto-clear).
    pub clipboard_clear_seconds: u64,
    /// Preferred UI color theme.
    pub theme: ThemePreference,
    /// Whether the `keepassxc-browser` local IPC host is enabled.
    pub browser_integration_enabled: bool,
    /// WebDAV background sync settings.
    #[serde(skip)]
    pub webdav: WebDavSyncSettings,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            recent_vaults: Vec::new(),
            last_vault: None,
            auto_lock_minutes: DEFAULT_AUTO_LOCK_MINUTES,
            clipboard_clear_seconds: DEFAULT_CLIPBOARD_CLEAR_SECONDS,
            theme: ThemePreference::System,
            browser_integration_enabled: false,
            webdav: WebDavSyncSettings::default(),
        }
    }
}

impl AppConfig {
    /// Loads configuration from `path`, returning [`AppConfig::default`] if the file does not exist.
    ///
    /// # Errors
    /// Returns [`PlatformError::Backend`] if the file exists but cannot be read or parsed.
    pub fn load(path: &Path) -> Result<Self, PlatformError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)
            .map_err(|e| PlatformError::Backend(format!("failed to read config: {e}")))?;
        serde_json::from_str(&raw)
            .map_err(|e| PlatformError::Backend(format!("failed to parse config JSON: {e}")))
    }

    /// Atomically persists configuration to `path`, creating parent directories as needed.
    ///
    /// # Errors
    /// Returns [`PlatformError::Backend`] if serialization or writing fails.
    pub fn save(&self, path: &Path) -> Result<(), PlatformError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| PlatformError::Backend(format!("failed to create config dir: {e}")))?;
        }
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| PlatformError::Backend(format!("failed to serialize config: {e}")))?;
        atomic_write(path, &json)
            .map_err(|e| PlatformError::Backend(format!("failed to write config: {e}")))
    }

    /// Records `path` as the most recently opened vault (deduplicated, capped at [`MAX_RECENT_VAULTS`]).
    pub fn record_recent_vault(&mut self, path: PathBuf) {
        self.recent_vaults.retain(|p| p != &path);
        self.recent_vaults.insert(0, path.clone());
        self.recent_vaults.truncate(MAX_RECENT_VAULTS);
        self.last_vault = Some(path);
    }

    /// Returns the configured idle auto-lock [`Duration`], or `None` when disabled (`0`).
    #[must_use]
    pub const fn auto_lock_duration(&self) -> Option<Duration> {
        if self.auto_lock_minutes == 0 {
            None
        } else {
            Some(Duration::from_secs(
                self.auto_lock_minutes.saturating_mul(60),
            ))
        }
    }

    /// Returns the configured clipboard auto-clear [`Duration`], or `None` when disabled (`0`).
    #[must_use]
    pub const fn clipboard_clear_duration(&self) -> Option<Duration> {
        if self.clipboard_clear_seconds == 0 {
            None
        } else {
            Some(Duration::from_secs(self.clipboard_clear_seconds))
        }
    }
}

/// Deterministic idle auto-lock tracker driven by UI interactions and periodic ticks.
#[derive(Debug, Clone)]
pub struct IdleTracker {
    last_activity: Instant,
    timeout: Option<Duration>,
}

impl IdleTracker {
    /// Creates a new tracker armed at `now` with an optional idle `timeout`.
    #[must_use]
    pub const fn new(now: Instant, timeout: Option<Duration>) -> Self {
        Self {
            last_activity: now,
            timeout,
        }
    }

    /// Updates the configured timeout duration without resetting the activity clock.
    pub const fn set_timeout(&mut self, timeout: Option<Duration>) {
        self.timeout = timeout;
    }

    /// Records user interaction at `now`, resetting the idle countdown.
    pub const fn record_activity(&mut self, now: Instant) {
        self.last_activity = now;
    }

    /// Returns `true` if the idle timeout is enabled and has elapsed at `now`.
    #[must_use]
    pub fn is_expired(&self, now: Instant) -> bool {
        self.timeout
            .is_some_and(|limit| now.saturating_duration_since(self.last_activity) >= limit)
    }

    /// Returns remaining seconds until auto-lock, or `None` when auto-lock is disabled.
    #[must_use]
    pub fn remaining_seconds(&self, now: Instant) -> Option<u64> {
        let limit = self.timeout?;
        let elapsed = now.saturating_duration_since(self.last_activity);
        Some(limit.saturating_sub(elapsed).as_secs())
    }
}

#[cfg(test)]
mod tests {
    use rand::RngCore;

    use super::*;

    fn temp_dir(prefix: &str) -> PathBuf {
        let mut r = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut r);
        std::env::temp_dir().join(format!(
            "{prefix}-{:02x}{:02x}{:02x}{:02x}",
            r[0], r[1], r[2], r[3]
        ))
    }

    #[test]
    fn app_paths_isolates_everything_under_data_dir() {
        let dir = temp_dir("mkp-paths");
        let paths = AppPaths::from_data_dir(dir.clone());
        assert!(paths.is_isolated());
        assert_eq!(paths.config_dir, dir);
        assert_eq!(paths.config_file, dir.join("config.json"));
        assert_eq!(paths.backup_dir, dir.join("backups"));
        assert_eq!(paths.managed_dir, dir.join("vaults"));
        assert_eq!(paths.isolated_secrets_file, Some(dir.join("secrets.json")));
    }

    #[test]
    fn app_paths_from_app_dirs_uses_platform_directories() {
        let cfg = PathBuf::from("/app/config");
        let data = PathBuf::from("/app/files");
        let paths = AppPaths::from_app_dirs(cfg.clone(), &data);
        assert!(!paths.is_isolated());
        assert_eq!(paths.config_dir, cfg);
        assert_eq!(paths.config_file, cfg.join("config.json"));
        assert_eq!(paths.backup_dir, data.join("backups"));
        assert_eq!(paths.managed_dir, data.join("vaults"));
        assert_eq!(paths.isolated_secrets_file, None);
    }

    #[test]
    fn config_round_trips_atomically_and_deduplicates_recent_vaults() -> Result<(), PlatformError> {
        let dir = temp_dir("mkp-cfg");
        let cfg_path = dir.join("config.json");

        let mut cfg = AppConfig::load(&cfg_path)?;
        assert_eq!(cfg.auto_lock_minutes, DEFAULT_AUTO_LOCK_MINUTES);

        for i in 0..10 {
            cfg.record_recent_vault(PathBuf::from(format!("/tmp/vault-{i}.kdbx")));
        }
        cfg.record_recent_vault(PathBuf::from("/tmp/vault-5.kdbx"));
        assert_eq!(cfg.recent_vaults.len(), MAX_RECENT_VAULTS);
        assert_eq!(cfg.recent_vaults[0], PathBuf::from("/tmp/vault-5.kdbx"));

        cfg.webdav.enabled = true;
        cfg.webdav.base_url = "https://dav.example.invalid/files/".to_owned();
        cfg.save(&cfg_path)?;

        let loaded = AppConfig::load(&cfg_path)?;
        assert!(loaded.last_vault.is_none());
        assert_eq!(loaded.webdav, WebDavSyncSettings::default());
        assert!(
            !std::fs::read_to_string(&cfg_path)
                .map_err(|e| PlatformError::Backend(e.to_string()))?
                .contains("dav.example")
        );
        assert_eq!(loaded.auto_lock_minutes, cfg.auto_lock_minutes);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn idle_tracker_expires_and_resets_on_activity() {
        let t0 = Instant::now();
        let mut tracker = IdleTracker::new(t0, Some(Duration::from_secs(60)));
        assert!(!tracker.is_expired(t0));
        assert_eq!(
            tracker.remaining_seconds(t0 + Duration::from_secs(15)),
            Some(45)
        );
        assert!(tracker.is_expired(t0 + Duration::from_secs(60)));

        tracker.record_activity(t0 + Duration::from_secs(50));
        assert!(!tracker.is_expired(t0 + Duration::from_secs(90)));
        assert!(tracker.is_expired(t0 + Duration::from_secs(110)));

        tracker.set_timeout(None);
        assert!(!tracker.is_expired(t0 + Duration::from_secs(10_000)));
        assert_eq!(
            tracker.remaining_seconds(t0 + Duration::from_secs(10_000)),
            None
        );
    }
}
