//! Release qualification benchmark for the Slint controller & vault engine.
//!
//! Measures typed Rust command round-trip, changed-query 10,000-entry search,
//! production-KDF unlock latency (n=20), and process peak RSS (`VmHWM`) in a
//! disposable temp directory. Never touches real user data or native services.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mykeepass_app_model::{
    AppCommand, AppController, AppEvent, ControllerConfig, EntryFilter, StorageDestination,
};
use mykeepass_core::{MasterCredentials, PlatformError, SecretStore, VaultService};
use mykeepass_desktop_config::AppPaths;
use mykeepass_kdbx::{DatabaseConfig, Entry, EntryValue, FIELD_TITLE, FIELD_USERNAME};
use secrecy::SecretString;
use zeroize::Zeroizing;

#[derive(Default)]
struct MemorySecrets(Mutex<HashMap<String, Vec<u8>>>);

impl SecretStore for MemorySecrets {
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        let g = self
            .0
            .lock()
            .map_err(|_| PlatformError::Unavailable("poisoned".into()))?;
        Ok(g.get(key).cloned().map(Zeroizing::new))
    }

    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), PlatformError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| PlatformError::Unavailable("poisoned".into()))?;
        g.insert(key.to_owned(), value.to_vec());
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<(), PlatformError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| PlatformError::Unavailable("poisoned".into()))?;
        g.remove(key);
        Ok(())
    }
}

fn percentile_ms(samples: &[f64], pct: usize) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = (sorted.len() * pct).div_ceil(100);
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

fn read_linux_vm_hwm_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn plain(s: impl Into<String>) -> EntryValue {
    EntryValue::Plain(Zeroizing::new(s.into()))
}

#[allow(clippy::too_many_lines)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let output_path = match args.as_slice() {
        [flag, path] if flag == "--output" && !path.is_empty() => Some(PathBuf::from(path)),
        [] => None,
        _ => return Err("usage: slint_bench [--output <REPORT.json>]".into()),
    };

    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let vault_path = dir.path().join("ten-k-prod.kdbx");

    // 1. Build a 10,000-entry production-KDF (64 MiB Argon2id) vault.
    {
        let mut vault = VaultService::new();
        vault.create_with_config(
            "Bench10K",
            DatabaseConfig::default_v4_1(),
            MasterCredentials::new().with_password(SecretString::from("bench-prod-pw".to_owned())),
        );
        let root_uuid = vault.database()?.root.uuid;
        for i in 0..10_000_u32 {
            let mut e = Entry::new();
            e.set_field(FIELD_TITLE, plain(format!("Account Entry {i:05}")));
            e.set_field(FIELD_USERNAME, plain(format!("user{i}@bench.example")));
            vault.add_entry(root_uuid, e)?;
        }
        vault.save_as(&vault_path)?;
    }

    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecrets::default());
    let (controller, mut rx) = AppController::with_channel(ControllerConfig::new(paths, secrets))?;

    // Open once to register the managed vault.
    controller.submit(AppCommand::OpenManagedVault {
        destination: StorageDestination::LocalFile(vault_path),
        password: SecretString::from("bench-prod-pw".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });
    let vault_id = match rx.blocking_recv() {
        Some(AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        }) => summary.vault_id,
        other => return Err(format!("Initial open failed: {other:?}").into()),
    };

    // 2. Measure 50 non-I/O typed Rust command round-trips (cached projection page flip).
    let mut cmd_ms = Vec::with_capacity(50);
    for i in 0..50_usize {
        let start = Instant::now();
        controller.submit(AppCommand::QueryWorkspace {
            group: None,
            selected: None,
            query: String::new(),
            filter: EntryFilter::All,
            page: i % 5,
        });
        match rx.blocking_recv() {
            Some(AppEvent::WorkspaceProjected { .. }) => {
                cmd_ms.push(start.elapsed().as_secs_f64() * 1000.0);
            }
            other => return Err(format!("Unexpected command event: {other:?}").into()),
        }
    }

    // 3. Measure 50 changed-query searches across 10,000 entries.
    let mut search_ms = Vec::with_capacity(50);
    for i in 0..50_u32 {
        let query = format!("{:05}", (i * 197) % 10_000);
        let start = Instant::now();
        controller.submit(AppCommand::QueryWorkspace {
            group: None,
            selected: None,
            query,
            filter: EntryFilter::All,
            page: 0,
        });
        match rx.blocking_recv() {
            Some(AppEvent::WorkspaceProjected { page, .. }) => {
                assert!(page.total_matching >= 1);
                search_ms.push(start.elapsed().as_secs_f64() * 1000.0);
            }
            other => return Err(format!("Unexpected search event: {other:?}").into()),
        }
    }

    // 4. Measure 20 production-KDF offline unlocks (64 MiB Argon2id).
    let mut unlock_ms = Vec::with_capacity(20);
    for _ in 0..20 {
        controller.submit(AppCommand::LockVault);
        match rx.blocking_recv() {
            Some(AppEvent::VaultLocked { result: Ok(_), .. }) => {}
            other => return Err(format!("Unexpected lock event: {other:?}").into()),
        }
        let start = Instant::now();
        controller.submit(AppCommand::UnlockRegisteredVault {
            vault_id: vault_id.clone(),
            password: SecretString::from("bench-prod-pw".to_owned()),
            keyfile: None,
            webdav_secret: SecretString::from(String::new()),
            recover: false,
        });
        match rx.blocking_recv() {
            Some(AppEvent::VaultOpened { result: Ok(_), .. }) => {
                unlock_ms.push(start.elapsed().as_secs_f64() * 1000.0);
            }
            other => return Err(format!("Unexpected unlock event: {other:?}").into()),
        }
    }

    controller.shutdown(Duration::from_secs(5));
    let peak_rss_kib = read_linux_vm_hwm_kib().unwrap_or(0);
    let peak_rss_whole = peak_rss_kib / 1024;
    let peak_rss_hundredths = ((peak_rss_kib % 1024) * 100) / 1024;

    let report = format!(
        concat!(
            "{{\n",
            "  \"suite\": \"slint-s4-linux-release\",\n",
            "  \"renderer\": \"winit/software\",\n",
            "  \"entries\": 10000,\n",
            "  \"kdf\": \"Argon2id 64 MiB (DatabaseConfig::default_v4_1)\",\n",
            "  \"command_roundtrip_n\": {},\n",
            "  \"command_roundtrip_p50_ms\": {:.3},\n",
            "  \"command_roundtrip_p95_ms\": {:.3},\n",
            "  \"search_10k_n\": {},\n",
            "  \"search_10k_p50_ms\": {:.3},\n",
            "  \"search_10k_p95_ms\": {:.3},\n",
            "  \"prod_kdf_unlock_n\": {},\n",
            "  \"prod_kdf_unlock_p50_ms\": {:.3},\n",
            "  \"prod_kdf_unlock_p95_ms\": {:.3},\n",
            "  \"peak_rss_mib\": {}.{:02}\n",
            "}}\n"
        ),
        cmd_ms.len(),
        percentile_ms(&cmd_ms, 50),
        percentile_ms(&cmd_ms, 95),
        search_ms.len(),
        percentile_ms(&search_ms, 50),
        percentile_ms(&search_ms, 95),
        unlock_ms.len(),
        percentile_ms(&unlock_ms, 50),
        percentile_ms(&unlock_ms, 95),
        peak_rss_whole,
        peak_rss_hundredths,
    );

    if let Some(path) = output_path {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, &report)?;
    }
    print!("{report}");
    Ok(())
}
