//! Opt-in, isolated M0 diagnostics. No native clipboard/keychain/tray/display.
use std::sync::Arc;
use std::time::Instant;

use iced_test::futures::futures::StreamExt as _;
use iced_test::runtime::{Action, task};
use mykeepass_core::{MasterCredentials, VaultService, VaultWorker};
use mykeepass_kdbx::{Entry, FIELD_PASSWORD, FIELD_TITLE};
use mykeepass_platform_desktop::{
    AppPaths, LocalFiles, MemoryClipboard, MemorySecretStore, UnavailableBiometricGate,
};
use secrecy::SecretString;

use crate::projection_job::{ProjectionCache, ProjectionRequest};
use crate::{AppDependencies, LaunchOptions, MyKeePassApp};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn report(label: &str, mut samples: Vec<f64>) {
    samples.sort_by(f64::total_cmp);
    let median = samples[samples.len() / 2];
    let p95 = samples[(samples.len() * 95).div_ceil(100).saturating_sub(1)];
    eprintln!(
        "M0 {label}: n={} median_ms={median:.3} p95_ms={p95:.3}",
        samples.len()
    );
}

async fn drive_startup(app: &mut MyKeePassApp, boot: iced::Task<crate::Message>) {
    // Managed startup has config then registry tasks. Drive their outputs
    // to completion instead of dropping follow-ups and timing a loading view.
    let mut pending = vec![boot];
    while let Some(next) = pending.pop() {
        if let Some(mut stream) = task::into_stream(next) {
            while let Some(action) = stream.next().await {
                assert!(matches!(action, Action::Output(_) | Action::Widget(_)));
                if let Action::Output(message) = action {
                    pending.push(app.update(message));
                }
            }
        }
    }
}

#[tokio::test]
#[ignore = "opt-in release baseline; synthetic vault with production KDF"]
async fn isolated_iced_baseline() -> Result {
    let dir = tempfile::tempdir()?;
    let launch = LaunchOptions {
        data_dir: Some(dir.path().join("data")),
        ..LaunchOptions::default()
    };
    let mut startup = Vec::new();
    for _ in 0..20 {
        let deps = AppDependencies {
            paths: AppPaths::resolve(launch.data_dir.clone()),
            secret_store: Arc::new(MemorySecretStore::default()),
            biometric_gate: Arc::new(UnavailableBiometricGate),
            clipboard_backend: Arc::new(MemoryClipboard::default()),
            file_access: Arc::new(LocalFiles),
            tray: None,
            system_dark_mode: true,
            use_fast_test_kdf: false,
        };
        let start = Instant::now();
        let (mut app, boot) = MyKeePassApp::boot(&launch, deps);
        drive_startup(&mut app, boot).await;
        assert!(app.startup_ready());
        drop(crate::view::root(&app));
        startup.push(start.elapsed().as_secs_f64() * 1_000.0);
    }
    report("headless_startup_to_view", startup);

    let mut vault = VaultService::new();
    vault.create(
        "Synthetic M0",
        MasterCredentials::from_password("synthetic-m0-only"),
    );
    let root = vault.database()?.root.uuid;
    for index in 0..10_000 {
        let mut entry = Entry::new();
        entry.set_plain_field(FIELD_TITLE, format!("Item {index:05}"));
        entry.set_protected_field(FIELD_PASSWORD, SecretString::from("synthetic-entry-only"));
        vault.add_entry(root, entry)?;
    }
    let mut cold = Vec::new();
    let mut cached = Vec::new();
    let mut search = Vec::new();
    for index in 0..50 {
        let mut cache = ProjectionCache::default();
        let request = ProjectionRequest::initial();
        let start = Instant::now();
        let snapshot = request.build(&vault, &mut cache)?;
        cold.push(start.elapsed().as_secs_f64() * 1_000.0);
        assert_eq!(snapshot.total_entry_count, 10_000);
        let start = Instant::now();
        let _ = request.build(&vault, &mut cache)?;
        cached.push(start.elapsed().as_secs_f64() * 1_000.0);
        let mut request = request;
        request.query = format!("Item {index:05}");
        let start = Instant::now();
        let result = request.build(&vault, &mut cache)?;
        search.push(start.elapsed().as_secs_f64() * 1_000.0);
        assert_eq!(result.entries.len(), 1);
    }
    report("projection_10000_cold", cold);
    report("projection_10000_cached", cached);
    report("search_10000_changed_query", search);

    let path = dir.path().join("synthetic.kdbx");
    vault.save_as(&path)?;
    eprintln!(
        "M0 synthetic_kdbx_bytes={}",
        std::fs::metadata(&path)?.len()
    );
    vault.lock();
    let worker = VaultWorker::new(Arc::new(tokio::sync::Mutex::new(vault)));
    let mut unlock = Vec::new();
    let mut command = Vec::new();
    for _ in 0..20 {
        let path = path.clone();
        let start = Instant::now();
        worker
            .run(move |vault| {
                vault.open_file(path, MasterCredentials::from_password("synthetic-m0-only"))
            })
            .await?;
        unlock.push(start.elapsed().as_secs_f64() * 1_000.0);
        for _ in 0..10 {
            let start = Instant::now();
            worker.run(|vault| Ok(vault.revision())).await?;
            command.push(start.elapsed().as_secs_f64() * 1_000.0);
        }
        worker
            .run(|vault| {
                vault.lock();
                Ok(())
            })
            .await?;
    }
    report("worker_command_roundtrip", command);
    report("unlock_10000_production_kdf", unlock);
    Ok(())
}
