//! Startup tests use private config paths and memory platform adapters.
use super::*;
use iced_test::futures::futures::StreamExt as _;
use iced_test::runtime::{Action, task};
use mykeepass_platform_desktop::{MemoryClipboard, MemorySecretStore, UnavailableBiometricGate};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
fn deps(dir: &Path) -> AppDependencies {
    AppDependencies {
        paths: AppPaths::resolve(Some(dir.to_path_buf())),
        secret_store: Arc::new(MemorySecretStore::default()),
        biometric_gate: Arc::new(UnavailableBiometricGate),
        clipboard_backend: Arc::new(MemoryClipboard::default()),
        file_access: Arc::new(LocalFiles),
        tray: None,
        system_dark_mode: true,
        use_fast_test_kdf: true,
    }
}
async fn next_output(task: Task<Message>) -> TestResult<Message> {
    let mut stream = task::into_stream(task).ok_or("missing startup task")?;
    match tokio::time::timeout(Duration::from_secs(5), stream.next()).await? {
        Some(Action::Output(message)) => Ok(message),
        _ => Err("missing startup completion".into()),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn held_startup_load_keeps_ui_responsive_and_blocks_premature_writes() -> TestResult {
    let dir = tempfile::tempdir()?;
    let launch = LaunchOptions {
        data_dir: Some(dir.path().to_path_buf()),
        ..LaunchOptions::default()
    };
    let (started, mut entered) = tokio::sync::mpsc::unbounded_channel();
    let (release, wait) = std::sync::mpsc::channel();
    let recent = dir.path().join("remembered.kdbx");
    let path = recent.clone();
    let (mut app, boot) = MyKeePassApp::boot_with_loader(&launch, deps(dir.path()), move |_| {
        let _ = started.send(std::thread::current().id());
        wait.recv_timeout(Duration::from_secs(5))
            .map_err(|e| e.to_string())?;
        let mut config = AppConfig::default();
        config.record_recent_vault(path);
        config.auto_lock_minutes = 37;
        Ok(config)
    });
    assert!(!app.startup_ready());
    let running = tokio::spawn(async move { next_output(boot).await.map_err(|e| e.to_string()) });
    let worker = tokio::time::timeout(Duration::from_secs(5), entered.recv())
        .await?
        .ok_or("startup worker did not start")?;
    assert_ne!(worker, std::thread::current().id());
    let now = app.now + Duration::from_secs(1);
    let _ = app.update(Message::Tick(now));
    assert_eq!(app.now, now);
    let root_view = crate::view::root(&app);
    drop(root_view);
    assert!(task::into_stream(app.update(Message::SubmitUnlockOrCreate)).is_none());
    assert!(task::into_stream(app.update(Message::SettingsSave)).is_none());
    assert!(task::into_stream(app.update(Message::RetryStartup)).is_none());
    assert!(!app.paths.config_file.exists());
    release.send(())?;
    let registry = app.update(running.await??);
    let _ = app.update(next_output(registry).await?);
    assert!(app.startup_ready());
    assert_eq!(app.config.auto_lock_minutes, 37);
    assert_eq!(app.unlock.vault_path_input, "");
    // The settings writer is seeded from loaded config, not placeholder defaults.
    app.settings_worker
        .submit(|config, _, file| config.save(file).map_err(|e| e.to_string()))
        .await?;
    assert_eq!(
        AppConfig::load(&app.paths.config_file)?.auto_lock_minutes,
        37
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_startup_config_is_preserved_and_retry_keeps_explicit_vault_path() -> TestResult {
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::resolve(Some(dir.path().to_owned()));
    std::fs::write(&paths.config_file, b"invalid config")?;
    let explicit = dir.path().join("explicit.kdbx");
    let launch = LaunchOptions {
        data_dir: Some(dir.path().to_owned()),
        vault_path: Some(explicit.clone()),
        ..LaunchOptions::default()
    };
    let (mut app, boot) = MyKeePassApp::boot(&launch, deps(dir.path()));
    let _ = app.update(next_output(boot).await?);
    assert!(!app.startup_ready());
    assert!(app.startup_error().is_some());
    assert_eq!(std::fs::read(&paths.config_file)?, b"invalid config");
    let mut config = AppConfig::default();
    config.record_recent_vault(dir.path().join("other.kdbx"));
    config.save(&paths.config_file)?;
    let retry = app.update(Message::RetryStartup);
    assert!(task::into_stream(app.update(Message::RetryStartup)).is_none());
    let registry = app.update(next_output(retry).await?);
    let _ = app.update(next_output(registry).await?);
    assert!(app.startup_ready());
    assert_eq!(app.unlock.vault_path_input, explicit.display().to_string());
    let _ = app.update(Message::StartupConfigLoaded(0, Ok(AppConfig::default())));
    assert!(app.config.last_vault.is_none());
    let _ = app.update(Message::SystemThemeLoaded(Some(false)));
    assert!(!app.system_dark_mode);
    Ok(())
}
