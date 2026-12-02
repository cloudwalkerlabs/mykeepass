//! Channel-controlled regressions for settings I/O and completion generations.
use super::*;
use iced_test::futures::futures::StreamExt as _;
use iced_test::runtime::{Action, task};
use mykeepass_core::PlatformError;
use mykeepass_platform_desktop::{MemoryClipboard, MemorySecretStore, UnavailableBiometricGate};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct SlowSecrets {
    inner: MemorySecretStore,
    pause_read: AtomicBool,
    pause_write: AtomicBool,
    fail_write: AtomicBool,
    entered: tokio::sync::mpsc::UnboundedSender<std::thread::ThreadId>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}
impl SlowSecrets {
    fn pause(&self, flag: &AtomicBool) -> Result<(), PlatformError> {
        if flag.swap(false, Ordering::SeqCst) {
            let _ = self.entered.send(std::thread::current().id());
            self.release
                .lock()
                .map_err(|e| PlatformError::Unavailable(e.to_string()))?
                .recv()
                .map_err(|e| PlatformError::Unavailable(e.to_string()))?;
        }
        Ok(())
    }
}
impl SecretStore for SlowSecrets {
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        self.pause(&self.pause_read)?;
        self.inner.get_secret(key)
    }
    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), PlatformError> {
        self.pause(&self.pause_write)?;
        if self.fail_write.load(Ordering::SeqCst) {
            return Err(PlatformError::Unavailable(
                "controlled settings write failure".into(),
            ));
        }
        self.inner.set_secret(key, value)
    }
    fn delete_secret(&self, key: &str) -> Result<(), PlatformError> {
        self.inner.delete_secret(key)
    }
}

struct Fixture {
    app: MyKeePassApp,
    dir: tempfile::TempDir,
    secrets: Arc<SlowSecrets>,
    entered: tokio::sync::mpsc::UnboundedReceiver<std::thread::ThreadId>,
    release: std::sync::mpsc::Sender<()>,
}
impl Fixture {
    async fn new() -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let (entered, started) = tokio::sync::mpsc::unbounded_channel();
        let (release, wait) = std::sync::mpsc::channel();
        let secrets = Arc::new(SlowSecrets {
            inner: MemorySecretStore::default(),
            pause_read: false.into(),
            pause_write: false.into(),
            fail_write: false.into(),
            entered,
            release: Mutex::new(wait),
        });
        let launch = LaunchOptions {
            data_dir: Some(dir.path().to_owned()),
            ..LaunchOptions::default()
        };
        let (mut app, task) = MyKeePassApp::boot(
            &launch,
            AppDependencies {
                paths: AppPaths::resolve(launch.data_dir.clone()),
                secret_store: secrets.clone(),
                biometric_gate: Arc::new(UnavailableBiometricGate),
                clipboard_backend: Arc::new(MemoryClipboard::default()),
                file_access: Arc::new(LocalFiles),
                tray: None,
                system_dark_mode: true,
                use_fast_test_kdf: true,
            },
        );
        drive(&mut app, task).await?;
        Ok(Self {
            app,
            dir,
            secrets,
            entered: started,
            release,
        })
    }
    async fn send(&mut self, message: Message) -> TestResult {
        let task = self.app.update(message);
        drive(&mut self.app, task).await
    }
    async fn started(&mut self) -> TestResult {
        let thread = tokio::time::timeout(Duration::from_secs(5), self.entered.recv())
            .await?
            .ok_or("worker did not start")?;
        assert_ne!(thread, std::thread::current().id());
        Ok(())
    }
    async fn form(&mut self) -> TestResult {
        self.send(Message::OpenSettings).await?;
        self.send(Message::SettingsToggleWebDav(true)).await?;
        self.send(Message::SettingsAuthKindChanged(WebDavAuthKind::Basic))
            .await?;
        self.send(Message::SettingsBaseUrlChanged(
            "http://127.0.0.1:1/dav/".into(),
        ))
        .await?;
        self.send(Message::SettingsSecretChanged("private-password".into()))
            .await?;
        self.send(Message::SettingsAutoLockMinutesChanged("42".into()))
            .await
    }
}
async fn outputs(job: Task<Message>) -> TestResult<Vec<Message>> {
    let mut messages = Vec::new();
    if let Some(mut stream) = task::into_stream(job) {
        while let Some(action) = tokio::time::timeout(Duration::from_secs(5), stream.next()).await?
        {
            if let Action::Output(message) = action {
                messages.push(message);
            } else {
                return Err("unexpected UI effect".into());
            }
        }
    }
    Ok(messages)
}
async fn drive(app: &mut MyKeePassApp, job: Task<Message>) -> TestResult {
    let mut queue = std::collections::VecDeque::from(outputs(job).await?);
    while let Some(message) = queue.pop_front() {
        queue.extend(outputs(app.update(message)).await?);
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn credential_lookup_defers_and_old_modal_results_are_rejected() -> TestResult {
    let mut f = Fixture::new().await?;
    f.secrets.pause_read.store(true, Ordering::SeqCst);
    let opening = f.app.update(Message::OpenSettings);
    f.started().await?;
    f.send(Message::Tick(Instant::now())).await?;
    let view = crate::view::root(&f.app);
    drop(view);
    f.send(Message::SettingsUsernameChanged("new input".into()))
        .await?;
    f.send(Message::CloseModal).await?;
    f.release.send(())?;
    drive(&mut f.app, opening).await?;
    assert_eq!(f.app.active_modal, None);
    assert!(!f.app.settings_modal.has_stored_secret);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn accepted_settings_save_serializes_recent_paths_and_lock_waits_without_retaining_vault()
-> TestResult {
    let mut f = Fixture::new().await?;
    f.form().await?;
    f.app
        .vault
        .lock()
        .await
        .create("Private", mykeepass_core::MasterCredentials::new());
    f.app.snapshot = Some(crate::projection_job::ProjectionRequest::initial().build(
        &*f.app.vault.lock().await,
        &mut crate::projection_job::ProjectionCache::default(),
    )?);
    f.secrets.pause_write.store(true, Ordering::SeqCst);
    // Admission is eager: even an unpolled task must be ordered before lock.
    let saving = f.app.update(Message::SettingsSave);
    f.started().await?;
    assert!(f.app.settings_save_pending());
    assert!(task::into_stream(f.app.update(Message::SettingsSave)).is_none());
    f.send(Message::SettingsAutoLockMinutesChanged("99".into()))
        .await?;
    assert_eq!(f.app.settings_modal.auto_lock_minutes_input, "42");
    let recent_path = f.dir.path().join("later.kdbx");
    let recent = recent_path.clone();
    let recent_write = f.app.settings_worker.submit(move |config, _, path| {
        config.record_recent_vault(recent);
        config.save(path).map_err(|e| e.to_string())
    });
    let locking = f.app.update(Message::LockVault);
    let waiting = tokio::spawn(async move { outputs(locking).await.map_err(|e| e.to_string()) });
    // The vault must drop decrypted data while native settings I/O is held.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !f.app.vault.lock().await.is_unlocked() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert!(!f.app.is_unlocked());
    assert!(!waiting.is_finished());
    f.release.send(())?;
    recent_write.await?;
    for message in waiting.await?? {
        f.send(message).await?;
    }
    drive(&mut f.app, saving).await?;
    assert!(!f.app.vault.lock().await.is_unlocked());
    assert_eq!(f.app.active_modal, None);
    let disk = AppConfig::load(&f.app.paths.config_file)?;
    assert_eq!(disk.auto_lock_minutes, 42);
    assert!(disk.last_vault.is_none());
    assert!(
        !std::fs::read_to_string(&f.app.paths.config_file)?
            .contains(&recent_path.display().to_string())
    );
    assert_eq!(f.app.config.auto_lock_minutes, 42);
    assert!(!std::fs::read_to_string(&f.app.paths.config_file)?.contains("private-password"));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn settings_failures_preserve_form_and_allow_retry() -> TestResult {
    let mut f = Fixture::new().await?;
    f.form().await?;
    f.secrets.fail_write.store(true, Ordering::SeqCst);
    f.send(Message::SettingsSave).await?;
    assert!(
        f.app
            .settings_modal
            .test_result
            .as_ref()
            .is_some_and(|(ok, message)| !ok && message.contains("controlled settings"))
    );
    assert_eq!(f.app.config.auto_lock_minutes, 15);
    assert_eq!(
        f.app.settings_modal.secret_input.as_str(),
        "private-password"
    );
    f.secrets.fail_write.store(false, Ordering::SeqCst);
    // A real config failure also reaches the UI, and leaves the draft intact.
    std::fs::create_dir(&f.app.paths.config_file)?;
    f.send(Message::SettingsSave).await?;
    assert_eq!(f.app.active_modal, Some(ActiveModal::Settings));
    assert_eq!(f.app.config.auto_lock_minutes, 15);
    std::fs::remove_dir(&f.app.paths.config_file)?;
    f.send(Message::SettingsSave).await?;
    assert_eq!(f.app.active_modal, None);
    assert_eq!(
        AppConfig::load(&f.app.paths.config_file)?.auto_lock_minutes,
        42
    );
    assert!(f.app.credential_present);
    f.send(Message::OpenSettings).await?;
    assert!(f.app.settings_modal.has_stored_secret);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn client_preparation_and_ca_errors_are_deferred_and_stale_results_are_ignored() -> TestResult
{
    let mut f = Fixture::new().await?;
    f.form().await?;
    f.send(Message::SettingsCustomCaPathChanged(
        f.dir.path().join("missing.pem").display().to_string(),
    ))
    .await?;
    let testing = f.app.update(Message::SettingsTestConnection);
    assert!(f.app.settings_modal.testing_connection);
    assert!(task::into_stream(f.app.update(Message::SettingsTestConnection)).is_none());
    drive(&mut f.app, testing).await?;
    assert!(
        f.app
            .settings_modal
            .test_result
            .as_ref()
            .is_some_and(|(ok, message)| !ok && message.contains("CA PEM"))
    );
    let testing = f.app.update(Message::SettingsTestConnection);
    f.send(Message::CloseModal).await?;
    f.send(Message::OpenSettings).await?;
    drive(&mut f.app, testing).await?;
    assert!(f.app.settings_modal.test_result.is_none());
    // Hold startup credential reads on the same native worker.
    f.app
        .vault
        .lock()
        .await
        .create("Private", mykeepass_core::MasterCredentials::new());
    f.app.snapshot = Some(crate::projection_job::ProjectionRequest::initial().build(
        &*f.app.vault.lock().await,
        &mut crate::projection_job::ProjectionCache::default(),
    )?);
    f.app.config.webdav.enabled = true;
    f.app.config.webdav.base_url = "http://127.0.0.1:1/dav/".into();
    let store = mykeepass_core::managed::ManagedVaultStore::open(f.dir.path().join("managed"))?;
    let record = store.allocate(
        "Private".into(),
        crate::managed_job::binding(&f.app.config, true, PathBuf::new())?,
    )?;
    f.app.managed.active = Some(mykeepass_sync::managed::ManagedSync { store, record });
    f.secrets.pause_read.store(true, Ordering::SeqCst);
    f.app.restart_sync_orchestrator_if_enabled();
    let preparing = f.app.prepare_sync_client();
    f.started().await?;
    f.send(Message::Tick(Instant::now())).await?;
    f.send(Message::LockVault).await?;
    f.release.send(())?;
    drive(&mut f.app, preparing).await?;
    assert!(f.app.sync_handle.is_none());
    assert!(!f.app.is_unlocked());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn quit_waits_for_unpolled_settings_write_and_reports_failure() -> TestResult {
    let mut f = Fixture::new().await?;
    f.form().await?;
    f.secrets.pause_write.store(true, Ordering::SeqCst);
    f.secrets.fail_write.store(true, Ordering::SeqCst);
    let saving = f.app.update(Message::SettingsSave);
    f.started().await?;
    let quitting = f.app.update(Message::Quit);
    let waiting = tokio::spawn(async move { outputs(quitting).await.map_err(|e| e.to_string()) });
    f.send(Message::Tick(Instant::now())).await?;
    assert!(!waiting.is_finished());
    f.release.send(())?;
    for message in waiting.await?? {
        f.send(message).await?;
    }
    assert!(!f.app.quit_requested);
    assert!(
        f.app
            .notice
            .as_ref()
            .is_some_and(|notice| notice.text.contains("controlled settings write failure"))
    );
    // Receipt from the old modal cannot reopen it or overwrite the lock state.
    drive(&mut f.app, saving).await?;
    assert_eq!(f.app.active_modal, None);
    assert!(!f.app.is_unlocked());
    assert_eq!(f.app.config.auto_lock_minutes, 15);
    Ok(())
}
