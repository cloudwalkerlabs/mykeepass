//! Exercise the real Iced views and state machine with isolated desktop services.
use std::borrow::Cow;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

use iced::keyboard::{Key, Modifiers};
use iced_test::Simulator;
use iced_test::core::widget::Id;
use iced_test::futures::futures::StreamExt;
use iced_test::runtime::{Action, task};
use iced_test::selector::{Bounded, Selector};
use mykeepass_app::{AppDependencies, GeneratorMode, LaunchOptions, Message, MyKeePassApp, view};
use mykeepass_kdbx::FormatVersion;
use mykeepass_platform_desktop::{
    AppConfig, AppPaths, MemoryClipboard, MemorySecretStore, ThemePreference,
    UnavailableBiometricGate, WebDavAuthKind,
};
use secrecy::ExposeSecret as _;
use tempfile::TempDir;
use view::ids;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const PASSWORD: &str = "test-master-password";

struct Gui {
    app: MyKeePassApp,
    dir: TempDir,
}

impl Gui {
    fn new() -> TestResult<Self> {
        Self::with_config(AppConfig::default())
    }

    fn with_config(mut config: AppConfig) -> TestResult<Self> {
        let dir = tempfile::Builder::new()
            .prefix("mykeepass-")
            .tempdir_in(std::env::temp_dir())?;
        let launch = LaunchOptions {
            data_dir: Some(dir.path().join("data")),
            ..LaunchOptions::default()
        };
        let paths = AppPaths::resolve(launch.data_dir.clone());
        config.theme = ThemePreference::Dark;
        config.save(&paths.config_file)?;
        let deps = AppDependencies {
            paths,
            secret_store: Arc::new(MemorySecretStore::default()),
            biometric_gate: Arc::new(UnavailableBiometricGate),
            clipboard_backend: Arc::new(MemoryClipboard::default()),
            tray: None,
            system_dark_mode: true,
            use_fast_test_kdf: true,
        };
        let (app, _) = MyKeePassApp::boot(&launch, deps);
        Ok(Self { app, dir })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn simulator(&self, size: (f32, f32)) -> Simulator<'_, Message> {
        static LOAD_FONT: Once = Once::new();
        LOAD_FONT.call_once(|| {
            let settings = iced::Settings {
                fonts: vec![Cow::Borrowed(iced_fonts::LUCIDE_FONT_BYTES)],
                ..iced::Settings::default()
            };
            let _: Simulator<'_, Message> =
                Simulator::with_settings(settings, view::root(&self.app));
        });
        Simulator::with_size(iced::Settings::default(), size, view::root(&self.app))
    }

    fn interact(
        &mut self,
        interact: impl FnOnce(&mut Simulator<'_, Message>) -> TestResult,
    ) -> TestResult {
        let mut sim = self.simulator((1240.0, 1000.0));
        interact(&mut sim)?;
        let messages: Vec<_> = sim.into_messages().collect();
        if messages.is_empty() {
            return Err("interaction did not produce an application message".into());
        }
        for message in messages {
            self.send(message);
        }
        Ok(())
    }

    fn send(&mut self, message: Message) {
        let task = self.app.update(message);
        self.finish(task);
    }

    fn finish(&mut self, task: iced::Task<Message>) {
        if let Some(mut stream) = task::into_stream(task) {
            // Drive worker-backed Iced tasks off the caller's runtime (some tests
            // already run inside Tokio). Keep the runtime alive for sync tasks.
            let messages = std::thread::spawn(move || {
                static RUNTIME: std::sync::OnceLock<
                    Result<tokio::runtime::Runtime, std::io::Error>,
                > = std::sync::OnceLock::new();
                let runtime = RUNTIME.get_or_init(tokio::runtime::Runtime::new);
                assert!(runtime.is_ok(), "could not start test runtime");
                let Ok(runtime) = runtime else {
                    return Vec::new();
                };
                runtime.block_on(async move {
                    let mut messages = Vec::new();
                    while let Some(action) = stream.next().await {
                        assert!(
                            matches!(action, Action::Output(_)),
                            "unexpected Iced action"
                        );
                        if let Action::Output(message) = action {
                            messages.push(message);
                        }
                    }
                    messages
                })
            })
            .join();
            assert!(messages.is_ok(), "task driver failed");
            let Ok(messages) = messages else { return };
            for message in messages {
                self.send(message);
            }
        }
    }

    fn click<S>(&mut self, selector: S) -> TestResult
    where
        S: Selector + Send,
        S::Output: Bounded + Clone + Send + Sync + 'static,
    {
        self.interact(|sim| {
            sim.click(selector)?;
            Ok(())
        })
    }

    fn fill(&mut self, id: &'static str, value: &str) -> TestResult {
        self.interact(|sim| {
            sim.click(Id::new(id))?;
            // Select existing text using Shift+Home from the end. This also
            // works in secure inputs, where Iced disallows copying.
            let _ = sim.tap_key(Key::Named(iced::keyboard::key::Named::End));
            sim.simulate([iced::Event::Keyboard(
                iced::keyboard::Event::ModifiersChanged(Modifiers::SHIFT),
            )]);
            let _ = sim.tap_key(Key::Named(iced::keyboard::key::Named::Home));
            sim.simulate([iced::Event::Keyboard(
                iced::keyboard::Event::ModifiersChanged(Modifiers::empty()),
            )]);
            if value.is_empty() {
                let _ = sim.tap_key(Key::Named(iced::keyboard::key::Named::Backspace));
            } else {
                let _ = sim.typewrite(value);
            }
            Ok(())
        })
    }

    fn visible(&self, label: &str) -> TestResult {
        let mut sim = self.simulator((1240.0, 1000.0));
        assert!(sim.find(label)?.visible_bounds().is_some(), "{label}");
        Ok(())
    }

    fn create(&mut self, name: &str) -> TestResult {
        let path = self.path("vault.kdbx");
        self.click("Create New Vault")?;
        self.fill(ids::UNLOCK_VAULT_NAME, name)?;
        self.fill(
            ids::UNLOCK_VAULT_PATH,
            path.to_str().ok_or("non-UTF-8 test path")?,
        )?;
        self.fill(ids::UNLOCK_PASSWORD, PASSWORD)?;
        self.fill(ids::UNLOCK_CONFIRM_PASSWORD, PASSWORD)?;
        self.click("Create & Open Vault")?;
        assert!(path.is_file());
        assert!(self.app.is_unlocked(), "{:?}", self.app.unlock.error);
        assert_eq!(self.app.title(), format!("{name} — MyKeePass"));
        Ok(())
    }

    fn unlock(&mut self, password: &str) -> TestResult {
        self.fill(ids::UNLOCK_PASSWORD, password)?;
        self.interact(|sim| {
            sim.click(Id::new(ids::UNLOCK_PASSWORD))?;
            let _ = sim.tap_key(Key::Named(iced::keyboard::key::Named::Enter));
            Ok(())
        })?;
        assert!(self.app.is_unlocked(), "{:?}", self.app.unlock.error);
        Ok(())
    }

    fn add_entry(&mut self, title: &str, username: &str) -> TestResult {
        self.click("New Entry")?;
        self.fill(ids::DRAFT_TITLE, title)?;
        self.fill(ids::DRAFT_USERNAME, username)?;
        self.click("Save Entry")
    }

    fn entry_titles(&self) -> TestResult<Vec<&str>> {
        let snapshot = self.app.snapshot.as_ref().ok_or("vault locked")?;
        Ok(snapshot
            .entries
            .iter()
            .map(|entry| entry.title.as_str())
            .collect())
    }

    fn screenshot(&self, dir: &Path, name: &str) -> TestResult {
        let mut sim = self.simulator((1240.0, 780.0));
        if sim
            .snapshot(&self.app.theme())?
            .matches_image(dir.join(name))?
        {
            Ok(())
        } else {
            Err(format!("screenshot already exists and differs: {name}").into())
        }
    }
}

#[test]
fn create_and_reopen_vault_after_idle_lock() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Personal Vault")?;
    gui.add_entry("Mail", "alex")?;
    gui.click("Sync & Settings")?;
    gui.fill(ids::SETTINGS_AUTO_LOCK, "1")?;
    gui.click("Save Settings")?;
    assert_eq!(
        AppConfig::load(&gui.app.paths.config_file)?.auto_lock_minutes,
        1
    );
    let now = gui.app.now;
    gui.send(Message::Tick(now + Duration::from_secs(59)));
    assert!(gui.app.is_unlocked());
    gui.send(Message::Tick(now + Duration::from_secs(60)));
    gui.visible("Vault locked due to inactivity")?;
    assert!(!gui.app.is_unlocked());
    gui.unlock(PASSWORD)?;
    assert_eq!(gui.entry_titles()?, ["Mail"]);
    Ok(())
}

#[test]
fn manage_groups_entries_history_and_attachments() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Personal Vault")?;
    gui.click(Id::new(ids::NEW_GROUP))?;
    gui.fill(ids::NEW_GROUP_NAME, "Logins")?;
    gui.click("Add")?;
    gui.visible("Logins")?;
    gui.click(Id::new(ids::RENAME_GROUP))?;
    gui.fill(ids::RENAME_GROUP_NAME, "Personal Logins")?;
    gui.click("Rename")?;
    gui.visible("Personal Logins")?;

    gui.add_entry("Mail", "alex")?;
    gui.click("Edit")?;
    gui.fill(ids::DRAFT_USERNAME, "alex-updated")?;
    gui.click("Save Entry")?;
    gui.visible("alex-updated")?;
    gui.click("Show History")?;
    gui.click("Restore")?;
    gui.visible("alex")?;

    // Native file choosers run outside Iced. Deliver their results directly.
    let attachment = gui.path("example.txt");
    let export = gui.path("export.txt");
    fs::write(&attachment, b"example attachment")?;
    gui.send(Message::AttachFileSelected(Some(attachment)));
    gui.visible("example.txt")?;
    gui.send(Message::ExportAttachmentSelected(
        "example.txt".into(),
        Some(export.clone()),
    ));
    assert_eq!(fs::read(export)?, b"example attachment");

    gui.click("Attachments")?;
    assert_eq!(gui.entry_titles()?, ["Mail"]);
    gui.click("Passkeys")?;
    assert_eq!(gui.entry_titles()?, Vec::<&str>::new());
    gui.click("All Entries")?;
    gui.click("Delete")?;
    assert_eq!(gui.entry_titles()?, Vec::<&str>::new());
    gui.click("Recycle Bin")?;
    assert_eq!(gui.entry_titles()?, ["Mail"]);

    gui.click("All Entries")?;
    gui.click("Personal Logins")?;
    gui.click(Id::new(ids::DELETE_GROUP))?;
    assert!(
        gui.app
            .snapshot
            .as_ref()
            .ok_or("vault locked")?
            .groups
            .iter()
            .any(|group| group.name == "Personal Logins" && group.depth == 2)
    );
    Ok(())
}

#[test]
fn ranks_search_results() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Personal Vault")?;
    gui.add_entry("Support Portal", "example")?;
    gui.add_entry("Example", "alex")?;
    gui.add_entry("Unrelated", "sam")?;
    gui.fill(ids::SEARCH, "example")?;
    assert_eq!(gui.entry_titles()?, ["Example", "Support Portal"]);
    gui.fill(ids::SEARCH, "missing")?;
    gui.visible("No matching entries")
}

#[test]
fn filters_and_inspects_passkeys_from_keepassxc() -> TestResult {
    let mut gui = Gui::new()?;
    let path = gui.path("keepassxc.kdbx");
    fs::write(
        &path,
        include_bytes!("../../../tests/fixtures/keepassxc-v41-full.kdbx"),
    )?;
    gui.fill(
        ids::UNLOCK_VAULT_PATH,
        path.to_str().ok_or("non-UTF-8 test path")?,
    )?;
    gui.unlock(PASSWORD)?;
    gui.click("Passkeys")?;
    assert_eq!(gui.entry_titles()?, ["GitHub Passkey Login"]);
    gui.click("GitHub Passkey Login")?;
    gui.visible("WebAuthn Passkey (KPEX_PASSKEY_*)")
}

#[test]
fn generates_password_and_applies_passphrase() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Personal Vault")?;
    gui.click("New Entry")?;
    gui.click("Generate")?;
    gui.visible("Password & Passphrase Generator")?;
    assert_eq!(gui.app.generator.mode, GeneratorMode::Password);
    let preview = gui
        .app
        .generator
        .preview
        .as_ref()
        .ok_or("missing preview")?;
    assert_eq!(
        preview.secret.expose_secret().len(),
        gui.app.generator.password_config.length
    );
    gui.click("Diceware Passphrase")?;
    assert_eq!(gui.app.generator.mode, GeneratorMode::Passphrase);
    let preview = gui
        .app
        .generator
        .preview
        .as_ref()
        .ok_or("missing preview")?;
    let passphrase = preview.secret.clone();
    gui.click("Apply to Entry")?;
    let draft = gui.app.entry_draft.as_ref().ok_or("missing entry draft")?;
    if draft.password.as_str() != passphrase.expose_secret() {
        return Err("generated passphrase did not reach the entry draft".into());
    }
    Ok(())
}

#[test]
fn upgrades_legacy_vault_and_reopens_it() -> TestResult {
    let mut gui = Gui::new()?;
    let legacy = gui.path("legacy.kdbx");
    fs::write(
        &legacy,
        include_bytes!("../../../tests/fixtures/keepassxc-v31-legacy.kdbx"),
    )?;
    gui.fill(
        ids::UNLOCK_VAULT_PATH,
        legacy.to_str().ok_or("non-UTF-8 test path")?,
    )?;
    gui.unlock("legacy-v31-pass")?;
    assert_eq!(
        gui.app
            .snapshot
            .as_ref()
            .ok_or("vault locked")?
            .format_version,
        FormatVersion::V3_1
    );
    gui.click("Upgrade to KDBX 4.1")?;
    gui.click("Lock")?;
    gui.unlock("legacy-v31-pass")?;
    assert_eq!(
        gui.app
            .snapshot
            .as_ref()
            .ok_or("vault locked")?
            .format_version,
        FormatVersion::V4_1
    );
    Ok(())
}

#[test]
#[ignore = "writes PNG files to MYKEEPASS_SCREENSHOT_DIR"]
fn capture_readme_screenshots() -> TestResult {
    let output = std::env::var_os("MYKEEPASS_SCREENSHOT_DIR")
        .ok_or("set MYKEEPASS_SCREENSHOT_DIR to an empty directory")?;
    let output = Path::new(&output);
    let mut gui = Gui::new()?;
    gui.click("Create New Vault")?;
    gui.screenshot(output, "create-vault.png")?;
    gui.create("Personal Vault")?;
    gui.click(Id::new(ids::NEW_GROUP))?;
    gui.fill(ids::NEW_GROUP_NAME, "Accounts")?;
    gui.click("Add")?;
    gui.add_entry("Email", "alex@example.com")?;
    gui.add_entry("Cloud Storage", "alex@example.com")?;
    gui.add_entry("Code Hosting", "alex")?;
    gui.click("Edit")?;
    gui.fill(ids::DRAFT_URL, "https://code.example.com")?;
    gui.fill(ids::DRAFT_PASSWORD, "example-only-password")?;
    gui.click("Save Entry")?;
    gui.app.snapshot.as_mut().ok_or("vault locked")?.path = Some(PathBuf::from("personal.kdbx"));
    gui.screenshot(output, "workspace.png")?;
    gui.click("Generator")?;
    gui.screenshot(output, "generator.png")?;
    gui.click("Done")?;
    gui.click("Sync & Settings")?;
    gui.fill(ids::SETTINGS_BASE_URL, "https://cloud.example.com/dav/")?;
    gui.screenshot(output, "webdav-settings.png")?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saves_webdav_settings_and_uploads_vault_in_background() -> TestResult {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/dav/", listener.local_addr()?);
    let mut config = AppConfig::default();
    config.webdav.auth_kind = WebDavAuthKind::None;
    let mut gui = Gui::with_config(config)?;
    gui.create("Personal Vault")?;
    gui.add_entry("Synced Entry", "alex")?;
    gui.click("Sync & Settings")?;
    gui.fill(ids::SETTINGS_BASE_URL, &url)?;
    gui.fill(ids::SETTINGS_REMOTE_PATH, "desktop.kdbx")?;
    gui.click(Id::new(ids::SETTINGS_ENABLE_WEBDAV))?;

    let (connection, ()) = tokio::try_join!(
        async {
            let mut sim = gui.simulator((1240.0, 1000.0));
            sim.click("Test Connection")?;
            let message = sim
                .into_messages()
                .next()
                .ok_or("missing connection test message")?;
            let mut stream =
                task::into_stream(gui.app.update(message)).ok_or("missing connection test task")?;
            let completion = stream.next().await.ok_or("missing connection result")?;
            match completion {
                Action::Output(message) => Ok::<_, Box<dyn Error>>(message),
                _ => Err("unexpected connection test action".into()),
            }
        },
        async {
            let mut request = DavRequest::accept(&listener).await?;
            assert_eq!(request.line, "OPTIONS /dav/ HTTP/1.1");
            request
                .reply("200 OK", "Allow: OPTIONS, PROPFIND, PUT\r\nDAV: 1\r\n")
                .await
        }
    )?;
    gui.send(connection);
    gui.visible("Connected (ETag concurrency=true, atomic MOVE=false)")?;
    gui.click("Save Settings")?;
    let config = AppConfig::load(&gui.app.paths.config_file)?;
    assert!(config.webdav.enabled);
    assert_eq!(config.webdav.base_url, url);
    assert_eq!(config.webdav.auth_kind, WebDavAuthKind::None);

    let mut request = DavRequest::accept(&listener).await?;
    assert_eq!(request.line, "PROPFIND /dav/desktop.kdbx HTTP/1.1");
    request.reply("404 Not Found", "").await?;
    let mut request = DavRequest::accept(&listener).await?;
    assert_eq!(request.line, "PUT /dav/desktop.kdbx HTTP/1.1");
    assert_eq!(request.if_none_match.as_deref(), Some("*"));
    // A sync export may use fresh encryption salts. Open the upload to
    // verify the contents rather than comparing it to the local ciphertext.
    let remote = gui.path("remote.kdbx");
    fs::write(&remote, &request.body)?;
    let mut uploaded = mykeepass_core::VaultService::new();
    uploaded.open_file(
        &remote,
        mykeepass_core::MasterCredentials::new().with_password(PASSWORD),
    )?;
    assert_eq!(uploaded.database()?.root.entries.len(), 1);
    request
        .reply("201 Created", "ETag: \"desktop-1\"\r\n")
        .await?;

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            gui.send(Message::Tick(Instant::now()));
            if gui.app.sync_snapshot.last_sync_at.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    gui.visible("Synced")?;
    gui.click("Lock")?;
    assert!(gui.app.sync_handle.is_none());
    assert_eq!(
        gui.app.sync_snapshot.status,
        mykeepass_sync::SyncStatus::PausedLocked
    );
    Ok(())
}

struct DavRequest {
    socket: tokio::net::TcpStream,
    line: String,
    if_none_match: Option<String>,
    body: Vec<u8>,
}

impl DavRequest {
    async fn accept(listener: &tokio::net::TcpListener) -> TestResult<Self> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

        tokio::time::timeout(Duration::from_secs(5), async {
            let (socket, _) = listener.accept().await?;
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await?;
            let mut length = 0;
            let mut if_none_match = None;
            loop {
                let mut header = String::new();
                if socket.read_line(&mut header).await? == 0 {
                    return Err("incomplete HTTP headers".into());
                }
                if header == "\r\n" {
                    break;
                }
                if let Some((name, value)) = header.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse()?;
                    } else if name.eq_ignore_ascii_case("if-none-match") {
                        if_none_match = Some(value.trim().to_owned());
                    }
                }
            }
            let mut body = vec![0; length];
            socket.read_exact(&mut body).await?;
            Ok(Self {
                socket: socket.into_inner(),
                line: line.trim_end().to_owned(),
                if_none_match,
                body,
            })
        })
        .await?
    }

    async fn reply(&mut self, status: &str, headers: &str) -> TestResult {
        use tokio::io::AsyncWriteExt;

        self.socket
            .write_all(
                format!(
                    "HTTP/1.1 {status}\r\n{headers}Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        self.socket.shutdown().await?;
        Ok(())
    }
}

#[tokio::test]
async fn idle_lock_waits_for_the_shared_vault() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Personal Vault")?;
    gui.app
        .idle_tracker
        .set_timeout(Some(Duration::from_secs(1)));
    let vault = Arc::clone(&gui.app.vault);
    let guard = vault.lock().await;

    let lock = gui
        .app
        .update(Message::Tick(gui.app.now + Duration::from_secs(1)));
    let mut stream = task::into_stream(lock).ok_or("missing deferred vault lock")?;
    assert!(!gui.app.is_unlocked());
    assert!(guard.is_unlocked());
    drop(guard);

    gui.app.refresh_snapshot();
    assert!(!gui.app.is_unlocked());
    let completion = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await?
        .ok_or("missing vault lock completion")?;
    let Action::Output(message) = completion else {
        return Err("unexpected vault lock action".into());
    };
    gui.send(message);
    assert!(!vault.lock().await.is_unlocked());
    gui.unlock(PASSWORD)
}

#[test]
fn unlock_worker_keeps_ui_responsive_and_rejects_duplicates() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Personal Vault")?;
    gui.send(Message::LockVault);
    gui.send(Message::MasterPasswordChanged(PASSWORD.to_owned()));
    let unlock = gui.app.update(Message::SubmitUnlockOrCreate);
    assert!(gui.app.unlock_pending());
    assert!(!gui.app.is_unlocked());
    gui.send(Message::VaultPathPicked(Some(gui.path("wrong.kdbx"))));
    gui.send(Message::MasterPasswordChanged("changed mid-flight".into()));
    assert_eq!(gui.app.unlock.password.as_str(), PASSWORD);
    assert_eq!(
        gui.app.unlock.vault_path_input,
        gui.path("vault.kdbx").display().to_string()
    );
    assert!(task::into_stream(gui.app.update(Message::SubmitUnlockOrCreate)).is_none());
    let now = gui.app.now + Duration::from_secs(1);
    gui.send(Message::Tick(now));
    assert_eq!(gui.app.now, now);
    gui.finish(unlock);
    assert!(gui.app.is_unlocked(), "{:?}", gui.app.unlock.error);
    assert!(!gui.app.unlock_pending());
    Ok(())
}

#[test]
fn lock_discards_late_unlock_completion() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Personal Vault")?;
    gui.send(Message::LockVault);
    gui.send(Message::MasterPasswordChanged(PASSWORD.to_owned()));
    let unlock = gui.app.update(Message::SubmitUnlockOrCreate);
    assert!(gui.app.unlock_pending());
    gui.send(Message::LockVault);
    gui.send(Message::MasterPasswordChanged(PASSWORD.to_owned()));
    let retry = gui.app.update(Message::SubmitUnlockOrCreate);
    gui.finish(unlock);
    assert!(!gui.app.is_unlocked());
    assert!(!gui.app.vault.try_lock()?.is_unlocked());
    assert!(
        gui.app.unlock_pending(),
        "stale result must not clear the new request"
    );
    gui.finish(retry);
    assert!(gui.app.is_unlocked());
    Ok(())
}

#[test]
fn unlock_worker_failure_allows_retry() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Personal Vault")?;
    gui.send(Message::LockVault);
    gui.send(Message::MasterPasswordChanged("incorrect".to_owned()));
    gui.send(Message::SubmitUnlockOrCreate);
    assert!(!gui.app.is_unlocked());
    assert!(!gui.app.unlock_pending());
    assert!(gui.app.unlock.error.is_some());
    gui.unlock(PASSWORD)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn biometric_prompt_waits_on_worker_while_ui_handles_events() -> TestResult {
    struct WaitingGate {
        entered: std::sync::mpsc::Sender<std::thread::ThreadId>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl mykeepass_core::BiometricGate for WaitingGate {
        fn is_available(&self) -> bool {
            true
        }
        fn verify(&self, _: &str) -> Result<(), mykeepass_core::PlatformError> {
            self.entered
                .send(std::thread::current().id())
                .map_err(|e| mykeepass_core::PlatformError::Backend(e.to_string()))?;
            self.release
                .lock()
                .map_err(|e| mykeepass_core::PlatformError::Backend(e.to_string()))?
                .recv_timeout(Duration::from_secs(5))
                .map_err(|e| mykeepass_core::PlatformError::Backend(e.to_string()))?;
            Err(mykeepass_core::PlatformError::Cancelled)
        }
    }
    let mut gui = Gui::new()?;
    let (entered, worker) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel();
    gui.app.biometric_gate = Arc::new(WaitingGate {
        entered,
        release: std::sync::Mutex::new(wait),
    });
    gui.send(Message::UnlockVaultPathChanged(
        gui.path("unused.kdbx").display().to_string(),
    ));
    let ui_thread = std::thread::current().id();
    let job = gui.app.update(Message::BiometricQuickUnlock);
    let mut stream = task::into_stream(job).ok_or("missing biometric task")?;
    let completion = tokio::spawn(async move { stream.next().await });
    let worker_thread = worker.recv_timeout(Duration::from_secs(5))?;
    assert_ne!(ui_thread, worker_thread);
    let now = gui.app.now + Duration::from_secs(1);
    gui.send(Message::Tick(now));
    assert_eq!(gui.app.now, now);
    assert!(gui.app.unlock_pending());
    release.send(())?;
    let action = tokio::time::timeout(Duration::from_secs(5), completion)
        .await??
        .ok_or("missing completion")?;
    let Action::Output(message) = action else {
        return Err("unexpected biometric action".into());
    };
    gui.send(message);
    assert!(!gui.app.unlock_pending());
    assert!(!gui.app.is_unlocked());
    assert!(gui.app.unlock.error.is_some());
    Ok(())
}
