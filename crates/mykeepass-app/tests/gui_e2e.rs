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
        let mut gui = Self::with_config(AppConfig::default())?;
        gui.send(Message::SetUnlockMode(mykeepass_app::UnlockMode::Unlock));
        Ok(gui)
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
            file_access: Arc::new(mykeepass_platform_desktop::LocalFiles),
            tray: None,
            system_dark_mode: true,
            use_fast_test_kdf: true,
        };
        let (mut app, task) = MyKeePassApp::boot(&launch, deps);
        app.background_sync = false;
        let mut gui = Self { app, dir };
        gui.finish(task);
        Ok(gui)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn restart(&mut self) {
        let launch = LaunchOptions {
            data_dir: Some(self.app.paths.config_dir.clone()),
            ..LaunchOptions::default()
        };
        let deps = AppDependencies {
            paths: self.app.paths.clone(),
            secret_store: self.app.secret_store.clone(),
            biometric_gate: Arc::new(UnavailableBiometricGate),
            clipboard_backend: Arc::new(MemoryClipboard::default()),
            file_access: Arc::new(mykeepass_platform_desktop::LocalFiles),
            tray: None,
            system_dark_mode: true,
            use_fast_test_kdf: true,
        };
        let (mut app, boot) = MyKeePassApp::boot(&launch, deps);
        app.background_sync = false;
        self.app = app;
        self.finish(boot);
    }

    fn private_path(&self) -> PathBuf {
        self.app.managed.selected.as_ref().map_or_else(
            || self.path("vault.kdbx"),
            |record| {
                self.app
                    .paths
                    .managed_dir
                    .join(&record.id)
                    .join("working.kdbx")
            },
        )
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
        Simulator::with_size(
            iced::Settings {
                default_font: mykeepass_app::theme::UI_FONT,
                ..iced::Settings::default()
            },
            size,
            view::root(&self.app),
        )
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

    fn begin_file_dialog(&mut self, message: Message) -> TestResult<mykeepass_app::FileJobToken> {
        // Reserve the captured target, then emulate the native picker callback
        // without polling the task that would open a real OS dialog.
        let _picker = self.app.update(message);
        self.app
            .file_job_token()
            .ok_or_else(|| "file dialog did not start".into())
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
                            matches!(action, Action::Output(_) | Action::Widget(_)),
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
        if id == ids::UNLOCK_PASSWORD
            && !self.app.managed.choosing()
            && self.app.managed.selected.is_none()
            && !self.app.managed.credentials()
        {
            self.send(Message::ContinueStorage);
        }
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

    fn contains(&self, label: &str) -> TestResult {
        let mut sim = self.simulator((1240.0, 1000.0));
        let _ = sim.find(label)?;
        Ok(())
    }

    fn create(&mut self, name: &str) -> TestResult {
        let path = self.path("vault.kdbx");
        self.click(if self.app.managed.choosing() {
            "Create vault"
        } else {
            "Create New Vault"
        })?;
        self.fill(
            ids::UNLOCK_VAULT_PATH,
            path.to_str().ok_or("non-UTF-8 test path")?,
        )?;
        self.click("Continue")?;
        self.fill(ids::UNLOCK_VAULT_NAME, name)?;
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
    gui.click("Settings")?;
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
    let token = gui.begin_file_dialog(Message::AttachFilePrompt)?;
    gui.send(Message::AttachFileSelected(token, Some(attachment)));
    gui.visible("example.txt")?;
    let token = gui.begin_file_dialog(Message::ExportAttachmentPrompt("example.txt".into()))?;
    gui.send(Message::ExportAttachmentSelected(
        token,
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
    gui.visible("Passkey")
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
    gui.click("Settings")?;
    gui.click("Storage")?;
    gui.send(Message::StorageKind(true));
    gui.fill(ids::SETTINGS_BASE_URL, "https://cloud.example.com/dav/")?;
    gui.screenshot(output, "webdav-settings.png")?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn saves_webdav_settings_and_uploads_vault_in_background() -> TestResult {
    use mykeepass_core::managed::StorageBinding;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/dav/", listener.local_addr()?);
    let mut gui = Gui::new()?;
    gui.create("Personal Vault")?;
    gui.add_entry("Synced Entry", "alex")?;
    let previous_bytes = fs::read(gui.path("vault.kdbx"))?;
    gui.click("Settings")?;
    gui.click("Storage")?;
    gui.send(Message::StorageKind(true));
    gui.fill(ids::SETTINGS_BASE_URL, &url)?;
    gui.fill(ids::SETTINGS_REMOTE_PATH, "desktop.kdbx")?;
    gui.send(Message::SettingsAuthKindChanged(WebDavAuthKind::None));
    let changing = gui.app.update(Message::ChangeStorage);
    let (messages, uploaded_bytes) = tokio::try_join!(all_outputs(changing), async {
        for _ in 0..2 {
            let mut request = DavRequest::accept(&listener).await?;
            assert_eq!(request.line, "PROPFIND /dav/desktop.kdbx HTTP/1.1");
            request.reply("404 Not Found", "").await?;
        }
        let mut request = DavRequest::accept(&listener).await?;
        assert_eq!(request.line, "PUT /dav/desktop.kdbx HTTP/1.1");
        assert_eq!(request.if_none_match.as_deref(), Some("*"));
        request
            .reply("201 Created", "ETag: \"desktop-1\"\r\n")
            .await?;
        Ok::<_, Box<dyn Error>>(request.body)
    })?;
    for message in messages {
        gui.send(message);
    }
    let active = gui
        .app
        .managed
        .active
        .as_ref()
        .ok_or("missing managed vault")?;
    assert!(
        matches!(&active.record.storage, StorageBinding::WebDav { base_url, resource, .. } if base_url == &url && resource == "desktop.kdbx")
    );
    assert!(!active.store.pending(&active.record)?);
    assert_eq!(fs::read(gui.path("vault.kdbx"))?, previous_bytes);
    let mut uploaded = mykeepass_core::VaultService::new();
    uploaded.open_bytes(
        &uploaded_bytes,
        mykeepass_core::MasterCredentials::from_password(PASSWORD),
    )?;
    assert_eq!(uploaded.database()?.root.entries.len(), 1);
    gui.send(Message::LockVault);
    drop(listener);
    gui.unlock(PASSWORD)?;
    assert_eq!(gui.entry_titles()?, ["Synced Entry"]);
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

    async fn reply_body(&mut self, status: &str, headers: &str, bytes: &[u8]) -> TestResult {
        use tokio::io::AsyncWriteExt;
        self.socket
            .write_all(
                format!(
                    "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                )
                .as_bytes(),
            )
            .await?;
        self.socket.write_all(bytes).await?;
        self.socket.shutdown().await?;
        Ok(())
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
        gui.private_path().display().to_string()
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
    gui.create("Biometric worker")?;
    gui.send(Message::LockVault);
    let (entered, worker) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel();
    gui.app.biometric_gate = Arc::new(WaitingGate {
        entered,
        release: std::sync::Mutex::new(wait),
    });
    let ui_thread = std::thread::current().id();
    let job = gui.app.update(Message::BiometricQuickUnlock);
    let mut stream = task::into_stream(job).ok_or("missing biometric task")?;
    let completion = tokio::spawn(async move { stream.next().await });
    let worker_thread =
        tokio::task::spawn_blocking(move || worker.recv_timeout(Duration::from_secs(5))).await??;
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

/// The first backup waits for an explicit release; later backups run normally.
struct ControlledBackup {
    entered: tokio::sync::mpsc::UnboundedSender<std::thread::ThreadId>,
    release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    fail: std::sync::atomic::AtomicBool,
    calls: std::sync::atomic::AtomicUsize,
}

impl mykeepass_core::BackupStore for ControlledBackup {
    fn save_backup(&self, _: &str, _: &[u8]) -> Result<(), mykeepass_core::PlatformError> {
        use mykeepass_core::PlatformError;
        use std::sync::atomic::Ordering;
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(release) = self
            .release
            .lock()
            .map_err(|e| PlatformError::Backend(e.to_string()))?
            .take()
        {
            self.entered
                .send(std::thread::current().id())
                .map_err(|e| PlatformError::Backend(e.to_string()))?;
            release
                .recv_timeout(Duration::from_secs(5))
                .map_err(|e| PlatformError::Backend(e.to_string()))?;
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(PlatformError::Backend("controlled backup failure".into()));
        }
        Ok(())
    }
}

fn install_backup(gui: &mut Gui, backup: Arc<dyn mykeepass_core::BackupStore>) -> TestResult {
    let mut vault = gui.app.vault.try_lock()?;
    *vault = std::mem::take(&mut *vault).with_backup_store(backup);
    Ok(())
}

async fn next_output(task: iced::Task<Message>) -> TestResult<Message> {
    let mut stream = task::into_stream(task).ok_or("missing worker task")?;
    match tokio::time::timeout(Duration::from_secs(5), stream.next()).await? {
        Some(Action::Output(message)) => Ok(message),
        _ => Err("missing worker completion".into()),
    }
}

#[tokio::test]
async fn save_worker_allows_executor_and_ui_progress_and_coalesces_requests() -> TestResult {
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.create("Save worker")?;
    let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
    let (release, wait) = std::sync::mpsc::channel();
    let backup = Arc::new(ControlledBackup {
        entered,
        release: std::sync::Mutex::new(Some(wait)),
        fail: false.into(),
        calls: 0.into(),
    });
    install_backup(&mut gui, backup.clone())?;
    let ui_thread = std::thread::current().id();
    let save = gui.app.update(Message::SaveVault);
    let running = tokio::spawn(async move { next_output(save).await.map_err(|e| e.to_string()) });
    let worker_thread = tokio::time::timeout(Duration::from_secs(5), started.recv())
        .await?
        .ok_or("worker did not start")?;
    assert_ne!(worker_thread, ui_thread);
    // On this single-thread executor, reaching this point while the backup is
    // held proves the blocking operation did not occupy the executor thread.
    let now = gui.app.now + Duration::from_secs(1);
    gui.send(Message::Tick(now));
    assert_eq!(gui.app.now, now);
    assert!(task::into_stream(gui.app.update(Message::SaveVault)).is_none());
    assert!(task::into_stream(gui.app.update(Message::SaveVault)).is_none());
    // Capture a queued command without blocking the UI or losing its draft.
    gui.app.new_group_input = Some("Keep this input".into());
    let command = gui.app.update(Message::CreateGroupConfirm);
    let queued = tokio::spawn(async move { next_output(command).await.map_err(|e| e.to_string()) });
    assert_eq!(gui.app.new_group_input.as_deref(), Some("Keep this input"));
    assert!(task::into_stream(gui.app.update(Message::CreateGroupConfirm)).is_none());
    release.send(())?;
    gui.send(running.await??);
    gui.send(queued.await??);
    assert!(backup.calls.load(Ordering::SeqCst) >= 2);
    assert!(gui.app.new_group_input.is_none());
    assert!(gui.app.snapshot.as_ref().is_some_and(|s| !s.dirty));
    Ok(())
}

#[test]
fn failed_autosave_keeps_changes_and_manual_save_can_retry() -> TestResult {
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.create("Save recovery")?;
    let (entered, _) = tokio::sync::mpsc::unbounded_channel();
    let backup = Arc::new(ControlledBackup {
        entered,
        release: std::sync::Mutex::new(None),
        fail: true.into(),
        calls: 0.into(),
    });
    install_backup(&mut gui, backup.clone())?;
    gui.app.new_group_input = Some("Unsaved group".into());
    gui.send(Message::CreateGroupConfirm);
    assert!(gui.app.snapshot.as_ref().is_some_and(|s| s.dirty));
    assert!(gui.app.notice.as_ref().is_some_and(|n| {
        n.text.contains("changes remain unsaved") && n.text.contains("controlled backup failure")
    }));
    assert_eq!(backup.calls.load(Ordering::SeqCst), 1);
    backup.fail.store(false, Ordering::SeqCst);
    gui.send(Message::SaveVault);
    assert!(gui.app.snapshot.as_ref().is_some_and(|s| !s.dirty));
    gui.send(Message::LockVault);
    gui.unlock(PASSWORD)?;
    assert!(
        gui.app
            .snapshot
            .as_ref()
            .is_some_and(|s| { s.groups.iter().any(|g| g.name == "Unsaved group") })
    );
    Ok(())
}

#[tokio::test]
async fn mutation_after_saved_revision_schedules_another_autosave() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Revision ordering")?;
    let save = gui.app.update(Message::SaveVault);
    // Finish writing, but withhold delivery of its completion to the UI.
    let completion = next_output(save).await?;
    gui.app.new_group_input = Some("Newer revision".into());
    gui.send(Message::CreateGroupConfirm);
    assert!(gui.app.snapshot.as_ref().is_some_and(|s| !s.dirty));
    gui.send(completion);
    assert!(gui.app.snapshot.as_ref().is_some_and(|s| !s.dirty));
    gui.send(Message::LockVault);
    gui.unlock(PASSWORD)?;
    assert!(
        gui.app
            .snapshot
            .as_ref()
            .is_some_and(|s| { s.groups.iter().any(|g| g.name == "Newer revision") })
    );
    Ok(())
}

#[tokio::test]
async fn lock_rejects_late_save_completion_after_reunlock() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Save session")?;
    let save = gui.app.update(Message::SaveVault);
    let completion = next_output(save).await?;
    gui.send(Message::LockVault);
    gui.unlock(PASSWORD)?;
    let revision = gui
        .app
        .snapshot
        .as_ref()
        .ok_or("missing snapshot")?
        .revision;
    let notice = gui.app.notice.as_ref().map(|n| n.text.clone());
    gui.send(completion);
    assert_eq!(
        gui.app.snapshot.as_ref().map(|s| s.revision),
        Some(revision)
    );
    assert_eq!(gui.app.notice.as_ref().map(|n| n.text.clone()), notice);
    // Lock must also wait for an accepted save that has not been polled yet.
    let unpolled = gui.app.update(Message::SaveVault);
    let locking = gui.app.update(Message::LockVault);
    let (completion, locked) = tokio::try_join!(next_output(unpolled), next_output(locking))?;
    gui.send(completion);
    gui.send(locked);
    assert!(!gui.app.is_unlocked());
    Ok(())
}

#[tokio::test]
async fn locking_during_a_save_waits_for_write_and_discards_its_ui_completion() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Lock during save")?;
    let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
    let (release, wait) = std::sync::mpsc::channel();
    install_backup(
        &mut gui,
        Arc::new(ControlledBackup {
            entered,
            release: std::sync::Mutex::new(Some(wait)),
            fail: false.into(),
            calls: 0.into(),
        }),
    )?;
    let save = gui.app.update(Message::SaveVault);
    let running = tokio::spawn(async move { next_output(save).await.map_err(|e| e.to_string()) });
    tokio::time::timeout(Duration::from_secs(5), started.recv())
        .await?
        .ok_or("worker did not start")?;
    let lock = gui.app.update(Message::LockVault);
    assert!(!gui.app.is_unlocked());
    let locking = tokio::spawn(async move { next_output(lock).await.map_err(|e| e.to_string()) });
    tokio::task::yield_now().await;
    assert!(!locking.is_finished());
    release.send(())?;
    gui.send(running.await??);
    assert!(!gui.app.is_unlocked());
    assert!(
        gui.app
            .notice
            .as_ref()
            .is_some_and(|n| n.text == "Vault locked")
    );
    gui.send(locking.await??);
    assert!(!gui.app.vault.lock().await.is_unlocked());
    gui.unlock(PASSWORD)
}

#[tokio::test]
async fn quit_flushes_coalesced_newer_edits_before_exit() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Quit ordering")?;
    let save = gui.app.update(Message::SaveVault);
    let completion = next_output(save).await?;
    gui.app.new_group_input = Some("Saved before exit".into());
    gui.send(Message::CreateGroupConfirm);
    let quit = gui.app.update(Message::Quit);
    assert!(!gui.app.is_unlocked());
    let locked = next_output(quit).await?;
    gui.send(completion);
    let mut exit = task::into_stream(gui.app.update(locked)).ok_or("missing exit task")?;
    assert!(matches!(exit.next().await, Some(Action::Exit)));
    let mut reopened = mykeepass_core::VaultService::new();
    reopened.open_file(
        gui.private_path(),
        mykeepass_core::MasterCredentials::from_password(PASSWORD),
    )?;
    assert!(
        reopened
            .database()?
            .root
            .groups
            .iter()
            .any(|g| g.name == "Saved before exit")
    );
    Ok(())
}

/// Blocks one availability or enrollment read; all state is isolated in memory.
struct StatusBackend {
    inner: MemorySecretStore,
    block_availability: bool,
    entered: tokio::sync::mpsc::UnboundedSender<(String, std::thread::ThreadId)>,
    release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    availability_calls: std::sync::atomic::AtomicUsize,
    enrollment_reads: std::sync::atomic::AtomicUsize,
    verification_calls: std::sync::atomic::AtomicUsize,
    fail_reads: std::sync::atomic::AtomicBool,
}

impl StatusBackend {
    fn wait_once(&self, key: &str) -> Result<(), mykeepass_core::PlatformError> {
        use mykeepass_core::PlatformError;
        if let Some(release) = self
            .release
            .lock()
            .map_err(|e| PlatformError::Backend(e.to_string()))?
            .take()
        {
            self.entered
                .send((key.to_owned(), std::thread::current().id()))
                .map_err(|e| PlatformError::Backend(e.to_string()))?;
            release
                .recv_timeout(Duration::from_secs(5))
                .map_err(|e| PlatformError::Backend(e.to_string()))?;
        }
        Ok(())
    }
}

impl mykeepass_core::BiometricGate for StatusBackend {
    fn is_available(&self) -> bool {
        self.availability_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        !self.block_availability || self.wait_once("availability").is_ok()
    }
    fn verify(&self, _: &str) -> Result<(), mykeepass_core::PlatformError> {
        self.verification_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

impl mykeepass_core::SecretStore for StatusBackend {
    fn get_secret(
        &self,
        key: &str,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, mykeepass_core::PlatformError> {
        if !key.starts_with("quick_unlock:v1:") {
            return self.inner.get_secret(key);
        }
        self.enrollment_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // Capture the value before waiting, so the test can change enrollment
        // and prove that a late result is rejected even for the same path.
        let result = if self.fail_reads.load(std::sync::atomic::Ordering::SeqCst) {
            Err(mykeepass_core::PlatformError::Backend(
                "controlled status failure".into(),
            ))
        } else {
            self.inner.get_secret(key)
        };
        if !self.block_availability {
            self.wait_once(key)?;
        }
        result
    }
    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), mykeepass_core::PlatformError> {
        self.inner.set_secret(key, value)
    }
    fn delete_secret(&self, key: &str) -> Result<(), mykeepass_core::PlatformError> {
        self.inner.delete_secret(key)
    }
}

#[tokio::test]
async fn biometric_status_keeps_views_and_executor_responsive_and_coalesces_paths() -> TestResult {
    use mykeepass_core::SecretStore as _;
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
    let (release, wait) = std::sync::mpsc::channel();
    let backend = Arc::new(StatusBackend {
        inner: MemorySecretStore::default(),
        block_availability: true,
        entered,
        release: std::sync::Mutex::new(Some(wait)),
        availability_calls: 0.into(),
        enrollment_reads: 0.into(),
        verification_calls: 0.into(),
        fail_reads: false.into(),
    });
    backend.set_secret("quick_unlock:v1:latest.kdbx", &[0])?;
    gui.app.biometric_gate = backend.clone();
    gui.app.secret_store = backend.clone();
    let job = gui
        .app
        .update(Message::UnlockVaultPathChanged("first.kdbx".into()));
    let running = tokio::spawn(async move { next_output(job).await.map_err(|e| e.to_string()) });
    let (_, worker_thread) = tokio::time::timeout(Duration::from_secs(5), started.recv())
        .await?
        .ok_or("status worker did not start")?;
    assert_ne!(worker_thread, std::thread::current().id());
    for path in ["middle.kdbx", "latest.kdbx"] {
        gui.send(Message::UnlockVaultPathChanged(path.into()));
        gui.send(Message::MasterPasswordChanged("typing continues".into()));
        let _ = gui.simulator((1240.0, 1000.0));
        assert!(!gui.app.can_biometric_quick_unlock_current_path());
    }
    let now = gui.app.now + Duration::from_secs(1);
    gui.send(Message::Tick(now));
    assert_eq!(gui.app.now, now);
    assert_eq!(backend.availability_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.enrollment_reads.load(Ordering::SeqCst), 0);
    release.send(())?;
    let latest = gui.app.update(running.await??);
    assert!(gui.app.quick_unlock_status().is_none());
    let completion = next_output(latest).await?;
    gui.send(completion);
    assert!(gui.app.can_biometric_quick_unlock_current_path());
    // The intermediate path never got a worker, and views/password typing reuse
    // the accepted cache instead of re-entering the platform APIs.
    for _ in 0..3 {
        let _ = gui.simulator((1240.0, 1000.0));
        gui.send(Message::MasterPasswordChanged("still typing".into()));
    }
    assert_eq!(backend.availability_calls.load(Ordering::SeqCst), 2);
    assert_eq!(backend.enrollment_reads.load(Ordering::SeqCst), 2);
    assert_eq!(backend.verification_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn keychain_status_result_from_an_old_session_cannot_populate_settings() -> TestResult {
    use mykeepass_core::SecretStore as _;
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.create("Status session")?;
    let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
    let (release, wait) = std::sync::mpsc::channel();
    let backend = Arc::new(StatusBackend {
        inner: MemorySecretStore::default(),
        block_availability: false,
        entered,
        release: std::sync::Mutex::new(Some(wait)),
        availability_calls: 0.into(),
        enrollment_reads: 0.into(),
        verification_calls: 0.into(),
        fail_reads: false.into(),
    });
    let key = format!("quick_unlock:v1:{}", gui.private_path().display());
    backend.set_secret(&key, &[0])?;
    gui.app.biometric_gate = backend.clone();
    gui.app.secret_store = backend.clone();
    let job = gui.app.update(Message::OpenSettings);
    let running = tokio::spawn(async move {
        let mut stream = task::into_stream(job).ok_or("missing status task")?;
        while let Some(action) = stream.next().await {
            if let Action::Output(message @ Message::QuickUnlockStatusCompleted(_, _)) = action {
                return Ok::<_, String>(message);
            }
        }
        Err("missing status completion".into())
    });
    let (queried_key, worker_thread) = tokio::time::timeout(Duration::from_secs(5), started.recv())
        .await?
        .ok_or("status worker did not start")?;
    assert_eq!(queried_key, key);
    assert_ne!(worker_thread, std::thread::current().id());
    gui.contains("Checking Biometric Quick-Unlock…")?;
    gui.send(Message::SettingsAutoLockMinutesChanged("12".into()));
    gui.contains("Checking Biometric Quick-Unlock…")?;
    backend.delete_secret(&key)?;
    gui.send(Message::LockVault);
    gui.unlock(PASSWORD)?;
    gui.send(Message::OpenSettings);
    assert_eq!(backend.enrollment_reads.load(Ordering::SeqCst), 1);
    release.send(())?;
    let fresh = gui.app.update(running.await??);
    assert!(gui.app.quick_unlock_status().is_none());
    let completion = next_output(fresh).await?;
    gui.send(completion);
    assert!(!gui.app.is_current_vault_quick_unlock_enrolled());
    gui.contains("Enable Quick-Unlock")?;
    for _ in 0..3 {
        let _ = gui.simulator((1240.0, 1000.0));
    }
    assert_eq!(backend.enrollment_reads.load(Ordering::SeqCst), 2);
    assert_eq!(backend.verification_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn biometric_status_failure_is_cached_and_can_retry_then_refresh_after_toggle() -> TestResult {
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.create("Status retry")?;
    let (entered, _) = tokio::sync::mpsc::unbounded_channel();
    let backend = Arc::new(StatusBackend {
        inner: MemorySecretStore::default(),
        block_availability: false,
        entered,
        release: std::sync::Mutex::new(None),
        availability_calls: 0.into(),
        enrollment_reads: 0.into(),
        verification_calls: 0.into(),
        fail_reads: true.into(),
    });
    gui.app.biometric_gate = backend.clone();
    gui.app.secret_store = backend.clone();
    gui.send(Message::OpenSettings);
    gui.contains("Could not check Biometric Quick-Unlock")?;
    for _ in 0..3 {
        let _ = gui.simulator((1240.0, 1000.0));
    }
    assert_eq!(backend.enrollment_reads.load(Ordering::SeqCst), 1);
    backend.fail_reads.store(false, Ordering::SeqCst);
    gui.contains("Retry")?;
    gui.send(Message::RefreshQuickUnlockStatus);
    gui.contains("Enable Quick-Unlock")?;
    assert_eq!(backend.verification_calls.load(Ordering::SeqCst), 0);
    gui.send(Message::SettingsToggleQuickUnlock);
    assert!(gui.app.is_current_vault_quick_unlock_enrolled());
    gui.contains("Disable Quick-Unlock")?;
    gui.send(Message::SettingsToggleQuickUnlock);
    assert!(!gui.app.is_current_vault_quick_unlock_enrolled());
    gui.contains("Enable Quick-Unlock")?;
    assert_eq!(backend.verification_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

struct ControlledFiles {
    block_reads: bool,
    entered: tokio::sync::mpsc::UnboundedSender<(PathBuf, std::thread::ThreadId)>,
    release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    reads: std::sync::atomic::AtomicUsize,
    writes: std::sync::atomic::AtomicUsize,
    fail_reads: std::sync::atomic::AtomicBool,
    fail_writes: std::sync::atomic::AtomicBool,
}

impl ControlledFiles {
    fn wait_once(&self, path: &Path) -> Result<(), mykeepass_core::PlatformError> {
        use mykeepass_core::PlatformError;
        if let Some(wait) = self
            .release
            .lock()
            .map_err(|e| PlatformError::Backend(e.to_string()))?
            .take()
        {
            self.entered
                .send((path.to_owned(), std::thread::current().id()))
                .map_err(|e| PlatformError::Backend(e.to_string()))?;
            wait.recv_timeout(Duration::from_secs(5))
                .map_err(|e| PlatformError::Backend(e.to_string()))?;
        }
        Ok(())
    }
}

impl mykeepass_platform_desktop::FileAccess for ControlledFiles {
    fn read(
        &self,
        path: &Path,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, mykeepass_core::PlatformError> {
        use std::sync::atomic::Ordering;
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.fail_reads.load(Ordering::SeqCst) {
            return Err(mykeepass_core::PlatformError::Backend(
                "controlled read failure".into(),
            ));
        }
        let bytes = mykeepass_platform_desktop::LocalFiles.read(path)?;
        if self.block_reads {
            self.wait_once(path)?;
        }
        Ok(bytes)
    }
    fn write_atomic(&self, path: &Path, bytes: &[u8]) -> Result<(), mykeepass_core::PlatformError> {
        use std::sync::atomic::Ordering;
        self.writes.fetch_add(1, Ordering::SeqCst);
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err(mykeepass_core::PlatformError::Backend(
                "controlled write failure".into(),
            ));
        }
        if !self.block_reads {
            self.wait_once(path)?;
        }
        mykeepass_platform_desktop::LocalFiles.write_atomic(path, bytes)
    }
}

struct FileControl {
    backend: Arc<ControlledFiles>,
    started: tokio::sync::mpsc::UnboundedReceiver<(PathBuf, std::thread::ThreadId)>,
    release: std::sync::mpsc::Sender<()>,
}

impl FileControl {
    fn new(gui: &mut Gui, block_reads: bool) -> Self {
        let (entered, started) = tokio::sync::mpsc::unbounded_channel();
        let (release, wait) = std::sync::mpsc::channel();
        let backend = Arc::new(ControlledFiles {
            block_reads,
            entered,
            release: std::sync::Mutex::new(Some(wait)),
            reads: 0.into(),
            writes: 0.into(),
            fail_reads: false.into(),
            fail_writes: false.into(),
        });
        gui.app.files = mykeepass_platform_desktop::FileService::new(backend.clone());
        Self {
            backend,
            started,
            release,
        }
    }
    async fn wait(&mut self) -> TestResult<PathBuf> {
        let (path, thread) = tokio::time::timeout(Duration::from_secs(5), self.started.recv())
            .await?
            .ok_or("file worker did not start")?;
        assert_ne!(thread, std::thread::current().id());
        Ok(path)
    }
}

#[tokio::test]
async fn attachment_import_captures_picker_entry_and_keeps_executor_responsive() -> TestResult {
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.create("Import target")?;
    gui.add_entry("Original entry", "first")?;
    let original = gui
        .app
        .selected_entry_uuid
        .ok_or("missing original entry")?;
    gui.add_entry("Other entry", "second")?;
    let other = gui.app.selected_entry_uuid.ok_or("missing other entry")?;
    gui.send(Message::SelectEntry(original));
    let token = gui.begin_file_dialog(Message::AttachFilePrompt)?;
    gui.send(Message::SelectEntry(other));
    let path = gui.path("captured.txt");
    fs::write(&path, b"attachment for original entry")?;
    let mut control = FileControl::new(&mut gui, true);
    let import = gui
        .app
        .update(Message::AttachFileSelected(token, Some(path.clone())));
    let running = tokio::spawn(async move { next_output(import).await.map_err(|e| e.to_string()) });
    assert_eq!(control.wait().await?, path);
    let now = gui.app.now + Duration::from_secs(1);
    gui.send(Message::Tick(now));
    assert_eq!(gui.app.now, now);
    assert!(task::into_stream(gui.app.update(Message::AttachFilePrompt)).is_none());
    assert!(
        task::into_stream(
            gui.app
                .update(Message::AttachFileSelected(token, Some(path)))
        )
        .is_none()
    );
    assert_eq!(control.backend.reads.load(Ordering::SeqCst), 1);
    control.release.send(())?;
    gui.send(running.await??);
    assert_eq!(gui.app.selected_entry_uuid, Some(other));
    assert!(gui.app.snapshot.as_ref().is_some_and(|s| !s.dirty));
    let vault = gui.app.vault.try_lock()?;
    assert_eq!(
        vault
            .read_attachment(original, "captured.txt")?
            .data
            .as_slice(),
        b"attachment for original entry"
    );
    assert!(vault.read_attachment(other, "captured.txt").is_err());
    Ok(())
}

#[tokio::test]
async fn attachment_read_and_picker_from_an_old_session_cannot_mutate_reopened_vault() -> TestResult
{
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.create("Import cancellation")?;
    gui.add_entry("Entry", "owner")?;
    let entry = gui.app.selected_entry_uuid.ok_or("missing entry")?;
    let path = gui.path("late.txt");
    fs::write(&path, b"discard on lock")?;
    let mut control = FileControl::new(&mut gui, true);
    // A picker result arriving after re-unlock must not even start a read.
    let stale_picker = gui.begin_file_dialog(Message::AttachFilePrompt)?;
    gui.send(Message::LockVault);
    gui.unlock(PASSWORD)?;
    let notice = gui.app.notice.as_ref().map(|n| n.text.clone());
    gui.send(Message::AttachFileSelected(
        stale_picker,
        Some(path.clone()),
    ));
    assert_eq!(control.backend.reads.load(Ordering::SeqCst), 0);
    assert_eq!(gui.app.notice.as_ref().map(|n| n.text.clone()), notice);
    let token = gui.begin_file_dialog(Message::AttachFilePrompt)?;
    let import = gui
        .app
        .update(Message::AttachFileSelected(token, Some(path)));
    let running = tokio::spawn(async move { next_output(import).await.map_err(|e| e.to_string()) });
    control.wait().await?;
    // Reading an external file does not retain access to decrypted vault state.
    gui.send(Message::LockVault);
    assert!(!gui.app.vault.try_lock()?.is_unlocked());
    gui.unlock(PASSWORD)?;
    let notice = gui.app.notice.as_ref().map(|n| n.text.clone());
    control.release.send(())?;
    gui.send(running.await??);
    assert!(
        gui.app
            .vault
            .try_lock()?
            .read_attachment(entry, "late.txt")
            .is_err()
    );
    assert!(gui.app.file_job_token().is_none());
    assert_eq!(gui.app.notice.as_ref().map(|n| n.text.clone()), notice);
    Ok(())
}

#[tokio::test]
async fn attachment_commit_finishes_its_save_before_lock_drops_the_vault() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Import save ordering")?;
    gui.add_entry("Entry", "owner")?;
    let entry = gui.app.selected_entry_uuid.ok_or("missing entry")?;
    let path = gui.path("committed.txt");
    fs::write(&path, b"saved before lock")?;
    let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
    let (release, wait) = std::sync::mpsc::channel();
    install_backup(
        &mut gui,
        Arc::new(ControlledBackup {
            entered,
            release: std::sync::Mutex::new(Some(wait)),
            fail: false.into(),
            calls: 0.into(),
        }),
    )?;
    let token = gui.begin_file_dialog(Message::AttachFilePrompt)?;
    let import = gui
        .app
        .update(Message::AttachFileSelected(token, Some(path)));
    let running = tokio::spawn(async move { next_output(import).await.map_err(|e| e.to_string()) });
    tokio::time::timeout(Duration::from_secs(5), started.recv())
        .await?
        .ok_or("attachment save did not start")?;
    let lock = gui.app.update(Message::LockVault);
    assert!(!gui.app.is_unlocked());
    let locking = tokio::spawn(async move { next_output(lock).await.map_err(|e| e.to_string()) });
    tokio::task::yield_now().await;
    assert!(!locking.is_finished());
    release.send(())?;
    gui.send(running.await??);
    gui.send(locking.await??);
    gui.unlock(PASSWORD)?;
    assert_eq!(
        gui.app
            .vault
            .try_lock()?
            .read_attachment(entry, "committed.txt")?
            .data
            .as_slice(),
        b"saved before lock"
    );
    Ok(())
}

#[tokio::test]
async fn attachment_export_captures_entry_and_quit_waits_for_started_atomic_write() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Export target")?;
    gui.add_entry("Original", "first")?;
    let original = gui.app.selected_entry_uuid.ok_or("missing original")?;
    let path = gui.path("source.txt");
    fs::write(&path, b"original contents")?;
    let token = gui.begin_file_dialog(Message::AttachFilePrompt)?;
    gui.send(Message::AttachFileSelected(token, Some(path)));
    let token = gui.begin_file_dialog(Message::ExportAttachmentPrompt("source.txt".into()))?;
    gui.add_entry("Other", "second")?;
    assert_ne!(gui.app.selected_entry_uuid, Some(original));
    let export = gui.path("exported.txt");
    let mut control = FileControl::new(&mut gui, false);
    let job = gui.app.update(Message::ExportAttachmentSelected(
        token,
        "source.txt".into(),
        Some(export.clone()),
    ));
    let running = tokio::spawn(async move { next_output(job).await.map_err(|e| e.to_string()) });
    assert_eq!(control.wait().await?, export);
    let now = gui.app.now + Duration::from_secs(1);
    gui.send(Message::Tick(now));
    assert_eq!(gui.app.now, now);
    let quit = gui.app.update(Message::Quit);
    let quitting = tokio::spawn(async move { next_output(quit).await.map_err(|e| e.to_string()) });
    tokio::task::yield_now().await;
    assert!(!quitting.is_finished());
    control.release.send(())?;
    gui.send(running.await??);
    let mut exit = task::into_stream(gui.app.update(quitting.await??)).ok_or("missing exit")?;
    assert!(matches!(exit.next().await, Some(Action::Exit)));
    assert_eq!(fs::read(export)?, b"original contents");
    Ok(())
}

#[tokio::test]
async fn keyfile_generation_keeps_ui_responsive_and_does_not_replace_newer_form_input() -> TestResult
{
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.send(Message::SetUnlockMode(mykeepass_app::UnlockMode::Create));
    gui.send(Message::UnlockVaultPathChanged(
        gui.path("pending.kdbx").display().to_string(),
    ));
    gui.send(Message::MasterPasswordChanged(PASSWORD.into()));
    gui.send(Message::ConfirmPasswordChanged(PASSWORD.into()));
    let token = gui.begin_file_dialog(Message::GenerateKeyfilePrompt)?;
    let path = gui.path("generated.keyx");
    let mut control = FileControl::new(&mut gui, false);
    let job = gui
        .app
        .update(Message::GenerateKeyfileAt(token, Some(path.clone())));
    let running = tokio::spawn(async move { next_output(job).await.map_err(|e| e.to_string()) });
    assert_eq!(control.wait().await?, path);
    gui.contains("Preparing keyfile…")?;
    gui.send(Message::SetUnlockMode(mykeepass_app::UnlockMode::Create));
    assert!(gui.app.keyfile_pending());
    assert!(task::into_stream(gui.app.update(Message::SubmitUnlockOrCreate)).is_none());
    assert!(!gui.app.unlock_pending());
    assert!(gui.app.unlock.error.is_none());
    assert!(!gui.path("pending.kdbx").exists());
    let now = gui.app.now + Duration::from_secs(1);
    gui.send(Message::Tick(now));
    assert_eq!(gui.app.now, now);
    gui.send(Message::KeyfilePathChanged("newer-input.keyx".into()));
    assert!(task::into_stream(gui.app.update(Message::GenerateKeyfilePrompt)).is_none());
    assert_eq!(control.backend.writes.load(Ordering::SeqCst), 1);
    control.release.send(())?;
    gui.send(running.await??);
    assert_eq!(gui.app.unlock.keyfile_path_input, "newer-input.keyx");
    assert!(gui.app.file_job_token().is_none());
    assert_eq!(
        mykeepass_kdbx::KeyFile::from_file(&path)?.format(),
        mykeepass_kdbx::KeyFileFormat::XmlV2
    );
    Ok(())
}

#[tokio::test]
async fn attachment_and_keyfile_failures_allow_retry_without_losing_dirty_changes() -> TestResult {
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.create("File recovery")?;
    gui.add_entry("Entry", "owner")?;
    let path = gui.path("retry.txt");
    fs::write(&path, b"retry contents")?;
    let control = FileControl::new(&mut gui, true);
    control.release.send(())?;
    control.backend.fail_reads.store(true, Ordering::SeqCst);
    let token = gui.begin_file_dialog(Message::AttachFilePrompt)?;
    gui.send(Message::AttachFileSelected(token, Some(path.clone())));
    assert!(
        gui.app
            .notice
            .as_ref()
            .is_some_and(|n| n.text.contains("controlled read failure"))
    );
    assert!(gui.app.file_job_token().is_none());
    control.backend.fail_reads.store(false, Ordering::SeqCst);
    let previous_save = gui.app.update(Message::SaveVault);
    let previous_save_completion = next_output(previous_save).await?;
    let (entered, _) = tokio::sync::mpsc::unbounded_channel();
    let backup = Arc::new(ControlledBackup {
        entered,
        release: std::sync::Mutex::new(None),
        fail: true.into(),
        calls: 0.into(),
    });
    install_backup(&mut gui, backup.clone())?;
    let token = gui.begin_file_dialog(Message::AttachFilePrompt)?;
    gui.send(Message::AttachFileSelected(token, Some(path)));
    assert!(gui.app.snapshot.as_ref().is_some_and(|s| s.dirty));
    assert!(
        gui.app
            .notice
            .as_ref()
            .is_some_and(|n| n.text.contains("changes remain unsaved"))
    );
    gui.send(previous_save_completion);
    assert!(gui.app.snapshot.as_ref().is_some_and(|s| s.dirty));
    assert!(
        gui.app
            .notice
            .as_ref()
            .is_some_and(|n| n.text.contains("changes remain unsaved"))
    );
    backup.fail.store(false, Ordering::SeqCst);
    gui.send(Message::SaveVault);
    assert!(gui.app.snapshot.as_ref().is_some_and(|s| !s.dirty));
    control.backend.fail_writes.store(true, Ordering::SeqCst);
    let export = gui.path("retry-export.txt");
    let token = gui.begin_file_dialog(Message::ExportAttachmentPrompt("retry.txt".into()))?;
    gui.send(Message::ExportAttachmentSelected(
        token,
        "retry.txt".into(),
        Some(export),
    ));
    assert!(
        gui.app
            .notice
            .as_ref()
            .is_some_and(|n| n.text.contains("controlled write failure"))
    );
    assert!(gui.app.file_job_token().is_none());
    gui.send(Message::LockVault);
    let keyfile = gui.path("retry.keyx");
    let token = gui.begin_file_dialog(Message::GenerateKeyfilePrompt)?;
    gui.send(Message::GenerateKeyfileAt(token, Some(keyfile.clone())));
    assert!(
        gui.app
            .unlock
            .error
            .as_ref()
            .is_some_and(|e| e.contains("controlled write failure"))
    );
    assert!(gui.app.file_job_token().is_none());
    control.backend.fail_writes.store(false, Ordering::SeqCst);
    let token = gui.begin_file_dialog(Message::GenerateKeyfilePrompt)?;
    gui.send(Message::GenerateKeyfileAt(token, Some(keyfile.clone())));
    assert_eq!(
        gui.app.unlock.keyfile_path_input,
        keyfile.display().to_string()
    );
    assert!(keyfile.exists());
    Ok(())
}

#[tokio::test]
async fn stale_keyfile_picker_and_unpolled_generation_do_not_write_after_lock() -> TestResult {
    let mut gui = Gui::new()?;
    let path = gui.path("cancelled.keyx");
    let token = gui.begin_file_dialog(Message::GenerateKeyfilePrompt)?;
    gui.send(Message::KeyfilePathChanged("manual.keyx".into()));
    gui.send(Message::GenerateKeyfileAt(token, Some(path.clone())));
    assert!(!path.exists());
    assert!(gui.app.file_job_token().is_none());
    let token = gui.begin_file_dialog(Message::GenerateKeyfilePrompt)?;
    let generation = gui
        .app
        .update(Message::GenerateKeyfileAt(token, Some(path.clone())));
    let lock = gui.app.update(Message::LockVault);
    let (generated, locked) = tokio::try_join!(next_output(generation), next_output(lock))?;
    gui.send(generated);
    gui.send(locked);
    assert!(!path.exists());
    assert_eq!(gui.app.unlock.keyfile_path_input, "manual.keyx");
    assert!(gui.app.file_job_token().is_none());
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EnrollmentStep {
    Lookup = 1,
    Prompt = 2,
    Write = 3,
    Delete = 4,
}

struct EnrollmentBackend {
    inner: MemorySecretStore,
    pause: std::sync::atomic::AtomicU8,
    entered: tokio::sync::mpsc::UnboundedSender<(EnrollmentStep, std::thread::ThreadId)>,
    release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    lookups: std::sync::atomic::AtomicUsize,
    prompts: std::sync::atomic::AtomicUsize,
    writes: std::sync::atomic::AtomicUsize,
    deletes: std::sync::atomic::AtomicUsize,
    approve: std::sync::atomic::AtomicBool,
    fail_lookup: std::sync::atomic::AtomicBool,
    fail_write: std::sync::atomic::AtomicBool,
    fail_delete: std::sync::atomic::AtomicBool,
}

impl EnrollmentBackend {
    fn wait_once(&self, step: EnrollmentStep) -> Result<(), mykeepass_core::PlatformError> {
        use mykeepass_core::PlatformError;
        if self.pause.load(std::sync::atomic::Ordering::SeqCst) != step as u8 {
            return Ok(());
        }
        if let Some(wait) = self
            .release
            .lock()
            .map_err(|e| PlatformError::Backend(e.to_string()))?
            .take()
        {
            self.entered
                .send((step, std::thread::current().id()))
                .map_err(|e| PlatformError::Backend(e.to_string()))?;
            wait.recv_timeout(Duration::from_secs(5))
                .map_err(|e| PlatformError::Backend(e.to_string()))?;
        }
        Ok(())
    }
}

impl mykeepass_core::BiometricGate for EnrollmentBackend {
    fn is_available(&self) -> bool {
        true
    }
    fn verify(&self, _: &str) -> Result<(), mykeepass_core::PlatformError> {
        use std::sync::atomic::Ordering;
        self.prompts.fetch_add(1, Ordering::SeqCst);
        self.wait_once(EnrollmentStep::Prompt)?;
        if self.approve.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(mykeepass_core::PlatformError::Cancelled)
        }
    }
}

impl mykeepass_core::SecretStore for EnrollmentBackend {
    fn get_secret(
        &self,
        key: &str,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, mykeepass_core::PlatformError> {
        use std::sync::atomic::Ordering;
        if key.starts_with("quick_unlock:v1:") {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            self.wait_once(EnrollmentStep::Lookup)?;
            if self.fail_lookup.load(Ordering::SeqCst) {
                return Err(mykeepass_core::PlatformError::Backend(
                    "controlled enrollment lookup failure".into(),
                ));
            }
        }
        self.inner.get_secret(key)
    }
    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), mykeepass_core::PlatformError> {
        use std::sync::atomic::Ordering;
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.wait_once(EnrollmentStep::Write)?;
        if self.fail_write.load(Ordering::SeqCst) {
            return Err(mykeepass_core::PlatformError::Backend(
                "controlled enrollment write failure".into(),
            ));
        }
        self.inner.set_secret(key, value)
    }
    fn delete_secret(&self, key: &str) -> Result<(), mykeepass_core::PlatformError> {
        use std::sync::atomic::Ordering;
        self.deletes.fetch_add(1, Ordering::SeqCst);
        self.wait_once(EnrollmentStep::Delete)?;
        if self.fail_delete.load(Ordering::SeqCst) {
            return Err(mykeepass_core::PlatformError::Backend(
                "controlled enrollment delete failure".into(),
            ));
        }
        self.inner.delete_secret(key)
    }
}

struct EnrollmentControl {
    backend: Arc<EnrollmentBackend>,
    started: tokio::sync::mpsc::UnboundedReceiver<(EnrollmentStep, std::thread::ThreadId)>,
    release: std::sync::mpsc::Sender<()>,
    key: String,
}

impl EnrollmentControl {
    fn new(gui: &mut Gui, enrolled: bool) -> TestResult<Self> {
        use mykeepass_core::SecretStore as _;
        let (entered, started) = tokio::sync::mpsc::unbounded_channel();
        let (release, wait) = std::sync::mpsc::channel();
        let backend = Arc::new(EnrollmentBackend {
            inner: MemorySecretStore::default(),
            pause: 0.into(),
            entered,
            release: std::sync::Mutex::new(Some(wait)),
            lookups: 0.into(),
            prompts: 0.into(),
            writes: 0.into(),
            deletes: 0.into(),
            approve: true.into(),
            fail_lookup: false.into(),
            fail_write: false.into(),
            fail_delete: false.into(),
        });
        let key = format!("quick_unlock:v1:{}", gui.private_path().display());
        if enrolled {
            backend
                .inner
                .set_secret(&key, b"preexisting test enrollment")?;
        }
        gui.app.secret_store = backend.clone();
        gui.app.biometric_gate = backend.clone();
        gui.send(Message::OpenSettings);
        Ok(Self {
            backend,
            started,
            release,
            key,
        })
    }
    fn pause_at(&self, step: EnrollmentStep) {
        self.backend
            .pause
            .store(step as u8, std::sync::atomic::Ordering::SeqCst);
    }
    async fn wait(&mut self, expected: EnrollmentStep) -> TestResult {
        let (step, thread) = tokio::time::timeout(Duration::from_secs(5), self.started.recv())
            .await?
            .ok_or("enrollment worker did not start")?;
        assert_eq!(step, expected);
        assert_ne!(thread, std::thread::current().id());
        Ok(())
    }
}

#[tokio::test]
async fn enrollment_waits_keep_ui_responsive_and_lock_cancels_before_keychain_write() -> TestResult
{
    use mykeepass_core::SecretStore as _;
    use std::sync::atomic::Ordering;
    for step in [EnrollmentStep::Lookup, EnrollmentStep::Prompt] {
        let mut gui = Gui::new()?;
        gui.create("Enrollment cancellation")?;
        let mut control = EnrollmentControl::new(&mut gui, false)?;
        control.pause_at(step);
        let change = gui.app.update(Message::SettingsToggleQuickUnlock);
        let running =
            tokio::spawn(async move { next_output(change).await.map_err(|e| e.to_string()) });
        control.wait(step).await?;
        gui.contains("Updating Biometric Quick-Unlock…")?;
        let now = gui.app.now + Duration::from_secs(1);
        gui.send(Message::Tick(now));
        assert_eq!(gui.app.now, now);
        assert!(gui.app.quick_unlock_change_pending());
        assert!(task::into_stream(gui.app.update(Message::SettingsToggleQuickUnlock)).is_none());
        gui.send(Message::LockVault);
        assert!(!gui.app.vault.try_lock()?.is_unlocked());
        gui.unlock(PASSWORD)?;
        gui.send(Message::OpenSettings);
        let notice = gui.app.notice.as_ref().map(|n| n.text.clone());
        // A pending native call retains its slot across sessions, preventing a
        // second enrollment command until the cancelled worker returns.
        assert!(task::into_stream(gui.app.update(Message::SettingsToggleQuickUnlock)).is_none());
        control.release.send(())?;
        gui.send(running.await??);
        assert!(!gui.app.quick_unlock_change_pending());
        assert_eq!(gui.app.notice.as_ref().map(|n| n.text.clone()), notice);
        assert!(control.backend.inner.get_secret(&control.key)?.is_none());
        assert_eq!(control.backend.writes.load(Ordering::SeqCst), 0);
        assert_eq!(control.backend.deletes.load(Ordering::SeqCst), 0);
        assert!(!gui.app.is_current_vault_quick_unlock_enrolled());
    }
    Ok(())
}

#[tokio::test]
async fn admitted_enrollment_write_finishes_before_lock_and_uses_captured_credentials() -> TestResult
{
    use mykeepass_core::SecretStore as _;
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.create("Enrollment write ordering")?;
    let mut control = EnrollmentControl::new(&mut gui, false)?;
    control.pause_at(EnrollmentStep::Write);
    let change = gui.app.update(Message::SettingsToggleQuickUnlock);
    let running = tokio::spawn(async move { next_output(change).await.map_err(|e| e.to_string()) });
    control.wait(EnrollmentStep::Write).await?;
    let now = gui.app.now + Duration::from_secs(1);
    gui.send(Message::Tick(now));
    assert_eq!(gui.app.now, now);
    assert!(task::into_stream(gui.app.update(Message::SettingsToggleQuickUnlock)).is_none());
    let lock = gui.app.update(Message::LockVault);
    assert!(!gui.app.is_unlocked());
    let locking = tokio::spawn(async move { next_output(lock).await.map_err(|e| e.to_string()) });
    tokio::task::yield_now().await;
    assert!(!locking.is_finished());
    control.release.send(())?;
    gui.send(running.await??);
    assert!(!gui.app.is_unlocked());
    gui.send(locking.await??);
    assert!(control.backend.inner.get_secret(&control.key)?.is_some());
    assert_eq!(control.backend.writes.load(Ordering::SeqCst), 1);
    let manager = mykeepass_platform_desktop::QuickUnlockManager::new(
        control.backend.clone(),
        control.backend.clone(),
    );
    let credentials = manager.unseal(&gui.private_path().display().to_string(), "test unseal")?;
    assert_eq!(
        credentials
            .password
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret),
        Some(PASSWORD)
    );
    gui.unlock(PASSWORD)?;
    gui.send(Message::OpenSettings);
    assert!(gui.app.is_current_vault_quick_unlock_enrolled());
    Ok(())
}

#[tokio::test]
async fn revocation_runs_on_worker_and_quit_waits_for_admitted_delete() -> TestResult {
    use mykeepass_core::SecretStore as _;
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.create("Revocation ordering")?;
    let mut control = EnrollmentControl::new(&mut gui, true)?;
    control
        .backend
        .inner
        .set_secret("unrelated", b"keep this secret")?;
    control.pause_at(EnrollmentStep::Delete);
    let change = gui.app.update(Message::SettingsToggleQuickUnlock);
    let running = tokio::spawn(async move { next_output(change).await.map_err(|e| e.to_string()) });
    control.wait(EnrollmentStep::Delete).await?;
    let now = gui.app.now + Duration::from_secs(1);
    gui.send(Message::Tick(now));
    assert_eq!(gui.app.now, now);
    assert!(task::into_stream(gui.app.update(Message::SettingsToggleQuickUnlock)).is_none());
    let quit = gui.app.update(Message::Quit);
    let quitting = tokio::spawn(async move { next_output(quit).await.map_err(|e| e.to_string()) });
    tokio::task::yield_now().await;
    assert!(!quitting.is_finished());
    control.release.send(())?;
    gui.send(running.await??);
    let mut exit = task::into_stream(gui.app.update(quitting.await??)).ok_or("missing exit")?;
    assert!(matches!(exit.next().await, Some(Action::Exit)));
    assert!(control.backend.inner.get_secret(&control.key)?.is_none());
    assert!(control.backend.inner.get_secret("unrelated")?.is_some());
    assert_eq!(control.backend.deletes.load(Ordering::SeqCst), 1);
    assert_eq!(control.backend.prompts.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn unpolled_enrollment_is_cancelled_without_lookup_prompt_or_write() -> TestResult {
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.create("Unpolled enrollment")?;
    let control = EnrollmentControl::new(&mut gui, false)?;
    let lookups = control.backend.lookups.load(Ordering::SeqCst);
    let change = gui.app.update(Message::SettingsToggleQuickUnlock);
    gui.send(Message::LockVault);
    let completion = next_output(change).await?;
    assert_eq!(control.backend.lookups.load(Ordering::SeqCst), lookups);
    assert_eq!(control.backend.prompts.load(Ordering::SeqCst), 0);
    assert_eq!(control.backend.writes.load(Ordering::SeqCst), 0);
    gui.send(completion);
    assert!(!gui.app.is_unlocked());
    assert!(!gui.app.quick_unlock_change_pending());
    Ok(())
}

#[test]
fn enrollment_failures_and_native_cancel_refresh_status_and_allow_retry() -> TestResult {
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.create("Enrollment recovery")?;
    let control = EnrollmentControl::new(&mut gui, false)?;
    control.backend.fail_lookup.store(true, Ordering::SeqCst);
    gui.send(Message::SettingsToggleQuickUnlock);
    assert!(
        gui.app
            .notice
            .as_ref()
            .is_some_and(|n| n.text.contains("controlled enrollment lookup failure"))
    );
    assert_eq!(control.backend.prompts.load(Ordering::SeqCst), 0);
    assert_eq!(control.backend.writes.load(Ordering::SeqCst), 0);
    control.backend.fail_lookup.store(false, Ordering::SeqCst);
    gui.send(Message::RefreshQuickUnlockStatus);
    control.backend.approve.store(false, Ordering::SeqCst);
    gui.send(Message::SettingsToggleQuickUnlock);
    assert!(!gui.app.quick_unlock_change_pending());
    assert!(!gui.app.is_current_vault_quick_unlock_enrolled());
    assert!(
        gui.app
            .notice
            .as_ref()
            .is_some_and(|n| n.text.contains("change cancelled"))
    );
    control.backend.approve.store(true, Ordering::SeqCst);
    control.backend.fail_write.store(true, Ordering::SeqCst);
    gui.send(Message::SettingsToggleQuickUnlock);
    assert!(!gui.app.is_current_vault_quick_unlock_enrolled());
    assert!(
        gui.app
            .notice
            .as_ref()
            .is_some_and(|n| n.text.contains("controlled enrollment write failure"))
    );
    control.backend.fail_write.store(false, Ordering::SeqCst);
    gui.send(Message::SettingsToggleQuickUnlock);
    assert!(gui.app.is_current_vault_quick_unlock_enrolled());
    control.backend.fail_delete.store(true, Ordering::SeqCst);
    gui.send(Message::SettingsToggleQuickUnlock);
    assert!(gui.app.is_current_vault_quick_unlock_enrolled());
    assert!(
        gui.app
            .notice
            .as_ref()
            .is_some_and(|n| n.text.contains("controlled enrollment delete failure"))
    );
    control.backend.fail_delete.store(false, Ordering::SeqCst);
    gui.send(Message::SettingsToggleQuickUnlock);
    assert!(!gui.app.is_current_vault_quick_unlock_enrolled());
    assert!(!gui.app.quick_unlock_change_pending());
    Ok(())
}

#[test]
fn enrollment_rechecks_storage_without_inverting_the_users_explicit_intent() -> TestResult {
    use mykeepass_core::SecretStore as _;
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.create("Enrollment intent")?;
    let control = EnrollmentControl::new(&mut gui, false)?;
    assert!(!gui.app.is_current_vault_quick_unlock_enrolled());
    // The UI still offers Enable, but another actor has enrolled this key.
    control
        .backend
        .inner
        .set_secret(&control.key, b"external enrollment")?;
    gui.send(Message::SettingsToggleQuickUnlock);
    assert!(gui.app.is_current_vault_quick_unlock_enrolled());
    assert_eq!(control.backend.prompts.load(Ordering::SeqCst), 0);
    assert_eq!(control.backend.writes.load(Ordering::SeqCst), 0);
    assert_eq!(control.backend.deletes.load(Ordering::SeqCst), 0);
    assert_eq!(
        control
            .backend
            .inner
            .get_secret(&control.key)?
            .as_deref()
            .map(Vec::as_slice),
        Some(b"external enrollment".as_slice())
    );
    Ok(())
}

#[tokio::test]
async fn quit_surfaces_admitted_keychain_failure_instead_of_exiting() -> TestResult {
    use mykeepass_core::SecretStore as _;
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    gui.create("Revocation failure on quit")?;
    let mut control = EnrollmentControl::new(&mut gui, true)?;
    control.backend.fail_delete.store(true, Ordering::SeqCst);
    control.pause_at(EnrollmentStep::Delete);
    let change = gui.app.update(Message::SettingsToggleQuickUnlock);
    let running = tokio::spawn(async move { next_output(change).await.map_err(|e| e.to_string()) });
    control.wait(EnrollmentStep::Delete).await?;
    let quit = gui.app.update(Message::Quit);
    let quitting = tokio::spawn(async move { next_output(quit).await.map_err(|e| e.to_string()) });
    control.release.send(())?;
    gui.send(running.await??);
    // Gui::send accepts only application outputs, so an Exit here fails the
    // test instead of silently hiding the keychain error during shutdown.
    gui.send(quitting.await??);
    assert!(!gui.app.is_unlocked());
    assert!(!gui.app.quick_unlock_change_pending());
    assert!(
        gui.app
            .notice
            .as_ref()
            .is_some_and(|n| n.text.contains("controlled enrollment delete failure"))
    );
    assert!(control.backend.inner.get_secret(&control.key)?.is_some());
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClipboardStep {
    Read = 1,
    Write = 2,
    Clear = 3,
}

struct ControlledClipboard {
    inner: MemoryClipboard,
    pause: std::sync::atomic::AtomicU8,
    entered: tokio::sync::mpsc::UnboundedSender<(ClipboardStep, std::thread::ThreadId)>,
    release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    threads: std::sync::Mutex<Vec<std::thread::ThreadId>>,
    writes: std::sync::atomic::AtomicUsize,
    clears: std::sync::atomic::AtomicUsize,
    fail_read: std::sync::atomic::AtomicBool,
    fail_write: std::sync::atomic::AtomicBool,
    fail_clear: std::sync::atomic::AtomicBool,
    write_before_error: std::sync::atomic::AtomicBool,
}

impl ControlledClipboard {
    fn step(&self, step: ClipboardStep) -> Result<(), mykeepass_core::PlatformError> {
        use mykeepass_core::PlatformError;
        self.threads
            .lock()
            .map_err(|e| PlatformError::Backend(e.to_string()))?
            .push(std::thread::current().id());
        if self.pause.load(std::sync::atomic::Ordering::SeqCst) != step as u8 {
            return Ok(());
        }
        if let Some(wait) = self
            .release
            .lock()
            .map_err(|e| PlatformError::Backend(e.to_string()))?
            .take()
        {
            self.entered
                .send((step, std::thread::current().id()))
                .map_err(|e| PlatformError::Backend(e.to_string()))?;
            wait.recv_timeout(Duration::from_secs(5))
                .map_err(|e| PlatformError::Backend(e.to_string()))?;
        }
        Ok(())
    }
}

impl mykeepass_platform_desktop::ClipboardBackend for ControlledClipboard {
    fn get_text(
        &self,
    ) -> Result<Option<zeroize::Zeroizing<String>>, mykeepass_core::PlatformError> {
        self.step(ClipboardStep::Read)?;
        if self.fail_read.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(mykeepass_core::PlatformError::Backend(
                "controlled clipboard read failure".into(),
            ));
        }
        self.inner.get_text()
    }
    fn set_text(&self, text: &str) -> Result<(), mykeepass_core::PlatformError> {
        use std::sync::atomic::Ordering;
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.step(ClipboardStep::Write)?;
        if self.fail_write.load(Ordering::SeqCst) {
            if self.write_before_error.load(Ordering::SeqCst) {
                self.inner.set_text(text)?;
            }
            return Err(mykeepass_core::PlatformError::Backend(
                "controlled clipboard write failure".into(),
            ));
        }
        self.inner.set_text(text)
    }
    fn clear(&self) -> Result<(), mykeepass_core::PlatformError> {
        self.clears
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.step(ClipboardStep::Clear)?;
        if self.fail_clear.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(mykeepass_core::PlatformError::Backend(
                "controlled clipboard clear failure".into(),
            ));
        }
        self.inner.clear()
    }
}

struct ClipboardControl {
    backend: Arc<ControlledClipboard>,
    started: tokio::sync::mpsc::UnboundedReceiver<(ClipboardStep, std::thread::ThreadId)>,
    release: std::sync::mpsc::Sender<()>,
}

impl ClipboardControl {
    fn new(gui: &mut Gui) -> Self {
        let control = Self::isolated();
        gui.app.clipboard = mykeepass_app::ClipboardState::new(control.backend.clone());
        control
    }
    fn isolated() -> Self {
        let (entered, started) = tokio::sync::mpsc::unbounded_channel();
        let (release, wait) = std::sync::mpsc::channel();
        let backend = Arc::new(ControlledClipboard {
            inner: MemoryClipboard::default(),
            pause: 0.into(),
            entered,
            release: std::sync::Mutex::new(Some(wait)),
            threads: std::sync::Mutex::new(Vec::new()),
            writes: 0.into(),
            clears: 0.into(),
            fail_read: false.into(),
            fail_write: false.into(),
            fail_clear: false.into(),
            write_before_error: false.into(),
        });
        Self {
            backend,
            started,
            release,
        }
    }
    fn pause_at(&self, step: ClipboardStep) {
        self.backend
            .pause
            .store(step as u8, std::sync::atomic::Ordering::SeqCst);
    }
    async fn wait(&mut self, expected: ClipboardStep) -> TestResult {
        let (step, thread) = tokio::time::timeout(Duration::from_secs(5), self.started.recv())
            .await?
            .ok_or("clipboard worker did not start")?;
        assert_eq!(step, expected);
        assert_ne!(thread, std::thread::current().id());
        Ok(())
    }
}

async fn all_outputs(task: iced::Task<Message>) -> TestResult<Vec<Message>> {
    let mut stream = task::into_stream(task).ok_or("missing task")?;
    tokio::time::timeout(Duration::from_secs(5), async move {
        let mut messages = Vec::new();
        while let Some(action) = stream.next().await {
            match action {
                Action::Output(message) => messages.push(message),
                Action::Widget(_) => {}
                _ => return Err("unexpected task action".into()),
            }
        }
        Ok(messages)
    })
    .await?
}

fn clipboard_entry(gui: &mut Gui) -> TestResult {
    gui.create("Clipboard isolation")?;
    gui.add_entry("Entry", "clipboard-user")?;
    gui.send(Message::StartEditEntry);
    gui.send(Message::DraftPasswordChanged(
        "clipboard-test-secret".into(),
    ));
    gui.send(Message::SaveEntryDraft);
    Ok(())
}

#[tokio::test]
async fn clipboard_copy_keeps_ui_responsive_and_lock_clears_late_native_write() -> TestResult {
    use mykeepass_platform_desktop::ClipboardBackend as _;
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    clipboard_entry(&mut gui)?;
    let mut control = ClipboardControl::new(&mut gui);
    control.pause_at(ClipboardStep::Write);
    let copy = gui.app.update(Message::CopyPassword);
    let copying = tokio::spawn(async move { next_output(copy).await.map_err(|e| e.to_string()) });
    control.wait(ClipboardStep::Write).await?;
    let now = gui.app.now + Duration::from_secs(1);
    gui.send(Message::Tick(now));
    assert_eq!(gui.app.now, now);
    let _ = gui.simulator((1240.0, 1000.0));
    assert!(task::into_stream(gui.app.update(Message::CopyPassword)).is_none());
    let lock = gui.app.update(Message::LockVault);
    assert!(!gui.app.is_unlocked());
    let locking = tokio::spawn(async move { all_outputs(lock).await.map_err(|e| e.to_string()) });
    tokio::task::yield_now().await;
    assert!(!locking.is_finished());
    control.release.send(())?;
    gui.send(copying.await??);
    for message in locking.await?? {
        gui.send(message);
    }
    assert!(!gui.app.is_unlocked());
    assert!(control.backend.inner.get_text()?.is_none());
    assert_eq!(control.backend.writes.load(Ordering::SeqCst), 1);
    assert!(gui.app.clipboard.active_countdown(Instant::now()).is_none());
    let threads = control.backend.threads.lock().map_err(|e| e.to_string())?;
    assert!(threads.len() >= 3);
    assert!(threads.iter().all(|thread| *thread == threads[0]));
    Ok(())
}

#[tokio::test]
async fn clipboard_manual_clear_cancels_an_unpolled_copy_and_allows_retry() -> TestResult {
    use mykeepass_platform_desktop::ClipboardBackend as _;
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    clipboard_entry(&mut gui)?;
    let control = ClipboardControl::new(&mut gui);
    let copy = gui.app.update(Message::CopyPassword);
    gui.send(Message::ClearClipboardNow);
    let notice = gui.app.notice.as_ref().map(|n| n.text.clone());
    let completion = next_output(copy).await?;
    gui.send(completion);
    assert_eq!(control.backend.writes.load(Ordering::SeqCst), 0);
    assert!(control.backend.inner.get_text()?.is_none());
    assert_eq!(gui.app.notice.as_ref().map(|n| n.text.clone()), notice);
    gui.send(Message::CopyUsername);
    assert_eq!(
        control
            .backend
            .inner
            .get_text()?
            .as_deref()
            .map(String::as_str),
        Some("clipboard-user")
    );
    gui.send(Message::ClearClipboardNow);
    assert!(control.backend.inner.get_text()?.is_none());
    Ok(())
}

#[tokio::test]
async fn clipboard_ownership_read_keeps_ui_responsive_and_preserves_user_content() -> TestResult {
    use mykeepass_platform_desktop::ClipboardBackend as _;
    use std::sync::atomic::Ordering;
    let mut gui = Gui::new()?;
    clipboard_entry(&mut gui)?;
    let mut control = ClipboardControl::new(&mut gui);
    gui.send(Message::CopyPassword);
    control.backend.inner.set_text("unrelated user notes")?;
    control.pause_at(ClipboardStep::Read);
    let clear = gui.app.update(Message::ClearClipboardNow);
    let clearing = tokio::spawn(async move { next_output(clear).await.map_err(|e| e.to_string()) });
    control.wait(ClipboardStep::Read).await?;
    let now = gui.app.now + Duration::from_secs(1);
    gui.send(Message::Tick(now));
    assert_eq!(gui.app.now, now);
    let _ = gui.simulator((1240.0, 1000.0));
    control.release.send(())?;
    gui.send(clearing.await??);
    assert_eq!(
        control
            .backend
            .inner
            .get_text()?
            .as_deref()
            .map(String::as_str),
        Some("unrelated user notes")
    );
    assert_eq!(control.backend.clears.load(Ordering::SeqCst), 0);
    assert!(gui.app.clipboard.active_countdown(Instant::now()).is_none());
    Ok(())
}

#[tokio::test]
async fn clipboard_cleanup_wait_does_not_keep_the_vault_decrypted() -> TestResult {
    use mykeepass_platform_desktop::ClipboardBackend as _;
    let mut gui = Gui::new()?;
    clipboard_entry(&mut gui)?;
    let mut control = ClipboardControl::new(&mut gui);
    gui.send(Message::CopyPassword);
    control.pause_at(ClipboardStep::Read);
    let lock = gui.app.update(Message::LockVault);
    let locking = tokio::spawn(async move { all_outputs(lock).await.map_err(|e| e.to_string()) });
    control.wait(ClipboardStep::Read).await?;
    assert!(!gui.app.vault.lock().await.is_unlocked());
    assert!(!locking.is_finished());
    let now = gui.app.now + Duration::from_secs(1);
    gui.send(Message::Tick(now));
    assert_eq!(gui.app.now, now);
    control.release.send(())?;
    for message in locking.await?? {
        gui.send(message);
    }
    assert!(control.backend.inner.get_text()?.is_none());
    Ok(())
}

#[tokio::test]
async fn clipboard_copy_completion_from_an_old_session_cannot_restore_countdown_or_notice()
-> TestResult {
    use mykeepass_platform_desktop::ClipboardBackend as _;
    let mut gui = Gui::new()?;
    clipboard_entry(&mut gui)?;
    let control = ClipboardControl::new(&mut gui);
    let copy = gui.app.update(Message::CopyPassword);
    let delayed = next_output(copy).await?;
    gui.send(Message::LockVault);
    gui.unlock(PASSWORD)?;
    let notice = gui.app.notice.as_ref().map(|n| n.text.clone());
    gui.send(delayed);
    assert_eq!(gui.app.notice.as_ref().map(|n| n.text.clone()), notice);
    assert!(gui.app.clipboard.active_countdown(Instant::now()).is_none());
    assert!(control.backend.inner.get_text()?.is_none());
    gui.send(Message::CopyPassword);
    assert_eq!(
        control
            .backend
            .inner
            .get_text()?
            .as_deref()
            .map(String::as_str),
        Some("clipboard-test-secret")
    );
    gui.send(Message::ClearClipboardNow);
    Ok(())
}

#[tokio::test]
async fn clipboard_expiry_runs_without_ui_ticks_and_metadata_never_contains_contents() -> TestResult
{
    use mykeepass_platform_desktop::{
        ClipboardBackend as _, ClipboardEvent, ClipboardOutcome, ClipboardService,
        ClipboardSession, ClipboardTickOutcome,
    };
    let control = ClipboardControl::isolated();
    let service = ClipboardService::new(control.backend.clone());
    let mut updates = service.subscribe();
    let copied = service
        .copy(
            ClipboardSession::default(),
            "Password".into(),
            secrecy::SecretString::from("expires-without-ui-ticks"),
            Some(Duration::ZERO),
        )
        .await?;
    assert!(!format!("{copied:?}").contains("expires-without-ui-ticks"));
    let expired = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let update = updates.borrow_and_update().clone();
            if update.sequence > copied.sequence && update.event == ClipboardEvent::Expiry {
                break Ok::<_, Box<dyn Error>>(update);
            }
            updates.changed().await?;
        }
    })
    .await??;
    assert!(matches!(
        expired.result,
        Ok(ClipboardOutcome::Clear(ClipboardTickOutcome::Cleared))
    ));
    assert!(!expired.snapshot.has_pending);
    assert!(control.backend.inner.get_text()?.is_none());
    Ok(())
}

#[tokio::test]
async fn clipboard_clear_failures_preserve_ownership_and_prevent_quit_until_retry() -> TestResult {
    use mykeepass_platform_desktop::ClipboardBackend as _;
    use std::sync::atomic::Ordering;
    for failure in [ClipboardStep::Read, ClipboardStep::Clear] {
        let mut gui = Gui::new()?;
        clipboard_entry(&mut gui)?;
        let control = ClipboardControl::new(&mut gui);
        gui.send(Message::CopyPassword);
        if failure == ClipboardStep::Read {
            control.backend.fail_read.store(true, Ordering::SeqCst);
        } else {
            control.backend.fail_clear.store(true, Ordering::SeqCst);
        }
        // Gui::send fails if shutdown emits Exit instead of reporting failure.
        gui.send(Message::Quit);
        assert!(!gui.app.is_unlocked());
        assert!(
            gui.app
                .notice
                .as_ref()
                .is_some_and(|n| n.text.contains("controlled clipboard"))
        );
        assert!(gui.app.clipboard.active_countdown(Instant::now()).is_some());
        control.backend.fail_read.store(false, Ordering::SeqCst);
        control.backend.fail_clear.store(false, Ordering::SeqCst);
        gui.send(Message::ClearClipboardNow);
        assert!(control.backend.inner.get_text()?.is_none());
        let mut exit = task::into_stream(gui.app.update(Message::Quit)).ok_or("missing exit")?;
        assert!(matches!(exit.next().await, Some(Action::Exit)));
    }
    Ok(())
}

#[tokio::test]
async fn clipboard_failed_writes_track_both_possible_values_and_retry_clear() -> TestResult {
    use mykeepass_platform_desktop::{ClipboardBackend as _, ClipboardService, ClipboardSession};
    use std::sync::atomic::Ordering;
    for write_before_error in [false, true] {
        let control = ClipboardControl::isolated();
        let service = ClipboardService::new(control.backend.clone());
        let session = ClipboardSession::default();
        service
            .copy(
                session.clone(),
                "Password".into(),
                secrecy::SecretString::from("previous-value"),
                None,
            )
            .await?;
        control.backend.fail_read.store(true, Ordering::SeqCst);
        control.backend.fail_write.store(true, Ordering::SeqCst);
        control
            .backend
            .write_before_error
            .store(write_before_error, Ordering::SeqCst);
        let failed = service
            .copy(
                session,
                "Password".into(),
                secrecy::SecretString::from("attempted-value"),
                None,
            )
            .await?;
        assert!(failed.result.is_err());
        assert!(failed.snapshot.has_pending);
        let failed_clear = service.clear().await?;
        assert!(failed_clear.result.is_err());
        assert!(failed_clear.snapshot.has_pending);
        control.backend.fail_read.store(false, Ordering::SeqCst);
        let cleared = service.clear().await?;
        assert!(cleared.result.is_ok());
        assert!(!cleared.snapshot.has_pending);
        assert!(control.backend.inner.get_text()?.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn clipboard_quit_waits_for_native_clear_before_exit_and_ignores_late_copy_receipt()
-> TestResult {
    use mykeepass_platform_desktop::ClipboardBackend as _;
    let mut gui = Gui::new()?;
    clipboard_entry(&mut gui)?;
    let mut control = ClipboardControl::new(&mut gui);
    let copy = gui.app.update(Message::CopyPassword);
    let delayed = next_output(copy).await?;
    control.pause_at(ClipboardStep::Clear);
    let quit = gui.app.update(Message::Quit);
    let quitting = tokio::spawn(async move { all_outputs(quit).await.map_err(|e| e.to_string()) });
    control.wait(ClipboardStep::Clear).await?;
    assert!(!gui.app.vault.lock().await.is_unlocked());
    assert!(!quitting.is_finished());
    control.release.send(())?;
    let mut exited = false;
    for message in quitting.await?? {
        if let Some(mut effects) = task::into_stream(gui.app.update(message)) {
            while let Some(effect) = effects.next().await {
                assert!(matches!(effect, Action::Exit));
                exited = true;
            }
        }
    }
    assert!(exited);
    assert!(control.backend.inner.get_text()?.is_none());
    let notice = gui.app.notice.as_ref().map(|n| n.text.clone());
    gui.send(delayed);
    assert_eq!(gui.app.notice.as_ref().map(|n| n.text.clone()), notice);
    assert!(gui.app.clipboard.active_countdown(Instant::now()).is_none());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn mutation_worker_preserves_newer_editor_input_and_lock_waits_for_admitted_save()
-> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Commands")?;
    let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
    let (release, wait) = std::sync::mpsc::channel();
    install_backup(
        &mut gui,
        Arc::new(ControlledBackup {
            entered,
            release: std::sync::Mutex::new(Some(wait)),
            fail: false.into(),
            calls: 0.into(),
        }),
    )?;
    gui.send(Message::StartNewEntry);
    gui.send(Message::DraftTitleChanged("Captured title".into()));
    let command = gui.app.update(Message::SaveEntryDraft);
    let running =
        tokio::spawn(async move { next_output(command).await.map_err(|e| e.to_string()) });
    let worker = tokio::time::timeout(Duration::from_secs(5), started.recv())
        .await?
        .ok_or("command did not start")?;
    assert_ne!(worker, std::thread::current().id());
    assert!(task::into_stream(gui.app.update(Message::SaveEntryDraft)).is_none());
    gui.send(Message::DraftTitleChanged("Further edits".into()));
    gui.send(Message::Tick(Instant::now()));
    release.send(())?;
    gui.send(running.await??);
    let draft = gui
        .app
        .entry_draft
        .as_ref()
        .ok_or("newer draft was discarded")?;
    assert_eq!(draft.title, "Further edits");
    assert!(draft.editing_uuid.is_some());
    gui.send(Message::SaveEntryDraft);
    assert!(gui.app.entry_draft.is_none());
    assert_eq!(gui.app.vault.lock().await.database()?.root.entries.len(), 1);
    gui.send(Message::LockVault);
    gui.unlock(PASSWORD)?;
    gui.contains("Further edits")?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn lock_cancels_unpolled_mutations_and_discards_old_session_receipts() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Command cancellation")?;
    gui.send(Message::NewGroupNameChanged("Cancelled group".into()));
    let command = gui.app.update(Message::CreateGroupConfirm);
    gui.send(Message::LockVault);
    gui.unlock(PASSWORD)?;
    gui.send(Message::NewGroupNameChanged("Current form".into()));
    let stale = next_output(command).await?;
    gui.send(stale);
    assert_eq!(gui.app.new_group_input.as_deref(), Some("Current form"));
    assert!(
        !gui.app
            .snapshot
            .as_ref()
            .ok_or("missing snapshot")?
            .groups
            .iter()
            .any(|group| group.name == "Cancelled group")
    );
    gui.send(Message::CreateGroupConfirm);
    assert!(gui.app.new_group_input.is_none());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn quit_waits_for_admitted_mutation_and_its_autosave() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Command quit")?;
    let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
    let (release, wait) = std::sync::mpsc::channel();
    install_backup(
        &mut gui,
        Arc::new(ControlledBackup {
            entered,
            release: std::sync::Mutex::new(Some(wait)),
            fail: false.into(),
            calls: 0.into(),
        }),
    )?;
    gui.send(Message::NewGroupNameChanged("Accepted before quit".into()));
    let command = gui.app.update(Message::CreateGroupConfirm);
    let running =
        tokio::spawn(async move { next_output(command).await.map_err(|e| e.to_string()) });
    tokio::time::timeout(Duration::from_secs(5), started.recv())
        .await?
        .ok_or("mutation save did not start")?;
    let quit = gui.app.update(Message::Quit);
    let locking = tokio::spawn(async move { next_output(quit).await.map_err(|e| e.to_string()) });
    tokio::task::yield_now().await;
    assert!(!locking.is_finished());
    release.send(())?;
    gui.send(running.await??);
    let mut exit = task::into_stream(gui.app.update(locking.await??)).ok_or("missing exit")?;
    assert!(matches!(exit.next().await, Some(Action::Exit)));
    let mut reopened = mykeepass_core::VaultService::new();
    reopened.open_file(
        gui.private_path(),
        mykeepass_core::MasterCredentials::from_password(PASSWORD),
    )?;
    assert!(
        reopened
            .database()?
            .root
            .groups
            .iter()
            .any(|group| group.name == "Accepted before quit")
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn search_projection_coalesces_input_and_rejects_results_after_lock() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Search projection")?;
    gui.add_entry("Final query", "owner")?;
    let shared = gui.app.vault.clone();
    let held = shared.lock().await;
    let first = gui
        .app
        .update(Message::SearchQueryChanged("Obsolete".into()));
    let running = tokio::spawn(async move { all_outputs(first).await.map_err(|e| e.to_string()) });
    gui.send(Message::SearchQueryChanged("Intermediate".into()));
    gui.send(Message::SearchQueryChanged("Final query".into()));
    gui.send(Message::Tick(Instant::now()));
    let root_view = view::root(&gui.app);
    drop(root_view);
    drop(held);
    for message in running.await?? {
        gui.send(message);
    }
    assert_eq!(
        gui.app
            .snapshot
            .as_ref()
            .ok_or("missing snapshot")?
            .entries
            .len(),
        1
    );
    gui.contains("Final query")?;
    let stale = gui
        .app
        .update(Message::SearchQueryChanged("No match".into()));
    gui.send(Message::LockVault);
    gui.unlock(PASSWORD)?;
    let count = gui
        .app
        .snapshot
        .as_ref()
        .ok_or("missing new snapshot")?
        .entries
        .len();
    for message in all_outputs(stale).await? {
        gui.send(message);
    }
    assert_eq!(gui.app.search_query, "");
    assert_eq!(
        gui.app
            .snapshot
            .as_ref()
            .ok_or("missing snapshot")?
            .entries
            .len(),
        count
    );
    Ok(())
}

#[test]
fn settings_sections_preserve_edits_and_hide_advanced_options() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Personal Vault")?;
    gui.click("Settings")?;
    gui.fill(ids::SETTINGS_AUTO_LOCK, "7")?;
    gui.click("Storage")?;
    gui.send(Message::StorageKind(true));
    gui.fill(ids::SETTINGS_BASE_URL, "https://cloud.example.com/dav/")?;
    assert!(
        gui.simulator((1240.0, 780.0))
            .find("Upload strategy")
            .is_err()
    );
    gui.send(Message::SettingsToggleAdvanced);
    gui.contains("Upload strategy")?;
    gui.click("General")?;
    assert_eq!(gui.app.settings_modal.auto_lock_minutes_input, "7");
    gui.click("Storage")?;
    assert_eq!(
        gui.app.settings_modal.base_url,
        "https://cloud.example.com/dav/"
    );
    gui.contains("Upload strategy")?;
    gui.click("Cancel")?;
    gui.click("Settings")?;
    assert!(!gui.app.settings_modal.sync_tab);
    assert!(!gui.app.settings_modal.advanced_sync);
    assert_eq!(gui.app.settings_modal.auto_lock_minutes_input, "15");
    Ok(())
}

#[test]
#[ignore = "writes isolated UI polish previews to MYKEEPASS_SCREENSHOT_DIR"]
fn capture_ui_polish() -> TestResult {
    let output = std::env::var_os("MYKEEPASS_SCREENSHOT_DIR").ok_or("set screenshot directory")?;
    let output = Path::new(&output);
    let mut gui = Gui::new()?;
    gui.create("Personal Vault")?;
    for (title, user) in [
        ("Amazon", "alex@example.com"),
        ("Email", "alex@example.com"),
        ("Cloud Storage", "alex@example.com"),
        ("Travel", "alex"),
        ("Music", "alex"),
        ("Photography", "alex"),
        ("Home", "alex"),
        ("Banking", "alex"),
        ("Shopping", "alex"),
    ] {
        gui.add_entry(title, user)?;
    }
    gui.click("Edit")?;
    gui.send(Message::DraftUrlChanged(
        "https://www.example.com/account".into(),
    ));
    gui.send(Message::DraftNewFieldKeyChanged("KP2A_URL_1".into()));
    gui.send(Message::DraftNewFieldValueChanged(format!("https://www.amazon.com/ap/signin?openid.pape.max_auth_age=0&openid.return_to=https%3A%2F%2Fwww.amazon.com%2F{}", "ref%3Dnav_custrec_signin&".repeat(8))));
    gui.send(Message::DraftAddCustomField);
    gui.click("Save Entry")?;
    gui.app.snapshot.as_mut().ok_or("vault locked")?.path = Some(PathBuf::from("personal.kdbx"));
    for (name, theme) in [
        ("light", ThemePreference::Light),
        ("dark", ThemePreference::Dark),
    ] {
        gui.app.config.theme = theme;
        gui.screenshot(output, &format!("{name}-workspace.png"))?;
        let mut sim = gui.simulator((920.0, 620.0));
        let _ = sim
            .snapshot(&gui.app.theme())?
            .matches_image(output.join(format!("{name}-compact.png")))?;
        drop(sim);
        gui.click("Settings")?;
        gui.screenshot(output, &format!("{name}-general.png"))?;
        gui.click("Storage")?;
        gui.screenshot(output, &format!("{name}-sync.png"))?;
        gui.click("Advanced options")?;
        gui.screenshot(output, &format!("{name}-advanced.png"))?;
        gui.click("Cancel")?;
    }
    Ok(())
}

#[test]
fn long_custom_urls_wrap_within_the_inspector_at_supported_widths() -> TestResult {
    let mut gui = Gui::new()?;
    gui.create("Personal Vault")?;
    gui.add_entry("Shopping", "alex")?;
    gui.click("Edit")?;
    let url = format!(
        "https://example.com/signin?return_to={}",
        "a%2Fb%3Dc&".repeat(40)
    );
    gui.send(Message::DraftNewFieldKeyChanged("KP2A_URL_1".into()));
    gui.send(Message::DraftNewFieldValueChanged(url.clone()));
    gui.send(Message::DraftAddCustomField);
    gui.click("Save Entry")?;
    for size in [(920.0, 620.0), (1240.0, 780.0), (1600.0, 1000.0)] {
        let mut sim = gui.simulator(size);
        let bounds = sim.find(url.as_str())?.bounds();
        assert!(
            bounds.height > 50.0,
            "long URL should occupy multiple lines: {bounds:?}"
        );
        assert!(
            bounds.x + bounds.width < size.0 - 20.0,
            "URL must leave space for its copy control: {bounds:?}"
        );
    }
    // Wrapping is presentation only; the stored value is unchanged.
    let detail = gui
        .app
        .snapshot
        .as_ref()
        .and_then(|s| s.selected_entry.as_ref())
        .ok_or("missing entry")?;
    assert_eq!(detail.custom_fields[0].value.expose_secret(), &url);
    Ok(())
}

#[test]
fn managed_vault_offline_restart_recovery_and_removal_warning() -> TestResult {
    let mut gui = Gui::with_config(AppConfig::default())?;
    gui.visible("Your vaults")?;
    gui.create("Offline vault")?;
    let private = gui.private_path();
    let target = gui.path("vault.kdbx");
    assert_ne!(private, target);
    gui.add_entry("Offline edit", "owner")?;
    let encrypted = fs::read(&private)?;
    let id = gui
        .app
        .managed
        .active
        .as_ref()
        .ok_or("no registration")?
        .record
        .id
        .clone();
    gui.send(Message::LockVault);
    fs::remove_file(&target)?;
    gui.restart();
    gui.send(Message::SelectManaged(id.clone()));
    gui.unlock(PASSWORD)?;
    assert_eq!(gui.entry_titles()?, ["Offline edit"]);
    gui.send(Message::LockVault);
    fs::write(&target, &encrypted)?;
    fs::remove_file(&private)?;
    gui.restart();
    gui.send(Message::SelectManaged(id.clone()));
    gui.send(Message::MasterPasswordChanged("wrong password".into()));
    gui.send(Message::RecoverPrivateCopy);
    assert!(!gui.app.is_unlocked());
    assert!(
        !private.exists(),
        "failed validation must not promote staging"
    );
    gui.send(Message::MasterPasswordChanged(PASSWORD.into()));
    gui.send(Message::RecoverPrivateCopy);
    assert!(gui.app.is_unlocked(), "{:?}", gui.app.unlock.error);
    assert_eq!(gui.private_path(), private);
    gui.add_entry("Pending removal", "owner")?;
    gui.send(Message::LockVault);
    gui.send(Message::VaultChooser);
    gui.send(Message::RemoveManaged(id));
    gui.contains("Unsynced changes will be deleted from this device. They may be the only copy.")?;
    assert!(private.exists());
    gui.send(Message::ConfirmRemoveManaged);
    assert!(!private.exists());
    assert_eq!(fs::read(target)?, encrypted);
    Ok(())
}

#[test]
fn managed_create_collision_and_change_storage_merges_before_switching() -> TestResult {
    use mykeepass_core::managed::StorageBinding;
    use mykeepass_core::{MasterCredentials, VaultService};
    let mut gui = Gui::new()?;
    gui.create("Storage changes")?;
    gui.add_entry("Private edit", "owner")?;
    let original = gui.path("vault.kdbx");
    let original_bytes = fs::read(&original)?;
    let destination = gui.path("destination.kdbx");
    let mut external = VaultService::new();
    external.open_file(
        gui.private_path(),
        MasterCredentials::from_password(PASSWORD),
    )?;
    let root = external.database()?.root.uuid;
    let mut entry = mykeepass_kdbx::Entry::new();
    entry.set_plain_field(mykeepass_kdbx::FIELD_TITLE, "Destination edit");
    external.add_entry(root, entry)?;
    external.save_as(&destination)?;
    gui.send(Message::OpenSettings);
    gui.send(Message::SettingsSelectSync(true));
    gui.send(Message::StoragePathChanged(
        destination.display().to_string(),
    ));
    gui.send(Message::ChangeStorage);
    assert!(
        matches!(&gui.app.managed.active.as_ref().ok_or("missing active")?.record.storage, StorageBinding::LocalFile(path) if path == &destination)
    );
    assert_eq!(fs::read(&original)?, original_bytes);
    assert_eq!(gui.app.vault.try_lock()?.database()?.root.entries.len(), 2);
    gui.send(Message::OpenSettings);
    gui.send(Message::SettingsSelectSync(true));
    let bad = gui.path("bad.kdbx");
    fs::write(&bad, b"corrupt destination")?;
    gui.send(Message::StoragePathChanged(bad.display().to_string()));
    gui.send(Message::ChangeStorage);
    assert!(
        matches!(&gui.app.managed.active.as_ref().ok_or("missing active")?.record.storage, StorageBinding::LocalFile(path) if path == &destination)
    );
    assert_eq!(fs::read(bad)?, b"corrupt destination");
    gui.send(Message::LockVault);
    gui.send(Message::VaultChooser);
    let registrations = gui.app.managed.entries.len();
    gui.send(Message::SetUnlockMode(mykeepass_app::UnlockMode::Create));
    gui.send(Message::UnlockVaultPathChanged(
        destination.display().to_string(),
    ));
    gui.send(Message::MasterPasswordChanged(PASSWORD.into()));
    gui.send(Message::ConfirmPasswordChanged(PASSWORD.into()));
    gui.send(Message::SubmitUnlockOrCreate);
    assert!(!gui.app.is_unlocked());
    assert!(
        gui.app
            .unlock
            .error
            .as_ref()
            .is_some_and(|e| e.contains("already exists"))
    );
    gui.send(Message::VaultChooser);
    assert_eq!(gui.app.managed.entries.len(), registrations);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn managed_webdav_create_open_auth_failure_and_offline_return() -> TestResult {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/dav/", listener.local_addr()?);
    let mut gui = Gui::new()?;
    gui.send(Message::SetUnlockMode(mykeepass_app::UnlockMode::Create));
    gui.send(Message::StorageKind(true));
    gui.send(Message::SettingsBaseUrlChanged(url.clone()));
    gui.send(Message::SettingsAuthKindChanged(WebDavAuthKind::None));
    gui.send(Message::MasterPasswordChanged(PASSWORD.into()));
    gui.send(Message::ConfirmPasswordChanged(PASSWORD.into()));
    let opening = gui.app.update(Message::SubmitUnlockOrCreate);
    let (messages, ()) = tokio::try_join!(all_outputs(opening), async {
        let mut request = DavRequest::accept(&listener).await?;
        assert!(request.line.starts_with("PROPFIND"));
        request.reply("404 Not Found", "").await
    })?;
    for message in messages {
        gui.send(message);
    }
    assert!(gui.app.is_unlocked(), "{:?}", gui.app.unlock.error);
    let active = gui.app.managed.active.as_ref().ok_or("no active vault")?;
    assert!(active.store.pending(&active.record)?);
    let bytes = fs::read(gui.private_path())?;
    gui.send(Message::LockVault);
    gui.send(Message::VaultChooser);
    gui.send(Message::SetUnlockMode(mykeepass_app::UnlockMode::Unlock));
    gui.send(Message::StorageKind(true));
    gui.send(Message::SettingsBaseUrlChanged(url));
    gui.send(Message::SettingsAuthKindChanged(WebDavAuthKind::None));
    gui.send(Message::MasterPasswordChanged(PASSWORD.into()));
    let opening = gui.app.update(Message::SubmitUnlockOrCreate);
    let (messages, ()) = tokio::try_join!(all_outputs(opening), async {
        let mut request = DavRequest::accept(&listener).await?;
        assert!(request.line.starts_with("GET"));
        request.reply("401 Unauthorized", "").await
    })?;
    for message in messages {
        gui.send(message);
    }
    assert!(!gui.app.is_unlocked());
    let opening = gui.app.update(Message::SubmitUnlockOrCreate);
    let (messages, ()) = tokio::try_join!(all_outputs(opening), async {
        let mut request = DavRequest::accept(&listener).await?;
        request
            .reply_body("200 OK", "ETag: \"v1\"\r\n", &bytes)
            .await
    })?;
    for message in messages {
        gui.send(message);
    }
    assert!(gui.app.is_unlocked(), "{:?}", gui.app.unlock.error);
    let id = gui
        .app
        .managed
        .active
        .as_ref()
        .ok_or("no active vault")?
        .record
        .id
        .clone();
    gui.send(Message::LockVault);
    drop(listener);
    gui.restart();
    gui.send(Message::SelectManaged(id.clone()));
    gui.unlock(PASSWORD)?;
    gui.send(Message::LockVault);
    let private = gui.private_path();
    fs::remove_file(&private)?;
    gui.restart();
    gui.send(Message::SelectManaged(id));
    let recovery = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let repaired_url = format!("http://{}/repaired/", recovery.local_addr()?);
    gui.send(Message::SettingsBaseUrlChanged(repaired_url.clone()));
    gui.send(Message::SettingsAuthKindChanged(WebDavAuthKind::Basic));
    gui.send(Message::SettingsUsernameChanged("test-user".into()));
    gui.send(Message::SettingsSecretChanged(
        "test-only-repaired-access".into(),
    ));
    gui.send(Message::MasterPasswordChanged(PASSWORD.into()));
    let recovering = gui.app.update(Message::RecoverPrivateCopy);
    let (messages, ()) = tokio::try_join!(all_outputs(recovering), async {
        let mut request = DavRequest::accept(&recovery).await?;
        assert!(request.line.starts_with("GET /repaired/"));
        request
            .reply_body("200 OK", "ETag: \"recovered\"\r\n", &bytes)
            .await
    })?;
    for message in messages {
        gui.send(message);
    }
    assert!(gui.app.is_unlocked(), "{:?}", gui.app.unlock.error);
    assert!(gui.app.settings_modal.secret_input.is_empty());
    assert!(private.is_file());
    assert!(
        matches!(&gui.app.managed.active.as_ref().ok_or("no active vault")?.record.storage,
        mykeepass_core::managed::StorageBinding::WebDav { base_url, .. } if base_url == &repaired_url)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_lock_cancels_unreachable_storage_change_without_waiting_for_network() -> TestResult
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut gui = Gui::new()?;
    gui.create("Cancellation")?;
    gui.send(Message::OpenSettings);
    gui.send(Message::StorageKind(true));
    gui.send(Message::SettingsBaseUrlChanged(format!(
        "http://{}/dav/",
        listener.local_addr()?
    )));
    gui.send(Message::SettingsAuthKindChanged(WebDavAuthKind::None));
    let original = gui
        .app
        .managed
        .active
        .as_ref()
        .ok_or("no managed context")?
        .record
        .storage
        .clone();
    let changing = gui.app.update(Message::ChangeStorage);
    let running =
        tokio::spawn(async move { all_outputs(changing).await.map_err(|e| e.to_string()) });
    let request = DavRequest::accept(&listener).await?;
    // Hold the provider response indefinitely; lock must cancel transport.
    let locking = gui.app.update(Message::LockVault);
    let messages = tokio::time::timeout(Duration::from_secs(2), all_outputs(locking)).await??;
    for message in messages {
        gui.send(message);
    }
    assert!(!gui.app.is_unlocked());
    for message in tokio::time::timeout(Duration::from_secs(2), running).await??? {
        gui.send(message);
    }
    assert_eq!(
        gui.app
            .managed
            .active
            .as_ref()
            .ok_or("no managed context")?
            .record
            .storage,
        original
    );
    drop(request);
    Ok(())
}

#[test]
#[ignore = "writes isolated managed storage screenshots to MYKEEPASS_SCREENSHOT_DIR"]
fn capture_managed_storage() -> TestResult {
    use mykeepass_core::managed::StorageBinding;
    let output = std::env::var_os("MYKEEPASS_SCREENSHOT_DIR").ok_or("set screenshot directory")?;
    let output = Path::new(&output);
    let mut gui = Gui::with_config(AppConfig::default())?;
    gui.screenshot(output, "managed-welcome.png")?;
    gui.send(Message::SetUnlockMode(mykeepass_app::UnlockMode::Create));
    gui.send(Message::UnlockVaultPathChanged(
        "Documents/Personal.kdbx".into(),
    ));
    gui.screenshot(output, "managed-create-local.png")?;
    gui.send(Message::ContinueStorage);
    gui.screenshot(output, "managed-create-credentials.png")?;
    gui.send(Message::BackToStorage);
    gui.send(Message::StorageKind(true));
    gui.send(Message::SettingsBaseUrlChanged(
        "https://cloud.example.com/dav/".into(),
    ));
    gui.screenshot(output, "managed-create-webdav.png")?;
    gui.send(Message::VaultChooser);
    gui.create("Personal vault")?;
    gui.add_entry("Email", "alex@example.com")?;
    gui.add_entry("Cloud Storage", "alex@example.com")?;
    gui.add_entry("Travel", "alex")?;
    gui.send(Message::StartEditEntry);
    gui.send(Message::DraftPasswordChanged(
        "synthetic-demo-password-42".into(),
    ));
    gui.send(Message::SaveEntryDraft);
    if let Some(active) = &mut gui.app.managed.active {
        active.record.storage = StorageBinding::LocalFile(PathBuf::from("Documents/Personal.kdbx"));
    }
    gui.app.config.theme = ThemePreference::Light;
    gui.screenshot(output, "managed-workspace.png")?;
    gui.send(Message::OpenSettings);
    gui.send(Message::SettingsSelectSync(true));
    gui.screenshot(output, "managed-storage-local.png")?;
    gui.send(Message::StorageKind(true));
    gui.send(Message::SettingsBaseUrlChanged(
        "https://cloud.example.com/dav/".into(),
    ));
    gui.screenshot(output, "managed-storage-webdav.png")?;
    gui.send(Message::CloseModal);
    gui.send(Message::LockVault);
    gui.send(Message::VaultChooser);
    gui.screenshot(output, "managed-vault-chooser.png")?;
    Ok(())
}
