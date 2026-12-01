//! Isolated native Iced (`tiny-skia`) benchmark launcher for M0/M3 paired
//! desktop comparisons.
//!
//! Uses injected in-memory keychain/clipboard, unavailable biometrics, no tray,
//! and a caller-supplied disposable `--data-dir` so real user state is never
//! accessed.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iced::{Element, Size, Subscription, Task, Theme, window};
use mykeepass_app::{AppDependencies, LaunchOptions, Message, MyKeePassApp, view};
use mykeepass_platform_desktop::{
    AppPaths, LocalFiles, MemoryClipboard, MemorySecretStore, UnavailableBiometricGate,
};

#[derive(Debug, Clone)]
enum BenchMode {
    StartupOnly,
    Steady {
        vault_path: PathBuf,
        password: String,
        idle_seconds: u64,
    },
}

#[derive(Debug, Clone)]
enum BenchMsg {
    App(Box<Message>),
    FrameRendered,
    PhaseTimerDone(BenchPhase),
}

fn wrap_app(msg: Message) -> BenchMsg {
    BenchMsg::App(Box::new(msg))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BenchPhase {
    Booting,
    Unlocking,
    Searching(usize),
    ClearingSearch,
    UnlockedIdle,
    Locking,
    LockedIdle,
    Done,
}

struct BenchApp {
    app: MyKeePassApp,
    mode: BenchMode,
    started_at: Instant,
    phase: BenchPhase,
    first_frame_seen: bool,
    unlock_started: Option<Instant>,
    search_started: Option<Instant>,
    search_samples_ms: Vec<f64>,
}

impl BenchApp {
    fn boot(data_dir: PathBuf, mode: BenchMode, started_at: Instant) -> (Self, Task<BenchMsg>) {
        let vault_path = match &mode {
            BenchMode::StartupOnly => None,
            BenchMode::Steady { vault_path, .. } => Some(vault_path.clone()),
        };
        let launch = LaunchOptions {
            data_dir: Some(data_dir.clone()),
            vault_path,
            start_minimized: false,
        };
        let deps = AppDependencies {
            paths: AppPaths::resolve(Some(data_dir)),
            secret_store: Arc::new(MemorySecretStore::default()),
            biometric_gate: Arc::new(UnavailableBiometricGate),
            clipboard_backend: Arc::new(MemoryClipboard::default()),
            file_access: Arc::new(LocalFiles),
            tray: None,
            system_dark_mode: true,
            use_fast_test_kdf: false,
        };
        let (app, boot_task) = MyKeePassApp::boot(&launch, deps);
        let bench = Self {
            app,
            mode,
            started_at,
            phase: BenchPhase::Booting,
            first_frame_seen: false,
            unlock_started: None,
            search_started: None,
            search_samples_ms: Vec::with_capacity(50),
        };
        (bench, boot_task.map(wrap_app))
    }

    fn update(&mut self, message: BenchMsg) -> Task<BenchMsg> {
        let mut tasks = Vec::new();
        match message {
            BenchMsg::App(msg) => {
                tasks.push(self.app.update(*msg).map(wrap_app));
            }
            BenchMsg::FrameRendered => {
                self.first_frame_seen = true;
            }
            BenchMsg::PhaseTimerDone(done_phase) => {
                if done_phase == BenchPhase::UnlockedIdle && self.phase == BenchPhase::UnlockedIdle
                {
                    println!("M0_ICED_UNLOCKED_STEADY_END");
                    self.phase = BenchPhase::Locking;
                    tasks.push(self.app.update(Message::LockVault).map(wrap_app));
                } else if done_phase == BenchPhase::LockedIdle
                    && self.phase == BenchPhase::LockedIdle
                {
                    println!("M0_ICED_LOCKED_STEADY_END");
                    self.phase = BenchPhase::Done;
                    return iced::exit();
                }
            }
        }

        if let Some(next_task) = self.advance_state_machine() {
            tasks.push(next_task);
        }
        Task::batch(tasks)
    }

    fn idle_seconds(&self) -> u64 {
        match &self.mode {
            BenchMode::StartupOnly => 0,
            BenchMode::Steady { idle_seconds, .. } => *idle_seconds,
        }
    }

    fn advance_search(&mut self, idx: usize) -> Option<Task<BenchMsg>> {
        let snap = self.app.snapshot.as_ref()?;
        let expected = format!("Item {idx:05}");
        if snap.entries.len() != 1 || snap.entries[0].title != expected {
            return None;
        }
        if let Some(started) = self.search_started.take() {
            self.search_samples_ms
                .push(started.elapsed().as_secs_f64() * 1_000.0);
        }
        let next_idx = idx + 1;
        if next_idx < 50 {
            self.phase = BenchPhase::Searching(next_idx);
            self.search_started = Some(Instant::now());
            return Some(
                self.app
                    .update(Message::SearchQueryChanged(format!("Item {next_idx:05}")))
                    .map(wrap_app),
            );
        }
        self.search_samples_ms.sort_by(f64::total_cmp);
        let len = self.search_samples_ms.len();
        let median = self.search_samples_ms[len / 2];
        let p95 = self.search_samples_ms[(len * 95).div_ceil(100).saturating_sub(1)];
        println!("M0_ICED_INPUT_TO_VISIBLE_SEARCH_MS n={len} median={median:.3} p95={p95:.3}");
        self.phase = BenchPhase::ClearingSearch;
        Some(self.app.update(Message::ClearSearch).map(wrap_app))
    }

    fn advance_state_machine(&mut self) -> Option<Task<BenchMsg>> {
        match self.phase {
            BenchPhase::Booting => {
                if !self.app.startup_ready() || !self.first_frame_seen {
                    return None;
                }
                match &self.mode {
                    BenchMode::StartupOnly => {
                        let elapsed_ms = self.started_at.elapsed().as_secs_f64() * 1_000.0;
                        println!("M0_ICED_READY_MS={elapsed_ms:.3}");
                        self.phase = BenchPhase::Done;
                        Some(iced::exit())
                    }
                    BenchMode::Steady { password, .. } => {
                        let pw = password.clone();
                        self.phase = BenchPhase::Unlocking;
                        self.unlock_started = Some(Instant::now());
                        let t1 = self
                            .app
                            .update(Message::MasterPasswordChanged(pw))
                            .map(wrap_app);
                        let t2 = self.app.update(Message::SubmitUnlockOrCreate).map(wrap_app);
                        Some(Task::batch([t1, t2]))
                    }
                }
            }
            BenchPhase::Unlocking => {
                let snap = self.app.snapshot.as_ref()?;
                if snap.total_entry_count == 0 {
                    return None;
                }
                if let Some(started) = self.unlock_started.take() {
                    let unlock_ms = started.elapsed().as_secs_f64() * 1_000.0;
                    println!("M0_ICED_UNLOCK_MS={unlock_ms:.3}");
                }
                self.phase = BenchPhase::Searching(0);
                self.search_started = Some(Instant::now());
                Some(
                    self.app
                        .update(Message::SearchQueryChanged(format!("Item {:05}", 0)))
                        .map(wrap_app),
                )
            }
            BenchPhase::Searching(idx) => self.advance_search(idx),
            BenchPhase::ClearingSearch => {
                let snap = self.app.snapshot.as_ref()?;
                if snap.entries.len() < 100 {
                    return None;
                }
                let idle_secs = self.idle_seconds();
                println!("M0_ICED_UNLOCKED_STEADY_BEGIN");
                self.phase = BenchPhase::UnlockedIdle;
                Some(Task::perform(
                    async move { tokio::time::sleep(Duration::from_secs(idle_secs)).await },
                    |()| BenchMsg::PhaseTimerDone(BenchPhase::UnlockedIdle),
                ))
            }
            BenchPhase::Locking => {
                if self.app.snapshot.is_some() {
                    return None;
                }
                let idle_secs = self.idle_seconds();
                println!("M0_ICED_LOCKED_STEADY_BEGIN");
                self.phase = BenchPhase::LockedIdle;
                Some(Task::perform(
                    async move { tokio::time::sleep(Duration::from_secs(idle_secs)).await },
                    |()| BenchMsg::PhaseTimerDone(BenchPhase::LockedIdle),
                ))
            }
            BenchPhase::UnlockedIdle | BenchPhase::LockedIdle | BenchPhase::Done => None,
        }
    }

    fn view(&self) -> Element<'_, BenchMsg> {
        view::root(&self.app).map(wrap_app)
    }

    fn theme(&self) -> Theme {
        self.app.theme()
    }

    fn title(&self) -> String {
        format!("{} (M0 Isolated Bench)", self.app.title())
    }

    fn subscription(&self) -> Subscription<BenchMsg> {
        let app_sub = self.app.subscription().map(wrap_app);
        if self.first_frame_seen {
            app_sub
        } else {
            Subscription::batch([app_sub, window::frames().map(|_| BenchMsg::FrameRendered)])
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let started_at = Instant::now();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut data_dir: Option<PathBuf> = None;
    let mut vault_path: Option<PathBuf> = None;
    let mut password_env: Option<String> = None;
    let mut idle_seconds: u64 = 30;
    let mut startup_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" => {
                i += 1;
                data_dir = args.get(i).map(PathBuf::from);
            }
            "--vault" => {
                i += 1;
                vault_path = args.get(i).map(PathBuf::from);
            }
            "--password-env" => {
                i += 1;
                password_env = args.get(i).cloned();
            }
            "--idle-seconds" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse().ok()) {
                    idle_seconds = v;
                }
            }
            "--startup-only" => {
                startup_only = true;
            }
            _ => {}
        }
        i += 1;
    }

    let data_dir = data_dir.ok_or("--data-dir is required for isolated benchmark runs")?;
    let mode = if startup_only {
        BenchMode::StartupOnly
    } else {
        let vault_path = vault_path.ok_or("--vault is required in steady mode")?;
        let env_name = password_env.ok_or("--password-env is required in steady mode")?;
        let password = std::env::var(&env_name)?;
        BenchMode::Steady {
            vault_path,
            password,
            idle_seconds,
        }
    };

    let window_settings = window::Settings {
        size: Size::new(1180.0, 760.0),
        min_size: Some(Size::new(920.0, 620.0)),
        position: window::Position::Centered,
        visible: true,
        exit_on_close_request: true,
        ..Default::default()
    };

    iced::application(
        move || BenchApp::boot(data_dir.clone(), mode.clone(), started_at),
        BenchApp::update,
        BenchApp::view,
    )
    .title(BenchApp::title)
    .theme(BenchApp::theme)
    .subscription(BenchApp::subscription)
    .font(iced_fonts::LUCIDE_FONT_BYTES)
    .window(window_settings)
    .run()?;

    Ok(())
}
