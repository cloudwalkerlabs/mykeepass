//! MyKeePass cross-platform desktop application library (`iced` + `tiny-skia`).
//!
//! Exposes [`MyKeePassApp`], [`Message`], [`AppDependencies`], and [`view::root`]
//! so headless `iced_test` E2E tests can drive the real UI directly.

pub mod cli;
mod clipboard_state;
mod file_job;
mod managed_job;
mod mutation_job;
mod projection_job;
pub use mutation_job::MutationReceipt;
mod quick_unlock_change;
mod quick_unlock_status;
mod settings_job;
mod startup_job;
pub use settings_job::PreparedClient;
pub use startup_job::NativeStartup;
pub mod state;
pub mod theme;
mod vault_job;
pub mod view;

use iced::{Size, window};
#[cfg(target_os = "linux")]
use mykeepass_core::APP_ID;

pub use crate::cli::{CliCommand, LaunchOptions, VERSION, help_text, parse_args};
pub use crate::clipboard_state::ClipboardState;
pub use crate::file_job::{FileJobOutcome, FileJobToken};
pub use crate::state::{
    ActiveModal, AppDependencies, EntryDetailView, EntryDraft, EntryFilter, GeneratorMode,
    GroupNodeView, HistoryItemView, Message, MyKeePassApp, NoticeLevel, UiVaultSnapshot,
    UnlockMode,
};

/// Launches the Iced (`tiny-skia`) desktop GUI window.
///
/// # Errors
/// Returns an [`iced::Error`] if the windowing backend fails to initialize.
pub fn run_gui(launch: LaunchOptions) -> iced::Result {
    #[cfg(target_os = "linux")]
    let platform_specific = window::settings::PlatformSpecific {
        application_id: APP_ID.to_owned(),
        ..Default::default()
    };
    #[cfg(not(target_os = "linux"))]
    let platform_specific = window::settings::PlatformSpecific::default();

    let window_settings = window::Settings {
        size: Size::new(1240.0, 780.0),
        min_size: Some(Size::new(920.0, 620.0)),
        position: window::Position::Centered,
        visible: !launch.start_minimized,
        icon: None,
        platform_specific,
        exit_on_close_request: false,
        ..Default::default()
    };

    let launch_for_boot = launch;
    iced::application(
        move || {
            let theme_query = mykeepass_platform_desktop::ThemeQuery::on_main_thread();
            let deps = AppDependencies::desktop(&launch_for_boot);
            let (app, config) = MyKeePassApp::boot(&launch_for_boot, deps);
            let assets = iced::Task::perform(
                async {
                    tokio::task::spawn_blocking(startup_job::NativeStartup::load)
                        .await
                        .unwrap_or_else(|_| Err("Native startup worker failed".into()))
                },
                Message::NativeStartupReady,
            );
            let theme = iced::Task::perform(theme_query.read(), Message::SystemThemeLoaded);
            (app, iced::Task::batch([config, assets, theme]))
        },
        MyKeePassApp::update,
        view::root,
    )
    .title(MyKeePassApp::title)
    .theme(MyKeePassApp::theme)
    .subscription(MyKeePassApp::subscription)
    .default_font(theme::UI_FONT)
    .font(iced_fonts::LUCIDE_FONT_BYTES)
    .window(window_settings)
    .run()
}

#[cfg(test)]
mod migration_baseline;
