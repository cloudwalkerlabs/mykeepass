//! MyKeePass cross-platform desktop application library (`iced` + `tiny-skia`).
//!
//! Exposes [`MyKeePassApp`], [`Message`], [`AppDependencies`], and [`view::root`]
//! so headless `iced_test` E2E tests can drive the real UI directly.

pub mod cli;
mod clipboard_state;
mod file_job;
mod mutation_job;
mod projection_job;
pub use mutation_job::MutationReceipt;
mod quick_unlock_change;
mod quick_unlock_status;
mod settings_job;
pub use settings_job::PreparedClient;
pub mod state;
pub mod theme;
mod vault_job;
pub mod view;

use iced::{Size, window};
#[cfg(target_os = "linux")]
use mykeepass_core::APP_ID;
use mykeepass_platform_desktop::{WINDOW_ICON_PNG, decode_png_rgba};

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
    let icon = decode_png_rgba(WINDOW_ICON_PNG)
        .ok()
        .and_then(|img| window::icon::from_rgba(img.rgba, img.width, img.height).ok());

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
        icon,
        platform_specific,
        exit_on_close_request: false,
        ..Default::default()
    };

    let launch_for_boot = launch;
    iced::application(
        move || {
            let deps = AppDependencies::desktop(&launch_for_boot);
            MyKeePassApp::boot(&launch_for_boot, deps)
        },
        MyKeePassApp::update,
        view::root,
    )
    .title(MyKeePassApp::title)
    .theme(MyKeePassApp::theme)
    .subscription(MyKeePassApp::subscription)
    .font(iced_fonts::LUCIDE_FONT_BYTES)
    .window(window_settings)
    .run()
}
