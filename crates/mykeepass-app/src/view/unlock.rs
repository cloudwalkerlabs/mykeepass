//! Unlock Existing Vault / Create New Vault screen.

use iced::widget::{button, column, container, row, rule, scrollable, space, text_input};
use iced::{Alignment, Element, Length};
use iced_fonts::lucide;

use super::text;
use crate::cli::VERSION;
use crate::state::{Message, MyKeePassApp, NoticeLevel, UnlockMode};
use crate::theme::{self, Palette};

#[allow(clippy::too_many_lines)]
pub fn view(app: &MyKeePassApp) -> Element<'_, Message> {
    let ready = !app.unlock_pending();
    let can_submit = ready && !app.keyfile_pending();
    let active_theme = app.theme();
    let palette = Palette::from_theme(&active_theme);

    let header = row![
        container(lucide::shield().size(28).color(palette.accent))
            .padding(10)
            .style(move |_| theme::pill_style(palette.accent)),
        column![
            text("MyKeePass").size(25),
            text(format!(
                "A little peace of mind for your passwords  •  v{VERSION}"
            ))
            .size(14)
            .color(palette.text_muted),
        ]
        .spacing(2),
    ]
    .spacing(14)
    .align_y(Alignment::Center);

    let mode_tabs = row![
        button(
            row![lucide::lock_open().size(14), text("Unlock Vault").size(16)]
                .spacing(6)
                .align_y(Alignment::Center),
        )
        .padding([8, 16])
        .width(Length::Fill)
        .style(theme::chip_button(app.unlock.mode == UnlockMode::Unlock))
        .on_press_maybe(ready.then_some(Message::SetUnlockMode(UnlockMode::Unlock))),
        button(
            row![lucide::plus().size(14), text("Create New Vault").size(16)]
                .spacing(6)
                .align_y(Alignment::Center),
        )
        .padding([8, 16])
        .width(Length::Fill)
        .style(theme::chip_button(app.unlock.mode == UnlockMode::Create))
        .on_press_maybe(ready.then_some(Message::SetUnlockMode(UnlockMode::Create))),
    ]
    .spacing(10);

    let mut form = column![].spacing(12);

    // Recent vaults quick picker (Unlock mode only)
    if app.unlock.mode == UnlockMode::Unlock && !app.config.recent_vaults.is_empty() {
        let mut recent_col =
            column![text("Recent Vaults").size(14).color(palette.text_muted),].spacing(4);
        for recent in app.config.recent_vaults.iter().take(4) {
            let file_label = recent.file_name().map_or_else(
                || recent.display().to_string(),
                |s| s.to_string_lossy().into_owned(),
            );
            let selected = app.unlock.vault_path_input.trim() == recent.display().to_string();
            recent_col = recent_col.push(
                button(
                    row![
                        lucide::database().size(13).color(palette.accent),
                        text(file_label).size(15),
                        space::horizontal(),
                        text(recent.display().to_string())
                            .size(13)
                            .color(palette.text_muted),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([6, 10])
                .style(theme::list_row_button(selected))
                .on_press_maybe(ready.then_some(Message::SelectRecentVault(recent.clone()))),
            );
        }
        form = form.push(recent_col);
    }

    // Vault name input (Create mode)
    if app.unlock.mode == UnlockMode::Create {
        form = form.push(
            column![
                text("Vault Name").size(14).color(palette.text_muted),
                text_input("Personal Vault", &app.unlock.new_vault_name)
                    .id(super::ids::UNLOCK_VAULT_NAME)
                    .on_input_maybe(ready.then_some(Message::NewVaultNameChanged))
                    .padding(10)
                    .style(theme::input_style),
            ]
            .spacing(4),
        );
    }

    // Vault file path + Browse
    let path_label = if app.unlock.mode == UnlockMode::Create {
        "Save Vault File (.kdbx)"
    } else {
        "Vault File (.kdbx)"
    };
    form = form.push(
        column![
            text(path_label).size(14).color(palette.text_muted),
            row![
                text_input("/path/to/vault.kdbx", &app.unlock.vault_path_input)
                    .id(super::ids::UNLOCK_VAULT_PATH)
                    .on_input_maybe(ready.then_some(Message::UnlockVaultPathChanged))
                    .on_submit_maybe(can_submit.then_some(Message::SubmitUnlockOrCreate))
                    .padding(10)
                    .width(Length::Fill)
                    .style(theme::input_style),
                button(
                    row![lucide::folder_open().size(14), text("Browse").size(15)]
                        .spacing(6)
                        .align_y(Alignment::Center),
                )
                .padding([10, 14])
                .style(theme::secondary_button)
                .on_press_maybe(ready.then_some(Message::BrowseVaultPath)),
            ]
            .spacing(8),
        ]
        .spacing(4),
    );

    // Master Password input + Show/Hide
    form = form.push(
        column![
            text("Master Password").size(14).color(palette.text_muted),
            row![
                text_input("Enter master password", &app.unlock.password)
                    .secure(!app.unlock.show_password)
                    .id(super::ids::UNLOCK_PASSWORD)
                    .on_input_maybe(ready.then_some(Message::MasterPasswordChanged))
                    .on_submit_maybe(can_submit.then_some(Message::SubmitUnlockOrCreate))
                    .padding(10)
                    .width(Length::Fill)
                    .style(theme::input_style),
                button(if app.unlock.show_password {
                    lucide::eye_off().size(15)
                } else {
                    lucide::eye().size(15)
                })
                .padding([10, 12])
                .style(theme::secondary_button)
                .on_press_maybe(ready.then_some(Message::ToggleShowMasterPassword)),
            ]
            .spacing(8),
        ]
        .spacing(4),
    );

    // Confirm password (Create mode)
    if app.unlock.mode == UnlockMode::Create {
        form = form.push(
            column![
                text("Confirm Master Password")
                    .size(14)
                    .color(palette.text_muted),
                text_input("Re-enter master password", &app.unlock.confirm_password)
                    .secure(!app.unlock.show_password)
                    .id(super::ids::UNLOCK_CONFIRM_PASSWORD)
                    .on_input_maybe(ready.then_some(Message::ConfirmPasswordChanged))
                    .on_submit_maybe(can_submit.then_some(Message::SubmitUnlockOrCreate))
                    .padding(10)
                    .style(theme::input_style),
            ]
            .spacing(4),
        );
    }

    // Optional Keyfile + Generate .keyx
    let mut keyfile_row = row![
        text_input(
            "Optional keyfile (.keyx / .key)",
            &app.unlock.keyfile_path_input
        )
        .on_input_maybe(ready.then_some(Message::KeyfilePathChanged))
        .padding(10)
        .width(Length::Fill)
        .style(theme::input_style),
        button(text("Keyfile").size(15))
            .padding([10, 12])
            .style(theme::secondary_button)
            .on_press_maybe(ready.then_some(Message::BrowseKeyfilePath)),
    ]
    .spacing(8);

    if app.unlock.mode == UnlockMode::Create {
        keyfile_row = keyfile_row.push(
            button(text("Generate .keyx").size(15))
                .padding([10, 12])
                .style(theme::secondary_button)
                .on_press_maybe(
                    (ready && app.file_job_token().is_none())
                        .then_some(Message::GenerateKeyfilePrompt),
                ),
        );
    } else if !app.unlock.keyfile_path_input.is_empty() {
        keyfile_row = keyfile_row.push(
            button(lucide::x().size(14))
                .padding([10, 10])
                .style(theme::secondary_button)
                .on_press_maybe(ready.then_some(Message::ClearKeyfilePath)),
        );
    }

    form = form.push(
        column![
            text("Keyfile (Optional)")
                .size(14)
                .color(palette.text_muted),
            keyfile_row,
        ]
        .spacing(4),
    );

    // Error or Notice banner
    if let Some(err) = &app.unlock.error {
        form = form.push(
            container(
                row![
                    lucide::circle_alert().size(15).color(palette.danger),
                    text(err).size(15),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding(10)
            .width(Length::Fill)
            .style(move |_| theme::banner_style(palette.danger)),
        );
    } else if let Some(notice) = &app.notice {
        let color = match notice.level {
            NoticeLevel::Success => palette.success,
            NoticeLevel::Warning => palette.warning,
            NoticeLevel::Error => palette.danger,
            NoticeLevel::Info => palette.info,
        };
        form = form.push(
            container(text(&notice.text).size(15))
                .padding(10)
                .width(Length::Fill)
                .style(move |_| theme::banner_style(color)),
        );
    }

    // Primary CTA + Optional Biometric Quick-Unlock
    let primary_label = if !ready {
        "Opening vault…"
    } else if app.keyfile_pending() {
        "Preparing keyfile…"
    } else if app.unlock.mode == UnlockMode::Create {
        "Create & Open Vault"
    } else {
        "Unlock Vault"
    };
    let mut actions = row![
        button(
            row![lucide::key_round().size(15), text(primary_label).size(16),]
                .spacing(8)
                .align_y(Alignment::Center),
        )
        .padding([11, 20])
        .width(Length::Fill)
        .style(theme::primary_button)
        .on_press_maybe(can_submit.then_some(Message::SubmitUnlockOrCreate)),
    ]
    .spacing(10);

    if app.unlock.mode == UnlockMode::Unlock && app.can_biometric_quick_unlock_current_path() {
        actions = actions.push(
            button(
                row![
                    lucide::fingerprint().size(15),
                    text("Biometric Unlock").size(16),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding([11, 16])
            .style(theme::secondary_button)
            .on_press_maybe(can_submit.then_some(Message::BiometricQuickUnlock)),
        );
    }

    let footer = row![
        text("Your passwords, safely on your device")
            .size(13)
            .color(palette.text_muted),
        space::horizontal(),
        button(
            row![lucide::settings().size(13), text("Settings").size(14)]
                .spacing(5)
                .align_y(Alignment::Center),
        )
        .padding([5, 10])
        .style(theme::secondary_button)
        .on_press_maybe(ready.then_some(Message::OpenSettings)),
    ]
    .align_y(Alignment::Center);

    let card = container(
        column![
            header,
            rule::horizontal(1),
            mode_tabs,
            form,
            actions,
            rule::horizontal(1),
            footer,
        ]
        .spacing(16),
    )
    .padding(26)
    .max_width(540)
    .width(Length::Fill)
    .style(theme::card_style);

    container(
        scrollable(
            container(card)
                .width(Length::Fill)
                .center_x(Length::Fill)
                .padding(32),
        )
        .style(theme::scroll_style)
        .direction(theme::scroll_rail()),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .center_y(Length::Fill)
    .into()
}
