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
    if app.managed.choosing() {
        return chooser(app);
    }
    let ready = !app.unlock_pending();
    let can_submit = ready && !app.keyfile_pending();
    let credentials = app.managed.selected.is_some() || app.managed.credentials();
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

    form = form.push(
        button(
            text(if ready {
                "‹ All vaults"
            } else {
                "Cancel opening"
            })
            .size(14),
        )
        .style(theme::secondary_button)
        .on_press(Message::VaultChooser),
    );
    if let Some(record) = &app.managed.selected {
        form = form.push(text(&record.name).size(22));
        form = form.push(
            text("Unlock your encrypted offline copy. Storage reconciles in the background.")
                .size(14)
                .color(palette.text_muted),
        );
        if app
            .managed
            .entries
            .iter()
            .any(|entry| entry.record.id == record.id && entry.missing)
        {
            form = form.push(
                text("The offline copy is missing. Recovery requires access to storage.")
                    .size(14)
                    .color(palette.warning),
            );
            if app.managed.webdav {
                form = form.push(webdav_fields(app, ready));
            } else {
                form = form.push(
                    row![
                        text_input("Storage file for recovery", &app.managed.storage_path)
                            .padding(10)
                            .style(theme::input_style)
                            .on_input_maybe(ready.then_some(Message::StoragePathChanged)),
                        button(text("Browse"))
                            .style(theme::secondary_button)
                            .on_press_maybe(ready.then_some(Message::BrowseStorage)),
                    ]
                    .spacing(8),
                );
            }
            form = form.push(
                button(text("Recover from storage"))
                    .on_press_maybe(can_submit.then_some(Message::RecoverPrivateCopy)),
            );
        }
    } else if !credentials {
        form = form.push(text("Where would you like to store this vault?").size(16));
        form = form.push(
            row![
                button(text("Local file"))
                    .style(theme::chip_button(!app.managed.webdav))
                    .on_press_maybe(ready.then_some(Message::StorageKind(false))),
                button(text("WebDAV"))
                    .style(theme::chip_button(app.managed.webdav))
                    .on_press_maybe(ready.then_some(Message::StorageKind(true))),
            ]
            .spacing(10),
        );
        form = form.push(text("An encrypted offline copy stays on this device. Changes sync to your chosen storage.").size(14).color(palette.text_muted));
    }

    // Vault name input (Create mode)
    if app.managed.selected.is_none() && credentials {
        form = form.push(
            button(text("‹ Storage location").size(14))
                .style(theme::secondary_button)
                .on_press_maybe(ready.then_some(Message::BackToStorage)),
        );
    }
    if credentials && app.unlock.mode == UnlockMode::Create {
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

    if app.managed.selected.is_none() && !credentials {
        if app.managed.webdav {
            form = form.push(webdav_fields(app, ready));
        } else {
            // Vault file path + Browse
            let path_label = if app.unlock.mode == UnlockMode::Create {
                "Local storage file (.kdbx)"
            } else {
                "Existing storage file (.kdbx)"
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
        }
    }

    if credentials {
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
    }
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
    } else if !credentials {
        "Continue"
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
        .on_press_maybe(can_submit.then_some(if credentials {
            Message::SubmitUnlockOrCreate
        } else {
            Message::ContinueStorage
        })),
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
            if app.managed.selected.is_none() {
                Element::from(mode_tabs)
            } else {
                Element::from(column![])
            },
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

pub(crate) fn webdav_fields(app: &MyKeePassApp, ready: bool) -> Element<'_, Message> {
    let s = &app.settings_modal;
    let mut form = column![
        text("WebDAV server").size(14),
        text_input("https://cloud.example.com/dav/", &s.base_url)
            .id(super::ids::SETTINGS_BASE_URL)
            .padding(10)
            .style(theme::input_style)
            .on_input_maybe(ready.then_some(Message::SettingsBaseUrlChanged)),
        text("Database resource").size(14),
        text_input("vault.kdbx", &s.remote_path)
            .id(super::ids::SETTINGS_REMOTE_PATH)
            .padding(10)
            .style(theme::input_style)
            .on_input_maybe(ready.then_some(Message::SettingsRemotePathChanged)),
        row![
            text_input("Username", &s.username)
                .padding(10)
                .style(theme::input_style)
                .on_input_maybe(ready.then_some(Message::SettingsUsernameChanged)),
            text_input("Server password or token", &s.secret_input)
                .secure(true)
                .padding(10)
                .style(theme::input_style)
                .on_input_maybe(ready.then_some(Message::SettingsSecretChanged)),
        ]
        .spacing(8),
        iced::widget::pick_list(
            mykeepass_platform_desktop::WebDavAuthKind::ALL,
            Some(s.auth_kind),
            Message::SettingsAuthKindChanged
        ),
        button(text(if s.testing_connection {
            "Testing…"
        } else {
            "Test connection"
        }))
        .style(theme::secondary_button)
        .on_press_maybe(
            (ready && !s.testing_connection).then_some(Message::SettingsTestConnection)
        ),
    ]
    .spacing(8);
    if let Some(result) = &s.test_result {
        form = form.push(text(&result.1).size(13));
    }
    if !app.is_unlocked() {
        form = form.push(webdav_advanced(app, ready));
    }
    form.into()
}

#[allow(clippy::too_many_lines)]
fn chooser(app: &MyKeePassApp) -> Element<'_, Message> {
    use mykeepass_core::managed::StorageBinding;
    let active_theme = app.theme();
    let palette = Palette::from_theme(&active_theme);
    let mut content = column![
        text("MyKeePass").size(28),
        text("Your vaults").size(20),
        text("Choose a vault to unlock its encrypted offline copy.")
            .size(15)
            .color(palette.text_muted),
    ]
    .spacing(16);
    if app.managed.entries.is_empty() {
        content =
            content.push(text("Welcome. Create a vault or open one from your storage.").size(15));
    }
    for entry in &app.managed.entries {
        let kind = match &entry.record.storage {
            StorageBinding::LocalFile(_) => "Local file",
            StorageBinding::WebDav { .. } => "WebDAV",
            StorageBinding::PlatformDocument { provider_hint, .. } => provider_hint.as_str(),
        };
        let status = if entry.missing {
            "Offline copy missing · recovery needed"
        } else if entry.pending {
            "Saved on this device · sync pending"
        } else {
            "Synced to storage"
        };
        content = content.push(
            row![
                button(
                    column![
                        text(&entry.record.name).size(18),
                        text(format!("{kind} · {status}")).size(13),
                        text(format!(
                            "Last success: {}",
                            entry.record.last_success.as_deref().map_or_else(
                                || "Never".into(),
                                |value| chrono::DateTime::parse_from_rfc3339(value).map_or_else(
                                    |_| value.to_owned(),
                                    |time| time.format("%Y-%m-%d %H:%M UTC").to_string()
                                )
                            )
                        ))
                        .size(12)
                    ]
                    .spacing(5)
                )
                .padding(14)
                .width(Length::Fill)
                .style(theme::secondary_button)
                .on_press(Message::SelectManaged(entry.record.id.clone())),
                button(text("Remove").size(13))
                    .padding(10)
                    .style(theme::secondary_button)
                    .on_press(Message::RemoveManaged(entry.record.id.clone())),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
    }
    if let Some(id) = &app.managed.remove_confirmation {
        let pending = app
            .managed
            .entries
            .iter()
            .any(|entry| entry.record.id == *id && entry.pending);
        content = content.push(container(column![
            text(if pending { "Unsynced changes will be deleted from this device. They may be the only copy." } else { "Remove this vault and its offline copy from this device?" }).size(15),
            text("Your storage file will be kept.").size(14),
            row![button(text("Remove from this device")).style(theme::danger_button).on_press(Message::ConfirmRemoveManaged),
                button(text("Cancel")).style(theme::secondary_button).on_press(Message::VaultChooser)].spacing(10),
        ].spacing(10)).padding(14).style(move |_| theme::banner_style(palette.warning)));
    }
    if let Some(error) = &app.unlock.error {
        content = content.push(text(error).color(palette.danger));
    }
    content = content.push(
        row![
            button(text("Create vault").size(16))
                .padding([12, 18])
                .style(theme::primary_button)
                .on_press(Message::SetUnlockMode(UnlockMode::Create)),
            button(text("Open existing vault").size(16))
                .padding([12, 18])
                .style(theme::secondary_button)
                .on_press(Message::SetUnlockMode(UnlockMode::Unlock)),
        ]
        .spacing(12),
    );
    container(
        scrollable(
            container(
                container(content)
                    .padding(28)
                    .width(Length::Fill)
                    .max_width(720)
                    .style(theme::card_style),
            )
            .width(Length::Fill)
            .center_x(Length::Fill),
        )
        .style(theme::scroll_style),
    )
    .padding(32)
    .center_x(Length::Fill)
    .center_y(Length::Fill)
    .into()
}

pub(crate) fn webdav_advanced(
    app: &MyKeePassApp,
    ready: bool,
) -> iced::widget::Column<'_, Message> {
    let mut section = column![].spacing(10);
    section = section.push(
        button(text(if app.settings_modal.advanced_sync {
            "Hide advanced options"
        } else {
            "Advanced options"
        }))
        .style(theme::secondary_button)
        .on_press_maybe(ready.then_some(Message::SettingsToggleAdvanced)),
    );
    if app.settings_modal.advanced_sync {
        section = section.push(
            column![
                text("Upload strategy").size(14),
                iced::widget::pick_list(
                    mykeepass_platform_desktop::WebDavUploadMode::ALL,
                    Some(app.settings_modal.upload_strategy),
                    Message::SettingsUploadStrategyChanged
                ),
                text_input(
                    "Custom root CA PEM (optional)",
                    &app.settings_modal.custom_ca_path
                )
                .padding(10)
                .on_input_maybe(ready.then_some(Message::SettingsCustomCaPathChanged)),
                iced::widget::checkbox(app.settings_modal.pin_custom_ca_only)
                    .label("Trust only custom CA")
                    .on_toggle(Message::SettingsTogglePinCustomCa),
                text_input(
                    "Polling interval (seconds)",
                    &app.settings_modal.poll_interval_input
                )
                .padding(10)
                .on_input_maybe(ready.then_some(Message::SettingsPollIntervalChanged)),
            ]
            .spacing(10),
        );
    }
    section
}
