//! Modal overlays: Password / Diceware Passphrase Generator and WebDAV Sync & Security Settings.

use iced::widget::{
    button, checkbox, column, container, pick_list, progress_bar, row, rule, scrollable, slider,
    space, text, text_input,
};
use iced::{Alignment, Element, Length};
use iced_fonts::lucide;
use mykeepass_core::Capitalization;
use mykeepass_platform_desktop::{ThemePreference, WebDavAuthKind, WebDavUploadMode};
use secrecy::ExposeSecret;

use crate::state::{GeneratorMode, Message, MyKeePassApp};
use crate::theme::{self, Palette};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CapOption(Capitalization);

impl CapOption {
    const ALL: &'static [Self] = &[
        Self(Capitalization::Lowercase),
        Self(Capitalization::TitleCase),
        Self(Capitalization::Uppercase),
        Self(Capitalization::RandomWord),
    ];
}

impl std::fmt::Display for CapOption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Capitalization::Lowercase => f.write_str("lowercase"),
            Capitalization::TitleCase => f.write_str("TitleCase"),
            Capitalization::Uppercase => f.write_str("UPPERCASE"),
            Capitalization::RandomWord => f.write_str("Random Word"),
        }
    }
}

/// Renders the Password / Passphrase Generator modal overlay.
#[allow(clippy::too_many_lines)]
pub fn generator_modal(app: &MyKeePassApp) -> Element<'_, Message> {
    let active_theme = app.theme();
    let palette = Palette::from_theme(&active_theme);
    let generator = &app.generator;

    let header = row![
        lucide::sparkles().size(18).color(palette.accent),
        text("Password & Passphrase Generator").size(17),
        space::horizontal(),
        button(lucide::x().size(14))
            .padding([5, 8])
            .style(theme::secondary_button)
            .on_press(Message::CloseModal),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let mode_tabs = row![
        button(text("Random Password").size(13))
            .padding([7, 14])
            .width(Length::Fill)
            .style(theme::chip_button(
                generator.mode == GeneratorMode::Password
            ))
            .on_press(Message::GeneratorSetMode(GeneratorMode::Password)),
        button(text("Diceware Passphrase").size(13))
            .padding([7, 14])
            .width(Length::Fill)
            .style(theme::chip_button(
                generator.mode == GeneratorMode::Passphrase
            ))
            .on_press(Message::GeneratorSetMode(GeneratorMode::Passphrase)),
    ]
    .spacing(10);

    // Preview box + entropy meter
    let preview_section: Element<'_, Message> = if let Some(secret) = &generator.preview {
        let bits = secret.entropy_bits;
        let (strength_label, strength_color) = theme::strength_label_and_color(bits, &active_theme);
        #[allow(clippy::cast_possible_truncation)]
        let progress = ((bits / 128.0).clamp(0.05, 1.0)) as f32;
        column![
            container(text(secret.secret.expose_secret()).size(16))
                .padding(14)
                .width(Length::Fill)
                .style(theme::subtle_box_style),
            row![
                text(format!("Entropy: {bits:.1} bits"))
                    .size(12)
                    .color(palette.text_muted),
                space::horizontal(),
                container(text(strength_label).size(11))
                    .padding([2, 8])
                    .style(move |_| theme::pill_style(strength_color)),
            ]
            .align_y(Alignment::Center),
            progress_bar(0.0..=1.0, progress).girth(6),
        ]
        .spacing(8)
        .into()
    } else if let Some(err) = &generator.error {
        container(text(err).size(13))
            .padding(12)
            .width(Length::Fill)
            .style(move |_| theme::banner_style(palette.danger))
            .into()
    } else {
        text("—").into()
    };

    let controls: Element<'_, Message> = match generator.mode {
        GeneratorMode::Password => {
            let cfg = &generator.password_config;
            let len_u32 = u32::try_from(cfg.length).unwrap_or(20);
            column![
                row![
                    text(format!("Length: {} characters", cfg.length)).size(13),
                    space::horizontal(),
                    button(text("-").size(13))
                        .padding([3, 10])
                        .style(theme::secondary_button)
                        .on_press(Message::GeneratorSetLength(cfg.length.saturating_sub(1))),
                    button(text("+").size(13))
                        .padding([3, 10])
                        .style(theme::secondary_button)
                        .on_press(Message::GeneratorSetLength(cfg.length.saturating_add(1))),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                slider(8..=64, len_u32, |v| {
                    Message::GeneratorSetLength(v as usize)
                }),
                row![
                    column![
                        checkbox(cfg.uppercase)
                            .label("Uppercase (A-Z)")
                            .on_toggle(Message::GeneratorToggleUppercase)
                            .size(16),
                        checkbox(cfg.lowercase)
                            .label("Lowercase (a-z)")
                            .on_toggle(Message::GeneratorToggleLowercase)
                            .size(16),
                        checkbox(cfg.digits)
                            .label("Digits (0-9)")
                            .on_toggle(Message::GeneratorToggleDigits)
                            .size(16),
                    ]
                    .spacing(8)
                    .width(Length::Fill),
                    column![
                        checkbox(cfg.symbols)
                            .label("Symbols (!@#$...)")
                            .on_toggle(Message::GeneratorToggleSymbols)
                            .size(16),
                        checkbox(cfg.exclude_look_alikes)
                            .label("Exclude look-alikes (0O1lI)")
                            .on_toggle(Message::GeneratorToggleExcludeLookAlikes)
                            .size(16),
                        checkbox(cfg.require_each_class)
                            .label("Require every selected class")
                            .on_toggle(Message::GeneratorToggleRequireEachClass)
                            .size(16),
                    ]
                    .spacing(8)
                    .width(Length::Fill),
                ]
                .spacing(12),
            ]
            .spacing(12)
            .into()
        }
        GeneratorMode::Passphrase => {
            let cfg = &generator.passphrase_config;
            let count_u32 = u32::try_from(cfg.word_count).unwrap_or(6);
            column![
                row![
                    text(format!("Words: {}", cfg.word_count)).size(13),
                    space::horizontal(),
                    button(text("-").size(13))
                        .padding([3, 10])
                        .style(theme::secondary_button)
                        .on_press(Message::GeneratorSetWordCount(
                            cfg.word_count.saturating_sub(1)
                        )),
                    button(text("+").size(13))
                        .padding([3, 10])
                        .style(theme::secondary_button)
                        .on_press(Message::GeneratorSetWordCount(
                            cfg.word_count.saturating_add(1)
                        )),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                slider(3..=12, count_u32, |v| {
                    Message::GeneratorSetWordCount(v as usize)
                }),
                row![
                    column![
                        text("Separator").size(12).color(palette.text_muted),
                        text_input("-", &cfg.separator)
                            .on_input(Message::GeneratorSetSeparator)
                            .padding(8)
                            .style(theme::input_style),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                    column![
                        text("Capitalization").size(12).color(palette.text_muted),
                        pick_list(CapOption::ALL, Some(CapOption(cfg.capitalization)), |opt| {
                            Message::GeneratorSetCapitalization(opt.0)
                        },)
                        .width(Length::Fill),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                ]
                .spacing(12),
                checkbox(cfg.include_number)
                    .label("Append random digit to a word")
                    .on_toggle(Message::GeneratorToggleIncludeNumber)
                    .size(16),
            ]
            .spacing(12)
            .into()
        }
    };

    let mut footer = row![
        button(
            row![lucide::refresh_cw().size(14), text("Regenerate").size(13)]
                .spacing(6)
                .align_y(Alignment::Center),
        )
        .padding([9, 14])
        .style(theme::secondary_button)
        .on_press(Message::GeneratorRegenerate),
        button(
            row![lucide::copy().size(14), text("Copy").size(13)]
                .spacing(6)
                .align_y(Alignment::Center),
        )
        .padding([9, 14])
        .style(theme::secondary_button)
        .on_press(Message::GeneratorCopy),
        space::horizontal(),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    if generator.apply_to_editor && app.entry_draft.is_some() {
        footer = footer.push(
            button(
                row![lucide::check().size(14), text("Apply to Entry").size(13)]
                    .spacing(6)
                    .align_y(Alignment::Center),
            )
            .padding([9, 16])
            .style(theme::primary_button)
            .on_press(Message::GeneratorApplyToEditor),
        );
    } else {
        footer = footer.push(
            button(text("Done").size(13))
                .padding([9, 16])
                .style(theme::primary_button)
                .on_press(Message::CloseModal),
        );
    }

    let modal_card = container(
        column![
            header,
            rule::horizontal(1),
            mode_tabs,
            preview_section,
            controls,
            rule::horizontal(1),
            footer,
        ]
        .spacing(14),
    )
    .padding(22)
    .max_width(540)
    .width(Length::Fill)
    .style(theme::modal_card_style);

    container(modal_card)
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .padding(24)
        .style(theme::modal_backdrop_style)
        .into()
}

/// Renders the WebDAV Sync & Security Settings modal overlay.
#[allow(clippy::too_many_lines)]
pub fn settings_modal(app: &MyKeePassApp) -> Element<'_, Message> {
    let active_theme = app.theme();
    let palette = Palette::from_theme(&active_theme);
    let s = &app.settings_modal;

    let header = row![
        lucide::settings().size(18).color(palette.accent),
        text("WebDAV Sync & Security Settings").size(17),
        space::horizontal(),
        button(lucide::x().size(14))
            .padding([5, 8])
            .style(theme::secondary_button)
            .on_press(Message::CloseModal),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let (sync_label, sync_color) =
        theme::sync_status_badge(app.sync_snapshot.status, &active_theme);
    let last_sync_str = app.sync_snapshot.last_sync_at.map_or_else(
        || "Never".to_owned(),
        |dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
    );

    let mut webdav_section = column![
        row![
            lucide::cloud().size(15).color(palette.accent),
            text("Background WebDAV Sync (Unlocked-Only Entry Merge)").size(14),
            space::horizontal(),
            container(text(sync_label).size(11))
                .padding([2, 8])
                .style(move |_| theme::pill_style(sync_color)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        text(format!("Last synced: {last_sync_str}"))
            .size(11)
            .color(palette.text_muted),
        container(
            checkbox(s.webdav_enabled)
                .label("Enable automatic background WebDAV sync while unlocked")
                .on_toggle(Message::SettingsToggleWebDav)
                .size(16),
        )
        .id(super::ids::SETTINGS_ENABLE_WEBDAV),
    ]
    .spacing(10);

    if let Some(last_err) = &app.sync_snapshot.last_error {
        webdav_section = webdav_section.push(
            container(text(format!("Last sync error: {last_err}")).size(12))
                .padding(8)
                .width(Length::Fill)
                .style(move |_| theme::banner_style(palette.danger)),
        );
    }

    webdav_section = webdav_section.push(
        row![
            column![
                text("WebDAV Base URL").size(12).color(palette.text_muted),
                text_input(
                    "https://cloud.example.com/remote.php/dav/files/alice/",
                    &s.base_url
                )
                .id(super::ids::SETTINGS_BASE_URL)
                .on_input(Message::SettingsBaseUrlChanged)
                .padding(8)
                .style(theme::input_style),
            ]
            .spacing(4)
            .width(Length::FillPortion(3)),
            column![
                text("Remote Vault Path").size(12).color(palette.text_muted),
                text_input("vault.kdbx", &s.remote_path)
                    .id(super::ids::SETTINGS_REMOTE_PATH)
                    .on_input(Message::SettingsRemotePathChanged)
                    .padding(8)
                    .style(theme::input_style),
            ]
            .spacing(4)
            .width(Length::FillPortion(1)),
        ]
        .spacing(10),
    );

    webdav_section = webdav_section.push(
        row![
            column![
                text("Authentication").size(12).color(palette.text_muted),
                pick_list(
                    WebDavAuthKind::ALL,
                    Some(s.auth_kind),
                    Message::SettingsAuthKindChanged,
                )
                .width(Length::Fill),
            ]
            .spacing(4)
            .width(Length::Fill),
            column![
                text("Upload Strategy").size(12).color(palette.text_muted),
                pick_list(
                    WebDavUploadMode::ALL,
                    Some(s.upload_strategy),
                    Message::SettingsUploadStrategyChanged,
                )
                .width(Length::Fill),
            ]
            .spacing(4)
            .width(Length::Fill),
        ]
        .spacing(10),
    );

    if s.auth_kind != WebDavAuthKind::None {
        let secret_placeholder = if s.has_stored_secret {
            "Stored in OS Keychain (leave blank to keep)"
        } else if s.auth_kind == WebDavAuthKind::Bearer {
            "Enter Bearer token (saved in OS Keychain)"
        } else {
            "Enter password / app password (saved in OS Keychain)"
        };

        let mut cred_row = row![].spacing(10);
        if s.auth_kind != WebDavAuthKind::Bearer {
            cred_row = cred_row.push(
                column![
                    text("Username").size(12).color(palette.text_muted),
                    text_input("alice", &s.username)
                        .id(super::ids::SETTINGS_USERNAME)
                        .on_input(Message::SettingsUsernameChanged)
                        .padding(8)
                        .style(theme::input_style),
                ]
                .spacing(4)
                .width(Length::FillPortion(2)),
            );
        }
        cred_row = cred_row.push(
            column![
                text(if s.auth_kind == WebDavAuthKind::Bearer {
                    "Bearer Token (Keychain)"
                } else {
                    "Password / App Password (Keychain)"
                })
                .size(12)
                .color(palette.text_muted),
                row![
                    text_input(secret_placeholder, &s.secret_input)
                        .secure(!s.show_secret)
                        .id(super::ids::SETTINGS_SECRET)
                        .on_input(Message::SettingsSecretChanged)
                        .padding(8)
                        .width(Length::Fill)
                        .style(theme::input_style),
                    button(if s.show_secret {
                        lucide::eye_off().size(14)
                    } else {
                        lucide::eye().size(14)
                    })
                    .padding([8, 10])
                    .style(theme::secondary_button)
                    .on_press(Message::SettingsToggleShowSecret),
                ]
                .spacing(6),
            ]
            .spacing(4)
            .width(Length::FillPortion(3)),
        );
        webdav_section = webdav_section.push(cred_row);
    }

    webdav_section = webdav_section.push(
        row![
            column![
                text("Custom Root CA PEM (Optional, Self-Hosted)")
                    .size(12)
                    .color(palette.text_muted),
                row![
                    text_input("/path/to/ca.pem", &s.custom_ca_path)
                        .on_input(Message::SettingsCustomCaPathChanged)
                        .padding(8)
                        .width(Length::Fill)
                        .style(theme::input_style),
                    button(text("Browse").size(12))
                        .padding([8, 10])
                        .style(theme::secondary_button)
                        .on_press(Message::SettingsBrowseCustomCa),
                ]
                .spacing(6),
            ]
            .spacing(4)
            .width(Length::FillPortion(3)),
            column![
                text("Poll Interval (s)").size(12).color(palette.text_muted),
                text_input("300", &s.poll_interval_input)
                    .on_input(Message::SettingsPollIntervalChanged)
                    .padding(8)
                    .style(theme::input_style),
            ]
            .spacing(4)
            .width(Length::FillPortion(1)),
        ]
        .spacing(10),
    );

    webdav_section = webdav_section.push(
        row![
            checkbox(s.pin_custom_ca_only)
                .label("Pin custom root CA only")
                .on_toggle(Message::SettingsTogglePinCustomCa)
                .size(15),
            space::horizontal(),
            button(
                text(if s.testing_connection {
                    "Testing..."
                } else {
                    "Test Connection"
                })
                .size(12),
            )
            .padding([7, 12])
            .style(theme::secondary_button)
            .on_press(Message::SettingsTestConnection),
        ]
        .align_y(Alignment::Center),
    );

    if let Some((ok, msg)) = &s.test_result {
        let color = if *ok { palette.success } else { palette.danger };
        webdav_section = webdav_section.push(
            container(text(msg).size(12))
                .padding(8)
                .width(Length::Fill)
                .style(move |_| theme::banner_style(color)),
        );
    }

    // Security & Appearance section
    let mut security_section = column![
        row![
            lucide::shield_check().size(15).color(palette.accent),
            text("Security, Auto-Lock & Appearance").size(14),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        row![
            column![
                text("Idle Auto-Lock (minutes, 0 = off)")
                    .size(12)
                    .color(palette.text_muted),
                text_input("15", &s.auto_lock_minutes_input)
                    .id(super::ids::SETTINGS_AUTO_LOCK)
                    .on_input(Message::SettingsAutoLockMinutesChanged)
                    .padding(8)
                    .style(theme::input_style),
            ]
            .spacing(4)
            .width(Length::Fill),
            column![
                text("Clipboard Auto-Clear (seconds, 0 = off)")
                    .size(12)
                    .color(palette.text_muted),
                text_input("25", &s.clipboard_clear_seconds_input)
                    .on_input(Message::SettingsClipboardSecondsChanged)
                    .padding(8)
                    .style(theme::input_style),
            ]
            .spacing(4)
            .width(Length::Fill),
            column![
                text("Theme").size(12).color(palette.text_muted),
                pick_list(
                    ThemePreference::ALL,
                    Some(s.theme),
                    Message::SettingsThemeChanged,
                )
                .width(Length::Fill),
            ]
            .spacing(4)
            .width(Length::Fill),
        ]
        .spacing(10),
    ]
    .spacing(10);

    if app.is_unlocked() {
        let status = app.quick_unlock_status();
        let bio_available = status.is_some_and(|result| result.is_ok_and(|s| s.available));
        let enrolled = app.is_current_vault_quick_unlock_enrolled();
        let bio_label = if app.quick_unlock_change_pending() {
            "Updating Biometric Quick-Unlock…"
        } else if status.is_none() {
            "Checking Biometric Quick-Unlock…"
        } else if status.is_some_and(|result| result.is_err()) {
            "Could not check Biometric Quick-Unlock"
        } else if !bio_available {
            "Biometric Quick-Unlock unavailable on this host"
        } else if enrolled {
            "Biometric Quick-Unlock is active for this vault"
        } else {
            "Seal vault credentials behind OS Biometrics (Touch ID / Windows Hello / polkit)"
        };

        let mut bio_row = row![
            lucide::fingerprint().size(15).color(palette.info),
            text(bio_label).size(12).color(palette.text_muted),
            space::horizontal(),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if bio_available {
            bio_row = bio_row.push(
                button(
                    text(if enrolled {
                        "Disable Quick-Unlock"
                    } else {
                        "Enable Quick-Unlock"
                    })
                    .size(12),
                )
                .padding([6, 12])
                .style(if enrolled {
                    theme::danger_button
                } else {
                    theme::secondary_button
                })
                .on_press(Message::SettingsToggleQuickUnlock),
            );
        } else if status.is_some_and(|result| result.is_err()) {
            bio_row = bio_row.push(
                button(text("Retry").size(12))
                    .padding([6, 12])
                    .style(theme::secondary_button)
                    .on_press(Message::RefreshQuickUnlockStatus),
            );
        }

        security_section = security_section.push(
            container(bio_row)
                .padding(10)
                .width(Length::Fill)
                .style(theme::subtle_box_style),
        );
    }

    let footer = row![
        space::horizontal(),
        button(text("Cancel").size(13))
            .padding([9, 14])
            .style(theme::secondary_button)
            .on_press(Message::CloseModal),
        button(
            row![
                lucide::check().size(14),
                text(if app.settings_save_pending() {
                    "Saving…"
                } else {
                    "Save Settings"
                })
                .size(13)
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding([9, 18])
        .style(theme::primary_button)
        .on_press(Message::SettingsSave),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let modal_card = container(
        column![
            header,
            rule::horizontal(1),
            scrollable(column![webdav_section, rule::horizontal(1), security_section].spacing(16),)
                .height(Length::Fill)
                .spacing(8),
            rule::horizontal(1),
            footer,
        ]
        .spacing(14),
    )
    .padding(22)
    .max_width(680)
    .max_height(660)
    .width(Length::Fill)
    .style(theme::modal_card_style);

    container(modal_card)
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .padding(24)
        .style(theme::modal_backdrop_style)
        .into()
}
