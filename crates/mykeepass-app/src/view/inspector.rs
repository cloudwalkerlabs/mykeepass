//! Right pane Entry Inspector: rich read view (with copy, password reveal/strength,
//! passkey summary, file attachments, `<History>` viewer & restore) and Edit / New Entry form.

use iced::widget::{
    button, checkbox, column, container, pick_list, row, rule, scrollable, space, text_input,
};
use iced::{Alignment, Element, Length};
use iced_fonts::lucide;
use secrecy::ExposeSecret;
use uuid::Uuid;

use super::text;
use crate::state::{
    EntryDetailView, EntryDraft, GroupNodeView, Message, MyKeePassApp, UiVaultSnapshot,
};
use crate::theme::{self, Palette};

#[derive(Debug, Clone, PartialEq, Eq)]
struct GroupPickOption {
    uuid: Uuid,
    label: String,
}

impl std::fmt::Display for GroupPickOption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

pub fn view<'a>(app: &'a MyKeePassApp, snap: &'a UiVaultSnapshot) -> Element<'a, Message> {
    let active_theme = app.theme();
    let palette = Palette::from_theme(&active_theme);

    let content: Element<'a, Message> = if let Some(draft) = &app.entry_draft {
        edit_form(draft, &snap.groups, &palette)
    } else if let Some(detail) = &snap.selected_entry {
        detail_view(app, detail, &active_theme, &palette)
    } else {
        empty_state(&palette)
    };

    container(
        scrollable(container(content).padding(20).width(Length::Fill))
            .style(theme::scroll_style)
            .direction(theme::scroll_rail()),
    )
    .width(Length::FillPortion(6))
    .height(Length::Fill)
    .style(theme::canvas_style)
    .into()
}

fn empty_state<'a>(palette: &Palette) -> Element<'a, Message> {
    container(
        column![
            lucide::key_round().size(36).color(palette.text_muted),
            text("Select an entry to inspect").size(18),
            text("Choose an item from the list, search with the top bar, or create a new entry.")
                .size(15)
                .color(palette.text_muted),
            button(
                row![lucide::plus().size(14), text("Create New Entry").size(15)]
                    .spacing(6)
                    .align_y(Alignment::Center),
            )
            .padding([9, 16])
            .style(theme::primary_button)
            .on_press(Message::StartNewEntry),
        ]
        .spacing(12)
        .align_x(Alignment::Center),
    )
    .padding(48)
    .width(Length::Fill)
    .center_x(Length::Fill)
    .into()
}

#[allow(clippy::too_many_lines)]
fn detail_view<'a>(
    app: &'a MyKeePassApp,
    detail: &'a EntryDetailView,
    active_theme: &iced::Theme,
    palette: &Palette,
) -> Element<'a, Message> {
    let palette = *palette;
    let title_text = if detail.title.is_empty() {
        "(Untitled Entry)"
    } else {
        detail.title.as_str()
    };

    let header = column![
        column![
            text(title_text)
                .size(26)
                .width(Length::Fill)
                .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
            text(&detail.group_path).size(14).color(palette.text_muted),
        ]
        .spacing(5)
        .width(Length::Fill),
        row![
            button(
                row![lucide::pencil().size(14), text("Edit").size(15)]
                    .spacing(6)
                    .align_y(Alignment::Center),
            )
            .padding([8, 14])
            .style(theme::primary_button)
            .on_press(Message::StartEditEntry),
            button(
                row![lucide::trash().size(14), text("Delete").size(15)]
                    .spacing(6)
                    .align_y(Alignment::Center),
            )
            .padding([8, 12])
            .style(theme::danger_button)
            .on_press(Message::DeleteSelectedEntry { permanent: false }),
        ]
        .spacing(8),
    ]
    .spacing(8)
    .align_x(Alignment::Start);

    let mut sections = column![header].spacing(20);

    // Core credentials card
    let pw_plain = detail.password.expose_secret();
    let entropy = theme::estimate_password_entropy(pw_plain);
    let (strength_label, strength_color) = theme::strength_label_and_color(entropy, active_theme);
    let password_display = if pw_plain.is_empty() {
        "(empty)".to_owned()
    } else if app.inspector_reveal_password {
        pw_plain.to_owned()
    } else {
        "•".repeat(pw_plain.chars().count().clamp(8, 24))
    };

    let mut creds_col = column![
        field_row(
            "Username",
            if detail.username.is_empty() {
                "—"
            } else {
                detail.username.as_str()
            },
            &palette,
            row![
                button(
                    row![lucide::copy().size(13), text("Copy").size(14)]
                        .spacing(5)
                        .align_y(Alignment::Center),
                )
                .padding([5, 10])
                .style(theme::secondary_button)
                .on_press(Message::CopyUsername),
            ],
        ),
        rule::horizontal(1),
        column![
            row![
                text("Password").size(14).color(palette.text_muted),
                space::horizontal(),
                container(text(format!("{strength_label} ({entropy:.0} bits)")).size(12))
                    .padding([2, 7])
                    .style(move |_| theme::pill_style(strength_color)),
            ]
            .align_y(Alignment::Center),
            row![
                container(text(password_display).size(16))
                    .padding([7, 10])
                    .width(Length::Fill)
                    .style(theme::subtle_box_style),
                button(if app.inspector_reveal_password {
                    lucide::eye_off().size(14)
                } else {
                    lucide::eye().size(14)
                })
                .padding([8, 10])
                .style(theme::secondary_button)
                .on_press(Message::ToggleInspectorRevealPassword),
                button(
                    row![lucide::copy().size(13), text("Copy").size(14)]
                        .spacing(5)
                        .align_y(Alignment::Center),
                )
                .padding([8, 12])
                .style(theme::primary_button)
                .on_press(Message::CopyPassword),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(6),
    ]
    .spacing(12);

    if !detail.url.is_empty() {
        creds_col = creds_col.push(rule::horizontal(1)).push(field_row(
            "URL",
            &detail.url,
            &palette,
            row![
                button(
                    row![lucide::copy().size(13), text("Copy").size(14)]
                        .spacing(5)
                        .align_y(Alignment::Center),
                )
                .padding([5, 10])
                .style(theme::secondary_button)
                .on_press(Message::CopyUrl),
            ],
        ));
    }

    if !detail.tags.is_empty() {
        let mut tag_row = row![].spacing(6);
        for tag in detail
            .tags
            .split([',', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            tag_row = tag_row.push(
                container(text(tag).size(13))
                    .padding([3, 8])
                    .style(move |_| theme::pill_style(palette.accent)),
            );
        }
        creds_col = creds_col
            .push(rule::horizontal(1))
            .push(column![text("Tags").size(14).color(palette.text_muted), tag_row].spacing(6));
    }

    sections = sections.push(
        container(creds_col)
            .padding(16)
            .width(Length::Fill)
            .style(theme::card_style),
    );

    // WebAuthn Passkey metadata card (if present)
    if let Some(pk) = &detail.passkey {
        sections = sections.push(
            container(
                column![
                    row![
                        lucide::fingerprint().size(16).color(palette.info),
                        text("Passkey").size(16),
                        space::horizontal(),
                        container(text("Portable").size(12))
                            .padding([2, 7])
                            .style(move |_| theme::pill_style(palette.info)),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    rule::horizontal(1),
                    row![
                        column![
                            text("Relying Party").size(13).color(palette.text_muted),
                            text(&pk.relying_party).size(15),
                        ]
                        .width(Length::Fill),
                        column![
                            text("Account").size(13).color(palette.text_muted),
                            text(&pk.username).size(15),
                        ]
                        .width(Length::Fill),
                    ]
                    .spacing(12),
                    text(format!("Credential ID: {}", pk.credential_id_preview))
                        .size(13)
                        .color(palette.text_muted),
                ]
                .spacing(8),
            )
            .padding(14)
            .width(Length::Fill)
            .style(theme::card_style),
        );
    }

    // Notes card
    if !detail.notes.is_empty() {
        sections = sections.push(
            container(
                column![
                    text("Notes").size(14).color(palette.text_muted),
                    text(&detail.notes)
                        .size(15)
                        .width(Length::Fill)
                        .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
                ]
                .spacing(6),
            )
            .padding(14)
            .width(Length::Fill)
            .style(theme::card_style),
        );
    }

    // Custom fields card
    if !detail.custom_fields.is_empty() {
        let mut cf_col =
            column![text("Custom Fields").size(14).color(palette.text_muted)].spacing(8);
        for cf in &detail.custom_fields {
            let revealed = !cf.protected || app.revealed_custom_fields.iter().any(|k| k == &cf.key);
            let display_val = if revealed {
                cf.value.expose_secret().to_owned()
            } else {
                "••••••••••••".to_owned()
            };
            let mut btns = row![].spacing(6);
            if cf.protected {
                btns = btns.push(
                    button(if revealed {
                        lucide::eye_off().size(13)
                    } else {
                        lucide::eye().size(13)
                    })
                    .padding([4, 8])
                    .style(theme::secondary_button)
                    .on_press(Message::ToggleRevealCustomField(cf.key.clone())),
                );
            }
            btns = btns.push(
                button(lucide::copy().size(13))
                    .padding([4, 8])
                    .style(theme::secondary_button)
                    .on_press(Message::CopyCustomField(cf.key.clone())),
            );

            cf_col = cf_col.push(
                container(
                    row![
                        column![
                            text(&cf.key).size(13).color(palette.text_muted),
                            text(display_val)
                                .size(15)
                                .width(Length::Fill)
                                .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
                        ]
                        .spacing(2)
                        .width(Length::Fill),
                        btns,
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding(14)
                .width(Length::Fill)
                .style(theme::subtle_box_style),
            );
        }
        sections = sections.push(
            container(cf_col)
                .padding(14)
                .width(Length::Fill)
                .style(theme::card_style),
        );
    }

    // File Attachments card
    let mut att_col = column![
        row![
            lucide::paperclip().size(14).color(palette.accent),
            text(format!("Attachments ({})", detail.attachments.len())).size(15),
            space::horizontal(),
            button(
                row![lucide::plus().size(12), text("Attach File").size(14)]
                    .spacing(5)
                    .align_y(Alignment::Center),
            )
            .padding([5, 10])
            .style(theme::secondary_button)
            .on_press_maybe(
                app.file_job_token()
                    .is_none()
                    .then_some(Message::AttachFilePrompt)
            ),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    ]
    .spacing(8);

    if detail.attachments.is_empty() {
        att_col = att_col.push(
            text("No files attached to this entry.")
                .size(14)
                .color(palette.text_muted),
        );
    } else {
        for att in &detail.attachments {
            att_col = att_col.push(
                container(
                    row![
                        lucide::file().size(14).color(palette.text_muted),
                        column![
                            text(&att.name).size(15),
                            text(format_bytes(att.size_bytes))
                                .size(13)
                                .color(palette.text_muted),
                        ]
                        .width(Length::Fill),
                        button(
                            row![lucide::download().size(12), text("Export").size(14)]
                                .spacing(4)
                                .align_y(Alignment::Center),
                        )
                        .padding([4, 9])
                        .style(theme::secondary_button)
                        .on_press_maybe(
                            app.file_job_token()
                                .is_none()
                                .then_some(Message::ExportAttachmentPrompt(att.name.clone()))
                        ),
                        button(lucide::trash().size(12))
                            .padding([5, 8])
                            .style(theme::danger_button)
                            .on_press(Message::RemoveAttachment(att.name.clone())),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding(9)
                .style(theme::subtle_box_style),
            );
        }
    }

    sections = sections.push(
        container(att_col)
            .padding(14)
            .width(Length::Fill)
            .style(theme::card_style),
    );

    // History Viewer & Restore card
    let mut hist_col = column![
        row![
            lucide::history().size(14).color(palette.accent),
            text(format!("History ({} snapshots)", detail.history.len())).size(15),
            space::horizontal(),
            button(
                text(if app.history_expanded {
                    "Hide History"
                } else {
                    "Show History"
                })
                .size(14),
            )
            .padding([5, 10])
            .style(theme::secondary_button)
            .on_press(Message::ToggleHistoryExpanded),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    ]
    .spacing(8);

    if app.history_expanded {
        if detail.history.is_empty() {
            hist_col = hist_col.push(
                text("No previous revisions recorded yet.")
                    .size(14)
                    .color(palette.text_muted),
            );
        } else {
            for snap in detail.history.iter().rev() {
                let ts = snap.modified_at.map_or_else(
                    || "Unknown time".to_owned(),
                    |dt| dt.as_utc().strftime("%Y-%m-%d %H:%M UTC").to_string(),
                );
                let mut diff_summary = format!("Title: {}  •  User: {}", snap.title, snap.username);
                if snap.password_differs {
                    diff_summary.push_str("  •  Password changed");
                }
                if snap.attachment_count > 0 {
                    use std::fmt::Write as _;
                    let _ = write!(diff_summary, "  •  {} file(s)", snap.attachment_count);
                }

                hist_col = hist_col.push(
                    container(
                        row![
                            column![
                                text(ts).size(14),
                                text(diff_summary).size(13).color(palette.text_muted),
                            ]
                            .spacing(2)
                            .width(Length::Fill),
                            button(
                                row![lucide::rotate_ccw().size(12), text("Restore").size(14)]
                                    .spacing(5)
                                    .align_y(Alignment::Center),
                            )
                            .padding([5, 10])
                            .style(theme::secondary_button)
                            .on_press(Message::RestoreHistorySnapshot(snap.index)),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    )
                    .padding(9)
                    .style(theme::subtle_box_style),
                );
            }
        }
    }

    sections = sections.push(
        container(hist_col)
            .padding(14)
            .width(Length::Fill)
            .style(theme::card_style),
    );

    // Timestamps footer
    let created = detail.created_at.map_or_else(
        || "—".to_owned(),
        |dt| dt.as_utc().strftime("%Y-%m-%d %H:%M UTC").to_string(),
    );
    let modified = detail.modified_at.map_or_else(
        || "—".to_owned(),
        |dt| dt.as_utc().strftime("%Y-%m-%d %H:%M UTC").to_string(),
    );
    sections = sections.push(
        row![
            text(format!("Created: {created}"))
                .size(13)
                .color(palette.text_muted),
            space::horizontal(),
            text(format!("Modified: {modified}"))
                .size(13)
                .color(palette.text_muted),
        ]
        .padding([0, 4]),
    );

    sections.into()
}

#[allow(clippy::too_many_lines)]
fn edit_form<'a>(
    draft: &'a EntryDraft,
    groups: &'a [GroupNodeView],
    palette: &Palette,
) -> Element<'a, Message> {
    let heading = if draft.editing_uuid.is_some() {
        "Edit Entry"
    } else {
        "New Entry"
    };

    let group_options: Vec<GroupPickOption> = groups
        .iter()
        .filter(|g| !g.is_recycle_bin)
        .map(|g| GroupPickOption {
            uuid: g.uuid,
            label: format!("{}{}", "  ".repeat(g.depth), g.name),
        })
        .collect();
    let selected_group = group_options
        .iter()
        .find(|o| o.uuid == draft.group_uuid)
        .cloned();

    let header = row![
        text(heading).size(21),
        space::horizontal(),
        button(text("Cancel").size(15))
            .padding([8, 14])
            .style(theme::secondary_button)
            .on_press(Message::CancelEditEntry),
        button(
            row![lucide::check().size(14), text("Save Entry").size(15)]
                .spacing(6)
                .align_y(Alignment::Center),
        )
        .padding([8, 16])
        .style(theme::primary_button)
        .on_press(Message::SaveEntryDraft),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let mut form = column![
        column![
            text("Group").size(14).color(palette.text_muted),
            pick_list(group_options, selected_group, |opt| {
                Message::DraftGroupChanged(opt.uuid)
            })
            .style(theme::pick_list_style)
            .menu_style(theme::menu_style)
            .padding(10)
            .font(theme::UI_FONT)
            .width(Length::Fill),
        ]
        .spacing(4),
        column![
            text("Title *").size(14).color(palette.text_muted),
            text_input("e.g. GitHub Account", &draft.title)
                .id(super::ids::DRAFT_TITLE)
                .on_input(Message::DraftTitleChanged)
                .padding(9)
                .style(theme::input_style),
        ]
        .spacing(4),
        column![
            text("Username").size(14).color(palette.text_muted),
            text_input("alice@example.com", &draft.username)
                .id(super::ids::DRAFT_USERNAME)
                .on_input(Message::DraftUsernameChanged)
                .padding(9)
                .style(theme::input_style),
        ]
        .spacing(4),
        column![
            text("Password").size(14).color(palette.text_muted),
            row![
                text_input("Enter or generate password", &draft.password)
                    .secure(!draft.reveal_password)
                    .id(super::ids::DRAFT_PASSWORD)
                    .on_input(Message::DraftPasswordChanged)
                    .padding(9)
                    .width(Length::Fill)
                    .style(theme::input_style),
                button(if draft.reveal_password {
                    lucide::eye_off().size(14)
                } else {
                    lucide::eye().size(14)
                })
                .padding([9, 10])
                .style(theme::secondary_button)
                .on_press(Message::ToggleDraftRevealPassword),
                button(
                    row![lucide::sparkles().size(13), text("Generate").size(14)]
                        .spacing(5)
                        .align_y(Alignment::Center),
                )
                .padding([9, 12])
                .style(theme::secondary_button)
                .on_press(Message::OpenGenerator { for_editor: true }),
            ]
            .spacing(8),
        ]
        .spacing(4),
        column![
            text("URL").size(14).color(palette.text_muted),
            text_input("https://example.com", &draft.url)
                .id(super::ids::DRAFT_URL)
                .on_input(Message::DraftUrlChanged)
                .padding(9)
                .style(theme::input_style),
        ]
        .spacing(4),
        column![
            text("Tags (semicolon-separated)")
                .size(14)
                .color(palette.text_muted),
            text_input("work;cloud;prod", &draft.tags)
                .id(super::ids::DRAFT_TAGS)
                .on_input(Message::DraftTagsChanged)
                .padding(9)
                .style(theme::input_style),
        ]
        .spacing(4),
        column![
            text("Notes").size(14).color(palette.text_muted),
            text_input("Additional notes...", &draft.notes)
                .id(super::ids::DRAFT_NOTES)
                .on_input(Message::DraftNotesChanged)
                .padding(9)
                .style(theme::input_style),
        ]
        .spacing(4),
    ]
    .spacing(12);

    // Custom fields section in editor
    let mut cf_col = column![rule::horizontal(1), text("Custom Fields").size(15),].spacing(8);

    for (idx, cf) in draft.custom_fields.iter().enumerate() {
        let display_val = if cf.protected {
            "••••••••"
        } else {
            cf.value.as_str()
        };
        cf_col = cf_col.push(
            container(
                row![
                    text(&cf.key).size(14),
                    text(":").size(14).color(palette.text_muted),
                    text(display_val).size(14).color(palette.text_muted),
                    space::horizontal(),
                    button(lucide::x().size(12))
                        .padding([3, 7])
                        .style(theme::danger_button)
                        .on_press(Message::DraftRemoveCustomField(idx)),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .padding(8)
            .style(theme::subtle_box_style),
        );
    }

    cf_col = cf_col.push(
        row![
            text_input("Field name", &draft.new_field_key)
                .on_input(Message::DraftNewFieldKeyChanged)
                .padding(8)
                .width(Length::FillPortion(2))
                .style(theme::input_style),
            text_input("Value", &draft.new_field_value)
                .secure(draft.new_field_protected)
                .on_input(Message::DraftNewFieldValueChanged)
                .padding(8)
                .width(Length::FillPortion(3))
                .style(theme::input_style),
            checkbox(draft.new_field_protected)
                .label("Secret")
                .on_toggle(Message::DraftNewFieldProtectedToggled)
                .size(15),
            button(text("Add").size(14))
                .padding([8, 12])
                .style(theme::secondary_button)
                .on_press(Message::DraftAddCustomField),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    );

    form = form.push(cf_col);

    if draft.editing_uuid.is_some() {
        form = form.push(rule::horizontal(1)).push(
            row![
                button(
                    row![
                        lucide::trash().size(13),
                        text("Move to Recycle Bin").size(14)
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                )
                .padding([7, 12])
                .style(theme::danger_button)
                .on_press(Message::DeleteSelectedEntry { permanent: false }),
                button(text("Delete Permanently").size(14))
                    .padding([7, 12])
                    .style(theme::danger_button)
                    .on_press(Message::DeleteSelectedEntry { permanent: true }),
            ]
            .spacing(8),
        );
    }

    column![
        header,
        container(form)
            .padding(18)
            .width(Length::Fill)
            .style(theme::card_style),
    ]
    .spacing(20)
    .into()
}

fn field_row<'a>(
    label: &'a str,
    value: &'a str,
    palette: &Palette,
    trailing: iced::widget::Row<'a, Message>,
) -> Element<'a, Message> {
    row![
        column![
            text(label).size(14).color(palette.text_muted),
            text(value)
                .size(16)
                .width(Length::Fill)
                .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
        ]
        .spacing(3)
        .width(Length::Fill),
        trailing,
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .into()
}

#[allow(clippy::cast_precision_loss)]
fn format_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", (bytes as f64) / 1024.0)
    } else {
        format!("{:.1} MiB", (bytes as f64) / (1024.0 * 1024.0))
    }
}
