//! Main 3-pane unlocked workspace: Top Toolbar, Group Tree, Searchable Entry List,
//! Entry Inspector, and Bottom Status Bar.

use iced::widget::{button, column, container, row, rule, scrollable, space, text_input};
use iced::{Alignment, Element, Length};
use iced_fonts::lucide;
use mykeepass_kdbx::FormatVersion;

use super::text;
use crate::state::{EntryFilter, Message, MyKeePassApp, NoticeLevel, UiVaultSnapshot};
use crate::theme::{self, Palette};
use crate::view::inspector;

pub fn view<'a>(app: &'a MyKeePassApp, snap: &'a UiVaultSnapshot) -> Element<'a, Message> {
    let toolbar = top_toolbar(app, snap);
    let left_pane = group_tree_pane(app, snap);
    let middle_pane = entry_list_pane(app, snap);
    let right_pane = inspector::view(app, snap);
    let status = status_bar(app, snap);

    let body = row![
        left_pane,
        rule::vertical(1),
        middle_pane,
        rule::vertical(1),
        right_pane,
    ]
    .height(Length::Fill)
    .width(Length::Fill);

    column![toolbar, body, status]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

#[allow(clippy::too_many_lines)]
fn top_toolbar<'a>(app: &'a MyKeePassApp, snap: &'a UiVaultSnapshot) -> Element<'a, Message> {
    let active_theme = app.theme();
    let palette = Palette::from_theme(&active_theme);

    let title_label = if snap.dirty {
        format!("{} *", snap.name)
    } else {
        snap.name.clone()
    };

    let brand = row![
        lucide::shield().size(18).color(palette.accent),
        text(title_label).size(17),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let search_box = container(
        text_input(
            "Search entries, usernames, URLs, tags...",
            &app.search_query,
        )
        .id(super::ids::SEARCH)
        .on_input(Message::SearchQueryChanged)
        .padding([7, 10])
        .width(Length::Fill)
        .style(theme::input_style),
    )
    .max_width(640)
    .width(Length::Fill);

    let (mut sync_label, mut sync_color) =
        theme::sync_status_badge(app.sync_snapshot.status, &active_theme);
    if app.sync_snapshot.last_error.is_some() {
        sync_label = "Storage needs attention";
        sync_color = palette.warning;
    } else if app.sync_snapshot.pending_local_changes
        && app.sync_snapshot.status == mykeepass_sync::SyncStatus::Idle
    {
        sync_label = "Sync pending";
        sync_color = palette.warning;
    }
    let sync_pill = button(
        row![
            lucide::cloud().size(13).color(sync_color),
            text(sync_label).size(14).color(sync_color),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .padding([5, 10])
    .style(move |_, _| button::Style {
        background: Some(iced::Background::Color(iced::Color {
            a: 0.14,
            ..sync_color
        })),
        text_color: sync_color,
        border: iced::Border {
            color: iced::Color {
                a: 0.45,
                ..sync_color
            },
            width: 1.0,
            radius: iced::border::Radius::new(999.0),
        },
        ..Default::default()
    })
    .on_press(Message::SyncNow);

    let actions = row![
        button(
            row![lucide::plus().size(14), text("New Entry").size(15)]
                .spacing(5)
                .align_y(Alignment::Center),
        )
        .padding([7, 12])
        .style(theme::primary_button)
        .on_press(Message::StartNewEntry),
        button(
            row![lucide::key_round().size(14), text("Generator").size(15)]
                .spacing(5)
                .align_y(Alignment::Center),
        )
        .padding([7, 11])
        .style(theme::secondary_button)
        .on_press(Message::OpenGenerator { for_editor: false }),
        button(
            row![lucide::save().size(14), text("Save").size(15)]
                .spacing(5)
                .align_y(Alignment::Center),
        )
        .padding([7, 11])
        .style(theme::secondary_button)
        .on_press(Message::SaveVault),
        sync_pill,
        button(
            row![lucide::settings().size(14), text("Settings").size(15)]
                .spacing(5)
                .align_y(Alignment::Center),
        )
        .padding([7, 11])
        .style(theme::secondary_button)
        .on_press(Message::OpenSettings),
        button(
            row![lucide::lock().size(14), text("Lock").size(15)]
                .spacing(5)
                .align_y(Alignment::Center),
        )
        .padding([7, 11])
        .style(theme::danger_button)
        .on_press(Message::LockVault),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    container(
        column![
            row![brand, space::horizontal(), actions]
                .spacing(12)
                .align_y(Alignment::Center),
            search_box,
        ]
        .spacing(14),
    )
    .padding([10, 14])
    .width(Length::Fill)
    .style(theme::bar_style)
    .into()
}

#[allow(clippy::too_many_lines)]
fn group_tree_pane<'a>(app: &'a MyKeePassApp, snap: &'a UiVaultSnapshot) -> Element<'a, Message> {
    let active_theme = app.theme();
    let palette = Palette::from_theme(&active_theme);

    let header = row![
        text("Groups").size(13).color(palette.text_muted),
        space::horizontal(),
        container(
            button(lucide::folder_plus().size(14))
                .padding([4, 6])
                .style(theme::secondary_button)
                .on_press(Message::ToggleNewGroupForm),
        )
        .id(super::ids::NEW_GROUP),
        container(
            button(lucide::pencil().size(13))
                .padding([4, 6])
                .style(theme::secondary_button)
                .on_press(Message::StartRenameGroup),
        )
        .id(super::ids::RENAME_GROUP),
        container(
            button(lucide::trash().size(13))
                .padding([4, 6])
                .style(theme::secondary_button)
                .on_press(Message::DeleteSelectedGroup),
        )
        .id(super::ids::DELETE_GROUP),
    ]
    .spacing(4)
    .align_y(Alignment::Center);

    let mut tree_col = column![].spacing(3);

    // Inline group creation form
    if let Some(new_name) = &app.new_group_input {
        tree_col = tree_col.push(
            container(
                column![
                    text("New Subgroup").size(13).color(palette.text_muted),
                    text_input("Group name", new_name)
                        .id(super::ids::NEW_GROUP_NAME)
                        .on_input(Message::NewGroupNameChanged)
                        .on_submit(Message::CreateGroupConfirm)
                        .padding(6)
                        .size(15)
                        .style(theme::input_style),
                    row![
                        button(text("Add").size(14))
                            .padding([4, 10])
                            .style(theme::primary_button)
                            .on_press(Message::CreateGroupConfirm),
                        button(text("Cancel").size(14))
                            .padding([4, 8])
                            .style(theme::secondary_button)
                            .on_press(Message::CancelGroupForm),
                    ]
                    .spacing(6),
                ]
                .spacing(6),
            )
            .padding(8)
            .style(theme::subtle_box_style),
        );
    }

    // Inline group rename form
    if let Some(rename_val) = &app.rename_group_input {
        tree_col = tree_col.push(
            container(
                column![
                    text("Rename Group").size(13).color(palette.text_muted),
                    text_input("New name", rename_val)
                        .id(super::ids::RENAME_GROUP_NAME)
                        .on_input(Message::RenameGroupNameChanged)
                        .on_submit(Message::ConfirmRenameGroup)
                        .padding(6)
                        .size(15)
                        .style(theme::input_style),
                    row![
                        button(text("Rename").size(14))
                            .padding([4, 10])
                            .style(theme::primary_button)
                            .on_press(Message::ConfirmRenameGroup),
                        button(text("Cancel").size(14))
                            .padding([4, 8])
                            .style(theme::secondary_button)
                            .on_press(Message::CancelGroupForm),
                    ]
                    .spacing(6),
                ]
                .spacing(6),
            )
            .padding(8)
            .style(theme::subtle_box_style),
        );
    }

    let forms = tree_col;
    let mut tree_col = column![].spacing(0);
    let group_window = row_window(
        snap.groups.len(),
        app.group_list_offset,
        app.group_list_height,
        42.0,
    );
    tree_col = tree_col.push(space::vertical().height(row_span(group_window.start, 42.0)));
    for node in &snap.groups[group_window.clone()] {
        let selected = app.selected_group == Some(node.uuid);
        let indent = u16::try_from(node.depth.min(6) * 14).unwrap_or(0);
        let icon = if node.is_recycle_bin {
            lucide::trash().size(14).color(palette.warning)
        } else if node.is_root {
            lucide::database().size(14).color(palette.accent)
        } else {
            lucide::folder().size(14).color(if selected {
                palette.accent
            } else {
                palette.text_muted
            })
        };

        let row_content = row![
            space::horizontal().width(Length::Fixed(f32::from(indent))),
            icon,
            text(&node.name)
                .size(15)
                .wrapping(iced::widget::text::Wrapping::None),
            space::horizontal(),
            text(node.total_entries.to_string())
                .size(13)
                .color(palette.text_muted),
        ]
        .spacing(7)
        .align_y(Alignment::Center);

        tree_col = tree_col.push(
            container(
                button(row_content)
                    .height(38)
                    .clip(true)
                    .width(Length::Fill)
                    .padding([7, 8])
                    .style(theme::list_row_button(selected))
                    .on_press(Message::SelectGroup(node.uuid)),
            )
            .height(42),
        );
    }

    tree_col = tree_col
        .push(space::vertical().height(row_span(snap.groups.len() - group_window.end, 42.0)));

    // Quick Filters section
    let filters = column![
        rule::horizontal(1),
        text("Collections").size(13).color(palette.text_muted),
        filter_row(
            "All Entries",
            snap.total_entry_count,
            app.entry_filter == EntryFilter::All,
            Message::SetEntryFilter(EntryFilter::All),
            &palette,
        ),
        filter_row(
            "Passkeys",
            snap.passkey_count,
            app.entry_filter == EntryFilter::Passkeys,
            Message::SetEntryFilter(EntryFilter::Passkeys),
            &palette,
        ),
        filter_row(
            "Attachments",
            snap.attachment_count,
            app.entry_filter == EntryFilter::Attachments,
            Message::SetEntryFilter(EntryFilter::Attachments),
            &palette,
        ),
        filter_row(
            "Recycle Bin",
            snap.recycle_bin_count,
            app.entry_filter == EntryFilter::RecycleBin,
            Message::SetEntryFilter(EntryFilter::RecycleBin),
            &palette,
        ),
    ]
    .spacing(4);

    container(
        column![
            header,
            forms,
            scrollable(tree_col)
                .style(theme::scroll_style)
                .direction(theme::scroll_rail())
                .on_scroll(|viewport| Message::GroupListScrolled(
                    viewport.absolute_offset().y,
                    viewport.bounds().height
                ))
                .height(Length::Fill),
            filters,
        ]
        .spacing(10),
    )
    .padding(12)
    .width(Length::FillPortion(2))
    .max_width(240)
    .height(Length::Fill)
    .style(theme::sidebar_style)
    .into()
}

fn filter_row<'a>(
    label: &'a str,
    count: usize,
    active: bool,
    msg: Message,
    palette: &Palette,
) -> Element<'a, Message> {
    button(
        row![
            text(label).size(15),
            space::horizontal(),
            text(count.to_string()).size(13).color(palette.text_muted),
        ]
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([6, 8])
    .style(theme::list_row_button(active))
    .on_press(msg)
    .into()
}

#[allow(clippy::too_many_lines)]
fn entry_list_pane<'a>(app: &'a MyKeePassApp, snap: &'a UiVaultSnapshot) -> Element<'a, Message> {
    let active_theme = app.theme();
    let palette = Palette::from_theme(&active_theme);

    let list_title = if app.search_query.trim().is_empty() {
        match app.entry_filter {
            EntryFilter::All => format!("Entries ({})", snap.entries.len()),
            EntryFilter::Passkeys => format!("Passkeys ({})", snap.entries.len()),
            EntryFilter::Attachments => format!("With Attachments ({})", snap.entries.len()),
            EntryFilter::RecycleBin => format!("Recycle Bin ({})", snap.entries.len()),
        }
    } else {
        format!("Search Results ({})", snap.entries.len())
    };

    let mut header = row![
        text(list_title).size(14).color(palette.text_muted),
        space::horizontal(),
    ]
    .align_y(Alignment::Center);

    if !app.search_query.is_empty() {
        header = header.push(
            button(text("Clear").size(13))
                .padding([3, 8])
                .style(theme::secondary_button)
                .on_press(Message::ClearSearch),
        );
    }

    let mut list_col = column![].spacing(0);

    if snap.entries.is_empty() {
        list_col = list_col.push(
            container(
                column![
                    lucide::search().size(24).color(palette.text_muted),
                    text("No matching entries").size(16),
                    text("Create a new entry or adjust your search query.")
                        .size(14)
                        .color(palette.text_muted),
                ]
                .spacing(6)
                .align_x(Alignment::Center),
            )
            .padding(28)
            .width(Length::Fill)
            .center_x(Length::Fill),
        );
    } else {
        let window = entry_window(
            snap.entries.len(),
            app.entry_list_offset,
            app.entry_list_height,
        );
        list_col = list_col.push(space::vertical().height(row_span(window.start, 80.0)));
        for hit in &snap.entries[window.clone()] {
            let selected = app.selected_entry_uuid == Some(hit.entry_uuid);
            let title = if hit.title.is_empty() {
                "(Untitled)"
            } else {
                hit.title.as_str()
            };

            let mut badges = row![].spacing(5).align_y(Alignment::Center);
            if hit.has_passkey {
                badges = badges.push(
                    container(text("Passkey").size(12))
                        .padding([2, 6])
                        .style(move |_| theme::pill_style(palette.info)),
                );
            }
            if hit.attachment_count > 0 {
                badges = badges.push(
                    container(
                        row![
                            lucide::paperclip().size(10),
                            text(hit.attachment_count.to_string()).size(12),
                        ]
                        .spacing(3)
                        .align_y(Alignment::Center),
                    )
                    .padding([2, 6])
                    .style(move |_| theme::pill_style(palette.accent)),
                );
            }

            let subtitle = if !hit.username.is_empty() {
                hit.username.as_str()
            } else if !hit.url.is_empty() {
                hit.url.as_str()
            } else {
                hit.group_path.as_str()
            };

            let card = column![
                row![
                    text(title)
                        .size(16)
                        .wrapping(iced::widget::text::Wrapping::None),
                    space::horizontal(),
                    badges
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                text(subtitle)
                    .size(14)
                    .wrapping(iced::widget::text::Wrapping::None)
                    .color(palette.text_muted),
            ]
            .spacing(3);

            list_col = list_col.push(
                container(
                    button(card)
                        .height(Length::Fixed(76.0))
                        .clip(true)
                        .width(Length::Fill)
                        .padding([9, 10])
                        .style(theme::list_row_button(selected))
                        .on_press(Message::SelectEntry(hit.entry_uuid)),
                )
                .height(Length::Fixed(80.0)),
            );
        }
        list_col = list_col
            .push(space::vertical().height(row_span(snap.entries.len() - window.end, 80.0)));
    }

    container(
        column![
            header,
            scrollable(list_col)
                .style(theme::scroll_style)
                .direction(theme::scroll_rail())
                .id(iced::widget::Id::new("entry-list"))
                .on_scroll(|viewport| Message::EntryListScrolled(
                    viewport.absolute_offset().y,
                    viewport.bounds().height
                ))
                .height(Length::Fill)
        ]
        .spacing(10),
    )
    .padding(12)
    .width(Length::FillPortion(3))
    .max_width(340)
    .height(Length::Fill)
    .style(theme::canvas_style)
    .into()
}

fn status_bar<'a>(app: &'a MyKeePassApp, snap: &'a UiVaultSnapshot) -> Element<'a, Message> {
    let active_theme = app.theme();
    let palette = Palette::from_theme(&active_theme);

    let path_str = if snap.dirty {
        "Saving on this device…"
    } else {
        "Saved on this device"
    };

    let version_text = match snap.format_version {
        FormatVersion::V3_1 => "KDBX 3.1",
        FormatVersion::V4_0 => "KDBX 4.0",
        FormatVersion::V4_1 => "KDBX 4.1",
    };

    let mut left = row![
        text(path_str).size(13).color(palette.text_muted),
        container(text(version_text).size(12))
            .padding([2, 7])
            .style(
                move |_| theme::pill_style(if snap.format_version == FormatVersion::V3_1 {
                    palette.warning
                } else {
                    palette.accent
                })
            ),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    if snap.format_version == FormatVersion::V3_1 {
        left = left.push(
            button(text("Upgrade to KDBX 4.1").size(13))
                .padding([3, 8])
                .style(theme::primary_button)
                .on_press(Message::UpgradeVaultToV41),
        );
    }

    let mut right = row![].spacing(10).align_y(Alignment::Center);

    if let Some((label, secs)) = app.clipboard.active_countdown(app.now) {
        right = right.push(
            container(
                row![
                    lucide::clipboard_check().size(12).color(palette.warning),
                    text(format!("{label} clears in {secs}s"))
                        .size(13)
                        .color(palette.warning),
                    button(text("Clear").size(12))
                        .padding([2, 6])
                        .style(theme::secondary_button)
                        .on_press(Message::ClearClipboardNow),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .padding([2, 8])
            .style(move |_| theme::pill_style(palette.warning)),
        );
    }

    if let Some(secs) = app.idle_tracker.remaining_seconds(app.now) {
        let mins = secs / 60;
        let rem = secs % 60;
        right = right.push(
            text(format!("Auto-lock {mins:02}:{rem:02}"))
                .size(13)
                .color(palette.text_muted),
        );
    }

    if let Some(notice) = &app.notice {
        let color = match notice.level {
            NoticeLevel::Success => palette.success,
            NoticeLevel::Warning => palette.warning,
            NoticeLevel::Error => palette.danger,
            NoticeLevel::Info => palette.info,
        };
        right = right.push(
            container(
                row![
                    text(&notice.text).size(13).color(color),
                    button(lucide::x().size(11))
                        .padding([1, 4])
                        .style(theme::secondary_button)
                        .on_press(Message::DismissNotice),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .padding([2, 8])
            .style(move |_| theme::pill_style(color)),
        );
    }

    container(
        row![left, space::horizontal(), right]
            .spacing(12)
            .align_y(Alignment::Center),
    )
    .padding([6, 14])
    .width(Length::Fill)
    .style(theme::bar_style)
    .into()
}

// Pixel/index conversions are clamped to the actual in-memory result length.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn row_window(len: usize, offset: f32, height: f32, stride: f32) -> std::ops::Range<usize> {
    let first = if offset.is_finite() {
        (offset.max(0.0) / stride).floor() as usize
    } else {
        0
    };
    let rows = if height.is_finite() {
        (height.clamp(0.0, 16_384.0) / stride).ceil() as usize
    } else {
        12
    };
    let start = first.min(len.saturating_sub(rows)).saturating_sub(4);
    start..start.saturating_add(rows + 8).min(len)
}
#[allow(clippy::cast_precision_loss)]
fn row_span(rows: usize, stride: f32) -> f32 {
    rows as f32 * stride
}

pub(crate) fn entry_window(len: usize, offset: f32, height: f32) -> std::ops::Range<usize> {
    row_window(len, offset, height, 80.0)
}
