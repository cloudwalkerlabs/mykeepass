//! Visual design system and custom Iced widget styles for `MyKeePass`.
//!
//! Designed for clean readability, strong visual hierarchy, and crisp rendering
//! under `iced`'s `tiny-skia` software renderer in both Dark and Light themes.

use iced::border::Radius;
use iced::widget::{button, container, scrollable, text_input};
use iced::{Background, Border, Color, Theme};
use mykeepass_sync::SyncStatus;

/// Semantic palette derived from the active Iced [`Theme`].
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    /// Main window canvas background.
    pub bg_canvas: Color,
    /// Left sidebar & secondary chrome background.
    pub bg_sidebar: Color,
    /// Elevated card / inspector / modal surface.
    pub bg_surface: Color,
    /// Subtle inset surface (code/secret boxes, list headers).
    pub bg_subtle: Color,
    /// Active selected row background.
    pub bg_selected: Color,
    /// Hover surface tint.
    pub bg_hover: Color,
    /// Crisp divider / hairline border.
    pub border: Color,
    /// Emphasized focus / active border.
    pub border_strong: Color,
    /// Primary text color.
    pub text_primary: Color,
    /// Secondary muted text color.
    pub text_muted: Color,
    /// Primary brand accent (emerald/teal security accent).
    pub accent: Color,
    /// Accent hover state.
    pub accent_hover: Color,
    /// Subtle translucent accent wash for badges/selection.
    pub accent_soft: Color,
    /// Success green.
    pub success: Color,
    /// Warning amber.
    pub warning: Color,
    /// Danger / destructive crimson.
    pub danger: Color,
    /// Info blue (syncing / passkey badge).
    pub info: Color,
}

impl Palette {
    /// Resolves the semantic palette for `theme`.
    #[must_use]
    pub fn from_theme(theme: &Theme) -> Self {
        if is_dark(theme) {
            Self {
                bg_canvas: Color::from_rgb8(0x18, 0x1D, 0x1B),
                bg_sidebar: Color::from_rgb8(0x1D, 0x23, 0x20),
                bg_surface: Color::from_rgb8(0x24, 0x2B, 0x27),
                bg_subtle: Color::from_rgb8(0x20, 0x26, 0x23),
                bg_selected: Color::from_rgb8(0x1B, 0x35, 0x32),
                bg_hover: Color::from_rgb8(0x2D, 0x37, 0x30),
                border: Color::from_rgb8(0x36, 0x40, 0x39),
                border_strong: Color::from_rgb8(0x24, 0xB4, 0x7E),
                text_primary: Color::from_rgb8(0xEB, 0xF0, 0xF7),
                text_muted: Color::from_rgb8(0xAB, 0xB7, 0xAE),
                accent: Color::from_rgb8(0x1F, 0xB1, 0x7A),
                accent_hover: Color::from_rgb8(0x29, 0xC7, 0x8B),
                accent_soft: Color::from_rgba8(0x1F, 0xB1, 0x7A, 0.16),
                success: Color::from_rgb8(0x22, 0xC5, 0x5E),
                warning: Color::from_rgb8(0xF5, 0x9E, 0x0B),
                danger: Color::from_rgb8(0xEF, 0x44, 0x44),
                info: Color::from_rgb8(0x38, 0xBD, 0xF8),
            }
        } else {
            Self {
                bg_canvas: Color::from_rgb8(0xF7, 0xF7, 0xF4),
                bg_sidebar: Color::from_rgb8(0xF0, 0xF1, 0xED),
                bg_surface: Color::from_rgb8(0xFF, 0xFF, 0xFF),
                bg_subtle: Color::from_rgb8(0xF6, 0xF7, 0xF3),
                bg_selected: Color::from_rgb8(0xDB, 0xF4, 0xEA),
                bg_hover: Color::from_rgb8(0xE5, 0xEB, 0xF3),
                border: Color::from_rgb8(0xE1, 0xE4, 0xDD),
                border_strong: Color::from_rgb8(0x0F, 0x8F, 0x62),
                text_primary: Color::from_rgb8(0x29, 0x32, 0x2E),
                text_muted: Color::from_rgb8(0x64, 0x70, 0x68),
                accent: Color::from_rgb8(0x0F, 0x96, 0x68),
                accent_hover: Color::from_rgb8(0x0C, 0x7D, 0x56),
                accent_soft: Color::from_rgba8(0x0F, 0x96, 0x68, 0.12),
                success: Color::from_rgb8(0x16, 0xA3, 0x4A),
                warning: Color::from_rgb8(0xD9, 0x77, 0x06),
                danger: Color::from_rgb8(0xDC, 0x26, 0x26),
                info: Color::from_rgb8(0x02, 0x84, 0xC7),
            }
        }
    }
}

/// Returns `true` if `theme` uses a dark background.
#[must_use]
pub fn is_dark(theme: &Theme) -> bool {
    let bg = theme.palette().background;
    (bg.r * 0.299 + bg.g * 0.587 + bg.b * 0.114) < 0.5
}

/// Main window canvas container style.
#[must_use]
pub fn canvas_style(theme: &Theme) -> container::Style {
    let p = Palette::from_theme(theme);
    container::Style {
        background: Some(Background::Color(p.bg_canvas)),
        text_color: Some(p.text_primary),
        ..Default::default()
    }
}

/// Top toolbar / bottom status bar surface style.
#[must_use]
pub fn bar_style(theme: &Theme) -> container::Style {
    let p = Palette::from_theme(theme);
    container::Style {
        background: Some(Background::Color(p.bg_sidebar)),
        text_color: Some(p.text_primary),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: Radius::new(0.0),
        },
        ..Default::default()
    }
}

/// Sidebar / group tree panel style.
#[must_use]
pub fn sidebar_style(theme: &Theme) -> container::Style {
    let p = Palette::from_theme(theme);
    container::Style {
        background: Some(Background::Color(p.bg_sidebar)),
        text_color: Some(p.text_primary),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: Radius::new(0.0),
        },
        ..Default::default()
    }
}

/// Bordered card style. Avoid shadows: tiny-skia regenerates them on redraw.
#[must_use]
pub fn card_style(theme: &Theme) -> container::Style {
    let p = Palette::from_theme(theme);
    container::Style {
        background: Some(Background::Color(p.bg_surface)),
        text_color: Some(p.text_primary),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: Radius::new(12.0),
        },
        ..Default::default()
    }
}

/// Subtle inset box style (passwords, passkey metadata, history items).
#[must_use]
pub fn subtle_box_style(theme: &Theme) -> container::Style {
    let p = Palette::from_theme(theme);
    container::Style {
        background: Some(Background::Color(p.bg_subtle)),
        text_color: Some(p.text_primary),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: Radius::new(8.0),
        },
        ..Default::default()
    }
}

/// Bordered modal surface, keeping partial software redraws inexpensive.
#[must_use]
pub fn modal_card_style(theme: &Theme) -> container::Style {
    let p = Palette::from_theme(theme);
    container::Style {
        background: Some(Background::Color(p.bg_surface)),
        text_color: Some(p.text_primary),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: Radius::new(12.0),
        },
        ..Default::default()
    }
}

/// Semi-transparent backdrop behind modal overlays.
#[must_use]
pub fn modal_backdrop_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgba(0.0, 0.0, 0.0, 0.58))),
        ..Default::default()
    }
}

/// Colored pill / badge style with translucent fill and crisp border.
#[must_use]
pub fn pill_style(color: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color { a: 0.16, ..color })),
        text_color: Some(color),
        border: Border {
            color: Color { a: 0.45, ..color },
            width: 1.0,
            radius: Radius::new(999.0),
        },
        ..Default::default()
    }
}

/// Error / warning / info banner style.
#[must_use]
pub fn banner_style(color: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color { a: 0.14, ..color })),
        text_color: Some(color),
        border: Border {
            color: Color { a: 0.5, ..color },
            width: 1.0,
            radius: Radius::new(8.0),
        },
        ..Default::default()
    }
}

/// Primary emerald CTA button style.
#[must_use]
pub fn primary_button(theme: &Theme, status: button::Status) -> button::Style {
    let p = Palette::from_theme(theme);
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => p.accent_hover,
        button::Status::Disabled => Color { a: 0.4, ..p.accent },
        button::Status::Active => p.accent,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: Color::WHITE,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: Radius::new(12.0),
        },
        ..Default::default()
    }
}

/// Secondary outlined button style.
#[must_use]
pub fn secondary_button(theme: &Theme, status: button::Status) -> button::Style {
    let p = Palette::from_theme(theme);
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => p.bg_hover,
        button::Status::Active | button::Status::Disabled => p.bg_surface,
    };
    let text_color = if matches!(status, button::Status::Disabled) {
        p.text_muted
    } else {
        p.text_primary
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: p.border,
            width: 1.0,
            radius: Radius::new(12.0),
        },
        ..Default::default()
    }
}

/// Destructive red outlined button style.
#[must_use]
pub fn danger_button(theme: &Theme, status: button::Status) -> button::Style {
    let p = Palette::from_theme(theme);
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => Color {
            a: 0.25,
            ..p.danger
        },
        button::Status::Active | button::Status::Disabled => Color {
            a: 0.12,
            ..p.danger
        },
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: p.danger,
        border: Border {
            color: Color { a: 0.5, ..p.danger },
            width: 1.0,
            radius: Radius::new(12.0),
        },
        ..Default::default()
    }
}

/// Subtle list-row / nav-item button style with active selection highlight.
pub fn list_row_button(selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |theme, status| {
        let p = Palette::from_theme(theme);
        let bg = if selected {
            p.bg_selected
        } else {
            match status {
                button::Status::Hovered | button::Status::Pressed => p.bg_hover,
                button::Status::Active | button::Status::Disabled => Color::TRANSPARENT,
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.text_primary,
            border: Border {
                color: if selected {
                    Color {
                        a: 0.55,
                        ..p.accent
                    }
                } else {
                    Color::TRANSPARENT
                },
                width: 0.0,
                radius: Radius::new(12.0),
            },
            ..Default::default()
        }
    }
}

/// Filter chip / tab button style.
pub fn chip_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |theme, status| {
        let p = Palette::from_theme(theme);
        let (bg, text_color, border_color) = if active {
            (
                p.accent_soft,
                p.accent,
                Color {
                    a: 0.55,
                    ..p.accent
                },
            )
        } else {
            let bg = match status {
                button::Status::Hovered | button::Status::Pressed => p.bg_hover,
                button::Status::Active | button::Status::Disabled => p.bg_subtle,
            };
            (bg, p.text_muted, p.border)
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color,
            border: Border {
                color: border_color,
                width: 1.0,
                radius: Radius::new(999.0),
            },
            ..Default::default()
        }
    }
}

/// Crisp text input style matching our palette.
#[must_use]
pub fn input_style(theme: &Theme, status: text_input::Status) -> text_input::Style {
    let p = Palette::from_theme(theme);
    let border_color = match status {
        text_input::Status::Focused { .. } => p.border_strong,
        text_input::Status::Hovered => p.text_muted,
        text_input::Status::Active | text_input::Status::Disabled => p.border,
    };
    text_input::Style {
        background: Background::Color(p.bg_subtle),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: Radius::new(12.0),
        },
        icon: p.text_muted,
        placeholder: p.text_muted,
        value: p.text_primary,
        selection: p.accent_soft,
    }
}

/// Semantic color + concise label for a [`SyncStatus`].
#[must_use]
pub fn sync_status_badge(status: SyncStatus, theme: &Theme) -> (&'static str, Color) {
    let p = Palette::from_theme(theme);
    match status {
        SyncStatus::Disabled => ("Sync pending", p.text_muted),
        SyncStatus::Idle => ("Synced to storage", p.success),
        SyncStatus::PausedLocked => ("Sync Paused", p.text_muted),
        SyncStatus::Syncing => ("Syncing...", p.info),
        SyncStatus::OfflineBackoff => ("Offline Retry", p.warning),
        SyncStatus::MasterKeyMismatch => ("Key Mismatch", p.danger),
        SyncStatus::AuthError => ("Sync Auth Err", p.danger),
    }
}

/// Maps Shannon entropy bits to a human-readable strength label and color.
#[must_use]
pub fn strength_label_and_color(entropy_bits: f64, theme: &Theme) -> (&'static str, Color) {
    let p = Palette::from_theme(theme);
    if entropy_bits < 40.0 {
        ("Weak", p.danger)
    } else if entropy_bits < 60.0 {
        ("Fair", p.warning)
    } else if entropy_bits < 80.0 {
        ("Strong", p.info)
    } else {
        ("Excellent", p.success)
    }
}

/// Quick password entropy estimate for display on existing entry passwords.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn estimate_password_entropy(password: &str) -> f64 {
    if password.is_empty() {
        return 0.0;
    }
    let has_lower = password.chars().any(char::is_lowercase);
    let has_upper = password.chars().any(char::is_uppercase);
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password.chars().any(|c| !c.is_alphanumeric());
    let mut pool = 0u32;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol {
        pool += 32;
    }
    let pool_f = f64::from(pool.max(1));
    (password.chars().count() as f64) * pool_f.log2()
}

/// Native humanist UI face with a modest weight, retaining platform fallback.
pub const UI_FONT: iced::Font = iced::Font {
    family: if cfg!(target_os = "macos") {
        iced::font::Family::Name("Helvetica Neue")
    } else if cfg!(target_os = "windows") {
        iced::font::Family::Name("Segoe UI")
    } else {
        iced::font::Family::SansSerif
    },
    weight: iced::font::Weight::Medium,
    ..iced::Font::DEFAULT
};

/// Quiet rounded scrollbars with clear hover and drag feedback.
#[must_use]
pub fn scroll_style(theme: &Theme, status: scrollable::Status) -> scrollable::Style {
    let p = Palette::from_theme(theme);
    let alpha = match status {
        scrollable::Status::Active { .. } => 0.32,
        scrollable::Status::Hovered { .. } => 0.55,
        scrollable::Status::Dragged { .. } => 0.8,
    };
    let rail = scrollable::Rail {
        background: None,
        border: Border::default(),
        scroller: scrollable::Scroller {
            background: Background::Color(Color {
                a: alpha,
                ..p.text_muted
            }),
            border: Border {
                radius: Radius::new(99.0),
                ..Border::default()
            },
        },
    };
    scrollable::Style {
        vertical_rail: rail,
        horizontal_rail: rail,
        ..scrollable::default(theme, status)
    }
}

/// A slim thumb within a generous pointer target, inset from content.
#[must_use]
pub fn scroll_rail() -> scrollable::Direction {
    scrollable::Direction::Vertical(
        scrollable::Scrollbar::new()
            .width(12)
            .scroller_width(6)
            .margin(4),
    )
}

/// Dropdown fields share the rounded, quiet appearance of text inputs.
#[must_use]
pub fn pick_list_style(
    theme: &Theme,
    status: iced::widget::pick_list::Status,
) -> iced::widget::pick_list::Style {
    let p = Palette::from_theme(theme);
    iced::widget::pick_list::Style {
        text_color: p.text_primary,
        placeholder_color: p.text_muted,
        handle_color: p.text_muted,
        background: Background::Color(p.bg_subtle),
        border: Border {
            color: if matches!(status, iced::widget::pick_list::Status::Active) {
                p.border
            } else {
                p.border_strong
            },
            width: 1.0,
            radius: Radius::new(10.0),
        },
    }
}

/// Border-only dropdown menus stay inexpensive under the software renderer.
#[must_use]
pub fn menu_style(theme: &Theme) -> iced::widget::overlay::menu::Style {
    let p = Palette::from_theme(theme);
    iced::widget::overlay::menu::Style {
        background: p.bg_surface.into(),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: Radius::new(10.0),
        },
        text_color: p.text_primary,
        selected_text_color: p.text_primary,
        selected_background: p.bg_selected.into(),
        shadow: iced::Shadow::default(),
    }
}
