//! Visual design system and custom Iced widget styles for `MyKeePass`.
//!
//! Designed for clean readability, strong visual hierarchy, and crisp rendering
//! under `iced`'s `tiny-skia` software renderer in both Dark and Light themes.

use iced::border::Radius;
use iced::widget::{button, container, text_input};
use iced::{Background, Border, Color, Shadow, Theme, Vector};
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
                bg_canvas: Color::from_rgb8(0x11, 0x15, 0x1C),
                bg_sidebar: Color::from_rgb8(0x16, 0x1B, 0x24),
                bg_surface: Color::from_rgb8(0x1C, 0x23, 0x2F),
                bg_subtle: Color::from_rgb8(0x14, 0x19, 0x22),
                bg_selected: Color::from_rgb8(0x1B, 0x35, 0x32),
                bg_hover: Color::from_rgb8(0x23, 0x2C, 0x3A),
                border: Color::from_rgb8(0x2A, 0x33, 0x42),
                border_strong: Color::from_rgb8(0x24, 0xB4, 0x7E),
                text_primary: Color::from_rgb8(0xEB, 0xF0, 0xF7),
                text_muted: Color::from_rgb8(0x8D, 0x9B, 0xAE),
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
                bg_canvas: Color::from_rgb8(0xF3, 0xF5, 0xF9),
                bg_sidebar: Color::from_rgb8(0xE9, 0xEE, 0xF5),
                bg_surface: Color::from_rgb8(0xFF, 0xFF, 0xFF),
                bg_subtle: Color::from_rgb8(0xF6, 0xF8, 0xFB),
                bg_selected: Color::from_rgb8(0xDB, 0xF4, 0xEA),
                bg_hover: Color::from_rgb8(0xE5, 0xEB, 0xF3),
                border: Color::from_rgb8(0xD5, 0xDC, 0xE6),
                border_strong: Color::from_rgb8(0x0F, 0x8F, 0x62),
                text_primary: Color::from_rgb8(0x14, 0x1A, 0x24),
                text_muted: Color::from_rgb8(0x5B, 0x67, 0x79),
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

/// Elevated rounded card style (unlock card, inspector sections).
#[must_use]
pub fn card_style(theme: &Theme) -> container::Style {
    let p = Palette::from_theme(theme);
    container::Style {
        background: Some(Background::Color(p.bg_surface)),
        text_color: Some(p.text_primary),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: Radius::new(10.0),
        },
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, if is_dark(theme) { 0.35 } else { 0.08 }),
            offset: Vector::new(0.0, 4.0),
            blur_radius: 16.0,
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

/// Modal dialog container style with strong drop shadow.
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
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, 0.55),
            offset: Vector::new(0.0, 10.0),
            blur_radius: 32.0,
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
            radius: Radius::new(7.0),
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
            radius: Radius::new(7.0),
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
            radius: Radius::new(7.0),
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
                width: if selected { 1.0 } else { 0.0 },
                radius: Radius::new(7.0),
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
            radius: Radius::new(7.0),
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
        SyncStatus::Disabled => ("Sync Off", p.text_muted),
        SyncStatus::Idle => ("Synced", p.success),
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
