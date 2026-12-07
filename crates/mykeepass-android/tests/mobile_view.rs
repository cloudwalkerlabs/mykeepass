//! Headless software-renderer tests for the Android/mobile Slint view.
//!
//! Verifies touch-drag scrolling (Material style), focus retention during scroll
//! and non-interactive taps, and viewport shrinking above the soft keyboard.
#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use mykeepass_slint_mobile_view::MobileAppWindow;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, PointerEventButton, WindowAdapter, WindowEvent};
use slint::{LogicalPosition, PhysicalSize, Rgb8Pixel, SharedPixelBuffer};

const WIDTH: u32 = 412;
const HEIGHT: u32 = 824;

thread_local! {
    static RENDER_TIME: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    static LAST_WINDOW: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
}

struct IsolatedMobileDisplay;

impl Platform for IsolatedMobileDisplay {
    fn duration_since_start(&self) -> Duration {
        RENDER_TIME.get()
    }

    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        LAST_WINDOW.with(|slot| *slot.borrow_mut() = Some(window.clone()));
        Ok(window)
    }
}

fn take_last_window() -> Result<Rc<MinimalSoftwareWindow>, Box<dyn std::error::Error>> {
    LAST_WINDOW
        .with(|slot| slot.borrow().clone())
        .ok_or_else(|| "No mobile window adapter created".into())
}

fn advance_and_render(
    window: &MinimalSoftwareWindow,
    advance: Duration,
) -> SharedPixelBuffer<Rgb8Pixel> {
    window.set_size(PhysicalSize::new(WIDTH, HEIGHT));
    RENDER_TIME.set(RENDER_TIME.get() + advance);
    slint::platform::update_timers_and_animations();
    let mut buffer = SharedPixelBuffer::new(WIDTH, HEIGHT);
    window.request_redraw();
    window.draw_if_needed(|renderer| {
        renderer.render(buffer.make_mut_slice(), WIDTH as usize);
    });
    buffer
}

fn click(window: &MinimalSoftwareWindow, x: f32, y: f32) -> Result<(), slint::PlatformError> {
    let position = LogicalPosition::new(x, y);
    window.try_dispatch_event(WindowEvent::PointerPressed {
        position,
        button: PointerEventButton::Left,
    })?;
    RENDER_TIME.set(RENDER_TIME.get() + Duration::from_millis(120));
    slint::platform::update_timers_and_animations();
    window.try_dispatch_event(WindowEvent::PointerReleased {
        position,
        button: PointerEventButton::Left,
    })?;
    slint::platform::update_timers_and_animations();
    Ok(())
}

fn drag_vertical(
    window: &MinimalSoftwareWindow,
    x: f32,
    start_y: f32,
    end_y: f32,
) -> Result<(), slint::PlatformError> {
    let steps = 12_u16;
    window.try_dispatch_event(WindowEvent::PointerPressed {
        position: LogicalPosition::new(x, start_y),
        button: PointerEventButton::Left,
    })?;
    for step in 1..=steps {
        RENDER_TIME.set(RENDER_TIME.get() + Duration::from_millis(16));
        slint::platform::update_timers_and_animations();
        let t = f32::from(step) / f32::from(steps);
        let y = start_y + (end_y - start_y) * t;
        window.try_dispatch_event(WindowEvent::PointerMoved {
            position: LogicalPosition::new(x, y),
        })?;
    }
    RENDER_TIME.set(RENDER_TIME.get() + Duration::from_millis(16));
    slint::platform::update_timers_and_animations();
    window.try_dispatch_event(WindowEvent::PointerReleased {
        position: LogicalPosition::new(x, end_y),
        button: PointerEventButton::Left,
    })?;
    // Let flick deceleration settle.
    RENDER_TIME.set(RENDER_TIME.get() + Duration::from_secs(2));
    slint::platform::update_timers_and_animations();
    Ok(())
}

fn type_text(window: &MinimalSoftwareWindow, text: &str) -> Result<(), slint::PlatformError> {
    for ch in text.chars() {
        let key: slint::SharedString = ch.to_string().into();
        window.try_dispatch_event(WindowEvent::KeyPressed { text: key.clone() })?;
        window.try_dispatch_event(WindowEvent::KeyReleased { text: key })?;
    }
    slint::platform::update_timers_and_animations();
    Ok(())
}

fn maybe_save_ppm(
    name: &str,
    buffer: &SharedPixelBuffer<Rgb8Pixel>,
) -> Result<(), Box<dyn std::error::Error>> {
    let Ok(dir) = std::env::var("MYKEEPASS_MOBILE_SHOTS_DIR") else {
        return Ok(());
    };
    let path = Path::new(&dir).join(format!("{name}.ppm"));
    let mut bytes = format!("P6\n{} {}\n255\n", buffer.width(), buffer.height()).into_bytes();
    bytes.extend_from_slice(buffer.as_bytes());
    std::fs::write(path, bytes)?;
    Ok(())
}

fn band_diff_pixels(
    a: &SharedPixelBuffer<Rgb8Pixel>,
    b: &SharedPixelBuffer<Rgb8Pixel>,
    y_start: u32,
    y_end: u32,
) -> usize {
    let width = a.width() as usize;
    let a_px = a.as_slice();
    let b_px = b.as_slice();
    let mut diffs = 0;
    for y in (y_start as usize)..(y_end as usize) {
        let row = y * width;
        for x in 0..width {
            if a_px[row + x] != b_px[row + x] {
                diffs += 1;
            }
        }
    }
    diffs
}

fn is_solid_background(buffer: &SharedPixelBuffer<Rgb8Pixel>, y_start: u32, y_end: u32) -> bool {
    let width = buffer.width() as usize;
    let px = buffer.as_slice();
    let bg = px[(buffer.height() as usize - 1) * width + width / 2];
    for y in (y_start as usize)..(y_end as usize) {
        let row = y * width;
        for x in 0..width {
            if px[row + x] != bg {
                return false;
            }
        }
    }
    true
}

#[test]
fn mobile_webdav_scroll_focus_and_keyboard_inset() -> Result<(), Box<dyn std::error::Error>> {
    slint::platform::set_platform(Box::new(IsolatedMobileDisplay))?;

    let ui = MobileAppWindow::new()?;
    let adapter = take_last_window()?;

    ui.set_theme("light".into());
    ui.set_top_inset(24.0);
    ui.set_bottom_inset(16.0);
    ui.set_screen("onboarding".into());
    ui.set_creating(false);
    ui.set_webdav(true);
    ui.set_status_text(slint::SharedString::default());

    let initial = advance_and_render(&adapter, Duration::from_millis(50));
    maybe_save_ppm("01-webdav-initial", &initial)?;

    // Click the first input (WebDAV server URL) and verify it accepts typing.
    // Find the first input y by probing where typing into webdav_url succeeds.
    let mut focused_url = false;
    for y in (150_u16..280).step_by(20) {
        click(&adapter, 200.0, f32::from(y))?;
        type_text(&adapter, "a")?;
        if ui.get_webdav_url().as_str() == "a" {
            focused_url = true;
            break;
        }
    }
    if !focused_url {
        return Err("Failed to focus WebDAV server URL input".into());
    }
    type_text(&adapter, "bc")?;
    if ui.get_webdav_url().as_str() != "abc" {
        return Err(format!("Unexpected webdav_url: {}", ui.get_webdav_url()).into());
    }

    // Tap non-interactive margin/header area; focus must NOT be stolen by root FocusScope.
    click(&adapter, 8.0, 200.0)?;
    type_text(&adapter, "d")?;
    if ui.get_webdav_url().as_str() != "abcd" {
        return Err(
            "Tapping non-interactive space stole focus from the active LineEdit (would dismiss IME)"
                .into(),
        );
    }

    // Simulate soft keyboard opening (300dp tall at bottom of 412x824 screen).
    ui.set_keyboard_height(300.0);
    let with_kb = advance_and_render(&adapter, Duration::from_millis(50));
    maybe_save_ppm("02-webdav-keyboard-open", &with_kb)?;

    // The bottom 300px reserved for the soft keyboard must be completely clear of UI.
    if !is_solid_background(&with_kb, HEIGHT - 295, HEIGHT) {
        return Err("UI content is still drawn inside the reserved soft-keyboard area".into());
    }

    // Touch-drag scroll inside the visible viewport above the keyboard while LineEdit has focus.
    drag_vertical(&adapter, 200.0, 440.0, 150.0)?;
    let scrolled_once = advance_and_render(&adapter, Duration::from_millis(50));
    if band_diff_pixels(&with_kb, &scrolled_once, 100, HEIGHT - 310) < 500 {
        return Err("Touch-drag did not scroll the WebDAV form".into());
    }

    // Active LineEdit must STILL retain focus after touch-drag scrolling (keyboard stays open).
    type_text(&adapter, "e")?;
    if ui.get_webdav_url().as_str() != "abcde" {
        return Err(
            "Touch-drag scrolling stole focus from the active LineEdit (would dismiss IME)".into(),
        );
    }

    // Scroll all the way to the bottom of the form while the keyboard is open.
    drag_vertical(&adapter, 200.0, 440.0, 150.0)?;
    drag_vertical(&adapter, 200.0, 440.0, 150.0)?;
    let at_bottom = advance_and_render(&adapter, Duration::from_millis(50));
    maybe_save_ppm("03-webdav-keyboard-scrolled-bottom", &at_bottom)?;

    // Now the Master password field must be visible above the keyboard and accept typing.
    // Find it by clicking from the bottom of the visible viewport upward (without polluting
    // the upper fields with probe characters).
    ui.set_webdav_url("https://cloud.example/dav/".into());
    ui.set_webdav_path("vault.kdbx".into());
    ui.set_webdav_user("alice".into());
    let mut focused_master = false;
    let mut probe_y = 494_u16;
    while probe_y >= 120 {
        click(&adapter, 160.0, f32::from(probe_y))?;
        type_text(&adapter, "x")?;
        if ui.get_password_input().as_str() == "x" {
            focused_master = true;
            break;
        }
        probe_y = probe_y.saturating_sub(24);
    }
    if !focused_master {
        return Err(
            "Master password input at bottom of WebDAV form was not reachable above the keyboard"
                .into(),
        );
    }
    type_text(&adapter, "yz")?;
    if ui.get_password_input().as_str() != "xyz" {
        return Err(format!("Unexpected password_input: {}", ui.get_password_input()).into());
    }
    let typed_bottom = advance_and_render(&adapter, Duration::from_millis(50));
    maybe_save_ppm("04-webdav-master-password-focused", &typed_bottom)?;

    // Also verify dark mode + entry-editor scrolling with keyboard open.
    ui.set_theme("dark".into());
    ui.set_screen("entry-editor".into());
    ui.set_editor_heading("Edit entry".into());
    ui.set_entry_group_name("Personal".into());
    ui.set_editor_title("GitHub".into());
    ui.set_editor_user("alice@example.com".into());
    ui.set_editor_url("https://github.com".into());
    ui.set_keyboard_height(300.0);
    let _ = advance_and_render(&adapter, Duration::from_millis(50));
    drag_vertical(&adapter, 200.0, 440.0, 150.0)?;
    let editor_scrolled = advance_and_render(&adapter, Duration::from_millis(50));
    maybe_save_ppm("05-entry-editor-dark-keyboard-scrolled", &editor_scrolled)?;

    if !is_solid_background(&editor_scrolled, HEIGHT - 295, HEIGHT) {
        return Err("Entry editor drew content inside the reserved soft-keyboard area".into());
    }

    Ok(())
}
