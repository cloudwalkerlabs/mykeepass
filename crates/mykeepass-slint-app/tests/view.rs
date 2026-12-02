//! Real Slint software rendering with no display, tray, keychain or clipboard.
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use mykeepass_slint_view::{AppWindow, VaultRow};
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use slint::{ComponentHandle, PhysicalSize, Rgb8Pixel, SharedPixelBuffer};

thread_local! {
    static RENDER_TIME: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

struct IsolatedDisplay(Rc<MinimalSoftwareWindow>);
impl Platform for IsolatedDisplay {
    fn duration_since_start(&self) -> Duration {
        RENDER_TIME.get()
    }

    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.0.clone())
    }
}

fn render(window: &MinimalSoftwareWindow, width: u32, height: u32) -> SharedPixelBuffer<Rgb8Pixel> {
    window.set_size(PhysicalSize::new(width, height));
    // Property-changed handlers (including Palette updates) are scheduled by
    // Slint. Pump them as the real event loop does before drawing the frame.
    slint::platform::update_timers_and_animations();
    let mut buffer = SharedPixelBuffer::new(width, height);
    window.request_redraw();
    window.draw_if_needed(|renderer| {
        renderer.render(buffer.make_mut_slice(), width as usize);
    });
    // Settle widget state transitions before retaining screenshot evidence.
    // Fake platform time avoids sleeps and OS scheduling-dependent captures.
    RENDER_TIME.set(RENDER_TIME.get() + Duration::from_secs(1));
    slint::platform::update_timers_and_animations();
    window.request_redraw();
    window.draw_if_needed(|renderer| {
        renderer.render(buffer.make_mut_slice(), width as usize);
    });
    buffer
}

fn capture(
    name: &str,
    pixels: &SharedPixelBuffer<Rgb8Pixel>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(directory) = std::env::var_os("MYKEEPASS_SCREENSHOT_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory)?;
        image::save_buffer(
            directory.join(format!("slint-{name}.png")),
            pixels.as_bytes(),
            pixels.width(),
            pixels.height(),
            image::ColorType::Rgb8,
        )?;
    }
    Ok(())
}

fn click(ui: &AppWindow, x: f32, y: f32) {
    let position = slint::LogicalPosition::new(x, y);
    for event in [
        slint::platform::WindowEvent::PointerPressed {
            position,
            button: slint::platform::PointerEventButton::Left,
        },
        slint::platform::WindowEvent::PointerReleased {
            position,
            button: slint::platform::PointerEventButton::Left,
        },
    ] {
        ui.window().dispatch_event(event);
    }
}

#[test]
fn software_layouts_and_about_attribution() -> Result<(), Box<dyn std::error::Error>> {
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(IsolatedDisplay(window.clone())))?;
    let ui = AppWindow::new()?;
    ui.show()?;

    let loading = render(&window, 1100, 740);
    capture("loading", &loading)?;
    ui.set_busy(false);
    let welcome = render(&window, 1100, 740);
    assert_ne!(loading.as_bytes(), welcome.as_bytes());
    capture("welcome", &welcome)?;

    // The top toolbar About button must open the actual AboutSlint widget.
    // Exercise pointer delivery, not just the exposed property setter.
    let position = slint::LogicalPosition::new(1034.0, 94.0);
    for event in [
        slint::platform::WindowEvent::PointerPressed {
            position,
            button: slint::platform::PointerEventButton::Left,
        },
        slint::platform::WindowEvent::PointerReleased {
            position,
            button: slint::platform::PointerEventButton::Left,
        },
    ] {
        ui.window().dispatch_event(event);
    }
    assert!(
        ui.get_about_visible(),
        "About button must be reachable by pointer"
    );
    let about = render(&window, 1100, 740);
    assert_ne!(welcome.as_bytes(), about.as_bytes());
    capture("about", &about)?;
    ui.set_about_visible(false);

    ui.set_dark(true);
    let dark = render(&window, 1100, 740);
    assert_ne!(welcome.as_bytes(), dark.as_bytes());
    capture("welcome-dark", &dark)?;
    capture("minimum-dark", &render(&window, 920, 620))?;

    ui.set_dark(false);
    let rows = vec![
        VaultRow {
            name: "Personal · disposable fixture".into(),
            provider: "Local file · offline copy".into(),
        },
        VaultRow {
            name: "Shared · disposable fixture".into(),
            provider: "WebDAV · offline copy".into(),
        },
    ];
    ui.set_vaults(Rc::new(slint::VecModel::from(rows)).into());
    capture("registry", &render(&window, 1100, 740))?;
    capture("minimum", &render(&window, 920, 620))?;
    ui.set_registry_pages(2);
    let pages = Rc::new(RefCell::new(Vec::new()));
    let observed = pages.clone();
    ui.on_change_page(move |page| observed.borrow_mut().push(page));
    capture("registry-pages", &render(&window, 1100, 740))?;
    for (x, expected) in [(75.0, Vec::new()), (1039.0, vec![1])] {
        click(&ui, x, 655.0);
        assert_eq!(*pages.borrow(), expected);
    }
    ui.set_registry_page(1);
    render(&window, 1100, 740);
    click(&ui, 1039.0, 655.0); // Next is disabled on the last page.
    assert_eq!(*pages.borrow(), [1]);
    click(&ui, 75.0, 655.0);
    assert_eq!(*pages.borrow(), [1, 0]);
    capture("registry-pages-minimum", &render(&window, 920, 620))?;
    ui.set_error("Invalid registry data. Repair the disposable fixture and retry.".into());
    let error = render(&window, 1100, 740);
    assert_ne!(welcome.as_bytes(), error.as_bytes());
    capture("startup-error", &error)?;
    ui.hide()?;
    Ok(())
}
