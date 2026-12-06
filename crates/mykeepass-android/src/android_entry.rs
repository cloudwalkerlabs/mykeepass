//! Audited Android entry point and borrowed Activity reference conversion.

use std::cell::{Cell, OnceCell};
use std::rc::Rc;
use std::sync::{Arc, Mutex, Weak};

use jni::errors::{Error, LogErrorAndDefault};
use jni::objects::JObject;
use jni::refs::Global;
use jni::sys::jint;
use jni::{EnvUnowned, JavaVM};
use mykeepass_app_model::{AppCommand, AppController};
use mykeepass_slint_mobile_view::MobileAppWindow;
use slint::android::android_activity::{MainEvent, PollEvent};
use slint::{ComponentHandle, Timer};

use crate::android_services::AndroidServices;
use crate::shell::{DOCUMENT_PICKER_GRACE, mobile_app_paths, wire_mobile_window};

#[derive(Clone, Copy, Default)]
struct WindowInsetsPx {
    top: i32,
    bottom: i32,
    left: i32,
    right: i32,
    ime_bottom: i32,
}

struct ActivityTarget {
    services: Weak<AndroidServices>,
    window: slint::Weak<MobileAppWindow>,
}

struct ActivityBridge {
    target: Option<ActivityTarget>,
    latest_insets: Option<WindowInsetsPx>,
}

static ACTIVITY_BRIDGE: Mutex<ActivityBridge> = Mutex::new(ActivityBridge {
    target: None,
    latest_insets: None,
});

fn px_to_logical(px: i32, scale_factor: f32) -> f32 {
    let clamped = u16::try_from(px.max(0)).unwrap_or(u16::MAX);
    let scale = if scale_factor > 0.0 {
        scale_factor
    } else {
        1.0
    };
    f32::from(clamped) / scale
}

fn apply_window_insets(window: &MobileAppWindow, insets: WindowInsetsPx) {
    let scale = window.window().scale_factor();
    window.set_top_inset(px_to_logical(insets.top, scale));
    window.set_bottom_inset(px_to_logical(insets.bottom, scale));
    window.set_left_inset(px_to_logical(insets.left, scale));
    window.set_right_inset(px_to_logical(insets.right, scale));
    window.set_keyboard_height(px_to_logical(insets.ime_bottom, scale));
}

/// Forward Back from the Activity thread to the Slint event loop.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_fanchao_mykeepass_MainActivity_dispatchBackToSlint<'local>(
    mut env: EnvUnowned<'local>,
    activity: JObject<'local>,
) {
    env.with_env(|env| -> Result<(), Error> {
        let Ok(bridge) = ACTIVITY_BRIDGE.lock() else {
            return Ok(());
        };
        if let Some(target) = bridge.target.as_ref()
            && let Some(services) = target.services.upgrade()
            && services.is_activity(env, &activity)?
        {
            let _ = target.window.upgrade_in_event_loop(|window| {
                window.invoke_back_requested();
            });
        }
        Ok(())
    })
    .resolve::<LogErrorAndDefault>();
}

/// Forward system-bar and IME window insets from the Activity thread to Slint.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_fanchao_mykeepass_MainActivity_dispatchInsetsToSlint<'local>(
    mut env: EnvUnowned<'local>,
    activity: JObject<'local>,
    top: jint,
    bottom: jint,
    left: jint,
    right: jint,
    ime_bottom: jint,
) {
    env.with_env(|env| -> Result<(), Error> {
        let insets = WindowInsetsPx {
            top,
            bottom,
            left,
            right,
            ime_bottom,
        };
        let Ok(mut bridge) = ACTIVITY_BRIDGE.lock() else {
            return Ok(());
        };
        let Some(target) = bridge.target.as_ref() else {
            bridge.latest_insets = Some(insets);
            return Ok(());
        };
        let window = if let Some(services) = target.services.upgrade()
            && services.is_activity(env, &activity)?
        {
            Some(target.window.clone())
        } else {
            None
        };
        if let Some(window) = window {
            bridge.latest_insets = Some(insets);
            let _ = window.upgrade_in_event_loop(move |window| {
                apply_window_insets(&window, insets);
            });
        }
        Ok(())
    })
    .resolve::<LogErrorAndDefault>();
}

/// Android `NativeActivity` entry point invoked by `android-activity`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "Rust" fn android_main(app: slint::android::AndroidApp) {
    let Some(data_dir) = app.internal_data_path() else {
        tracing::error!("Android private data directory unavailable");
        return;
    };
    let Ok(services) = activity_services(&app) else {
        tracing::error!("Failed to bind Android Activity services");
        return;
    };
    let lifecycle = Rc::new(OnceCell::<Lifecycle>::new());
    let events = lifecycle.clone();
    if slint::android::init_with_event_listener(app, move |event| {
        if let (Some(lifecycle), PollEvent::Main(event)) = (events.get(), event) {
            lifecycle.handle(event);
        }
    })
    .is_err()
    {
        tracing::error!("Failed to initialize Slint Android backend");
        return;
    }

    let Ok(window) = MobileAppWindow::new() else {
        tracing::error!("Failed to construct MobileAppWindow");
        return;
    };
    let config = services.controller_config(mobile_app_paths(&data_dir));
    let url_services = services.clone();
    let open_url = Arc::new(move |url: &str| url_services.open_url(url));
    let Ok(controller) = wire_mobile_window(&window, config, open_url) else {
        tracing::error!("Failed to initialize AppController");
        return;
    };
    let license_services = services.clone();
    window.on_open_licenses(move || {
        // The Activity posts the request to Android's UI thread.
        if license_services.open_licenses().is_err() {
            tracing::warn!("Failed to open third-party licenses");
        }
    });
    if let Ok(mut bridge) = ACTIVITY_BRIDGE.lock() {
        bridge.target = Some(ActivityTarget {
            services: Arc::downgrade(&services),
            window: window.as_weak(),
        });
        if let Some(insets) = bridge.latest_insets {
            apply_window_insets(&window, insets);
        }
    }
    let back_services = services.clone();
    window.on_system_back_availability_changed(move |enabled| {
        if back_services.set_handles_back(enabled).is_err() {
            tracing::warn!("Failed to update the Android Back callback");
        }
    });
    let _ = lifecycle.set(Lifecycle {
        services,
        controller: Arc::downgrade(&controller),
        window: window.as_weak(),
        cleanup_on_focus: Cell::new(false),
        picker_timeout: Timer::default(),
    });

    if window.run().is_err() {
        tracing::error!("Slint mobile event loop exited with error");
    }
}

struct Lifecycle {
    services: Arc<AndroidServices>,
    controller: std::sync::Weak<AppController>,
    window: slint::Weak<MobileAppWindow>,
    cleanup_on_focus: Cell<bool>,
    picker_timeout: Timer,
}

impl Lifecycle {
    fn handle(&self, event: &MainEvent<'_>) {
        let Some(controller) = self.controller.upgrade() else {
            return;
        };
        match event {
            MainEvent::Pause => {
                controller.set_sync_foreground(false);
                if let Some(window) = self.window.upgrade() {
                    window.set_password_input(slint::SharedString::default());
                    window.set_webdav_secret(slint::SharedString::default());
                    window.set_show_password(false);
                }
                // A system biometric prompt may pause the Activity without stopping it.
                if !self.services.authenticating() {
                    self.pause_or_stop(&controller);
                }
            }
            MainEvent::Stop => {
                controller.set_sync_foreground(false);
                self.pause_or_stop(&controller);
            }
            MainEvent::Resume { .. } => controller.set_sync_foreground(true),
            MainEvent::GainedFocus => {
                self.picker_timeout.stop();
                if self.cleanup_on_focus.replace(false) {
                    // Android can deny clipboard reads while the Activity lacks focus.
                    controller.submit(AppCommand::ClearClipboard);
                }
            }
            MainEvent::ConfigChanged { .. } => {
                if let Ok(bridge) = ACTIVITY_BRIDGE.lock()
                    && let (Some(insets), Some(window)) =
                        (bridge.latest_insets, self.window.upgrade())
                {
                    apply_window_insets(&window, insets);
                }
            }
            _ => {}
        }
    }

    fn pause_or_stop(&self, controller: &AppController) {
        let document_picker = self.services.picking_document()
            && self.window.upgrade().is_some_and(|window| {
                matches!(window.get_screen().as_str(), "files" | "storage-target")
                    && window.get_picker_busy()
            });
        if !document_picker {
            self.background(controller);
            return;
        }
        // The owned SAF activity can stop the main activity. Give it a bounded
        // window and arm the normal flush-and-lock barrier if focus stays away.
        if !self.picker_timeout.running() {
            self.cleanup_on_focus.set(true);
            controller.submit(AppCommand::ClearClipboard);
            let window = self.window.clone();
            let controller = self.controller.clone();
            self.picker_timeout.start(
                slint::TimerMode::SingleShot,
                DOCUMENT_PICKER_GRACE,
                move || {
                    if let Some(window) = window.upgrade() {
                        window.invoke_backgrounded();
                    } else if let Some(controller) = controller.upgrade() {
                        controller.submit(AppCommand::LockVault);
                    }
                },
            );
        }
    }

    fn background(&self, controller: &AppController) {
        self.cleanup_on_focus.set(true);
        if let Some(window) = self.window.upgrade() {
            // Clear the visible session synchronously, then flush and lock on workers.
            window.invoke_backgrounded();
        } else {
            controller.submit(AppCommand::LockVault);
        }
    }
}

#[allow(unsafe_code)]
fn activity_services(
    app: &slint::android::AndroidApp,
) -> jni::errors::Result<Arc<AndroidServices>> {
    let vm = JavaVM::singleton()?;
    let activity = vm.with_local_frame(8, |env| {
        let raw = app.activity_as_ptr().cast();
        // SAFETY: AndroidApp owns this global reference and remains borrowed until
        // we have made our own global reference. Only the latter is deleted here.
        let borrowed = unsafe { env.as_cast_raw::<Global<JObject>>(&raw) }?;
        env.new_global_ref(borrowed)
    })?;
    Ok(Arc::new(AndroidServices::new(vm, activity)))
}
