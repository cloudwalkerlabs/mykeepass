//! Audited Android entry point (`android_main`) for Slint's `backend-android-activity-06`.
//!
//! ADR 0011: this module is the sole allowlisted `unsafe` OS-glue file in M0,
//! enforced by `tools/check_slint_policy.py`.

use std::path::PathBuf;

use mykeepass_slint_mobile_view::MobileAppWindow;
use slint::ComponentHandle;

use crate::shell::{mobile_app_paths, wire_mobile_window};

/// Android `NativeActivity` / `GameActivity` entry point invoked by `android-activity`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub fn android_main(app: slint::android::AndroidApp) {
    let data_dir = app
        .internal_data_path()
        .unwrap_or_else(|| PathBuf::from("/data/local/tmp/mykeepass"));

    if let Err(err) = slint::android::init(app) {
        tracing::error!("Failed to initialize Slint Android backend: {err}");
        return;
    }

    let Ok(window) = MobileAppWindow::new() else {
        tracing::error!("Failed to construct MobileAppWindow");
        return;
    };

    let paths = mobile_app_paths(&data_dir);
    let Ok(_controller) = wire_mobile_window(&window, &paths, "Slint Android · Skia Renderer")
    else {
        tracing::error!("Failed to initialize AppController");
        return;
    };

    if let Err(err) = window.run() {
        tracing::error!("Slint mobile event loop exited with error: {err}");
    }
}
