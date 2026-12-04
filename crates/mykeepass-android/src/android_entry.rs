//! Audited Android entry point and borrowed Activity reference conversion.

use std::sync::Arc;

use jni::JavaVM;
use jni::objects::JObject;
use jni::refs::Global;
use mykeepass_app_model::ControllerConfig;
use mykeepass_slint_mobile_view::MobileAppWindow;
use slint::ComponentHandle;

use crate::android_services::AndroidServices;
use crate::shell::{mobile_app_paths, wire_mobile_window};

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
    if slint::android::init(app).is_err() {
        tracing::error!("Failed to initialize Slint Android backend");
        return;
    }

    let Ok(window) = MobileAppWindow::new() else {
        tracing::error!("Failed to construct MobileAppWindow");
        return;
    };

    let mut config = ControllerConfig::new(mobile_app_paths(&data_dir), services.secret_store());
    services.configure(&mut config);
    let Ok(_controller) = wire_mobile_window(&window, config, "Slint Android · Skia Renderer")
    else {
        tracing::error!("Failed to initialize AppController");
        return;
    };

    if window.run().is_err() {
        tracing::error!("Slint mobile event loop exited with error");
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
