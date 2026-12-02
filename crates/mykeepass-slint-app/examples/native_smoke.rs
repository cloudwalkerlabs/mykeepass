//! Native winit/software startup smoke. Only explicit disposable data/output paths.
//! No clipboard, keychain, biometrics, tray, vaults or providers are invoked.
use std::path::PathBuf;
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use mykeepass_slint_app::{apply_startup, load_startup, native_window};
use slint::ComponentHandle;

type Capture = Result<(Vec<u8>, u32, u32), String>;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [data_flag, data, output_flag, output] = args.as_slice() else {
        return Err(
            "usage: native_smoke --data-dir <DISPOSABLE_DIRECTORY> --output <FRESH_PNG>".into(),
        );
    };
    if data_flag != "--data-dir"
        || output_flag != "--output"
        || data.is_empty()
        || output.is_empty()
    {
        return Err("explicit --data-dir and --output are required".into());
    }
    let root = PathBuf::from(data);
    let output = PathBuf::from(output);
    let ui = native_window()?;
    let weak = ui.as_weak();
    let (capture, receiver) = sync_channel::<Capture>(1);
    let worker = std::thread::Builder::new()
        .name("slint-native-smoke".into())
        .spawn(move || {
            let result = (|| -> Result<(), String> {
                let snapshot = load_startup(root)?;
                weak.upgrade_in_event_loop(move |ui| {
                    apply_startup(&ui, snapshot);
                    let weak = ui.as_weak();
                    // Allow native layout/paint delivery before requesting a renderer
                    // snapshot. This fixed delay is smoke setup, never a timing metric.
                    slint::Timer::single_shot(Duration::from_millis(500), move || {
                        let result = weak
                            .upgrade()
                            .ok_or_else(|| "Window closed before capture".to_owned())
                            .and_then(|ui| ui.window().take_snapshot().map_err(|e| e.to_string()))
                            .map(|pixels| {
                                (pixels.as_bytes().to_vec(), pixels.width(), pixels.height())
                            });
                        let _ = capture.try_send(result);
                    });
                })
                .map_err(|e| e.to_string())?;
                let (pixels, width, height) = receiver
                    .recv_timeout(Duration::from_secs(15))
                    .map_err(|e| e.to_string())??;
                if width == 0 || height == 0 || pixels.len() != width as usize * height as usize * 4
                {
                    return Err("Invalid native snapshot dimensions".into());
                }
                // X11 softbuffer leaves the alpha padding byte as 0; normalize
                // to opaque RGBA so Linux PNG viewers render the actual pixels.
                let mut pixels = pixels;
                for px in pixels.as_chunks_mut::<4>().0 {
                    px[3] = 255;
                }
                // Create-new prevents overwriting another run. PNG encoding and all
                // filesystem access stay on this worker, never a Slint callback.
                let file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&output)
                    .map_err(|e| e.to_string())?;
                let encoder = image::codecs::png::PngEncoder::new(file);
                image::ImageEncoder::write_image(
                    encoder,
                    &pixels,
                    width,
                    height,
                    image::ExtendedColorType::Rgba8,
                )
                .map_err(|e| e.to_string())?;
                println!(
                    "SLINT_NATIVE_SMOKE_OK renderer=winit/software width={width} height={height}"
                );
                Ok(())
            })();
            let quit = slint::quit_event_loop().map_err(|e| e.to_string());
            result.and(quit)
        })?;
    let result = ui.run();
    drop(ui);
    worker.join().map_err(|_| "Native smoke worker failed")??;
    result?;
    Ok(())
}
