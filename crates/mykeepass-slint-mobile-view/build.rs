#![forbid(unsafe_code)]

fn main() -> Result<(), Box<dyn std::error::Error>> {
    slint_build::compile_with_config(
        "ui/mobile_app.slint",
        slint_build::CompilerConfiguration::new().with_style("material".into()),
    )?;
    Ok(())
}
