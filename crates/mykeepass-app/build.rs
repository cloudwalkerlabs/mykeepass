//! Resolves the build version string (`MYKEEPASS_APP_VERSION`) from
//! `MYKEEPASS_VERSION` (set in CI releases) or `git describe`, and embeds
//! Windows icon/version resources on Windows targets.

use std::{
    env,
    path::PathBuf,
    process::{Command, ExitCode},
};

fn main() -> ExitCode {
    println!("cargo:rerun-if-env-changed=MYKEEPASS_VERSION");
    let version = match env::var("MYKEEPASS_VERSION") {
        Ok(version) if !version.trim().is_empty() => tag(version.trim()),
        _ => describe().unwrap_or_else(|| "dev".to_owned()),
    };
    println!("cargo:rustc-env=MYKEEPASS_APP_VERSION={version}");
    #[cfg(windows)]
    if let Err(err) = windows_resources() {
        eprintln!("could not embed Windows resources: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(windows)]
fn windows_resources() -> Result<(), Box<dyn std::error::Error>> {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return Ok(());
    }
    let icon = "../../assets/windows/app_icon.ico";
    println!("cargo:rerun-if-changed={icon}");
    winresource::WindowsResource::new()
        .set_icon(icon)
        .set("FileDescription", "MyKeePass")
        .set("ProductName", "MyKeePass")
        .set("OriginalFilename", "MyKeePass.exe")
        .compile()?;
    Ok(())
}

fn tag(version: &str) -> String {
    if version.starts_with(|c: char| c.is_ascii_digit()) {
        format!("v{version}")
    } else {
        version.to_owned()
    }
}

fn describe() -> Option<String> {
    let described = git(&["describe", "--tags", "--always"])?;
    let git_dir = PathBuf::from(git(&["rev-parse", "--path-format=absolute", "--git-dir"])?);
    let common_dir = PathBuf::from(git(&[
        "rev-parse",
        "--path-format=absolute",
        "--git-common-dir",
    ])?);
    println!("cargo:rerun-if-changed={}", git_dir.join("HEAD").display());
    println!(
        "cargo:rerun-if-changed={}",
        common_dir.join("packed-refs").display()
    );
    if let Some(branch) = git(&["symbolic-ref", "-q", "HEAD"]) {
        println!(
            "cargo:rerun-if-changed={}",
            common_dir.join(branch).display()
        );
    }
    Some(described)
}

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    Some(text.trim().to_owned()).filter(|text| !text.is_empty())
}
