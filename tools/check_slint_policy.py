#!/usr/bin/env python3
"""Enforce ADR 0010's sole generated-code exception, fail closed on drift."""
import pathlib
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
VIEW = ROOT / "crates/mykeepass-slint-view"
LIB = '''//! Slint-generated properties and callbacks only. No application logic here.
#![deny(unsafe_code)]

#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod generated {
    slint::include_modules!();
}
pub use generated::*;
'''
BUILD = '''#![forbid(unsafe_code)]

fn main() -> Result<(), Box<dyn std::error::Error>> {
    slint_build::compile_with_config(
        "ui/app.slint",
        slint_build::CompilerConfiguration::new().with_style("fluent".into()),
    )?;
    Ok(())
}
'''


def check(root=ROOT):
    workspace = tomllib.loads((root / "Cargo.toml").read_text())
    assert workspace["workspace"]["lints"]["rust"]["unsafe_code"] == "forbid"
    view = root / "crates/mykeepass-slint-view"
    assert not view.is_symlink()
    # Exact handwritten source allowlist: no domain code, ABI exports, lint
    # overrides, include indirection, extra modules or build targets can hide here.
    assert (view / "src/lib.rs").read_text() == LIB, "view lib.rs changed; review generated boundary"
    assert (view / "build.rs").read_text() == BUILD, "view build.rs changed; review generated boundary"
    assert set(p.relative_to(view).as_posix() for p in view.rglob("*.rs")) == {"src/lib.rs", "build.rs"}
    for path in view.rglob("*"):
        assert not path.is_symlink(), f"symlink in generated boundary: {path}"
    for manifest in (root / "crates").glob("*/Cargo.toml"):
        crate = tomllib.loads(manifest.read_text())
        if manifest.parent == view:
            assert crate["lints"]["rust"] == {"unsafe_code": "deny"}
            assert crate["lints"]["clippy"] == workspace["workspace"]["lints"]["clippy"]
            assert set(crate) == {"package", "dependencies", "build-dependencies", "lints"}
            assert set(crate["package"]) == {"name", "description", "version", "edition", "license", "repository", "publish"}
            assert crate["dependencies"] == {"slint": {"workspace": True}}
            assert crate["build-dependencies"] == {"slint-build": {"workspace": True}}
        else:
            assert crate.get("lints") == {"workspace": True}, f"{manifest} must inherit forbid"
    dependencies = workspace["workspace"]["dependencies"]
    slint = dependencies["slint"]
    assert slint == {
        "version": "=1.16.1", "default-features": False,
        "features": ["std", "compat-1-2", "backend-winit", "renderer-software", "accessibility"],
    }, "Slint upgrade/features require graph, license and generated-code review"
    assert dependencies["slint-build"] == "=1.16.1"


if __name__ == "__main__":
    check()
    print("Slint generated-code and workspace lint boundaries pass")
