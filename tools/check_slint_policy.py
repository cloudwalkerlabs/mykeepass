#!/usr/bin/env python3
"""Enforce ADR 0010's sole generated-code exception, fail closed on drift."""
import pathlib
import tomllib
import hashlib
import html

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
    # cargo-about currently omits custom LicenseRef text. Both the source notice
    # and its explicit HTML appendix are required; accepting a license alone is
    # insufficient to bundle it.
    license_name = "LicenseRef-Slint-Royalty-free-2.0"
    checksum = "5167f5056e850419106ab6265efbdca7cba4d99c849d1445ca0bbf6a1e2315fe"
    notice = (root / f"docs/licenses/{license_name}.md").read_bytes()
    assert hashlib.sha256(notice).hexdigest() == checksum
    template = (root / "about.hbs").read_text()
    assert html.escape(notice.decode()) in template, "bundled Slint notice missing"
    licenses = tomllib.loads((root / "about.toml").read_text())
    assert not any("LicenseRef" in item or "GPL" in item for item in licenses["accepted"])
    allowed = {"slint", "i-slint-core", "i-slint-core-macros", "i-slint-common",
               "i-slint-backend-selector", "i-slint-backend-winit",
               "i-slint-renderer-software", "slint-macros", "i-slint-compiler"}
    actual = {name for name, settings in licenses.items()
              if isinstance(settings, dict) and license_name in settings.get("accepted", [])}
    assert actual == allowed, "custom license acceptance escaped the reviewed Slint package set"
    for name in allowed:
        assert licenses[name] == {
            "accepted": [license_name],
            "clarify": {"license": license_name, "files": [{
                "path": f"LICENSES/{license_name}.md", "checksum": checksum,
            }]},
        }


if __name__ == "__main__":
    check()
    print("Slint generated-code and workspace lint boundaries pass")
