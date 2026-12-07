#!/usr/bin/env python3
"""Enforce ADR 0010 & ADR 0011 generated-code and OS-glue unsafe boundaries, fail closed on drift."""
import hashlib
import html
import pathlib
import re
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]

DESKTOP_VIEW_LIB = '''//! Slint-generated properties and callbacks only. No application logic here.
#![deny(unsafe_code)]

#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod generated {
    slint::include_modules!();
}
pub use generated::*;
'''
DESKTOP_VIEW_BUILD = '''#![forbid(unsafe_code)]

fn main() -> Result<(), Box<dyn std::error::Error>> {
    slint_build::compile_with_config(
        "ui/app.slint",
        slint_build::CompilerConfiguration::new().with_style("fluent".into()),
    )?;
    Ok(())
}
'''

MOBILE_VIEW_LIB = '''//! Slint-generated mobile properties and callbacks only. No application logic here.
#![deny(unsafe_code)]

#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod generated {
    slint::include_modules!();
}
pub use generated::*;
'''
MOBILE_VIEW_BUILD = '''#![forbid(unsafe_code)]

fn main() -> Result<(), Box<dyn std::error::Error>> {
    slint_build::compile_with_config(
        "ui/mobile_app.slint",
        slint_build::CompilerConfiguration::new().with_style("material".into()),
    )?;
    Ok(())
}
'''

# ADR 0011: narrow audited OS-glue files in mykeepass-android permitted to use `unsafe`.
ANDROID_UNSAFE_ALLOWLIST = {"src/android_entry.rs"}
UNSAFE_WORD_RE = re.compile(r"\bunsafe\b")


def _check_generated_view(view: pathlib.Path, expected_lib: str, expected_build: str):
    assert not view.is_symlink(), f"symlinked generated boundary: {view}"
    assert (view / "src/lib.rs").read_text() == expected_lib, f"{view.name} lib.rs changed; review generated boundary"
    assert (view / "build.rs").read_text() == expected_build, f"{view.name} build.rs changed; review generated boundary"
    assert set(p.relative_to(view).as_posix() for p in view.rglob("*.rs")) == {"src/lib.rs", "build.rs"}
    for path in view.rglob("*"):
        assert not path.is_symlink(), f"symlink in generated boundary: {path}"


def _check_android_glue(android_dir: pathlib.Path):
    assert not android_dir.is_symlink(), f"symlinked Android shell: {android_dir}"
    for path in android_dir.rglob("*"):
        assert not path.is_symlink(), f"symlink in Android shell: {path}"
    for rs_file in android_dir.rglob("*.rs"):
        rel = rs_file.relative_to(android_dir).as_posix()
        if rel in ANDROID_UNSAFE_ALLOWLIST:
            continue
        text = rs_file.read_text()
        # Allow `#[forbid(unsafe_code)]` / `#![forbid(unsafe_code)]`, forbid any other `unsafe` token.
        stripped = re.sub(r"#!?\[forbid\(unsafe_code\)\]", "", text)
        assert not UNSAFE_WORD_RE.search(stripped), (
            f"unreviewed unsafe token in {android_dir.name}/{rel}; only {sorted(ANDROID_UNSAFE_ALLOWLIST)} allow unsafe"
        )


def check(root=ROOT):
    workspace = tomllib.loads((root / "Cargo.toml").read_text())
    assert workspace["workspace"]["lints"]["rust"]["unsafe_code"] == "forbid"

    desktop_view = root / "crates/mykeepass-slint-view"
    mobile_view = root / "crates/mykeepass-slint-mobile-view"
    android_shell = root / "crates/mykeepass-android"
    desktop_app = root / "crates/mykeepass-app"

    _check_generated_view(desktop_view, DESKTOP_VIEW_LIB, DESKTOP_VIEW_BUILD)
    _check_generated_view(mobile_view, MOBILE_VIEW_LIB, MOBILE_VIEW_BUILD)
    _check_android_glue(android_shell)

    for manifest in (root / "crates").glob("*/Cargo.toml"):
        crate = tomllib.loads(manifest.read_text())
        if manifest.parent in (desktop_view, mobile_view):
            assert crate["lints"]["rust"] == {"unsafe_code": "deny"}
            assert crate["lints"]["clippy"] == workspace["workspace"]["lints"]["clippy"]
            assert set(crate) == {"package", "dependencies", "build-dependencies", "lints"}
            assert set(crate["package"]) == {"name", "description", "version", "edition", "license", "repository", "publish"}
            assert crate["dependencies"] == {"slint": {"workspace": True}}
            assert crate["build-dependencies"] == {"slint-build": {"workspace": True}}
        elif manifest.parent == android_shell:
            assert crate["lints"]["rust"] == {"unsafe_code": "deny"}
            assert crate["lints"]["clippy"] == workspace["workspace"]["lints"]["clippy"]
            android_slint = crate["target"]['cfg(target_os = "android")']["dependencies"]["slint"]
            assert android_slint == {
                "workspace": True,
                "features": ["backend-android-activity-06"],
            }, "Android Slint backend/renderer features require graph, license and renderer-spike review"
        else:
            assert crate.get("lints") == {"workspace": True}, f"{manifest} must inherit forbid"

        if manifest.parent == desktop_app:
            desktop_slint = crate["dependencies"]["slint"]
            assert desktop_slint == {
                "workspace": True,
                "features": ["backend-winit", "renderer-software", "accessibility"],
            }, "Desktop Slint backend/renderer features require graph, license and generated-code review"

    dependencies = workspace["workspace"]["dependencies"]
    slint = dependencies["slint"]
    assert slint == {
        "version": "=1.16.1",
        "default-features": False,
        "features": ["std", "compat-1-2"],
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
    allowed = {
        "slint",
        "i-slint-core",
        "i-slint-core-macros",
        "i-slint-common",
        "i-slint-backend-selector",
        "i-slint-backend-winit",
        "i-slint-backend-android-activity",
        "i-slint-renderer-software",
        "i-slint-renderer-skia",
        "slint-macros",
        "i-slint-compiler",
    }
    actual = {
        name
        for name, settings in licenses.items()
        if isinstance(settings, dict) and license_name in settings.get("accepted", [])
    }
    assert actual == allowed, "custom license acceptance escaped the reviewed Slint package set"
    for name in allowed:
        assert licenses[name] == {
            "accepted": [license_name],
            "clarify": {
                "license": license_name,
                "files": [
                    {
                        "path": f"LICENSES/{license_name}.md",
                        "checksum": checksum,
                    }
                ],
            },
        }


if __name__ == "__main__":
    check()
    print("Slint generated-code, Android OS-glue, and workspace lint boundaries pass")
