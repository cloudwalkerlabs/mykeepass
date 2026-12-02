# 0001. Build the desktop UI in Rust with iced and the tiny-skia renderer

- Status: Superseded as target UI by [ADR 0010](0010-slint-desktop-ui.md); Iced remains the working default until cutover
- Date: 2026-12-01

## Context

`mykeepass` is a security-critical, tray-resident cross-platform desktop
password manager (Linux, macOS, Windows) written in pure Rust with
`#![forbid(unsafe_code)]`.

WebView-based toolkits (such as Tauri) require passing decrypted secrets across
an IPC boundary into a JavaScript/DOM runtime where memory zeroization is not
enforceable and the WebView introduces a large attack surface. Meanwhile,
experience in `cloudwalkerlabs/ferryapp` showed that enabling `iced`'s `wgpu`
renderer leaves Vulkan/Mesa/LLVM loaded after closing the window (~270 MB
resident in the system tray vs ~35 MB with `tiny-skia`) and pulls in `lru`
(`RUSTSEC-2026-0253`).

## Decision

Build the desktop GUI (`mykeepass-app`) in pure Rust using `iced` with
`default-features = false` and the `tiny-skia` CPU renderer (no `wgpu`),
paired with `ksni`+`zbus` for the Linux tray and `tray-icon`+`mundy` on macOS
and Windows, following `cloudwalkerlabs/ferryapp`.

## Consequences

- Decrypted vault data stays entirely inside Rust memory (`secrecy` /
  `zeroize`) and never crosses into a JS heap or WebView.
- Tray-resident memory stays lightweight (~35 MB) across Linux, macOS, and
  Windows.
- CI enforces that `lru` / `wgpu` is not pulled into the workspace dependency
  tree, and Dependabot groups `iced*` updates separately while `iced` is
  pre-1.0.
- Headless UI E2E tests can run in CI using `iced_test` and `Xvfb`.
