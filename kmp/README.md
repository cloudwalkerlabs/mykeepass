# Kotlin Multiplatform Client and Compose UI (`kmp/`)

Compose migration phases M2 and M3 implement the typed Kotlin Multiplatform
client (`:client`) and shared Compose Multiplatform vertical slice
(`:compose-ui`, `:desktop-app`, `:android-app`, `ios-app/`) over
[`crates/mykeepass-bridge`](../crates/mykeepass-bridge/README.md) and
[`protocol/v1`](../protocol/README.md). Iced remains the default desktop
application until M4/M6 qualification gates pass.

## Modules

- `:client` — Typed v1 protocol DTOs, redaction, `MyKeePassClient`, bounded binary keyfile transfers, and JNI/`cinterop` transports.
- `:compose-ui` — Shared Compose Multiplatform screens (`LockedScreen`, `WorkspaceScreen`, responsive compact/medium/expanded layout, MyKeePass dark/light theme, keyboard shortcuts, accessibility) and `VaultAppController`, plus iOS `MainViewController()` / `MyKeePassComposeApp.xcframework`.
- `:desktop-app` — Desktop JVM launcher with native `FileDialog` scoped files (`DesktopScopedFile`) and `jpackage` DMG/DEB/MSI packaging.
- `:android-app` — Android Compose host using Storage Access Framework (`AndroidScopedFile`) and connected Compose instrumentation tests.
- `ios-app/` — Minimal SwiftUI Xcode project embedding `MyKeePassComposeApp.xcframework` and `libmykeepass_bridge.a`.

## Pinned toolchain and target matrix

Versions are pinned in [`gradle/libs.versions.toml`](gradle/libs.versions.toml)
and [`gradle/wrapper/gradle-wrapper.properties`](gradle/wrapper/gradle-wrapper.properties):

- Gradle `9.9.2` (JDK 21)
- Kotlin Multiplatform + `kotlinx-serialization` + Compose compiler `2.4.21`
- Compose Multiplatform `1.13.0-rc01`
- Android Gradle plugins `9.5.3` (`compileSdk = 37.1`, `minSdk = 26`, NDK `28.2.13676358`)
- `kotlinx-coroutines` `1.11.0`, `kotlinx-serialization-json` `1.13.0`

| Platform target | Rust target | Native artifact | Packaging & loader |
| --- | --- | --- | --- |
| Desktop macOS arm64 | `aarch64-apple-darwin` | `libmykeepass_bridge.dylib` | Packaged JAR `META-INF/native/macos-aarch64/` -> `NativeLoader` |
| Desktop macOS x64 | `x86_64-apple-darwin` | `libmykeepass_bridge.dylib` | Packaged JAR `META-INF/native/macos-x86_64/` -> `NativeLoader` |
| Desktop Linux x64 | `x86_64-unknown-linux-gnu` | `libmykeepass_bridge.so` | Packaged JAR `META-INF/native/linux-x86_64/` -> `NativeLoader` |
| Desktop Linux arm64 | `aarch64-unknown-linux-gnu` | `libmykeepass_bridge.so` | Packaged JAR `META-INF/native/linux-aarch64/` -> `NativeLoader` |
| Desktop Windows x64 | `x86_64-pc-windows-msvc` | `mykeepass_bridge.dll` | Packaged JAR `META-INF/native/windows-x86_64/` -> `NativeLoader` |
| Android arm64-v8a | `aarch64-linux-android` | `libmykeepass_bridge.so` | AAR `jniLibs/arm64-v8a/` -> `System.loadLibrary("mykeepass_bridge")` |
| iOS device arm64 | `aarch64-apple-ios` | `libmykeepass_bridge.a` | Static linked into `MyKeePassClient.xcframework` via `cinterop` |
| iOS Simulator arm64 | `aarch64-apple-ios-sim` | `libmykeepass_bridge.a` | Static linked into `MyKeePassClient.xcframework` via `cinterop` |

## Build and verification commands

```sh
# Desktop JVM client + Compose vertical-slice, race, lossless & 10k-entry UI tests
./kmp/gradlew -p kmp :client:jvmTest :compose-ui:jvmTest :desktop-app:test

# Package Desktop Compose DMG with release Rust bridge
./kmp/gradlew -p kmp :desktop-app:packageDmg -Pmykeepass.rustProfile=release

# Android library + Compose APK packaging (includes arm64-v8a Rust JNI library)
./kmp/gradlew -p kmp :client:stageAndroidArm64NativeLib :client:assembleAndroidMain :android-app:assembleDebug

# iOS Compose XCFramework build for Xcode (macOS only; links device + simulator staticlibs)
./kmp/gradlew -p kmp :compose-ui:assembleMyKeePassComposeAppDebugXCFramework

# iOS Simulator real-Rust cinterop tests (macOS with iOS Simulator runtime)
./kmp/gradlew -p kmp :client:iosSimulatorArm64Test
```

Pass `-Pmykeepass.rustProfile=release` to build and package release Rust binaries.
