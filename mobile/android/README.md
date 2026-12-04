# MyKeePass Android Shell

Thin Gradle + Kotlin `NativeActivity` shell hosting `libmykeepass_android.so` (Slint).

## Prerequisites

- Rust targets: `rustup target add aarch64-linux-android x86_64-linux-android`
- `cargo-ndk`: `cargo install cargo-ndk`
- Android SDK (`ANDROID_HOME`) + NDK (`28.2.13676358` or newer) + JDK 17+

## Build & Install Debug APK

From the repository root:

```sh
ANDROID_JAR="$ANDROID_HOME/platforms/android-36/android.jar" \
ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358" \
  cargo ndk -t arm64-v8a -t x86_64 \
    -o mobile/android/app/src/main/jniLibs \
    build -p mykeepass-android --locked

cd mobile/android
gradle assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```
