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

## Verify the native adapters

Use a fresh, isolated Android emulator or test device with English as the
system language. Install both debug APKs on that device. The instrumentation
uses synthetic data in the application's private sandbox and in a document
it creates through the Android file picker.

```sh
gradle assembleDebug assembleDebugAndroidTest
adb -s "$test_device" install -r app/build/outputs/apk/debug/app-debug.apk
adb -s "$test_device" install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb -s "$test_device" shell am instrument -w \
  dev.fanchao.mykeepass.test/dev.fanchao.mykeepass.AdapterInstrumentation
```

For a hardware-backed key round trip, add `-e hardwareKeystore required` on
an isolated device with hardware-backed Android Keystore. For CryptoObject
cancellation, enroll a strong biometric on that device and also add
`-e biometrics required`. On a device with only software-backed Keystore the
ordinary run verifies that the app refuses the key and, when a strong
biometric is enrolled, checks cancellation of the system prompt.

Add `-e capture true` to write verification screenshots to the test app's
private cache. Retrieve them outside the repository with
`adb -s "$test_device" exec-out run-as dev.fanchao.mykeepass cat cache/<name>.png`.
The privacy capture shows the secure app surface redacted. The document picker
and biometric prompt are Android system surfaces.
