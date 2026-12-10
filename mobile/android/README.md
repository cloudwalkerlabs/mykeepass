# MyKeePass Android Shell

Thin Gradle + Kotlin `NativeActivity` shell hosting `libmykeepass_android.so` (Slint).

## Prerequisites

- Rust targets: `rustup target add aarch64-linux-android x86_64-linux-android`
- `cargo-ndk`: `cargo install cargo-ndk --version 4.1.2 --locked`
- Android SDK Platform 36 and Build Tools 36.0.0, NDK 28.2.13676358, Gradle 9.9.2 and JDK 21
- `cargo-about` 0.9 to generate the bundled notices

## Build & Install Debug APK

From the repository root:

```sh
ANDROID_JAR="$ANDROID_HOME/platforms/android-36/android.jar" \
ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358" \
  cargo ndk --platform 26 -t arm64-v8a -t x86_64 \
    -o mobile/android/app/src/main/jniLibs \
    build -p mykeepass-android --locked

mkdir -p mobile/android/build/generated/notices
cargo about generate --locked --fail about.hbs \
  -o mobile/android/build/generated/notices/THIRD_PARTY_LICENSES.html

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

## Use and verify the system passkey provider

1. On Android 14 or newer, open or create a vault in MyKeePass. In Android's
   **Passwords, passkeys & accounts** settings, select **MyKeePass** as a
   credential provider. Chrome may also require **Autofill using another
   service** in its Autofill services settings.
2. When an app or website asks to create a passkey, choose **MyKeePass**.
   Use **Save another way** if Android initially shows another destination.
   Select a registered vault and enter its password. If the vault also uses
   a key file, select it first. When signing in, unlock the vault and choose
   the matching account. Reopen the vault in MyKeePass to publish new passkeys
   to its configured storage.
3. To verify in Chrome on an isolated emulator, use a synthetic fixture and
   serve the test page on loopback. Forward the same port to the test device.

   ```sh
   python3 -m http.server 8767 --bind 127.0.0.1 --directory tests
   adb -s "$test_device" reverse tcp:8767 tcp:8767
   adb -s "$test_device" shell am start -a android.intent.action.VIEW \
     -d http://localhost:8767/passkey.html -p com.android.chrome
   ```

4. Create the test passkey. Verify that a wrong vault password leaves the
   request open for retry. Kill the background MyKeePass process with `adb -s
   "$test_device" shell am kill dev.fanchao.mykeepass` and use **Verify
   sign-in**. The page checks the credential ID, account, challenge, origin,
   relying party, user verification flag, and ES256 signature.

The provider supports stable Chrome and Firefox release identities for web
requests, and native apps that publish their signing identity for their domain.
The provider's vault and account screens use `FLAG_SECURE`. Capture Android's
system settings, credential picker, or the synthetic test page for verification.


## Verify vault onboarding and browsing

On the isolated emulator or test device, use the synthetic
[KeePassXC test fixtures](../../tests/fixtures/README.md).

1. Copy both fixture vaults and the `.keyx` keyfile into Downloads. Use
   **Open vault** → **Device / cloud file** to select the full fixture. Enter
   its fixture password and unlock. Search for GitHub, open the entry, and
   verify the attachment, passkey metadata, masked password, and copy expiry.
2. Lock, restart the app offline, and unlock the same vault from the chooser.
   Repeat with the password-plus-keyfile fixture. Select its keyfile before
   entering the password, since launching the system picker clears the input.
3. Serve the full fixture from a temporary WebDAV server bound to
   `127.0.0.1:0`. Use `adb reverse` on the isolated emulator to map that port,
   then import it from **Open vault** → **WebDAV**. Stop the server and verify
   offline unlock. To exercise recovery, close the app, remove only that
   synthetic vault's private `working.kdbx` via `run-as`, restart the server,
   and choose **Recover vault**.
4. On a physical device with strong biometrics and a hardware-backed Keystore,
   unlock the password-only fixture and enable **Quick unlock**. Lock the app,
   cancel a biometric unlock, and confirm password fallback. Repeat and
   authenticate to verify that the biometric seal opens the private copy.

Android keeps the app surface private in screenshots. To capture the layout,
render the shared mobile view with synthetic data on a private host display.


## Verify vault editing and tools

Use copies of the synthetic fixtures on the isolated emulator or test device.

1. Open the full fixture and edit the GitHub entry. Add a tag, a plain field,
   and a protected field. Confirm that Back offers to discard unsaved changes.
   Save the draft, inspect History, and restore the previous version.
2. Generate a password and a passphrase. Copy a generated value and apply one
   to a draft. Create a subgroup from the **Groups** screen, then move an entry
   into it. Delete and restore the entry or subgroup by selecting a destination
   in **Recycle Bin**. Empty the bin after confirming permanent deletion.
3. On the entry’s **Attachments** page, import a small synthetic file and export
   a copy through Android’s document picker. Compare the bytes and try cancelling
   a picker. Lock while a picker result is outstanding and confirm the result
   cannot change or export an entry after the session ends.
4. During vault creation, generate a keyfile, add the saved file, and verify
   that the resulting vault requires it on reopen. Open the legacy fixture,
   upgrade it to KDBX 4.1, then lock and reopen the private copy.
5. Publish fixture changes and open the published copy in KeePassXC. Verify
   browser settings, entry metadata, passkeys, history and the remaining
   attachments. The controller fixture test also checks unknown protected XML
   and the original deletion tombstones after an edit and publish.

Capture mobile layouts with synthetic data on a private host display.
`FLAG_SECURE` stays enabled in the Android APK.

## Verify storage settings and foreground sync

Use a synthetic vault on an isolated Android device and the
[mobile parity checklist](../../docs/MOBILE_PARITY.md).

1. Edit an entry, check **Saved on this device**, and wait for foreground sync.
   Open **Storage & Sync** and verify **Synced to storage** and the timestamp.
2. Disconnect WebDAV and sync again. Restart the app offline and reopen the
   private copy. Restore connectivity, edit the same entry in an external copy,
   and retry. Verify both versions are preserved in the active entry and History.
3. From **Change or repair storage**, correct the WebDAV credentials, reselect
   a scoped document to renew access, and switch to a new destination. Verify
   the binding changes only after sync and the old target is still present.
4. Lock with unsynced edits. From the vault's unlock page, choose **Remove from
   this device**, check the discard warning, then cancel or confirm using the
   synthetic vault. Confirm the external file remains after removal.

## Verify system Back

On an isolated Android device, swipe inward from the system Back edge or use
the three-button navigation Back button. From an entry, Back returns to the
entry list. From the list, it locks the vault and returns to the chooser.
From the chooser, Back uses Android's normal navigation. In an editor, verify
that Back dismisses the keyboard first and then shows the discard prompt for
an unsaved draft.

## Build a signed APK for GitHub Releases

Configure these repository Actions secrets before running **Build**:

| Secret | Value |
| --- | --- |
| `ANDROID_KEYSTORE_BASE64` | Base64 of the private Android release keystore file |
| `ANDROID_KEYSTORE_PASSWORD` | Keystore password |
| `ANDROID_KEY_ALIAS` | Alias of the release signing key |
| `ANDROID_KEY_PASSWORD` | Password for that key |

Keep the release signing key backed up and use the same key across releases so
Android accepts upgrades. Each APK uses the Build workflow run number as its
version code. A rerun keeps the same version code.

Run **Build** via `workflow_dispatch` to obtain the signed APK in the
`android` workflow artifact. On an isolated physical device, install it, reopen
the synthetic vault after an upgrade from a previous APK signed with the same
key, and open **Settings → About → Third-party licenses** with networking
disabled. On the first release, check a clean install and record the public
certificate fingerprint printed by `apksigner verify --print-certs` for later
upgrade checks.

When a GitHub Release is published, the workflow attaches the APK and includes
it in the GPG-signed `SHA256SUMS` alongside the desktop packages.
