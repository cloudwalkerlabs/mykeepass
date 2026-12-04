# Android parity and qualification

Use an isolated Android device or emulator, fresh application data, and synthetic
fixtures. Use an ephemeral loopback WebDAV server and an isolated ADB device for
offline tests. The Android app keeps `FLAG_SECURE` enabled. UI layout captures can
use the same Slint mobile view on an isolated host display with synthetic data.

## M4 storage and sync

| Scenario | Verification |
| --- | --- |
| Offline restart | The controller test opens a loopback WebDAV vault, stops the server, locks and unlocks from the private copy, then checks the offline sync status. Repeat on Android with pending edits. |
| Conflict reconciliation | Sync-engine tests check conditional replacement, conflict retry, and history preservation. Repeat on Android with both a scoped document and WebDAV. |
| Provider switching and permission repair | The fake-document controller test covers a missing selected file, create-only switching, preserving the original file, and refusing to recreate a missing registered target. Repeat with Android DocumentsUI and WebDAV credentials. |
| Foreground and lock | Controller tests check that a save stays private while background sync is paused, that sync resumes after foregrounding, and that lock invalidates a sync waiting on provider setup. The unlock cancellation test covers late delivery during lock. |
| Removal | The controller checks unsynced-removal refusal and preservation of the external target. Verify the Android confirmation including the discard warning. |

## Device qualification

Record the physical device, Android version, RAM, APK build, sample count, and
measurements here before closing M4.

| Gate | Check | State |
| --- | --- | --- |
| Screen privacy | Run the native adapter instrumentation for the secure window flag and capture redaction. Check the Recents preview after backgrounding an unlocked synthetic vault. | Device verification pending |
| Secret-free logcat | Exercise unlock, save, storage repair, clipboard, and lock with distinct synthetic password, token, and secret markers. Scan the isolated device logs for those markers without printing them. | Device verification pending |
| TalkBack | Navigate the chooser, unlock, entry actions, storage status, re-grant and removal using swipe and activate. Record focus and label failures. | Device verification pending |
| Font scaling | Exercise portrait layouts and long status strings at default and largest supported Android font settings. Confirm touch actions stay reachable with the IME visible. | Device verification pending |
| Search latency | Measure p95 from query dispatch to projection for a representative synthetic 10,000-entry vault. Target below 150 ms. Record the UI debounce separately. | Physical measurement pending |
| Production unlock | Unlock using the production 64 MiB Argon2id parameters on a 3–4 GB RAM Android device. Record peak RSS and confirm no OOM. | Physical measurement pending |
| Startup | Record process cold-start time to the first interactive vault chooser screen and the peak RSS during startup and unlock. | Physical measurement pending |
