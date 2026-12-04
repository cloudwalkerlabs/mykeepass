#!/usr/bin/env bash
# Verify the app APK includes both native targets and the generated notices.
set -euo pipefail

apk=${1:?Pass the path to the app APK}
build_tools="${ANDROID_HOME:?Set ANDROID_HOME}/build-tools/36.0.0"

"$build_tools/zipalign" -c -P 16 4 "$apk"
"$build_tools/apksigner" verify --print-certs "$apk"

for abi in arm64-v8a x86_64; do
    unzip -t "$apk" "lib/$abi/libmykeepass_android.so"
done
# Consume the entire stream so unzip can verify its CRC with pipefail enabled.
if ! unzip -p "$apk" assets/THIRD_PARTY_LICENSES.html |
    awk '/id="LicenseRef-Slint-Royalty-free-2.0"/ { found = 1 } END { exit !found }'; then
    echo "The APK is missing the bundled Slint royalty-free notice." >&2
    exit 1
fi
