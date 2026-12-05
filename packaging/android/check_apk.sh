#!/usr/bin/env bash
# Verify the app APK includes both native targets, the launcher icon and the
# generated notices.
set -euo pipefail

apk=${1:?Pass the path to the app APK}
build_tools="${ANDROID_HOME:?Set ANDROID_HOME}/build-tools/36.0.0"

"$build_tools/zipalign" -c -P 16 4 "$apk"
"$build_tools/apksigner" verify --print-certs "$apk"

for abi in arm64-v8a x86_64; do
    unzip -t "$apk" "lib/$abi/libmykeepass_android.so"
done
# Release optimization can shorten resource file paths without changing IDs.
launcher_icon_id=$("$build_tools/aapt2" dump resources "$apk" |
    awk '$1 == "resource" && $3 == "mipmap/ic_launcher" { print $2 }')
if [[ -z "$launcher_icon_id" ]] ||
    ! "$build_tools/aapt2" dump xmltree "$apk" --file AndroidManifest.xml |
        awk -v icon="@$launcher_icon_id" '
            $1 == "E:" { in_application = ($2 == "application") }
            in_application && $1 == "A:" &&
                $2 ~ /^http:\/\/schemas\.android\.com\/apk\/res\/android:icon\(/ {
                split($2, attribute, "=")
                if (attribute[2] == icon) found = 1
            }
            END { exit !found }
        '; then
    echo "The APK does not declare the MyKeePass launcher icon." >&2
    exit 1
fi
# Consume the entire stream so unzip can verify its CRC with pipefail enabled.
if ! unzip -p "$apk" assets/THIRD_PARTY_LICENSES.html |
    awk '/id="LicenseRef-Slint-Royalty-free-2.0"/ { found = 1 } END { exit !found }'; then
    echo "The APK is missing the bundled Slint royalty-free notice." >&2
    exit 1
fi
