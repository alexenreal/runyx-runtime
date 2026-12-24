#!/usr/bin/env bash
# Build the minimal Runyx host APK without Gradle.
# Usage: android/build.sh [path-to-runyx-binary]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
SDK="${ANDROID_HOME:-/opt/android-sdk}"
BT="$SDK/build-tools/36.0.0"
AAPT2="${AAPT2:-/usr/bin/aapt2}"
ZIPALIGN="${ZIPALIGN:-/usr/bin/zipalign}"
APKSIGNER="${APKSIGNER:-/usr/lib/android-sdk/build-tools/debian/apksigner}"
D8_JAR="$BT/lib/d8.jar"
JAR="$SDK/platforms/android-34/android.jar"
BIN="${1:-$ROOT/target/aarch64-unknown-linux-gnu/release/runyx}"
ASSET="$ROOT/assets/alpine-minirootfs-3.25.1-aarch64.tar.gz"
OUT="${RUNYX_APK_OUT:-$HERE/build}"
NAME="${RUNYX_APK_NAME:-runyx-host}"

rm -rf "$OUT"
mkdir -p "$OUT/classes" "$OUT/dex" "$OUT/apk/assets" "$OUT/apk/lib/arm64-v8a"

javac -source 8 -target 8 -classpath "$JAR" -d "$OUT/classes" "$HERE"/java/org/runyx/host/*.java
java -Xmx2G -cp "$D8_JAR" com.android.tools.r8.D8 --min-api 24 --lib "$JAR" --output "$OUT/dex" $(find "$OUT/classes" -name '*.class')

"$AAPT2" link -I "$JAR" --manifest "$HERE/AndroidManifest.xml" \
    --min-sdk-version 24 --target-sdk-version 28 -o "$OUT/base.apk"

cp "$OUT/dex/classes.dex" "$OUT/apk/classes.dex"
cp "$BIN" "$OUT/apk/lib/arm64-v8a/librunyx.so"
cp "$ASSET" "$OUT/apk/assets/alpine.tgz"

# Pack contents into the linked APK (stored native lib so extractNativeLibs works).
python3 - "$OUT/base.apk" "$OUT/apk" "$OUT/unsigned.apk" <<'PY'
import os, sys, zipfile
base, src, dst = sys.argv[1:4]
with zipfile.ZipFile(base) as z:
    entries = {n: z.read(n) for n in z.namelist()}
for root, _, files in os.walk(src):
    for f in files:
        p = os.path.join(root, f)
        rel = os.path.relpath(p, src).replace(os.sep, "/")
        entries[rel] = open(p, "rb").read()
with zipfile.ZipFile(dst, "w") as z:
    for n, data in entries.items():
        ct = zipfile.ZIP_STORED if (n.startswith("lib/") or n == "resources.arsc") else zipfile.ZIP_DEFLATED
        z.writestr(zipfile.ZipInfo(n), data, compress_type=ct)
PY

"$ZIPALIGN" -f 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"

KS="${RUNYX_APK_KEYSTORE:-$HERE/debug.keystore}"
if [ ! -f "$KS" ]; then
    keytool -genkeypair -keystore "$KS" -storepass android -keypass android \
        -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
fi
"$APKSIGNER" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
    --v1-signing-enabled true --v2-signing-enabled true \
    --out "$OUT/$NAME.apk" "$OUT/aligned.apk"
"$APKSIGNER" verify --print-certs "$OUT/$NAME.apk" | head -2
echo "built $OUT/$NAME.apk"
