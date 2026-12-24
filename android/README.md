# Runyx Android validation host

This directory contains a minimal APK used to validate Runyx inside an Android
app sandbox (`untrusted_app` SELinux domain, per-app seccomp, app-private
storage). It is a **validation harness**, not a terminal emulator or a
user-facing app; the repository scope remains the runtime, CLI, rootfs manager,
C ABI, tests, and docs.

The activity runs a fixed sequence in a background thread and writes the
output to `files/report.txt`:

- `version`, `doctor` (including the ptrace self-test)
- `import` the bundled Alpine 3.25.1 minirootfs
- `run` `/bin/echo`, `/bin/sh -c 'id; cat /etc/alpine-release'`
- `apk --version`, `apk add --no-cache htop`, `htop --version`
- writes the app SELinux context and `Seccomp` fields from `/proc/self/status`

## Build

`build.sh` packages the static aarch64 CLI as `lib/arm64-v8a/librunyx.so`
(executable from the app's `nativeLibraryDir`) and the Alpine minirootfs as
`assets/alpine.tgz`. It does not use Gradle.

Required tools:

- `javac` / `keytool` (JDK), `d8.jar` from Android build-tools
  (`35+` works; this session used `build-tools/36.0.0/lib/d8.jar`)
- `aapt2`, `zipalign`, `apksigner`
- `android.jar` (this session used `platforms/android-34/android.jar`)
- a static aarch64 Linux `runyx` binary
  (`RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target aarch64-unknown-linux-gnu -p runyx-cli`)
- `assets/alpine-minirootfs-3.25.1-aarch64.tar.gz` (gitignored, fetched from
  the Alpine release catalog; the same asset used by `runyx install alpine`)

```sh
./android/build.sh
# built android/build/runyx-host.apk
adb install android/build/runyx-host.apk
adb shell am start -n org.runyx.host/.MainActivity
adb shell run-as org.runyx.host cat files/report.txt
```

`RUNYX_APK_OUT`, `RUNYX_APK_NAME`, `RUNYX_APK_KEYSTORE`, and `ANDROID_HOME`
override defaults. The debug keystore is kept at `android/debug.keystore`
(gitignored) so repeated `adb install -r` updates keep the same signing key.

## targetSdk note

`AndroidManifest.xml` targets SDK 28. On Android 10+ the platform applies the
W^X / app-data exec policy (`untrusted_app_34` and similar domains) that kills
statically linked glibc children with `SIGSYS` (observed exit 159) and denies
executing guest binaries from app-private storage. With `targetSdkVersion=28`
the app runs in `u:r:untrusted_app_27:s0`, which still exercises the app UID,
per-app seccomp filter, and private storage, while allowing `execve` of the
extracted guest binaries and the static CLI.

A host targeting SDK 29+ would need either a userspace ELF loader/exec-runner
shipped in `nativeLibraryDir` or guest binaries packaged there; that is not
implemented in this repository yet.

## Verified results (SM-A175F, Android 17)

- `selinux=u:r:untrusted_app_27:s0:c53,c256,c512,c768`, `Uid: 1053` (app),
  `Seccomp: 2`, `Seccomp_filters: 1`
- `version` → `runyx 0.1.0` (exit 0)
- `doctor` → all checks pass, including ptrace self-test (exit 0)
- `import alpine` → `83 files, 96 dirs, 340 links` (exit 0)
- `run echo` → `APP-ECHO-OK` (exit 0)
- `run id` → `uid=0(root) gid=0(root)`, `3.25.1` (exit 0)
- `apk --version` → `apk-tools 3.0.12-r0, compiled for aarch64.`
- `apk add --no-cache htop` → `OK: 9589 KiB in 20 packages` (exit 0)
- `htop --version` → `htop 3.5.3-3.5.3` (exit 0)
