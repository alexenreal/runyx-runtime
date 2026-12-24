# Physical Android device validation — 2026-12-24

Device obtained over wireless debugging via `adb connect`.

- Model: **Samsung SM-A175F** (`a17xx`), product `a17xx`.
- OS: **Android 17**, SDK 37 (`ro.build.version.release=17`).
- ABI: `arm64-v8a`.
- Kernel: `6.12.69-android16-6-abA175FXXS8DZL1-4k` (same kernel as the
  development host's Android kernel).
- Shell user: `uid=2000(shell)`, `context=u:r:shell:s0`.
- Free storage: ~67G on `/data`. No `/etc/resolv.conf`; DNS served by netd
  (observed via `dumpsys connectivity` `DnsAddresses`).

## Artifact used

x86_64/aarch64 host cannot install an Android NDK in this environment, so the
CLI was built **statically for aarch64 Linux glibc** and pushed to
`/data/local/tmp`:

```sh
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release \
    --target aarch64-unknown-linux-gnu -p runyx-cli
adb push target/aarch64-unknown-linux-gnu/release/runyx /data/local/tmp/runyx
```

This is a GNU/Linux static binary running in the adb shell (`u:r:shell:s0`),
**not** an APK and not inside an Android app sandbox. Results below are real
on-device execution in the shell domain. App-domain validation was added later
the same day with a minimal validation APK; see "Android app sandbox" below.

## Results

- `runyx version` → `runyx 0.1.0`.
- `runyx doctor`:
  - architecture aarch64 ok, platform Android kernel ok
  - ptrace self-test ok (`TRACEME + SETOPTIONS + SYSCALL stops`)
  - gzip/tar found; curl/xz missing (tools not present on device shell)
  - kernel line empty (`uname -r` detection returned blank)
- `runyx import /data/local/tmp/alpine.tgz alpine`:
  `83 files, 96 dirs, 340 links, skipped 0 (seeded /etc/resolv.conf)`
  (seed fallback writes `nameserver 1.1.1.1` / `8.8.8.8` when host has no
  `/etc/resolv.conf`).
- Alpine guest:
  - `/bin/echo DEVICE-WORKS` → `DEVICE-WORKS`
  - `/bin/sh -c 'id; cat /etc/alpine-release'` → `uid=0(root) gid=0(root)`,
    `3.25.1`
  - `/sbin/apk --version` → `apk-tools 3.0.12-r0, compiled for aarch64.`
  - `apk add --no-cache htop`:
    `OK: 9589 KiB in 20 packages`, exit 0; `htop --version` →
    `htop 3.5.3-3.5.3`; symlinks `libncursesw.so.6 -> libncursesw.so.6.6`
    and `etc/terminfo/v/vt200 -> vt220` created correctly.
- Debian guest (imported from pushed OCI layer `deb.tgz`):
  - `/bin/sh -c 'id; cat /etc/os-release'` → `uid=0(root) gid=0(root) groups=0(root)`,
    `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"`
  - `apt-get update` → fetched 9324 kB over HTTPS/HTTP, exit 0.
  - `apt-get install -y --no-install-recommends hello` → exit 0,
    `Setting up hello (2.10-3)`.
  - `/usr/bin/hello` → `Hello, world!`
  - `dpkg -l hello` → `ii  hello  2.10-3  arm64  example package based on GNU hello`.

## Issues found and fixed on device

1. **DNS**: imported rootfs had no `/etc/resolv.conf` because the host had none.
   `seed_resolver` now falls back to public resolvers (`1.1.1.1`, `8.8.8.8`)
   when `/etc/resolv.conf` is missing/empty.
2. **`renameat` of symlinks**: `apk` stages symlinks in `.apk.<hash>` and
   renames them into place. The tracer translated `renameat`/`renameat2`
   sources with symlink following enabled (inherited from earlier Path2
   handling), which resolved the staging symlink to its target and renamed or
   failed on the wrong path (`vt200`, `libncursesw.so.6`). Source translation
   now uses `follow=false` for rename/link (and honors `AT_SYMLINK_FOLLOW` for
   `linkat`). This fixed `apk add htop` on device (exit 0).
3. **Android app-data exec** does not apply under `/data/local/tmp` (shell
   domain); the host-runner shim was not needed on the device shell.
4. **Host build artifacts**: static glibc build is 1.26 MB and executes on the
   device shell without an NDK.

## PTY validation

`runyx login alpine` (new PTY path in the static build) over adb shell with
piped input:

```
~ # id
uid=0(root) gid=0(root)
~ # echo DEVICE-PTY-OK
DEVICE-PTY-OK
~ # tty
/dev/pts/1
~ # exit
```

The guest sees a real controlling PTY (`/dev/pts/1`). This matches the host
result (`script -qec "runyx login alpine"`, `/dev/pts/1`/`RUNPTY-OK`).

## Android app sandbox (validation APK `org.runyx.host`)

The CLI was packaged into a minimal no-Gradle APK (`android/build.sh`): static
aarch64 `runyx` as `lib/arm64-v8a/librunyx.so` (extracted to `nativeLibraryDir`
with execute permission) plus `assets/alpine.tgz`. `MainActivity` runs a fixed
sequence and writes `files/report.txt`.

- App: uid 10053, `targetSdkVersion=28`, `minSdkVersion=24`.
- SELinux: `u:r:untrusted_app_27:s0:c53,c256,c512,c768`.
- `/proc/self/status`: `NoNewPrivs: 0`, `Seccomp: 2`, `Seccomp_filters: 1`
  (per-app seccomp filter active).
- Results:
  - `version` → `runyx 0.1.0` (exit 0)
  - `doctor` → all checks pass, ptrace self-test `TRACEME + SETOPTIONS +
    SYSCALL stops` (exit 0)
  - `import` → `alpine: 83 files, 96 dirs, 340 links, skipped 0`
  - `run alpine -- /bin/echo` → `APP-ECHO-OK`
  - `run alpine -- /bin/sh -c 'id; cat /etc/alpine-release'` →
    `uid=0(root) gid=0(root)`, `3.25.1`
  - `apk --version` → `apk-tools 3.0.12-r0, compiled for aarch64.`
  - `apk add --no-cache htop` → `OK: 9589 KiB in 20 packages` (exit 0)
  - `/usr/bin/htop --version` → `htop 3.5.3-3.5.3` (exit 0)

### targetSdk investigation note

With `targetSdkVersion=34` the app ran as `u:r:untrusted_app_34:s0` and every
static glibc child (`librunyx.so version`, a static C hello) was killed with
signal 31 (`waitFor` exit 159, `SIGSYS`), while a `-nostdlib` raw-syscall
static probe printed `PROBE-RAW-OK` and exited 0. So exec of the native lib is
allowed; a libc startup syscall is denied by the newer app seccomp filter.
`GLIBC_TUNABLES=glibc.pthread.rseq=0` did not change it, and the exact denied
syscall is not yet identified. With `targetSdkVersion=28` the same static CLI
runs end-to-end under the app seccomp filter (`untrusted_app_27`), which is the
configuration validated above. A modern-target host needs a userspace ELF
exec loader and/or musl/bionic build.

## Remaining for Milestone 4

- ~~Build an APK/embedding host and validate app-sandbox domain.~~ Done
  2026-12-24 (see above), with targetSdk 28 caveat.
- SDK 29+ (`untrusted_app_34`) app host: identify denied glibc-startup syscall
  or replace static glibc startup with a loader/musl path.
- ~~Interactive `login` PTY test over adb.~~ Done 2026-12-24 (see above).
- ~~Android NDK cross-compile in CI.~~ CI `cross-android` job builds
  `aarch64-linux-android` (build check only).
