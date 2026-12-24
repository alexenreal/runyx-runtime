# Testing

Everything below was executed on 2026-12-24 in the development environment:

- Host: aarch64 GNU/Linux userland (Ubuntu 26.04 packages) on Android kernel
  `6.12.69-android16`, inside an app sandbox with `LD_PRELOAD` path
  virtualization (`Seccomp: 2`, one inherited filter).
- Toolchain: `rustc 1.93.1`.
- Rootfs test data: imported real Alpine minirootfs `3.25.1` and Debian
  `bookworm-slim` arm64 (OCI layers). Archives were in `assets/`, gitignored.

## Unit tests

`cargo test --workspace --no-run`, then each test binary run directly (Cargo's
launcher cannot spawn executables in this sandbox; see BUILDING.md):

| Target | Result |
|--------|--------|
| `runyx-path` | 12 passed |
| `runyx-rootfs` | 7 passed |
| `runyx-elf` | 4 passed |
| `runyx-arch`, `runyx-cli`, `runyx-ffi`, `runyx-sys`, `runyx-trace` | 0 tests (compile and link clean) |

Total: 23 passed, 0 failed. `runyx-path` tests cover absolute/relative
mapping, bind precedence, `..` clamping, symlink resolution and loops,
`O_NOFOLLOW`, `host_to_guest`, and relative guest path computation.
`runyx-rootfs` tests cover SHA-256 vectors, tar extraction (regular files,
directories, symlinks, PAX/GNU names, traversal rejection), manifest round-trip
and `validate` on a minimal tree. `runyx-elf` tests cover ELF parsing and
shebang inspection.

## CLI smoke test

```sh
export RUNYX_HOME=/home/runyx-home
./target/debug/runyx doctor
```

Observed:

```
Runyx doctor
  [ ok ] architecture: aarch64
  [ ok ] kernel: 6.12.69-android16-...
  [ ok ] platform: Android kernel
  [ ok ] ptrace: can trace a child process (TRACEME + SETOPTIONS + SYSCALL stops)
  [ ok ] tool:curl: found
  [ ok ] tool:gzip: found
  [ ok ] tool:xz: found
  [ ok ] tool:tar: found
  [ ok ] rootfs:alpine: valid
  [ ok ] rootfs:debian: valid

All checks passed.
```

## Debian guest

```sh
runyx run debian -- /bin/echo HI-RUNYX
# -> HI-RUNYX (exit 0)

runyx run debian -- /bin/sh -c 'id; cat /etc/os-release; pwd; ls /'
# -> uid=0(root) gid=0(root) groups=0(root)
#    PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
#    /root
#    / listing of the guest rootfs
```

### apt

```sh
runyx run debian -- /usr/bin/apt-get update
# -> Get:1..6 lines, all indexes fetched, exit 0

runyx run debian -- /usr/bin/env DEBIAN_FRONTEND=noninteractive \
    /usr/bin/apt-get install -y --no-install-recommends hello
# -> Unpacking hello (2.10-3) ... Setting up hello (2.10-3) ... exit 0

runyx run debian -- /usr/bin/hello
# -> Hello, world!

runyx run debian -- /usr/bin/dpkg -l hello
# -> ii  hello  2.10-3  arm64  example package based on GNU hello
```

Milestones reached in this session while getting apt to work:
1. Identity simulation updated: `setresuid/setresgid/setgroups` update simulated
   credentials; `getresuid/getresgid` handlers write them back.
2. Per-syscall scratch slots: `renameat` previously rewrote both arguments
   into the same stack slot, so the source path got clobbered by the
   destination; each rewritten string now has its own slot.
3. `fchown` was pass-through; now mapped to the chown handler (translated,
   reported success) so `dpkg-deb`/tar no longer fails with "Cannot change
   ownership to uid 0".
4. `guest_cwd` reads `/proc/<pid>/cwd` through the kernel-visible path
   (`/proc/self/fd` of the open directory) because plain `read_link` on this
   host returns the virtualized `/home/...` path instead of the kernel
   `/data/data/...` path. This fixed `chdir`-relative paths inside `dpkg`
   (`./control` resolving against `/` instead of `/var/lib/dpkg/tmp.ci`).

### Hardlinks / Android SELinux

`linkat` under the app data directory returns `EACCES` from the host kernel
(`rawlink` C test with the same translated paths works for `/data/user/0/...`
but gets `EACCES` for the `/data/data/...` spelling used by the tracee —
SELinux path-label difference). Runyx falls back to an exclusive byte copy
when `linkat` returns `EACCES`/`EPERM`, resolving `/proc/self/fd/N` sources
through `/proc/<tracee_pid>/fd/N`. This made `apk`'s database commit and
`dpkg`'s backup files succeed.

## Alpine guest

```sh
runyx run alpine -- /bin/echo alpine-works
# -> alpine-works (exit 0)

runyx run alpine -- /bin/sh -c 'id; cat /etc/alpine-release'
# -> uid=0(root) gid=0(root) groups=0(root)
#    3.25.1

runyx run alpine -- /sbin/apk --version
# -> apk-tools 3.0.12-r0

runyx run alpine -- /sbin/apk add --no-cache htop
# -> ... Executing busybox-1.38.0-r9.trigger ... OK: 9589 KiB in 20 packages (exit 0)
runyx run alpine -- /usr/bin/htop --version
# -> htop 3.5.3-3.5.3

runyx run alpine -- /sbin/apk add --no-cache tree
# -> ... OK: 8500 KiB in 17 packages (exit 0)
runyx run alpine -- /usr/bin/tree --version
# -> tree v2.3.2 ...
```

## Rootfs manager

- `runyx install alpine` / `runyx install debian` (OCI layers) imported the
  real rootfses; `runyx rootfs validate` and `doctor` report them valid.
- `runyx export`, `import` (tgz), `remove`, `list`, `search`, `config`,
  `info`, `capabilities`, `version`, `help` were exercised earlier in the
  session against `RUNYX_HOME=/home/runyx-home`.

## C ABI

The C ABI now exposes rootfs lifecycle and utility helpers in addition to
`runyx_version`, `runyx_abi_version`, `runyx_capabilities_json`,
`runyx_validate_rootfs`, `runyx_run`, `runyx_strerror`:
`runyx_home_dir`, `runyx_rootfs_info`, `runyx_rootfs_import`,
`runyx_rootfs_export`, `runyx_sha256` (plus `RUNYX_ERR_IO = -6`).

Built `target/release/librunyx.a` and compiled an example that imports the
Alpine 3.25.1 archive, inspects it, exports it, validates it, and runs
`/bin/echo`:

```sh
cargo build --release -p runyx-ffi
cc -Iinclude -o /tmp/ffi_ext /tmp/ffi_ext.c target/release/librunyx.a -lpthread -ldl -lm
RUNYX_HOME=/tmp/ffitest/home /tmp/ffi_ext /tmp/ffitest assets/alpine-minirootfs-3.25.1-aarch64.tar.gz
```

Observed:

```
FFI-RUN-OK
runyx 0.1.0 abi 1
caps {"name":"runyx","version":"0.1.0","abi":1,"arch":"aarch64","simulated_root":true,"binds":true,"ptrace":true,"pty":true,"rootfs_import":true,"rootfs_export":true,"rootfs_info":true}
sha256(abc)=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
home=/tmp/ffitest/home
err=I/O error
import rc=0 err=
info rc=0 {"path":"/tmp/ffitest/ffi-rootfs","valid":true,"distro":"alpine","release":"3.25.1","arch":"aarch64",...}
export rc=0 err=
run rc=0 exit=0 err=
```

The CI smoke job exercises the same extra entry points against a synthetic
Alpine rootfs tarball.

## Not tested / known gaps

- **x86_64 host**: code paths present; CI compiles and runs unit tests on
  x86_64, but the CLI runtime smoke step in CI is `continue-on-error` and the
  runtime path has not been validated on x86_64 here.
- **Android app targeting SDK 29+**: validated host APK targets SDK 28
  (`untrusted_app_27`). Under `targetSdk=34` the app runs in
  `untrusted_app_34`; static glibc CLI children died with `SIGSYS` (exit 159)
  while a raw-syscall probe still ran, so a newer app-seccomp-denied libc
  startup syscall is involved and remains unresolved. A userspace ELF loader /
  exec runner in `nativeLibraryDir` would be needed for modern-target hosts.
- **Android app `login` PTY**: PTY was verified in the development host and
  in the adb shell, not inside the validation APK activity.
- **Networking beyond HTTP(S) via apt/apk**: DNS and TCP work in those flows;
  other network protocols were not tested.
- **`/proc/self/exe`** reports the host loader path when the loader trampoline
  or host runner is used.
- Cargo test launcher limitation described in BUILDING.md (test binaries must
  be run directly in the Cortex sandbox).


## Physical Android device (SM-A175F, Android 17)

Date: 2026-12-24. Device reached over wireless debugging (`adb connect`).
Model `SM-A175F`, Android 17 (SDK 37), `arm64-v8a`, kernel
`6.12.69-android16-6-abA175FXXS8DZL1-4k`, shell context `u:r:shell:s0`.

Artifact: static aarch64 GNU/Linux build:
`RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target aarch64-unknown-linux-gnu -p runyx-cli`,
pushed to `/data/local/tmp/runyx`, `RUNYX_HOME=/data/local/tmp/runyx-home`.
This is **not** an APK and not inside an app sandbox; see the scope note below.

Commands and observed results:

```sh
adb shell /data/local/tmp/runyx doctor
# architecture aarch64 ok, Android kernel ok, ptrace self-test ok,
# gzip/tar found, curl/xz missing, kernel line blank

adb shell 'RUNYX_HOME=/data/local/tmp/runyx-home /data/local/tmp/runyx import /data/local/tmp/alpine.tgz alpine'
# imported alpine: 83 files, 96 dirs, 340 links, skipped 0
# (seeded /etc/resolv.conf) -> nameserver 1.1.1.1 / 8.8.8.8

adb shell 'RUNYX_HOME=/data/local/tmp/runyx-home /data/local/tmp/runyx run alpine -- /bin/sh -c "id; cat /etc/alpine-release"'
# uid=0(root) gid=0(root)
# 3.25.1

adb shell 'RUNYX_HOME=/data/local/tmp/runyx-home /data/local/tmp/runyx run alpine -- /sbin/apk add --no-cache htop'
# OK: 9589 KiB in 20 packages       (exit 0)
adb shell 'RUNYX_HOME=/data/local/tmp/runyx-home /data/local/tmp/runyx run alpine -- /usr/bin/htop --version'
# htop 3.5.3-3.5.3
# symlinks verified on host side: libncursesw.so.6 -> libncursesw.so.6.6,
# etc/terminfo/v/vt200 -> vt220

adb shell 'RUNYX_HOME=/data/local/tmp/runyx-home /data/local/tmp/runyx import /data/local/tmp/deb.tgz debian'
# imported debian: 3264 files, 451 dirs, 505 links, skipped 0

adb shell 'RUNYX_HOME=/data/local/tmp/runyx-home /data/local/tmp/runyx run debian -- /usr/bin/apt-get update'
# fetched 9324 kB, Reading package lists... (exit 0)

adb shell 'RUNYX_HOME=/data/local/tmp/runyx-home /data/local/tmp/runyx run debian -- /usr/bin/env DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get install -y --no-install-recommends hello'
# Setting up hello (2.10-3) ...    (exit 0)
adb shell 'RUNYX_HOME=/data/local/tmp/runyx-home /data/local/tmp/runyx run debian -- /usr/bin/hello'
# Hello, world!
adb shell 'RUNYX_HOME=/data/local/tmp/runyx-home /data/local/tmp/runyx run debian -- /usr/bin/dpkg -l hello'
# ii  hello  2.10-3  arm64  example package based on GNU hello
```

Fixes made while validating on device:

- `seed_resolver` fallback when host `/etc/resolv.conf` is absent (Android).
- `renameat`/`renameat2`/`linkat` source translation no longer follows the
  final symlink (unless `AT_SYMLINK_FOLLOW` for `linkat`), fixing `apk`
  committing symlinks (`vt200`, `libncursesw.so.6`).

Scope note: this validates ptrace, path translation, simulated root, network
and package managers in the adb shell SELinux domain. The app-sandbox case is
covered separately below. `runyx doctor` reports missing `curl`/`xz` on the
device shell and a blank kernel line (`uname -r` detection gap).


## Android app sandbox (`org.runyx.host`, targetSdk 28)

A minimal validation APK lives in [`android/`](android/README.md). It packages
the static aarch64 CLI as `lib/arm64-v8a/librunyx.so` plus the Alpine 3.25.1
minirootfs asset, and runs a fixed test sequence on launch. Installed and
launched on the same SM-A175F via `adb install` / `am start`:

```
app uid=10053 nativeDir=/data/app/.../lib/arm64 runyx=true
selinux=u:r:untrusted_app_27:s0:c53,c256,c512,c768
Uid: 10053 10053 10053 10053 | NoNewPrivs: 0 | Seccomp: 2 | Seccomp_filters: 1

== version          -> runyx 0.1.0 [exit 0]
== doctor           -> ptrace self-test ok, all checks passed [exit 0]
== import           -> alpine: 83 files, 96 dirs, 340 links [exit 0]
== run echo         -> APP-ECHO-OK [exit 0]
== run id           -> uid=0(root) gid=0(root), 3.25.1 [exit 0]
== run json         -> shell-ok [exit 0]
== apk version      -> apk-tools 3.0.12-r0, compiled for aarch64. [exit 0]
== apk add htop     -> OK: 9589 KiB in 20 packages [exit 0]
== htop version     -> htop 3.5.3-3.5.3 [exit 0]
```

Retrieved with `adb shell run-as org.runyx.host cat files/report.txt`.

Known constraint: with `targetSdkVersion=34` the process ran in
`u:r:untrusted_app_34:s0` and every static glibc child exited with 159
(`SIGSYS`); a raw-syscall static probe still printed and exited 0. With
`targetSdkVersion=28` (`untrusted_app_27`) the same binaries run under the
app's seccomp filter (mode 2, 1 filter). See `android/README.md`.


## Interactive PTY (`login` / `run --pty`)

`runyx login` (and `runyx run --pty`) now runs the guest on a real PTY:
`posix_openpt`/`grantpt`/`unlockpt`/`ptsname_r`, raw mode on the caller's
terminal when stdin is a tty, a forked `poll` relay forwarding stdin/stdout and
`TIOCSWINSZ`, and `setsid` + `TIOCSCTTY` + `dup2` on the guest side.

Verified locally and on the SM-A175F device:

```sh
# local host, piped stdin (non-tty path)
printf 'id\necho PTY-OK\nexit\n' | runyx login alpine
# id
# echo PTY-OK
# exit
# ~ # id
# uid=0(root) gid=0(root)
# ~ # echo PTY-OK
# PTY-OK
# ~ # exit

# local host, real tty via util-linux script
printf 'id\nexit\n' | script -qec "runyx login alpine" /dev/null
# ~ # id / uid=0(root) gid=0(root)

# local host, --pty on run
printf 'id\nexit\n' | runyx run --pty alpine -- /bin/sh -c 'tty; echo RUNPTY-OK'
# /dev/pts/1
# RUNPTY-OK

# physical device (adb shell), piped stdin
adb shell 'printf "id\necho DEVICE-PTY-OK\ntty\nexit\n" | RUNYX_HOME=/data/local/tmp/runyx-home /data/local/tmp/runyx login alpine'
# ~ # id            -> uid=0(root) gid=0(root)
# ~ # echo DEVICE-PTY-OK -> DEVICE-PTY-OK
# ~ # tty           -> /dev/pts/1
```

Note: `runyx login` does not exec `/bin/login`; it launches an interactive
shell (`/bin/bash` or `/bin/sh` as login shell `-sh`) attached to the PTY.
