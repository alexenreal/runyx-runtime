# Changelog

## 0.1.0 — 2026-12-24

First working runtime milestone.

### Added

- Workspace with zero-dependency crates: `runyx-sys`, `runyx-arch`,
  `runyx-elf`, `runyx-path`, `runyx-trace`, `runyx-rootfs`, `runyx-cli`,
  `runyx-ffi`.
- ptrace engine: fork/clone/exec tracking, per-thread state,
  `PTRACE_GET_SYSCALL_INFO` entry/exit classification, raw `execve` initial
  spawn, ELF interpreter trampoline, shebang handling, static ELF support.
- Path translation: guest-space symlink resolution, `..` clamping, binds with
  longest-prefix precedence, directory-fd relative paths, `renameat`/`renameat2`/
  `linkat`/`symlinkat`, `getcwd` rewriting, relative symlink creation.
- Simulated root: `getuid/geteuid/getgid/getegid/getresuid/getresgid/getgroups`
  with tracked `set*id`/`setgroups`; emulated `chown*`, `chroot`, `mknod`,
  hostname and clock setters; Android seccomp `SIGSYS` suppression.
- Hardlink emulation fallback when `linkat` is denied by the host.
- Rootfs manager: own tar reader (ustar, GNU long names/links, PAX, OCI
  whiteouts), SHA-256, `.runyx-manifest.json`, validation, import/export,
  Debian/Ubuntu OCI registry installer, Alpine catalog installer with pinned
  SHA-256, resolver seeding.
- CLI with `version`, `doctor`, `info`, `capabilities`, `list`, `search`,
  `install`, `import`, `remove`, `login`, `run`, `rootfs inspect|validate`,
  `export`, `config`, `help`.
- C ABI: `include/runyx.h` and `runyx-ffi` (`librunyx.a`, `librunyx.so`):
  version, capabilities, validate, run with argv/env/binds/simulated root,
  strerror, panic-safe error codes.
- Documentation: `README`, `PLAN`, `ROADMAP`, `ARCHITECTURE`,
  `TECHNICAL_DECISIONS`, `BUILDING`, `TESTING`, `SECURITY`, `CONTRIBUTING`,
  research notes, CI workflow, MIT license.

### Added

- Real PTY sessions for `runyx login` and `runyx run --pty`: pty allocation
  via `posix_openpt`/`ptsname_r`, raw-mode + winsize forwarding through a
  forked `poll` relay, and guest `setsid`/`TIOCSCTTY`/`dup2`.
- Verified on host (piped and real tty via `script`) and on the SM-A175F
  adb shell (`tty` → `/dev/pts/1`, `uid=0(root)`).

### Added (ABI + app-sandbox validation)

- C ABI expansion in `include/runyx.h` / `runyx-ffi`: `runyx_home_dir`,
  `runyx_rootfs_info`, `runyx_rootfs_import`, `runyx_rootfs_export`,
  `runyx_sha256`, `RUNYX_ERR_IO`; capabilities JSON advertises `pty`,
  `rootfs_import`, `rootfs_export`, `rootfs_info`. CI C ABI smoke extended.
- Minimal Android validation host APK (`android/`): static aarch64 CLI packaged
  as `lib/arm64-v8a/librunyx.so`, Alpine 3.25.1 asset, runs a fixed test
  sequence in an app sandbox and writes `files/report.txt`.
- Verified in app sandbox on SM-A175F (Android 17): `org.runyx.host`,
  targetSdk 28 → `u:r:untrusted_app_27:s0`, `Seccomp: 2`,
  `Seccomp_filters: 1`; `doctor` ptrace ok, Alpine import, `run` with
  simulated root, `apk add --no-cache htop` (`OK: 9589 KiB in 20 packages`),
  `htop --version` (`3.5.3-3.5.3`), all exit 0.
- Known gap: targetSdk 34 (`untrusted_app_34`) static glibc children exit 159
  (`SIGSYS`) at startup under the newer app seccomp policy; raw-syscall static
  probe still works.

### Changed

- Rootfs metadata: `import` now detects distro/release from guest
  `/etc/os-release` and arch from the shell ELF header; `list` backfills
  existing manifests (`alpine 3.25.1 aarch64`, `debian bookworm aarch64`).
- CI workflow gained `workflow_dispatch`.

### Verified in 0.1.0

- `runyx doctor` all checks pass on aarch64 Android-kernel host.
- Debian bookworm: `/bin/echo`, `/bin/sh`, `id`, `apt-get update`,
  `apt-get install hello` (exit 0), `/usr/bin/hello` prints `Hello, world!`,
  `dpkg -l hello` shows `ii`.
- Alpine 3.25.1: `/bin/echo`, `/bin/sh`, `id`, `apk --version`,
  `apk add --no-cache htop` + `htop --version`, `apk add --no-cache tree` +
  `tree --version` (exit 0, `OK: 8500 KiB in 17 packages`).
- C ABI example compiled against `librunyx.a` and ran a guest command.
- 23 unit tests pass (`runyx-path` 12, `runyx-rootfs` 7, `runyx-elf` 4).

### Verified on a physical Android device (adb shell)

- Samsung SM-A175F, Android 17 (SDK 37), kernel 6.12.69-android16, shell
  domain `u:r:shell:s0`, using a static aarch64 GNU/Linux build of the CLI
  pushed to `/data/local/tmp`.
- Alpine: `apk add --no-cache htop` → `OK: 9589 KiB in 20 packages`,
  `htop 3.5.3`.
- Debian: `apt-get update` and `apt-get install hello` → exit 0,
  `Hello, world!`, `dpkg -l hello` shows `ii`.

### Fixed during device validation

- `seed_resolver` falls back to public DNS when the host has no
  `/etc/resolv.conf` (Android netd environments).
- `renameat`/`renameat2` translate sources without following the final
  symlink, and `linkat` honors `AT_SYMLINK_FOLLOW`; fixes `apk` failing to
  commit symlinks (`vt200`, `libncursesw.so.6`).

### Not verified

- Android app sandbox (`untrusted_app`/APK host, per-app seccomp, app-private
  storage exec policy).
- x86_64 host.
- Android NDK cross-compilation (no NDK installed in session).
