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

### Verified in 0.1.0

- `runyx doctor` all checks pass on aarch64 Android-kernel host.
- Debian bookworm: `/bin/echo`, `/bin/sh`, `id`, `apt-get update`,
  `apt-get install hello` (exit 0), `/usr/bin/hello` prints `Hello, world!`,
  `dpkg -l hello` shows `ii`.
- Alpine 3.25.1: `/bin/echo`, `/bin/sh`, `id`, `apk --version`,
  `apk add --no-cache htop` + `htop --version`, `apk add --no-cache tree` +
  `tree --version` (exit 0, `OK: 8500 KiB in 17 packages`).
- C ABI example compiled against `librunyx.a` and ran a guest command.
- 22 unit tests pass (`runyx-path` 12, `runyx-rootfs` 6, `runyx-elf` 4).

### Not verified

- Physical Android device (ptrace/seccomp/app-data exec/DNS on-device).
- x86_64 host.
- Android NDK cross-compilation (no NDK installed in session).
