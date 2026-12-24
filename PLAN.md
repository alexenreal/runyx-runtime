# Runyx Plan

Runyx is an independent, from-scratch rootless Linux userspace execution
runtime. This document is the working plan that drove the implementation and
the milestone list mirrored in GitHub issues.

## Goals

1. Run unmodified Linux root filesystems (Debian, Ubuntu, Alpine, Void) on
   Android and Linux without root.
2. Run their package managers (`apt`, `apk`, `dpkg`, `xbps`) with working
   network access.
3. Keep the engine self-contained: Rust standard library only, no external
   runtime crates, no wrapping PRoot/Termux PRoot.
4. Provide a CLI, a rootfs manager, a C ABI, tests, CI, and honest docs.
5. Out of scope for this repository: user-facing Android app, GUI, terminal
   emulator. `android/` holds only a minimal validation APK harness.

## Architecture pillars

- `runyx-sys`: hand-written FFI (ptrace, wait, signals, pty/termios, raw
  syscalls, ioctl-free helpers).
- `runyx-arch`: register access and syscall tables for aarch64 and x86_64.
- `runyx-elf`: ELF header / interpreter / shebang inspection.
- `runyx-path`: guest-to-host path translation, binds, symlink expansion.
- `runyx-trace`: ptrace engine, syscall entry/exit handlers, exec plans,
  identity simulation, host-runner compatibility.
- `runyx-rootfs`: tar extraction, SHA-256, manifest, validation, export,
  distro installers.
- `runyx-cli`: the `runyx` command.
- `runyx-ffi`: C ABI (`include/runyx.h`).

## Milestones

| # | Milestone | Completion criteria | State |
|---|-----------|---------------------|-------|
| 0 | Repository & docs | Repo, MIT license, README, plan, architecture, decisions, build/test/security/contributing docs, research notes | Done this session |
| 1 | Core tracer | Fork/exec tracing, syscall entry/exit, path translation, ELF loader trampoline, simulated root, `runyx run` executes real `/bin/echo` and `/bin/sh` on Debian | Done on dev host |
| 2 | Rootfs manager | Own tar extractor, SHA-256, manifest, import/export/validate, Alpine + Debian installers | Done; Debian install via OCI layers, Alpine via pinned release |
| 3 | Package managers | `apk add` completes cleanly; `apt-get update` completes; `apt-get install` workable | Done: `apk add htop` and `apt-get install hello` verified (host + device) |
| 4 | Android device validation | Cross-compile aarch64-linux-android, run on physical device, verify import + run + ptrace permissions | Done: adb-shell validation (SM-A175F, Android 17) incl. apk/apt/PTY; app sandbox validation via `org.runyx.host` APK targeting SDK 28 (`untrusted_app_27`, seccomp filter active); SDK 29+ target remains a documented gap; CI cross-compiles aarch64-linux-android |
| 5 | x86_64 host validation | `cargo test` and smoke run on x86_64 Linux | CI runs workspace tests on x86_64; CLI runtime smoke is non-blocking and not locally verified |
| 6 | C ABI consumers | `librunyx.a`/`.so` expose version, capabilities, validate, run; example C program compiles and runs | Done: ABI expanded with rootfs import/info/export, SHA-256, home dir; C smoke test in CI |
| 7 | CI | fmt, clippy, tests on Linux aarch64/x86_64, Android NDK cross job | Workflow written; Linux job expectations documented |
| 8 | Hardening | Path edge cases, more syscalls, error reporting, performance | Ongoing |

## Non-negotiables

- Never fake success or simulate test output. If a check did not run, it is
  reported as not run.
- Never commit credentials or rootfs tarballs (`assets/` is gitignored).
- Document host-specific constraints rather than hiding them.
