# Roadmap

Phases are cumulative; each phase exits only when its criteria are verified on
the listed platforms.

## Phase 0 — Foundations (complete)

- Workspace layout, zero-dependency policy, license, docs.
- Exit: `cargo build` produces `runyx`, all docs present.

## Phase 1 — Engine core (complete on aarch64 dev host)

- ptrace tracer with thread/fork/clone/exec tracking.
- Path translation, binds, symlink rewriting, directory-fd bases.
- ELF loader trampoline and shebang handling.
- Simulated root identity and system-call overrides.
- Exit: Debian and Alpine `/bin/echo`, `/bin/sh`, `id` run correctly.

## Phase 2 — Rootfs lifecycle (complete)

- Own tar reader with PAX/GNU/whiteout handling and traversal hardening.
- Integrity manifest (`.runyx-manifest.json`) and SHA-256.
- Import/export/validate; Debian/Ubuntu registry install; Alpine catalog install.
- Exit: real Alpine 3.25.1 and Debian bookworm-slim rootfses imported and
  validated.

## Phase 3 — Package managers (in progress)

- `apk add --no-cache` succeeds end-to-end and installed binaries run.
- `apt-get update` succeeds with real network fetch.
- `apt-get install` completes; pending chown/tar interaction fix.
- Exit: `apk add` and `apt-get install` both return 0 without "inconsistent".

## Phase 4 — Android device (partially validated)

- Add `aarch64-linux-android` target build (NDK), static or minimal dynamic
  linking, CI job.
- Test on a physical Android device: ptrace permission, seccomp SIGSYS
  handling, app-data exec policy, DNS resolution.
- Decide whether the runtime targets app-private binaries only or a companion
  loader app.
- **2026-12-24:** adb-shell validation done on SM-A175F (Android 17) with
  static aarch64 build: import, `/bin/sh`, `id` = uid 0, `apk add htop`, `apt-get
  update/install hello`. App-sandbox domain and NDK build still open; interactive PTY (`login` / `run --pty`) validated on device (`/dev/pts/1`).
- Exit (remaining): app-context/APK-embedded run log; NDK cross-compile in CI.

## Phase 5 — Secondary architectures (planned)

- Validate x86_64 host; add riscv64/armv7 tables if needed.
- Exit: CI green on x86_64 with smoke test.

## Phase 6 — Interfaces (in progress)

- C ABI stable surface + C smoke test.
- Exit: `cc example.c librunyx.a` runs a command in a rootfs.

## Phase 7 — Hardening (ongoing)

- Path translation fuzzing, syscall coverage, seccomp/SIGSYS emulation matrix,
  error diagnostics, performance profiling.
