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

## Phase 3 — Package managers (complete)

- `apk add --no-cache` succeeds end-to-end and installed binaries run.
- `apt-get update` succeeds with real network fetch.
- `apt-get install` completes; Debian `hello` installed and `dpkg -l` shows `ii`.
- Exit: `apk add` and `apt-get install` both return 0 without "inconsistent".

## Phase 4 — Android device (complete for validation criteria)

- Add `aarch64-linux-android` target build (NDK), static or minimal dynamic
  linking, CI job.
- Test on a physical Android device: ptrace permission, seccomp SIGSYS
  handling, app-data exec policy, DNS resolution.
- Decide whether the runtime targets app-private binaries only or a companion
  loader app.
- **2026-12-24 (adb shell):** SM-A175F (Android 17), static aarch64 build:
  import, `/bin/sh`, `id` = uid 0, `apk add htop`, `apt-get update/install
  hello`, interactive PTY `login` (`/dev/pts/1`).
- **2026-12-24 (app sandbox):** minimal validation APK `org.runyx.host`
  (`android/`, targetSdk 28 → `u:r:untrusted_app_27:s0`, `Seccomp: 2`, 1
  filter): doctor/ptrace ok, Alpine import, `run id` = uid 0, `apk add htop`,
  `htop --version`; CI cross-compiles `aarch64-linux-android` (build check).
- Remaining limitation: targetSdk 29+ (`untrusted_app_34`) kills static glibc
  children with `SIGSYS`; a modern-target host needs a userspace ELF loader.
- Exit: met for SDK 28 app host; SDK 34 app host documented as a known gap.

## Phase 5 — Secondary architectures (planned)

- Validate x86_64 host; add riscv64/armv7 tables if needed.
- Exit: CI green on x86_64 with smoke test.

## Phase 6 — Interfaces (complete)

- C ABI stable surface (`include/runyx.h`) incl. rootfs import/info/export,
  SHA-256, home dir, capabilities, run; C smoke test in CI.
- Exit: `cc example.c librunyx.a` imports/inspects/exports/validates/runs a rootfs.

## Phase 7 — Hardening (ongoing)

- Path translation fuzzing, syscall coverage, seccomp/SIGSYS emulation matrix,
  error diagnostics, performance profiling.
