# Runyx

An independently implemented rootless Linux userspace execution runtime for
Android and Linux. Runyx runs real Linux distributions (Debian, Ubuntu, Alpine,
Void) and their package managers inside a directory tree, without root, by
tracing guest syscalls with `ptrace` and translating filesystem paths and
identity syscalls in userspace.

It is a from-scratch Rust implementation. It does not wrap PRoot, Termux's
`proot-distro`, or any other runtime.

## Status

| Area | State |
|------|-------|
| Linux aarch64 host (x86_64 supported by code paths, not yet tested here) | Working: import, run, simulated root, apt, apk, networking, PTY |
| Android kernel via a host userland (this development session) | Working through a host ELF-loader compatibility path, see [Limitations](#limitations) |
| Physical Android device, adb shell (`u:r:shell:s0`) — SM-A175F, Android 17 | Working with a static aarch64 build: import, run, simulated root, PTY (`/dev/pts/1`), `apk add htop`, `apt-get update/install hello`. See [TESTING.md](TESTING.md) |
| Android app sandbox (`org.runyx.host` validation APK, `untrusted_app_27`, targetSdk 28) | Working: import, `run`, simulated root, `apk add htop`, ptrace self-test under app seccomp (mode 2, 1 filter). [android/](android/README.md) |
| Android NDK cross-compile CI job | Defined; cross-compiles `aarch64-linux-android` in CI (build check only) |

Honest summary: everything claimed as working below was executed on the
development machine, an aarch64 Linux userland running on an Android 6.12
kernel inside an app sandbox. Anything not listed as run was not verified.

## Quick start

```sh
cargo build --release
export RUNYX_HOME="$HOME/.local/share/runyx"
./target/release/runyx doctor
./target/release/runyx install alpine
./target/release/runyx run alpine -- /bin/sh -c 'id; cat /etc/alpine-release'
./target/release/runyx run alpine -- /sbin/apk add --no-cache tree
./target/release/runyx install debian
./target/release/runyx run debian -- /bin/sh -c 'cat /etc/os-release'
./target/release/runyx run debian -- /usr/bin/apt-get update
```

`import` also accepts a local rootfs tarball (`.tar`, `.tar.gz`, `.tgz`,
`.tar.xz`, `.tar.zst`).

## What works

- Own `ptrace` tracer: fork/clone/exec event tracking, per-thread syscall state,
  `PTRACE_GET_SYSCALL_INFO` entry/exit classification.
- Path translation with symlink resolution inside the rootfs, `..` clamping at
  the guest root, directory-fd relative paths, `renameat`/`renameat2`/`linkat`/
  `symlinkat`, bind mounts passed to the host kernel (longest prefix wins).
- Exec handling: ELF interpreter trampoline (`ld-linux` with `--argv0`, musl
  loader, static ELF, `#!` scripts resolved in userspace).
- Simulated root identity: `getuid`/`geteuid`/`getgid`/`getegid`/`getresuid`/
  `getresgid`/`getgroups` tracked across `set*id` calls, plus `chown`, `chroot`,
  `mknod`, clock/hostname syscalls reported as success without host side effects.
- Rootfs manager: own tar extractor (ustar, GNU long name/link, PAX, OCI
  whiteouts), SHA-256 verification, `.runyx-manifest.json`, validation,
  export, Debian/Ubuntu OCI registry install, Alpine release-catalog install.
- CLI: `version`, `doctor`, `info`, `capabilities`, `list`, `search`, `install`,
  `import`, `remove`, `login`, `run`, `rootfs inspect|validate`, `export`,
  `config`, `help`.
- C ABI: `include/runyx.h` backed by the `runyx-ffi` static/C library:
  version/abi, capabilities JSON, validate, run, strerror, `runyx_home_dir`,
  `runyx_rootfs_info`, `runyx_rootfs_import`, `runyx_rootfs_export`,
  `runyx_sha256`.
- PTY sessions: `runyx login` and `runyx run --pty` allocate a real PTY
  (`posix_openpt`/`ptsname_r`, raw mode, winsize forwarding, guest
  `setsid`/`TIOCSCTTY`/`dup2`).

## Verified in this session

- `runyx doctor` passes all checks (aarch64, Android kernel, ptrace self-test,
  tool availability).
- `runyx import` of real Alpine minirootfs 3.25.1 and Debian bookworm-slim
  arm64 root filesystem.
- Debian: `/bin/echo`, `/bin/sh`, `/bin/head`, `/usr/bin/env`, `id` (simulated
  uid 0), `apt-get update` (full package lists fetched over HTTP),
  `apt-get install -y --no-install-recommends hello` (exit 0),
  `/usr/bin/hello` prints `Hello, world!`, `dpkg -l hello` shows the package
  installed.
- Alpine: `/bin/echo` (busybox applet via symlink), `/bin/sh`, `/sbin/apk
  --version`, `apk add --no-cache htop` + `htop --version`,
  `apk add --no-cache tree` + `tree --version` (exit 0, `OK: 8500 KiB in 17
  packages`).
- C ABI: example compiled against `librunyx.a` imports an Alpine archive,
  reports info (`distro=alpine`, `release=3.25.1`, `arch=aarch64`), exports,
  validates, runs `/bin/echo` (exit 0), and checks `runyx_sha256("abc")`.
- Physical Android device (SM-A175F, Android 17) via adb shell with a static
  aarch64 binary: Alpine `apk add --no-cache htop` → `OK: 9589 KiB in 20
  packages`, `htop 3.5.3`; Debian `apt-get update` and `apt-get install
  hello` → exit 0, `Hello, world!`, `uid=0(root)`; `login alpine` attaches a
  real PTY (`tty` → `/dev/pts/1`).
- Android app-sandbox validation APK (`org.runyx.host`, targetSdk 28,
  `u:r:untrusted_app_27:s0`, `Seccomp: 2`, `Seccomp_filters: 1`): `doctor`
  ptrace self-test ok, Alpine import, `run` (`id` = uid 0), `apk add --no-cache
  htop` → `OK: 9589 KiB in 20 packages`, `htop --version` → `3.5.3-3.5.3`.
- 23 unit tests pass (path mapping 12, rootfs 7, ELF 4); CI runs fmt, clippy,
  workspace tests, C ABI smoke, and the Android cross-compile job.

See [TESTING.md](TESTING.md) for the exact commands and observed results,
including what still fails.

## Limitations

- **Not a security sandbox.** Path translation is compatible with PRoot-style
  tracing, not a containment boundary; TOCTOU races exist. See
  [SECURITY.md](SECURITY.md).
- **Android app-data exec restrictions.** On some Android sandboxes the kernel
  refuses to `execve` files under app data (`EACCES`). Runyx detects a host
  exec runner via `CORTEX_EXEC_RUNNER` and routes guest loaders/targets through
  it (paths are still translated by Runyx). On a standard Linux host, or an
  Android configuration where app-data exec is allowed, the direct loader
  trampoline is used. Set `RUNYX_NO_HOST_RUNNER=1` to force the direct path.
  The validation APK targets SDK 28 (`untrusted_app_27`) where exec from
  app-private storage works; targeting SDK 29+ hits a newer app-seccomp policy
  (observed `SIGSYS` from static glibc children) and would require a userspace
  ELF loader / exec runner in `nativeLibraryDir`.
- **Process creation inside `apt`/`dpkg`** depends on Android seccomp behaviour
  for privileged syscalls (`SIGSYS` traps are suppressed and emulated, but
  platform differences remain possible).
- **Hardlink fallback.** When the kernel rejects `linkat` (observed `EACCES`
  under this Android SELinux policy), Runyx falls back to an exclusive file
  copy. This preserves file data and mode but not inode identity, ownership, or
  timestamps.
- **x86_64** syscall/register paths are implemented and compile-time gated but
  were not exercised in this session.
- **No user-facing Android app, GUI, or terminal emulator** in this
  repository; the scope is the runtime, CLI, rootfs manager, tests, C ABI, and
  docs. `android/` contains only a minimal validation APK used to exercise the
  engine inside an app sandbox.

## Documentation

- [PLAN.md](PLAN.md) — full plan and milestones
- [ROADMAP.md](ROADMAP.md) — phases and exit criteria
- [ARCHITECTURE.md](ARCHITECTURE.md) — engine and crate layout
- [TECHNICAL_DECISIONS.md](TECHNICAL_DECISIONS.md) — design choices and trade-offs
- [BUILDING.md](BUILDING.md) — native and cross builds
- [TESTING.md](TESTING.md) — verified commands, results, coverage gaps
- [SECURITY.md](SECURITY.md) — threat model and reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) — workflow
- [CHANGELOG.md](CHANGELOG.md) — changes
- [docs/research/](docs/research/) — dated research notes

## License

MIT. See [LICENSE](LICENSE).
