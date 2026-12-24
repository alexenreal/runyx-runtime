# Technical Decisions

## D1. Zero external Rust dependencies

**Decision:** only `std`; hand-written FFI in `runyx-sys`; own SHA-256.

**Why:** the runtime must build offline, cross-compile without a crates.io
round-trip, and keep the audit surface small. The FFI needed is a few dozen
`extern "C"` declarations plus inline asm for `execve`, all stable on Rust
1.75+.

**Trade-off:** a few helpers (arg parsing, JSON emission) are homegrown and
minimal instead of general-purpose.

## D2. ptrace-based syscall interception (PRoot-style)

**Decision:** trace with `ptrace`, rewrite syscall arguments at entry and
results at exit.

**Why:** it needs no root, no namespaces, no kernel modules, and works inside
Android app sandboxes where `unshare(CLONE_NEWUSER)` is blocked or SELinux
constrained. It runs unmodified rootfses.

**Trade-off:** not a security boundary (TOCTOU between translation and kernel
use); slower than native; symlink races are inherent.

## D3. Entry/exit classification with `PTRACE_GET_SYSCALL_INFO`

**Decision:** use `PTRACE_GET_SYSCALL_INFO` (op=1 entry, op=2 exit) with a
per-TID `in_syscall` fallback.

**Why:** on multi-threaded guests, signals and exec events can confuse naive
`in_syscall` toggles. The kernel's op field is authoritative.

## D4. Raw `execve` syscall for the initial child exec

**Decision:** the forked child performs the first `execve` via inline-asm
`svc #0` (aarch64) / `syscall` (x86_64), then `syscall(SYS_execve)` for the
tracer-rewritten execs.

**Why:** host `LD_PRELOAD` libraries (e.g. terminal app path virtualizers) hook
libc `execve`. Using the raw syscall avoids the hook for the first exec. For
subsequent execs the tracee's translated path must go through the kernel
directly, which `syscall(SYS_execve)` also does.

## D5. Scratch memory below the tracee stack

**Decision:** rewritten path strings are written into slots below the current
stack pointer (`sp - 16384`, 4224-byte slots, allocator per syscall).

**Why:** no `mmap` needed, no code injection, works even before libc is
initialized. Slots are per-syscall because syscalls such as `renameat` and
`linkat` take two paths; separate slots prevent clobbering the first rewritten
string with the second. Slot 0 at `sp-16384`, slot 1 at `sp-16384+4224`, etc.
The exec blob sits at `sp-32768`.

## D6. Exit-stop result overrides instead of syscall skipping

**Decision:** emulate privileged calls by overriding `x0` at syscall exit.

**Why:** on the development kernel (6.12 Android, arm64), modifying `x8` via
`PTRACE_SETREGSET` at the entry stop does not change the syscall the kernel
executes, and advancing `PC` by 4 does not skip execution. Exit-stop return
value overrides were verified to be visible to the tracee. The kernel may have
performed a harmless no-op or failed with `EPERM`; the guest sees the emulated
success.

**Limitation:** operations with visible host side effects (`chmod`, `unlink`)
must not be faked; only identity, ownership, hostname/clock and missing-device
calls are faked, matching PRoot's behavior for `chown`/`mknod`/`chroot`.

## D7. Android seccomp SIGSYS suppression

**Decision:** install a `SIGSYS` handler in the tracee (via a small helper path)
and suppress the signal in the tracer's wait loop; the syscall is still
intercepted and emulated at exit.

**Why:** Android app seccomp filters trap privileged syscalls (`setgroups`,
`setresgid`, `set_robust_list`, etc.) with `SIGSYS`. Without suppression the
guest dies. With suppression, the tracee continues and the exit stop still
occurs, so simulated results are delivered consistently.

## D8. Host-runner compatibility for Android app-data exec denial

**Decision:** if `CORTEX_EXEC_RUNNER` is set in the environment (and
`RUNYX_NO_HOST_RUNNER` is not), the engine emits an `ExecPlan` that invokes the
runner binary with `[guest_loader, --argv0, argv0, guest_prog, args...]` and
sets `CORTEX_REAL_EXE=<guest_prog>`.

**Why:** on the development host (an Android app sandbox), the kernel returns
`EACCES` for `execve` of ELF files under app data (`/data/user/0/...`). The
terminal app's loader solves this by executing a system-accessible binary that
maps the target. Runyx still translates every path; the runner only loads the
already-translated ELF.

**Scope:** this is not the primary path and is disabled on standard Linux. On a
normal Android device where app-data exec is allowed, the direct loader
trampoline is used. CI/doc notes record this as host-specific.

## D9. Guest-space symlink resolution

**Decision:** resolve symlinks component-by-component in guest space, rebasing
absolute targets onto the guest root; create guest symlinks with relative
targets.

**Why:** a rootfs symlink `/bin/sh -> /bin/busybox` must point inside the
rootfs, not at the host's `/bin/busybox`. Creating relative targets keeps
host-side inspection/s tarball export safe and matches PRoot.

## D10. Hardlink fallback

**Decision:** when `linkat` fails with `EACCES`/`EPERM`, copy the source to an
exclusive destination with the same mode.

**Why:** `dpkg` and `apk` use hardlinks for backup/database commits; Android
SELinux on the dev host denies `linkat` under app data (`EACCES`).
`/proc/self/fd/N` sources (used by `apk` for atomic commit) are resolved through
the tracee's fd table and copied.

**Trade-off:** inode identity, ownership and timestamps (partially) are not
preserved in the fallback path; it only triggers when the kernel refuses the
link.

## D11. Debian/Ubuntu install via Docker registry layers

**Decision:** fetch anonymous Docker Hub token, resolve manifest list, pick the
`arm64` manifest, download layers to a temp dir, extract in order with the
in-house tar parser (including whiteouts).

**Why:** avoids scraping mirror directory listings and gives pinned content
digests. Layer order and whiteouts are respected.

## D12. Alpine install via release catalog + pinned SHA-256

**Decision:** fetch `latest-releases.yaml`, select the aarch64 minirootfs
entry, verify SHA-256 before extracting.

**Why:** small, official, checksummed artifact.

## D13. C ABI

**Decision:** `include/runyx.h` + `runyx-ffi` (`cdylib`, `staticlib`, `rlib`)
with panic-safe entry points and explicit error codes. Guest stdio is inherited
from the host process.

**Why:** host apps (terminals, launchers) embed the runtime as a library.

## D14. CLI argument parsing by hand

**Decision:** no `clap`/`serde`; the CLI parses fixed flags manually and
emits JSON with a tiny serializer.

**Why:** zero-dependency policy.

## D15. Test harness in the development sandbox

**Observation:** `cargo test` failed to spawn test binaries here
(`ENOENT` from the host's virtual-path exec layer), while running the same
test binaries directly succeeds. This is a host sandbox limitation, not a
Runyx bug. Test binaries were executed directly to collect results.

## D16. Not in scope

No user-facing Android app, GUI, terminal emulator, or X11/VNC integration in
this repository. The C ABI is the embedding seam for host apps. `android/`
contains only a minimal validation APK harness for app-sandbox testing.

## Open issues

- x86_64 syscall path compiles but was not exercised in this session.
- Multiple `/proc` quirks (e.g. `/proc/self/maps`, `/proc/self/exe` for the
  loader trampoline) are passed through the host `/proc`; most binaries work,
  but `/proc/self/exe` resolves to the host loader path rather than the guest
  program. Documented rather than hidden.

## D17. On-device (adb shell) validation via static glibc build

**Observation:** a statically linked aarch64 GNU/Linux build of `runyx-cli`
(`RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target
aarch64-unknown-linux-gnu -p runyx-cli`) runs in the adb shell domain of a
Samsung SM-A175F (Android 17, SDK 37, kernel 6.12.69-android16). On that
device the shell domain allows ptrace and exec from `/data/local/tmp`, and no
host-runner shim was needed. Alpine `apk` and Debian `apt` completed end to
end.

**Scope:** this validates the tracer and rootfs manager on real Android kernel
and SELinux shell context. App-domain behavior was validated separately with a
minimal APK; see D18.

**DNS fallback:** Android has no `/etc/resolv.conf` (DNS is served by netd), so
`seed_resolver` falls back to `1.1.1.1`/`8.8.8.8` when the host has no
resolver file.

**Symlink rename bug:** `renameat`/`renameat2` sources must not follow the
final symlink. `apk` stages symlinks as `.apk.<hash>` then renames them; the
old translation followed the symlink target and failed to commit terminfo
entries and shared-library symlinks. Path2 handling now uses
`follow=false` for rename/link sources and honors `AT_SYMLINK_FOLLOW` for
`linkat`.


## D18. Android app-sandbox validation APK and targetSdk choice

**Observation:** packaging the static aarch64 CLI as `lib/arm64-v8a/librunyx.so`
in a minimal APK (`android/`, built without Gradle) and running it in a
background thread works inside an Android app sandbox when the manifest targets
SDK 28:

- SELinux domain `u:r:untrusted_app_27:s0`, app UID 10053,
  `Seccomp: 2`, `Seccomp_filters: 1`.
- `doctor` ptrace self-test passes; Alpine import, `run` with simulated root,
  `apk add --no-cache htop` and `htop --version` all exit 0.

With `targetSdkVersion=34` the same app runs in `u:r:untrusted_app_34:s0` and
all static glibc children (CLI and a static C hello) exit 159 (`SIGSYS`), while
a `-nostdlib` raw-syscall probe still runs. That points to a libc-startup
syscall denied by the newer app seccomp policy, not to exec denial of the
native lib. `GLIBC_TUNABLES=glibc.pthread.rseq=0` did not change it and the
exact syscall is not yet identified.

**Decision:** the validation APK targets SDK 28 so the app-sandbox domain,
per-app seccomp filter, and app-private rootfs can be exercised end to end
today. Modern-target hosts need a userspace ELF loader/exec runner in
`nativeLibraryDir` (or a musl/bionic build) before targeting SDK 29+.
