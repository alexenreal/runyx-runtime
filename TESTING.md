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
| `runyx-rootfs` | 6 passed |
| `runyx-elf` | 4 passed |
| `runyx-arch`, `runyx-cli`, `runyx-ffi`, `runyx-sys`, `runyx-trace` | 0 tests (compile and link clean) |

Total: 22 passed, 0 failed. `runyx-path` tests cover absolute/relative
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

Built `target/debug/librunyx.a` and compiled an example:

```sh
gcc -Iinclude -o ffitest ffitest.c target/debug/librunyx.a -lpthread -ldl -lm
./ffitest
```

Observed:

```
HELLO-FROM-C-ABI
version=0.1.0 abi=1
caps={"name":"runyx","version":"0.1.0","abi":1,"arch":"aarch64","simulated_root":true,"binds":true,"ptrace":true}
validate rc=0 err=
run rc=0 exit=0 err=
```

(`runyx_run` executed `/bin/echo HELLO-FROM-C-ABI` in the Debian rootfs and
captured exit code 0.)

## Not tested / known gaps

- **Physical Android device**: not tested. No NDK, no connected device
  (`adb devices` empty). Cross-compilation not run.
- **x86_64 host**: code paths present, not run.
- **Suspending/resuming guests, PTY login shell** (`runyx login`): code exists;
  interactive PTY sessions were not verified with a real terminal in this
  sandbox.
- **Networking beyond HTTP(S) via apt/apk**: DNS and TCP work in those flows;
  other network protocols were not tested.
- **`/proc/self/exe`** reports the host loader path when the loader trampoline
  or host runner is used.
- **`cargo fmt` / `cargo clippy`**: not installed in this session's toolchain, so
  local fmt/clippy runs were not performed. The CI workflow defines them.
- Cargo test launcher limitation described in BUILDING.md.
