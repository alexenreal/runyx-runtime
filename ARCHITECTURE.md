# Architecture

Runyx is a workspace of eight zero-dependency crates. The runtime works by
tracing a guest process with `ptrace`, stopping it at every syscall, and
rewriting path arguments, exec targets and identity results before the kernel
sees or returns them.

```
                 +--------------------+
  CLI / C ABI -> |     runyx-cli      |  runyx-ffi (include/runyx.h)
                 +---------+----------+
                           |
                  +--------+---------+
                  |   runyx-trace    |  Engine: fork, ptrace loop,
                  |                  |  syscall entry/exit handlers,
                  |                  |  exec plans, identity emulation
                  +---+----+----+----+
                      |    |    |
         +------------+    |    +-------------+
         v                 v                  v
   runyx-arch        runyx-path         runyx-elf
   regs + syscall    guest<->host       ELF header, PT_INTERP,
   tables (a64/x64)  translation,       shebang, machine
                     binds, symlinks
                      |
   runyx-sys ---------+   raw FFI: ptrace, wait, fork, signals,
   (std only)              raw_execve, errno constants, termios

   runyx-rootfs        tar extractor, SHA-256, manifest, validation,
                       import/export, distro installers, seed resolver
```

## Syscall flow

1. Child forks. It calls `PTRACE_TRACEME` (raw syscall), raises `SIGSTOP`, then
   `raw_execve`s the guest program. The initial exec uses an inline-asm
   `execve` syscall rather than libc so host `LD_PRELOAD` hooks cannot
   intercept it.
2. Parent sets `PTRACE_O_TRACESYSGOOD | TRACEEXEC | TRACECLONE | TRACEFORK |
   TRACEVFORK | EXITKILL`.
3. On each syscall stop, `regs` (from `PTRACE_GETREGSET`) and
   `PTRACE_GET_SYSCALL_INFO` classify entry vs exit. Entry stops record the
   syscall number and handler in a per-tid `Tracee`; exit stops look up the
   recorded entry handler.
4. Entry handlers translate path arguments (`read_cstring`, map, write the new
   bytes to a scratch slot below the tracee stack, replace the register),
   adjust syscall arguments, or build an exec plan.
5. Exit handlers override return values (identity, fake system syscalls),
   rewrite `getcwd` results, translate `getuid`/`getgid` from simulated
   credentials, and emulate `linkat` when the host denies hardlinks.

## Path translation (`runyx-path`)

- Guest paths are bytes, not `String`.
- Normalization resolves `.` and clamps `..` at the guest root.
- Symlinks are resolved in guest space: components are walked one by one, and
  when a symlink target is read, an absolute target like `/bin/busybox` is
  rebased onto the guest root. The final host path is therefore always under
  the rootfs or a bind and never leaks the host `/`.
- Binds are checked before the rootfs; the longest guest prefix wins. Bind
  targets are passed directly to the kernel (e.g. `/proc`, `/sys`, `/dev`).
- Symlinks created by the guest with absolute targets are stored with a
  relative target computed by `relative_guest`, so host-side tools that follow
  them stay inside the rootfs tree.

## Exec plans (`runyx-trace`)

`inspect()` classifies the guest executable:

| Kind | Plan |
|------|------|
| Dynamic ELF | exec the guest interpreter (`ld-linux-*`/`ld-musl-*`) with `--argv0 <argv0> <guest_prog> <args...>` |
| Static ELF | exec the program directly |
| `#!` script | resolve interpreter + optional arg, prepend to argv |
| Host-runner path | when `CORTEX_EXEC_RUNNER` is set (Android sandbox host), run the runner with `[guest_loader, --argv0, argv0, guest_prog, args...]` and `CORTEX_REAL_EXE=<guest_prog>` in env |

The ELF interpreter path is translated using the same guest path mapper so
`/lib64/ld-linux-aarch64.so.1` (a symlink) resolves inside the rootfs.

## Identity simulation

`getuid/geteuid/getgid/getegid/getresuid/getresgid/getgroups` return simulated
values (0/0 by default). `setuid/setgid/setresuid/setresgid/setreuid/setregid`
update the simulated values and return 0. `chown/fchown/fchownat/chroot/mknod`
return 0 without telling the kernel, except `chown*` paths which are still
translated so file existence is normal. `sethostname/setdomainname/adjtimex/
settimeofday/clock_settime` are reported as success without host effect.

On Android app sandboxes some of these syscalls are trapped by seccomp
(`SIGSYS`). Runyx suppresses the signal so tracing continues, and the exit-stop
override supplies the result.

## Rootfs manager (`runyx-rootfs`)

- Own tar reader: ustar, GNU long name/long link, PAX records (`path`, `linkpath`,
  `size`), OCI whiteouts (`.wh.<name>`, `.wh..wh..opq`), path traversal
  hardening (no absolute names, no `..`), type whitelist.
- Integrity: SHA-256 implemented in-crate with test vectors; manifest at
  `.runyx-manifest.json` records source, version, archive SHA-256, files,
  bytes, timestamps.
- Installers:
  - Debian/Ubuntu: OCI registry API (`registry-1.docker.io`), anonymous pull
    token, manifest list -> arm64 manifest -> layers extracted in order.
  - Alpine: release catalog (`dl-cdn.alpinelinux.org/alpine/latest-stable/releases/aarch64/latest-releases.yaml`),
    pinned filename + SHA-256.
- Compression: `gzip`/`xz`/`zstd` host tools via `z -dc` (only decompression is
  delegated; the tar parser is ours).
- `seed_resolver` writes a working `/etc/resolv.conf` copy if missing/empty and
  `/etc/hosts` entry for localhost.

## CLI (`runyx-cli`)

Commands: `version`, `doctor`, `info`, `capabilities`, `list`, `search`,
`install`, `import`, `remove`, `login`, `run`, `rootfs inspect|validate`,
`export`, `config`, `help`.

`RUNYX_HOME` (default `~/.local/share/runyx`) holds `rootfs/<name>/` and
`config.json`. The CLI parses options manually (std-only), resolves rootfs
names or paths, builds `Config` and calls `Engine::run`.

## Concurrency & process tree

- `clone`/`fork`/`vfork` events add child TIDs to the tracee map; threads share
  state through ptrace's per-TID stops.
- `PTRACE_O_EXITKILL` kills tracees if the tracer dies.
- Signals other than `SIGTRAP`/`SIGSTOP`/`SIGSYS` are delivered to the tracee
  as-is; `SIGSYS` is swallowed after logging so seccomp-trapped privileged
  syscalls do not kill the guest.

## Error handling

- `runyx-sys` returns raw `c_int` results/errno; `runyx-rootfs` returns
  `Result<_, String>`; `runyx-trace` returns `Result<RunResult, String>`.
- The C ABI catches panics and never unwinds across the boundary.

## Known constraints

- No `PTRACE_SYSCALL` syscall-number skipping on this kernel: changing x8 at
  entry does not alter the executed syscall, and `PC += 4` does not skip it.
  Privileged operations are therefore emulated by overriding the exit-stop
  return register, which works because x0 overrides are visible.
- Android SELinux on the development sandbox denies hardlinks (`linkat` ->
  `EACCES`); Runyx emulates them with an exclusive copy.
- Guest `execve` of app-data files is denied on this host; the host-runner
  path is a compatibility shim, not the primary execution path on standard
  Linux.
