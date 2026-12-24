# Host observations — 2026-12-24

Development host used for this session:

- aarch64 Linux userland (Ubuntu 26.04 userland) on Android kernel
  `6.12.69-android16-6-abA175FXXS8DZL1-4k`.
- Terminal app sandbox with `LD_PRELOAD` path virtualization: the shell sees
  `/home/...`, the kernel sees `/data/data/org.cortex.terminal/files/cortex/home/...`
  (also reachable as `/data/user/0/org.cortex.terminal/files/cortex/home/...`).
- `Seccomp: 2`, 1 filter inherited from the Android app.
- `rustc 1.93.1`; gcc/clang available; no rustup/NDK; `adb devices` empty.

## Empirical findings (verified with small C harnesses in /tmp)

1. **raw execve of app-data ELFs is denied.** A raw `execve` syscall of an ELF
   under `/data/user/0/...` returns `EACCES` on this host (`ENOENT` to some
   launchers). libc `execve` goes through the host `LD_PRELOAD` hook, which
   kernel-execs `libcortex-exec.so` with `CORTEX_REAL_EXE=<target>`.
   Consequence: the child's initial exec uses an inline-asm `execve`; a
   host-runner compatibility `ExecPlan` is used when `CORTEX_EXEC_RUNNER` is
   present.
2. **No syscall skipping via registers.** On this kernel, changing `x8` with
   `PTRACE_SETREGSET` at the entry stop does not change the syscall that runs;
   advancing `PC` by 4 also does not skip execution. Overriding `x0` at the
   exit stop IS visible to the tracee (verified by guest readback: `getuid`,
   `setresgid` etc. return the override). Therefore privileged calls are
   emulated with exit-stop result overrides.
3. **Seccomp `SIGSYS` arrives before the syscall-entry stop** for some
   privileged syscalls (observed `si_syscall` 99 `set_robust_list`, 149
   `setresgid`, 159 `setgroups`). Suppressing `SIGSYS` in the tracer lets the
   entry/exit stops proceed normally and the exit override apply.
4. **Hardlink denial.** `linkat` under the app data dir returns `EACCES` for
   the `/data/data/...` path spelling the tracee sees (`/data/user/0/...`
   spelling from a host process succeeded in a raw test). Runyx uses an
   exclusive-file copy fallback when `linkat` returns `EACCES`/`EPERM`,
   resolving `/proc/self/fd/N` via `/proc/<pid>/fd/N`.
5. **Virtualized `/proc` links.** `readlink("/proc/<pid>/cwd")` returned the
   virtualized `/home/...` path rather than the kernel-visible path; opening
   the link and reading `/proc/self/fd/<fd>` yields the kernel path. `guest_cwd`
   and dirfd resolution now use that helper.
6. **Cargo test launcher.** `cargo test` could not spawn test binaries
   (`ENOENT` from the launcher) although direct execution of the same binaries
   works. Workaround: `cargo test --no-run`, run binaries directly.

These are host-specific observations, documented so they are not mistaken for
general runtime behavior.
