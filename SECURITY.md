# Security

## Scope

Runyx is a rootless userspace execution runtime, not a security sandbox.
Its purpose is compatibility: run Linux distributions and their package
managers in a directory tree without root. Do not use it as a containment
boundary for untrusted code.

## Threat model

Runyx does **not** defend against:

- **Malicious guest processes.** Guest code runs as the host user with the
  same privileges. Syscall path translation is advisory: a process can race
  path components between Runyx's check and the kernel's lookup (TOCTOU),
  use `/proc`, `ptrace`, raw file descriptors, `open_by_handle_at`, or
  device nodes bound from `/dev` to reach host resources. Symlink races are
  inherent to ptrace-based path translation (PRoot has the same property).
- **Malicious rootfs contents.** The tar extractor rejects absolute paths,
  `..` traversal, and unsupported entry types, but extracted files are regular
  files on the host filesystem and can exploit host tools if opened by them.
- **Credential or secret leakage from the host.** Bound paths (`/proc`, `/sys`,
  `/dev`, `--bind`) are visible to the guest.

Runyx **does** aim to:

- Keep path translation inside the rootfs for well-behaved guests
  (component-wise guest-space symlink resolution, `..` clamping at guest root,
  relative symlink creation, binds longest-prefix).
- Verify downloaded rootfs archives (SHA-256: pinned catalog for Alpine, layer
  digests for Debian/Ubuntu OCI).
- Simulate `chown`/`chroot`/`mknod`/identity without granting host privileges.

## Privileged syscall emulation

Syscalls that would require real root (`chown`, `fchown`, `fchownat`, `chroot`,
`mknod`, `set*id`, `setgroups`, `sethostname`, `setdomainname`, clock setters)
are reported as successful without performing host changes. `chown*` paths are
still translated so missing paths behave normally. `chmod` and file content
operations are **not** faked.

On Android sandboxes, seccomp `SIGSYS` traps are suppressed by the tracer and
the syscall result is supplied at the exit stop. This does not grant extra
privileges; it only lets the guest continue.

## Host compatibility shim

When `CORTEX_EXEC_RUNNER` is set, `runyx-trace` emits exec plans through that
host runner because the Android app sandbox refuses `execve` of app-data ELFs.
This path is opt-in via the environment and disabled with
`RUNYX_NO_HOST_RUNNER=1`. It executes the already-translated guest ELF; it does
not bypass rootfs translation.

## Hardlink fallback

If the kernel denies `linkat` (`EACCES`/`EPERM`), Runyx copies file bytes and
mode to the destination. This preserves content, not inode identity or
ownership. It runs in the tracer process (same host user), under the rootfs or
bind destination path only.

## Secrets policy

- No credentials, tokens, or private keys are committed to the repository.
- Downloaded rootfs archives and generated root fails are gitignored
  (`/assets`, `/target`).
- Test commands use per-command authentication; no token is stored in git
  configuration or files.

## Reporting

Open a private security advisory on the GitHub repository
(`alexenreal/runyx-runtime`) or file an issue without exploit details. This is
a community project with no warranty (see LICENSE).
