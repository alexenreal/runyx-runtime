# Building

## Requirements

- Rust stable (1.75+). Developed with `rustc 1.93.1`.
- No external crates: a plain `cargo build` works offline.
- Linux aarch64 or x86_64 host for the runtime itself. aarch64 is the primary
  target; x86_64 code paths exist but were not exercised in this session.
- Host tools used only for rootfs decompression/install: `gzip`, `xz`, `zstd`,
  `tar` (optional; extraction is in-crate), `curl` (for `install`/`search`).

## Build

```sh
cargo build --release
# binary: target/release/runyx
# libraries: target/release/librunyx.{a,so}
```

`librunyx` is built by `runyx-ffi` (`staticlib` + `cdylib`). Build just the
library with `cargo build --release -p runyx-ffi`.

## Run from source

```sh
export RUNYX_HOME=/tmp/runyx-home
./target/release/runyx doctor
```

## Layout

```
crates/
  runyx-sys/     raw FFI (ptrace, wait, fork, raw_execve, errno, termios)
  runyx-arch/    registers + syscall tables (aarch64, x86_64)
  runyx-elf/     ELF header / PT_INTERP / shebang inspection
  runyx-path/    guest<->host path translation, binds, symlink expansion
  runyx-trace/   ptrace engine, syscall handlers, exec plans, identity
  runyx-rootfs/  tar reader, SHA-256, manifest, validate, install, export
  runyx-cli/     the `runyx` binary
  runyx-ffi/     C ABI (include/runyx.h)
```

## Cross-compiling for Android

Not done in this session (no Android NDK on the development machine). The
intended commands, mirrored in CI:

```sh
rustup target add aarch64-linux-android
export ANDROID_NDK_HOME=/path/to/ndk
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang
cargo build --release --target aarch64-linux-android -p runyx-cli
```

Cross-compiling produces a binary; it is **not** proof that the runtime works
on an Android device. On-device validation (ptrace permissions, seccomp,
app-data exec policy, DNS) is Milestone 4 in `ROADMAP.md` and has not been
done yet.

Notes:
- `raw_execve` inline asm is gated by `cfg(target_arch = "aarch64")` /
  `cfg(target_arch = "x86_64")`.
- The C ABI library can be cross-compiled the same way for host-app embedding.
- Static musl builds are possible in principle (`*-linux-musl` toolchains are
  not installed here).

## Known host quirk (development sandbox only)

On the Cortex terminal host used to develop this (Ubuntu userland under an
Android app sandbox with `LD_PRELOAD` path virtualization), `cargo test` cannot
spawn test binaries (`No such file or directory` from Cargo's process launch)
even though running them directly works. Build them with
`cargo test --workspace --no-run` and execute the `target/debug/deps/runyx_*`
binaries directly. On standard Linux `cargo test --workspace` works normally.


## Static aarch64 build for Android adb shell

A statically linked GNU/Linux build runs in the adb shell domain of Android
devices where ptrace and `/data/local/tmp` execution are permitted:

```sh
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release \
    --target aarch64-unknown-linux-gnu -p runyx-cli
adb push target/aarch64-unknown-linux-gnu/release/runyx /data/local/tmp/runyx
adb shell 'chmod 755 /data/local/tmp/runyx; RUNYX_HOME=/data/local/tmp/runyx-home /data/local/tmp/runyx doctor'
```

Verified on a Samsung SM-A175F (Android 17) in the adb shell domain; see
`TESTING.md`. This is not an APK and does not validate the app sandbox domain.
