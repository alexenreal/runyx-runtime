# Contributing

## Build & test

```sh
cargo build
cargo test --workspace
```

Zero external dependencies is a hard rule: do not add crates to `Cargo.toml`.
If a helper is needed, write it in-crate and keep it small.

See `BUILDING.md` for the development-sandbox note about running test binaries
directly, and `TESTING.md` for the verification status.

## Coding rules

- No panics across the C ABI (`catch_unwind` at every boundary).
- Errors are values; avoid `unwrap()` outside tests and startup invariants.
- Keep syscall handlers table-driven in `runyx-arch`; add a test for new path
  translation cases in `runyx-path`.
- Do not fake success in runtime behavior: only privileged identity/ownership
  style calls listed in SECURITY.md are emulated.
- Comment only non-obvious code (kernel quirks, host constraints), never what
  the code plainly does.

## Commits / PRs

- Focused commits with a clear subject line.
- Mention which test commands were run and their results.
- If a change is host-specific (Android sandbox, seccomp, host runner), document
  it in `TECHNICAL_DECISIONS.md` and `TESTING.md` as observed, not as general
  truth.

## Scope

In scope: engine, CLI, rootfs manager, tests, C ABI, CI, docs.
Out of scope: Android APK, GUI, terminal emulator.
