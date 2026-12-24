//! Runyx C ABI.
//!
//! Every exported function is panic-safe: panics are caught at the boundary
//! and reported as `RUNYX_ERR_PANIC`. Strings returned or written are UTF-8
//! (invalid input is rejected with `RUNYX_ERR_INVALID`).
#![allow(clippy::missing_safety_doc)]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_uint};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use runyx_rootfs as rootfs;
use runyx_trace::{default_binds, Config, Engine, StdioMode};

pub const RUNYX_OK: c_int = 0;
pub const RUNYX_ERR_INVALID: c_int = -1;
pub const RUNYX_ERR_ROOTFS: c_int = -2;
pub const RUNYX_ERR_ENGINE: c_int = -3;
pub const RUNYX_ERR_BUFFER: c_int = -4;
pub const RUNYX_ERR_PANIC: c_int = -5;
pub const RUNYX_ERR_IO: c_int = -6;

pub const RUNYX_ABI_VERSION: c_uint = 1;

fn write_buf(dst: *mut c_char, len: usize, text: &str) -> c_int {
    if dst.is_null() || len == 0 {
        return RUNYX_ERR_BUFFER;
    }
    let bytes = text.as_bytes();
    if bytes.len() + 1 > len {
        return RUNYX_ERR_BUFFER;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), bytes.len());
        *dst.add(bytes.len()) = 0;
    }
    RUNYX_OK
}

fn err_out(err: *mut c_char, errlen: usize, msg: &str) {
    if !err.is_null() && errlen > 0 {
        let _ = write_buf(err, errlen, msg);
    }
}

unsafe fn cstr<'a>(p: *const c_char) -> Result<&'a str, String> {
    if p.is_null() {
        return Err("null string".into());
    }
    CStr::from_ptr(p)
        .to_str()
        .map_err(|_| "string is not valid UTF-8".to_string())
}

unsafe fn cstr_array(p: *const *const c_char) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    if p.is_null() {
        return Ok(out);
    }
    let mut i = 0isize;
    loop {
        let item = *p.offset(i);
        if item.is_null() {
            break;
        }
        out.push(cstr(item)?.to_string());
        i += 1;
        if i > 4096 {
            return Err("argument vector too long".into());
        }
    }
    Ok(out)
}

/// ABI version of this library. Increments on incompatible changes.
#[no_mangle]
pub extern "C" fn runyx_abi_version() -> c_uint {
    RUNYX_ABI_VERSION
}

/// Writes the library version (e.g. "0.1.0") into `buf`. Returns RUNYX_OK.
#[no_mangle]
pub unsafe extern "C" fn runyx_version(buf: *mut c_char, len: usize) -> c_int {
    write_buf(buf, len, env!("CARGO_PKG_VERSION"))
}

/// Writes a JSON description of compiled-in capabilities.
#[no_mangle]
pub unsafe extern "C" fn runyx_capabilities_json(buf: *mut c_char, len: usize) -> c_int {
    let arch = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        "unsupported"
    };
    let json = format!(
        "{{\"name\":\"runyx\",\"version\":\"{}\",\"abi\":{},\"arch\":\"{}\",\"simulated_root\":true,\"binds\":true,\"ptrace\":true,\"pty\":true,\"rootfs_import\":true,\"rootfs_export\":true,\"rootfs_info\":true}}",
        env!("CARGO_PKG_VERSION"),
        RUNYX_ABI_VERSION,
        arch
    );
    write_buf(buf, len, &json)
}

/// Validates a rootfs directory. Returns RUNYX_OK when valid, or
/// RUNYX_ERR_ROOTFS with a semicolon-separated list in `err`.
#[no_mangle]
pub unsafe extern "C" fn runyx_validate_rootfs(
    path: *const c_char,
    err: *mut c_char,
    errlen: usize,
) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let p = match cstr(path) {
            Ok(p) => p,
            Err(e) => {
                err_out(err, errlen, &e);
                return RUNYX_ERR_INVALID;
            }
        };
        let issues = rootfs::validate(Path::new(p));
        if issues.is_empty() {
            RUNYX_OK
        } else {
            err_out(err, errlen, &issues.join("; "));
            RUNYX_ERR_ROOTFS
        }
    }));
    result.unwrap_or_else(|_| {
        err_out(err, errlen, "panic in runyx_validate_rootfs");
        RUNYX_ERR_PANIC
    })
}

/// Runs `program` inside `rootfs` with the given argv (argv[0] is the guest
/// program name) and optional environment (NULL-terminated "K=V" list, may be
/// NULL for a default environment).
///
/// `cwd` may be NULL to use /root or /. `binds` is an optional array of
/// "guest=host" strings (NULL-terminated).
///
/// On success, returns RUNYX_OK and stores the guest exit code in
/// `exit_code` (if non-NULL). Non-zero return values are Runyx error codes;
/// diagnostics are written to `err`.
#[no_mangle]
pub unsafe extern "C" fn runyx_run(
    rootfs_path: *const c_char,
    cwd: *const c_char,
    program: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
    binds: *const *const c_char,
    simulate_root: c_int,
    exit_code: *mut c_int,
    err: *mut c_char,
    errlen: usize,
) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let rootfs_s = match cstr(rootfs_path) {
            Ok(p) => p.to_string(),
            Err(e) => {
                err_out(err, errlen, &e);
                return RUNYX_ERR_INVALID;
            }
        };
        let program_s = match cstr(program) {
            Ok(p) => p.to_string(),
            Err(e) => {
                err_out(err, errlen, &e);
                return RUNYX_ERR_INVALID;
            }
        };
        let mut argv_v = match cstr_array(argv) {
            Ok(v) => v,
            Err(e) => {
                err_out(err, errlen, &e);
                return RUNYX_ERR_INVALID;
            }
        };
        if argv_v.is_empty() {
            argv_v.push(program_s.clone());
        }
        let guest_cwd = if cwd.is_null() {
            let candidate = Path::new(&rootfs_s).join("root");
            if candidate.is_dir() {
                "/root".to_string()
            } else {
                "/".to_string()
            }
        } else {
            match cstr(cwd) {
                Ok(c) if c.starts_with('/') => c.to_string(),
                _ => {
                    err_out(err, errlen, "cwd must be an absolute guest path");
                    return RUNYX_ERR_INVALID;
                }
            }
        };
        let mut env_v = match cstr_array(envp) {
            Ok(v) => v,
            Err(e) => {
                err_out(err, errlen, &e);
                return RUNYX_ERR_INVALID;
            }
        };
        if env_v.is_empty() {
            env_v = Config::default_env(&guest_cwd);
        }
        let mut all_binds = default_binds(&rootfs_s);
        let extra = match cstr_array(binds) {
            Ok(v) => v,
            Err(e) => {
                err_out(err, errlen, &e);
                return RUNYX_ERR_INVALID;
            }
        };
        for spec in extra {
            let (g, h) = match spec.split_once('=') {
                Some(pair) => pair,
                None => {
                    err_out(err, errlen, "bind must be guest=host");
                    return RUNYX_ERR_INVALID;
                }
            };
            all_binds.push(runyx_path::Binding::new(g, h, true));
        }
        let cfg = Config {
            rootfs: rootfs_s,
            binds: all_binds,
            cwd: guest_cwd,
            argv: argv_v,
            env: env_v,
            program: program_s,
            simulate_root: simulate_root != 0,
            verbose: false,
            stdio: StdioMode::Inherit,
        };
        let mut engine = match Engine::new(cfg) {
            Ok(e) => e,
            Err(e) => {
                err_out(err, errlen, &e);
                return RUNYX_ERR_ROOTFS;
            }
        };
        match engine.run() {
            Ok(res) => {
                if !exit_code.is_null() {
                    *exit_code = res.exit_code;
                }
                RUNYX_OK
            }
            Err(e) => {
                err_out(err, errlen, &e);
                RUNYX_ERR_ENGINE
            }
        }
    }));
    result.unwrap_or_else(|_| {
        err_out(err, errlen, "panic in runyx_run");
        RUNYX_ERR_PANIC
    })
}

/// Find or create the Runyx state directory (`$RUNYX_HOME`, else
/// `$HOME/.local/share/runyx`) and write its path into `buf`.
#[no_mangle]
pub unsafe extern "C" fn runyx_home_dir(buf: *mut c_char, len: usize) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let p = if let Ok(h) = std::env::var("RUNYX_HOME") {
            if h.is_empty() {
                default_home()
            } else {
                std::path::PathBuf::from(h)
            }
        } else {
            default_home()
        };
        if let Err(e) = std::fs::create_dir_all(&p) {
            return io_err(buf, len, &format!("{}: {e}", p.display()));
        }
        write_buf(buf, len, &p.to_string_lossy())
    }));
    result.unwrap_or_else(|_| {
        err_out(buf, len, "panic in runyx_home_dir");
        RUNYX_ERR_PANIC
    })
}

fn default_home() -> std::path::PathBuf {
    let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    std::path::PathBuf::from(base).join(".local/share/runyx")
}

fn io_err(buf: *mut c_char, len: usize, msg: &str) -> c_int {
    err_out(buf, len, msg);
    RUNYX_ERR_IO
}

/// Write a JSON object describing a rootfs (manifest, detected distro,
/// release and arch, validation issues). Does not require a valid manifest.
#[no_mangle]
pub unsafe extern "C" fn runyx_rootfs_info(
    path: *const c_char,
    buf: *mut c_char,
    len: usize,
) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let p = match cstr(path) {
            Ok(p) => Path::new(p).to_path_buf(),
            Err(e) => {
                err_out(buf, len, &e);
                return RUNYX_ERR_INVALID;
            }
        };
        if !p.is_dir() {
            return io_err(buf, len, &format!("{}: not a directory", p.display()));
        }
        let issues = rootfs::validate(&p);
        let (distro, release) = rootfs::detect_os(&p);
        let manifest = rootfs::Manifest::load(&p);
        let manifest_arch = manifest.as_ref().and_then(|m| {
            if m.arch.is_empty() || m.arch == "unknown" {
                None
            } else {
                Some(m.arch.clone())
            }
        });
        let arch = rootfs::detect_arch(&p)
            .map(|a| a.to_string())
            .or(manifest_arch)
            .unwrap_or_else(|| "unknown".to_string());
        let manifest_json = match manifest {
            Some(m) => m.to_json(),
            None => "null".to_string(),
        };
        let issues_json = issues
            .iter()
            .map(|i| format!("\"{}\"", json_escape(i)))
            .collect::<Vec<_>>()
            .join(",");
        let json = format!(
            "{{\"path\":\"{}\",\"valid\":{},\"distro\":\"{}\",\"release\":\"{}\",\"arch\":\"{}\",\"manifest\":{},\"issues\":[{}]}}",
            json_escape(&p.to_string_lossy()),
            issues.is_empty(),
            json_escape(&distro),
            json_escape(&release),
            json_escape(&arch),
            manifest_json,
            issues_json
        );
        write_buf(buf, len, &json)
    }));
    result.unwrap_or_else(|_| {
        err_out(buf, len, "panic in runyx_rootfs_info");
        RUNYX_ERR_PANIC
    })
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Import a rootfs archive (tar, tar.gz, tar.xz, tar.zst) into `dest`.
/// `dest` must not already exist or must be empty. Returns RUNYX_OK.
#[no_mangle]
pub unsafe extern "C" fn runyx_rootfs_import(
    archive: *const c_char,
    dest: *const c_char,
    err: *mut c_char,
    errlen: usize,
) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let archive_s = match cstr(archive) {
            Ok(p) => p,
            Err(e) => {
                err_out(err, errlen, &e);
                return RUNYX_ERR_INVALID;
            }
        };
        let dest_s = match cstr(dest) {
            Ok(p) => p,
            Err(e) => {
                err_out(err, errlen, &e);
                return RUNYX_ERR_INVALID;
            }
        };
        let archive_p = Path::new(archive_s);
        if !archive_p.is_file() {
            return io_err(err, errlen, &format!("{archive_s}: not a file"));
        }
        let dest_p = Path::new(dest_s);
        if dest_p.exists() {
            let nonempty = std::fs::read_dir(dest_p)
                .map(|mut rd| rd.next().is_some())
                .unwrap_or(false);
            if nonempty {
                return io_err(err, errlen, &format!("{dest_s}: destination is not empty"));
            }
        }
        if let Err(e) = std::fs::create_dir_all(dest_p) {
            return io_err(err, errlen, &format!("{dest_s}: {e}"));
        }
        match rootfs::import_archive(archive_p, dest_p) {
            Ok(stats) => {
                let (distro, release) = rootfs::detect_os(dest_p);
                let arch = rootfs::detect_arch(dest_p)
                    .or(rootfs::host_arch())
                    .unwrap_or("unknown");
                let sha = rootfs::sha256_file(archive_p).unwrap_or_default();
                let m = rootfs::Manifest {
                    format: 1,
                    distro,
                    release,
                    arch: arch.into(),
                    created_at: String::new(),
                    source: archive_s.to_string(),
                    source_sha256: if sha.is_empty() { None } else { Some(sha) },
                    runyx_version: env!("CARGO_PKG_VERSION").into(),
                };
                let _ = m.save(dest_p);
                let _ = stats;
                RUNYX_OK
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(dest_p);
                io_err(err, errlen, &e)
            }
        }
    }));
    result.unwrap_or_else(|_| {
        err_out(err, errlen, "panic in runyx_rootfs_import");
        RUNYX_ERR_PANIC
    })
}

/// Export a rootfs directory as a gzip-compressed tar archive at `archive`.
#[no_mangle]
pub unsafe extern "C" fn runyx_rootfs_export(
    rootfs_path: *const c_char,
    archive: *const c_char,
    err: *mut c_char,
    errlen: usize,
) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let rootfs_s = match cstr(rootfs_path) {
            Ok(p) => p,
            Err(e) => {
                err_out(err, errlen, &e);
                return RUNYX_ERR_INVALID;
            }
        };
        let archive_s = match cstr(archive) {
            Ok(p) => p,
            Err(e) => {
                err_out(err, errlen, &e);
                return RUNYX_ERR_INVALID;
            }
        };
        let rootfs_p = Path::new(rootfs_s);
        if !rootfs_p.is_dir() {
            return io_err(err, errlen, &format!("{rootfs_s}: not a directory"));
        }
        match rootfs::export_archive(rootfs_p, Path::new(archive_s)) {
            Ok(()) => RUNYX_OK,
            Err(e) => io_err(err, errlen, &e),
        }
    }));
    result.unwrap_or_else(|_| {
        err_out(err, errlen, "panic in runyx_rootfs_export");
        RUNYX_ERR_PANIC
    })
}

/// Compute lowercase hex SHA-256 of `len` bytes at `data` into `hex` (needs
/// at least 65 bytes). Returns RUNYX_ERR_BUFFER if `hexlen` is too small.
#[no_mangle]
pub unsafe extern "C" fn runyx_sha256(
    data: *const u8,
    len: usize,
    hex: *mut c_char,
    hexlen: usize,
) -> c_int {
    if hex.is_null() || hexlen < 65 {
        err_out(hex, hexlen, "sha256 output buffer needs at least 65 bytes");
        return RUNYX_ERR_BUFFER;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let slice = if len == 0 {
            &[][..]
        } else {
            if data.is_null() {
                err_out(hex, hexlen, "null data pointer");
                return RUNYX_ERR_INVALID;
            }
            std::slice::from_raw_parts(data, len)
        };
        let digest = rootfs::sha256_bytes(slice);
        write_buf(hex, hexlen, &digest)
    }));
    result.unwrap_or_else(|_| {
        err_out(hex, hexlen, "panic in runyx_sha256");
        RUNYX_ERR_PANIC
    })
}

/// Writes a NUL-terminated error string for a Runyx error code.
#[no_mangle]
pub unsafe extern "C" fn runyx_strerror(code: c_int, buf: *mut c_char, len: usize) -> c_int {
    let s = match code {
        RUNYX_OK => "ok",
        RUNYX_ERR_INVALID => "invalid argument",
        RUNYX_ERR_ROOTFS => "rootfs error",
        RUNYX_ERR_ENGINE => "engine error",
        RUNYX_ERR_BUFFER => "output buffer too small",
        RUNYX_ERR_PANIC => "internal panic",
        RUNYX_ERR_IO => "I/O error",
        _ => "unknown error",
    };
    write_buf(buf, len, s)
}

/// Frees a string allocated by Runyx, if any function ever returns one.
/// Currently no Runyx function returns allocated memory; provided for ABI
/// forward compatibility.
#[no_mangle]
pub unsafe extern "C" fn runyx_string_free(s: *mut c_char) {
    if !s.is_null() {
        let _ = CString::from_raw(s);
    }
}
