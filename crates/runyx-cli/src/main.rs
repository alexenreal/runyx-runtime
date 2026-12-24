//! runyx — command-line interface for the Runyx rootless Linux userland runtime.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod pty;

use runyx_path::Binding;
use runyx_rootfs as rootfs;
use runyx_trace::{default_binds, Config, Engine, RunResult, StdioMode};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Ignore Ctrl-C in the tracer itself: the guest (same process group) gets
    // it directly, and we must stay alive to report its exit status.
    unsafe {
        runyx_sys::signal(runyx_sys::SIGINT, runyx_sys::SIG_IGN);
        runyx_sys::signal(runyx_sys::SIGQUIT, runyx_sys::SIG_IGN);
    }
    match dispatch(&args) {
        Ok(code) => ExitCode::from((code & 0xff) as u8),
        Err(e) => {
            eprintln!("runyx: {e}");
            ExitCode::from(1)
        }
    }
}

fn dispatch(args: &[String]) -> Result<i32, String> {
    if args.is_empty() {
        print_help();
        return Ok(0);
    }
    match args[0].as_str() {
        "version" | "--version" | "-V" => {
            println!("runyx {VERSION}");
            Ok(0)
        }
        "help" | "--help" | "-h" => {
            print_help();
            Ok(0)
        }
        "doctor" => cmd_doctor(),
        "capabilities" | "caps" => cmd_capabilities(),
        "info" => cmd_info(),
        "list" | "ls" => cmd_list(),
        "install" => cmd_install(&args[1..]),
        "import" => cmd_import(&args[1..]),
        "remove" | "rm" => cmd_remove(&args[1..]),
        "export" => cmd_export(&args[1..]),
        "login" | "shell" => cmd_login(&args[1..]),
        "run" => cmd_run(&args[1..]),
        "rootfs" => cmd_rootfs(&args[1..]),
        "config" => cmd_config(),
        other => Err(format!("unknown command '{other}' (try `runyx help`)")),
    }
}

fn print_help() {
    println!(
        r#"runyx {VERSION} — Rootless Unix userland runtime

USAGE:
  runyx <command> [options]

COMMANDS:
  version                     Print version
  doctor                      Check the environment, ptrace support and rootfs state
  capabilities                Print runtime capabilities
  info                        Runtime, home and installed-rootfs summary
  list                        List installed rootfses
  install <distro>            Install a rootfs (debian, ubuntu, alpine)
      [--rootfs DIR] [--name NAME]
  import <archive> <name>     Import a .tar/.tar.gz/.tar.xz/.tar.zst rootfs archive
  remove <name|path>          Delete an installed rootfs
  export <name|path> <file>   Export a rootfs as tar.gz
  login <name|path>           Open an interactive shell inside the rootfs
      [--bind HOST:GUEST]... [--cwd DIR]
  run <name|path> -- <cmd> [args...]
                              Run a guest command (returns its exit code)
      [--rootfs DIR] [--bind HOST:GUEST]... [--cwd DIR] [--env K=V]...
      [--no-simulate-root] [--verbose]
  rootfs inspect <path>       Show manifest + rootfs facts
  rootfs validate <path>      Validate a rootfs directory
  rootfs dir                  Print the Runyx home directory

ENVIRONMENT:
  RUNYX_HOME     State directory (default: ~/.local/share/runyx)
"#,
        VERSION = VERSION
    );
}

// ── paths ───────────────────────────────────────────────────────────────────

fn runyx_home() -> PathBuf {
    if let Ok(h) = std::env::var("RUNYX_HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(base).join(".local/share/runyx")
}

fn rootfs_dir() -> PathBuf {
    runyx_home().join("rootfs")
}

/// Resolve a rootfs argument: either an explicit path or an installed name.
fn resolve_rootfs(arg: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(arg);
    if p.is_dir() {
        return fs::canonicalize(&p).map_err(|e| format!("{}: {e}", p.display()));
    }
    let installed = rootfs_dir().join(arg);
    if installed.is_dir() {
        return fs::canonicalize(&installed).map_err(|e| format!("{}: {e}", installed.display()));
    }
    if arg.contains('/') {
        Err(format!("rootfs '{arg}' not found"))
    } else {
        Err(format!(
            "rootfs '{arg}' is not installed (looked in {}) — try `runyx install {arg}` or `runyx list`",
            rootfs_dir().display()
        ))
    }
}

fn parse_binds(specs: &[String]) -> Result<Vec<Binding>, String> {
    let mut out = Vec::new();
    for spec in specs {
        let (host, guest) = spec
            .split_once(':')
            .ok_or_else(|| format!("--bind expects HOST:GUEST, got '{spec}'"))?;
        let hp = PathBuf::from(host);
        if !hp.exists() {
            return Err(format!("--bind host path does not exist: {host}"));
        }
        let hp = fs::canonicalize(&hp).map_err(|e| format!("{host}: {e}"))?;
        if !guest.starts_with('/') {
            return Err(format!("--bind guest path must be absolute, got '{guest}'"));
        }
        out.push(Binding::new(guest, hp.to_str().unwrap_or("/"), true));
    }
    Ok(out)
}

// ── commands ────────────────────────────────────────────────────────────────

fn cmd_doctor() -> Result<i32, String> {
    let mut problems = 0u32;
    let ok = |label: &str, detail: &str| println!("  [ ok ] {label}: {detail}");
    let warn = |label: &str, detail: &str| println!("  [warn] {label}: {detail}");
    let bad = |label: &str, detail: &str| println!("  [fail] {label}: {detail}");

    println!("Runyx doctor");

    // architecture / kernel
    match runyx_arch::Arch::current() {
        Some(a) => ok("architecture", a.name()),
        None => {
            bad("architecture", "unsupported host architecture");
            problems += 1;
        }
    }
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    ok("kernel", release.trim());
    if let Ok(pv) = fs::read_to_string("/proc/version") {
        let pv = pv.trim();
        if pv.contains("Android") || pv.contains("android") {
            ok("platform", "Android kernel");
        } else {
            ok("platform", "Linux kernel");
        }
    }

    // ptrace self-test
    match ptrace_selftest() {
        Ok(()) => ok(
            "ptrace",
            "can trace a child process (TRACEME + SETOPTIONS + SYSCALL stops)",
        ),
        Err(e) => {
            bad("ptrace", &e);
            problems += 1;
        }
    }

    // helpers
    for tool in ["curl", "gzip", "xz", "tar"] {
        let found = std::env::var("PATH")
            .unwrap_or_default()
            .split(':')
            .any(|d| Path::new(d).join(tool).is_file());
        if found {
            ok(&format!("tool:{tool}"), "found");
        } else {
            warn(
                &format!("tool:{tool}"),
                "missing — needed for `runyx install` / import of compressed archives",
            );
        }
    }

    // installed rootfses
    let dir = rootfs_dir();
    if !dir.is_dir() {
        warn(
            "rootfs-home",
            &format!("{} (no rootfses installed yet)", dir.display()),
        );
    } else {
        let entries: Vec<_> = fs::read_dir(&dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect()
            })
            .unwrap_or_default();
        if entries.is_empty() {
            warn("rootfs-home", &format!("{} (empty)", dir.display()));
        }
        for r in entries {
            let issues = rootfs::validate(&r);
            if issues.is_empty() {
                ok(
                    &format!("rootfs:{}", r.file_name().unwrap().to_string_lossy()),
                    "valid",
                );
            } else {
                warn(
                    &format!("rootfs:{}", r.file_name().unwrap().to_string_lossy()),
                    &issues.join("; "),
                );
            }
        }
    }

    if problems > 0 {
        println!("\n{problems} problem(s) need attention.");
        Ok(1)
    } else {
        println!("\nAll checks passed.");
        Ok(0)
    }
}

/// Spawn a child, trace it with PTRACE_TRACEME, set options and observe at
/// least one syscall stop, then let it exit.
fn ptrace_selftest() -> Result<(), String> {
    use runyx_sys::*;
    let pid = do_fork().map_err(|e| format!("fork failed: errno {e}"))?;
    if pid == 0 {
        unsafe {
            if ptrace_simple(PTRACE_TRACEME, 0, 0, 0) < 0 {
                _exit(120);
            }
            kill(getpid(), SIGSTOP);
            // one getpid syscall to observe
            extern "C" {
                fn getpid() -> i32;
            }
            getpid();
            _exit(0);
        }
    }
    let mut status = 0;
    if unsafe { waitpid(pid, &mut status, 0) } < 0 {
        return Err(format!("waitpid failed: errno {}", errno()));
    }
    if !wifstopped(status) {
        return Err("child was not stopped as expected".into());
    }
    let opts: usize = (PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL) as usize;
    if ptrace_simple(PTRACE_SETOPTIONS, pid, 0, opts) < 0 {
        let e = errno();
        let _ = kill_c(pid, SIGKILL);
        return Err(format!(
            "PTRACE_SETOPTIONS denied (errno {e}); the kernel or process policy forbids tracing here"
        ));
    }
    ptrace_simple(PTRACE_SYSCALL, pid, 0, 0);
    let mut syscall_stops = 0;
    loop {
        let mut st = 0;
        if unsafe { waitpid(pid, &mut st, __WALL) } < 0 {
            let e = errno();
            if e == EINTR {
                continue;
            }
            return Err(format!("waitpid failed: errno {e}"));
        }
        if wifstopped(st) {
            let sig = wstopsig(st);
            if sig == (SIGTRAP | 0x80) {
                syscall_stops += 1;
                ptrace_simple(PTRACE_SYSCALL, pid, 0, 0);
            } else if sig == SIGTRAP || sig == SIGSTOP {
                ptrace_simple(PTRACE_SYSCALL, pid, 0, 0);
            } else {
                ptrace_simple(PTRACE_SYSCALL, pid, 0, sig as usize);
            }
            continue;
        }
        if wifexited(st) || wifsignaled(st) {
            break;
        }
    }
    if syscall_stops >= 2 {
        Ok(())
    } else {
        Err(format!("expected syscall stops, observed {syscall_stops}"))
    }
}

fn cmd_capabilities() -> Result<i32, String> {
    let arch = runyx_arch::Arch::current()
        .map(|a| a.name())
        .unwrap_or("unknown");
    let ptrace_ok = ptrace_selftest().is_ok();
    println!("runyx {VERSION}");
    println!("arch={arch}");
    println!(
        "ptrace={}",
        if ptrace_ok {
            "available"
        } else {
            "unavailable"
        }
    );
    println!("rootfs_translation=true");
    println!("elf_dynamic_trampoline=true");
    println!("bind_mappings=true");
    println!("simulated_root=true");
    println!("cross_arch=false (same-architecture guest binaries only)");
    println!("distributions=debian,ubuntu,alpine");
    println!("host_api=c-abi (include/runyx.h)");
    Ok(0)
}

fn cmd_info() -> Result<i32, String> {
    println!("runyx {VERSION}");
    println!("home: {}", runyx_home().display());
    println!("rootfses: {}", rootfs_dir().display());
    if let Some(a) = runyx_arch::Arch::current() {
        println!("arch: {}", a.name());
    }
    let entries = list_installed();
    println!("installed: {}", entries.len());
    for (name, path) in entries {
        let m = rootfs::Manifest::load(&path);
        match m {
            Some(m) => println!(
                "  {name}: {} {} ({}) @ {}",
                m.distro,
                m.release,
                m.arch,
                path.display()
            ),
            None => println!("  {name}: (no manifest) @ {}", path.display()),
        }
    }
    Ok(0)
}

fn list_installed() -> Vec<(String, PathBuf)> {
    let dir = rootfs_dir();
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.push((e.file_name().to_string_lossy().into_owned(), p));
            }
        }
    }
    out.sort();
    out
}

fn cmd_list() -> Result<i32, String> {
    let entries = list_installed();
    if entries.is_empty() {
        println!("no rootfses installed under {}", rootfs_dir().display());
        println!("install one with: runyx install debian");
        return Ok(0);
    }
    println!(
        "{:<16} {:<10} {:<12} {:<8} PATH",
        "NAME", "DISTRO", "RELEASE", "ARCH"
    );
    for (name, path) in entries {
        let mut m = rootfs::Manifest::load(&path).unwrap_or_default();
        // Backfill metadata for rootfses imported before os-release detection.
        if m.distro.is_empty() || m.distro == "imported" || m.release.is_empty() {
            let (d, r) = rootfs::detect_os(&path);
            if m.distro.is_empty() || m.distro == "imported" {
                m.distro = d;
            }
            if m.release.is_empty() {
                m.release = r;
            }
            if m.arch.is_empty() || m.arch == "unknown" {
                if let Some(a) = rootfs::detect_arch(&path) {
                    m.arch = a.into();
                }
            }
            if !m.arch.is_empty() && m.format != 0 {
                let _ = m.save(&path);
            }
        }
        println!(
            "{:<16} {:<10} {:<12} {:<8} {}",
            name,
            if m.distro.is_empty() { "?" } else { &m.distro },
            if m.release.is_empty() {
                "?"
            } else {
                &m.release
            },
            if m.arch.is_empty() { "?" } else { &m.arch },
            path.display()
        );
    }
    Ok(0)
}

fn cmd_install(args: &[String]) -> Result<i32, String> {
    let mut distro: Option<String> = None;
    let mut dest_opt: Option<PathBuf> = None;
    let mut name_opt: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rootfs" => {
                i += 1;
                dest_opt = Some(PathBuf::from(args.get(i).ok_or("--rootfs needs a path")?));
            }
            "--name" => {
                i += 1;
                name_opt = Some(args.get(i).ok_or("--name needs a value")?.clone());
            }
            a if distro.is_none() => distro = Some(a.to_string()),
            other => return Err(format!("unexpected argument '{other}'")),
        }
        i += 1;
    }
    let distro =
        distro.ok_or("usage: runyx install <debian|ubuntu|alpine> [--name NAME] [--rootfs DIR]")?;
    let dest = dest_opt
        .unwrap_or_else(|| rootfs_dir().join(name_opt.clone().unwrap_or_else(|| distro.clone())));
    if dest.exists() {
        let nonempty = fs::read_dir(&dest)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(false);
        if nonempty {
            return Err(format!(
                "{} already exists and is not empty",
                dest.display()
            ));
        }
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    eprintln!(
        "runyx: fetching {distro} rootfs for {}...",
        std::env::consts::ARCH
    );
    let res = rootfs::install_distro(&distro, &dest)?;
    eprintln!(
        "runyx: installed {} {} into {}",
        res.manifest.distro,
        res.manifest.release,
        dest.display()
    );
    if let Some(stats) = res.extract {
        eprintln!(
            "runyx: extracted {} files, {} dirs, {} links (skipped {}, whiteouts {})",
            stats.files, stats.dirs, stats.links, stats.skipped, stats.whiteouts
        );
    }
    let issues = rootfs::validate(&dest);
    if !issues.is_empty() {
        eprintln!("runyx: validation warnings: {}", issues.join("; "));
    }
    Ok(0)
}

fn cmd_import(args: &[String]) -> Result<i32, String> {
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" => {
                i += 1;
                let v = args.get(i).ok_or("--name needs a value")?;
                positional.push(v.clone());
            }
            a => positional.push(a.to_string()),
        }
        i += 1;
    }
    if positional.len() != 2 {
        return Err("usage: runyx import <archive> <name>".into());
    }
    let archive = PathBuf::from(&positional[0]);
    if !archive.is_file() {
        return Err(format!("{}: not a file", archive.display()));
    }
    let name = &positional[1];
    if name.contains('/') {
        return Err("name must not contain '/'".into());
    }
    let dest = rootfs_dir().join(name);
    if dest.exists() {
        let nonempty = fs::read_dir(&dest)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(false);
        if nonempty {
            return Err(format!(
                "{} already exists and is not empty",
                dest.display()
            ));
        }
    }
    fs::create_dir_all(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    let sha = rootfs::sha256_file(&archive).unwrap_or_default();
    eprintln!(
        "runyx: importing {} (sha256 {})...",
        archive.display(),
        &sha[..sha.len().min(16)]
    );
    let stats = match rootfs::import_archive(&archive, &dest) {
        Ok(s) => s,
        Err(e) => {
            let _ = fs::remove_dir_all(&dest);
            return Err(format!("import failed: {e}"));
        }
    };
    let (detected_distro, detected_release) = rootfs::detect_os(&dest);
    let detected_arch = rootfs::detect_arch(&dest)
        .or(rootfs::host_arch())
        .unwrap_or("unknown");
    let m = rootfs::Manifest {
        format: 1,
        distro: detected_distro,
        release: detected_release,
        arch: detected_arch.into(),
        created_at: format!(
            "unix:{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        ),
        source: archive.display().to_string(),
        source_sha256: Some(sha),
        runyx_version: VERSION.into(),
    };
    m.save(&dest).map_err(|e| e.to_string())?;
    let seeded = rootfs::seed_resolver(&dest);
    eprintln!(
        "runyx: imported {name}: {} files, {} dirs, {} links, skipped {}{}",
        stats.files,
        stats.dirs,
        stats.links,
        stats.skipped,
        if seeded {
            " (seeded /etc/resolv.conf)"
        } else {
            ""
        }
    );
    let issues = rootfs::validate(&dest);
    if !issues.is_empty() {
        eprintln!("runyx: validation warnings: {}", issues.join("; "));
    }
    Ok(0)
}

fn cmd_remove(args: &[String]) -> Result<i32, String> {
    let target = args.first().ok_or("usage: runyx remove <name|path>")?;
    let path = resolve_rootfs(target)?;
    let target_dir = rootfs_dir();
    if let Ok(canon_target) = fs::canonicalize(&path) {
        if let Ok(canon_home) = fs::canonicalize(&target_dir) {
            if canon_target.parent() != Some(canon_home.as_path()) {
                return Err(format!(
                    "refusing to remove {}: only rootfses under {} can be removed by name",
                    path.display(),
                    target_dir.display()
                ));
            }
        } else {
            return Err("refusing to remove: cannot verify rootfs home".into());
        }
    }
    eprintln!(
        "runyx: removing {} (this deletes all data inside the rootfs)",
        path.display()
    );
    fs::remove_dir_all(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    eprintln!("runyx: removed");
    Ok(0)
}

fn cmd_export(args: &[String]) -> Result<i32, String> {
    if args.len() != 2 {
        return Err("usage: runyx export <name|path> <archive.tar.gz>".into());
    }
    let path = resolve_rootfs(&args[0])?;
    let out = PathBuf::from(&args[1]);
    rootfs::export_archive(&path, &out)?;
    eprintln!("runyx: exported {} -> {}", path.display(), out.display());
    Ok(0)
}

fn cmd_rootfs(args: &[String]) -> Result<i32, String> {
    match args.first().map(|s| s.as_str()) {
        Some("inspect") => {
            let p = PathBuf::from(args.get(1).ok_or("usage: runyx rootfs inspect <path>")?);
            if !p.is_dir() {
                return Err(format!("{}: not a directory", p.display()));
            }
            match rootfs::Manifest::load(&p) {
                Some(m) => println!("{}", m.to_json()),
                None => println!("(no manifest)"),
            }
            let issues = rootfs::validate(&p);
            if issues.is_empty() {
                println!("validation: ok");
            } else {
                println!("validation issues:");
                for i in issues {
                    println!("  - {i}");
                }
            }
            Ok(0)
        }
        Some("validate") => {
            let p = PathBuf::from(args.get(1).ok_or("usage: runyx rootfs validate <path>")?);
            let issues = rootfs::validate(&p);
            if issues.is_empty() {
                println!("{}: valid rootfs", p.display());
                Ok(0)
            } else {
                for i in &issues {
                    println!("  - {i}");
                }
                Ok(1)
            }
        }
        Some("dir") => {
            println!("{}", runyx_home().display());
            Ok(0)
        }
        _ => Err("usage: runyx rootfs <inspect|validate|dir> <path>".into()),
    }
}

fn cmd_config() -> Result<i32, String> {
    println!("runyx_home = {}", runyx_home().display());
    println!("rootfs_dir = {}", rootfs_dir().display());
    println!("version = {VERSION}");
    Ok(0)
}

// ── run / login ─────────────────────────────────────────────────────────────

struct RunOpts {
    target: Option<String>,
    rootfs_dir: Option<String>,
    binds: Vec<String>,
    cwd: Option<String>,
    env: Vec<String>,
    simulate_root: bool,
    verbose: bool,
    pty: bool,
    command: Vec<String>,
}

impl Default for RunOpts {
    fn default() -> Self {
        RunOpts {
            target: None,
            rootfs_dir: None,
            binds: Vec::new(),
            cwd: None,
            env: Vec::new(),
            simulate_root: true,
            verbose: false,
            pty: false,
            command: Vec::new(),
        }
    }
}

fn parse_run_opts(args: &[String], allow_command: bool) -> Result<RunOpts, String> {
    let mut o = RunOpts::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            if !allow_command {
                return Err("unexpected '--'".into());
            }
            o.command = args[i + 1..].to_vec();
            break;
        }
        match a {
            "--rootfs" => {
                i += 1;
                o.rootfs_dir = Some(args.get(i).ok_or("--rootfs needs a directory")?.clone());
            }
            "--bind" => {
                i += 1;
                o.binds
                    .push(args.get(i).ok_or("--bind needs HOST:GUEST")?.clone());
            }
            "--cwd" => {
                i += 1;
                o.cwd = Some(args.get(i).ok_or("--cwd needs a guest directory")?.clone());
            }
            "--env" => {
                i += 1;
                o.env.push(args.get(i).ok_or("--env needs K=V")?.clone());
            }
            "--no-simulate-root" => o.simulate_root = false,
            "--verbose" | "-v" => o.verbose = true,
            "--pty" => o.pty = true,
            other if other.starts_with('-') => return Err(format!("unknown option '{other}'")),
            other => {
                if o.target.is_none() {
                    o.target = Some(other.to_string());
                } else if allow_command && o.command.is_empty() {
                    // Allow `runyx run debian apt update` without `--`.
                    o.command = args[i..].to_vec();
                    break;
                } else {
                    return Err(format!("unexpected argument '{other}'"));
                }
            }
        }
        i += 1;
    }
    Ok(o)
}

fn build_config(
    opts: &RunOpts,
    rootfs_path: &Path,
    argv: Vec<String>,
    program: String,
    stdio: StdioMode,
) -> Result<Config, String> {
    let rootfs_str = rootfs_path
        .to_str()
        .ok_or("rootfs path is not valid UTF-8")?
        .to_string();
    let mut binds = default_binds(&rootfs_str);
    binds.extend(parse_binds(&opts.binds)?);
    let cwd = match &opts.cwd {
        Some(c) => {
            if !c.starts_with('/') {
                return Err("--cwd must be an absolute guest path".into());
            }
            c.clone()
        }
        None => {
            let root_candidate = rootfs_path.join("root");
            if root_candidate.is_dir() {
                "/root".to_string()
            } else {
                "/".to_string()
            }
        }
    };
    let mut env = Config::default_env(&cwd);
    if let Ok(term) = std::env::var("TERM") {
        env.retain(|e| !e.starts_with("TERM="));
        env.push(format!("TERM={term}"));
    }
    for kv in &opts.env {
        if !kv.contains('=') {
            return Err(format!("--env expects K=V, got '{kv}'"));
        }
        let key = kv.split('=').next().unwrap();
        env.retain(|e| !e.starts_with(&format!("{key}=")));
        env.push(kv.clone());
    }
    Ok(Config {
        rootfs: rootfs_str,
        binds,
        cwd,
        argv,
        env,
        program,
        simulate_root: opts.simulate_root,
        verbose: opts.verbose,
        stdio,
    })
}

fn cmd_run(args: &[String]) -> Result<i32, String> {
    let opts = parse_run_opts(args, true)?;
    if opts.command.is_empty() {
        return Err("usage: runyx run <name|rootfs-path> -- <command> [args...]".into());
    }
    let rootfs_path = match (&opts.target, &opts.rootfs_dir) {
        (Some(t), None) => resolve_rootfs(t)?,
        (None, Some(d)) => {
            let p = PathBuf::from(d);
            fs::canonicalize(&p).map_err(|e| format!("{d}: {e}"))?
        }
        (Some(t), Some(_)) => resolve_rootfs(t)?,
        (None, None) => return Err("no rootfs given (pass a name, a path, or --rootfs DIR)".into()),
    };
    let issues = rootfs::validate(&rootfs_path);
    if issues.iter().any(|i| i.starts_with("guest /")) {
        return Err(format!("{}: {}", rootfs_path.display(), issues.join("; ")));
    }
    let program = opts.command[0].clone();
    let argv = opts.command.clone();
    let cfg = build_config(&opts, &rootfs_path, argv, program, StdioMode::Inherit)?;
    if opts.pty {
        execute_pty(cfg)
    } else {
        execute(cfg)
    }
}

fn cmd_login(args: &[String]) -> Result<i32, String> {
    let opts = parse_run_opts(args, false)?;
    let target = opts
        .target
        .clone()
        .or_else(|| opts.rootfs_dir.clone())
        .ok_or("usage: runyx login <name|rootfs-path> [--bind HOST:GUEST] [--cwd DIR]")?;
    let rootfs_path = resolve_rootfs(&target)?;
    let issues = rootfs::validate(&rootfs_path);
    if issues.iter().any(|i| i.starts_with("guest /")) {
        return Err(format!("{}: {}", rootfs_path.display(), issues.join("; ")));
    }
    // Prefer bash, fall back to sh.
    let bash = rootfs_path.join("bin/bash");
    let (program, argv0) = if bash.exists() {
        ("/bin/bash".to_string(), "-bash".to_string())
    } else {
        ("/bin/sh".to_string(), "-sh".to_string())
    };
    let argv = vec![argv0];
    let cfg = build_config(&opts, &rootfs_path, argv, program, StdioMode::Inherit)?;
    execute_pty(cfg)
}

fn run_engine(cfg: Config) -> Result<i32, String> {
    // Ensure the resolver config exists for guest networking.
    let root = PathBuf::from(&cfg.rootfs);
    rootfs::seed_resolver(&root);
    let mut engine = Engine::new(cfg)?;
    let result: RunResult = engine.run()?;
    Ok(result.exit_code)
}

fn execute(cfg: Config) -> Result<i32, String> {
    run_engine(cfg)
}

fn execute_pty(mut cfg: Config) -> Result<i32, String> {
    let (master, slave) = pty::open_pty()?;
    let session = pty::start(master, slave)?;
    cfg.stdio = StdioMode::Pty(session.slave);
    let result = run_engine(cfg);
    pty::finish(session);
    result
}
