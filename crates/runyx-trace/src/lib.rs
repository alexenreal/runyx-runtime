//! Runyx execution engine.
//!
//! A ptrace-based rootless execution runtime: the tracee is followed from
//! syscall entry to syscall exit; guest path arguments are translated into
//! host paths, guest identity calls are virtualized, and guest executables are
//! prepared for the host kernel (shebang expansion + dynamic loader trampoline).

use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::io::Read;

use runyx_arch::{read_regs, syscall_info, write_regs, Arch, Handler, Regs};
use runyx_elf::{inspect, ExecutableKind};
use runyx_path::{Binding, PathMapper};
use runyx_sys::*;

// ── public configuration ────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub enum StdioMode {
    /// Inherit the parent's stdin/stdout/stderr.
    Inherit,
    /// Attach the guest to a PTY slave fd: setsid + TIOCSCTTY + dup2 on 0,1,2.
    Pty(i32),
}

#[derive(Clone, Debug)]
pub struct Config {
    pub rootfs: String,
    /// User + default bind mappings.
    pub binds: Vec<Binding>,
    /// Guest working directory (absolute, inside the rootfs).
    pub cwd: String,
    /// Guest argv (argv[0] is the guest-visible program name).
    pub argv: Vec<String>,
    /// Guest environment, "K=V".
    pub env: Vec<String>,
    /// Guest program to execute: absolute guest path, or a bare name resolved
    /// against PATH in `env`.
    pub program: String,
    /// Simulate guest uid/gid 0 and faked privileged operations.
    pub simulate_root: bool,
    pub verbose: bool,
    pub stdio: StdioMode,
}

impl Config {
    pub fn default_env(cwd: &str) -> Vec<String> {
        vec![
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
            "HOME=/root".into(),
            "USER=root".into(),
            "LOGNAME=root".into(),
            "SHELL=/bin/sh".into(),
            "TERM=xterm-256color".into(),
            "LANG=C.UTF-8".into(),
            "TMPDIR=/tmp".into(),
            format!("PWD={cwd}"),
        ]
    }
}

#[derive(Debug, Default)]
pub struct RunResult {
    pub exit_code: i32,
    pub signaled: Option<i32>,
    pub main_pid: i32,
    /// Diagnostics collected while running (also printed in verbose mode).
    pub notes: Vec<String>,
}

// ── tracee bookkeeping ──────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct Tracee {
    in_syscall: bool,
    /// Syscall handler captured at entry (used at exit).
    handler: Handler,
    /// Syscall number captured at entry (used at exit).
    nr: u32,
    /// Was given a job-control stop we forwarded (subsequent identical stop is
    /// treated as the group-stop notification).
    job_stopped: bool,
    /// Entry-side scratch value (e.g. getcwd buffer address) for exit handling.
    aux: u64,
    /// Simulated credentials, updated by set*id calls.
    sim_uid: u32,
    sim_gid: u32,
    /// Per-syscall scratch allocation index (each rewritten string gets its
    /// own slot so multi-path syscalls do not overwrite each other).
    scratch_slot: u32,
    /// Translated (src, dst) host paths for an in-flight linkat.
    link_args: Option<(Vec<u8>, Vec<u8>)>,
}

impl Default for Tracee {
    fn default() -> Self {
        Tracee {
            in_syscall: false,
            handler: Handler::Pass,
            nr: 0,
            job_stopped: false,
            aux: 0,
            sim_uid: 0,
            sim_gid: 0,
            scratch_slot: 0,
            link_args: None,
        }
    }
}

// ── engine ──────────────────────────────────────────────────────────────────

pub struct Engine {
    pub cfg: Config,
    pub mapper: PathMapper,
    pub arch: Arch,
    /// Optional host ELF-loader shim, used on hosts whose kernel refuses to
    /// exec files from the writable app/data area (e.g. Android app sandboxes
    /// that provide an exec runner such as CORTEX_EXEC_RUNNER). When present,
    /// guest loaders/targets are launched through it.
    host_runner: Option<String>,
    states: HashMap<i32, Tracee>,
    notes: Vec<String>,
    main_pid: i32,
}

impl Engine {
    pub fn new(mut cfg: Config) -> Result<Self, String> {
        let arch = Arch::current().ok_or_else(|| "unsupported host architecture".to_string())?;
        // The kernel does not go through the host's userspace path shims
        // (e.g. LD_PRELOAD virtual-root libraries), so every path handed to the
        // kernel on behalf of the guest must be the real filesystem path.
        cfg.rootfs = resolve_real_path(&cfg.rootfs);
        let mapper = PathMapper::new(&cfg.rootfs, cfg.binds.clone());
        let host_runner = std::env::var("CORTEX_EXEC_RUNNER")
            .ok()
            .filter(|p| !p.is_empty())
            .filter(|p| std::path::Path::new(p).is_file())
            .filter(|_| std::env::var_os("RUNYX_NO_HOST_RUNNER").is_none());
        Ok(Engine {
            cfg,
            mapper,
            arch,
            host_runner,
            states: HashMap::new(),
            notes: Vec::new(),
            main_pid: 0,
        })
    }

    fn log(&mut self, msg: String) {
        if self.cfg.verbose {
            eprintln!("runyx: {msg}");
        }
        if self.notes.len() < 4000 {
            self.notes.push(msg);
        }
    }

    /// Fork the guest, start tracing it, and drive the trace loop until all
    /// tracees are gone. Returns the main process's exit status.
    pub fn run(&mut self) -> Result<RunResult, String> {
        let program = &self.cfg.program;
        let guest_path = if program.contains('/') {
            self.mapper
                .normalize_guest(self.cfg.cwd.as_bytes(), program.as_bytes())
        } else {
            // Resolve bare names against the guest PATH before spawning.
            let path_env = self
                .cfg
                .env
                .iter()
                .find_map(|kv| kv.strip_prefix("PATH=").map(|v| v.to_string()))
                .unwrap_or_else(|| "/usr/bin:/bin".to_string());
            match self.mapper.which(
                self.cfg.cwd.as_bytes(),
                path_env.as_bytes(),
                program.as_bytes(),
            ) {
                Some(p) => p,
                None => return Err(format!("runyx: {program}: command not found in guest PATH")),
            }
        };

        let host_cwd = self
            .mapper
            .translate(b"/", self.cfg.cwd.as_bytes(), true)
            .map_err(|e| format!("cannot translate guest cwd {}: errno {e}", self.cfg.cwd))?;
        if !std::path::Path::new(std::ffi::OsStr::from_bytes(&host_cwd)).is_dir() {
            return Err(format!(
                "guest working directory {} does not exist in rootfs",
                self.cfg.cwd
            ));
        }

        let c_args: Vec<CString> = self.cfg.argv.iter().map(|s| cstring(s)).collect();
        let c_env: Vec<CString> = self.cfg.env.iter().map(|s| cstring(s)).collect();
        let c_cwd = CString::new(host_cwd.clone()).map_err(|_| "bad cwd".to_string())?;
        let c_prog_raw =
            CString::new(guest_path.clone()).map_err(|_| "bad guest program path".to_string())?;

        let pid = do_fork().map_err(|e| format!("fork failed: errno {e}"))?;
        if pid == 0 {
            // ── child ──
            unsafe {
                if let StdioMode::Pty(slave) = self.cfg.stdio {
                    setsid();
                    ioctl(slave, TIOCSCTTY, 0usize);
                    dup2(slave, 0);
                    dup2(slave, 1);
                    dup2(slave, 2);
                    if slave > 2 {
                        close(slave);
                    }
                }
                // cwd must be the host-side rootfs path; it is set before
                // tracing begins so the tracer never sees this chdir.
                chdir(c_cwd.as_ptr());
                if ptrace_simple(PTRACE_TRACEME, 0, 0, 0) < 0 {
                    _exit(126);
                }
                kill(getpid(), SIGSTOP);
                // The tracer resumes us here; this execve is intercepted on
                // its entry stop and rewritten for the host kernel.
                {
                    let mut av: Vec<*const std::os::raw::c_char> =
                        c_args.iter().map(|s| s.as_ptr()).collect();
                    av.push(std::ptr::null());
                    let mut ev: Vec<*const std::os::raw::c_char> =
                        c_env.iter().map(|s| s.as_ptr()).collect();
                    ev.push(std::ptr::null());
                    raw_execve(c_prog_raw.as_ptr(), av.as_ptr(), ev.as_ptr());
                }
                // exec failed: the tracer sees the failed execve and reports it.
                _exit(127);
            }
        }

        // ── parent / tracer ──
        self.main_pid = pid;
        // The child stops inside its own `kill(SIGSTOP)` syscall (a
        // signal-delivery-stop), so the first syscall stop we observe after
        // resuming is that syscall's *exit*. Start in_syscall=true.
        self.states.insert(
            pid,
            Tracee {
                in_syscall: true,
                ..Tracee::default()
            },
        );

        let mut status: i32 = 0;
        let r = unsafe { waitpid(pid, &mut status, 0) };
        if r < 0 {
            return Err(format!("waitpid(initial) failed: errno {}", errno()));
        }
        if !wifstopped(status) {
            // Child died before it could be traced (exec setup failure).
            return Err("guest child exited before tracing started".into());
        }

        let opts: usize = (PTRACE_O_TRACESYSGOOD
            | PTRACE_O_TRACEEXEC
            | PTRACE_O_TRACECLONE
            | PTRACE_O_TRACEFORK
            | PTRACE_O_TRACEVFORK
            | PTRACE_O_EXITKILL) as usize;
        let r = ptrace_simple(PTRACE_SETOPTIONS, pid, 0, opts);
        if r < 0 {
            let e = errno();
            self.log(format!("PTRACE_SETOPTIONS failed: errno {e}"));
            return Err(format!(
                "ptrace is not permitted here (PTRACE_SETOPTIONS errno {e}); \
                 Runyx requires a kernel/process configuration that allows tracing its own children"
            ));
        }

        push_syscall(pid, 0);

        let mut main_exit: Option<(i32, Option<i32>)> = None;

        loop {
            let mut status: i32 = 0;
            let wpid = unsafe { waitpid(-1, &mut status, __WALL) };
            if wpid < 0 {
                let e = errno();
                if e == EINTR {
                    continue;
                }
                if e == ECHILD {
                    break;
                }
                self.log(format!("waitpid error: errno {e}"));
                break;
            }

            if wifexited(status) {
                let code = wexitstatus(status);
                self.states.remove(&wpid);
                if wpid == pid {
                    main_exit = Some((code, None));
                }
                continue;
            }
            if wifsignaled(status) {
                let sig = wtermsig(status);
                self.states.remove(&wpid);
                if wpid == pid {
                    main_exit = Some((128 + sig, Some(sig)));
                }
                continue;
            }
            if !wifstopped(status) {
                continue;
            }

            let sig = wstopsig(status);
            let event = ptrace_event(status);

            if sig == (SIGTRAP | 0x80) {
                // syscall entry or exit stop
                let mut regs = match read_regs(wpid) {
                    Ok(r) => r,
                    Err(e) => {
                        self.log(format!("read_regs({wpid}) failed: errno {e}"));
                        push_syscall(wpid, 0);
                        continue;
                    }
                };
                let entry = match get_syscall_info(wpid) {
                    Some((is_entry, _)) => is_entry,
                    None => match self.states.get(&wpid) {
                        Some(t) => !t.in_syscall,
                        None => {
                            self.states.insert(wpid, Tracee::default());
                            true
                        }
                    },
                };
                if entry {
                    let nr = regs.nr as u32;
                    let info = syscall_info(self.arch, nr);
                    if let Some(t) = self.states.get_mut(&wpid) {
                        t.in_syscall = true;
                        t.nr = nr;
                        t.handler = info.handler;
                        t.scratch_slot = 0;
                        t.link_args = None;
                    } else {
                        let t = Tracee {
                            in_syscall: true,
                            nr,
                            handler: info.handler,
                            ..Default::default()
                        };
                        self.states.insert(wpid, t);
                    }
                    if info.handler != Handler::Pass {
                        self.on_syscall_entry(wpid, &mut regs, nr, info.name, info.handler);
                    }
                } else {
                    let (handler, nr) = match self.states.get_mut(&wpid) {
                        Some(t) => {
                            t.in_syscall = false;
                            (t.handler, t.nr)
                        }
                        None => (Handler::Pass, 0),
                    };
                    self.on_syscall_exit(wpid, &mut regs, nr, handler);
                }
                push_syscall(wpid, 0);
                continue;
            }

            if event != 0 {
                match event {
                    PTRACE_EVENT_FORK | PTRACE_EVENT_VFORK | PTRACE_EVENT_CLONE => {
                        let mut msg: usize = 0;
                        let r = ptrace_simple(
                            PTRACE_GETEVENTMSG,
                            wpid,
                            0,
                            &mut msg as *mut usize as usize,
                        );
                        if r == 0 && msg != 0 {
                            let newpid = msg as i32;
                            self.states.entry(newpid).or_default();
                        }
                        push_syscall(wpid, 0);
                    }
                    PTRACE_EVENT_EXEC => {
                        // After the exec event the syscall-exit stop of execve follows.
                        if let Some(t) = self.states.get_mut(&wpid) {
                            t.in_syscall = true;
                        }
                        push_syscall(wpid, 0);
                    }
                    PTRACE_EVENT_VFORK_DONE | PTRACE_EVENT_EXIT | PTRACE_EVENT_SECCOMP => {
                        push_syscall(wpid, 0);
                    }
                    _ => {
                        push_syscall(wpid, 0);
                    }
                }
                continue;
            }

            // ── signal-delivery-stop ──
            if sig == runyx_sys::SIGSYS {
                // Android seccomp may trap privileged syscalls with SIGSYS
                // before the ptrace syscall-entry stop fires. Read the
                // seccomp siginfo and emulate the syscall in userspace.
                let mut si = [0u8; 128];
                let r = unsafe {
                    runyx_sys::ptrace(
                        0x4202, /* PTRACE_GETSIGINFO */
                        wpid,
                        0,
                        &mut si as *mut _ as usize,
                    )
                };
                if r == 0 {
                    let code = i32::from_le_bytes([si[8], si[9], si[10], si[11]]);
                    let scno = u32::from_le_bytes([si[24], si[25], si[26], si[27]]);
                    self.log(format!(
                        "SIGSYS pid={wpid} si_code={code} si_syscall={scno}"
                    ));
                    if code == 1
                    /* SYS_SECCOMP */
                    {
                        // The syscall was trapped by seccomp. Swallow the
                        // signal and let the normal syscall stops run; the
                        // exit path turns the failure into success where
                        // root is simulated.
                        push_syscall(wpid, 0);
                        continue;
                    }
                }
            }
            if sig == SIGSTOP || sig == SIGTRAP {
                // Stray stop (initial stop of a fresh clone child, or a
                // legacy exec trap): never forward SIGTRAP/SIGSTOP blindly.
                self.states.entry(wpid).or_default();
                push_syscall(wpid, 0);
                continue;
            }

            let is_job_ctl = matches!(sig, SIGTSTP | SIGTTIN | SIGTTOU | SIGSTOP);
            let was_job_stopped = self
                .states
                .get(&wpid)
                .map(|t| t.job_stopped)
                .unwrap_or(false);
            if is_job_ctl {
                if was_job_stopped {
                    // group-stop notification: resume tracing without re-injecting.
                    push_syscall(wpid, 0);
                } else {
                    if let Some(t) = self.states.get_mut(&wpid) {
                        t.job_stopped = true;
                    }
                    push_syscall(wpid, sig);
                }
                continue;
            }
            if sig == SIGCONT {
                if let Some(t) = self.states.get_mut(&wpid) {
                    t.job_stopped = false;
                }
                push_syscall(wpid, sig);
                continue;
            }
            // Ordinary signal: deliver to the guest.
            push_syscall(wpid, sig);
        }

        // Retire any surviving background tracees once the main process is gone.
        let leftovers: Vec<i32> = self.states.keys().copied().collect();
        for p in leftovers {
            kill_c(p, SIGKILL);
        }
        loop {
            let mut status = 0;
            let r = unsafe { waitpid(-1, &mut status, __WALL | WNOHANG) };
            if r <= 0 {
                break;
            }
        }

        let (exit_code, signaled) = main_exit.unwrap_or((0, None));
        Ok(RunResult {
            exit_code,
            signaled,
            main_pid: pid,
            notes: std::mem::take(&mut self.notes),
        })
    }

    // ── syscall entry ──────────────────────────────────────────────────────

    fn on_syscall_entry(
        &mut self,
        pid: i32,
        regs: &mut Regs,
        nr: u32,
        name: &'static str,
        handler: Handler,
    ) {
        match handler {
            Handler::Pass => {}
            Handler::Path {
                dirfd,
                path,
                follow,
                flags,
                fake_on_eperm,
            } => {
                let _ = fake_on_eperm;
                self.translate_path_arg(pid, regs, dirfd, path, follow, flags, name);
                let _ = nr;
            }
            Handler::Path2 {
                dirfd1,
                path1,
                dirfd2,
                path2,
            } => {
                // linkat/renameat never dereference the source's final symlink
                // unless AT_SYMLINK_FOLLOW is passed; resolving it would rename
                // the link target instead of the link staging file (breaks apk
                // commits of symlinks such as terminfo entries).
                let follow_src = if name == "linkat" {
                    (regs.arg(4) as u32) & 0x400 != 0
                } else {
                    false
                };
                self.translate_path_arg(pid, regs, dirfd1, path1, follow_src, None, name);
                self.translate_path_arg(pid, regs, dirfd2, path2, false, None, name);
                if name == "linkat" {
                    let a = read_cstring(pid, regs.arg(path1 as usize), 4096).unwrap_or_default();
                    let b = read_cstring(pid, regs.arg(path2 as usize), 4096).unwrap_or_default();
                    if let Some(t) = self.states.get_mut(&pid) {
                        t.link_args = Some((a, b));
                    }
                }
            }
            Handler::Symlink {
                target,
                dirfd,
                path,
            } => {
                self.handle_symlink(pid, regs, target, dirfd, path);
            }
            Handler::Exec {
                dirfd,
                path,
                argv,
                envp,
            } => {
                self.handle_exec(pid, regs, dirfd, path, argv, envp);
            }
            Handler::Chdir { path } => {
                self.translate_path_arg(pid, regs, None, path, true, None, name);
            }
            Handler::Getcwd => {
                if let Some(t) = self.states.get_mut(&pid) {
                    t.aux = regs.arg(0);
                }
            }
            Handler::GetUid => {}
            Handler::SetUid => {
                let a0 = regs.arg(0) as i64;
                let a1 = regs.arg(1) as i64;
                let a2 = regs.arg(2) as i64;
                if let Some(t) = self.states.get_mut(&pid) {
                    let upd = |v: i64, cur: u32| if v < 0 { cur } else { v as u32 };
                    match name {
                        "setuid" | "setresuid" | "setreuid" => {
                            if name == "setuid" {
                                t.sim_uid = a0 as u32;
                            } else if name == "setreuid" {
                                t.sim_uid = upd(a0, t.sim_uid);
                                t.sim_uid = upd(a1, t.sim_uid);
                            } else {
                                t.sim_uid = upd(a0, t.sim_uid);
                                t.sim_uid = upd(a1, t.sim_uid);
                                t.sim_uid = upd(a2, t.sim_uid);
                            }
                        }
                        "setgid" | "setresgid" | "setregid" => {
                            if name == "setgid" {
                                t.sim_gid = a0 as u32;
                            } else if name == "setregid" {
                                t.sim_gid = upd(a0, t.sim_gid);
                                t.sim_gid = upd(a1, t.sim_gid);
                            } else {
                                t.sim_gid = upd(a0, t.sim_gid);
                                t.sim_gid = upd(a1, t.sim_gid);
                                t.sim_gid = upd(a2, t.sim_gid);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Handler::GetGroups => {}
            Handler::GetResId { .. } => {}
            Handler::Chown {
                dirfd,
                path,
                follow,
                flags,
            } => {
                self.translate_path_arg(pid, regs, dirfd, path, follow, flags, name);
            }
            Handler::Chroot { path } => {
                // Translate for consistency, but never chroot the host process.
                self.translate_path_arg(pid, regs, None, path, true, None, name);
            }
            Handler::Mknod { dirfd, path } => {
                self.translate_path_arg(pid, regs, dirfd, path, false, None, name);
            }
            Handler::SetSystem => {}
            Handler::StatFs { path } => {
                self.translate_path_arg(pid, regs, None, path, true, None, name);
            }
        }
    }

    fn on_syscall_exit(&mut self, pid: i32, regs: &mut Regs, _nr: u32, handler: Handler) {
        let _ = _nr;
        let mut ret = regs.ret as i64;
        // Some Android app sandboxes deny hardlink creation (SELinux/EACCES).
        // Fall back to an exclusive byte-copy so dpkg/apk backups and database
        // commits still work.
        if matches!(handler, Handler::Path2 { .. })
            && (ret == -(EACCES as i64) || ret == -(EPERM as i64))
        {
            let args = self.states.get(&pid).and_then(|t| t.link_args.clone());
            if let Some((src, dst)) = args {
                let newret = emulate_link(pid, &src, &dst);
                ret = newret;
                regs.set_ret(newret as u64);
                let _ = write_regs(pid, regs);
                self.log(format!(
                    "linkat fallback copy {} -> {} ret={}",
                    String::from_utf8_lossy(&src),
                    String::from_utf8_lossy(&dst),
                    newret
                ));
            }
        }
        if matches!(handler, Handler::Exec { .. }) {
            let exe = fs::read_link(format!("/proc/{pid}/exe")).ok();
            let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
            let first: Vec<&str> = maps.lines().take(4).collect();
            let _ = (&exe, &first);
        }
        match handler {
            Handler::Getcwd => {
                if ret >= 0 {
                    let buf = self.states.get(&pid).map(|t| t.aux).unwrap_or(0);
                    self.fixup_getcwd(pid, regs, buf);
                }
            }
            Handler::GetUid => {
                if self.cfg.simulate_root {
                    let (u, g) = self
                        .states
                        .get(&pid)
                        .map(|t| (t.sim_uid, t.sim_gid))
                        .unwrap_or((0, 0));
                    let is_gid = match self.arch {
                        Arch::Aarch64 => _nr == 176 || _nr == 177,
                        Arch::X86_64 => _nr == 104 || _nr == 108,
                    };
                    regs.set_ret(if is_gid { g as u64 } else { u as u64 });
                    let _ = write_regs(pid, regs);
                }
            }
            Handler::GetGroups => {
                if self.cfg.simulate_root {
                    regs.set_ret(0);
                    let _ = write_regs(pid, regs);
                }
            }
            Handler::GetResId { gid } => {
                if self.cfg.simulate_root {
                    let (u, g) = self
                        .states
                        .get(&pid)
                        .map(|t| (t.sim_uid, t.sim_gid))
                        .unwrap_or((0, 0));
                    let val = if gid { g } else { u };
                    for i in 0..3 {
                        let p = regs.arg(i);
                        if p != 0 {
                            let _ = write_bytes(pid, p, &val.to_le_bytes());
                        }
                    }
                    regs.set_ret(0);
                    let _ = write_regs(pid, regs);
                }
            }
            Handler::SetUid | Handler::SetSystem | Handler::Chroot { .. } => {
                if self.cfg.simulate_root {
                    regs.set_ret(0);
                    let _ = write_regs(pid, regs);
                }
            }
            Handler::Chown { .. } => {
                if self.cfg.simulate_root {
                    regs.set_ret(0);
                    let _ = write_regs(pid, regs);
                }
            }
            Handler::Mknod { .. } => {
                if self.cfg.simulate_root {
                    regs.set_ret(0);
                    let _ = write_regs(pid, regs);
                }
            }
            Handler::Path {
                fake_on_eperm: true,
                ..
            } => {
                if self.cfg.simulate_root && ret == -(EPERM as i64) {
                    regs.set_ret(0);
                    let _ = write_regs(pid, regs);
                }
            }
            _ => {}
        }
    }

    // ── path translation helpers ───────────────────────────────────────────

    fn guest_cwd(&self, pid: i32) -> Vec<u8> {
        let host = match kernel_path(&format!("/proc/{pid}/cwd")) {
            Some(p) => p,
            None => return b"/".to_vec(),
        };
        self.mapper
            .host_to_guest(&host)
            .unwrap_or_else(|| b"/".to_vec())
    }

    /// Guest base directory for a path argument: either AT_FDCWD / none (cwd)
    /// or an open directory descriptor.
    fn base_for_dirfd(&self, pid: i32, regs: &Regs, dirfd: Option<u8>) -> Option<Vec<u8>> {
        let dfd = match dirfd {
            None => return Some(self.guest_cwd(pid)),
            Some(i) => regs.arg(i as usize) as i32,
        };
        if dfd == AT_FDCWD {
            return Some(self.guest_cwd(pid));
        }
        if dfd < 0 {
            return None;
        }
        let host = kernel_path(&format!("/proc/{pid}/fd/{dfd}"))?;
        self.mapper.host_to_guest(&host)
    }

    /// Translate one path argument in place. Returns false (and leaves the
    /// argument untouched) if it cannot be translated, so the kernel returns
    /// its own error naturally.
    #[allow(clippy::too_many_arguments)]
    fn translate_path_arg(
        &mut self,
        pid: i32,
        regs: &mut Regs,
        dirfd: Option<u8>,
        path_arg: u8,
        follow: bool,
        flags_arg: Option<u8>,
        name: &'static str,
    ) -> bool {
        let ptr = regs.arg(path_arg as usize);
        if ptr == 0 {
            return false;
        }
        let path = match read_cstring(pid, ptr, 4096) {
            Ok(p) => p,
            Err(_) => return false, // let the kernel report EFAULT
        };
        // Host-runner/loader paths (outside the guest rootfs) are passed
        // through untouched so the runner can inspect itself.
        if self.host_runner.is_some()
            && (path.starts_with(b"/data/app/")
                || path.starts_with(b"/data/user/0/")
                || path.starts_with(b"/data/data/"))
        {
            return false;
        }
        let _ = flags_arg;
        let base = match self.base_for_dirfd(pid, regs, dirfd) {
            Some(b) => b,
            None => return false,
        };
        let host = match self.mapper.translate(&base, &path, follow) {
            Ok(h) => h,
            Err(e) => {
                // Make the kernel see the original guest path (which exists on
                // the host only by accident); returning here with ELOOP/ENOENT
                // is handled by pointing at an impossible path.
                if e == ELOOP {
                    self.log(format!(
                        "{name}({}) -> ELOOP",
                        String::from_utf8_lossy(&path)
                    ));
                    if let Some(np) = self.write_scratch(pid, regs, b"/nonexistent/runyx-eloop\0") {
                        regs.set_arg(path_arg as usize, np);
                        let _ = write_regs(pid, regs);
                    }
                }
                return false;
            }
        };
        self.log(format!(
            "{name}({}) -> {} [follow={} flags={:?}]",
            String::from_utf8_lossy(&path),
            String::from_utf8_lossy(&host),
            follow,
            flags_arg.map(|fa| regs.arg(fa as usize) as i32)
        ));
        let mut buf = host.clone();
        buf.push(0);
        if let Some(newptr) = self.write_scratch(pid, regs, &buf) {
            regs.set_arg(path_arg as usize, newptr);
            let _ = write_regs(pid, regs);
            true
        } else {
            self.log(format!("{name}: no scratch space for translated path"));
            false
        }
    }

    fn handle_symlink(
        &mut self,
        pid: i32,
        regs: &mut Regs,
        target_arg: u8,
        dirfd: Option<u8>,
        path_arg: u8,
    ) {
        // Read the target; if it is an absolute guest path, rewrite it to a
        // relative path so that the host kernel resolves it inside the rootfs.
        let tptr = regs.arg(target_arg as usize);
        let link_ptr = regs.arg(path_arg as usize);
        if tptr == 0 || link_ptr == 0 {
            return;
        }
        let target = match read_cstring(pid, tptr, 4096) {
            Ok(t) => t,
            Err(_) => return,
        };
        let link = match read_cstring(pid, link_ptr, 4096) {
            Ok(l) => l,
            Err(_) => return,
        };
        let base = match self.base_for_dirfd(pid, regs, dirfd) {
            Some(b) => b,
            None => return,
        };

        // Rewrite absolute target to relative (link lives inside the rootfs).
        if target.starts_with(b"/") {
            let link_guest_abs = self.mapper.normalize_guest(&base, &link);
            let parent_dir = match link_guest_abs.iter().rposition(|&b| b == b'/') {
                Some(pos) => &link_guest_abs[..pos.max(1)],
                None => b"/".as_slice(),
            };
            let rel = PathMapper::relative_guest(parent_dir, &target);
            let mut buf = rel.clone();
            buf.push(0);
            if let Some(np) = self.write_scratch(pid, regs, &buf) {
                regs.set_arg(target_arg as usize, np);
                self.log(format!(
                    "symlink target {} -> {}",
                    String::from_utf8_lossy(&target),
                    String::from_utf8_lossy(&rel)
                ));
            }
        }
        // Translate the link path (do not follow the final component).
        self.translate_path_arg(pid, regs, dirfd, path_arg, false, None, "symlink");
    }

    // ── execve handling ────────────────────────────────────────────────────

    fn handle_exec(
        &mut self,
        pid: i32,
        regs: &mut Regs,
        dirfd: Option<u8>,
        path_arg: u8,
        argv_arg: u8,
        envp_arg: u8,
    ) {
        let envp_ptr = regs.arg(envp_arg as usize);
        let ptr = regs.arg(path_arg as usize);
        if ptr == 0 {
            return;
        }
        let path = match read_cstring(pid, ptr, 4096) {
            Ok(p) => p,
            Err(_) => return,
        };
        let base = match self.base_for_dirfd(pid, regs, dirfd) {
            Some(b) => b,
            None => return,
        };
        let guest_abs = self.mapper.normalize_guest(&base, &path);
        let argv = match read_str_array(pid, regs.arg(argv_arg as usize)) {
            Ok(a) => a,
            Err(_) => return,
        };

        let plan = match self.build_exec_plan(&guest_abs, &argv) {
            Ok(p) => p,
            Err(code) => {
                // Force a natural failure by pointing execve at a non-accessible path.
                let fail_path = format!("/nonexistent/runyx-exec-fail-{code}");
                let mut buf = fail_path.into_bytes();
                buf.push(0);
                if let Some(np) = self.write_scratch(pid, regs, &buf) {
                    regs.set_arg(path_arg as usize, np);
                    let _ = write_regs(pid, regs);
                }
                return;
            }
        };

        let filename = plan.host_path.clone();
        let argv_bytes = plan.argv.clone();
        let mut env_bytes = read_str_array(pid, envp_ptr).unwrap_or_default();
        env_bytes.extend(plan.env_add.iter().cloned());
        // Build blob: filename + argv strings + argv pointer table + env.
        let scratch_base = match self.scratch_base(pid, regs) {
            Some(b) => b,
            None => return,
        };
        let blob = match layout_exec_blob(scratch_base, &filename, &argv_bytes, &env_bytes) {
            Some(b) => b,
            None => return,
        };
        if write_bytes(pid, scratch_base, &blob.bytes).is_err() {
            self.log("exec: failed to write exec blob to guest memory".into());
            return;
        }
        let filename_ptr = scratch_base;
        let argv_ptr = scratch_base + blob.argv_table_offset as u64;
        let envp_new_ptr = scratch_base + blob.envp_table_offset as u64;

        regs.set_arg(path_arg as usize, filename_ptr);
        regs.set_arg(argv_arg as usize, argv_ptr);
        regs.set_arg(envp_arg as usize, envp_new_ptr);
        let wr = write_regs(pid, regs);
        let back = read_cstring(pid, filename_ptr, 512).unwrap_or_default();
        let _ = (&wr, &back, &blob);

        self.log(format!(
            "execve({}) -> host {} [{}]",
            String::from_utf8_lossy(&guest_abs),
            String::from_utf8_lossy(&filename),
            plan.kind
        ));
    }

    /// Decide what the host kernel should execute for a guest executable and
    /// with which argv.
    fn build_exec_plan(&self, guest_abs: &[u8], argv: &[Vec<u8>]) -> Result<ExecPlan, i32> {
        let mut pending_guest = guest_abs.to_vec();
        let mut argv: Vec<Vec<u8>> = argv.to_vec();
        // Shebang expansion depth guard.
        for _depth in 0..4 {
            let host = self.mapper.translate(b"/", &pending_guest, true)?;
            let head = read_file_head(&host, 8192).map_err(|_| ENOENT)?;
            match inspect(&head) {
                ExecutableKind::Script(sb) => {
                    let interp_abs = self.mapper.normalize_guest(b"/", sb.interpreter.as_bytes());
                    let mut new_argv: Vec<Vec<u8>> = vec![interp_abs.clone()];
                    if let Some(opt) = sb.optional_arg {
                        new_argv.push(opt.into_bytes());
                    }
                    new_argv.push(pending_guest.clone()); // script path (guest)
                    if argv.len() > 1 {
                        new_argv.extend(argv[1..].iter().cloned());
                    }
                    argv = new_argv;
                    pending_guest = interp_abs;
                    continue;
                }
                ExecutableKind::Elf(info) => {
                    if let Some(interp) = info.interp.clone() {
                        if !info.class64 || !info.little_endian {
                            return Err(ENOEXEC);
                        }
                        let want = match self.arch {
                            Arch::Aarch64 => 183u16,
                            Arch::X86_64 => 62u16,
                        };
                        if info.machine != want {
                            return Err(ENOEXEC);
                        }
                        let interp_abs = self.mapper.normalize_guest(b"/", interp.as_bytes());
                        if let Some(runner) = &self.host_runner {
                            // Host-kernel exec of app-data files is refused;
                            // go through the host ELF-loader shim. Paths remain
                            // guest paths and are translated by this tracer.
                            let is_glibc = interp.contains("ld-linux") || interp.contains("ld.so");
                            let mut runner_argv: Vec<Vec<u8>> = vec![interp_abs.clone()];
                            if is_glibc {
                                runner_argv.push(b"--argv0".to_vec());
                                runner_argv.push(
                                    argv.first()
                                        .cloned()
                                        .unwrap_or_else(|| pending_guest.clone()),
                                );
                                runner_argv.push(pending_guest.clone());
                                runner_argv.extend(argv.iter().skip(1).cloned());
                            } else {
                                runner_argv.push(pending_guest.clone());
                                runner_argv.extend(argv.iter().skip(1).cloned());
                            }
                            let mut env_add = Vec::new();
                            let mut kv = b"CORTEX_REAL_EXE=".to_vec();
                            kv.extend_from_slice(&pending_guest);
                            env_add.push(kv);
                            return Ok(ExecPlan {
                                host_path: runner.clone().into_bytes(),
                                argv: runner_argv,
                                env_add,
                                kind: "host-runner",
                            });
                        }
                        let host_loader = self.mapper.translate(b"/", &interp_abs, true)?;
                        if !std::path::Path::new(std::ffi::OsStr::from_bytes(&host_loader)).exists()
                        {
                            return Err(ENOENT);
                        }
                        // Dynamic loader trampoline: exec the guest's own
                        // loader directly, pointing it at the guest program.
                        let is_glibc = interp.contains("ld-linux") || interp.contains("ld.so");
                        let mut loader_argv: Vec<Vec<u8>> = vec![interp_abs.clone()];
                        if is_glibc {
                            loader_argv.push(b"--argv0".to_vec());
                            loader_argv.push(
                                argv.first()
                                    .cloned()
                                    .unwrap_or_else(|| pending_guest.clone()),
                            );
                            loader_argv.push(pending_guest.clone());
                            loader_argv.extend(argv.iter().skip(1).cloned());
                        } else {
                            // musl: ldso <program> [args...]
                            loader_argv.push(pending_guest.clone());
                            loader_argv.extend(argv.iter().skip(1).cloned());
                        }
                        return Ok(ExecPlan {
                            host_path: host_loader,
                            argv: loader_argv,
                            env_add: Vec::new(),
                            kind: "loader-trampoline",
                        });
                    }
                    if let Some(runner) = &self.host_runner {
                        let mut runner_argv: Vec<Vec<u8>> = vec![b"--direct".to_vec()];
                        runner_argv.extend(argv.iter().cloned());
                        // No interpreter: the host runner loads the static ELF directly.
                        let mut a: Vec<Vec<u8>> = vec![b"/".to_vec(), b"--argv0".to_vec()];
                        a.push(
                            argv.first()
                                .cloned()
                                .unwrap_or_else(|| pending_guest.clone()),
                        );
                        a.push(pending_guest.clone());
                        a.extend(argv.iter().skip(1).cloned());
                        let _ = runner_argv;
                        return Ok(ExecPlan {
                            host_path: runner.clone().into_bytes(),
                            argv: a,
                            env_add: Vec::new(),
                            kind: "host-runner-static",
                        });
                    }
                    return Ok(ExecPlan {
                        host_path: host,
                        argv,
                        env_add: Vec::new(),
                        kind: "static-elf",
                    });
                }
                ExecutableKind::Other => {
                    return Ok(ExecPlan {
                        host_path: host,
                        argv,
                        env_add: Vec::new(),
                        kind: "direct",
                    });
                }
            }
        }
        Err(ELOOP)
    }

    fn fixup_getcwd(&mut self, pid: i32, regs: &mut Regs, buf_ptr: u64) {
        let _ = regs;
        let size = 4096usize;
        if buf_ptr == 0 {
            return;
        }
        let raw = match read_bytes(pid, buf_ptr, size.min(4096)) {
            Ok(b) => b,
            Err(_) => return,
        };
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let host = &raw[..end];
        if let Some(guest) = self.mapper.host_to_guest(host) {
            let mut out = guest.clone();
            out.push(0);
            if out.len() <= size {
                let _ = write_bytes(pid, buf_ptr, &out);
                self.log(format!("getcwd -> {}", String::from_utf8_lossy(&guest)));
            }
        }
    }

    // ── memory helpers ─────────────────────────────────────────────────────

    fn scratch_base(&self, pid: i32, regs: &Regs) -> Option<u64> {
        let _ = pid;
        let sp = regs.sp;
        if sp < 0x9000 {
            return None;
        }
        // Below the current stack pointer, outside any live frame.
        Some((sp - 32768) & !0xf)
    }

    fn write_scratch(&mut self, pid: i32, regs: &Regs, data: &[u8]) -> Option<u64> {
        if data.len() > 4096 {
            return None;
        }
        let sp = regs.sp;
        if sp < 0x6000 {
            return None;
        }
        // Below the current stack pointer: slots of 4224 bytes starting at
        // sp-16384, plus the exec blob at sp-32768 (disjoint ranges).
        let mut slot = self.states.get(&pid).map(|t| t.scratch_slot).unwrap_or(0);
        loop {
            let base = ((sp - 16384) & !0xf) + (slot as u64) * 4224;
            if base + 4224 > sp {
                return None;
            }
            if write_bytes(pid, base, data).is_ok() {
                if let Some(t) = self.states.get_mut(&pid) {
                    t.scratch_slot = t.scratch_slot.max(slot + 1);
                }
                return Some(base);
            }
            slot += 1;
            if slot > 3 {
                return None;
            }
        }
    }
}

/// Emulate a failed linkat by creating an exclusive copy of the source.
fn emulate_link(pid: i32, src: &[u8], dst: &[u8]) -> i64 {
    use std::io::{Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let src_s = String::from_utf8_lossy(src).into_owned();
    // Resolve tracee-relative /proc/self/fd/N references to that tracee's fd.
    let real_src = if let Some(rest) = src_s.strip_prefix("/proc/self/fd/") {
        format!("/proc/{pid}/fd/{rest}").into_bytes()
    } else {
        src.to_vec()
    };
    let src_path = std::path::Path::new(std::ffi::OsStr::from_bytes(&real_src));
    let dst_path = std::path::Path::new(std::ffi::OsStr::from_bytes(dst));
    if dst_path.exists() {
        return -(EEXIST as i64);
    }
    let meta = match fs::metadata(src_path) {
        Ok(m) => m,
        Err(e) => return -(e.raw_os_error().unwrap_or(ENOENT) as i64),
    };
    if !meta.is_file() {
        return -(EPERM as i64);
    }
    let mut input = match fs::File::open(src_path) {
        Ok(f) => f,
        Err(e) => return -(e.raw_os_error().unwrap_or(EACCES) as i64),
    };
    let mut output = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst_path)
    {
        Ok(f) => f,
        Err(e) => return -(e.raw_os_error().unwrap_or(EACCES) as i64),
    };
    let mut buf = [0u8; 65536];
    loop {
        let n = match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => return -(EIO as i64),
        };
        if output.write_all(&buf[..n]).is_err() {
            return -(EIO as i64);
        }
    }
    let _ = fs::set_permissions(
        dst_path,
        fs::Permissions::from_mode(meta.permissions().mode()),
    );
    0
}

/// Kernel-visible target of a procfs symlink, bypassing host LD_PRELOAD path
/// virtualization: open the link, then read /proc/self/fd/N.
fn kernel_path(link: &str) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;
    let f = fs::File::open(link).ok()?;
    let real = fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd())).ok()?;
    Some(real.as_os_str().as_bytes().to_vec())
}

/// Resolve a directory to the kernel-visible path using /proc/self/fd.
fn resolve_real_path(p: &str) -> String {
    let f = match fs::File::open(p) {
        Ok(f) => f,
        Err(_) => return p.to_string(),
    };
    use std::os::unix::io::AsRawFd;
    let link = format!("/proc/self/fd/{}", f.as_raw_fd());
    match fs::read_link(&link) {
        Ok(real) => real.to_string_lossy().into_owned(),
        Err(_) => p.to_string(),
    }
}

struct ExecPlan {
    host_path: Vec<u8>,
    argv: Vec<Vec<u8>>,
    /// Extra "K=V" entries appended to the guest environment for this exec.
    env_add: Vec<Vec<u8>>,
    kind: &'static str,
}

struct BlobLayout {
    bytes: Vec<u8>,
    argv_table_offset: usize,
    envp_table_offset: usize,
}

/// Lay out: [filename\0][argv strings][argv ptrs + NULL][env strings][env ptrs + NULL].
fn layout_exec_blob(
    base: u64,
    filename: &[u8],
    argv: &[Vec<u8>],
    env: &[Vec<u8>],
) -> Option<BlobLayout> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(filename);
    out.push(0);
    let mut argv_ptrs: Vec<u64> = Vec::with_capacity(argv.len());
    for a in argv {
        argv_ptrs.push(base + out.len() as u64);
        out.extend_from_slice(a);
        out.push(0);
    }
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let argv_table_offset = out.len();
    for p in &argv_ptrs {
        out.extend_from_slice(&p.to_le_bytes());
    }
    out.extend_from_slice(&0u64.to_le_bytes());
    let mut env_ptrs: Vec<u64> = Vec::with_capacity(env.len());
    for e in env {
        env_ptrs.push(base + out.len() as u64);
        out.extend_from_slice(e);
        out.push(0);
    }
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let envp_table_offset = out.len();
    for p in &env_ptrs {
        out.extend_from_slice(&p.to_le_bytes());
    }
    out.extend_from_slice(&0u64.to_le_bytes());
    // The scratch window is limited; keep the table compact.
    if out.len() > 16384 {
        return None;
    }
    Some(BlobLayout {
        bytes: out,
        argv_table_offset,
        envp_table_offset,
    })
}

// ── low-level ptrace memory + process helpers ───────────────────────────────

use std::os::unix::ffi::OsStrExt;

/// PTRACE_GET_SYSCALL_INFO (Linux >= 5.3). Returns (is_entry, syscall_nr).
/// `None` if the kernel does not support the request.
fn get_syscall_info(pid: i32) -> Option<(bool, u32)> {
    // struct ptrace_syscall_info is 88 bytes; op=0..1, arch=4..8,
    // ip=8..16, sp=16..24, union at 24: entry.nr at 24, exit.rval at 24.
    let mut buf = [0u8; 88];
    let r = unsafe {
        ptrace(
            PTRACE_GET_SYSCALL_INFO,
            pid,
            buf.len(),
            buf.as_mut_ptr() as usize,
        )
    };
    if r <= 0 {
        return None;
    }
    let op = buf[0];
    let nr = u64::from_ne_bytes(buf[24..32].try_into().ok()?) as u32;
    match op {
        1 => Some((true, nr)),
        2 => Some((false, 0)),
        _ => None,
    }
}

fn push_syscall(pid: i32, sig: i32) {
    unsafe {
        ptrace(PTRACE_SYSCALL, pid, 0usize, sig as usize);
    }
}

fn read_bytes(pid: i32, addr: u64, len: usize) -> Result<Vec<u8>, i32> {
    let mut out = Vec::with_capacity(len);
    let mut cur = addr;
    let end = addr.saturating_add(len as u64);
    while cur < end {
        let aligned = cur & !7u64;
        let word = ptrace_word(PTRACE_PEEKDATA, pid, aligned as usize)?;
        let bytes = word.to_ne_bytes();
        let start = (cur - aligned) as usize;
        let take = std::cmp::min(8 - start, (end - cur) as usize);
        out.extend_from_slice(&bytes[start..start + take]);
        cur += take as u64;
    }
    Ok(out)
}

fn write_bytes(pid: i32, addr: u64, data: &[u8]) -> Result<(), i32> {
    let mut off = 0usize;
    let mut cur = addr;
    // Handle unaligned head by reading the existing aligned word.
    while off < data.len() {
        let aligned = cur & !7u64;
        let word_off = (cur - aligned) as usize;
        let take = std::cmp::min(8 - word_off, data.len() - off);
        let mut word = if word_off == 0 && take == 8 {
            0u64
        } else {
            ptrace_word(PTRACE_PEEKDATA, pid, aligned as usize).unwrap_or_default()
        };
        let mut bytes = word.to_ne_bytes();
        bytes[word_off..word_off + take].copy_from_slice(&data[off..off + take]);
        word = u64::from_ne_bytes(bytes);
        ptrace_write_word(pid, aligned as usize, word)?;
        off += take;
        cur += take as u64;
    }
    Ok(())
}

fn read_cstring(pid: i32, addr: u64, max: usize) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    let mut cur = addr;
    while out.len() < max {
        let chunk_len = std::cmp::min(64, max - out.len());
        let chunk = read_bytes(pid, cur, chunk_len)?;
        if let Some(pos) = chunk.iter().position(|&b| b == 0) {
            out.extend_from_slice(&chunk[..pos]);
            return Ok(out);
        }
        out.extend_from_slice(&chunk);
        cur += chunk_len as u64;
    }
    Err(ENAMETOOLONG)
}

fn read_str_array(pid: i32, addr: u64) -> Result<Vec<Vec<u8>>, i32> {
    let mut out = Vec::new();
    if addr == 0 {
        return Ok(out);
    }
    for i in 0..4096u64 {
        let raw = read_bytes(pid, addr + i * 8, 8)?;
        let ptr = u64::from_ne_bytes(raw.try_into().unwrap_or([0; 8]));
        if ptr == 0 {
            break;
        }
        out.push(read_cstring(pid, ptr, 4096)?);
    }
    Ok(out)
}

fn read_file_head(host_path: &[u8], n: usize) -> std::io::Result<Vec<u8>> {
    let mut f = fs::File::open(std::path::Path::new(std::ffi::OsStr::from_bytes(host_path)))?;
    let mut buf = vec![0u8; n];
    let mut total = 0usize;
    loop {
        match f.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(k) => {
                total += k;
                if total == n {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    buf.truncate(total);
    Ok(buf)
}

/// Convenience: build a default bind set for a rootfs.
/// /proc, /sys and /dev come from the host; /dev/shm gets a private tmp dir
/// under the rootfs. Distribution-agnostic, explicit, documented in
/// ARCHITECTURE.md.
pub fn default_binds(rootfs: &str) -> Vec<Binding> {
    vec![
        Binding::new("/proc", "/proc", false),
        Binding::new("/sys", "/sys", false),
        Binding::new("/dev", "/dev", true),
        Binding {
            guest: b"/dev/shm".to_vec(),
            host: format!("{rootfs}/dev/shm").into_bytes(),
            write: true,
        },
    ]
}
