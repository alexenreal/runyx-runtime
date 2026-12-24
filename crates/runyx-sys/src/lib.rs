//! Thin, hand-written FFI surface over the Linux/Android kernel interfaces that
//! Runyx needs (ptrace, waitpid, fork/exec, signal, pty, plant/process ops).
//!
//! Deliberately zero external dependencies so the runtime builds offline and
//! cross-compiles with nothing but a Rust toolchain.

#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CString};

// ── ptrace requests ─────────────────────────────────────────────────────────
pub const PTRACE_TRACEME: c_int = 0;
pub const PTRACE_PEEKDATA: c_int = 2;
pub const PTRACE_POKEDATA: c_int = 5;
pub const PTRACE_CONT: c_int = 7;
pub const PTRACE_KILL: c_int = 8;
pub const PTRACE_SINGLESTEP: c_int = 9;
pub const PTRACE_GETREGS: c_int = 12;
pub const PTRACE_SETREGS: c_int = 13;
pub const PTRACE_DETACH: c_int = 17;
pub const PTRACE_SYSCALL: c_int = 24;
pub const PTRACE_SETOPTIONS: c_int = 0x4200;
pub const PTRACE_GETEVENTMSG: c_int = 0x4201;
pub const PTRACE_GETREGSET: c_int = 0x4204;
pub const PTRACE_SETREGSET: c_int = 0x4205;
pub const PTRACE_LISTEN: c_int = 0x4208;
pub const PTRACE_GET_SYSCALL_INFO: c_int = 0x420e;

// ── ptrace options ──────────────────────────────────────────────────────────
pub const PTRACE_O_TRACESYSGOOD: c_ulong = 0x0000_0001;
pub const PTRACE_O_TRACEFORK: c_ulong = 0x0000_0002;
pub const PTRACE_O_TRACEVFORK: c_ulong = 0x0000_0004;
pub const PTRACE_O_TRACECLONE: c_ulong = 0x0000_0008;
pub const PTRACE_O_TRACEEXEC: c_ulong = 0x0000_0010;
pub const PTRACE_O_TRACEVFORKDONE: c_ulong = 0x0000_0020;
pub const PTRACE_O_TRACEEXIT: c_ulong = 0x0000_0040;
pub const PTRACE_O_EXITKILL: c_ulong = 0x0010_0000;

// ── ptrace events ───────────────────────────────────────────────────────────
pub const PTRACE_EVENT_FORK: c_uint = 1;
pub const PTRACE_EVENT_VFORK: c_uint = 2;
pub const PTRACE_EVENT_CLONE: c_uint = 3;
pub const PTRACE_EVENT_EXEC: c_uint = 4;
pub const PTRACE_EVENT_VFORK_DONE: c_uint = 5;
pub const PTRACE_EVENT_EXIT: c_uint = 6;
pub const PTRACE_EVENT_SECCOMP: c_uint = 7;
pub const PTRACE_EVENT_STOP: c_uint = 128;

// ── waitpid options / status helpers ────────────────────────────────────────
pub const WNOHANG: c_int = 1;
pub const __WALL: c_int = 0x4000_0000;
pub const __WNOTHREAD: c_int = 0x2000_0000;

#[inline]
pub fn wifexited(status: c_int) -> bool {
    (status & 0x7f) == 0
}
#[inline]
pub fn wexitstatus(status: c_int) -> c_int {
    (status >> 8) & 0xff
}
#[inline]
pub fn wifsignaled(status: c_int) -> bool {
    ((status & 0x7f) + 1) as i8 >> 1 > 0
}
#[inline]
pub fn wtermsig(status: c_int) -> c_int {
    status & 0x7f
}
#[inline]
pub fn wifstopped(status: c_int) -> bool {
    (status & 0xff) == 0x7f
}
#[inline]
pub fn wstopsig(status: c_int) -> c_int {
    (status >> 8) & 0xff
}
#[inline]
pub fn ptrace_event(status: c_int) -> c_uint {
    ((status >> 16) & 0xffff) as c_uint
}

// ── signals ─────────────────────────────────────────────────────────────────
pub const SIGHUP: c_int = 1;
pub const SIGINT: c_int = 2;
pub const SIGQUIT: c_int = 3;
pub const SIGILL: c_int = 4;
pub const SIGTRAP: c_int = 5;
pub const SIGABRT: c_int = 6;
pub const SIGBUS: c_int = 7;
pub const SIGFPE: c_int = 8;
pub const SIGKILL: c_int = 9;
pub const SIGUSR1: c_int = 10;
pub const SIGSEGV: c_int = 11;
pub const SIGUSR2: c_int = 12;
pub const SIGPIPE: c_int = 13;
pub const SIGALRM: c_int = 14;
pub const SIGTERM: c_int = 15;
pub const SIGSTKFLT: c_int = 16;
pub const SIGSYS: c_int = 31;
pub const SIGCHLD: c_int = 17;
pub const SIGCONT: c_int = 18;
pub const SIGSTOP: c_int = 19;
pub const SIGTSTP: c_int = 20;
pub const SIGTTIN: c_int = 21;
pub const SIGTTOU: c_int = 22;

pub const SIG_DFL: usize = 0;
pub const SIG_IGN: usize = 1;

// ── open flags / AT constants ───────────────────────────────────────────────
pub const O_RDONLY: c_int = 0;
pub const O_WRONLY: c_int = 1;
pub const O_RDWR: c_int = 2;
pub const O_CREAT: c_int = 0o100;
pub const O_EXCL: c_int = 0o200;
pub const O_TRUNC: c_int = 0o1000;
pub const O_APPEND: c_int = 0o2000;
pub const O_DIRECTORY: c_int = 0o200000;
pub const O_NOFOLLOW: c_int = 0o400000;
pub const O_CLOEXEC: c_int = 0o2000000;
pub const O_NOCTTY: c_int = 0o400;

pub const AT_FDCWD: c_int = -100;
pub const AT_SYMLINK_NOFOLLOW: c_int = 0x100;
pub const AT_REMOVEDIR: c_int = 0x200;
pub const AT_EMPTY_PATH: c_int = 0x1000;

pub const EPERM: c_int = 1;
pub const ENOENT: c_int = 2;
pub const EINTR: c_int = 4;
pub const EIO: c_int = 5;
pub const ENXIO: c_int = 6;
pub const E2BIG: c_int = 7;
pub const ENOEXEC: c_int = 8;
pub const EBADF: c_int = 9;
pub const ECHILD: c_int = 10;
pub const EAGAIN: c_int = 11;
pub const ENOMEM: c_int = 12;
pub const EACCES: c_int = 13;
pub const EFAULT: c_int = 14;
pub const EEXIST: c_int = 17;
pub const ENOTDIR: c_int = 20;
pub const EISDIR: c_int = 21;
pub const EINVAL: c_int = 22;
pub const EMFILE: c_int = 24;
pub const ENOSPC: c_int = 28;
pub const ESPIPE: c_int = 29;
pub const EROFS: c_int = 30;
pub const ENAMETOOLONG: c_int = 36;
pub const ENOSYS: c_int = 38;
pub const ENOTEMPTY: c_int = 39;
pub const ELOOP: c_int = 40;
pub const EOPNOTSUPP: c_int = 95;

// ioctl for PTY size / ctty
pub const TIOCGWINSZ: c_ulong = 0x5413;
pub const TIOCSWINSZ: c_ulong = 0x5414;
pub const TIOCSCTTY: c_ulong = 0x540E;
pub const TIOCSPTLCK: c_ulong = 0x4004_5431;
pub const TIOCGPTN: c_ulong = 0x8004_5430;

pub const SOL_SOCKET: c_int = 1;

// fcntl
pub const F_GETFD: c_int = 1;
pub const F_SETFD: c_int = 2;
pub const FD_CLOEXEC: c_int = 1;

// poll
pub const POLLIN: i16 = 1;
pub const POLLOUT: i16 = 4;
pub const POLLHUP: i16 = 0x10;
pub const POLLERR: i16 = 0x8;

// termios flags (Linux asm-generic values)
pub const IGNBRK: c_uint = 0o1;
pub const BRKINT: c_uint = 0o2;
pub const PARMRK: c_uint = 0o10;
pub const ISTRIP: c_uint = 0o40;
pub const INLCR: c_uint = 0o100;
pub const IGNCR: c_uint = 0o200;
pub const ICRNL: c_uint = 0o400;
pub const IXON: c_uint = 0o2000;
pub const OPOST: c_uint = 0o1;
pub const ECHO: c_uint = 0o10;
pub const ECHONL: c_uint = 0o100;
pub const ICANON: c_uint = 0o2;
pub const ISIG: c_uint = 0o1;
pub const IEXTEN: c_uint = 0o100000;
pub const CSIZE: c_uint = 0o60;
pub const PARENB: c_uint = 0o400;
pub const CS8: c_uint = 0o60;
pub const VMIN: c_int = 6;
pub const VTIME: c_int = 5;
pub const TCSANOW: c_int = 0;
pub const TCSAFLUSH: c_int = 2;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Termios {
    pub c_iflag: c_uint,
    pub c_oflag: c_uint,
    pub c_cflag: c_uint,
    pub c_lflag: c_uint,
    pub c_line: u8,
    pub c_cc: [u8; 32],
    pub c_ispeed: c_uint,
    pub c_ospeed: c_uint,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Winsize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

#[repr(C)]
pub struct IoVec {
    pub iov_base: *mut c_void,
    pub iov_len: usize,
}

#[repr(C)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

// ── register sets ───────────────────────────────────────────────────────────

/// aarch64 `struct user_pt_regs` — 34 u64 words.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Aarch64Regs {
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
}

/// x86_64 `struct user_regs_struct`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct X86Regs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub eflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ds: u64,
    pub es: u64,
    pub fs: u64,
    pub gs: u64,
}

pub const NT_PRSTATUS: c_ulong = 1;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SigSet {
    pub val: [u64; 16],
}
impl SigSet {
    pub fn empty() -> Self {
        SigSet { val: [0; 16] }
    }
}

extern "C" {
    #[cfg(not(target_os = "android"))]
    fn __errno_location() -> *mut c_int;
    #[cfg(target_os = "android")]
    fn __errno() -> *mut c_int;

    pub fn ptrace(request: c_int, ...) -> c_long;
    pub fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    pub fn fork() -> c_int;
    pub fn getpid() -> c_int;
    pub fn getppid() -> c_int;
    pub fn kill(pid: c_int, sig: c_int) -> c_int;
    pub fn execve(
        path: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;
    pub fn _exit(status: c_int) -> !;
    pub fn chdir(path: *const c_char) -> c_int;
    pub fn setsid() -> c_int;
    pub fn setpgid(pid: c_int, pgid: c_int) -> c_int;
    pub fn signal(sig: c_int, handler: usize) -> usize;
    pub fn isatty(fd: c_int) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    pub fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    pub fn tcgetattr(fd: c_int, termios_p: *mut Termios) -> c_int;
    pub fn tcsetattr(fd: c_int, optional_actions: c_int, termios_p: *const Termios) -> c_int;
    pub fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    pub fn posix_openpt(flags: c_int) -> c_int;
    pub fn grantpt(fd: c_int) -> c_int;
    pub fn unlockpt(fd: c_int) -> c_int;
    pub fn ptsname_r(fd: c_int, buf: *mut c_char, buflen: usize) -> c_int;
    pub fn pipe(fds: *mut c_int) -> c_int;
    pub fn forkpty(
        amaster: *mut c_int,
        name: *mut c_char,
        termp: *const Termios,
        winp: *const Winsize,
    ) -> c_int;
    pub fn setenv(name: *const c_char, value: *const c_char, overwrite: c_int) -> c_int;
    pub fn getuid() -> c_uint;
    pub fn geteuid() -> c_uint;
    pub fn unshare(flags: c_int) -> c_int;
    pub fn prctl(option: c_int, ...) -> c_int;
}

#[cfg(not(target_os = "android"))]
#[inline]
fn errno_ptr() -> *mut c_int {
    unsafe { __errno_location() }
}
#[cfg(target_os = "android")]
#[inline]
fn errno_ptr() -> *mut c_int {
    unsafe { __errno() }
}

#[inline]
pub fn errno() -> c_int {
    unsafe { *errno_ptr() }
}
#[inline]
pub fn set_errno(e: c_int) {
    unsafe { *errno_ptr() = e }
}

/// Safe-ish helper: ptrace call with no address/data.
pub fn ptrace_simple(req: c_int, pid: c_int, addr: usize, data: usize) -> c_long {
    unsafe { ptrace(req, pid, addr as *mut c_void, data as *mut c_void) }
}

pub fn ptrace_word(req: c_int, pid: c_int, addr: usize) -> Result<u64, c_int> {
    set_errno(0);
    let v = unsafe {
        ptrace(
            req,
            pid,
            addr as *mut c_void,
            std::ptr::null_mut::<c_void>(),
        )
    } as u64;
    let e = errno();
    if v == u64::MAX && e != 0 {
        Err(e)
    } else {
        Ok(v)
    }
}

pub fn ptrace_write_word(pid: c_int, addr: usize, word: u64) -> Result<(), c_int> {
    set_errno(0);
    let r = unsafe {
        ptrace(
            PTRACE_POKEDATA,
            pid,
            addr as *mut c_void,
            word as *mut c_void,
        )
    };
    if r < 0 {
        let e = errno();
        if e != 0 {
            return Err(e);
        }
    }
    Ok(())
}

/// fork() wrapper returning pid in parent, 0 in child, Err in parent on failure.
pub fn do_fork() -> Result<c_int, c_int> {
    let p = unsafe { fork() };
    if p < 0 {
        Err(errno())
    } else {
        Ok(p)
    }
}

pub fn cstring(s: &str) -> CString {
    CString::new(
        s.as_bytes()
            .iter()
            .copied()
            .filter(|b| *b != 0)
            .collect::<Vec<u8>>(),
    )
    .unwrap_or_default()
}

/// Raw execve syscall, bypassing any userspace libc/preload interposition.
/// The tracer must see the exact guest path in the register, so the libc
/// wrapper (which a host LD_PRELOAD shim may replace) cannot be used here.
#[cfg(target_arch = "aarch64")]
/// # Safety
/// `path`, `argv` and `envp` must be valid NUL-terminated pointers; this
/// calls `execve(2)` and does not return on success.
pub unsafe fn raw_execve(
    path: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
) -> c_int {
    let ret: isize;
    core::arch::asm!(
        "svc #0",
        in("x8") 221usize,
        inout("x0") path as usize => ret,
        in("x1") argv,
        in("x2") envp,
    );
    ret as c_int
}

#[cfg(target_arch = "x86_64")]
/// # Safety
/// `path`, `argv` and `envp` must be valid NUL-terminated pointers; this
/// calls `execve(2)` and does not return on success.
pub unsafe fn raw_execve(
    path: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
) -> c_int {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inout("rax") 59usize => ret,
        in("rdi") path,
        in("rsi") argv,
        in("rdx") envp,
    );
    ret as c_int
}

pub fn execve_cstrings(path: &str, argv: &[CString], envp: &[CString]) -> c_int {
    let p = cstring(path);
    let mut av: Vec<*const c_char> = argv.iter().map(|s| s.as_ptr()).collect();
    av.push(std::ptr::null());
    let mut ev: Vec<*const c_char> = envp.iter().map(|s| s.as_ptr()).collect();
    ev.push(std::ptr::null());
    unsafe { execve(p.as_ptr(), av.as_ptr(), ev.as_ptr()) }
}

pub fn kill_c(pid: i32, sig: i32) -> c_int {
    unsafe { kill(pid, sig) }
}

pub fn is_tty(fd: i32) -> bool {
    unsafe { isatty(fd) != 0 }
}
