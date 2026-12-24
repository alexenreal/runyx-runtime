//! Architecture layer: register access (`PTRACE_GETREGSET` on aarch64,
//! `PTRACE_GETREGS` on x86_64) and syscall identification / argument layout
//! tables for both supported architectures.

use std::ffi::c_void;

use runyx_sys::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    Aarch64,
    X86_64,
}

impl Arch {
    pub fn current() -> Option<Arch> {
        #[cfg(target_arch = "aarch64")]
        {
            Some(Arch::Aarch64)
        }
        #[cfg(target_arch = "x86_64")]
        {
            Some(Arch::X86_64)
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            None
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Arch::Aarch64 => "aarch64",
            Arch::X86_64 => "x86_64",
        }
    }
}

/// Register snapshot, normalized into [nr, args..., ret] plus stack pointer.
#[derive(Clone, Copy, Debug, Default)]
pub struct Regs {
    pub nr: u64,
    pub args: [u64; 6],
    pub ret: u64,
    pub sp: u64,
    pub pc: u64,
    /// Opaque architecture register block, needed to write back.
    raw: RawRegs,
}

#[derive(Clone, Copy, Debug)]
enum RawRegs {
    Aarch64(Aarch64Regs),
    #[allow(dead_code)]
    X86_64(X86Regs),
}
impl Default for RawRegs {
    fn default() -> Self {
        RawRegs::Aarch64(Aarch64Regs::default())
    }
}

impl Regs {
    pub fn arg(&self, i: usize) -> u64 {
        self.args.get(i).copied().unwrap_or(0)
    }
    pub fn set_arg(&mut self, i: usize, v: u64) {
        if i < 6 {
            self.args[i] = v;
            if i == 0 {
                // x0 doubles as the return register; keep both views in sync.
                self.ret = v;
            }
            match &mut self.raw {
                RawRegs::Aarch64(r) => r.regs[i] = v,
                RawRegs::X86_64(r) => match i {
                    0 => r.rdi = v,
                    1 => r.rsi = v,
                    2 => r.rdx = v,
                    3 => r.r10 = v,
                    4 => r.r8 = v,
                    5 => r.r9 = v,
                    _ => {}
                },
            }
        }
    }
    pub fn set_nr(&mut self, nr: u64) {
        self.nr = nr;
        match &mut self.raw {
            RawRegs::Aarch64(r) => r.regs[8] = nr,
            RawRegs::X86_64(r) => r.orig_rax = nr,
        }
    }
    pub fn set_ret(&mut self, v: u64) {
        self.ret = v;
        self.args[0] = v;
        match &mut self.raw {
            RawRegs::Aarch64(r) => r.regs[0] = v,
            RawRegs::X86_64(r) => r.rax = v,
        }
    }
}

/// Read the stopped tracee's registers.
pub fn read_regs(pid: i32) -> Result<Regs, i32> {
    #[cfg(target_arch = "aarch64")]
    {
        let mut raw = Aarch64Regs::default();
        let mut iov = IoVec {
            iov_base: &mut raw as *mut _ as *mut c_void,
            iov_len: std::mem::size_of::<Aarch64Regs>(),
        };
        let r = unsafe {
            ptrace(
                PTRACE_GETREGSET,
                pid,
                NT_PRSTATUS as usize,
                &mut iov as *mut _ as usize,
            )
        };
        if r < 0 {
            return Err(errno());
        }
        let regs = Regs {
            nr: raw.regs[8],
            args: [
                raw.regs[0],
                raw.regs[1],
                raw.regs[2],
                raw.regs[3],
                raw.regs[4],
                raw.regs[5],
            ],
            ret: raw.regs[0],
            sp: raw.sp,
            pc: raw.pc,
            raw: RawRegs::Aarch64(raw),
        };
        Ok(regs)
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut raw = X86Regs::default();
        let r = unsafe { ptrace(PTRACE_GETREGS, pid, 0usize, &mut raw as *mut _ as usize) };
        if r < 0 {
            return Err(errno());
        }
        let regs = Regs {
            nr: raw.orig_rax,
            args: [raw.rdi, raw.rsi, raw.rdx, raw.r10, raw.r8, raw.r9],
            ret: raw.rax,
            sp: raw.rsp,
            pc: raw.rip,
            raw: RawRegs::X86_64(raw),
        };
        Ok(regs)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _ = pid;
        Err(ENOSYS)
    }
}

/// Write modified registers back to the stopped tracee.
pub fn write_regs(pid: i32, regs: &Regs) -> Result<(), i32> {
    match &regs.raw {
        RawRegs::Aarch64(raw0) => {
            let mut r = *raw0;
            r.regs[8] = regs.nr;
            for i in 0..6 {
                r.regs[i] = regs.args[i];
            }
            r.regs[0] = regs.ret;
            let mut iov = IoVec {
                iov_base: &mut r as *mut Aarch64Regs as *mut c_void,
                iov_len: std::mem::size_of::<Aarch64Regs>(),
            };
            let res = unsafe {
                ptrace(
                    PTRACE_SETREGSET,
                    pid,
                    NT_PRSTATUS as usize,
                    &mut iov as *mut IoVec as usize,
                )
            };
            if res < 0 {
                Err(errno())
            } else {
                Ok(())
            }
        }
        RawRegs::X86_64(raw0) => {
            let mut r = *raw0;
            r.orig_rax = regs.nr;
            r.rdi = regs.args[0];
            r.rsi = regs.args[1];
            r.rdx = regs.args[2];
            r.r10 = regs.args[3];
            r.r8 = regs.args[4];
            r.r9 = regs.args[5];
            r.rax = regs.ret;
            let res = unsafe { ptrace(PTRACE_SETREGS, pid, 0usize, &r as *const X86Regs as usize) };
            if res < 0 {
                Err(errno())
            } else {
                Ok(())
            }
        }
    }
}

/// How the engine should treat a given syscall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handler {
    /// No translation, no post-processing.
    Pass,
    /// Translate one guest path argument.
    Path {
        dirfd: Option<u8>,
        path: u8,
        /// Follow a final symlink (true) or operate on the link itself (false).
        follow: bool,
        /// Argument index holding flags that can disable following
        /// (O_NOFOLLOW for openat, AT_SYMLINK_NOFOLLOW for *at calls).
        flags: Option<u8>,
        /// If the syscall fails with EPERM, report success to the guest
        /// (used for ownership changes under simulated root).
        fake_on_eperm: bool,
    },
    /// Two guest paths (rename/link families).
    Path2 {
        dirfd1: Option<u8>,
        path1: u8,
        dirfd2: Option<u8>,
        path2: u8,
    },
    /// `symlink(target, linkpath)` / `symlinkat(target, newdirfd, linkpath)`.
    /// Absolute targets are rewritten to be rootfs-relative at creation time.
    Symlink {
        target: u8,
        dirfd: Option<u8>,
        path: u8,
    },
    /// `execve(path, argv, envp)` / `execveat(dirfd, path, argv, envp, flags)`.
    Exec {
        dirfd: Option<u8>,
        path: u8,
        argv: u8,
        envp: u8,
    },
    Chdir {
        path: u8,
    },
    Getcwd,
    /// getuid/geteuid/getgid/getegid -> 0 under simulated root.
    GetUid,
    /// setuid/setgid/setresuid/setgroups/... -> success no-op under simulated root.
    SetUid,
    /// getgroups -> 0 (empty supplementary group list under simulated root).
    GetGroups,
    /// getresuid / getresgid: write simulated ids to three u32 pointers.
    GetResId {
        gid: bool,
    },
    /// chown family: translate path, then force success under simulated root.
    Chown {
        dirfd: Option<u8>,
        path: u8,
        follow: bool,
        flags: Option<u8>,
    },
    /// chroot: translate path then no-op success (we never actually change host root).
    Chroot {
        path: u8,
    },
    /// mknod/mknodat: translate path, force success for device nodes.
    Mknod {
        dirfd: Option<u8>,
        path: u8,
    },
    /// clock_settime/settimeofday/sethostname/sethostname -> success no-op.
    SetSystem,
    /// statfs/fstatfs on guest path -> translate only.
    StatFs {
        path: u8,
    },
}

// ── tiny helpers to keep the tables readable ────────────────────────────────

const fn p(dirfd: Option<u8>, path: u8, follow: bool) -> Handler {
    Handler::Path {
        dirfd,
        path,
        follow,
        flags: None,
        fake_on_eperm: false,
    }
}
const fn pf(dirfd: Option<u8>, path: u8, follow: bool, flags: u8) -> Handler {
    Handler::Path {
        dirfd,
        path,
        follow,
        flags: Some(flags),
        fake_on_eperm: false,
    }
}
const fn exec(dirfd: Option<u8>, path: u8, argv: u8, envp: u8) -> Handler {
    Handler::Exec {
        dirfd,
        path,
        argv,
        envp,
    }
}
const fn chown(dirfd: Option<u8>, path: u8, follow: bool, flags: Option<u8>) -> Handler {
    Handler::Chown {
        dirfd,
        path,
        follow,
        flags,
    }
}

/// Canonical syscall identity, arch-independent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyscallInfo {
    pub name: &'static str,
    pub handler: Handler,
}

macro_rules! tbl {
    ($($nr:literal => $name:literal, $h:expr;)*) => {
        |nr: u32| -> SyscallInfo {
            match nr {
                $($nr => SyscallInfo { name: $name, handler: $h },)*
                _ => SyscallInfo { name: "unknown", handler: Handler::Pass },
            }
        }
    };
}

pub fn syscall_info(arch: Arch, nr: u32) -> SyscallInfo {
    match arch {
        Arch::Aarch64 => {
            let f = tbl! {
            // process / exec
            221 => "execve", exec(None, 0, 1, 2);
            281 => "execveat", exec(Some(0), 1, 2, 3);
            // fs path calls
            56 => "openat", pf(Some(0), 1, true, 2);
            437 => "openat2", p(Some(0), 1, true);
            48 => "faccessat", pf(Some(0), 1, true, 3);
            439 => "faccessat2", pf(Some(0), 1, true, 3);
            79 => "newfstatat", pf(Some(0), 1, true, 3);
            291 => "statx", pf(Some(0), 1, true, 2);
            78 => "readlinkat", p(Some(0), 1, false);
            34 => "mkdirat", p(Some(0), 1, true);
            35 => "unlinkat", p(Some(0), 1, false);
            36 => "symlinkat", Handler::Symlink { target: 0, dirfd: Some(1), path: 2 };
            37 => "linkat", Handler::Path2 { dirfd1: Some(0), path1: 1, dirfd2: Some(2), path2: 3 };
            38 => "renameat", Handler::Path2 { dirfd1: Some(0), path1: 1, dirfd2: Some(2), path2: 3 };
            276 => "renameat2", Handler::Path2 { dirfd1: Some(0), path1: 1, dirfd2: Some(2), path2: 3 };
            53 => "fchmodat", p(Some(0), 1, true);
            452 => "fchmodat2", p(Some(0), 1, true);
            54 => "fchownat", chown(Some(0), 1, true, Some(4));
            55 => "fchown", chown(None, 1, false, None);
            52 => "fchmod", Handler::Pass;
            45 => "truncate", p(None, 0, true);
            88 => "utimensat", pf(Some(0), 1, true, 3);
            49 => "chdir", Handler::Chdir { path: 0 };
            17 => "getcwd", Handler::Getcwd;
            51 => "chroot", Handler::Chroot { path: 0 };
            33 => "mknodat", Handler::Mknod { dirfd: Some(0), path: 1 };
            5 => "setxattr", p(None, 0, true);
            6 => "lsetxattr", p(None, 0, false);
            8 => "getxattr", p(None, 0, true);
            9 => "lgetxattr", p(None, 0, false);
            11 => "listxattr", p(None, 0, true);
            12 => "llistxattr", p(None, 0, false);
            14 => "removexattr", p(None, 0, true);
            15 => "lremovexattr", p(None, 0, false);
            43 => "statfs", Handler::StatFs { path: 0 };
            // identity
            174 => "getuid", Handler::GetUid;
            175 => "geteuid", Handler::GetUid;
            176 => "getgid", Handler::GetUid;
            177 => "getegid", Handler::GetUid;
            146 => "setuid", Handler::SetUid;
            144 => "setgid", Handler::SetUid;
            145 => "setreuid", Handler::SetUid;
            143 => "setregid", Handler::SetUid;
            147 => "setresuid", Handler::SetUid;
            149 => "setresgid", Handler::SetUid;
            151 => "setfsuid", Handler::SetUid;
            152 => "setfsgid", Handler::SetUid;
            159 => "setgroups", Handler::SetUid;
            158 => "getgroups", Handler::GetGroups;
            148 => "getresuid", Handler::GetResId { gid: false };
            150 => "getresgid", Handler::GetResId { gid: true };
            // system
            112 => "clock_settime", Handler::SetSystem;
            170 => "settimeofday", Handler::SetSystem;
            161 => "sethostname", Handler::SetSystem;
            162 => "setdomainname", Handler::SetSystem;
            // wait/exit observation (kept for diagnostics only)
            260 => "wait4", Handler::Pass;
            93 => "exit", Handler::Pass;
            94 => "exit_group", Handler::Pass;
            220 => "clone", Handler::Pass;
            435 => "clone3", Handler::Pass;
            };
            f(nr)
        }
        Arch::X86_64 => {
            let f = tbl! {
            // process / exec
            59 => "execve", exec(None, 0, 1, 2);
            322 => "execveat", exec(Some(0), 1, 2, 3);
            57 => "fork", Handler::Pass;
            58 => "vfork", Handler::Pass;
            56 => "clone", Handler::Pass;
            435 => "clone3", Handler::Pass;
            // fs path calls
            2 => "open", pf(None, 0, true, 1);
            257 => "openat", pf(Some(0), 1, true, 2);
            437 => "openat2", p(Some(0), 1, true);
            85 => "creat", p(None, 0, true);
            4 => "stat", p(None, 0, true);
            6 => "lstat", p(None, 0, false);
            262 => "newfstatat", pf(Some(0), 1, true, 3);
            332 => "statx", pf(Some(0), 1, true, 2);
            21 => "access", p(None, 0, true);
            269 => "faccessat", pf(Some(0), 1, true, 3);
            439 => "faccessat2", pf(Some(0), 1, true, 3);
            89 => "readlink", p(None, 0, false);
            267 => "readlinkat", p(Some(0), 1, false);
            83 => "mkdir", p(None, 0, true);
            258 => "mkdirat", p(Some(0), 1, true);
            84 => "rmdir", p(None, 0, false);
            87 => "unlink", p(None, 0, false);
            263 => "unlinkat", p(Some(0), 1, false);
            88 => "symlink", Handler::Symlink { target: 0, dirfd: None, path: 1 };
            266 => "symlinkat", Handler::Symlink { target: 0, dirfd: Some(1), path: 2 };
            86 => "link", Handler::Path2 { dirfd1: None, path1: 0, dirfd2: None, path2: 1 };
            265 => "linkat", Handler::Path2 { dirfd1: Some(0), path1: 1, dirfd2: Some(2), path2: 3 };
            82 => "rename", Handler::Path2 { dirfd1: None, path1: 0, dirfd2: None, path2: 1 };
            264 => "renameat", Handler::Path2 { dirfd1: Some(0), path1: 1, dirfd2: Some(2), path2: 3 };
            316 => "renameat2", Handler::Path2 { dirfd1: Some(0), path1: 1, dirfd2: Some(2), path2: 3 };
            90 => "chmod", p(None, 0, true);
            268 => "fchmodat", p(Some(0), 1, true);
            452 => "fchmodat2", p(Some(0), 1, true);
            92 => "chown", chown(None, 0, true, None);
            94 => "lchown", chown(None, 0, false, None);
            260 => "fchownat", chown(Some(0), 1, true, Some(4));
            133 => "mknod", Handler::Mknod { dirfd: None, path: 0 };
            259 => "mknodat", Handler::Mknod { dirfd: Some(0), path: 1 };
            76 => "truncate", p(None, 0, true);
            280 => "utimensat", pf(Some(0), 1, true, 3);
            80 => "chdir", Handler::Chdir { path: 0 };
            79 => "getcwd", Handler::Getcwd;
            161 => "chroot", Handler::Chroot { path: 0 };
            188 => "setxattr", p(None, 0, true);
            189 => "lsetxattr", p(None, 0, false);
            191 => "getxattr", p(None, 0, true);
            192 => "lgetxattr", p(None, 0, false);
            194 => "listxattr", p(None, 0, true);
            195 => "llistxattr", p(None, 0, false);
            197 => "removexattr", p(None, 0, true);
            198 => "lremovexattr", p(None, 0, false);
            137 => "statfs", Handler::StatFs { path: 0 };
            // identity
            102 => "getuid", Handler::GetUid;
            107 => "geteuid", Handler::GetUid;
            104 => "getgid", Handler::GetUid;
            108 => "getegid", Handler::GetUid;
            105 => "setuid", Handler::SetUid;
            106 => "setgid", Handler::SetUid;
            113 => "setreuid", Handler::SetUid;
            114 => "setregid", Handler::SetUid;
            117 => "setresuid", Handler::SetUid;
            119 => "setresgid", Handler::SetUid;
            122 => "setfsuid", Handler::SetUid;
            123 => "setfsgid", Handler::SetUid;
            116 => "setgroups", Handler::SetUid;
            115 => "getgroups", Handler::GetGroups;
            118 => "getresuid", Handler::GetResId { gid: false };
            120 => "getresgid", Handler::GetResId { gid: true };
            // system
            227 => "clock_settime", Handler::SetSystem;
            164 => "settimeofday", Handler::SetSystem;
            170 => "sethostname", Handler::SetSystem;
            171 => "setdomainname", Handler::SetSystem;
            60 => "exit", Handler::Pass;
            231 => "exit_group", Handler::Pass;
            61 => "wait4", Handler::Pass;
            };
            f(nr)
        }
    }
}
