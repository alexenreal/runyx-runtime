//! Guest <-> host path translation.
//!
//! Design notes (see ARCHITECTURE.md and TECHNICAL_DECISIONS.md):
//!   * Translation is purely lexical + on-demand symlink expansion inside the
//!     rootfs. Paths that land inside a bind mapping are handed to the kernel
//!     as real host paths and are not re-canonicalized.
//!   * `..` components are clamped at the guest root, and at the root of the
//!     bind mapping they are currently inside.
//!   * This is a *compatibility* translation layer, not a security boundary:
//!     the checks are subject to normal TOCTOU races, exactly like every
//!     ptrace-based userland emulator.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const PATH_MAX: usize = 4096;
const MAX_SYMLINKS: u32 = 40;

// errno values (kept local so the crate has no dependency)
pub const ENOENT: i32 = 2;
pub const ENAMETOOLONG: i32 = 36;
pub const ELOOP: i32 = 40;

#[derive(Clone, Debug)]
pub struct Binding {
    /// Absolute guest path, no trailing slash, e.g. `/proc` or `/mnt/shared`.
    pub guest: Vec<u8>,
    /// Absolute host path, no trailing slash, e.g. `/home/user/rootfs/proc`.
    pub host: Vec<u8>,
    pub write: bool,
}

impl Binding {
    pub fn new(guest: &str, host: &str, write: bool) -> Self {
        Binding {
            guest: normalize_root_str(guest.as_bytes()),
            host: normalize_root_str(host.as_bytes()),
            write,
        }
    }
}

fn normalize_root_str(p: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(p.len());
    let mut prev_slash = false;
    for &b in p {
        if b == b'/' {
            if !prev_slash {
                out.push(b);
            }
            prev_slash = true;
        } else {
            prev_slash = false;
            out.push(b);
        }
    }
    while out.len() > 1 && out.last() == Some(&b'/') {
        out.pop();
    }
    if out.is_empty() {
        out.push(b'/');
    }
    out
}

fn split_components(path: &[u8], out: &mut Vec<Vec<u8>>) {
    for part in path.split(|&b| b == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            out.push(b"..".to_vec());
        } else {
            out.push(part.to_vec());
        }
    }
}

fn join_components(comps: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(b'/');
    for (i, c) in comps.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(c);
    }
    out
}

fn as_path(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

fn starts_with_prefix(path: &[u8], prefix: &[u8]) -> bool {
    if prefix == b"/" {
        return path.starts_with(b"/");
    }
    path == prefix || (path.starts_with(prefix) && path.get(prefix.len()) == Some(&b'/'))
}

#[derive(Clone, Debug)]
pub struct PathMapper {
    rootfs: Vec<u8>,
    /// Sorted by descending guest prefix length so the longest match wins.
    binds: Vec<Binding>,
}

impl PathMapper {
    /// `rootfs` must be an absolute host path. `binds` must use absolute guest paths.
    pub fn new(rootfs: &str, mut binds: Vec<Binding>) -> Self {
        let rootfs = normalize_root_str(rootfs.as_bytes());
        // Drop binds that collide with the rootfs itself or are malformed.
        binds.retain(|b| b.guest.starts_with(b"/") && b.host.starts_with(b"/"));
        binds.sort_by(|a, b| b.guest.len().cmp(&a.guest.len()));
        PathMapper { rootfs, binds }
    }

    pub fn rootfs(&self) -> &[u8] {
        &self.rootfs
    }

    pub fn binds(&self) -> &[Binding] {
        &self.binds
    }

    /// Map an already-normalized absolute guest path to a host path,
    /// applying bind precedence. No symlink resolution.
    pub fn map_raw(&self, guest_abs: &[u8]) -> Vec<u8> {
        for b in &self.binds {
            if starts_with_prefix(guest_abs, &b.guest) {
                let rest = &guest_abs[b.guest.len()..];
                let mut out = b.host.clone();
                if !rest.is_empty() && rest != b"/" {
                    let rest = if rest.starts_with(b"/") {
                        &rest[1..]
                    } else {
                        rest
                    };
                    if !rest.is_empty() {
                        out.push(b'/');
                        out.extend_from_slice(rest);
                    }
                }
                return out;
            }
        }
        let mut out = self.rootfs.clone();
        if guest_abs != b"/" && guest_abs.starts_with(b"/") {
            out.extend_from_slice(guest_abs);
        }
        out
    }

    /// Which bind (if any) contains this guest path.
    fn bind_for(&self, guest_abs: &[u8]) -> Option<&Binding> {
        self.binds
            .iter()
            .find(|b| starts_with_prefix(guest_abs, &b.guest))
    }

    /// Convert an absolute host path (e.g. from `/proc/<pid>/cwd`) back into
    /// the guest view.
    pub fn host_to_guest(&self, host_path: &[u8]) -> Option<Vec<u8>> {
        if let Some(g) = self.host_to_guest_exact(host_path) {
            return Some(g);
        }
        // Android exposes app data under /data/user/0 and /data/data; the
        // kernel may report either spelling in /proc/<pid>/cwd or fd links.
        if let Some(rest) = host_path.strip_prefix(&b"/data/user/0/"[..]) {
            let mut alt = b"/data/data/".to_vec();
            alt.extend_from_slice(rest);
            return self.host_to_guest_exact(&alt);
        }
        if let Some(rest) = host_path.strip_prefix(&b"/data/data/"[..]) {
            let mut alt = b"/data/user/0/".to_vec();
            alt.extend_from_slice(rest);
            return self.host_to_guest_exact(&alt);
        }
        None
    }

    fn host_to_guest_exact(&self, host_path: &[u8]) -> Option<Vec<u8>> {
        // Binds first: a bind target could live inside the rootfs tree.
        for b in &self.binds {
            if starts_with_prefix(host_path, &b.host) {
                let rest = &host_path[b.host.len()..];
                let mut out = b.guest.clone();
                if rest.len() > 1 {
                    if !out.ends_with(b"/") && !rest.starts_with(b"/") {
                        out.push(b'/');
                    }
                    out.extend_from_slice(if rest.starts_with(b"/") {
                        rest
                    } else {
                        &rest[1..]
                    });
                }
                return Some(out);
            }
        }
        if starts_with_prefix(host_path, &self.rootfs) {
            let rest = &host_path[self.rootfs.len()..];
            if rest.is_empty() || rest == b"/" {
                return Some(b"/".to_vec());
            }
            return Some(rest.to_vec());
        }
        None
    }

    /// Translate a guest path (absolute, or relative to `base_guest`) to a
    /// host path. `follow_final` controls whether a trailing symlink is
    /// dereferenced inside the rootfs.
    pub fn translate(
        &self,
        base_guest: &[u8],
        path: &[u8],
        follow_final: bool,
    ) -> Result<Vec<u8>, i32> {
        if path.is_empty() {
            return Err(ENOENT);
        }
        if path.len() > PATH_MAX {
            return Err(ENAMETOOLONG);
        }
        let mut pending: VecDeque<Vec<u8>> = VecDeque::new();
        if path.starts_with(b"/") {
            let mut comps = Vec::new();
            split_components(path, &mut comps);
            pending.extend(comps);
        } else {
            let mut comps = Vec::new();
            split_components(base_guest, &mut comps);
            // base_guest is treated as an already-resolved guest directory.
            pending.extend(comps.into_iter().filter(|c| c != b".."));
            let mut rel = Vec::new();
            split_components(path, &mut rel);
            pending.extend(rel);
        }

        let mut stack: Vec<Vec<u8>> = Vec::new();
        let mut links: u32 = 0;
        let mut steps: u32 = 0;

        while let Some(c) = pending.pop_front() {
            steps += 1;
            if steps > 1_000_000 {
                return Err(ELOOP);
            }
            if c == b".." {
                stack.pop();
                continue;
            }
            if c == b"." || c.is_empty() {
                continue;
            }
            stack.push(c);
            let guest_now = join_components(&stack);

            if let Some(bind) = self.bind_for(&guest_now) {
                if !pending.iter().any(|x| x == b"..") {
                    // Hand the rest to the kernel: bind targets are real host paths.
                    let mut rest: Vec<u8> = guest_now[bind.guest.len()..].to_vec();
                    for p in pending.iter() {
                        if p == b"." {
                            continue;
                        }
                        rest.push(b'/');
                        rest.extend_from_slice(p);
                    }
                    let mut host = bind.host.clone();
                    // rest starts with '/' when non-empty, or is empty
                    while rest.first() == Some(&b'/') {
                        rest.remove(0);
                    }
                    if !rest.is_empty() {
                        host.push(b'/');
                        host.extend_from_slice(&rest);
                    }
                    if host.len() >= PATH_MAX {
                        return Err(ENAMETOOLONG);
                    }
                    return Ok(host);
                }
                // Pending contains ".." — walk lexically without symlink inspection.
                continue;
            }

            let host_now = self.map_raw(&guest_now);
            let is_last = pending.is_empty();
            if is_last && !follow_final {
                continue;
            }
            let md = match std::fs::symlink_metadata(as_path(&host_now)) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if md.file_type().is_symlink() {
                links += 1;
                if links > MAX_SYMLINKS {
                    return Err(ELOOP);
                }
                let target = match std::fs::read_link(as_path(&host_now)) {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                let tb = target.as_os_str().as_bytes().to_vec();
                stack.pop(); // replace the link component itself
                let mut new_comps = Vec::new();
                split_components(&tb, &mut new_comps);
                if tb.starts_with(b"/") {
                    // absolute symlink target inside the guest is guest-absolute
                    stack.clear();
                }
                for (i, nc) in new_comps.into_iter().enumerate() {
                    pending.insert(i, nc);
                }
            }
        }

        let guest_final = join_components(&stack);
        // A path that walked back out of a bind into the rootfs maps via rootfs.
        let host_final = self.map_raw(&guest_final);
        if host_final.len() >= PATH_MAX {
            return Err(ENAMETOOLONG);
        }
        Ok(host_final)
    }

    /// Lexically normalize a guest path against a guest cwd (no symlink work).
    pub fn normalize_guest(&self, cwd_guest: &[u8], path: &[u8]) -> Vec<u8> {
        let mut stack: Vec<Vec<u8>> = Vec::new();
        let mut pending: Vec<Vec<u8>> = Vec::new();
        if path.starts_with(b"/") {
            split_components(path, &mut pending);
        } else {
            split_components(cwd_guest, &mut stack);
            split_components(path, &mut pending);
        }
        for c in pending {
            if c == b".." {
                stack.pop();
            } else if c != b"." && !c.is_empty() {
                stack.push(c);
            }
        }
        join_components(&stack)
    }

    /// Relative path from guest dir `from_dir` to guest path `target`.
    /// Both must be absolute, normalized guest paths. Used when rewriting
    /// absolute symlink targets created inside the rootfs.
    pub fn relative_guest(from_dir: &[u8], target: &[u8]) -> Vec<u8> {
        let fa: Vec<Vec<u8>> = {
            let mut v = Vec::new();
            split_components(from_dir, &mut v);
            v
        };
        let fb: Vec<Vec<u8>> = {
            let mut v = Vec::new();
            split_components(target, &mut v);
            v
        };
        let mut common = 0;
        while common < fa.len() && common < fb.len() && fa[common] == fb[common] {
            common += 1;
        }
        let mut out: Vec<u8> = Vec::new();
        for _ in common..fa.len() {
            if !out.is_empty() {
                out.push(b'/');
            }
            out.extend_from_slice(b"..");
        }
        for c in &fb[common..] {
            if !out.is_empty() {
                out.push(b'/');
            }
            out.extend_from_slice(c);
        }
        if out.is_empty() {
            out.push(b'.');
        }
        out
    }

    /// Resolve a guest command name using a guest PATH list, returning the
    /// absolute guest path of the first executable match, if any.
    pub fn which(&self, cwd_guest: &[u8], path_env: &[u8], name: &[u8]) -> Option<Vec<u8>> {
        if name.contains(&b'/') {
            let abs = self.normalize_guest(cwd_guest, name);
            let host = self.translate(b"/", &abs, true).ok()?;
            if is_executable(&host) {
                return Some(abs);
            }
            return None;
        }
        for dir in path_env.split(|&b| b == b':') {
            let dir = if dir.is_empty() { b"." as &[u8] } else { dir };
            let mut cand = Vec::new();
            if dir.starts_with(b"/") {
                cand.extend_from_slice(dir);
            } else {
                cand.extend_from_slice(cwd_guest);
                cand.push(b'/');
                cand.extend_from_slice(dir);
            }
            cand.push(b'/');
            cand.extend_from_slice(name);
            let abs = self.normalize_guest(b"/", &cand);
            if let Ok(host) = self.translate(b"/", &abs, true) {
                if is_executable(&host) {
                    return Some(abs);
                }
            }
        }
        None
    }
}

fn is_executable(host: &[u8]) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(as_path(host)) {
        Ok(md) => md.is_file() && (md.permissions().mode() & 0o111 != 0),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    struct Tmp(std::path::PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn setup() -> (Tmp, PathMapper) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let uniq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("runyx-path-test-{}-{}", std::process::id(), uniq));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("rootfs");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("var")).unwrap();
        fs::create_dir_all(base.join("shared")).unwrap();
        fs::write(root.join("etc/hostname"), b"runyx").unwrap();
        fs::write(base.join("shared/file"), b"x").unwrap();
        // absolute symlink inside rootfs, as Debian ships
        symlink("/etc/hostname", root.join("host")).unwrap();
        // relative symlink
        symlink("../etc/hostname", root.join("usr/host2")).unwrap();
        // symlink loop
        symlink("loop", root.join("usr/bin/loop")).unwrap();
        // escaping relative symlink
        symlink("../../../../../../../etc/passwd", root.join("etc/escape")).unwrap();

        let binds = vec![
            Binding::new("/mnt/shared", base.join("shared").to_str().unwrap(), true),
            Binding::new("/proc", "/proc", false),
        ];
        let mapper = PathMapper::new(root.to_str().unwrap(), binds);
        (Tmp(base), mapper)
    }

    #[test]
    fn absolute_path_maps_into_rootfs() {
        let (_t, m) = setup();
        let h = m.translate(b"/", b"/etc/hostname", true).unwrap();
        assert!(h.ends_with(b"/rootfs/etc/hostname"));
    }

    #[test]
    fn dotdot_clamps_at_guest_root() {
        let (_t, m) = setup();
        let h = m
            .translate(b"/", b"/../../../../etc/hostname", true)
            .unwrap();
        assert!(h.ends_with(b"/rootfs/etc/hostname"));
        assert!(!String::from_utf8_lossy(&h).contains(".."));
    }

    #[test]
    fn absolute_symlink_resolves_inside_guest() {
        let (_t, m) = setup();
        let h = m.translate(b"/", b"/host", true).unwrap();
        assert!(
            h.ends_with(b"/rootfs/etc/hostname"),
            "got {:?}",
            String::from_utf8_lossy(&h)
        );
    }

    #[test]
    fn relative_symlink_resolves_inside_guest() {
        let (_t, m) = setup();
        let h = m.translate(b"/", b"/usr/host2", true).unwrap();
        assert!(
            h.ends_with(b"/rootfs/etc/hostname"),
            "got {:?}",
            String::from_utf8_lossy(&h)
        );
    }

    #[test]
    fn nofollow_keeps_link_path() {
        let (_t, m) = setup();
        let h = m.translate(b"/", b"/host", false).unwrap();
        assert!(h.ends_with(b"/rootfs/host"));
    }

    #[test]
    fn escaping_symlink_stays_in_rootfs() {
        let (_t, m) = setup();
        let h = m.translate(b"/", b"/etc/escape", true).unwrap();
        // clamped at guest root -> rootfs/etc/passwd (does not exist here, mapped lexically)
        assert!(
            h.ends_with(b"/rootfs/etc/passwd"),
            "got {:?}",
            String::from_utf8_lossy(&h)
        );
    }

    #[test]
    fn symlink_loop_errors() {
        let (_t, m) = setup();
        assert_eq!(m.translate(b"/", b"/usr/bin/loop", true), Err(ELOOP));
    }

    #[test]
    fn relative_paths_use_cwd() {
        let (_t, m) = setup();
        let h = m.translate(b"/etc", b"hostname", true).unwrap();
        assert!(h.ends_with(b"/rootfs/etc/hostname"));
    }

    #[test]
    fn longest_bind_wins() {
        let (_t, m) = setup();
        let h = m.translate(b"/", b"/mnt/shared/file", true).unwrap();
        assert!(h.ends_with(b"/shared/file"));
        // dotdot out of a bind lands back in the rootfs
        let h2 = m
            .translate(b"/mnt/shared", b"../../etc/hostname", true)
            .unwrap();
        assert!(
            h2.ends_with(b"/rootfs/etc/hostname"),
            "got {:?}",
            String::from_utf8_lossy(&h2)
        );
    }

    #[test]
    fn proc_bind_passes_through() {
        let (_t, m) = setup();
        let h = m.translate(b"/", b"/proc/self/stat", true).unwrap();
        assert_eq!(h, b"/proc/self/stat");
    }

    #[test]
    fn host_to_guest_roundtrip() {
        let (_t, m) = setup();
        let root = String::from_utf8_lossy(m.rootfs()).to_string();
        assert_eq!(
            m.host_to_guest(format!("{}/etc", root).as_bytes()).unwrap(),
            b"/etc"
        );
        assert_eq!(m.host_to_guest(root.as_bytes()).unwrap(), b"/");
        let bind_host = String::from_utf8_lossy(&m.binds()[0].host).to_string();
        assert_eq!(
            m.host_to_guest(format!("{}/file", bind_host).as_bytes())
                .unwrap(),
            b"/mnt/shared/file"
        );
    }

    #[test]
    fn relative_guest_paths() {
        assert_eq!(PathMapper::relative_guest(b"/var", b"/run"), b"../run");
        assert_eq!(
            PathMapper::relative_guest(b"/usr/bin", b"/etc/foo"),
            b"../../etc/foo"
        );
        assert_eq!(PathMapper::relative_guest(b"/", b"/etc"), b"etc");
    }
}
