//! Rootfs management for Runyx: manifests, validation, safe archive import
//! and extraction, integrity hashing, and distribution installation.
//!
//! Distribution policy lives here and only here — the execution engine
//! (`runyx-trace`) never depends on this crate.

use std::fs;
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

pub const MANIFEST_NAME: &str = ".runyx-manifest.json";

// ── manifest ────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default)]
pub struct Manifest {
    pub format: u32,
    pub distro: String,
    pub release: String,
    pub arch: String,
    pub created_at: String,
    pub source: String,
    pub source_sha256: Option<String>,
    pub runyx_version: String,
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl Manifest {
    pub fn to_json(&self) -> String {
        let mut s = String::from("{\n");
        s.push_str(&format!("  \"format\": {},\n", self.format));
        s.push_str(&format!("  \"distro\": {},\n", json_escape(&self.distro)));
        s.push_str(&format!("  \"release\": {},\n", json_escape(&self.release)));
        s.push_str(&format!("  \"arch\": {},\n", json_escape(&self.arch)));
        s.push_str(&format!(
            "  \"created_at\": {},\n",
            json_escape(&self.created_at)
        ));
        s.push_str(&format!("  \"source\": {},\n", json_escape(&self.source)));
        match &self.source_sha256 {
            Some(h) => s.push_str(&format!("  \"source_sha256\": {},\n", json_escape(h))),
            None => s.push_str("  \"source_sha256\": null,\n"),
        }
        s.push_str(&format!(
            "  \"runyx_version\": {}\n",
            json_escape(&self.runyx_version)
        ));
        s.push_str("}\n");
        s
    }

    pub fn from_json(text: &str) -> Option<Manifest> {
        let get_str = |key: &str| -> Option<String> {
            let needle = format!("\"{}\"", key);
            let pos = text.find(&needle)?;
            let rest = &text[pos + needle.len()..];
            let colon = rest.find(':')?;
            let rest = rest[colon + 1..].trim_start();
            if rest.starts_with("null") {
                return None;
            }
            if !rest.starts_with('"') {
                let end = rest.find([',', '\n', '}']).unwrap_or(rest.len());
                return Some(rest[..end].trim().to_string());
            }
            let mut out = String::new();
            let mut chars = rest[1..].chars();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => match chars.next() {
                        Some('n') => out.push('\n'),
                        Some('t') => out.push('\t'),
                        Some('u') => {
                            let hex: String = chars.by_ref().take(4).collect();
                            if let Ok(v) = u32::from_str_radix(&hex, 16) {
                                if let Some(ch) = char::from_u32(v) {
                                    out.push(ch);
                                }
                            }
                        }
                        Some(other) => out.push(other),
                        None => break,
                    },
                    '"' => break,
                    c => out.push(c),
                }
            }
            Some(out)
        };
        let format = get_str("format")?.parse().unwrap_or(1);
        Some(Manifest {
            format,
            distro: get_str("distro").unwrap_or_default(),
            release: get_str("release").unwrap_or_default(),
            arch: get_str("arch").unwrap_or_default(),
            created_at: get_str("created_at").unwrap_or_default(),
            source: get_str("source").unwrap_or_default(),
            source_sha256: get_str("source_sha256"),
            runyx_version: get_str("runyx_version").unwrap_or_default(),
        })
    }

    pub fn load(rootfs: &Path) -> Option<Manifest> {
        let p = rootfs.join(MANIFEST_NAME);
        let text = fs::read_to_string(p).ok()?;
        Manifest::from_json(&text)
    }

    pub fn save(&self, rootfs: &Path) -> std::io::Result<()> {
        fs::write(rootfs.join(MANIFEST_NAME), self.to_json())
    }
}

// ── validation ──────────────────────────────────────────────────────────────

/// Check whether `dir` looks like a usable Linux rootfs. Returns a list of
/// human-readable problems (empty = valid).
pub fn validate(dir: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    if !dir.is_dir() {
        problems.push(format!("{}: not a directory", dir.display()));
        return problems;
    }
    let has = |p: &str| dir.join(p).exists();
    if !has("bin") && !has("usr/bin") && !has("usr/sbin") {
        problems.push("no /bin, /usr/bin or /usr/sbin directory".into());
    }
    if !has("etc") {
        problems.push("no /etc directory".into());
    }
    if !has("etc/os-release") && !has("usr/lib/os-release") {
        problems.push("no os-release metadata (may not be a Linux distribution rootfs)".into());
    }
    let shells = [
        "bin/sh",
        "bin/bash",
        "usr/bin/sh",
        "usr/bin/bash",
        "bin/busybox",
    ];
    if !shells.iter().any(|s| has(s)) {
        problems.push("no shell found (/bin/sh, /bin/bash, /bin/busybox)".into());
    }
    // Check for guest ELF machine compatibility with the host.
    if let Some(arch) = host_arch() {
        let sample = shells
            .iter()
            .find(|s| has(s))
            .and_then(|s| fs::read(dir.join(s)).ok().map(|b| (s.to_string(), b)));
        if let Some((name, bytes)) = sample {
            if let Some(info) = runyx_elf_probe(&bytes) {
                let want = match arch {
                    "aarch64" => 183u16,
                    "x86_64" => 62u16,
                    _ => 0,
                };
                if want != 0 && info != want {
                    problems.push(format!(
                        "guest /{name} is built for ELF machine {}, host is {} (cross-architecture execution is not supported)",
                        info, arch
                    ));
                }
            }
        }
    }
    problems
}

/// Tiny ELF e_machine probe (keeps this crate independent of runyx-elf).
fn runyx_elf_probe(b: &[u8]) -> Option<u16> {
    if b.len() >= 20 && &b[0..4] == b"\x7fELF" && b[4] == 2 && b[5] == 1 {
        Some(u16::from_le_bytes([b[18], b[19]]))
    } else {
        None
    }
}

/// Read `etc/os-release` inside a rootfs and return (distro, release).
/// `distro` is the os-release `ID` when present (e.g. "debian", "alpine"),
/// otherwise the first word of `NAME` lowercased. `release` prefers
/// `VERSION_CODENAME` then `VERSION_ID`.
pub fn detect_os(rootfs: &Path) -> (String, String) {
    let mut text = fs::read_to_string(rootfs.join("etc/os-release")).unwrap_or_default();
    if text.trim().is_empty() {
        text = fs::read_to_string(rootfs.join("usr/lib/os-release")).unwrap_or_default();
    }
    let mut id = String::new();
    let mut name = String::new();
    let mut version_id = String::new();
    let mut codename = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim().trim_matches('"').trim_matches('\'').trim();
        match k.trim() {
            "ID" => id = v.to_string(),
            "NAME" => name = v.to_string(),
            "VERSION_ID" => version_id = v.to_string(),
            "VERSION_CODENAME" => codename = v.to_string(),
            _ => {}
        }
    }
    let distro = if !id.is_empty() {
        id.to_lowercase()
    } else if !name.is_empty() {
        name.split_whitespace().next().unwrap_or("").to_lowercase()
    } else {
        "imported".to_string()
    };
    let release = if !codename.is_empty() {
        codename
    } else {
        version_id
    };
    (distro, release)
}

/// Detect the guest architecture by reading the ELF header of the shell
/// (`/bin/sh`, following symlinks inside the rootfs).
pub fn detect_arch(rootfs: &Path) -> Option<&'static str> {
    let mut candidate = rootfs.join("bin/sh");
    if !candidate.exists() {
        candidate = rootfs.join("usr/bin/sh");
    }
    let mut path = candidate;
    for _ in 0..8 {
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => return None,
        };
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&path).ok()?;
            let next = if target.is_absolute() {
                rootfs.join(target.strip_prefix("/").ok()?)
            } else {
                path.parent()?.join(target)
            };
            path = next;
            continue;
        }
        let bytes = fs::read(&path).ok()?;
        if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
            return None;
        }
        let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
        return match machine {
            0xB7 => Some("aarch64"),
            0x3E => Some("x86_64"),
            0x28 => Some("arm"),
            0xF3 => Some("riscv64"),
            0x03 => Some("x86"),
            _ => None,
        };
    }
    None
}

pub fn host_arch() -> Option<&'static str> {
    #[cfg(target_arch = "aarch64")]
    {
        Some("aarch64")
    }
    #[cfg(target_arch = "x86_64")]
    {
        Some("x86_64")
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        None
    }
}

// ── sha256 (self-contained; used for download/layer integrity) ──────────────

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn process(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut a = self.h[0];
        let mut b = self.h[1];
        let mut c = self.h[2];
        let mut d = self.h[3];
        let mut e = self.h[4];
        let mut f = self.h[5];
        let mut g = self.h[6];
        let mut hh = self.h[7];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(hh);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.process(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.process(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len * 8;
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        self.update(&bit_len.to_be_bytes());
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        out
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(&h.finalize())
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

// ── safe archive extraction ─────────────────────────────────────────────────

fn read_exact_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> std::io::Result<bool> {
    let mut got = 0;
    while got < buf.len() {
        let n = r.read(&mut buf[got..])?;
        if n == 0 {
            if got == 0 {
                return Ok(false);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated tar stream",
            ));
        }
        got += n;
    }
    Ok(true)
}

fn tar_octal(field: &[u8]) -> u64 {
    let mut v: u64 = 0;
    for &b in field {
        if b == 0 || b == b' ' {
            continue;
        }
        if b.is_ascii_digit() {
            v = v.saturating_mul(8).saturating_add((b - b'0') as u64);
        } else {
            break;
        }
    }
    v
}

/// Sanitize an archive member path. Absolute paths are rejected, `..`
/// components are rejected. Returns the relative path inside the rootfs.
fn sanitize_member(name: &[u8]) -> Result<PathBuf, String> {
    let s = String::from_utf8_lossy(name);
    let s = s.trim_end_matches('\0');
    if s.is_empty() {
        return Err("empty member name".into());
    }
    if s.starts_with('/') {
        return Err(format!("refusing absolute member path: {s}"));
    }
    let p = Path::new(s);
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir => return Err(format!("refusing '..' in member path: {s}")),
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!("refusing absolute member path: {s}"))
            }
        }
    }
    Ok(out)
}

#[derive(Debug)]
pub struct ExtractStats {
    pub files: usize,
    pub dirs: usize,
    pub links: usize,
    pub skipped: usize,
    pub whiteouts: usize,
}

/// Extract a tar stream into `dest` safely. `dest` is created if missing.
/// Supported: regular files, directories, symlinks, hardlinks, fifos (skipped),
/// device nodes (skipped by default), PAX/GNU long names, OCI whiteouts.
pub fn extract_tar<R: Read>(mut r: R, dest: &Path) -> Result<ExtractStats, String> {
    fs::create_dir_all(dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
    let mut stats = ExtractStats {
        files: 0,
        dirs: 0,
        links: 0,
        skipped: 0,
        whiteouts: 0,
    };
    let mut long_name: Option<Vec<u8>> = None;
    let mut long_link: Option<Vec<u8>> = None;
    let mut pax_path: Option<Vec<u8>> = None;
    let mut pax_link: Option<Vec<u8>> = None;

    loop {
        let mut hdr = [0u8; 512];
        if !read_exact_or_eof(&mut r, &mut hdr).map_err(|e| e.to_string())? {
            break;
        }
        if hdr.iter().all(|&b| b == 0) {
            break; // end-of-archive marker
        }
        // checksum verification (unsigned sum)
        let stored = tar_octal(&hdr[148..156]);
        let mut sum: u64 = 0;
        for (i, &b) in hdr.iter().enumerate() {
            sum += if (148..156).contains(&i) {
                b' ' as u64
            } else {
                b as u64
            };
        }
        if stored != 0 && stored != sum {
            return Err(format!("tar header checksum mismatch ({stored} != {sum})"));
        }

        let name_field = &hdr[0..100];
        let size = tar_octal(&hdr[124..136]) as usize;
        let mode = tar_octal(&hdr[100..108]) as u32;
        let typeflag = hdr[156];
        let link_field = &hdr[157..257];
        let magic = &hdr[257..263];
        let prefix = &hdr[345..500];

        let mut full_name: Vec<u8> = Vec::new();
        if magic.starts_with(b"ustar") && prefix.iter().any(|&b| b != 0) {
            let p: Vec<u8> = prefix.iter().cloned().take_while(|&b| b != 0).collect();
            full_name.extend_from_slice(&p);
            full_name.push(b'/');
        }
        full_name.extend_from_slice(
            name_field
                .iter()
                .cloned()
                .take_while(|&b| b != 0)
                .collect::<Vec<u8>>()
                .as_slice(),
        );
        if let Some(n) = long_name.take() {
            full_name = n;
        }
        if let Some(n) = pax_path.take() {
            full_name = n;
        }
        let mut link: Vec<u8> = link_field.iter().cloned().take_while(|&b| b != 0).collect();
        if let Some(l) = long_link.take() {
            link = l;
        }
        if let Some(l) = pax_link.take() {
            link = l;
        }

        // Read payload (rounded up to 512).
        let mut payload = vec![0u8; size];
        if size > 0 {
            r.read_exact(&mut payload)
                .map_err(|e| format!("truncated member data: {e}"))?;
            let pad = (512 - (size % 512)) % 512;
            let mut skip = vec![0u8; pad];
            if pad > 0 {
                r.read_exact(&mut skip).map_err(|e| e.to_string())?;
            }
        }

        match typeflag {
            b'L' => {
                long_name = Some(payload.into_iter().take_while(|&b| b != 0).collect());
                continue;
            }
            b'K' => {
                long_link = Some(payload.into_iter().take_while(|&b| b != 0).collect());
                continue;
            }
            b'x' | b'g' => {
                let text = String::from_utf8_lossy(&payload);
                for line in text.split('\n') {
                    if line.is_empty() {
                        continue;
                    }
                    let rec = match line.split_once(' ') {
                        Some((_, rest)) => rest,
                        None => continue,
                    };
                    if let Some(v) = rec.strip_prefix("path=") {
                        pax_path = Some(v.as_bytes().to_vec());
                    } else if let Some(v) = rec.strip_prefix("linkpath=") {
                        pax_link = Some(v.as_bytes().to_vec());
                    }
                }
                continue;
            }
            _ => {}
        }

        let rel = sanitize_member(&full_name)?;
        if rel.as_os_str().is_empty() {
            // Entry describes the root directory ("./") itself.
            continue;
        }

        // OCI whiteouts (only meaningful inside layer tarballs).
        if let Some(fname) = rel.file_name().and_then(|s| s.to_str()) {
            if fname == ".wh..wh..opq" {
                if let Some(parent) = rel.parent() {
                    let d = dest.join(parent);
                    if d.is_dir() {
                        if let Ok(rd) = fs::read_dir(&d) {
                            for ent in rd.flatten() {
                                let p = ent.path();
                                if p.is_dir()
                                    && !p
                                        .symlink_metadata()
                                        .map(|m| m.file_type().is_symlink())
                                        .unwrap_or(false)
                                {
                                    let _ = fs::remove_dir_all(&p);
                                } else {
                                    let _ = fs::remove_file(&p);
                                }
                            }
                        }
                    }
                }
                stats.whiteouts += 1;
                continue;
            }
            if let Some(target) = fname.strip_prefix(".wh.") {
                let victim = rel.with_file_name(target);
                let vp = dest.join(&victim);
                let _ = fs::remove_file(&vp);
                let _ = fs::remove_dir_all(&vp);
                stats.whiteouts += 1;
                continue;
            }
        }

        let out_path = dest.join(&rel);

        // Convenience: if an existing file obstructs a directory, remove it.
        if typeflag == b'5' {
            if let Ok(md) = fs::symlink_metadata(&out_path) {
                if !md.is_dir() {
                    let _ = fs::remove_file(&out_path);
                }
            }
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }

        match typeflag {
            0 | b'0' | b'7' => {
                // If a symlink/dir already exists at this path, replace it.
                if let Ok(md) = fs::symlink_metadata(&out_path) {
                    if md.file_type().is_symlink() || md.is_dir() {
                        let _ = fs::remove_file(&out_path);
                        let _ = fs::remove_dir_all(&out_path);
                    }
                }
                let mut f = fs::File::create(&out_path)
                    .map_err(|e| format!("create {}: {e}", out_path.display()))?;
                f.write_all(&payload).map_err(|e| e.to_string())?;
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(mode & 0o7777));
                stats.files += 1;
            }
            b'5' => {
                fs::create_dir_all(&out_path)
                    .map_err(|e| format!("mkdir {}: {e}", out_path.display()))?;
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(mode & 0o7777));
                stats.dirs += 1;
            }
            b'2' => {
                let target = String::from_utf8_lossy(&link).into_owned();
                if target.is_empty() {
                    stats.skipped += 1;
                    continue;
                }
                let _ = fs::remove_file(&out_path);
                std::os::unix::fs::symlink(&target, &out_path)
                    .map_err(|e| format!("symlink {}: {e}", out_path.display()))?;
                stats.links += 1;
            }
            b'1' => {
                let link_str = String::from_utf8_lossy(&link).into_owned();
                // Hardlink targets must stay inside the rootfs.
                let link_rel = match sanitize_member(link_str.as_bytes()) {
                    Ok(p) => p,
                    Err(_) => {
                        stats.skipped += 1;
                        continue;
                    }
                };
                let src = dest.join(&link_rel);
                let _ = fs::remove_file(&out_path);
                match fs::hard_link(&src, &out_path) {
                    Ok(_) => stats.links += 1,
                    Err(_) => {
                        // Fallback: copy if hardlink fails (e.g. cross-device).
                        if let Ok(data) = fs::read(&src) {
                            if fs::write(&out_path, data).is_ok() {
                                stats.files += 1;
                            }
                        }
                    }
                }
            }
            b'3' | b'4' => {
                // Device nodes cannot be created without privileges; policy is to
                // skip them and let the guest's /dev bind mapping provide devices.
                stats.skipped += 1;
            }
            b'6' => {
                // FIFOs are not created during import.
                stats.skipped += 1;
            }
            _ => {
                stats.skipped += 1;
            }
        }
    }
    Ok(stats)
}

fn open_decompressed(archive: &Path) -> Result<Box<dyn Read>, String> {
    let mut f = fs::File::open(archive).map_err(|e| format!("open {}: {e}", archive.display()))?;
    let mut magic = [0u8; 6];
    let n = f.read(&mut magic).map_err(|e| e.to_string())?;
    let magic = &magic[..n];
    drop(f);
    if magic.starts_with(&[0x1f, 0x8b]) {
        let child = Command::new("gzip")
            .arg("-dc")
            .arg(archive)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to spawn gzip: {e}"))?;
        Ok(Box::new(child.stdout.ok_or("no gzip stdout")?))
    } else if magic.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) {
        let child = Command::new("xz")
            .arg("-dc")
            .arg(archive)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to spawn xz: {e}"))?;
        Ok(Box::new(child.stdout.ok_or("no xz stdout")?))
    } else if magic.starts_with(&[0x5d, 0x00, 0x00]) || magic.starts_with(&[0x02, 0x21, 0x4c, 0x18])
    {
        let child = Command::new("zstd")
            .args(["-dc", "--no-progress"])
            .arg(archive)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to spawn zstd: {e}"))?;
        Ok(Box::new(child.stdout.ok_or("no zstd stdout")?))
    } else {
        let f = fs::File::open(archive).map_err(|e| e.to_string())?;
        Ok(Box::new(BufReader::new(f)))
    }
}

/// Import a rootfs archive (.tar, .tar.gz, .tar.xz, .tar.zst) into `dest`.
/// If `dest` already exists it must be empty or not exist.
pub fn import_archive(archive: &Path, dest: &Path) -> Result<ExtractStats, String> {
    if dest.exists() {
        let mut rd = fs::read_dir(dest).map_err(|e| e.to_string())?;
        if rd.next().is_some() {
            return Err(format!(
                "{} already exists and is not empty",
                dest.display()
            ));
        }
    }
    let reader = open_decompressed(archive)?;
    extract_tar(reader, dest)
}

/// Export a rootfs directory as a tar.gz archive.
pub fn export_archive(rootfs: &Path, out: &Path) -> Result<(), String> {
    let status = Command::new("tar")
        .arg("-czf")
        .arg(out)
        .arg("-C")
        .arg(rootfs)
        .arg("--exclude")
        .arg(MANIFEST_NAME)
        .arg(".")
        .status()
        .map_err(|e| format!("tar: {e}"))?;
    if !status.success() {
        return Err(format!("tar exited with {status}"));
    }
    Ok(())
}

// ── HTTP helpers (curl subprocess; documented runtime dependency) ───────────

fn curl(args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("curl")
        .args(["-fsSL", "--retry", "3", "--connect-timeout", "20"])
        .args(args)
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

fn curl_to_file(args: &[&str], path: &Path) -> Result<(), String> {
    let status = Command::new("curl")
        .args(["-fsSL", "--retry", "3", "--connect-timeout", "20", "-o"])
        .arg(path)
        .args(args)
        .status()
        .map_err(|e| format!("curl: {e}"))?;
    if !status.success() {
        return Err(format!("curl failed ({status})"));
    }
    Ok(())
}

/// Extract a JSON string value following `"key"`.
fn json_str<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut start = 0usize;
    while let Some(pos) = text[start..].find(&needle) {
        let mut rest = &text[start + pos + needle.len()..];
        rest = rest.trim_start();
        if let Some(r) = rest.strip_prefix(':') {
            rest = r.trim_start();
            if let Some(r) = rest.strip_prefix('"') {
                if let Some(end) = r.find('"') {
                    return Some(&r[..end]);
                }
            }
        }
        start = start + pos + needle.len();
    }
    None
}

fn yaml_field(block: &str, key: &str) -> Option<String> {
    for line in block.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix(&format!("{key}:")) {
            return Some(rest.trim().trim_matches('"').to_string());
        }
    }
    None
}

fn now_iso() -> String {
    // seconds since epoch -> simple UTC string without extra dependencies
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

// ── distribution installers ─────────────────────────────────────────────────

pub struct InstallResult {
    pub manifest: Manifest,
    pub archive_sha256: String,
    pub extract: Option<ExtractStats>,
}

/// Install a distribution rootfs into `dest`. Supported: `debian` (Docker
/// registry official image, verified layer digests), `alpine` (official
/// minirootfs, verified sha256).
pub fn install_distro(distro: &str, dest: &Path) -> Result<InstallResult, String> {
    let arch = host_arch().ok_or("unsupported host architecture")?;
    match distro {
        "debian" => install_debian(dest, arch, "bookworm-slim"),
        "ubuntu" => install_ubuntu(dest, arch, "noble"),
        "alpine" => install_alpine(dest, arch),
        _ => Err(format!(
            "unsupported distribution '{distro}' (supported: debian, ubuntu, alpine)"
        )),
    }
}

fn install_alpine(dest: &Path, arch: &str) -> Result<InstallResult, String> {
    let a = match arch {
        "aarch64" => "aarch64",
        "x86_64" => "x86_64",
        _ => return Err(format!("alpine: unsupported arch {arch}")),
    };
    let yaml = curl(&[
        "-H",
        "User-Agent: runyx",
        "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/{a}/latest-releases.yaml",
    ])?;
    let yaml = String::from_utf8_lossy(&yaml).into_owned();
    // Find the minirootfs block (blocks are separated by "-" list items).
    let mut file = None;
    let mut sha256 = None;
    let mut version = None;
    for block in yaml.split("\n- ") {
        if block.contains("flavor: alpine-minirootfs") {
            version = yaml_field(block, "version");
            file = yaml_field(block, "file");
            sha256 = yaml_field(block, "sha256");
            break;
        }
    }
    let (file, sha256, version) = match (file, sha256, version) {
        (Some(f), Some(s), Some(v)) => (f, s, v),
        _ => {
            return Err("alpine: could not locate minirootfs entry in latest-releases.yaml".into())
        }
    };
    let url = format!(
        "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/{a}/{}",
        file
    );
    let tmp = std::env::temp_dir().join(format!("runyx-alpine-{}.tar.gz", std::process::id()));
    curl_to_file(&["-H", "User-Agent: runyx", &url], &tmp)?;
    let got = sha256_file(&tmp).map_err(|e| e.to_string())?;
    let want = sha256;
    if !want.is_empty() && got != want {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "alpine: sha256 mismatch (got {got}, expected {want})"
        ));
    }
    let stats = import_archive(&tmp, dest)?;
    let _ = fs::remove_file(&tmp);
    let manifest = Manifest {
        format: 1,
        distro: "alpine".into(),
        release: version,
        arch: a.to_string(),
        created_at: now_iso(),
        source: url,
        source_sha256: Some(got.clone()),
        runyx_version: env!("CARGO_PKG_VERSION").to_string(),
    };
    manifest.save(dest).map_err(|e| e.to_string())?;
    Ok(InstallResult {
        manifest,
        archive_sha256: got,
        extract: Some(stats),
    })
}

fn install_ubuntu(dest: &Path, arch: &str, tag: &str) -> Result<InstallResult, String> {
    let oci_arch = match arch {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        _ => return Err(format!("ubuntu: unsupported arch {arch}")),
    };
    install_from_registry("ubuntu", tag, oci_arch, dest)
}

fn install_debian(dest: &Path, arch: &str, tag: &str) -> Result<InstallResult, String> {
    let oci_arch = match arch {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        _ => return Err(format!("debian: unsupported arch {arch}")),
    };
    install_from_registry("debian", tag, oci_arch, dest)
}

/// Pull an official Docker Hub library image (single-arch) and extract its
/// layers as the rootfs. Every layer blob is verified against the digest
/// listed in the signed-by-TLS manifest before extraction.
fn install_from_registry(
    image: &str,
    tag: &str,
    oci_arch: &str,
    dest: &Path,
) -> Result<InstallResult, String> {
    let repo = format!("library/{image}");
    let token_body = curl(&[&format!(
        "https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
    )])?;
    let token_body = String::from_utf8_lossy(&token_body).into_owned();
    let token = json_str(&token_body, "token")
        .ok_or_else(|| {
            format!(
                "registry: no token in auth response: {}",
                truncate(&token_body, 200)
            )
        })?
        .to_string();
    let auth = format!("Authorization: Bearer {token}");
    let accept = "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
    let base = format!("https://registry-1.docker.io/v2/{repo}");

    let top = curl(&[
        "-H",
        &auth,
        "-H",
        accept,
        &format!("{base}/manifests/{tag}"),
    ])?;
    let top = String::from_utf8_lossy(&top).into_owned();

    // Resolve multi-arch index to the requested platform manifest.
    let manifest = if top.contains("\"manifests\"") && !top.contains("\"layers\"") {
        let mut chosen: Option<String> = None;
        let mut rest = top.as_str();
        while let Some(pos) = rest.find("\"digest\"") {
            let after = &rest[pos..];
            if let Some(d) = json_str(after, "digest") {
                // Look back a little for the platform architecture near this entry.
                let ctx_start = pos.saturating_sub(400);
                let ctx = &rest[ctx_start..pos];
                if ctx.contains(&format!("\"architecture\":\"{oci_arch}\""))
                    || ctx.contains(&format!("\"architecture\": \"{oci_arch}\""))
                {
                    chosen = Some(format!("sha256:{d}"));
                    break;
                }
            }
            rest = &rest[pos + 8..];
        }
        let digest =
            chosen.ok_or_else(|| format!("registry: no manifest for architecture {oci_arch}"))?;
        let m = curl(&[
            "-H",
            &auth,
            "-H",
            accept,
            &format!("{base}/manifests/{digest}"),
        ])?;
        String::from_utf8_lossy(&m).into_owned()
    } else {
        top
    };

    // Extract layer list: each layer object has "digest" inside the "layers" array.
    let layers_key = manifest
        .find("\"layers\"")
        .ok_or("registry: manifest has no layers")?;
    let layers_txt = &manifest[layers_key..];
    let mut layer_digests: Vec<String> = Vec::new();
    let mut rest = layers_txt;
    while let Some(pos) = rest.find("\"digest\"") {
        let after = &rest[pos..];
        if let Some(d) = json_str(after, "digest") {
            layer_digests.push(format!("sha256:{d}"));
        }
        rest = &rest[pos + 9..];
    }
    if layer_digests.is_empty() {
        return Err("registry: no layer digests found".into());
    }

    let mut files = 0usize;
    let mut skipped = 0usize;
    let mut whiteouts = 0usize;
    for (i, digest) in layer_digests.iter().enumerate() {
        let tmp =
            std::env::temp_dir().join(format!("runyx-layer-{}-{}.tgz", std::process::id(), i));
        curl_to_file(&["-H", &auth, &format!("{base}/blobs/{digest}")], &tmp)?;
        let got = sha256_file(&tmp).map_err(|e| e.to_string())?;
        let want = digest.trim_start_matches("sha256:");
        if got != want {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "registry: layer {i} digest mismatch (got {got}, expected {want})"
            ));
        }
        let reader = open_decompressed(&tmp)?;
        let stats = extract_tar(reader, dest)?;
        files += stats.files;
        skipped += stats.skipped;
        whiteouts += stats.whiteouts;
        let _ = fs::remove_file(&tmp);
    }

    // Copy the host resolver configuration into the rootfs if it has none —
    // guest networking shares the host network namespace, so DNS must match.
    seed_resolver(dest);

    let manifest_out = Manifest {
        format: 1,
        distro: image.to_string(),
        release: tag.to_string(),
        arch: oci_arch.to_string(),
        created_at: now_iso(),
        source: format!("docker.io/library/{image}:{tag} ({oci_arch})"),
        source_sha256: None,
        runyx_version: env!("CARGO_PKG_VERSION").to_string(),
    };
    manifest_out.save(dest).map_err(|e| e.to_string())?;
    Ok(InstallResult {
        manifest: manifest_out,
        archive_sha256: String::new(),
        extract: Some(ExtractStats {
            files,
            dirs: 0,
            links: 0,
            skipped,
            whiteouts,
        }),
    })
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() > n {
        format!("{}…", &s[..n])
    } else {
        s.to_string()
    }
}

/// If the rootfs has no /etc/resolv.conf (or it is empty), mirror the host's.
pub fn seed_resolver(rootfs: &Path) -> bool {
    let dst = rootfs.join("etc/resolv.conf");
    let has = fs::read_to_string(&dst)
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if has {
        return false;
    }
    // On Android there is no /etc/resolv.conf (DNS lives in netd), so fall
    // back to public resolvers when the host has no local one.
    let host = match fs::read_to_string("/etc/resolv.conf") {
        Ok(s) if !s.trim().is_empty() => s,
        _ => "nameserver 1.1.1.1\nnameserver 8.8.8.8\n".to_string(),
    };
    if let Some(parent) = dst.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::remove_file(&dst);
    fs::write(&dst, host).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("runyx-rootfs-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn tar_entry(name: &str, data: &[u8], typeflag: u8, link: &str) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        let mode = if typeflag == b'5' {
            "0000755"
        } else {
            "0000644"
        };
        h[100..107].copy_from_slice(mode.as_bytes());
        let size = format!("{:011o}\0", data.len());
        h[124..136].copy_from_slice(size.as_bytes());
        h[156] = typeflag;
        if !link.is_empty() {
            h[157..157 + link.len()].copy_from_slice(link.as_bytes());
        }
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        // checksum
        for b in &mut h[148..156] {
            *b = b' ';
        }
        let sum: u32 = h.iter().map(|&b| b as u32).sum();
        let csum = format!("{:06o}\0 ", sum);
        h[148..156].copy_from_slice(csum.as_bytes());
        let mut out = h.to_vec();
        if !data.is_empty() {
            out.extend_from_slice(data);
            let pad = (512 - (data.len() % 512)) % 512;
            out.extend(std::iter::repeat_n(0u8, pad));
        }
        out
    }

    fn tar_end() -> Vec<u8> {
        vec![0u8; 1024]
    }

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn extract_tar_rejects_traversal() {
        let d = temp_dir("trav");
        let mut tar = Vec::new();
        tar.extend(tar_entry("../evil", b"x", b'0', ""));
        tar.extend(tar_end());
        let err = extract_tar(&tar[..], &d).unwrap_err();
        assert!(err.contains(".."), "unexpected error: {err}");
        assert!(!d.join("../evil").exists());
    }

    #[test]
    fn extract_tar_rejects_absolute() {
        let d = temp_dir("abs");
        let mut tar = Vec::new();
        tar.extend(tar_entry("/etc/passwd", b"x", b'0', ""));
        tar.extend(tar_end());
        assert!(extract_tar(&tar[..], &d).is_err());
    }

    #[test]
    fn extract_tar_writes_files_dirs_symlinks() {
        let d = temp_dir("ok");
        let mut tar = Vec::new();
        tar.extend(tar_entry("etc/", b"", b'5', ""));
        tar.extend(tar_entry("etc/hostname", b"runyx\n", b'0', ""));
        tar.extend(tar_entry("bin/sh", b"", b'2', "../usr/bin/dash"));
        tar.extend(tar_end());
        let stats = extract_tar(&tar[..], &d).unwrap();
        assert_eq!(stats.files, 1);
        assert_eq!(stats.links, 1);
        assert_eq!(
            fs::read_to_string(d.join("etc/hostname")).unwrap(),
            "runyx\n"
        );
        let target = fs::read_link(d.join("bin/sh")).unwrap();
        assert_eq!(target.to_string_lossy(), "../usr/bin/dash");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn extract_tar_handles_whiteouts() {
        let d = temp_dir("wh");
        fs::create_dir_all(d.join("old")).unwrap();
        fs::write(d.join("old/file"), b"bye").unwrap();
        let mut tar = Vec::new();
        tar.extend(tar_entry("old/.wh.file", b"", b'0', ""));
        tar.extend(tar_end());
        extract_tar(&tar[..], &d).unwrap();
        assert!(!d.join("old/file").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn manifest_roundtrip() {
        let m = Manifest {
            format: 1,
            distro: "debian".into(),
            release: "bookworm".into(),
            arch: "arm64".into(),
            created_at: "unix:0".into(),
            source: "test".into(),
            source_sha256: Some("abc".into()),
            runyx_version: "0.1.0".into(),
        };
        let j = m.to_json();
        let m2 = Manifest::from_json(&j).unwrap();
        assert_eq!(m2.distro, "debian");
        assert_eq!(m2.source_sha256.as_deref(), Some("abc"));
    }

    #[test]
    fn detect_os_and_arch() {
        let d = temp_dir("detect");
        fs::create_dir_all(d.join("etc")).unwrap();
        fs::create_dir_all(d.join("bin")).unwrap();
        fs::write(
            d.join("etc/os-release"),
            "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n",
        )
        .unwrap();
        let (distro, release) = detect_os(&d);
        assert_eq!(distro, "debian");
        assert_eq!(release, "bookworm");
        // Symlinked /bin/sh -> busybox-like ELF header (aarch64) in bin/toy.
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[18] = 0xB7;
        elf[19] = 0x00;
        fs::write(d.join("bin/toy"), &elf).unwrap();
        std::os::unix::fs::symlink("toy", d.join("bin/sh")).unwrap();
        assert_eq!(detect_arch(&d), Some("aarch64"));
        let _ = fs::remove_dir_all(&d);
    }
}
