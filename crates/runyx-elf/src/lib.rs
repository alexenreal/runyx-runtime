//! Minimal, defensive ELF64 + shebang inspection.
//!
//! Runyx only needs a handful of facts about a guest executable:
//!   * is it a 64-bit ELF for the host's machine?
//!   * does it carry a `PT_INTERP` (dynamic loader) and what path is it?
//!   * if it is a script, what shebang interpreter and optional argument?

pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const PT_INTERP: u32 = 3;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;

pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfInfo {
    pub class64: bool,
    pub little_endian: bool,
    pub e_type: u16,
    pub machine: u16,
    /// Absolute interpreter path from PT_INTERP, if present.
    pub interp: Option<String>,
    pub has_interp: bool,
    pub phnum: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shebang {
    pub interpreter: String,
    pub optional_arg: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutableKind {
    Elf(ElfInfo),
    Script(Shebang),
    /// Not an ELF or a `#!` script (could be a binary for another format, or garbage).
    Other,
}

fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}
fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn rd_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Parse an ELF64 header + program headers from a byte buffer.
/// Returns `None` if the buffer is not a valid ELF64 image.
pub fn parse_elf(buf: &[u8]) -> Option<ElfInfo> {
    if buf.len() < 64 || buf[0..4] != ELF_MAGIC {
        return None;
    }
    let class64 = buf[4] == ELFCLASS64;
    let little_endian = buf[5] == ELFDATA2LSB;
    if !class64 || !little_endian {
        // 32-bit or big-endian images are not loadable on the supported targets;
        // report them accurately instead of guessing.
        return Some(ElfInfo {
            class64,
            little_endian,
            e_type: rd_u16(buf, 16)?,
            machine: rd_u16(buf, 18)?,
            interp: None,
            has_interp: false,
            phnum: 0,
        });
    }
    let e_type = rd_u16(buf, 16)?;
    let machine = rd_u16(buf, 18)?;
    let phoff = rd_u64(buf, 32)? as usize;
    let phentsize = rd_u16(buf, 54)? as usize;
    let phnum = rd_u16(buf, 56)?;

    let mut interp = None;
    let mut has_interp = false;
    if phentsize >= 56 && phnum > 0 && phnum < 1024 {
        for i in 0..phnum as usize {
            let off = phoff.checked_add(i.checked_mul(phentsize)?)?;
            let ph = match buf.get(off..off + 56) {
                Some(v) => v,
                None => break,
            };
            let p_type = rd_u32(ph, 0)?;
            if p_type == PT_INTERP {
                has_interp = true;
                let p_offset = rd_u64(ph, 8)? as usize;
                let p_filesz = rd_u64(ph, 32)? as usize;
                if p_filesz > 0 && p_filesz <= 4096 {
                    if let Some(raw) = buf.get(p_offset..p_offset + p_filesz) {
                        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                        if let Ok(s) = std::str::from_utf8(&raw[..end]) {
                            interp = Some(s.to_string());
                        }
                    }
                }
            }
        }
    }

    Some(ElfInfo {
        class64,
        little_endian,
        e_type,
        machine,
        interp,
        has_interp,
        phnum,
    })
}

/// Parse a `#!` line. Per Linux conventions the interpreter path is everything
/// after `#!` up to the first whitespace; the remainder (trimmed) is a single
/// optional argument.
pub fn parse_shebang(buf: &[u8]) -> Option<Shebang> {
    if buf.len() < 2 || buf[0] != b'#' || buf[1] != b'!' {
        return None;
    }
    let line_end = buf.iter().position(|&b| b == b'\n').unwrap_or(buf.len());
    let line = &buf[2..line_end];
    // strip trailing \r and any leading whitespace
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let line = line
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .map(|s| &line[s..])
        .unwrap_or(&[]);
    if line.is_empty() {
        return None;
    }
    let ws = line.iter().position(|&b| b == b' ' || b == b'\t');
    let (interp_bytes, arg_bytes) = match ws {
        Some(pos) => (&line[..pos], &line[pos..]),
        None => (line, &[][..]),
    };
    let interpreter = String::from_utf8_lossy(interp_bytes).into_owned();
    if interpreter.is_empty() {
        return None;
    }
    let arg_trim: &[u8] = {
        let s = arg_bytes
            .iter()
            .position(|&b| b != b' ' && b != b'\t')
            .map(|p| &arg_bytes[p..])
            .unwrap_or(&[]);
        // trailing whitespace trimmed
        let end = s
            .iter()
            .rposition(|&b| b != b' ' && b != b'\t' && b != 0)
            .map(|p| p + 1)
            .unwrap_or(0);
        &s[..end]
    };
    let optional_arg = if arg_trim.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(arg_trim).into_owned())
    };
    Some(Shebang {
        interpreter,
        optional_arg,
    })
}

/// Classify an executable by reading its first bytes.
pub fn inspect(buf: &[u8]) -> ExecutableKind {
    if let Some(info) = parse_elf(buf) {
        return ExecutableKind::Elf(info);
    }
    if let Some(sb) = parse_shebang(buf) {
        return ExecutableKind::Script(sb);
    }
    ExecutableKind::Other
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf_header(machine: u16, interp_off: Option<(usize, usize)>) -> Vec<u8> {
        let mut v = vec![0u8; 64 + 56];
        v[0..4].copy_from_slice(&ELF_MAGIC);
        v[4] = ELFCLASS64;
        v[5] = ELFDATA2LSB;
        v[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        v[18..20].copy_from_slice(&machine.to_le_bytes());
        v[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        v[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        v[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
        if let Some((off, len)) = interp_off {
            v[64..68].copy_from_slice(&PT_INTERP.to_le_bytes());
            v[64 + 8..64 + 16].copy_from_slice(&(off as u64).to_le_bytes());
            v[64 + 32..64 + 40].copy_from_slice(&(len as u64).to_le_bytes());
        }
        v
    }

    #[test]
    fn parses_aarch64_interp() {
        let interp = b"/lib/ld-linux-aarch64.so.1\0";
        let mut v = elf_header(EM_AARCH64, Some((64 + 56, interp.len())));
        v.extend_from_slice(interp);
        let info = parse_elf(&v).unwrap();
        assert_eq!(info.machine, EM_AARCH64);
        assert_eq!(info.interp.as_deref(), Some("/lib/ld-linux-aarch64.so.1"));
        assert!(info.has_interp);
    }

    #[test]
    fn static_elf_has_no_interp() {
        let v = elf_header(EM_AARCH64, None);
        let info = parse_elf(&v).unwrap();
        assert!(!info.has_interp);
        assert_eq!(info.interp, None);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_elf(b"not elf at all").is_none());
    }

    #[test]
    fn parses_shebang_and_optional_arg() {
        let sb = parse_shebang(b"#!/bin/sh -e\nfoo\n").unwrap();
        assert_eq!(sb.interpreter, "/bin/sh");
        assert_eq!(sb.optional_arg.as_deref(), Some("-e"));
        let sb2 = parse_shebang(b"#! /usr/bin/env python3\n").unwrap();
        assert_eq!(sb2.interpreter, "/usr/bin/env");
        assert_eq!(sb2.optional_arg.as_deref(), Some("python3"));
        assert!(parse_shebang(b"# not shebang\n").is_none());
        assert!(parse_shebang(b"#!\n").is_none());
    }
}
