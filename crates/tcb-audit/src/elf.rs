//! Fail-closed ELF64 x86-64 static/dynamic linkage auditor.
//!
//! Zero `unsafe`, zero panics, strictly bounds-checked. Rejects non-ELF64/non-x86-64
//! inputs or truncated headers so dynamic binaries can never be misclassified as static.

use crate::types::{AuditError, ElfAudit};
use std::collections::BTreeSet;

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EM_X86_64: u16 = 62;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;

const PF_X: u32 = 1;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;

#[derive(Debug, Clone, Copy)]
struct LoadSegment {
    vaddr: u64,
    offset: u64,
    filesz: u64,
}

/// Parses an ELF64 little-endian x86-64 executable and audits its linkage posture.
pub fn inspect_elf64(bytes: &[u8]) -> Result<ElfAudit, AuditError> {
    if bytes.len() < 64 {
        return Err(AuditError::Input(format!(
            "ELF file too small: {} bytes (need >= 64)",
            bytes.len()
        )));
    }
    if bytes[0..4] != ELF_MAGIC {
        return Err(AuditError::Input(
            "invalid ELF magic (not an ELF binary)".to_owned(),
        ));
    }
    if bytes[4] != ELFCLASS64 {
        return Err(AuditError::Input(format!(
            "unsupported ELF class {} (expected ELFCLASS64 = 2)",
            bytes[4]
        )));
    }
    if bytes[5] != ELFDATA2LSB {
        return Err(AuditError::Input(format!(
            "unsupported ELF endianness {} (expected little-endian = 1)",
            bytes[5]
        )));
    }

    let e_machine = read_u16(bytes, 18)?;
    if e_machine != EM_X86_64 {
        return Err(AuditError::Input(format!(
            "unsupported ELF machine {} (expected EM_X86_64 = 62)",
            e_machine
        )));
    }

    let e_phoff = read_u64(bytes, 32)?;
    let e_phentsize = read_u16(bytes, 54)?;
    let e_phnum = read_u16(bytes, 56)?;

    if e_phnum == 0 {
        return Err(AuditError::Input(
            "ELF executable has zero program headers".to_owned(),
        ));
    }
    if e_phentsize < 56 {
        return Err(AuditError::Input(format!(
            "invalid ELF64 program header entry size {e_phentsize} (expected >= 56)"
        )));
    }

    let ph_end = e_phoff
        .checked_add((e_phentsize as u64).saturating_mul(e_phnum as u64))
        .ok_or_else(|| AuditError::Input("ELF program header table overflow".to_owned()))?;
    if ph_end > bytes.len() as u64 {
        return Err(AuditError::Input(
            "ELF program header table truncated past EOF".to_owned(),
        ));
    }

    let mut loads: Vec<LoadSegment> = Vec::new();
    let mut pt_interp: Option<String> = None;
    let mut dynamic_range: Option<(usize, usize)> = None;
    let mut has_relro = false;
    let mut has_nx_stack = true; // Linux x86-64 defaults to NX unless PT_GNU_STACK requests PF_X

    for idx in 0..(e_phnum as u64) {
        let off = (e_phoff + idx * (e_phentsize as u64)) as usize;
        let p_type = read_u32(bytes, off)?;
        let p_flags = read_u32(bytes, off + 4)?;
        let p_offset = read_u64(bytes, off + 8)?;
        let p_vaddr = read_u64(bytes, off + 16)?;
        let p_filesz = read_u64(bytes, off + 32)?;

        match p_type {
            PT_LOAD => {
                loads.push(LoadSegment {
                    vaddr: p_vaddr,
                    offset: p_offset,
                    filesz: p_filesz,
                });
            }
            PT_INTERP => {
                let slice = checked_slice(bytes, p_offset, p_filesz, "PT_INTERP")?;
                let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                let interp = std::str::from_utf8(&slice[..end])
                    .map_err(|_| AuditError::Input("non-UTF-8 PT_INTERP string".to_owned()))?
                    .to_owned();
                pt_interp = Some(interp);
            }
            PT_DYNAMIC => {
                let start = usize::try_from(p_offset)
                    .map_err(|_| AuditError::Input("PT_DYNAMIC offset overflow".to_owned()))?;
                let len = usize::try_from(p_filesz)
                    .map_err(|_| AuditError::Input("PT_DYNAMIC size overflow".to_owned()))?;
                let end = start
                    .checked_add(len)
                    .ok_or_else(|| AuditError::Input("PT_DYNAMIC range overflow".to_owned()))?;
                if end > bytes.len() {
                    return Err(AuditError::Input(
                        "PT_DYNAMIC truncated past EOF".to_owned(),
                    ));
                }
                dynamic_range = Some((start, end));
            }
            PT_GNU_RELRO => {
                has_relro = true;
            }
            PT_GNU_STACK => {
                has_nx_stack = (p_flags & PF_X) == 0;
            }
            _ => {}
        }
    }

    let mut dt_needed_set: BTreeSet<String> = BTreeSet::new();
    let mut has_dynamic_table = false;

    if let Some((dyn_start, dyn_end)) = dynamic_range {
        has_dynamic_table = true;
        let dyn_bytes = &bytes[dyn_start..dyn_end];
        let mut needed_offsets: Vec<u64> = Vec::new();
        let mut strtab_vaddr: Option<u64> = None;
        let mut strsz: Option<u64> = None;

        let mut cursor = 0usize;
        while cursor + 16 <= dyn_bytes.len() {
            let d_tag = read_u64(dyn_bytes, cursor)?;
            let d_val = read_u64(dyn_bytes, cursor + 8)?;
            cursor += 16;
            match d_tag {
                DT_NULL => break,
                DT_NEEDED => needed_offsets.push(d_val),
                DT_STRTAB => strtab_vaddr = Some(d_val),
                DT_STRSZ => strsz = Some(d_val),
                _ => {}
            }
        }

        if !needed_offsets.is_empty() {
            let tab_vaddr = strtab_vaddr.ok_or_else(|| {
                AuditError::Input("ELF PT_DYNAMIC has DT_NEEDED without DT_STRTAB".to_owned())
            })?;
            let tab_off = vaddr_to_offset(&loads, tab_vaddr).ok_or_else(|| {
                AuditError::Input(format!(
                    "ELF DT_STRTAB vaddr 0x{tab_vaddr:x} not mapped in any PT_LOAD segment"
                ))
            })?;
            let max_len = match strsz {
                Some(sz) => usize::try_from(sz)
                    .map_err(|_| AuditError::Input("DT_STRSZ overflow".to_owned()))?,
                None => bytes.len().saturating_sub(tab_off),
            };
            let strtab = checked_slice(bytes, tab_off as u64, max_len as u64, "DT_STRTAB")?;
            for off in needed_offsets {
                let start = usize::try_from(off).map_err(|_| {
                    AuditError::Input("DT_NEEDED string offset overflow".to_owned())
                })?;
                if start >= strtab.len() {
                    return Err(AuditError::Input(
                        "DT_NEEDED offset out of DT_STRTAB bounds".to_owned(),
                    ));
                }
                let rest = &strtab[start..];
                let nul = rest.iter().position(|&b| b == 0).ok_or_else(|| {
                    AuditError::Input("unterminated DT_NEEDED string".to_owned())
                })?;
                let lib = std::str::from_utf8(&rest[..nul])
                    .map_err(|_| AuditError::Input("non-UTF-8 DT_NEEDED library name".to_owned()))?
                    .to_owned();
                dt_needed_set.insert(lib);
            }
        }
    }

    let dt_needed: Vec<String> = dt_needed_set.into_iter().collect();
    let is_static_self_contained =
        pt_interp.is_none() && dt_needed.is_empty() && !has_dynamic_table;

    // Heuristic scan for linked musl/glibc/Rust shim markers when inspecting ELF bytes.
    let musl_or_libc_linked = dt_needed.iter().any(|lib| {
        let lower = lib.to_ascii_lowercase();
        lower.contains("libc.so") || lower.contains("musl") || lower.contains("ld-linux")
    }) || pt_interp
        .as_deref()
        .map(|p| p.contains("ld-linux") || p.contains("ld-musl"))
        .unwrap_or(false)
        || contains_ascii_marker(bytes, b"ld-musl-x86_64")
        || contains_ascii_marker(bytes, b"__libc_start_main");

    Ok(ElfAudit {
        is_static_self_contained,
        pt_interp,
        dt_needed,
        has_relro,
        has_nx_stack,
        foreign_shims_linked: Vec::new(),
        musl_or_libc_linked,
    })
}

fn vaddr_to_offset(loads: &[LoadSegment], vaddr: u64) -> Option<usize> {
    for seg in loads {
        if vaddr >= seg.vaddr {
            let delta = vaddr - seg.vaddr;
            if delta < seg.filesz {
                let off = seg.offset.checked_add(delta)?;
                return usize::try_from(off).ok();
            }
        }
    }
    None
}

fn checked_slice<'a>(
    bytes: &'a [u8],
    offset: u64,
    len: u64,
    label: &str,
) -> Result<&'a [u8], AuditError> {
    let start = usize::try_from(offset)
        .map_err(|_| AuditError::Input(format!("{label} offset overflow")))?;
    let size =
        usize::try_from(len).map_err(|_| AuditError::Input(format!("{label} length overflow")))?;
    let end = start
        .checked_add(size)
        .ok_or_else(|| AuditError::Input(format!("{label} range overflow")))?;
    bytes
        .get(start..end)
        .ok_or_else(|| AuditError::Input(format!("{label} truncated past EOF")))
}

fn read_u16(bytes: &[u8], off: usize) -> Result<u16, AuditError> {
    let slice = bytes
        .get(off..off + 2)
        .ok_or_else(|| AuditError::Input("unexpected EOF reading u16".to_owned()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, AuditError> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or_else(|| AuditError::Input("unexpected EOF reading u32".to_owned()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(bytes: &[u8], off: usize) -> Result<u64, AuditError> {
    let slice = bytes
        .get(off..off + 8)
        .ok_or_else(|| AuditError::Input("unexpected EOF reading u64".to_owned()))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn contains_ascii_marker(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Builds a minimal synthetic ELF64 x86-64 binary for deterministic testing.
pub fn build_synthetic_elf64(dynamic_libs: &[&str], interp: Option<&str>) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELFCLASS64;
    buf[5] = ELFDATA2LSB;
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize

    let mut phs: Vec<[u8; 56]> = Vec::new();

    // PT_LOAD covering entire 4096 bytes at vaddr 0x400000
    let mut load = [0u8; 56];
    load[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
    load[4..8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    load[8..16].copy_from_slice(&0u64.to_le_bytes());
    load[16..24].copy_from_slice(&0x40_0000u64.to_le_bytes());
    load[32..40].copy_from_slice(&4096u64.to_le_bytes());
    load[40..48].copy_from_slice(&4096u64.to_le_bytes());
    phs.push(load);

    // PT_GNU_STACK (RW, non-executable)
    let mut stack = [0u8; 56];
    stack[0..4].copy_from_slice(&PT_GNU_STACK.to_le_bytes());
    stack[4..8].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
    phs.push(stack);

    let mut data_cursor = 1024usize;
    if let Some(interp_str) = interp {
        let start = data_cursor;
        let bytes = interp_str.as_bytes();
        buf[start..start + bytes.len()].copy_from_slice(bytes);
        buf[start + bytes.len()] = 0;
        let len = bytes.len() + 1;
        data_cursor += len;

        let mut ph = [0u8; 56];
        ph[0..4].copy_from_slice(&PT_INTERP.to_le_bytes());
        ph[4..8].copy_from_slice(&4u32.to_le_bytes());
        ph[8..16].copy_from_slice(&(start as u64).to_le_bytes());
        ph[16..24].copy_from_slice(&(0x40_0000u64 + start as u64).to_le_bytes());
        ph[32..40].copy_from_slice(&(len as u64).to_le_bytes());
        ph[40..48].copy_from_slice(&(len as u64).to_le_bytes());
        phs.push(ph);
    }

    if !dynamic_libs.is_empty() {
        let strtab_start = data_cursor;
        buf[data_cursor] = 0;
        data_cursor += 1;
        let mut needed_offs = Vec::new();
        for lib in dynamic_libs {
            let rel = (data_cursor - strtab_start) as u64;
            needed_offs.push(rel);
            let b = lib.as_bytes();
            buf[data_cursor..data_cursor + b.len()].copy_from_slice(b);
            data_cursor += b.len();
            buf[data_cursor] = 0;
            data_cursor += 1;
        }
        let strtab_len = (data_cursor - strtab_start) as u64;
        data_cursor = (data_cursor + 7) & !7;
        let dyn_start = data_cursor;
        let mut write_entry = |tag: u64, val: u64| {
            buf[data_cursor..data_cursor + 8].copy_from_slice(&tag.to_le_bytes());
            buf[data_cursor + 8..data_cursor + 16].copy_from_slice(&val.to_le_bytes());
            data_cursor += 16;
        };
        for off in needed_offs {
            write_entry(DT_NEEDED, off);
        }
        write_entry(DT_STRTAB, 0x40_0000u64 + strtab_start as u64);
        write_entry(DT_STRSZ, strtab_len);
        write_entry(DT_NULL, 0);
        let dyn_len = (data_cursor - dyn_start) as u64;

        let mut ph = [0u8; 56];
        ph[0..4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        ph[4..8].copy_from_slice(&6u32.to_le_bytes());
        ph[8..16].copy_from_slice(&(dyn_start as u64).to_le_bytes());
        ph[16..24].copy_from_slice(&(0x40_0000u64 + dyn_start as u64).to_le_bytes());
        ph[32..40].copy_from_slice(&dyn_len.to_le_bytes());
        ph[40..48].copy_from_slice(&dyn_len.to_le_bytes());
        phs.push(ph);
    }

    buf[56..58].copy_from_slice(&(phs.len() as u16).to_le_bytes());
    for (i, ph) in phs.iter().enumerate() {
        let off = 64 + i * 56;
        buf[off..off + 56].copy_from_slice(ph);
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_self_contained_elf_passes() {
        let elf = build_synthetic_elf64(&[], None);
        let audit = inspect_elf64(&elf).expect("valid static elf");
        assert!(audit.is_static_self_contained);
        assert!(audit.pt_interp.is_none());
        assert!(audit.dt_needed.is_empty());
        assert!(!audit.has_relro);
        assert!(audit.has_nx_stack);
        assert!(!audit.musl_or_libc_linked);
    }

    #[test]
    fn dynamic_libc_elf_detected() {
        let elf = build_synthetic_elf64(&["libc.so.6", "libm.so.6"], Some("/lib64/ld-linux-x86-64.so.2"));
        let audit = inspect_elf64(&elf).expect("valid dynamic elf");
        assert!(!audit.is_static_self_contained);
        assert_eq!(
            audit.pt_interp.as_deref(),
            Some("/lib64/ld-linux-x86-64.so.2")
        );
        assert_eq!(audit.dt_needed, vec!["libc.so.6", "libm.so.6"]);
        assert!(audit.musl_or_libc_linked);
    }

    #[test]
    fn rejects_non_elf_bytes() {
        assert!(inspect_elf64(b"not an elf binary at all").is_err());
    }
}
