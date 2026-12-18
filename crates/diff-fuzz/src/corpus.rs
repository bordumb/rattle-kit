//! Deterministic PRNG, corpus loader, and structured T1–T5 boundary mutators.

use crate::json::{parse_json, JsonValue};
use crate::types::{FuzzCase, FuzzError, LaunchManifest, TargetClass};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Deterministic SplitMix64 PRNG for reproducible fuzz campaigns (`--seed`).
#[derive(Debug, Clone)]
pub struct Rng {
    state: u64,
}

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed },
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }
}

/// Loads seed cases from `--corpus-dir` filtered to `allowed_targets`.
///
/// Each seed subdirectory holds `program.elf` plus optional `meta.json`,
/// `launch.json`, `stdin.bin`, and `box_init/`.
pub fn load_corpus_dir(
    dir: &Path,
    allowed_targets: &BTreeSet<TargetClass>,
) -> Result<Vec<FuzzCase>, FuzzError> {
    if !dir.is_dir() {
        return Err(FuzzError::InputOrEnv(format!(
            "corpus directory does not exist: {}",
            dir.display()
        )));
    }
    let mut subdirs: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| FuzzError::InputOrEnv(format!("read_dir {}: {e}", dir.display())))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    subdirs.sort();

    let mut cases = Vec::new();
    for sd in subdirs {
        let elf_path = sd.join("program.elf");
        if !elf_path.is_file() {
            continue;
        }
        let id = sd
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("seed")
            .to_owned();
        let elf_bytes = fs::read(&elf_path)
            .map_err(|e| FuzzError::InputOrEnv(format!("read {}: {e}", elf_path.display())))?;

        let mut target_class = infer_target_class(&id);
        let mut claim_refs = target_class.default_claim_refs();

        let meta_path = sd.join("meta.json");
        if meta_path.is_file() {
            let txt = fs::read_to_string(&meta_path)
                .map_err(|e| FuzzError::InputOrEnv(format!("read {}: {e}", meta_path.display())))?;
            let j = parse_json(&txt)
                .map_err(|e| FuzzError::InputOrEnv(format!("parse {}: {e}", meta_path.display())))?;
            if let Some(tc) = j.get("target_class").and_then(JsonValue::as_str) {
                target_class = TargetClass::parse(tc)?;
                claim_refs = target_class.default_claim_refs();
            }
            if let Some(arr) = j.get("claim_refs").and_then(JsonValue::as_array) {
                let parsed: Vec<String> = arr
                    .iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::to_owned)
                    .collect();
                if !parsed.is_empty() {
                    claim_refs = parsed;
                }
            }
        }

        if !allowed_targets.contains(&target_class) {
            continue;
        }

        let launch_path = sd.join("launch.json");
        let launch = if launch_path.is_file() {
            let txt = fs::read_to_string(&launch_path).map_err(|e| {
                FuzzError::InputOrEnv(format!("read {}: {e}", launch_path.display()))
            })?;
            let j = parse_json(&txt).map_err(|e| {
                FuzzError::InputOrEnv(format!("parse {}: {e}", launch_path.display()))
            })?;
            LaunchManifest::from_json(&j)?
        } else {
            LaunchManifest::default()
        };

        let stdin_path = sd.join("stdin.bin");
        let stdin = if stdin_path.is_file() {
            fs::read(&stdin_path)
                .map_err(|e| FuzzError::InputOrEnv(format!("read {}: {e}", stdin_path.display())))?
        } else {
            Vec::new()
        };

        let mut box_init = BTreeMap::new();
        let box_dir = sd.join("box_init");
        if box_dir.is_dir() {
            read_dir_recursive(&box_dir, &box_dir, &mut box_init)?;
        }

        cases.push(FuzzCase {
            id,
            target_class,
            elf_bytes,
            launch,
            stdin,
            box_init,
            claim_refs,
            source_note: None,
        });
    }

    Ok(cases)
}

fn read_dir_recursive(
    dir: &Path,
    base: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), FuzzError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| FuzzError::InputOrEnv(format!("read_dir {}: {e}", dir.display())))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            read_dir_recursive(&p, base, out)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(base)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let data = fs::read(&p)
                .map_err(|e| FuzzError::InputOrEnv(format!("read {}: {e}", p.display())))?;
            out.insert(rel, data);
        }
    }
    Ok(())
}

fn infer_target_class(id: &str) -> TargetClass {
    let up = id.to_ascii_uppercase();
    if up.starts_with("T2") || up.contains("STACK") || up.contains("ALIGN") {
        TargetClass::T2AlignmentStackOom
    } else if up.starts_with("T3") || up.contains("SIG") {
        TargetClass::T3SignalsAndInterrupts
    } else if up.starts_with("T4") || up.contains("NAN") || up.contains("VDSO") || up.contains("FMA")
    {
        TargetClass::T4IsaFloatsVdso
    } else if up.starts_with("T5") || up.contains("FFI") || up.contains("ABI") {
        TargetClass::T5LinkingFfiAbi
    } else {
        TargetClass::T1SyscallsAndErrors
    }
}

/// Applies deterministic boundary mutations tailored to the case's `TargetClass`.
pub fn mutate_case(rng: &mut Rng, base: &FuzzCase, run_idx: u64) -> FuzzCase {
    let mut c = base.clone();
    c.id = format!("{}-mut-{run_idx:05}", base.id);

    // First run executes the unmodified seed verbatim
    if run_idx == 0 {
        return c;
    }

    match rng.gen_range(5) {
        0 => mutate_stdin_bitflip(rng, &mut c.stdin),
        1 => mutate_stdin_boundary_payload(rng, c.target_class, &mut c.stdin),
        2 => mutate_stdin_splice_or_trim(rng, &mut c.stdin),
        3 => mutate_launch_boundary(rng, c.target_class, &mut c.launch),
        _ => {
            mutate_stdin_bitflip(rng, &mut c.stdin);
            mutate_launch_boundary(rng, c.target_class, &mut c.launch);
        }
    }
    c
}

fn mutate_stdin_bitflip(rng: &mut Rng, buf: &mut Vec<u8>) {
    if buf.is_empty() {
        buf.push((rng.next_u64() & 0xff) as u8);
        return;
    }
    let idx = rng.gen_range(buf.len());
    let bit = 1u8 << (rng.gen_range(8) as u8);
    buf[idx] ^= bit;
}

fn mutate_stdin_boundary_payload(rng: &mut Rng, class: TargetClass, buf: &mut Vec<u8>) {
    match class {
        TargetClass::T1SyscallsAndErrors => {
            const EDGES: &[&[u8]] = &[
                b"",
                b"\x00",
                b"../etc/passwd\0",
                b"/proc/self/stat\0",
                &[0xff; 64],
            ];
            let pick = EDGES[rng.gen_range(EDGES.len())];
            buf.clear();
            buf.extend_from_slice(pick);
        }
        TargetClass::T2AlignmentStackOom => {
            // Probe page & buffer boundaries (0, 1, 4095, 4096, 4097)
            const SIZES: &[usize] = &[0, 1, 15, 16, 4095, 4096, 4097];
            let sz = SIZES[rng.gen_range(SIZES.len())];
            buf.resize(sz, (rng.next_u64() & 0xff) as u8);
        }
        TargetClass::T3SignalsAndInterrupts => {
            const SIG_PAYLOADS: &[&[u8]] = &[b"SIGPIPE\n", b"SIGUSR1\n", b"EINTR\n", b"RESTART\n"];
            let pick = SIG_PAYLOADS[rng.gen_range(SIG_PAYLOADS.len())];
            buf.clear();
            buf.extend_from_slice(pick);
        }
        TargetClass::T4IsaFloatsVdso => {
            // IEEE-754 boundary bit patterns: qNaN, sNaN, -0.0, subnormal, +inf, -inf
            const FLOATS: &[u64] = &[
                0x7ff8_0000_0000_0001,
                0x7ff0_0000_0000_0001,
                0xfff8_0000_0000_0042,
                0x8000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x7ff0_0000_0000_0000,
                0xfff0_0000_0000_0000,
            ];
            let v = FLOATS[rng.gen_range(FLOATS.len())];
            buf.clear();
            buf.extend_from_slice(&v.to_le_bytes());
        }
        TargetClass::T5LinkingFfiAbi => {
            // Empty slice / alignment padding boundary bytes
            const FFI_EDGES: &[&[u8]] = &[b"", &[0u8; 8], &[0xffu8; 16], &[0xaa; 24]];
            let pick = FFI_EDGES[rng.gen_range(FFI_EDGES.len())];
            buf.clear();
            buf.extend_from_slice(pick);
        }
    }
}

fn mutate_stdin_splice_or_trim(rng: &mut Rng, buf: &mut Vec<u8>) {
    if buf.is_empty() || (rng.next_u64() & 1) == 0 {
        let add = 1 + rng.gen_range(16);
        for _ in 0..add {
            buf.push((rng.next_u64() & 0xff) as u8);
        }
    } else {
        let new_len = rng.gen_range(buf.len());
        buf.truncate(new_len);
    }
}

fn mutate_launch_boundary(rng: &mut Rng, class: TargetClass, launch: &mut LaunchManifest) {
    match class {
        TargetClass::T2AlignmentStackOom => {
            const STACKS: &[u32] = &[1, 2, 4, 8];
            launch.stack_mib = STACKS[rng.gen_range(STACKS.len())];
        }
        TargetClass::T4IsaFloatsVdso => {
            launch.use_chip = (rng.next_u64() & 1) == 0;
        }
        _ => {
            if rng.gen_range(4) == 0 {
                launch.cpus = 1 + (rng.gen_range(2) as u32);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rng_and_mutation_are_deterministic_per_seed() {
        let base = FuzzCase {
            id: "t1-seed".to_owned(),
            target_class: TargetClass::T1SyscallsAndErrors,
            elf_bytes: vec![0x7f, b'E', b'L', b'F'],
            launch: LaunchManifest::default(),
            stdin: b"hello world".to_vec(),
            box_init: BTreeMap::new(),
            claim_refs: TargetClass::T1SyscallsAndErrors.default_claim_refs(),
            source_note: None,
        };
        let mut r1 = Rng::new(20261218);
        let mut r2 = Rng::new(20261218);
        for i in 0..20 {
            let m1 = mutate_case(&mut r1, &base, i);
            let m2 = mutate_case(&mut r2, &base, i);
            assert_eq!(m1.stdin, m2.stdin);
            assert_eq!(m1.launch, m2.launch);
        }
    }
}
