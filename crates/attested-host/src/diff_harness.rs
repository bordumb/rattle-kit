//! 4-way differential & chunked-pipe stress oracle for `policy_core` (Spec 4 Stress #1).
//!
//! Compares up to four independent execution oracles over deterministic boundary &
//! mutated 256B frames:
//! 1. Pure Rust reference (`wire::eval_frame_reference`)
//! 2. Primary binary (`--core-bin`, e.g. compiled `-O3` `policy_core` or `reference_core`)
//! 3. Optional secondary binary (`--alt-core-bin`, e.g. `-O0` binary or MIR wrapper)
//! 4. Optional Lean `x86-run` oracle (`--x86-run`, executing `--core-bin` under `x86-run --seed 1 --chip`)
//!
//! Also tests 1-byte and 7-byte chunked pipe writes to catch short-read bugs in `io::read` loops.

use crate::json::JsonValue;
use crate::sha256::{hex_encode, Sha256Digest};
use crate::wire::{eval_frame_reference, Op, PolicyRequestFrame, PolicyState};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffCase {
    pub name: String,
    pub stdin_bytes: Vec<u8>,
    pub chunk_size: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffMismatch {
    pub case_name: String,
    pub oracle_a: String,
    pub oracle_b: String,
    pub stdout_a_hex: String,
    pub stdout_b_hex: String,
    pub exit_a: i32,
    pub exit_b: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDiffReport {
    pub total_cases: usize,
    pub matched_cases: usize,
    pub chunked_pipe_cases: usize,
    pub oracles_executed: Vec<String>,
    pub mismatches: Vec<DiffMismatch>,
}

impl PolicyDiffReport {
    pub fn passed(&self) -> bool {
        self.mismatches.is_empty()
    }

    pub fn to_json_string(&self) -> String {
        let mut root = BTreeMap::new();
        root.insert(
            "schema_version".to_owned(),
            JsonValue::String("policy-diff-report/v1".to_owned()),
        );
        root.insert("passed".to_owned(), JsonValue::Bool(self.passed()));
        root.insert("total_cases".to_owned(), JsonValue::Int(self.total_cases as i64));
        root.insert(
            "matched_cases".to_owned(),
            JsonValue::Int(self.matched_cases as i64),
        );
        root.insert(
            "chunked_pipe_cases".to_owned(),
            JsonValue::Int(self.chunked_pipe_cases as i64),
        );
        root.insert(
            "oracles_executed".to_owned(),
            JsonValue::Array(
                self.oracles_executed
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        let mm = self
            .mismatches
            .iter()
            .map(|m| {
                let mut o = BTreeMap::new();
                o.insert("case_name".to_owned(), JsonValue::String(m.case_name.clone()));
                o.insert("oracle_a".to_owned(), JsonValue::String(m.oracle_a.clone()));
                o.insert("oracle_b".to_owned(), JsonValue::String(m.oracle_b.clone()));
                o.insert(
                    "stdout_a_hex".to_owned(),
                    JsonValue::String(m.stdout_a_hex.clone()),
                );
                o.insert(
                    "stdout_b_hex".to_owned(),
                    JsonValue::String(m.stdout_b_hex.clone()),
                );
                o.insert("exit_a".to_owned(), JsonValue::Int(m.exit_a as i64));
                o.insert("exit_b".to_owned(), JsonValue::Int(m.exit_b as i64));
                JsonValue::Object(o)
            })
            .collect();
        root.insert("mismatches".to_owned(), JsonValue::Array(mm));
        JsonValue::Object(root).to_pretty_string()
    }
}

/// Deterministic SplitMix64 PRNG (zero external deps).
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Generates deterministic adversarial boundary cases + seeded mutations targeting
/// every branch of `core/attested_policy/src/main.rt`.
pub fn generate_adversarial_corpus(seed: u64, mutated_count: usize) -> Vec<DiffCase> {
    let mut cases = Vec::new();

    // 1. Frame length edge cases (short reads, exact 256B, 257B smuggling, 512B)
    for (name, len) in [
        ("len_0_eof", 0usize),
        ("len_1", 1),
        ("len_64", 64),
        ("len_255_short", 255),
        ("len_257_smuggle", 257),
        ("len_512_oversize", 512),
    ] {
        cases.push(DiffCase {
            name: name.to_owned(),
            stdin_bytes: vec![0x5a; len],
            chunk_size: None,
        });
    }

    let base_frame = PolicyRequestFrame {
        op: Op::EvalAction,
        hop_count: 2,
        state: PolicyState {
            next_seq: 41,
            revoked: false,
            last_action_id: 7,
        },
        root_cap_mask: 0x0f,
        hop_masks: [0x07, 0x03, 0, 0, 0, 0, 0, 0],
        req_cap_mask: 0x03,
        req_seq: 41,
        req_action_id: 1001,
        now_epoch: 1_700_000_000,
        expiry_epoch: 1_700_003_600,
        envelope_digest: *Sha256Digest::of(b"adversarial-base").as_bytes(),
    };
    let valid_bytes = base_frame.encode().expect("valid base").to_vec();

    // 2. Valid baseline + 1-byte and 7-byte chunked pipe reads (stresses io::read loop!)
    cases.push(DiffCase {
        name: "valid_2hop_allow".to_owned(),
        stdin_bytes: valid_bytes.clone(),
        chunk_size: None,
    });
    cases.push(DiffCase {
        name: "valid_2hop_chunked_1b".to_owned(),
        stdin_bytes: valid_bytes.clone(),
        chunk_size: Some(1),
    });
    cases.push(DiffCase {
        name: "valid_2hop_chunked_7b".to_owned(),
        stdin_bytes: valid_bytes.clone(),
        chunk_size: Some(7),
    });

    // 3. Semantic boundary cases
    let mut seq_max = base_frame.clone();
    seq_max.state.next_seq = u64::MAX;
    seq_max.req_seq = u64::MAX;
    cases.push(DiffCase {
        name: "seq_u64_max_overflow".to_owned(),
        stdin_bytes: seq_max.encode().expect("enc").to_vec(),
        chunk_size: None,
    });

    let mut seq_max_minus_1 = base_frame.clone();
    seq_max_minus_1.state.next_seq = u64::MAX - 1;
    seq_max_minus_1.req_seq = u64::MAX - 1;
    cases.push(DiffCase {
        name: "seq_u64_max_minus_1_allow".to_owned(),
        stdin_bytes: seq_max_minus_1.encode().expect("enc").to_vec(),
        chunk_size: None,
    });

    let mut exact_expiry = base_frame.clone();
    exact_expiry.now_epoch = exact_expiry.expiry_epoch;
    cases.push(DiffCase {
        name: "expiry_boundary_exact_allow".to_owned(),
        stdin_bytes: exact_expiry.encode().expect("enc").to_vec(),
        chunk_size: None,
    });

    let mut expired_by_1 = base_frame.clone();
    expired_by_1.now_epoch = expired_by_1.expiry_epoch + 1;
    cases.push(DiffCase {
        name: "expiry_boundary_plus_1_deny".to_owned(),
        stdin_bytes: expired_by_1.encode().expect("enc").to_vec(),
        chunk_size: None,
    });

    let mut eight_hops = base_frame.clone();
    eight_hops.hop_count = 8;
    eight_hops.root_cap_mask = u64::MAX;
    eight_hops.hop_masks = [
        0xffff_ffff_ffff_ffff,
        0x7fff_ffff_ffff_ffff,
        0x0fff_ffff_ffff_ffff,
        0x00ff_ffff_ffff_ffff,
        0x000f_ffff_ffff_ffff,
        0x0000_ffff_ffff_ffff,
        0x0000_00ff_ffff_ffff,
        0x0000_0000_0000_00ff,
    ];
    eight_hops.req_cap_mask = 0x81;
    cases.push(DiffCase {
        name: "max_8_hops_allow".to_owned(),
        stdin_bytes: eight_hops.encode().expect("enc").to_vec(),
        chunk_size: None,
    });

    let mut req_cap_zero = base_frame.clone();
    req_cap_zero.req_cap_mask = 0;
    cases.push(DiffCase {
        name: "eval_action_zero_req_cap_deny".to_owned(),
        stdin_bytes: req_cap_zero.encode().expect("enc").to_vec(),
        chunk_size: None,
    });

    let mut revoke_op = base_frame.clone();
    revoke_op.op = Op::Revoke;
    revoke_op.req_cap_mask = 0;
    cases.push(DiffCase {
        name: "revoke_allow".to_owned(),
        stdin_bytes: revoke_op.encode().expect("enc").to_vec(),
        chunk_size: None,
    });

    let mut already_revoked = base_frame.clone();
    already_revoked.state.revoked = true;
    cases.push(DiffCase {
        name: "already_revoked_deny".to_owned(),
        stdin_bytes: already_revoked.encode().expect("enc").to_vec(),
        chunk_size: None,
    });

    // 4. Raw wire-level malformed mutations (bad magic, bad version, bad op, hop_count=9,
    //    non-zero reserved bytes, non-zero unused hop slot, revoked=2)
    let raw_mutations: [(&str, usize, u8); 8] = [
        ("bad_magic", 0, b'X'),
        ("bad_version_2", 4, 2),
        ("bad_op_3", 6, 3),
        ("bad_hop_count_9", 7, 9),
        ("bad_revoked_2", 16, 2),
        ("nonzero_state_reserved", 20, 1),
        ("nonzero_unused_hop_slot", 56, 1),
        ("nonzero_trailing_reserved", 255, 1),
    ];
    for (name, off, val) in raw_mutations {
        let mut b = valid_bytes.clone();
        b[off] = val;
        cases.push(DiffCase {
            name: name.to_owned(),
            stdin_bytes: b,
            chunk_size: None,
        });
    }

    // 5. Seeded random byte-flip mutations over valid frames
    let mut rng = SplitMix64(seed);
    for i in 0..mutated_count {
        let mut b = valid_bytes.clone();
        let flips = ((rng.next_u64() % 4) + 1) as usize;
        for _ in 0..flips {
            let idx = (rng.next_u64() as usize) % b.len();
            b[idx] ^= (rng.next_u64() as u8) | 1;
        }
        cases.push(DiffCase {
            name: format!("mut_{i:03}"),
            stdin_bytes: b,
            chunk_size: if i % 10 == 0 { Some(13) } else { None },
        });
    }

    cases
}

/// Runs the corpus across reference + primary binary + optional alt binary + optional `x86-run`.
pub fn run_policy_diff_matrix(
    core_bin: &Path,
    alt_core_bin: Option<&Path>,
    x86_run_bin: Option<&Path>,
    cases: &[DiffCase],
) -> Result<PolicyDiffReport, String> {
    let mut oracles = vec!["rust_reference".to_owned(), "core_bin".to_owned()];
    if alt_core_bin.is_some() {
        oracles.push("alt_core_bin".to_owned());
    }
    if x86_run_bin.is_some() {
        oracles.push("x86_run".to_owned());
    }

    let mut matched = 0usize;
    let mut chunked = 0usize;
    let mut mismatches = Vec::new();

    for case in cases {
        if case.chunk_size.is_some() {
            chunked += 1;
        }
        let ref_out = eval_frame_reference(&case.stdin_bytes).to_vec();
        let (core_rc, core_out) =
            exec_binary(core_bin, &[], &case.stdin_bytes, case.chunk_size)?;

        let mut case_ok = true;
        if core_rc != 0 || core_out != ref_out {
            case_ok = false;
            mismatches.push(DiffMismatch {
                case_name: case.name.clone(),
                oracle_a: "rust_reference".to_owned(),
                oracle_b: "core_bin".to_owned(),
                stdout_a_hex: hex_encode(&ref_out),
                stdout_b_hex: hex_encode(&core_out),
                exit_a: 0,
                exit_b: core_rc,
            });
        }

        if let Some(alt) = alt_core_bin {
            let (alt_rc, alt_out) = exec_binary(alt, &[], &case.stdin_bytes, case.chunk_size)?;
            if alt_rc != 0 || alt_out != ref_out {
                case_ok = false;
                mismatches.push(DiffMismatch {
                    case_name: case.name.clone(),
                    oracle_a: "rust_reference".to_owned(),
                    oracle_b: "alt_core_bin".to_owned(),
                    stdout_a_hex: hex_encode(&ref_out),
                    stdout_b_hex: hex_encode(&alt_out),
                    exit_a: 0,
                    exit_b: alt_rc,
                });
            }
        }

        if let Some(x86_run) = x86_run_bin {
            let args = vec![
                "--seed".to_owned(),
                "1".to_owned(),
                "--chip".to_owned(),
                core_bin.display().to_string(),
            ];
            let (mod_rc, mod_out) = exec_binary(x86_run, &args, &case.stdin_bytes, None)?;
            if mod_rc != 0 || mod_out != ref_out {
                case_ok = false;
                mismatches.push(DiffMismatch {
                    case_name: case.name.clone(),
                    oracle_a: "rust_reference".to_owned(),
                    oracle_b: "x86_run".to_owned(),
                    stdout_a_hex: hex_encode(&ref_out),
                    stdout_b_hex: hex_encode(&mod_out),
                    exit_a: 0,
                    exit_b: mod_rc,
                });
            }
        }

        if case_ok {
            matched += 1;
        }
    }

    Ok(PolicyDiffReport {
        total_cases: cases.len(),
        matched_cases: matched,
        chunked_pipe_cases: chunked,
        oracles_executed: oracles,
        mismatches,
    })
}

fn exec_binary(
    bin: &Path,
    args: &[String],
    stdin_bytes: &[u8],
    chunk_size: Option<usize>,
) -> Result<(i32, Vec<u8>), String> {
    let mut child = Command::new(bin)
        .args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning {}: {e}", bin.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        match chunk_size {
            Some(sz) if sz > 0 => {
                for chunk in stdin_bytes.chunks(sz) {
                    let _ = stdin.write_all(chunk);
                    let _ = stdin.flush();
                }
            }
            _ => {
                let _ = stdin.write_all(stdin_bytes);
            }
        }
    }

    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting on {}: {e}", bin.display()))?;
    Ok((out.status.code().unwrap_or(-1), out.stdout))
}
