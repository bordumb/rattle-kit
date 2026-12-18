//! Deterministic campaign orchestrator driving corpus mutation, triage,
//! delta minimization, reproducer emission, and coverage/SysV-shm reporting.

use crate::corpus::{mutate_case, Rng};
use crate::oracle::{count_sysv_shm_segments, OracleBackend};
use crate::repro::{minimize_case, write_repro_bundle};
use crate::triage::{evaluate_case, TriageConfig};
use crate::types::{CampaignSummary, ExitCode, FuzzCase, FuzzError, TriageClass};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct CampaignConfig {
    pub master_seed: u64,
    pub max_runs: u64,
    pub max_seconds: Option<u64>,
    pub triage: TriageConfig,
    pub x86_run_sha256: String,
    pub rattle_commit: String,
}

/// Runs a deterministic differential fuzzing campaign over `seeds`.
pub fn run_campaign(
    oracle: &dyn OracleBackend,
    seeds: &[FuzzCase],
    cfg: &CampaignConfig,
    out_dir: &Path,
) -> Result<(CampaignSummary, ExitCode), FuzzError> {
    if seeds.is_empty() {
        return Err(FuzzError::InputOrEnv(
            "corpus contains zero matching seed cases".to_owned(),
        ));
    }
    fs::create_dir_all(out_dir)
        .map_err(|e| FuzzError::Infra(format!("mkdir {}: {e}", out_dir.display())))?;

    let mut summary = CampaignSummary {
        sysv_shm_before: count_sysv_shm_segments(),
        ..Default::default()
    };

    let mut rng = Rng::new(cfg.master_seed);
    let start = Instant::now();
    let deadline = cfg.max_seconds.map(|s| start + Duration::from_secs(s));

    let mut saw_true_divergence = false;
    let mut saw_compiler_divergence = false;

    for run_idx in 0..cfg.max_runs {
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                break;
            }
        }
        let seed_idx = (run_idx as usize) % seeds.len();
        let cycle = run_idx / (seeds.len() as u64);
        let case = mutate_case(&mut rng, &seeds[seed_idx], cycle);

        let mut triage_cfg = cfg.triage;
        triage_cfg.base_seed = cfg.master_seed.wrapping_add(run_idx).max(1);

        let outcome = evaluate_case(oracle, &case, triage_cfg)?;
        summary.total_runs += 1;
        *summary
            .by_target
            .entry(case.target_class.code().to_owned())
            .or_insert(0) += 1;
        for ref_tag in &case.claim_refs {
            summary.claim_clauses_hit.insert(ref_tag.clone());
        }
        for &sysno in &case.launch.declared_syscalls {
            let ret_cls = outcome.oes_native.termination.as_label();
            summary
                .syscall_return_matrix
                .insert(format!("sys_{sysno}:{ret_cls}"));
        }

        if outcome.matched {
            summary.matched_runs += 1;
            continue;
        }

        if let Some(ref td) = outcome.triage {
            *summary
                .by_triage
                .entry(td.class.as_str().to_owned())
                .or_insert(0) += 1;

            if matches!(
                td.class,
                TriageClass::TrueModelDivergence | TriageClass::CompilerOrAbiDivergence
            ) {
                if td.class == TriageClass::TrueModelDivergence {
                    saw_true_divergence = true;
                } else {
                    saw_compiler_divergence = true;
                }
                let minimized = minimize_case(oracle, &case, &outcome, triage_cfg)?;
                let repro_id = format!(
                    "div-{}-{}-{run_idx:04}",
                    case.target_class.code().to_ascii_lowercase(),
                    td.class.as_str().to_ascii_lowercase()
                );
                let repro_dir = out_dir.join(&repro_id);
                write_repro_bundle(
                    &repro_dir,
                    &repro_id,
                    &minimized,
                    oracle,
                    &cfg.x86_run_sha256,
                    &cfg.rattle_commit,
                )?;
                summary.reproducers_written.push(repro_id);
            }
        }
    }

    summary.sysv_shm_after = count_sysv_shm_segments();
    fs::write(
        out_dir.join("triage_summary.json"),
        summary.to_json().to_pretty_string(),
    )
    .map_err(|e| FuzzError::Infra(format!("write triage_summary.json: {e}")))?;

    let exit = if saw_true_divergence {
        ExitCode::TrueModelDivergence
    } else if saw_compiler_divergence {
        ExitCode::CompilerOrAbiDivergence
    } else {
        ExitCode::Clean
    };

    Ok((summary, exit))
}
