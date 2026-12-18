use rattle_diff_fuzz::campaign::{run_campaign, CampaignConfig};
use rattle_diff_fuzz::corpus::load_corpus_dir;
use rattle_diff_fuzz::oracle::LiveLinuxOracle;
use rattle_diff_fuzz::repro::{load_repro_bundle, minimize_case, write_repro_bundle};
use rattle_diff_fuzz::sha256::Sha256Digest;
use rattle_diff_fuzz::triage::{evaluate_case, TriageConfig};
use rattle_diff_fuzz::types::{
    ExitCode, FuzzError, KernelProfile, OracleMode, SandboxMode, TargetClass, REPRO_SCHEMA_VERSION,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let exit = match run_cli(&args) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            err.exit_code()
        }
    };
    process::exit(exit.code());
}

fn run_cli(args: &[String]) -> Result<ExitCode, FuzzError> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err(FuzzError::InputOrEnv("missing subcommand".to_owned()));
    };

    match cmd {
        "--version" | "-V" => {
            println!(
                "rattle-diff-fuzz {} ({})",
                env!("CARGO_PKG_VERSION"),
                REPRO_SCHEMA_VERSION
            );
            Ok(ExitCode::Clean)
        }
        "--help" | "-h" | "help" => {
            print_usage();
            Ok(ExitCode::Clean)
        }
        "run" => cmd_run(&args[1..]),
        "minimize" => cmd_minimize(&args[1..]),
        "replay" => cmd_replay(&args[1..]),
        other => Err(FuzzError::InputOrEnv(format!(
            "unknown subcommand '{other}' (expected run|minimize|replay)"
        ))),
    }
}

fn cmd_run(args: &[String]) -> Result<ExitCode, FuzzError> {
    let mut x86_run: Option<PathBuf> = None;
    let mut corpus_dir: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut targets_str = "T1,T2,T3,T4".to_owned();
    let mut oracle_mode = OracleMode::ModelVsLinux;
    let mut kernel_profile = KernelProfile::HostBestEffort;
    let mut max_runs: u64 = 100;
    let mut max_seconds: Option<u64> = None;
    let mut seed: u64 = 20261218;
    let mut timeout_ms: Option<u64> = None;
    let mut x86_run_seeds: u32 = 4;
    let mut sandbox: Option<SandboxMode> = None;
    let mut rattle_commit = "3237c1496bb7566637d2bacf51c67d8c984d4e56".to_owned();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--x86-run" => x86_run = Some(PathBuf::from(next_arg(args, &mut i, "--x86-run")?)),
            "--corpus-dir" => {
                corpus_dir = Some(PathBuf::from(next_arg(args, &mut i, "--corpus-dir")?))
            }
            "--out-dir" => out_dir = Some(PathBuf::from(next_arg(args, &mut i, "--out-dir")?)),
            "--targets" => targets_str = next_arg(args, &mut i, "--targets")?,
            "--oracle" => oracle_mode = OracleMode::parse(&next_arg(args, &mut i, "--oracle")?)?,
            "--kernel-profile" => {
                kernel_profile = KernelProfile::parse(&next_arg(args, &mut i, "--kernel-profile")?)?
            }
            "--max-runs" => {
                max_runs = parse_u64(&next_arg(args, &mut i, "--max-runs")?, "--max-runs")?
            }
            "--max-seconds" => {
                max_seconds = Some(parse_u64(
                    &next_arg(args, &mut i, "--max-seconds")?,
                    "--max-seconds",
                )?)
            }
            "--seed" => seed = parse_u64(&next_arg(args, &mut i, "--seed")?, "--seed")?,
            "--timeout-ms" => {
                timeout_ms = Some(parse_u64(
                    &next_arg(args, &mut i, "--timeout-ms")?,
                    "--timeout-ms",
                )?)
            }
            "--x86-run-seeds" => {
                x86_run_seeds =
                    parse_u64(&next_arg(args, &mut i, "--x86-run-seeds")?, "--x86-run-seeds")?
                        as u32
            }
            "--sandbox" => sandbox = Some(SandboxMode::parse(&next_arg(args, &mut i, "--sandbox")?)?),
            "--rattle-commit" => rattle_commit = next_arg(args, &mut i, "--rattle-commit")?,
            flag => return Err(FuzzError::InputOrEnv(format!("unknown flag '{flag}'"))),
        }
        i += 1;
    }

    let x86_run_path = x86_run
        .ok_or_else(|| FuzzError::InputOrEnv("run requires --x86-run <PATH>".to_owned()))?;
    let corpus_path = corpus_dir
        .ok_or_else(|| FuzzError::InputOrEnv("run requires --corpus-dir <DIR>".to_owned()))?;
    let out_path =
        out_dir.ok_or_else(|| FuzzError::InputOrEnv("run requires --out-dir <DIR>".to_owned()))?;
    let sandbox_mode = sandbox.ok_or_else(|| {
        FuzzError::InputOrEnv(
            "run requires explicit --sandbox <vm|container|unconfined-i-understand-risk>"
                .to_owned(),
        )
    })?;

    let mut targets = BTreeSet::new();
    for tok in targets_str.split(',') {
        if !tok.trim().is_empty() {
            targets.insert(TargetClass::parse(tok)?);
        }
    }

    let mut seeds = load_corpus_dir(&corpus_path, &targets)?;
    if let Some(ms) = timeout_ms {
        for s in &mut seeds {
            s.launch.timeout_ms_model = ms;
            s.launch.timeout_ms_native = ms;
        }
    }

    let x86_run_sha = hash_file(&x86_run_path)?;
    let work_root = out_path.join(".work");
    let oracle = LiveLinuxOracle::new(x86_run_path, work_root, kernel_profile, sandbox_mode)?;

    let cfg = CampaignConfig {
        master_seed: seed,
        max_runs,
        max_seconds,
        triage: TriageConfig {
            oracle_mode,
            x86_run_seeds: x86_run_seeds.max(1),
            base_seed: seed.max(1),
        },
        x86_run_sha256: x86_run_sha,
        rattle_commit,
    };

    let (summary, exit) = run_campaign(&oracle, &seeds, &cfg, &out_path)?;
    println!(
        "campaign complete: runs={}, matched={}, reproducers={}, exit={}",
        summary.total_runs,
        summary.matched_runs,
        summary.reproducers_written.len(),
        exit.code()
    );
    Ok(exit)
}

fn cmd_minimize(args: &[String]) -> Result<ExitCode, FuzzError> {
    let mut repro_dir: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut x86_run: Option<PathBuf> = None;
    let mut sandbox = SandboxMode::Container;
    let mut kernel_profile = KernelProfile::HostBestEffort;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repro" => repro_dir = Some(PathBuf::from(next_arg(args, &mut i, "--repro")?)),
            "--out" => out_dir = Some(PathBuf::from(next_arg(args, &mut i, "--out")?)),
            "--x86-run" => x86_run = Some(PathBuf::from(next_arg(args, &mut i, "--x86-run")?)),
            "--sandbox" => sandbox = SandboxMode::parse(&next_arg(args, &mut i, "--sandbox")?)?,
            "--kernel-profile" => {
                kernel_profile = KernelProfile::parse(&next_arg(args, &mut i, "--kernel-profile")?)?
            }
            flag => return Err(FuzzError::InputOrEnv(format!("unknown flag '{flag}'"))),
        }
        i += 1;
    }

    let rdir = repro_dir
        .ok_or_else(|| FuzzError::InputOrEnv("minimize requires --repro <DIR>".to_owned()))?;
    let odir =
        out_dir.ok_or_else(|| FuzzError::InputOrEnv("minimize requires --out <DIR>".to_owned()))?;
    let x86_run_path = x86_run
        .ok_or_else(|| FuzzError::InputOrEnv("minimize requires --x86-run <PATH>".to_owned()))?;

    let loaded = load_repro_bundle(&rdir)?;
    let x86_sha = hash_file(&x86_run_path)?;
    let oracle = LiveLinuxOracle::new(x86_run_path, odir.join(".work"), kernel_profile, sandbox)?;
    let tcfg = TriageConfig::default();
    let initial = evaluate_case(&oracle, &loaded.case, tcfg)?;
    let min = minimize_case(&oracle, &loaded.case, &initial, tcfg)?;
    write_repro_bundle(
        &odir,
        &format!("{}-min", loaded.repro_id),
        &min,
        &oracle,
        &x86_sha,
        "3237c1496bb7566637d2bacf51c67d8c984d4e56",
    )?;
    println!(
        "minimized {} -> {} bytes",
        min.original_size_bytes, min.minimized_size_bytes
    );
    Ok(ExitCode::Clean)
}

fn cmd_replay(args: &[String]) -> Result<ExitCode, FuzzError> {
    let mut repro_dir: Option<PathBuf> = None;
    let mut x86_run: Option<PathBuf> = None;
    let mut sandbox = SandboxMode::Container;
    let mut kernel_profile = KernelProfile::HostBestEffort;
    let mut verify_triage = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repro" => repro_dir = Some(PathBuf::from(next_arg(args, &mut i, "--repro")?)),
            "--x86-run" => x86_run = Some(PathBuf::from(next_arg(args, &mut i, "--x86-run")?)),
            "--sandbox" => sandbox = SandboxMode::parse(&next_arg(args, &mut i, "--sandbox")?)?,
            "--kernel-profile" => {
                kernel_profile = KernelProfile::parse(&next_arg(args, &mut i, "--kernel-profile")?)?
            }
            "--verify-triage" => verify_triage = true,
            flag => return Err(FuzzError::InputOrEnv(format!("unknown flag '{flag}'"))),
        }
        i += 1;
    }

    let rdir = repro_dir
        .ok_or_else(|| FuzzError::InputOrEnv("replay requires --repro <DIR>".to_owned()))?;
    let x86_run_path = x86_run
        .ok_or_else(|| FuzzError::InputOrEnv("replay requires --x86-run <PATH>".to_owned()))?;

    let loaded = load_repro_bundle(&rdir)?;
    let oracle = LiveLinuxOracle::new(
        x86_run_path,
        std::env::temp_dir().join("rattle-diff-fuzz-replay"),
        kernel_profile,
        sandbox,
    )?;
    let out = evaluate_case(&oracle, &loaded.case, TriageConfig::default())?;
    let observed = out.triage.as_ref().map(|t| t.class);
    println!(
        "replay {}: recorded={}, observed={:?}, matched={}",
        loaded.repro_id,
        loaded.recorded_triage.as_str(),
        observed.map(|c| c.as_str()),
        out.matched
    );

    if verify_triage && observed != Some(loaded.recorded_triage) {
        return Err(FuzzError::Infra(format!(
            "triage mismatch on replay: expected {}, got {:?}",
            loaded.recorded_triage.as_str(),
            observed.map(|c| c.as_str())
        )));
    }
    match observed {
        Some(rattle_diff_fuzz::TriageClass::TrueModelDivergence) => {
            Ok(ExitCode::TrueModelDivergence)
        }
        Some(rattle_diff_fuzz::TriageClass::CompilerOrAbiDivergence) => {
            Ok(ExitCode::CompilerOrAbiDivergence)
        }
        _ => Ok(ExitCode::Clean),
    }
}

fn hash_file(path: &Path) -> Result<String, FuzzError> {
    let bytes = fs::read(path)
        .map_err(|e| FuzzError::InputOrEnv(format!("read {}: {e}", path.display())))?;
    Ok(Sha256Digest::of(&bytes).to_hex())
}

fn next_arg(args: &[String], i: &mut usize, flag: &str) -> Result<String, FuzzError> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| FuzzError::InputOrEnv(format!("flag '{flag}' expects a value")))
}

fn parse_u64(s: &str, flag: &str) -> Result<u64, FuzzError> {
    s.parse::<u64>()
        .map_err(|_| FuzzError::InputOrEnv(format!("invalid integer for {flag}: '{s}'")))
}

fn print_usage() {
    println!(
        "rattle-diff-fuzz {version} ({REPRO_SCHEMA_VERSION})

USAGE:
  rattle-diff-fuzz run --x86-run <PATH> --corpus-dir <DIR> --out-dir <DIR> --sandbox <vm|container|unconfined-i-understand-risk> [OPTIONS]
  rattle-diff-fuzz minimize --repro <REPRO_DIR> --out <MIN_DIR> --x86-run <PATH> [--sandbox <MODE>]
  rattle-diff-fuzz replay --repro <REPRO_DIR> --x86-run <PATH> [--verify-triage] [--sandbox <MODE>]

EXIT CODES:
  0  CLEAN (zero true model or compiler divergences)
  10 TRUE_MODEL_DIVERGENCE found and minimized
  11 COMPILER_OR_ABI_DIVERGENCE found
  2  INPUT_OR_ENV_ERROR
  3  INFRA_FAILURE",
        version = env!("CARGO_PKG_VERSION")
    );
}
