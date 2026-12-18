use rattle_tcb_audit::evaluate::evaluate_audit;
use rattle_tcb_audit::io::{
    collect_live_inputs, load_offline_inputs, read_text, scan_workspace_tree, write_text,
    LiveOptions, OfflineOptions,
};
use rattle_tcb_audit::policy::PolicyConfig;
use rattle_tcb_audit::render::{
    diff_report_json, render_json, render_markdown, render_tree_scan_json,
    render_tree_scan_markdown,
};
use rattle_tcb_audit::types::{AuditError, AuditMode, ExitCode, RequiredKernel, SCHEMA_VERSION};
use std::path::PathBuf;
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

fn run_cli(args: &[String]) -> Result<ExitCode, AuditError> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err(AuditError::Usage("missing subcommand".to_owned()));
    };

    match cmd {
        "--version" | "-V" => {
            println!(
                "rattle-tcb-audit {} ({})",
                env!("CARGO_PKG_VERSION"),
                SCHEMA_VERSION
            );
            Ok(ExitCode::Pass)
        }
        "--help" | "-h" | "help" => {
            print_usage();
            Ok(ExitCode::Pass)
        }
        "audit" => run_audit(&args[1..]),
        "scan-tree" => run_scan_tree(&args[1..]),
        "diff" => run_diff(&args[1..]),
        "validate-policy" => run_validate_policy(&args[1..]),
        other => Err(AuditError::Usage(format!(
            "unknown subcommand '{other}' (expected audit|scan-tree|diff|validate-policy)"
        ))),
    }
}

fn run_audit(args: &[String]) -> Result<ExitCode, AuditError> {
    let mut mode: Option<AuditMode> = None;
    let mut target = String::new();
    let mut workspace = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut policy_path: Option<PathBuf> = None;
    let mut out_json: Option<String> = None;
    let mut out_md: Option<PathBuf> = None;
    let mut deterministic = false;

    let mut bazel_bin = "bazel".to_owned();
    let mut antt_bin: Option<String> = None;
    let mut antt_core_bin: Option<String> = None;
    let mut recheck_kernel: Option<RequiredKernel> = None;
    let mut guarantee_file: Option<PathBuf> = None;
    let mut bazel_flags: Vec<String> = Vec::new();

    let mut bundle_dir: Option<PathBuf> = None;
    let mut binary: Option<PathBuf> = None;
    let mut verdict_axioms: Option<PathBuf> = None;
    let mut antt_report: Option<PathBuf> = None;
    let mut aquery_json: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                let v = next_arg(args, &mut i, "--mode")?;
                mode = Some(match v.as_str() {
                    "live" => AuditMode::Live,
                    "offline" => AuditMode::Offline,
                    other => {
                        return Err(AuditError::Usage(format!(
                            "invalid --mode '{other}': expected live|offline"
                        )))
                    }
                });
            }
            "--target" => target = next_arg(args, &mut i, "--target")?,
            "--workspace" => workspace = PathBuf::from(next_arg(args, &mut i, "--workspace")?),
            "--policy" => policy_path = Some(PathBuf::from(next_arg(args, &mut i, "--policy")?)),
            "--out-json" => out_json = Some(next_arg(args, &mut i, "--out-json")?),
            "--out-md" => out_md = Some(PathBuf::from(next_arg(args, &mut i, "--out-md")?)),
            "--deterministic" => deterministic = true,
            "--bazel-bin" => bazel_bin = next_arg(args, &mut i, "--bazel-bin")?,
            "--antt-bin" => antt_bin = Some(next_arg(args, &mut i, "--antt-bin")?),
            "--antt-core-bin" => antt_core_bin = Some(next_arg(args, &mut i, "--antt-core-bin")?),
            "--recheck-kernel" => {
                let v = next_arg(args, &mut i, "--recheck-kernel")?;
                recheck_kernel = Some(RequiredKernel::parse(&v).map_err(AuditError::Usage)?);
            }
            "--guarantee-file" => {
                guarantee_file = Some(PathBuf::from(next_arg(args, &mut i, "--guarantee-file")?))
            }
            "--bazel-flags" => {
                let v = next_arg(args, &mut i, "--bazel-flags")?;
                for tok in v.split_whitespace() {
                    bazel_flags.push(tok.to_owned());
                }
            }
            "--bundle-dir" => {
                bundle_dir = Some(PathBuf::from(next_arg(args, &mut i, "--bundle-dir")?))
            }
            "--binary" => binary = Some(PathBuf::from(next_arg(args, &mut i, "--binary")?)),
            "--verdict-axioms" => {
                verdict_axioms = Some(PathBuf::from(next_arg(args, &mut i, "--verdict-axioms")?))
            }
            "--antt-report" => {
                antt_report = Some(PathBuf::from(next_arg(args, &mut i, "--antt-report")?))
            }
            "--aquery-json" => {
                aquery_json = Some(PathBuf::from(next_arg(args, &mut i, "--aquery-json")?))
            }
            flag => return Err(AuditError::Usage(format!("unknown flag '{flag}'"))),
        }
        i += 1;
    }

    let mode = mode.ok_or_else(|| {
        AuditError::Usage("missing required --mode <live|offline>".to_owned())
    })?;

    let policy = match &policy_path {
        Some(p) => PolicyConfig::parse_toml_str(&read_text(p)?)?,
        None => PolicyConfig::strict_zero(),
    };

    let inputs = match mode {
        AuditMode::Offline => {
            if bundle_dir.is_none()
                && binary.is_none()
                && aquery_json.is_none()
                && antt_report.is_none()
                && verdict_axioms.is_none()
            {
                return Err(AuditError::Usage(
                    "offline mode requires --bundle-dir or at least one explicit artifact flag"
                        .to_owned(),
                ));
            }
            load_offline_inputs(&OfflineOptions {
                target,
                bundle_dir,
                binary,
                verdict_axioms,
                antt_report,
                aquery_json,
                guarantee_file,
                deterministic,
            })?
        }
        AuditMode::Live => {
            if target.is_empty() {
                return Err(AuditError::Usage(
                    "live mode requires --target <BAZEL_LABEL>".to_owned(),
                ));
            }
            collect_live_inputs(&LiveOptions {
                target,
                workspace,
                bazel_bin,
                antt_bin,
                antt_core_bin,
                recheck_kernel: recheck_kernel.unwrap_or(policy.require_antt_core_kernel),
                guarantee_file,
                bazel_flags,
                deterministic,
            })?
        }
    };

    let report = evaluate_audit(&inputs, &policy);
    let json_text = render_json(&report);

    match out_json.as_deref() {
        Some("-") | None => print!("{json_text}"),
        Some(path) => write_text(&PathBuf::from(path), &json_text)?,
    }

    if let Some(md_path) = out_md {
        let md = render_markdown(&report);
        write_text(&md_path, &md)?;
    }

    Ok(report.policy_evaluation.exit_code)
}

fn run_diff(args: &[String]) -> Result<ExitCode, AuditError> {
    let mut baseline: Option<PathBuf> = None;
    let mut current: Option<PathBuf> = None;
    let mut out_md: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--baseline" => baseline = Some(PathBuf::from(next_arg(args, &mut i, "--baseline")?)),
            "--current" => current = Some(PathBuf::from(next_arg(args, &mut i, "--current")?)),
            "--out-md" => out_md = Some(PathBuf::from(next_arg(args, &mut i, "--out-md")?)),
            flag => return Err(AuditError::Usage(format!("unknown flag '{flag}'"))),
        }
        i += 1;
    }

    let base_path =
        baseline.ok_or_else(|| AuditError::Usage("diff requires --baseline <FILE>".to_owned()))?;
    let curr_path =
        current.ok_or_else(|| AuditError::Usage("diff requires --current <FILE>".to_owned()))?;

    let diff = diff_report_json(&read_text(&base_path)?, &read_text(&curr_path)?)?;
    let md = diff.to_markdown();
    if let Some(p) = out_md {
        write_text(&p, &md)?;
    } else {
        print!("{md}");
    }

    if diff.has_regressions {
        Ok(ExitCode::PolicyFailBoundaryChange)
    } else {
        Ok(ExitCode::Pass)
    }
}

fn run_scan_tree(args: &[String]) -> Result<ExitCode, AuditError> {
    let mut dir: Option<PathBuf> = None;
    let mut out_json: Option<String> = None;
    let mut out_md: Option<PathBuf> = None;
    let mut fail_on_blocking = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => dir = Some(PathBuf::from(next_arg(args, &mut i, "--dir")?)),
            "--out-json" => out_json = Some(next_arg(args, &mut i, "--out-json")?),
            "--out-md" => out_md = Some(PathBuf::from(next_arg(args, &mut i, "--out-md")?)),
            "--fail-on-blocking" => fail_on_blocking = true,
            flag => return Err(AuditError::Usage(format!("unknown flag '{flag}'"))),
        }
        i += 1;
    }

    let root = dir.ok_or_else(|| AuditError::Usage("scan-tree requires --dir <PATH>".to_owned()))?;
    let report = scan_workspace_tree(&root)?;
    let json_text = render_tree_scan_json(&report);

    match out_json.as_deref() {
        Some("-") | None => print!("{json_text}"),
        Some(path) => write_text(&PathBuf::from(path), &json_text)?,
    }
    if let Some(md_path) = out_md {
        write_text(&md_path, &render_tree_scan_markdown(&report))?;
    }

    if fail_on_blocking && report.blocking_findings > 0 {
        Ok(ExitCode::PolicyFailStaticHazard)
    } else {
        Ok(ExitCode::Pass)
    }
}

fn run_validate_policy(args: &[String]) -> Result<ExitCode, AuditError> {
    let Some(path) = args.first() else {
        return Err(AuditError::Usage(
            "validate-policy requires <FILE.toml>".to_owned(),
        ));
    };
    let text = read_text(&PathBuf::from(path))?;
    let cfg = PolicyConfig::parse_toml_str(&text)?;
    println!(
        "valid policy (schema_version=1, sha256={}, logic_allowed={}, foreign_allowed={})",
        cfg.raw_sha256,
        cfg.allowed_logic_axioms.len(),
        cfg.allowed_foreign_axioms.len()
    );
    Ok(ExitCode::Pass)
}

fn next_arg(args: &[String], i: &mut usize, flag: &str) -> Result<String, AuditError> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| AuditError::Usage(format!("flag '{flag}' expects a value")))
}

fn print_usage() {
    println!(
        "rattle-tcb-audit {version} ({SCHEMA_VERSION})

USAGE:
  rattle-tcb-audit audit --mode <live|offline> [OPTIONS]
  rattle-tcb-audit scan-tree --dir <PATH> [--out-json <FILE>] [--out-md <FILE>] [--fail-on-blocking]
  rattle-tcb-audit diff --baseline <REPORT.json> --current <REPORT.json> [--out-md <FILE>]
  rattle-tcb-audit validate-policy <FILE.toml>

EXIT CODES:
  0  PASS
  10 POLICY_FAIL_PROOF_OR_CACHE
  11 POLICY_FAIL_NEW_AXIOM
  12 POLICY_FAIL_BOUNDARY_CHANGE
  13 POLICY_FAIL_STATIC_HAZARD
  2  INPUT_OR_USAGE_ERROR
  3  UPSTREAM_TOOL_LIMIT_OR_FAIL",
        version = env!("CARGO_PKG_VERSION")
    );
}
