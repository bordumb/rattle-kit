//! Thin imperative IO shell for `rattle-tcb-audit` (offline bundles & live runs).
//!
//! All decision logic lives in pure modules (`evaluate`, `policy`, `antt`, `bazel`, `elf`, `hazards`).
//! This module only reads files, walks source directories, and invokes external tools in `--mode live`.

use crate::antt::{
    parse_antt_core_output, parse_antt_report_json, parse_oantt_headers_jsonl,
    parse_soundness_record_open_rows,
};
use crate::bazel::{parse_aquery_json, parse_verdict_axioms};
use crate::elf::inspect_elf64;
use crate::hazards::{
    parse_guarantee_antt, scan_allows_antt, scan_build_bazel, scan_invariants_antt, scan_rattle_rt,
    scan_spec_antt,
};
use crate::sha256::Sha256Digest;
use crate::types::{
    AuditError, AuditMode, CrateBuildInventory, CrateScanSummary, HazardSeverity, RawAuditInputs,
    RequiredKernel, TreeScanReport,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct OfflineOptions {
    pub target: String,
    pub bundle_dir: Option<PathBuf>,
    pub binary: Option<PathBuf>,
    pub verdict_axioms: Option<PathBuf>,
    pub antt_report: Option<PathBuf>,
    pub aquery_json: Option<PathBuf>,
    pub guarantee_file: Option<PathBuf>,
    pub deterministic: bool,
}

#[derive(Debug, Clone)]
pub struct LiveOptions {
    pub target: String,
    pub workspace: PathBuf,
    pub bazel_bin: String,
    pub antt_bin: Option<String>,
    pub antt_core_bin: Option<String>,
    pub recheck_kernel: RequiredKernel,
    pub guarantee_file: Option<PathBuf>,
    pub bazel_flags: Vec<String>,
    pub deterministic: bool,
}

/// Loads an archived offline audit bundle into `RawAuditInputs`.
pub fn load_offline_inputs(opts: &OfflineOptions) -> Result<RawAuditInputs, AuditError> {
    let mut inputs = RawAuditInputs {
        mode: Some(AuditMode::Offline),
        target: opts.target.clone(),
        workspace_commit: "offline-bundle".to_owned(),
        workspace_dirty: false,
        rattle_bootstrap_status: "UNVERIFIED_LINKS_ANTT_MUSL".to_owned(),
        ..Default::default()
    };

    if !opts.deterministic {
        inputs.generated_at = Some(utc_timestamp_stub());
    }

    let bundle = opts.bundle_dir.as_deref();

    // Optional bundle metadata file (`metadata.txt` key=value lines)
    if let Some(dir) = bundle {
        let meta_path = dir.join("metadata.txt");
        if meta_path.is_file() {
            let txt = read_text(&meta_path)?;
            for line in txt.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    match k.trim() {
                        "workspace_commit" => inputs.workspace_commit = v.trim().to_owned(),
                        "workspace_dirty" => inputs.workspace_dirty = v.trim() == "true",
                        "target" if inputs.target.is_empty() => {
                            inputs.target = v.trim().to_owned()
                        }
                        "rattle_bootstrap_status" => {
                            inputs.rattle_bootstrap_status = v.trim().to_owned()
                        }
                        "rattle_binary_sha256" => {
                            inputs.rattle_binary_sha256 =
                                Some(Sha256Digest::parse_hex(v.trim()).map_err(AuditError::Input)?);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // 1. Bazel aquery JSON
    let aquery_path = opts
        .aquery_json
        .clone()
        .or_else(|| bundle.map(|d| d.join("aquery.json")).filter(|p| p.is_file()));
    if let Some(p) = aquery_path {
        let content = read_text(&p)?;
        inputs.bazel = parse_aquery_json(&content, &inputs.target)?;
    }

    // 2. Binary ELF
    let binary_path = opts
        .binary
        .clone()
        .or_else(|| bundle.map(|d| d.join("binary.elf")).filter(|p| p.is_file()));
    if let Some(p) = binary_path {
        let bytes = read_bytes(&p)?;
        inputs.executable_sha256 = Some(Sha256Digest::of(&bytes));
        inputs.executable_path = Some(p.display().to_string());
        inputs.elf_audit = Some(inspect_elf64(&bytes)?);
    }

    // 3. verdict.axioms
    let axioms_path = opts
        .verdict_axioms
        .clone()
        .or_else(|| bundle.map(|d| d.join("verdict.axioms")).filter(|p| p.is_file()));
    if let Some(p) = axioms_path {
        let content = read_text(&p)?;
        inputs.verdict_axioms = Some(parse_verdict_axioms(&p.display().to_string(), &content)?);
    }

    // 4. antt report JSON
    let report_path = opts
        .antt_report
        .clone()
        .or_else(|| bundle.map(|d| d.join("antt-report.json")).filter(|p| p.is_file()));
    if let Some(p) = report_path {
        let content = read_text(&p)?;
        inputs.antt_report = Some(parse_antt_report_json(&content)?);
    }

    // 5. Optional oantt-headers.jsonl
    if let Some(dir) = bundle {
        let headers_path = dir.join("oantt-headers.jsonl");
        if headers_path.is_file() {
            let content = read_text(&headers_path)?;
            inputs.oantt_headers = parse_oantt_headers_jsonl(&content)?;
        }

        // 6. Optional antt-core.log (+ optional antt-core.exit)
        let core_log = dir.join("antt-core.log");
        if core_log.is_file() {
            let log_text = read_text(&core_log)?;
            let exit_code = dir
                .join("antt-core.exit")
                .is_file()
                .then(|| read_text(&dir.join("antt-core.exit")).ok())
                .flatten()
                .and_then(|s| s.trim().parse::<i32>().ok())
                .unwrap_or(0);
            inputs.antt_core = Some(parse_antt_core_output(exit_code, &log_text, None, None));
        }

        // 7. Optional soundness-record.md
        let sr = dir.join("soundness-record.md");
        if sr.is_file() {
            let md = read_text(&sr)?;
            inputs.open_soundness_rows = parse_soundness_record_open_rows(&md);
        }

        // 8. Optional sources/ tree scan
        let sources_dir = dir.join("sources");
        if sources_dir.is_dir() {
            scan_source_tree(&sources_dir, &sources_dir, &mut inputs)?;
        }
    }

    // 9. Explicit Guarantee.antt override or bundle Guarantee.antt
    let guarantee_path = opts
        .guarantee_file
        .clone()
        .or_else(|| bundle.map(|d| d.join("Guarantee.antt")).filter(|p| p.is_file()));
    if let Some(p) = guarantee_path {
        let content = read_text(&p)?;
        inputs.guarantee_pin = Some(parse_guarantee_antt(&p.display().to_string(), &content));
    }

    Ok(inputs)
}

/// Executes live collection against a Bazel/Rattle workspace (`--mode live`).
pub fn collect_live_inputs(opts: &LiveOptions) -> Result<RawAuditInputs, AuditError> {
    let mut inputs = RawAuditInputs {
        mode: Some(AuditMode::Live),
        target: opts.target.clone(),
        rattle_bootstrap_status: "UNVERIFIED_LINKS_ANTT_MUSL".to_owned(),
        ..Default::default()
    };

    if !opts.deterministic {
        inputs.generated_at = Some(utc_timestamp_stub());
    }

    // Git metadata (best effort, never fails audit if outside git)
    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(&opts.workspace)
        .args(["rev-parse", "HEAD"])
        .output()
    {
        if out.status.success() {
            inputs.workspace_commit = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        }
    }
    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(&opts.workspace)
        .args(["status", "--porcelain"])
        .output()
    {
        if out.status.success() {
            inputs.workspace_dirty = !out.stdout.is_empty();
        }
    }

    // Hash rattle compiler binary if present
    let rattle_bin = opts.workspace.join("build/rattle");
    if rattle_bin.is_file() {
        let bytes = read_bytes(&rattle_bin)?;
        inputs.rattle_binary_sha256 = Some(Sha256Digest::of(&bytes));
    }

    // Check soundness-record.md in workspace or sibling ../antt
    for candidate in [
        opts.workspace.join("antt/docs/soundness-record.md"),
        opts.workspace.join("../antt/docs/soundness-record.md"),
        opts.workspace.join("../rattle/antt/docs/soundness-record.md"),
    ] {
        if candidate.is_file() {
            let md = read_text(&candidate)?;
            inputs.open_soundness_rows = parse_soundness_record_open_rows(&md);
            break;
        }
    }

    // Run `bazel aquery --output=jsonproto <flags> <target>`
    let mut cmd = Command::new(&opts.bazel_bin);
    cmd.current_dir(&opts.workspace)
        .arg("aquery")
        .arg("--output=jsonproto");
    for f in &opts.bazel_flags {
        cmd.arg(f);
    }
    cmd.arg(&opts.target);
    let aquery_out = cmd.output().map_err(|e| {
        AuditError::Upstream(format!("failed to invoke `{}` aquery: {e}", opts.bazel_bin))
    })?;
    if !aquery_out.status.success() {
        let stderr = String::from_utf8_lossy(&aquery_out.stderr);
        return Err(AuditError::Upstream(format!(
            "bazel aquery exited {:?}: {}",
            aquery_out.status.code(),
            stderr.trim()
        )));
    }
    let aquery_stdout = String::from_utf8(aquery_out.stdout)
        .map_err(|_| AuditError::Upstream("non-UTF-8 stdout from bazel aquery".to_owned()))?;
    inputs.bazel = parse_aquery_json(&aquery_stdout, &opts.target)?;

    // Also detect `--define checked=take` directly from caller's bazel flags
    if opts.bazel_flags.iter().any(|f| f.contains("checked=take")) {
        inputs.bazel.used_checked_take = true;
    }

    // Derive package dir from Bazel label `//pkg/path:name` and scan its sources
    if let Some((pkg_dir, target_name)) = parse_bazel_label(&opts.target) {
        let pkg_path = opts.workspace.join(&pkg_dir);
        if pkg_path.is_dir() {
            scan_source_tree(&pkg_path, &opts.workspace, &mut inputs)?;
        }

        // Check built binary and verdict.axioms under bazel-bin
        let bin_dir = opts.workspace.join("bazel-bin").join(&pkg_dir);
        let built_bin = bin_dir.join(&target_name);
        if built_bin.is_file() {
            let bytes = read_bytes(&built_bin)?;
            inputs.executable_sha256 = Some(Sha256Digest::of(&bytes));
            inputs.executable_path = Some(built_bin.display().to_string());
            inputs.elf_audit = Some(inspect_elf64(&bytes)?);
        }
        let axioms_file = bin_dir.join(format!("{target_name}.verdict.axioms"));
        if axioms_file.is_file() {
            let content = read_text(&axioms_file)?;
            inputs.verdict_axioms = Some(parse_verdict_axioms(
                &axioms_file.display().to_string(),
                &content,
            )?);
        }

        // Optional antt-core invocation over verdict/theorem caches (mirrors caches.sh)
        if opts.recheck_kernel != RequiredKernel::None {
            let core_bin = opts
                .antt_core_bin
                .clone()
                .unwrap_or_else(|| "antt-core".to_owned());
            let mut caches = Vec::new();
            for step in ["contracts", "theorem", "typing", "verdict"] {
                let c = bin_dir.join(format!("{target_name}.{step}.cache"));
                if c.is_dir() {
                    caches.push(c);
                }
            }
            if !caches.is_empty() {
                let mut core_cmd = Command::new(&core_bin);
                core_cmd
                    .arg("--kernel")
                    .arg(opts.recheck_kernel.as_str())
                    .arg("--hashes");
                for c in &caches {
                    core_cmd.arg(c);
                }
                let out = core_cmd.output().map_err(|e| {
                    AuditError::Upstream(format!("failed to invoke `{core_bin}`: {e}"))
                })?;
                let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                let code = out.status.code().unwrap_or(1);
                inputs.antt_core = Some(parse_antt_core_output(
                    code,
                    &stdout,
                    Some(opts.recheck_kernel.as_str()),
                    None,
                ));
            }
        }
    }

    // Optional `antt report` if antt-project.json exists in target dir
    if let Some(antt_bin) = &opts.antt_bin {
        if let Some((pkg_dir, _)) = parse_bazel_label(&opts.target) {
            let proj = opts.workspace.join(&pkg_dir).join("antt-project.json");
            if proj.is_file() {
                let out = Command::new(antt_bin)
                    .arg("report")
                    .arg("--no-cache")
                    .arg(opts.workspace.join(&pkg_dir))
                    .output()
                    .map_err(|e| {
                        AuditError::Upstream(format!("failed to invoke `{antt_bin}` report: {e}"))
                    })?;
                let stdout = String::from_utf8(out.stdout).map_err(|_| {
                    AuditError::Upstream("non-UTF-8 stdout from `antt report`".to_owned())
                })?;
                inputs.antt_report = Some(parse_antt_report_json(&stdout)?);
            }
        }
    }

    if let Some(g) = &opts.guarantee_file {
        let content = read_text(g)?;
        inputs.guarantee_pin = Some(parse_guarantee_antt(&g.display().to_string(), &content));
    }

    Ok(inputs)
}

/// Discovers every crate root (directories containing `BUILD.bazel`) under `root` and scans each
/// independently so `Guarantee.antt`, `SourceIoPosture`, and `BUILD.bazel` targets stay scoped per crate.
pub fn scan_workspace_tree(root: &Path) -> Result<TreeScanReport, AuditError> {
    let mut crate_dirs: Vec<PathBuf> = Vec::new();
    collect_crate_dirs(root, &mut crate_dirs)?;
    crate_dirs.sort();
    if crate_dirs.is_empty() {
        crate_dirs.push(root.to_path_buf());
    }

    let mut summaries = Vec::new();
    let mut blocking_findings = 0usize;
    let mut warning_findings = 0usize;

    for cdir in crate_dirs {
        let rel_crate = cdir
            .strip_prefix(root)
            .unwrap_or(&cdir)
            .to_string_lossy()
            .replace('\\', "/");
        let crate_label = if rel_crate.is_empty() {
            ".".to_owned()
        } else {
            rel_crate
        };

        let build_file = cdir.join("BUILD.bazel");
        let build_inventory = if build_file.is_file() {
            scan_build_bazel(&read_text(&build_file)?)
        } else {
            CrateBuildInventory::default()
        };

        let mut inputs = RawAuditInputs::default();
        scan_single_crate_dir(&cdir, &cdir, &mut inputs)?;
        inputs.static_hazards.sort();
        inputs.static_hazards.dedup();

        // Skip directories with neither Rattle BUILD targets nor any .rt/.antt files/findings
        if build_inventory.rattle_targets.is_empty()
            && inputs.static_hazards.is_empty()
            && inputs.guarantee_pin.is_none()
            && !cdir.join("src").is_dir()
        {
            continue;
        }

        for f in &inputs.static_hazards {
            match f.severity {
                HazardSeverity::Blocking => blocking_findings += 1,
                HazardSeverity::Warning => warning_findings += 1,
            }
        }

        summaries.push(CrateScanSummary {
            crate_dir: crate_label,
            build_inventory,
            guarantee_pin: inputs.guarantee_pin,
            source_posture: inputs.source_posture,
            findings: inputs.static_hazards,
        });
    }

    Ok(TreeScanReport {
        schema_version: "rattle-tcb-tree-scan/v1".to_owned(),
        root_dir: root.display().to_string(),
        crates_scanned: summaries.len(),
        blocking_findings,
        warning_findings,
        crates: summaries,
    })
}

fn collect_crate_dirs(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), AuditError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| AuditError::Input(format!("failed to read dir {}: {e}", dir.display())))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();

    if dir.join("BUILD.bazel").is_file() {
        out.push(dir.to_path_buf());
    }
    for path in entries {
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, ".git" | "target" | "bazel-bin" | "bazel-out" | "bazel-testlogs" | "build") {
                continue;
            }
            collect_crate_dirs(&path, out)?;
        }
    }
    Ok(())
}

/// Scans only files belonging to `crate_root` (stops at nested subdirectories with their own `BUILD.bazel`).
fn scan_single_crate_dir(
    dir: &Path,
    crate_root: &Path,
    inputs: &mut RawAuditInputs,
) -> Result<(), AuditError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| AuditError::Input(format!("failed to read dir {}: {e}", dir.display())))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, ".git" | "target" | "bazel-bin" | "bazel-out" | "build") {
                continue;
            }
            if path != crate_root && path.join("BUILD.bazel").is_file() {
                continue; // Nested child crate scanned under its own CrateScanSummary
            }
            scan_single_crate_dir(&path, crate_root, inputs)?;
            continue;
        }
        scan_single_source_file(&path, crate_root, inputs)?;
    }
    Ok(())
}

/// Recursively scans a crate source directory for `.rt` and `.antt` static hazards,
/// `Guarantee.antt`, `Allows.antt`, and `Invariants.antt`.
pub fn scan_source_tree(
    dir: &Path,
    rel_base: &Path,
    inputs: &mut RawAuditInputs,
) -> Result<(), AuditError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| AuditError::Input(format!("failed to read dir {}: {e}", dir.display())))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            scan_source_tree(&path, rel_base, inputs)?;
            continue;
        }
        scan_single_source_file(&path, rel_base, inputs)?;
    }
    Ok(())
}

fn scan_single_source_file(
    path: &Path,
    rel_base: &Path,
    inputs: &mut RawAuditInputs,
) -> Result<(), AuditError> {
    let rel = path
        .strip_prefix(rel_base)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");

    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    match ext {
        "rt" => {
            let content = read_text(path)?;
            let (mut found, posture) = scan_rattle_rt(&rel, &content);
            inputs.static_hazards.append(&mut found);
            inputs.source_posture.main_total |= posture.main_total;
            inputs.source_posture.main_never_panics |= posture.main_never_panics;
            inputs.source_posture.main_has_io_contract |= posture.main_has_io_contract;
            inputs.source_posture.main_excludes_heap_oom |= posture.main_excludes_heap_oom;
        }
        "antt" => {
            let content = read_text(path)?;
            if rel.ends_with("Allows.antt") {
                inputs.source_posture.allows_file_present = true;
                inputs
                    .static_hazards
                    .append(&mut scan_allows_antt(&rel, &content));
            } else if rel.ends_with("Invariants.antt") {
                inputs
                    .static_hazards
                    .append(&mut scan_invariants_antt(&rel, &content));
            } else if rel.ends_with("Guarantee.antt") && inputs.guarantee_pin.is_none() {
                inputs.guarantee_pin = Some(parse_guarantee_antt(&rel, &content));
            } else {
                inputs
                    .static_hazards
                    .append(&mut scan_spec_antt(&rel, &content));
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn read_text(path: &Path) -> Result<String, AuditError> {
    fs::read_to_string(path)
        .map_err(|e| AuditError::Input(format!("failed to read {}: {e}", path.display())))
}

pub fn read_bytes(path: &Path) -> Result<Vec<u8>, AuditError> {
    fs::read(path).map_err(|e| AuditError::Input(format!("failed to read {}: {e}", path.display())))
}

pub fn write_text(path: &Path, content: &str) -> Result<(), AuditError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                AuditError::Input(format!("failed to create dir {}: {e}", parent.display()))
            })?;
        }
    }
    fs::write(path, content)
        .map_err(|e| AuditError::Input(format!("failed to write {}: {e}", path.display())))
}

fn parse_bazel_label(label: &str) -> Option<(String, String)> {
    let trimmed = label.trim().strip_prefix("//")?;
    if let Some((pkg, name)) = trimmed.split_once(':') {
        Some((pkg.to_owned(), name.to_owned()))
    } else {
        let name = trimmed.rsplit('/').next()?.to_owned();
        Some((trimmed.to_owned(), name))
    }
}

fn utc_timestamp_stub() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}
