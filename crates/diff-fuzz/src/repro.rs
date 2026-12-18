//! Triage-preserving delta minimizer and self-contained reproducer bundle emitter/loader.
//!
//! Emits the exact Spec 3 §3 directory layout:
//!   `<repro_id>/{repro.json, launch.json, stdin.bin, box_init/, program.elf, diff.json, replay.sh}`

use crate::json::{parse_json, JsonValue};
use crate::oracle::OracleBackend;
use crate::sha256::Sha256Digest;
use crate::triage::{evaluate_case, TriageConfig};
use crate::types::{
    ComparisonOutcome, FuzzCase, FuzzError, LaunchManifest, TargetClass, TriageClass,
    REPRO_SCHEMA_VERSION,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct MinimizedResult {
    pub case: FuzzCase,
    pub outcome: ComparisonOutcome,
    pub original_size_bytes: usize,
    pub minimized_size_bytes: usize,
}

/// Delta-minimizes `case.stdin`, `case.launch.argv`, and `case.box_init` while strictly
/// preserving the exact `TriageClass` (rejects any reduction that turns the divergence into
/// exit-125, timeout, or match).
pub fn minimize_case(
    oracle: &dyn OracleBackend,
    case: &FuzzCase,
    initial_outcome: &ComparisonOutcome,
    cfg: TriageConfig,
) -> Result<MinimizedResult, FuzzError> {
    let Some(ref target_triage) = initial_outcome.triage else {
        return Err(FuzzError::InputOrEnv(
            "cannot minimize a case with no triage divergence".to_owned(),
        ));
    };
    let target_class = target_triage.class;
    let orig_size = case_input_size(case);

    let mut best_case = case.clone();
    let mut best_outcome = initial_outcome.clone();

    // 1. DDMin-style chunk reduction on `stdin`
    if !best_case.stdin.is_empty() {
        // First try empty stdin
        let mut cand = best_case.clone();
        cand.stdin.clear();
        if let Some(o) = preserves_triage(oracle, &cand, target_class, cfg)? {
            best_case = cand;
            best_outcome = o;
        } else {
            let mut n = 2usize;
            while best_case.stdin.len() > 1 {
                let len = best_case.stdin.len();
                let chunk = (len + n - 1) / n;
                let mut reduced = false;
                let mut start = 0usize;
                while start < len {
                    let end = (start + chunk).min(len);
                    let mut cand = best_case.clone();
                    let mut next_stdin = Vec::with_capacity(len - (end - start));
                    next_stdin.extend_from_slice(&best_case.stdin[..start]);
                    next_stdin.extend_from_slice(&best_case.stdin[end..]);
                    cand.stdin = next_stdin;
                    if let Some(o) = preserves_triage(oracle, &cand, target_class, cfg)? {
                        best_case = cand;
                        best_outcome = o;
                        reduced = true;
                        break;
                    }
                    start = end;
                }
                if reduced {
                    n = n.saturating_sub(1).max(2);
                } else if n >= len {
                    break;
                } else {
                    n = (n * 2).min(len);
                }
            }
        }
    }

    // 2. Drop unnecessary `box_init` files
    let box_keys: Vec<String> = best_case.box_init.keys().cloned().collect();
    for key in box_keys {
        let mut cand = best_case.clone();
        cand.box_init.remove(&key);
        if let Some(o) = preserves_triage(oracle, &cand, target_class, cfg)? {
            best_case = cand;
            best_outcome = o;
        }
    }

    // 3. Drop unnecessary trailing/individual `argv` entries
    let mut idx = best_case.launch.argv.len();
    while idx > 0 {
        idx -= 1;
        let mut cand = best_case.clone();
        cand.launch.argv.remove(idx);
        if let Some(o) = preserves_triage(oracle, &cand, target_class, cfg)? {
            best_case = cand;
            best_outcome = o;
        }
    }

    let min_size = case_input_size(&best_case);
    Ok(MinimizedResult {
        case: best_case,
        outcome: best_outcome,
        original_size_bytes: orig_size,
        minimized_size_bytes: min_size,
    })
}

fn preserves_triage(
    oracle: &dyn OracleBackend,
    cand: &FuzzCase,
    expected_class: TriageClass,
    cfg: TriageConfig,
) -> Result<Option<ComparisonOutcome>, FuzzError> {
    let out = evaluate_case(oracle, cand, cfg)?;
    if !out.matched {
        if let Some(ref t) = out.triage {
            if t.class == expected_class {
                return Ok(Some(out));
            }
        }
    }
    Ok(None)
}

fn case_input_size(case: &FuzzCase) -> usize {
    let box_bytes: usize = case.box_init.values().map(Vec::len).sum();
    let argv_bytes: usize = case.launch.argv.iter().map(String::len).sum();
    case.stdin.len() + box_bytes + argv_bytes
}

/// Writes a complete self-contained reproducer directory (`repro.json`, `launch.json`,
/// `stdin.bin`, `box_init/`, `program.elf`, `diff.json`, `replay.sh`).
pub fn write_repro_bundle(
    dir: &Path,
    repro_id: &str,
    min: &MinimizedResult,
    oracle: &dyn OracleBackend,
    x86_run_sha256: &str,
    rattle_commit: &str,
) -> Result<PathBuf, FuzzError> {
    let _ = fs::remove_dir_all(dir);
    let box_dir = dir.join("box_init");
    fs::create_dir_all(&box_dir)
        .map_err(|e| FuzzError::Infra(format!("mkdir {}: {e}", box_dir.display())))?;

    fs::write(dir.join("stdin.bin"), &min.case.stdin)
        .map_err(|e| FuzzError::Infra(format!("write stdin.bin: {e}")))?;

    let elf_path = dir.join("program.elf");
    fs::write(&elf_path, &min.case.elf_bytes)
        .map_err(|e| FuzzError::Infra(format!("write program.elf: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&elf_path, fs::Permissions::from_mode(0o755));
    }

    for (rel, content) in &min.case.box_init {
        let dest = box_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| FuzzError::Infra(format!("mkdir box_init parent: {e}")))?;
        }
        fs::write(&dest, content)
            .map_err(|e| FuzzError::Infra(format!("write box_init file: {e}")))?;
    }

    fs::write(
        dir.join("launch.json"),
        min.case.launch.to_json().to_pretty_string(),
    )
    .map_err(|e| FuzzError::Infra(format!("write launch.json: {e}")))?;

    let triage = min.outcome.triage.as_ref().ok_or_else(|| {
        FuzzError::InputOrEnv("cannot emit reproducer without triage decision".to_owned())
    })?;

    // diff.json
    let mut diff_obj = BTreeMap::new();
    diff_obj.insert("oes_native".to_owned(), min.outcome.oes_native.to_json());
    diff_obj.insert("oes_model".to_owned(), min.outcome.oes_model.to_json());
    if let Some(ref mir) = min.outcome.oes_mir {
        diff_obj.insert("oes_mir".to_owned(), mir.to_json());
    }
    if let Some(ref o3) = min.outcome.oes_o3 {
        diff_obj.insert("oes_o3".to_owned(), o3.to_json());
    }
    diff_obj.insert(
        "triage_class".to_owned(),
        JsonValue::String(triage.class.as_str().to_owned()),
    );
    diff_obj.insert(
        "rule_cited".to_owned(),
        JsonValue::String(triage.rule_cited.clone()),
    );
    fs::write(
        dir.join("diff.json"),
        JsonValue::Object(diff_obj).to_pretty_string(),
    )
    .map_err(|e| FuzzError::Infra(format!("write diff.json: {e}")))?;

    // repro.json (rattle-diff-repro/v1)
    let mut repro_obj = BTreeMap::new();
    repro_obj.insert(
        "schema_version".to_owned(),
        JsonValue::String(REPRO_SCHEMA_VERSION.to_owned()),
    );
    repro_obj.insert(
        "repro_id".to_owned(),
        JsonValue::String(repro_id.to_owned()),
    );
    repro_obj.insert(
        "triage_class".to_owned(),
        JsonValue::String(triage.class.as_str().to_owned()),
    );
    repro_obj.insert(
        "triage_reason".to_owned(),
        JsonValue::String(triage.reason.clone()),
    );
    repro_obj.insert(
        "target_class".to_owned(),
        JsonValue::String(min.case.target_class.code().to_owned()),
    );
    repro_obj.insert(
        "claim_refs".to_owned(),
        JsonValue::Array(
            min.case
                .claim_refs
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    repro_obj.insert(
        "host_fingerprint".to_owned(),
        oracle.host_fingerprint().to_json(),
    );

    let mut arts = BTreeMap::new();
    arts.insert(
        "elf_sha256".to_owned(),
        JsonValue::String(Sha256Digest::of(&min.case.elf_bytes).to_hex()),
    );
    arts.insert(
        "stdin_sha256".to_owned(),
        JsonValue::String(Sha256Digest::of(&min.case.stdin).to_hex()),
    );
    arts.insert(
        "rattle_commit".to_owned(),
        JsonValue::String(rattle_commit.to_owned()),
    );
    arts.insert(
        "x86_run_sha256".to_owned(),
        JsonValue::String(x86_run_sha256.to_owned()),
    );
    repro_obj.insert("artifacts".to_owned(), JsonValue::Object(arts));

    let mut min_obj = BTreeMap::new();
    min_obj.insert(
        "original_size_bytes".to_owned(),
        JsonValue::Int(min.original_size_bytes as i64),
    );
    min_obj.insert(
        "minimized_size_bytes".to_owned(),
        JsonValue::Int(min.minimized_size_bytes as i64),
    );
    min_obj.insert(
        "reproduces_consistently".to_owned(),
        JsonValue::String(triage.reproducible_runs.clone()),
    );
    repro_obj.insert("minimized".to_owned(), JsonValue::Object(min_obj));

    fs::write(
        dir.join("repro.json"),
        JsonValue::Object(repro_obj).to_pretty_string(),
    )
    .map_err(|e| FuzzError::Infra(format!("write repro.json: {e}")))?;

    // replay.sh
    let chip_flag = if min.case.launch.use_chip { " --chip" } else { "" };
    let replay_script = format!(
        "#!/bin/sh\nset -eu\nDIR=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\nX86_RUN=\"${{X86_RUN:-x86-run}}\"\nBOX_NATIVE=$(mktemp -d)\nBOX_MODEL=$(mktemp -d)\ntrap 'rm -rf \"$BOX_NATIVE\" \"$BOX_MODEL\"' EXIT\ncp -R \"$DIR/box_init/.\" \"$BOX_NATIVE/\" 2>/dev/null || true\ncp -R \"$DIR/box_init/.\" \"$BOX_MODEL/\" 2>/dev/null || true\n\necho '=== NATIVE LINUX ==='\nset +e\n(cd \"$BOX_NATIVE\" && env -i TMPDIR=\"$BOX_NATIVE\" setarch x86_64 -R \"$DIR/program.elf\" < \"$DIR/stdin.bin\") > \"$BOX_NATIVE/.stdout\" 2> \"$BOX_NATIVE/.stderr\"\nNATIVE_RC=$?\necho \"native exit=$NATIVE_RC stdout=$(sha256sum \"$BOX_NATIVE/.stdout\" | awk '{{print $1}}')\"\n\necho '=== X86-RUN MODEL ==='\n(cd \"$BOX_MODEL\" && env -i TMPDIR=\"$BOX_MODEL\" \"$X86_RUN\" --box \"$BOX_MODEL\" --seed 1 --stack {stack} --threads {threads} --cpus {cpus}{chip_flag} --count \"$DIR/program.elf\" < \"$DIR/stdin.bin\") > \"$BOX_MODEL/.stdout\" 2> \"$BOX_MODEL/.stderr\"\nMODEL_RC=$?\necho \"model  exit=$MODEL_RC stdout=$(sha256sum \"$BOX_MODEL/.stdout\" | awk '{{print $1}}')\"\n",
        stack = min.case.launch.stack_mib.max(1),
        threads = min.case.launch.threads.max(1),
        cpus = min.case.launch.cpus.max(1),
        chip_flag = chip_flag
    );
    let replay_path = dir.join("replay.sh");
    fs::write(&replay_path, replay_script)
        .map_err(|e| FuzzError::Infra(format!("write replay.sh: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&replay_path, fs::Permissions::from_mode(0o755));
    }

    Ok(dir.to_path_buf())
}

/// Loaded reproducer directory for `rattle-diff-fuzz minimize` and `replay`.
#[derive(Debug, Clone)]
pub struct LoadedRepro {
    pub repro_id: String,
    pub recorded_triage: TriageClass,
    pub case: FuzzCase,
}

pub fn load_repro_bundle(dir: &Path) -> Result<LoadedRepro, FuzzError> {
    let repro_json = fs::read_to_string(dir.join("repro.json"))
        .map_err(|e| FuzzError::InputOrEnv(format!("read repro.json: {e}")))?;
    let rdoc = parse_json(&repro_json)
        .map_err(|e| FuzzError::InputOrEnv(format!("parse repro.json: {e}")))?;

    let schema = rdoc
        .get("schema_version")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    if schema != REPRO_SCHEMA_VERSION {
        return Err(FuzzError::InputOrEnv(format!(
            "unsupported repro schema_version '{schema}': expected '{REPRO_SCHEMA_VERSION}'"
        )));
    }
    let repro_id = rdoc
        .get("repro_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("repro")
        .to_owned();
    let recorded_triage = TriageClass::parse(
        rdoc.get("triage_class")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| FuzzError::InputOrEnv("repro.json missing triage_class".to_owned()))?,
    )?;
    let target_class = TargetClass::parse(
        rdoc.get("target_class")
            .and_then(JsonValue::as_str)
            .unwrap_or("T1"),
    )?;
    let claim_refs: Vec<String> = rdoc
        .get("claim_refs")
        .and_then(JsonValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_else(|| target_class.default_claim_refs());

    let launch_json = fs::read_to_string(dir.join("launch.json"))
        .map_err(|e| FuzzError::InputOrEnv(format!("read launch.json: {e}")))?;
    let ldoc = parse_json(&launch_json)
        .map_err(|e| FuzzError::InputOrEnv(format!("parse launch.json: {e}")))?;
    let launch = LaunchManifest::from_json(&ldoc)?;

    let elf_bytes = fs::read(dir.join("program.elf"))
        .map_err(|e| FuzzError::InputOrEnv(format!("read program.elf: {e}")))?;
    let stdin = fs::read(dir.join("stdin.bin")).unwrap_or_default();

    let mut box_init = BTreeMap::new();
    let box_dir = dir.join("box_init");
    if box_dir.is_dir() {
        load_box_recursive(&box_dir, &box_dir, &mut box_init)?;
    }

    Ok(LoadedRepro {
        repro_id: repro_id.clone(),
        recorded_triage,
        case: FuzzCase {
            id: repro_id,
            target_class,
            elf_bytes,
            launch,
            stdin,
            box_init,
            claim_refs,
            source_note: None,
        },
    })
}

fn load_box_recursive(
    dir: &Path,
    base: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), FuzzError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| FuzzError::InputOrEnv(format!("read_dir: {e}")))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            load_box_recursive(&p, base, out)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(base)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let data = fs::read(&p)
                .map_err(|e| FuzzError::InputOrEnv(format!("read box file: {e}")))?;
            out.insert(rel, data);
        }
    }
    Ok(())
}
