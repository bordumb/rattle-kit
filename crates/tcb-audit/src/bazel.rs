//! Pure parsers for `bazel aquery --output=jsonproto` and `NAME.verdict.axioms`.
//!
//! Matches `rattle/bazel/rules.bzl`, `rattle/bazel/proofs.bzl`, `rattle/bazel/checked.bzl`,
//! and `rattle/compiler/cli/rattle/src/axioms.rt` byte-for-byte.

use crate::hazards::detect_axiom_inference_hazard;
use crate::json::{parse_json, JsonValue};
use crate::sha256::Sha256Digest;
use crate::types::{
    AuditError, BazelFacts, OptimizationProfile, ParsedForeignAxiom, ParsedLogicAxiom,
    ProcessorLevel, VerdictAxiomsFacts,
};
use std::collections::BTreeMap;

const FOREIGN_HEADING: &str =
    "this verdict is conditional: the program's MIR keeps `main`'s contract if these axioms hold";
const LOGIC_HEADING: &str = "this verdict is conditional: its proofs may use these axioms";

/// Parses `bazel aquery --output=jsonproto` output into `BazelFacts`.
pub fn parse_aquery_json(input: &str, target: &str) -> Result<BazelFacts, AuditError> {
    if input.trim().is_empty() {
        return Err(AuditError::Upstream(
            "empty stdout from `bazel aquery`".to_owned(),
        ));
    }
    let doc = parse_json(input)
        .map_err(|e| AuditError::Input(format!("malformed `bazel aquery` JSON: {e}")))?;

    let mut facts = BazelFacts::default();

    // Map artifact IDs -> path strings (supports both flat `artifacts[].execPath` and `pathFragments`)
    let mut path_fragments: BTreeMap<i64, (String, Option<i64>)> = BTreeMap::new();
    if let Some(frags) = doc.get("pathFragments").and_then(JsonValue::as_array) {
        for f in frags {
            if let (Some(id), Some(label)) = (
                f.get("id").and_then(JsonValue::as_i64),
                f.get("label").and_then(JsonValue::as_str),
            ) {
                let parent = f.get("parentId").and_then(JsonValue::as_i64);
                path_fragments.insert(id, (label.to_owned(), parent));
            }
        }
    }

    let mut artifact_paths: BTreeMap<i64, String> = BTreeMap::new();
    if let Some(arts) = doc.get("artifacts").and_then(JsonValue::as_array) {
        for a in arts {
            let Some(id) = a.get("id").and_then(JsonValue::as_i64) else {
                continue;
            };
            if let Some(p) = a.get("execPath").and_then(JsonValue::as_str) {
                artifact_paths.insert(id, p.to_owned());
            } else if let Some(pf_id) = a.get("pathFragmentId").and_then(JsonValue::as_i64) {
                let full = resolve_path_fragment(pf_id, &path_fragments);
                artifact_paths.insert(id, full);
            }
        }
    }

    // Inspect target metadata if present (e.g. `targets[]` in jsonproto or simplified offline fixture)
    if let Some(targets) = doc.get("targets").and_then(JsonValue::as_array) {
        for t in targets {
            let label = t.get("label").and_then(JsonValue::as_str).unwrap_or("");
            let rule_kind = t
                .get("ruleClass")
                .or_else(|| t.get("rule_class"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            if rule_kind == "rattle_join" || rule_kind == "_hosted_binary" {
                facts.used_rattle_join = true;
            }
            if !target.is_empty()
                && (label == target || label.ends_with(target))
                && (rule_kind == "_library" || rule_kind == "rattle_library")
            {
                facts.is_binary = false;
            }
        }
    }

    // Also allow explicit top-level boolean hints in lightweight offline aquery fixtures
    if let Some(v) = doc.get("used_rattle_join").and_then(JsonValue::as_bool) {
        if v {
            facts.used_rattle_join = true;
        }
    }
    if let Some(v) = doc.get("is_binary").and_then(JsonValue::as_bool) {
        facts.is_binary = v;
    }

    let actions = doc
        .get("actions")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            AuditError::Input("`bazel aquery` JSON missing 'actions' array".to_owned())
        })?;

    let mut saw_verdict = false;
    let mut saw_theorem = false;
    let mut saw_unproved_binary_step = false;
    let mut saw_hosted_image_without_verdict = false;

    for action in actions {
        let mnemonic = action
            .get("mnemonic")
            .and_then(JsonValue::as_str)
            .unwrap_or("");

        if mnemonic == "RattleTake" {
            facts.used_checked_take = true;
        }
        if mnemonic == "RattleVerdict" {
            saw_verdict = true;
        }
        if mnemonic == "RattleTheorem" {
            saw_theorem = true;
        }

        // Check declared outputs for `.verdict.axioms`
        if let Some(out_ids) = action.get("outputIds").and_then(JsonValue::as_array) {
            for oid in out_ids {
                if let Some(id) = oid.as_i64() {
                    if let Some(path) = artifact_paths.get(&id) {
                        if path.ends_with(".verdict.axioms") {
                            facts.expects_verdict_axioms_file = true;
                        }
                    }
                }
            }
        }
        if let Some(outputs) = action.get("outputs").and_then(JsonValue::as_array) {
            for o in outputs {
                if let Some(path) = o.as_str() {
                    if path.ends_with(".verdict.axioms") {
                        facts.expects_verdict_axioms_file = true;
                    }
                }
            }
        }

        let args: Vec<&str> = action
            .get("arguments")
            .and_then(JsonValue::as_array)
            .map(|a| a.iter().filter_map(JsonValue::as_str).collect())
            .unwrap_or_default();

        if mnemonic == "RattleShims" {
            if let Some(cn) = flag_value(&args, "--crate-name") {
                facts.foreign_crates.insert(cn.to_owned());
            }
        }

        let mut i = 0;
        while i < args.len() {
            match args[i] {
                "--unproved" => {
                    if matches!(mnemonic, "RattleLink" | "RattleBuild") {
                        saw_unproved_binary_step = true;
                    }
                }
                "--image" => {
                    if let Some(img) = args.get(i + 1) {
                        if mnemonic == "RattleLink" {
                            saw_hosted_image_without_verdict = true;
                        }
                        if let Some(cn) = flag_value(&args, "--crate-name") {
                            facts.foreign_crates.insert(cn.to_owned());
                        } else {
                            facts.foreign_crates.insert((*img).to_owned());
                        }
                        i += 1;
                    }
                }
                "--unproved-module" => {
                    if let Some(m) = args.get(i + 1) {
                        facts.unproved_modules.insert((*m).to_owned());
                        i += 1;
                    }
                }
                "--axiom" => {
                    if let Some(ax) = args.get(i + 1) {
                        // Matches rattle/bazel/rules.bzl#L473: "." in it => logic axiom, else foreign
                        if ax.contains('.') {
                            facts.declared_logic_axioms.insert((*ax).to_owned());
                        } else {
                            facts.declared_foreign_axioms.insert((*ax).to_owned());
                        }
                        i += 1;
                    }
                }
                "--processor" => {
                    if let Some(p) = args.get(i + 1) {
                        let lvl = ProcessorLevel::parse(p).map_err(AuditError::Input)?;
                        if lvl > facts.processor_target {
                            facts.processor_target = lvl;
                        }
                        i += 1;
                    }
                }
                "--max-type-depth" => {
                    if let Some(d) = args.get(i + 1) {
                        facts.max_type_depth = (*d).to_owned();
                        i += 1;
                    }
                }
                "-O3" => {
                    if mnemonic == "RattleVerdict" || facts.optimization_profile == OptimizationProfile::Unknown {
                        facts.optimization_profile = OptimizationProfile::O3;
                    }
                }
                "--baseline" => {
                    if mnemonic == "RattleVerdict" || facts.optimization_profile == OptimizationProfile::Unknown {
                        facts.optimization_profile = OptimizationProfile::Baseline;
                    }
                }
                "--logic" => {
                    if let Some(spec) = args.get(i + 1) {
                        if let Some((name, _)) = spec.split_once('=') {
                            if !is_builtin_logic(name) {
                                facts.custom_rattle_logic_libraries.insert(name.to_owned());
                            }
                        }
                        i += 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    if saw_verdict {
        facts.bazel_proved_attr = Some(true);
        if facts.optimization_profile == OptimizationProfile::Unknown {
            facts.optimization_profile = OptimizationProfile::Dev;
        }
    } else if saw_unproved_binary_step {
        facts.bazel_proved_attr = Some(false);
        if saw_hosted_image_without_verdict {
            facts.used_rattle_join = true;
        }
    } else if saw_theorem {
        facts.bazel_proved_attr = Some(true);
    }

    Ok(facts)
}

/// Parses a `NAME.verdict.axioms` file emitted by `rattle/compiler/cli/rattle/src/axioms.rt`.
pub fn parse_verdict_axioms(file_path: &str, content: &str) -> Result<VerdictAxiomsFacts, AuditError> {
    let mut facts = VerdictAxiomsFacts {
        file_path: file_path.to_owned(),
        ..Default::default()
    };

    if content.trim().is_empty() {
        return Ok(facts);
    }

    enum Section {
        None,
        Foreign,
        Logic,
    }

    let mut section = Section::None;
    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed == FOREIGN_HEADING {
            facts.has_foreign_section = true;
            section = Section::Foreign;
            i += 1;
            continue;
        }
        if trimmed == LOGIC_HEADING {
            section = Section::Logic;
            i += 1;
            continue;
        }
        if trimmed.starts_with("Each also says that what it gives is valid at its type")
            || trimmed.starts_with("No theorem covers the executable.")
        {
            i += 1;
            continue;
        }

        match section {
            Section::Foreign => {
                if let Some(rest) = trimmed.strip_prefix("axiom ") {
                    // Format: `axiom <name>, of the symbol `<symbol>``
                    let (rust_path, link_symbol) = parse_foreign_header(rest)?;
                    let crate_name = rust_path
                        .split("::")
                        .next()
                        .unwrap_or(&rust_path)
                        .to_owned();
                    let mut block_lines = vec![line.to_owned()];
                    i += 1;
                    while i < lines.len() {
                        let next = lines[i];
                        if next.starts_with("    ") || next.starts_with('\t') {
                            block_lines.push(next.to_owned());
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    let raw_block = block_lines.join("\n");
                    let normalized = normalize_block(&raw_block);
                    let block_sha256 = Sha256Digest::of(normalized.as_bytes());
                    let raw_ptr = raw_block.contains("*const ") || raw_block.contains("*mut ");
                    let has_starred = raw_block.contains("requires*") || raw_block.contains("ensures*");
                    facts.foreign_axioms.push(ParsedForeignAxiom {
                        rust_path,
                        crate_name,
                        link_symbol,
                        raw_block,
                        block_sha256,
                        raw_pointer_without_starred_clause: raw_ptr && !has_starred,
                    });
                    continue;
                }
                i += 1;
            }
            Section::Logic => {
                if trimmed.is_empty() {
                    i += 1;
                    continue;
                }
                let mut block_lines = Vec::new();
                while i < lines.len() && !lines[i].trim().is_empty() {
                    block_lines.push(lines[i]);
                    i += 1;
                }
                let raw_block = block_lines.join("\n");
                let normalized = normalize_block(&raw_block);
                let name = extract_logic_axiom_name(&block_lines);
                let mut hazards = Vec::new();
                if let Some(h) = detect_axiom_inference_hazard(&raw_block) {
                    hazards.push(h);
                }
                facts.logic_axioms.push(ParsedLogicAxiom {
                    name,
                    raw_block,
                    block_sha256: Sha256Digest::of(normalized.as_bytes()),
                    hazards,
                });
            }
            Section::None => {
                // Reject unrecognized non-empty file formats fail-closed
                if !trimmed.is_empty() {
                    return Err(AuditError::Input(format!(
                        "unrecognized verdict.axioms header at line {}: `{trimmed}`",
                        i + 1
                    )));
                }
                i += 1;
            }
        }
    }

    Ok(facts)
}

fn parse_foreign_header(rest: &str) -> Result<(String, String), AuditError> {
    if let Some((name_part, sym_part)) = rest.split_once(", of the symbol `") {
        let sym = sym_part
            .strip_suffix('`')
            .unwrap_or(sym_part)
            .to_owned();
        Ok((name_part.trim().to_owned(), sym))
    } else {
        Err(AuditError::Input(format!(
            "malformed foreign axiom header: `axiom {rest}`"
        )))
    }
}

fn extract_logic_axiom_name(lines: &[&str]) -> String {
    let first = lines.first().copied().unwrap_or("").trim();
    let stripped = first
        .strip_prefix("axiom ")
        .or_else(|| first.strip_prefix("pub axiom "))
        .unwrap_or(first);
    stripped
        .split(|c: char| c.is_whitespace() || c == ':')
        .next()
        .unwrap_or(first)
        .to_owned()
}

fn normalize_block(raw: &str) -> String {
    raw.lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_owned()
}

fn flag_value<'a>(args: &[&'a str], flag: &str) -> Option<&'a str> {
    args.windows(2).find_map(|w| {
        if w[0] == flag {
            Some(w[1])
        } else {
            None
        }
    })
}

fn resolve_path_fragment(id: i64, map: &BTreeMap<i64, (String, Option<i64>)>) -> String {
    let mut parts = Vec::new();
    let mut cur = Some(id);
    let mut guard = 0;
    while let Some(nid) = cur {
        guard += 1;
        if guard > 128 {
            break;
        }
        if let Some((label, parent)) = map.get(&nid) {
            parts.push(label.as_str());
            cur = *parent;
        } else {
            break;
        }
    }
    parts.reverse();
    parts.join("/")
}

fn is_builtin_logic(name: &str) -> bool {
    matches!(
        name,
        "Rattle"
            | "RattleGenerated"
            | "RattleGuarantees"
            | "RattleIeee"
            | "RattleIntegers"
            | "RattleLinux"
            | "RattleMir"
            | "RattleRoutines"
            | "RattleSep"
            | "RattleX86"
            | "std"
            | "native"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_verdict_axioms_format_from_axioms_rt() {
        let sample = "\
this verdict is conditional: the program's MIR keeps `main`'s contract if these axioms hold

axiom app::ffi::memset_wrapper, of the symbol `memset_wrapper`
    unsafe extern \"C\" fn memset_wrapper(p: *mut u8, n: usize)
    requires { n < 1024 }

Each also says that what it gives is valid at its type, and that it doesn't exit unless it is unconfined.
No theorem covers the executable. It also trusts the backend, the link, libc and all other code in the image.

this verdict is conditional: its proofs may use these axioms

Prim.Axiom.lem : (A : Type 0) -> A + (A -> Empty)
";
        let parsed = parse_verdict_axioms("app.verdict.axioms", sample).expect("valid axioms");
        assert!(parsed.has_foreign_section);
        assert_eq!(parsed.foreign_axioms.len(), 1);
        assert_eq!(parsed.foreign_axioms[0].rust_path, "app::ffi::memset_wrapper");
        assert_eq!(parsed.foreign_axioms[0].crate_name, "app");
        assert!(parsed.foreign_axioms[0].raw_pointer_without_starred_clause);
        assert_eq!(parsed.logic_axioms.len(), 1);
        assert_eq!(parsed.logic_axioms[0].name, "Prim.Axiom.lem");
    }

    #[test]
    fn parses_aquery_detecting_take_unproved_and_axioms() {
        let aq = r#"{
            "actions": [
                {"mnemonic": "RattleTake", "arguments": ["--crate-name", "core"]},
                {"mnemonic": "RattleVerdict", "arguments": ["verdict", "--crate-name", "app", "--axiom", "Prim.Axiom.lem", "--unproved-module", "mod_a", "-O3", "--processor", "x86-64-v3"], "outputs": ["bazel-bin/app/app.verdict.axioms"]}
            ]
        }"#;
        let facts = parse_aquery_json(aq, "//app:app").expect("valid aquery");
        assert!(facts.used_checked_take);
        assert_eq!(facts.bazel_proved_attr, Some(true));
        assert!(facts.unproved_modules.contains("mod_a"));
        assert!(facts.declared_logic_axioms.contains("Prim.Axiom.lem"));
        assert!(facts.expects_verdict_axioms_file);
        assert_eq!(facts.optimization_profile, OptimizationProfile::O3);
    }
}
