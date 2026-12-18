//! Authoritative parsers for `antt report`, `antt print --json`, `antt-core`,
//! and `antt/docs/soundness-record.md`.
//!
//! Strictly fail-closed: empty stdout, malformed JSON, or missing `trust.clean`
//! always returns `AuditError::Upstream` (exit 3) rather than defaulting to clean.

use crate::json::{parse_json, JsonValue};
use crate::sha256::Sha256Digest;
use crate::types::{AnttCoreFacts, AnttReportFacts, AuditError, OanttHeaderFacts};
use std::collections::{BTreeMap, BTreeSet};

/// Parses the JSON output of `antt report DIR` (`antt/docs/tooling.md#L324-L361`).
pub fn parse_antt_report_json(input: &str) -> Result<AnttReportFacts, AuditError> {
    if input.trim().is_empty() {
        return Err(AuditError::Upstream(
            "empty stdout from `antt report` (fail-closed per Spec 1 §4)".to_owned(),
        ));
    }
    let doc = parse_json(input)
        .map_err(|e| AuditError::Upstream(format!("malformed `antt report` JSON: {e}")))?;

    let antt_obj = doc
        .get("antt")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| AuditError::Upstream("`antt report` missing 'antt' object".to_owned()))?;
    let antt_version = antt_obj
        .get("version")
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let antt_kernel_build = antt_obj
        .get("kernel_build")
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown")
        .to_owned();

    let verdict = doc
        .get("verdict")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| AuditError::Upstream("`antt report` missing 'verdict' string".to_owned()))?
        .to_owned();
    let exit_status = doc
        .get("exit_status")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| {
            AuditError::Upstream("`antt report` missing integer 'exit_status'".to_owned())
        })?;

    let trust = doc
        .get("trust")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| AuditError::Upstream("`antt report` missing 'trust' object".to_owned()))?;
    let trust_clean = trust
        .get("clean")
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| {
            AuditError::Upstream("`antt report` missing boolean 'trust.clean'".to_owned())
        })?;

    let mut on_trust_by_module = BTreeMap::new();
    let mut kernel_items_on_trust: u64 = 0;

    if let Some(arr) = trust.get("on_trust_by_module").and_then(JsonValue::as_array) {
        for entry in arr {
            let m = entry
                .get("module")
                .and_then(JsonValue::as_str)
                .unwrap_or("<unnamed>")
                .to_owned();
            let items = entry.get("items").and_then(JsonValue::as_u64).unwrap_or(0);
            kernel_items_on_trust = kernel_items_on_trust.saturating_add(items);
            on_trust_by_module.insert(m, items);
        }
    }
    // Single-file report variant uses `on_trust` + `on_trust_elsewhere`
    if let Some(n) = trust.get("on_trust").and_then(JsonValue::as_u64) {
        kernel_items_on_trust = kernel_items_on_trust.saturating_add(n);
    }
    if let Some(n) = trust.get("on_trust_elsewhere").and_then(JsonValue::as_u64) {
        kernel_items_on_trust = kernel_items_on_trust.saturating_add(n);
    }

    let mut modules_loaded_from_cache = BTreeSet::new();
    let mut modules_in_part = BTreeSet::new();

    if let Some(arr) = trust
        .get("elaboration_from_cache")
        .and_then(JsonValue::as_array)
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                modules_loaded_from_cache.insert(s.to_owned());
            }
        }
    }

    if let Some(mods) = doc.get("modules").and_then(JsonValue::as_array) {
        for m in mods {
            let name = m
                .get("module")
                .or_else(|| m.get("name"))
                .and_then(JsonValue::as_str)
                .unwrap_or("<unnamed>")
                .to_owned();
            let came = m.get("came").and_then(JsonValue::as_str).unwrap_or("");
            let kernel_checked = m.get("kernel_checked").and_then(JsonValue::as_bool);
            if matches!(came, "loaded" | "installed" | "partly-installed")
                || kernel_checked == Some(false)
            {
                modules_loaded_from_cache.insert(name.clone());
            }
            let in_part = m.get("in_part").and_then(JsonValue::as_bool).unwrap_or(false);
            let over_part = m
                .get("over_a_file_in_part")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            if in_part || over_part {
                modules_in_part.insert(name);
            }
        }
    }

    // Also inspect library sums if present (e.g. `libraries[].sums.kernel_items_on_trust`)
    if let Some(libs) = doc.get("libraries").and_then(JsonValue::as_array) {
        for lib in libs {
            if let Some(items) = lib
                .get("sums")
                .and_then(|s| s.get("kernel_items_on_trust"))
                .and_then(JsonValue::as_u64)
            {
                if items > kernel_items_on_trust {
                    kernel_items_on_trust = items;
                }
            }
        }
    }

    let axioms = extract_string_set(doc.get("axioms"));
    let axioms_reached = extract_string_set(doc.get("axioms_reached"));
    let axioms_not_accepted = extract_string_set(doc.get("axioms_not_accepted"));
    let axioms_only_in_dependencies = extract_string_set(doc.get("axioms_only_in_dependencies"));
    let native_extensions = extract_string_set(trust.get("native_extensions"));

    Ok(AnttReportFacts {
        antt_version,
        antt_kernel_build,
        verdict,
        exit_status,
        trust_clean,
        kernel_items_on_trust,
        on_trust_by_module,
        modules_loaded_from_cache,
        modules_in_part,
        axioms,
        axioms_reached,
        axioms_not_accepted,
        axioms_only_in_dependencies,
        native_extensions,
    })
}

/// Parses JSONL output of `antt print --json` (`antt/docs/tooling.md#L362-L410`).
pub fn parse_oantt_headers_jsonl(input: &str) -> Result<Vec<OanttHeaderFacts>, AuditError> {
    let mut out = Vec::new();
    for (idx, line) in input.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let doc = parse_json(trimmed).map_err(|e| {
            AuditError::Input(format!(
                "malformed `antt print --json` line {}: {e}",
                idx + 1
            ))
        })?;
        let file = doc
            .get("file")
            .and_then(JsonValue::as_str)
            .unwrap_or("<unknown>")
            .to_owned();
        if let Some(refused) = doc.get("refused").and_then(JsonValue::as_str) {
            out.push(OanttHeaderFacts {
                file,
                module: None,
                written_by_this_build: false,
                over_parts: false,
                refused: Some(refused.to_owned()),
            });
            continue;
        }
        let module = doc
            .get("module")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        let written_by_this_build = doc
            .get("written_by_this_build")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let over_parts = doc
            .get("over_parts")
            .map(|v| match v {
                JsonValue::Bool(b) => *b,
                JsonValue::Array(a) => !a.is_empty(),
                JsonValue::Null => false,
                _ => true,
            })
            .unwrap_or(false);
        out.push(OanttHeaderFacts {
            file,
            module,
            written_by_this_build,
            over_parts,
            refused: None,
        });
    }
    Ok(out)
}

/// Parses stdout and exit status from `antt-core` (`antt/docs/core-checker.md`).
pub fn parse_antt_core_output(
    exit_code: i32,
    stdout: &str,
    default_kernel: Option<&str>,
    shown_theorem: Option<String>,
) -> AnttCoreFacts {
    let mut kernels_set = BTreeSet::new();
    let mut hash_lines: Vec<&str> = Vec::new();
    let mut reported_axioms = BTreeSet::new();
    let mut last_non_empty = "";

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        last_non_empty = trimmed;
        if let Some(rest) = trimmed.strip_prefix("kernel:") {
            let k = rest.trim().to_ascii_lowercase();
            if k.contains("proved") {
                kernels_set.insert("proved".to_owned());
            } else if k.contains("new") || k.contains("judge") {
                kernels_set.insert("new".to_owned());
            } else if !k.is_empty() {
                kernels_set.insert(k);
            }
        } else if trimmed.starts_with("-- content hash of ") {
            hash_lines.push(trimmed);
        } else if let Some(rest) = trimmed.strip_prefix("axioms:") {
            for tok in rest.split(|c: char| c == ',' || c.is_whitespace()) {
                let t = tok.trim();
                if !t.is_empty() && t != "none" && t != "(none)" {
                    reported_axioms.insert(t.to_owned());
                }
            }
        }
    }

    if kernels_set.is_empty() {
        if let Some(dk) = default_kernel {
            match dk {
                "both" => {
                    kernels_set.insert("new".to_owned());
                    kernels_set.insert("proved".to_owned());
                }
                "proved" => {
                    kernels_set.insert("proved".to_owned());
                }
                "new" => {
                    kernels_set.insert("new".to_owned());
                }
                _ => {}
            }
        }
    }

    let passed = exit_code == 0 && last_non_empty == "passed";
    let content_hashes_sha256 = if !hash_lines.is_empty() {
        hash_lines.sort();
        Some(Sha256Digest::of(hash_lines.join("\n").as_bytes()))
    } else if passed {
        Some(Sha256Digest::of(stdout.as_bytes()))
    } else {
        None
    };

    AnttCoreFacts {
        exit_code,
        passed,
        kernels_executed: kernels_set.into_iter().collect(),
        shown_theorem,
        content_hashes_sha256,
        reported_axioms,
    }
}

/// Extracts open soundness row IDs (e.g., `E291`, `C116`, `C93`, `E280`) from
/// `antt/docs/soundness-record.md`.
pub fn parse_soundness_record_open_rows(markdown: &str) -> Vec<String> {
    let mut rows = BTreeSet::new();
    let mut in_open_section = false;
    for line in markdown.lines() {
        let trimmed = line.trim();
        if trimmed.contains("known to be open:") {
            in_open_section = true;
            continue;
        }
        if in_open_section {
            if trimmed.starts_with("By layer") || trimmed.starts_with("## ") {
                break;
            }
            if let Some(rest) = trimmed.strip_prefix("- ") {
                let token = rest
                    .split(|c: char| c == ',' || c == ':' || c.is_whitespace())
                    .next()
                    .unwrap_or("");
                if is_row_id(token) {
                    rows.insert(token.to_owned());
                }
            }
        }
    }
    rows.into_iter().collect()
}

fn is_row_id(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_uppercase()
        && bytes[1..].iter().all(|b| b.is_ascii_digit())
}

fn extract_string_set(val: Option<&JsonValue>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) = val.and_then(JsonValue::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                set.insert(s.to_owned());
            } else if let Some(s) = item.get("name").and_then(JsonValue::as_str) {
                set.insert(s.to_owned());
            }
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clean_and_dirty_antt_reports() {
        let clean = r#"{
            "antt": {"version": "0.1", "kernel_build": "abc123"},
            "verdict": "accepted",
            "exit_status": 0,
            "axioms": [],
            "modules": [{"module": "demo.Lib", "came": "elaborated", "kernel_checked": true, "in_part": false, "over_a_file_in_part": false}],
            "trust": {"clean": true, "on_trust_by_module": [], "native_extensions": ["nat"]}
        }"#;
        let parsed = parse_antt_report_json(clean).expect("clean report");
        assert!(parsed.trust_clean);
        assert_eq!(parsed.kernel_items_on_trust, 0);
        assert!(parsed.modules_loaded_from_cache.is_empty());

        let dirty = r#"{
            "antt": {"version": "0.1", "kernel_build": "abc123"},
            "verdict": "accepted",
            "exit_status": 0,
            "trust": {"clean": false, "on_trust_by_module": [{"module": "std.Nat", "items": 4}]}
        }"#;
        let parsed_dirty = parse_antt_report_json(dirty).expect("dirty report");
        assert!(!parsed_dirty.trust_clean);
        assert_eq!(parsed_dirty.kernel_items_on_trust, 4);
    }

    #[test]
    fn fails_closed_on_empty_or_missing_trust_clean() {
        assert!(parse_antt_report_json("").is_err());
        assert!(parse_antt_report_json(r#"{"antt":{},"verdict":"accepted","exit_status":0,"trust":{}}"#).is_err());
    }

    #[test]
    fn parses_antt_core_both_kernels() {
        let log = "kernel: new\n-- content hash of Foo: deadbeef\nkernel: proved\n-- content hash of Foo: deadbeef\naxioms:\npassed\n";
        let facts = parse_antt_core_output(0, log, None, Some("Foo".to_owned()));
        assert!(facts.passed);
        assert_eq!(facts.kernels_executed, vec!["new", "proved"]);
        assert!(facts.content_hashes_sha256.is_some());
    }

    #[test]
    fn parses_soundness_record_open_rows_excerpt() {
        let md = "By this rule eight are known to be open:\n\n- E291, by the command: ...\n- C116, a class: ...\n- C93, by the command: ...\n\nBy layer and month:\n";
        assert_eq!(parse_soundness_record_open_rows(md), vec!["C116", "C93", "E291"]);
    }
}
