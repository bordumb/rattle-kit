//! Pure static contract & specification hazard scanners for `.rt` and `.antt` files.
//!
//! Directly implements defense-in-depth detectors for documented pitfalls in
//! `rattle/docs/THREAT_MODEL_DETAILS.md#contracts-that-mislead` and
//! `rattle/bazel/trusted.bzl`.

use crate::sha256::Sha256Digest;
use crate::types::{
    has_control_chars, GuaranteePin, HazardFinding, HazardKind, HazardSeverity, SourceIoPosture,
};

const ANTT_TACTICS: &[&str] = &[
    "grind", "grind_qf", "omega", "simp", "rw", "grw", "search", "first_of", "cc", "hlevel",
];

/// Scans an AnTT file under `specs/` for forbidden `Lemmas`/`Proofs` imports,
/// tactics/unfold-in inside `axiom` blocks, and confusable/control characters.
pub fn scan_spec_antt(file_path: &str, content: &str) -> Vec<HazardFinding> {
    let mut findings = Vec::new();
    let is_in_specs = file_path.contains("specs/") && !file_path.contains("specs/Lemmas/");

    let mut in_axiom_block = false;
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if has_control_chars(raw_line) {
            findings.push(HazardFinding {
                id: HazardKind::ConfusableIdent,
                severity: HazardSeverity::Blocking,
                file: file_path.to_owned(),
                line: line_no,
                evidence: "ASCII control character present in AnTT spec file".to_owned(),
                threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L197".to_owned(),
            });
        }
        let line = strip_antt_comment(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            in_axiom_block = false;
            continue;
        }

        // Check `specs/` importing `Lemmas` or `Proofs` (generalizes rattle/bazel/trusted.bzl & //compiler:lemmas_test)
        if is_in_specs && (trimmed.starts_with("from ") || trimmed.starts_with("use ") || trimmed.starts_with("pub from ") || trimmed.starts_with("pub use ")) {
            if contains_module_segment(trimmed, "Lemmas") || contains_module_segment(trimmed, "Proofs") {
                findings.push(HazardFinding {
                    id: HazardKind::SpecImportsLemmas,
                    severity: HazardSeverity::Blocking,
                    file: file_path.to_owned(),
                    line: line_no,
                    evidence: format!("spec file imports Lemmas/Proofs: `{trimmed}`"),
                    threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L93".to_owned(),
                });
            }
        }

        // Track `axiom` declarations and inspect for tactics / `unfold ... in`
        if trimmed.starts_with("axiom ") || trimmed.starts_with("pub axiom ") {
            in_axiom_block = true;
        } else if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') {
            in_axiom_block = false;
        }

        if in_axiom_block {
            if let Some(hazard) = detect_axiom_inference_hazard(trimmed) {
                findings.push(HazardFinding {
                    id: HazardKind::TacticInAxiom,
                    severity: HazardSeverity::Blocking,
                    file: file_path.to_owned(),
                    line: line_no,
                    evidence: format!("custom axiom uses {hazard}: `{trimmed}`"),
                    threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L54".to_owned(),
                });
            }
        }

        if has_confusable_non_ascii_ident(trimmed) {
            findings.push(HazardFinding {
                id: HazardKind::ConfusableIdent,
                severity: HazardSeverity::Blocking,
                file: file_path.to_owned(),
                line: line_no,
                evidence: format!("non-ASCII homoglyph/confusable letter in identifier: `{trimmed}`"),
                threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L193".to_owned(),
            });
        }
    }
    findings
}

/// Scans `specs/Allows.antt` for documented traps (`THREAT_MODEL_DETAILS.md#L137`).
pub fn scan_allows_antt(file_path: &str, content: &str) -> Vec<HazardFinding> {
    let mut findings = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = strip_antt_comment(raw_line).trim().to_owned();
        if line.is_empty() {
            continue;
        }
        if has_word(&line, "main") {
            findings.push(HazardFinding {
                id: HazardKind::AllowsMismatch,
                severity: HazardSeverity::Blocking,
                file: file_path.to_owned(),
                line: idx + 1,
                evidence: "specs/Allows.antt references `main`, which does not limit `main` (use `limited_to` on `main` instead)".to_owned(),
                threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L137".to_owned(),
            });
        }
    }
    findings
}

/// Scans `proofs/Invariants.antt` for static / thread-local models (`THREAT_MODEL_DETAILS.md#L156`).
pub fn scan_invariants_antt(file_path: &str, content: &str) -> Vec<HazardFinding> {
    let mut findings = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = strip_antt_comment(raw_line).trim().to_owned();
        if line.contains("static-") || line.contains("thread_local") || line.contains("static_invariant") {
            findings.push(HazardFinding {
                id: HazardKind::StaticInvariantInProofs,
                severity: HazardSeverity::Blocking,
                file: file_path.to_owned(),
                line: idx + 1,
                evidence: format!("proofs/Invariants.antt describes a static or thread-local model: `{line}`"),
                threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L156".to_owned(),
            });
        }
    }
    findings
}

/// Scans a Rattle `.rt` source file for misleading contract traps and extracts `SourceIoPosture`.
pub fn scan_rattle_rt(file_path: &str, content: &str) -> (Vec<HazardFinding>, SourceIoPosture) {
    let mut findings = Vec::new();
    let mut posture = SourceIoPosture::default();

    let crate_never_panics = content.contains("#![never_panics]");
    let crate_total = content.contains("#![total]");
    if crate_never_panics {
        posture.main_never_panics = true;
    }
    if crate_total {
        posture.main_total = true;
    }

    let lines: Vec<&str> = content.lines().collect();
    let mut in_clause = false;
    let mut brace_depth: i32 = 0;
    let mut in_main_header = false;

    for (idx, raw_line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        if has_control_chars(raw_line) {
            findings.push(HazardFinding {
                id: HazardKind::ConfusableIdent,
                severity: HazardSeverity::Blocking,
                file: file_path.to_owned(),
                line: line_no,
                evidence: "ASCII control character in Rattle source file".to_owned(),
                threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L197".to_owned(),
            });
        }

        let trimmed = raw_line.trim();
        if trimmed.starts_with("//") {
            continue;
        }

        if trimmed.contains("fn main(") || trimmed.contains("fn main (") {
            in_main_header = true;
            // Look back up to 3 lines for #[total] / #[never_panics]
            let start = idx.saturating_sub(3);
            for prev in &lines[start..idx] {
                if prev.contains("#[total]") {
                    posture.main_total = true;
                }
                if prev.contains("#[never_panics]") {
                    posture.main_never_panics = true;
                }
            }
        }

        if in_main_header {
            if trimmed.contains("always io") || trimmed.contains("ensures io") || trimmed.contains("requires io") {
                posture.main_has_io_contract = true;
            }
            if trimmed.contains("runs_out_of_heap") && trimmed.contains("limited_to") {
                posture.main_excludes_heap_oom = true;
            }
            if trimmed == "{" {
                in_main_header = false;
            }
        }

        let starts_clause = trimmed.starts_with("requires")
            || trimmed.starts_with("ensures")
            || trimmed.starts_with("always ")
            || trimmed.starts_with("spec ");
        if starts_clause {
            in_clause = true;
            brace_depth = 0;
        }

        if in_clause {
            let clause_text = strip_antt_comment(trimmed);
            check_clause_pattern_traps(file_path, line_no, clause_text, &mut findings);
            if has_confusable_non_ascii_ident(clause_text) {
                findings.push(HazardFinding {
                    id: HazardKind::ConfusableIdent,
                    severity: HazardSeverity::Blocking,
                    file: file_path.to_owned(),
                    line: line_no,
                    evidence: format!("non-ASCII confusable identifier in contract clause: `{clause_text}`"),
                    threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L193".to_owned(),
                });
            }
            for ch in clause_text.chars() {
                if ch == '{' {
                    brace_depth += 1;
                } else if ch == '}' {
                    brace_depth -= 1;
                }
            }
            if brace_depth <= 0 && clause_text.contains('}') {
                in_clause = false;
            }
        }
    }

    (findings, posture)
}

/// Parses a `proofs/Guarantee.antt` file and verifies whether it pins `main-guarantee` via `refl`.
pub fn parse_guarantee_antt(file_path: &str, content: &str) -> GuaranteePin {
    let cleaned_lines: Vec<String> = content
        .lines()
        .map(|l| strip_antt_comment(l).trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect();
    let joined = cleaned_lines.join("\n");

    let cites_main_guarantee = joined.contains("main-guarantee");
    let has_eq = joined.contains('≡');
    let proved_by_refl = cleaned_lines.iter().any(|l| {
        if let Some((_, rhs)) = l.split_once('=') {
            rhs.trim() == "refl"
        } else {
            false
        }
    });

    let checked_by_refl = cites_main_guarantee && has_eq && proved_by_refl;
    let main_guarantee_sha256 = if cites_main_guarantee {
        Some(Sha256Digest::of(joined.as_bytes()))
    } else {
        None
    };

    GuaranteePin {
        present: true,
        file: Some(file_path.to_owned()),
        checked_by_refl,
        main_guarantee_sha256,
    }
}

/// Inspects a logic axiom block text for tactics / `unfold ... in` hazards.
pub fn detect_axiom_inference_hazard(text: &str) -> Option<String> {
    if text.contains("unfold ") && text.contains(" in ") {
        return Some("`unfold ... in` (meaning can vary across library builds)".to_owned());
    }
    for tactic in ANTT_TACTICS {
        if has_word(text, tactic) {
            return Some(format!("tactic `{tactic}` inside axiom statement"));
        }
    }
    None
}

fn check_clause_pattern_traps(
    file_path: &str,
    line_no: usize,
    clause: &str,
    findings: &mut Vec<HazardFinding>,
) {
    // 1. Pattern `Some UPPER_CONST`, `Some 1u8`, `Some -1`, `Some 'a'`, `Ok UPPER_CONST`, `Err UPPER_CONST`
    //    (THREAT_MODEL_DETAILS.md#L114-L116)
    let tokens: Vec<&str> = clause
        .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '{' | '}' | '[' | ']' | '|' | ','))
        .filter(|t| !t.is_empty())
        .collect();

    for pair in tokens.windows(2) {
        let (ctor, arg) = (pair[0], pair[1]);
        if matches!(ctor, "Some" | "Ok" | "Err") {
            let is_all_caps_const = arg.len() >= 2
                && arg.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                && arg.chars().any(|c| c.is_ascii_uppercase());
            let is_suffixed_num = arg.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                && (arg.ends_with("u8")
                    || arg.ends_with("u16")
                    || arg.ends_with("u32")
                    || arg.ends_with("u64")
                    || arg.ends_with("usize")
                    || arg.ends_with("i8")
                    || arg.ends_with("i16")
                    || arg.ends_with("i32")
                    || arg.ends_with("i64")
                    || arg.ends_with("isize"));
            let is_signed_lit = arg.starts_with('-')
                && arg[1..].chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false);
            let is_char_lit = arg.starts_with('\'') && arg.ends_with('\'') && arg.len() >= 3;
            let is_qualified_variant = arg.contains("::");

            if is_all_caps_const || is_suffixed_num || is_signed_lit || is_char_lit || is_qualified_variant {
                findings.push(HazardFinding {
                    id: HazardKind::PatternBindingConst,
                    severity: HazardSeverity::Blocking,
                    file: file_path.to_owned(),
                    line: line_no,
                    evidence: format!(
                        "pattern `{ctor} {arg}` binds a fresh variable in AnTT clauses instead of matching a constant/literal (write `types.{arg}`)"
                    ),
                    threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L114-L116".to_owned(),
                });
            }
        }
    }

    // 2. `let Foo::Bar =` pattern binding trap (THREAT_MODEL_DETAILS.md#L117)
    if let Some(after_let) = clause.strip_prefix("let ").or_else(|| clause.split(" let ").nth(1)) {
        if let Some((lhs, _)) = after_let.split_once('=') {
            if lhs.contains("::") {
                findings.push(HazardFinding {
                    id: HazardKind::PatternBindingConst,
                    severity: HazardSeverity::Blocking,
                    file: file_path.to_owned(),
                    line: line_no,
                    evidence: format!("`let {} =` binds a variable instead of testing enum variant", lhs.trim()),
                    threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L117".to_owned(),
                });
            }
        }
    }
}

fn strip_antt_comment(line: &str) -> &str {
    // Note: THREAT_MODEL_DETAILS.md#L197 notes `--` after tab starts no AnTT comment,
    // so only treat `--` preceded by start-of-line or space as a comment.
    let bytes = line.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b'-' && bytes[i + 1] == b'-' {
            if i == 0 || bytes[i - 1] == b' ' {
                return &line[..i];
            }
        }
    }
    line
}

fn contains_module_segment(line: &str, seg: &str) -> bool {
    line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == seg)
}

fn has_word(text: &str, word: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == word)
}

/// Detects non-ASCII alphabetic homoglyphs (e.g. Cyrillic `а`/`е`/`о` mimicking ASCII)
/// while permitting standard AnTT Unicode math/Greek symbols (`ℕ`, `ℤ`, `ℓ`, `𝓁`, `λ`, `≡`, `→`, etc.).
fn has_confusable_non_ascii_ident(text: &str) -> bool {
    for ch in text.chars() {
        let cp = ch as u32;
        // Flag Cyrillic (U+0400..=U+04FF) and Cherokee/Armenian/Coptic homoglyph blocks
        if (0x0400..=0x04FF).contains(&cp) || (0x0500..=0x052F).contains(&cp) {
            return true;
        }
        // Flag Unicode bidirectional override characters (Trojan Source)
        if matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_spec_importing_lemmas_and_proofs() {
        let src = "from Rattle.foo.specs.Lemmas.Auto use auto\n";
        let findings = scan_spec_antt("specs/Lib.antt", src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, HazardKind::SpecImportsLemmas);
    }

    #[test]
    fn catches_pattern_binding_const_and_suffixed_literal() {
        let src = r#"
fn check(x: Option<u8>) -> bool
    ensures { elim x [ Some LIMIT ↦ true | None ↦ false ] }
    ensures { elim x [ Some 1u8 ↦ true | None ↦ false ] }
{ true }
"#;
        let (findings, _) = scan_rattle_rt("src/main.rt", src);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.id == HazardKind::PatternBindingConst));
    }

    #[test]
    fn parses_real_frugal_guarantee_pattern() {
        let src = r#"
from Rattle.frugal.contracts use main-guarantee
its_claim {𝓁} : main-guarantee {𝓁} ≡ λ _. apart_from_reports (record { always = NoIo; })
its_claim = refl
"#;
        let pin = parse_guarantee_antt("proofs/Guarantee.antt", src);
        assert!(pin.present);
        assert!(pin.checked_by_refl);
        assert!(pin.main_guarantee_sha256.is_some());
    }

    #[test]
    fn catches_tactic_in_custom_axiom() {
        let src = "axiom bad : (n : ℕ) → grind\n";
        let findings = scan_spec_antt("specs/Axioms.antt", src);
        assert!(findings.iter().any(|f| f.id == HazardKind::TacticInAxiom));
    }
}
