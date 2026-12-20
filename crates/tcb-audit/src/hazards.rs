//! Pure static contract, specification, and `BUILD.bazel` hazard scanners for `.rt` and `.antt` files.
//!
//! Directly implements defense-in-depth detectors for documented pitfalls in
//! `rattle/docs/THREAT_MODEL_DETAILS.md#contracts-that-mislead` and
//! `rattle/bazel/trusted.bzl`.

use crate::sha256::Sha256Digest;
use crate::types::{
    has_control_chars, BuildTargetEntry, CrateBuildInventory, GuaranteePin, HazardFinding,
    HazardKind, HazardSeverity, SourceIoPosture,
};

const ANTT_TACTICS: &[&str] = &[
    "grind", "grind_qf", "omega", "simp", "rw", "grw", "search", "first_of", "cc", "hlevel",
];

/// Returns true only when `file_path` is a genuine crate `specs/` file (not under `proofs/`,
/// not a `lemmas/` helper crate, and not `specs/Lemmas.antt` or `specs/Lemmas/**`).
fn is_crate_spec_file(file_path: &str) -> bool {
    let norm = file_path.replace('\\', "/");
    let comps: Vec<&str> = norm.split('/').collect();
    if comps.contains(&"proofs") || comps.contains(&"lemmas") {
        return false;
    }
    let Some(specs_idx) = comps.iter().rposition(|&c| c == "specs") else {
        return false;
    };
    let tail = &comps[specs_idx + 1..];
    if tail.is_empty() {
        return false;
    }
    // Exclude `specs/Lemmas.antt` and `specs/Lemmas/...`
    if tail[0] == "Lemmas" || tail[0] == "Lemmas.antt" {
        return false;
    }
    true
}

/// Scans an AnTT file under `specs/` for forbidden `Lemmas`/`Proofs` imports,
/// tactics/unfold-in inside `axiom` blocks, and confusable/control characters.
pub fn scan_spec_antt(file_path: &str, content: &str) -> Vec<HazardFinding> {
    let mut findings = Vec::new();
    let is_in_specs = is_crate_spec_file(file_path);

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

        // Check `specs/` importing `Proofs` (blocking) or `Lemmas` (blocking for `Lemmas.Auto`,
        // warning for shared `specs.Lemmas` modules per THREAT_MODEL_DETAILS.md#L46,L93).
        if is_in_specs
            && (trimmed.starts_with("from ")
                || trimmed.starts_with("use ")
                || trimmed.starts_with("pub from ")
                || trimmed.starts_with("pub use "))
        {
            let has_proofs = contains_module_segment(trimmed, "Proofs")
                || contains_module_segment(trimmed, "proofs");
            let has_lemmas = contains_module_segment(trimmed, "Lemmas")
                || contains_module_segment(trimmed, "lemmas");
            if has_proofs || has_lemmas {
                let is_tactic_lemma = trimmed.contains("Lemmas.Auto");
                let severity = if has_proofs || is_tactic_lemma {
                    HazardSeverity::Blocking
                } else {
                    HazardSeverity::Warning
                };
                findings.push(HazardFinding {
                    id: HazardKind::SpecImportsLemmas,
                    severity,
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

/// Scans `proofs/Invariants.antt` for:
/// 1. Real static / thread-local models (`StaticItem` / `ThreadLocalItem`, `THREAT_MODEL_DETAILS.md#L156`).
/// 2. `.new` inside loop invariants (`THREAT_MODEL_DETAILS.md#L133`).
pub fn scan_invariants_antt(file_path: &str, content: &str) -> Vec<HazardFinding> {
    let mut findings = Vec::new();
    let mut in_loop_invariant = false;
    for (idx, raw_line) in content.lines().enumerate() {
        let line = strip_antt_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        // Exact check for static/thread-local item models (avoids matching ordinary fns like `by_a_static-given`)
        let is_static_decl = line.contains(": StaticItem")
            || line.contains(": ThreadLocalItem")
            || line.starts_with("abbrev pub thread_local-")
            || line.starts_with("abbrev pub static-");
        if is_static_decl {
            findings.push(HazardFinding {
                id: HazardKind::StaticInvariantInProofs,
                severity: HazardSeverity::Warning,
                file: file_path.to_owned(),
                line: idx + 1,
                evidence: format!(
                    "proofs/Invariants.antt models a static/thread-local item (review required for library consumers): `{line}`"
                ),
                threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L156".to_owned(),
            });
        }

        // Check `.new` inside loop invariants (`loop-... = λ now. ...`)
        if line.starts_with("loop-") && line.contains('=') && !line.contains("-measure") {
            in_loop_invariant = true;
        }
        if in_loop_invariant {
            // Skip valid RustHornBelt prophecy implications (`rest.new ≡ ... → args.x.new ≡ ...`)
            if contains_dot_new(line) && !(line.contains('→') && line.contains(".old")) {
                findings.push(HazardFinding {
                    id: HazardKind::NewInPrecondition,
                    severity: HazardSeverity::Blocking,
                    file: file_path.to_owned(),
                    line: idx + 1,
                    evidence: format!(
                        "reference `.new` used in loop invariant (can make contract vacuous): `{line}`"
                    ),
                    threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L133".to_owned(),
                });
            }
            if line.ends_with(';') || line == "}" {
                in_loop_invariant = false;
            }
        }
    }
    findings
}

#[derive(Debug, Default)]
struct FnHeaderTracker {
    active: bool,
    is_main: bool,
    is_extern: bool,
    start_line: usize,
    name: String,
    signature_buf: String,
    has_requires_io: bool,
    has_ensures_io: bool,
    has_always_io: bool,
    has_starred_clause: bool,
}

impl FnHeaderTracker {
    fn flush(&mut self, file_path: &str, findings: &mut Vec<HazardFinding>) {
        if !self.active {
            return;
        }
        // THREAT_MODEL_DETAILS.md#L161: outside main, requires/ensures io without always io allows arbitrary IO
        if !self.is_main && (self.has_requires_io || self.has_ensures_io) && !self.has_always_io {
            findings.push(HazardFinding {
                id: HazardKind::IoWithoutAlways,
                severity: HazardSeverity::Warning,
                file: file_path.to_owned(),
                line: self.start_line,
                evidence: format!(
                    "function `{}` has `requires/ensures io` without `always io` (permits arbitrary IO)",
                    self.name
                ),
                threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L161".to_owned(),
            });
        }

        // THREAT_MODEL_DETAILS.md#L71: extern fn taking raw pointer without requires*/ensures* assumes untouched memory
        if self.is_extern
            && (self.signature_buf.contains("*const ") || self.signature_buf.contains("*mut "))
            && !self.has_starred_clause
        {
            findings.push(HazardFinding {
                id: HazardKind::RawPtrExternUnstarred,
                severity: HazardSeverity::Blocking,
                file: file_path.to_owned(),
                line: self.start_line,
                evidence: format!(
                    "extern function `{}` takes a raw pointer without `requires*`/`ensures*` (assumes pointer memory is untouched)",
                    self.name
                ),
                threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L71".to_owned(),
            });
        }
        *self = Self::default();
    }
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
    let mut clause_is_requires = false;
    let mut clause_brace_depth: i32 = 0;

    let mut in_extern_block = false;
    let mut extern_brace_depth: i32 = 0;
    let mut fn_hdr = FnHeaderTracker::default();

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

        // Track `extern "C" { ... }` blocks (but not `extern "C" fn` single-line definitions)
        if !in_extern_block
            && (trimmed.starts_with("extern \"")
                || trimmed.starts_with("unsafe extern \"")
                || trimmed.starts_with("extern {")
                || trimmed.starts_with("unsafe extern {"))
            && !trimmed.contains(" fn ")
            && trimmed.contains('{')
        {
            in_extern_block = true;
            extern_brace_depth = brace_delta(trimmed);
            continue;
        }

        if in_extern_block && !in_clause {
            extern_brace_depth += brace_delta(trimmed);
            if extern_brace_depth <= 0 {
                fn_hdr.flush(file_path, &mut findings);
                in_extern_block = false;
                continue;
            }
        }

        // Detect function header start
        if let Some(fn_name) = extract_fn_name(trimmed) {
            fn_hdr.flush(file_path, &mut findings);
            let is_main = fn_name == "main";
            let is_extern = in_extern_block
                || trimmed.starts_with("extern ")
                || trimmed.starts_with("pub extern ")
                || trimmed.starts_with("unsafe extern ")
                || trimmed.starts_with("pub unsafe extern ");

            fn_hdr = FnHeaderTracker {
                active: true,
                is_main,
                is_extern,
                start_line: line_no,
                name: fn_name,
                signature_buf: trimmed.to_owned(),
                ..Default::default()
            };

            if is_main {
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

            if trimmed.ends_with(';') || (trimmed.ends_with('{') && !trimmed.contains("requires") && !trimmed.contains("ensures")) {
                fn_hdr.flush(file_path, &mut findings);
            }
            continue;
        }

        if fn_hdr.active && !in_clause {
            if trimmed == "{" || trimmed.ends_with(';') {
                // Capture final clause line before flush if semicolon-terminated on clause line
                if trimmed.starts_with("requires")
                    || trimmed.starts_with("ensures")
                    || trimmed.starts_with("always ")
                    || trimmed.starts_with("spec ")
                {
                    record_fn_clause_flags(&mut fn_hdr, trimmed, &mut posture);
                } else if trimmed.ends_with(';') && !trimmed.starts_with("let ") {
                    fn_hdr.signature_buf.push(' ');
                    fn_hdr.signature_buf.push_str(trimmed);
                }
                fn_hdr.flush(file_path, &mut findings);
                continue;
            }
            if !trimmed.starts_with("requires")
                && !trimmed.starts_with("ensures")
                && !trimmed.starts_with("always ")
                && !trimmed.starts_with("spec ")
                && !trimmed.starts_with("where ")
            {
                fn_hdr.signature_buf.push(' ');
                fn_hdr.signature_buf.push_str(trimmed);
            }
        }

        let starts_clause = trimmed.starts_with("requires")
            || trimmed.starts_with("ensures")
            || trimmed.starts_with("always ")
            || trimmed.starts_with("spec ");
        if starts_clause {
            if fn_hdr.active {
                record_fn_clause_flags(&mut fn_hdr, trimmed, &mut posture);
            }
            in_clause = true;
            clause_is_requires = trimmed.starts_with("requires");
            clause_brace_depth = 0;
        }

        if in_clause {
            let clause_text = strip_antt_comment(trimmed);
            check_clause_pattern_traps(file_path, line_no, clause_text, &mut findings);
            if clause_is_requires
                && contains_dot_new(clause_text)
                && !(clause_text.contains(".post ") && clause_text.contains('→'))
            {
                findings.push(HazardFinding {
                    id: HazardKind::NewInPrecondition,
                    severity: HazardSeverity::Blocking,
                    file: file_path.to_owned(),
                    line: line_no,
                    evidence: format!(
                        "reference `.new` used in `requires` precondition (can make contract vacuous): `{clause_text}`"
                    ),
                    threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L133".to_owned(),
                });
            }
            if has_confusable_non_ascii_ident(clause_text) {
                findings.push(HazardFinding {
                    id: HazardKind::ConfusableIdent,
                    severity: HazardSeverity::Blocking,
                    file: file_path.to_owned(),
                    line: line_no,
                    evidence: format!(
                        "non-ASCII confusable identifier in contract clause: `{clause_text}`"
                    ),
                    threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L193".to_owned(),
                });
            }
            clause_brace_depth += brace_delta(clause_text);
            if clause_brace_depth <= 0 && clause_text.contains('}') {
                in_clause = false;
                clause_is_requires = false;
                if trimmed.ends_with(';') && fn_hdr.active {
                    fn_hdr.flush(file_path, &mut findings);
                }
            }
        }
    }
    fn_hdr.flush(file_path, &mut findings);

    (findings, posture)
}

fn record_fn_clause_flags(hdr: &mut FnHeaderTracker, line: &str, posture: &mut SourceIoPosture) {
    if line.starts_with("requires io") {
        hdr.has_requires_io = true;
        if hdr.is_main {
            posture.main_has_io_contract = true;
        }
    }
    if line.starts_with("ensures io") {
        hdr.has_ensures_io = true;
        if hdr.is_main {
            posture.main_has_io_contract = true;
        }
    }
    if line.starts_with("always io") {
        hdr.has_always_io = true;
        if hdr.is_main {
            posture.main_has_io_contract = true;
        }
    }
    if line.starts_with("requires*") || line.starts_with("ensures*") {
        hdr.has_starred_clause = true;
    }
    if hdr.is_main && line.contains("runs_out_of_heap") && line.contains("limited_to") {
        posture.main_excludes_heap_oom = true;
    }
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

/// Static parser over `BUILD.bazel` Rattle rule calls (`rattle_binary`, `rattle_library`,
/// `rattle_join`, `rattle_exports`, `rattle_test`, `provable_binary`, `provable_library`).
pub fn scan_build_bazel(content: &str) -> CrateBuildInventory {
    const RULES: &[&str] = &[
        "rattle_binary",
        "rattle_library",
        "rattle_join",
        "rattle_exports",
        "rattle_test",
        "provable_binary",
        "provable_library",
    ];

    let mut inv = CrateBuildInventory::default();
    let stripped: String = content
        .lines()
        .map(|l| match l.find('#') {
            Some(i) => &l[..i],
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n");

    let bytes = stripped.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        let mut matched_rule: Option<&str> = None;
        for &rule in RULES {
            if bytes[pos..].starts_with(rule.as_bytes()) {
                let prev_ok = pos == 0
                    || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
                let after = pos + rule.len();
                let next_ok = bytes[after..]
                    .iter()
                    .copied()
                    .find(|b| !b.is_ascii_whitespace())
                    == Some(b'(');
                if prev_ok && next_ok {
                    matched_rule = Some(rule);
                    break;
                }
            }
        }
        let Some(rule) = matched_rule else {
            pos += 1;
            continue;
        };

        let open_paren = match bytes[pos + rule.len()..].iter().position(|&b| b == b'(') {
            Some(rel) => pos + rule.len() + rel,
            None => break,
        };
        let Some(close_paren) = find_matching_paren(&stripped, open_paren) else {
            break;
        };
        let body = &stripped[open_paren + 1..close_paren];
        let name = extract_starlark_str_arg(body, "name").unwrap_or_else(|| "<unnamed>".to_owned());
        let proved_false = body.contains("proved = False") || body.contains("proved=False");
        let used_rattle_join = rule == "rattle_join";
        let has_foreign_deps = body.contains("cc_deps") || body.contains("rust_deps");
        let unproved_modules = extract_starlark_str_list(body, "unproved");
        let axioms = extract_starlark_str_list(body, "axioms");
        let processor = extract_starlark_str_arg(body, "processor");

        inv.rattle_targets.push(BuildTargetEntry {
            rule: rule.to_owned(),
            name,
            proved_false,
            used_rattle_join,
            has_foreign_deps,
            unproved_modules,
            axioms,
            processor,
        });

        pos = close_paren + 1;
    }

    inv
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

fn contains_dot_new(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut in_str = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_str = !in_str;
            i += 1;
            continue;
        }
        if !in_str && bytes[i..].starts_with(b".new") {
            let after = i + 4;
            let end_ok = after >= bytes.len()
                || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
            let prev_ok = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b')');
            if end_ok && prev_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn extract_fn_name(trimmed: &str) -> Option<String> {
    // Match `[pub[(...)]] [const] [async] [unsafe] [extern "..."] fn <name>`
    let fn_pos = if trimmed.starts_with("fn ") {
        Some(0)
    } else {
        trimmed.find(" fn ").map(|p| p + 1)
    }?;
    // Ignore `fn(` function pointer type annotations
    let rest = trimmed[fn_pos + 3..].trim_start();
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        None
    } else {
        let after = rest[name.len()..].trim_start();
        if after.starts_with('(') || after.starts_with('<') {
            Some(name)
        } else {
            None
        }
    }
}

fn brace_delta(s: &str) -> i32 {
    let mut d = 0i32;
    let mut in_str = false;
    for ch in s.chars() {
        if ch == '"' {
            in_str = !in_str;
            continue;
        }
        if !in_str {
            if ch == '{' {
                d += 1;
            } else if ch == '}' {
                d -= 1;
            }
        }
    }
    d
}

fn find_matching_paren(s: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut in_str = false;
    let mut quote = b'"';
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate().skip(open) {
        if in_str {
            if b == b'\\' {
                continue;
            }
            if b == quote {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => {
                in_str = true;
                quote = b;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_starlark_str_arg(body: &str, key: &str) -> Option<String> {
    let idx = find_kwarg(body, key)?;
    let rest = body[idx..].trim_start();
    let quote = rest.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let after = &rest[1..];
    let end = after.find(quote as char)?;
    Some(after[..end].to_owned())
}

fn extract_starlark_str_list(body: &str, key: &str) -> Vec<String> {
    let Some(idx) = find_kwarg(body, key) else {
        return Vec::new();
    };
    let rest = body[idx..].trim_start();
    if !rest.starts_with('[') {
        return Vec::new();
    }
    let Some(close) = rest.find(']') else {
        return Vec::new();
    };
    let inner = &rest[1..close];
    let mut out = Vec::new();
    let mut cur = inner;
    while let Some(q) = cur.find('"') {
        let after = &cur[q + 1..];
        let Some(end) = after.find('"') else {
            break;
        };
        out.push(after[..end].to_owned());
        cur = &after[end + 1..];
    }
    out
}

fn find_kwarg(body: &str, key: &str) -> Option<usize> {
    let bytes = body.as_bytes();
    let mut pos = 0;
    while let Some(rel) = body[pos..].find(key) {
        let start = pos + rel;
        let prev_ok =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let after = start + key.len();
        if prev_ok {
            let trimmed = body[after..].trim_start();
            if let Some(after_eq) = trimmed.strip_prefix('=') {
                if !after_eq.starts_with('=') {
                    let eq_offset = body.len() - after_eq.len();
                    return Some(eq_offset);
                }
            }
        }
        pos = start + 1;
    }
    None
}

fn check_clause_pattern_traps(
    file_path: &str,
    line_no: usize,
    clause: &str,
    findings: &mut Vec<HazardFinding>,
) {
    let tokens: Vec<&str> = clause
        .split(|c: char| {
            c.is_whitespace() || matches!(c, '(' | ')' | '{' | '}' | '[' | ']' | '|' | ',')
        })
        .filter(|t| !t.is_empty())
        .collect();

    for pair in tokens.windows(2) {
        let (ctor, arg) = (pair[0], pair[1]);
        if matches!(ctor, "Some" | "Ok" | "Err") {
            let is_all_caps_const = arg.len() >= 2
                && arg
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                && arg.chars().any(|c| c.is_ascii_uppercase());
            let is_suffixed_num = arg
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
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
                && arg[1..]
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false);
            let is_char_lit = arg.starts_with('\'') && arg.ends_with('\'') && arg.len() >= 3;
            let is_qualified_variant = arg.contains("::");

            if is_all_caps_const
                || is_suffixed_num
                || is_signed_lit
                || is_char_lit
                || is_qualified_variant
            {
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

    if let Some(after_let) = clause
        .strip_prefix("let ")
        .or_else(|| clause.split(" let ").nth(1))
    {
        if let Some((lhs, _)) = after_let.split_once('=') {
            if lhs.contains("::") {
                findings.push(HazardFinding {
                    id: HazardKind::PatternBindingConst,
                    severity: HazardSeverity::Blocking,
                    file: file_path.to_owned(),
                    line: line_no,
                    evidence: format!(
                        "`let {} =` binds a variable instead of testing enum variant",
                        lhs.trim()
                    ),
                    threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L117".to_owned(),
                });
            }
        }
    }
}

fn strip_antt_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b'-' && bytes[i + 1] == b'-' && (i == 0 || bytes[i - 1] == b' ') {
            return &line[..i];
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

fn has_confusable_non_ascii_ident(text: &str) -> bool {
    for ch in text.chars() {
        let cp = ch as u32;
        if (0x0400..=0x04FF).contains(&cp) || (0x0500..=0x052F).contains(&cp) {
            return true;
        }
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
    fn catches_spec_importing_lemmas_and_proofs_with_precise_paths() {
        let f1 = scan_spec_antt("specs/Lib.antt", "from Rattle.foo.specs.Lemmas.Auto use auto\n");
        assert_eq!(f1.len(), 1);
        assert_eq!(f1[0].severity, HazardSeverity::Blocking);

        // Shared non-tactic specs.Lemmas is advisory Warning, not Blocking
        let f2 = scan_spec_antt("cp/specs/Lib.antt", "pub from Rattle.std.specs.Lemmas.Fs use IsSame\n");
        assert_eq!(f2.len(), 1);
        assert_eq!(f2[0].severity, HazardSeverity::Warning);

        // Path under proofs/ or lemmas/ or specs/Lemmas.antt must NOT false-positive
        assert!(scan_spec_antt("levels/specs/proofs/Lib.antt", "from RattleStatements.Proofs.Effects use x\n").is_empty());
        assert!(scan_spec_antt("ray_tracer/lemmas/specs/Floats.antt", "from RattleFloats.Proofs.Real use x\n").is_empty());
        assert!(scan_spec_antt("backend/build/beside/specs/Lemmas.antt", "from Rattle.x.specs.Lemmas.Y use z\n").is_empty());
    }

    #[test]
    fn static_invariant_detector_avoids_fn_name_false_positive() {
        let benign = "abbrev pub by_a_static {𝓁} : by_a_static-given {𝓁}\n";
        assert!(scan_invariants_antt("proofs/Invariants.antt", benign).is_empty());

        let real = "abbrev pub thread_local-REGISTERED : ThreadLocalItem\n";
        let f = scan_invariants_antt("os/proofs/Invariants.antt", real);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, HazardKind::StaticInvariantInProofs);
    }

    #[test]
    fn catches_new_in_precondition_and_loop_invariant() {
        let rt = "fn f(x: &mut u32)\n    requires { (x).new ≡ 0 }\n{}\n";
        let (f, _) = scan_rattle_rt("src/lib.rt", rt);
        assert!(f.iter().any(|h| h.id == HazardKind::NewInPrecondition));

        let inv = "loop-i = λ now. now.v.new ≡ 0;\n";
        let fi = scan_invariants_antt("proofs/Invariants.antt", inv);
        assert!(fi.iter().any(|h| h.id == HazardKind::NewInPrecondition));
    }

    #[test]
    fn catches_io_without_always_and_raw_ptr_extern() {
        let rt = r#"
extern "C" {
    fn bad_memset(dst: *mut u8, len: usize)
        requires { len < 16 };
}

fn sneaky() -> u8
    ensures io { result ≡ 0 }
{ 0 }
"#;
        let (f, _) = scan_rattle_rt("src/lib.rt", rt);
        assert!(f.iter().any(|h| h.id == HazardKind::RawPtrExternUnstarred));
        assert!(f.iter().any(|h| h.id == HazardKind::IoWithoutAlways));
    }

    #[test]
    fn scans_build_bazel_targets_statically() {
        let build = r#"
rattle_library(
    name = "foo",
    proved = False,
    unproved = ["unsafe_mod"],
    cc_deps = [":c_lib"],
    axioms = ["Prim.Axiom.lem", "foo::ffi::*"],
    processor = "x86-64-v4+vbmi2+vnni+vpopcntdq",
)
rattle_join(name = "joined", crate = ":foo", image = ":img")
"#;
        let inv = scan_build_bazel(build);
        assert_eq!(inv.rattle_targets.len(), 2);
        assert!(inv.rattle_targets[0].proved_false);
        assert!(inv.rattle_targets[0].has_foreign_deps);
        assert_eq!(inv.rattle_targets[0].unproved_modules, vec!["unsafe_mod"]);
        assert_eq!(inv.rattle_targets[0].axioms.len(), 2);
        assert!(inv.rattle_targets[1].used_rattle_join);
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
