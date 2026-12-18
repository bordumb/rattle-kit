//! Deterministic JSON (`rattle-tcb-report/v1`), 6-section Markdown renderer,
//! and baseline-vs-current report diff engine.

use crate::json::{parse_json, JsonValue};
use crate::types::*;
use std::collections::{BTreeMap, BTreeSet};

pub fn report_to_json_value(r: &FactoredTrustReport) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert(
        "schema_version".to_owned(),
        JsonValue::String(r.schema_version.clone()),
    );

    // metadata
    let mut meta = BTreeMap::new();
    meta.insert(
        "tool_version".to_owned(),
        JsonValue::String(r.metadata.tool_version.clone()),
    );
    meta.insert(
        "mode".to_owned(),
        JsonValue::String(r.metadata.mode.as_str().to_owned()),
    );
    if let Some(ts) = &r.metadata.generated_at {
        meta.insert("generated_at".to_owned(), JsonValue::String(ts.clone()));
    }
    meta.insert(
        "workspace_commit".to_owned(),
        JsonValue::String(r.metadata.workspace_commit.clone()),
    );
    meta.insert(
        "workspace_dirty".to_owned(),
        JsonValue::Bool(r.metadata.workspace_dirty),
    );
    meta.insert(
        "target".to_owned(),
        JsonValue::String(r.metadata.target.clone()),
    );
    meta.insert(
        "rattle_binary_sha256".to_owned(),
        opt_str_json(r.metadata.rattle_binary_sha256.as_ref().map(|d| d.to_hex())),
    );
    meta.insert(
        "rattle_bootstrap_status".to_owned(),
        JsonValue::String(r.metadata.rattle_bootstrap_status.clone()),
    );
    meta.insert(
        "antt_version".to_owned(),
        opt_str_json(r.metadata.antt_version.clone()),
    );
    meta.insert(
        "antt_kernel_build".to_owned(),
        opt_str_json(r.metadata.antt_kernel_build.clone()),
    );
    root.insert("metadata".to_owned(), JsonValue::Object(meta));

    // facets
    let mut facets = BTreeMap::new();

    // proof_acceptance
    let mut pa = BTreeMap::new();
    pa.insert(
        "status".to_owned(),
        JsonValue::String(r.proof_acceptance.status.as_str().to_owned()),
    );
    pa.insert(
        "bazel_proved_attr".to_owned(),
        opt_bool_json(r.proof_acceptance.bazel_proved_attr),
    );
    pa.insert(
        "unproved_modules".to_owned(),
        str_vec_json(&r.proof_acceptance.unproved_modules),
    );
    pa.insert(
        "used_rattle_join".to_owned(),
        JsonValue::Bool(r.proof_acceptance.used_rattle_join),
    );
    pa.insert(
        "used_checked_take".to_owned(),
        JsonValue::Bool(r.proof_acceptance.used_checked_take),
    );
    pa.insert(
        "antt_verdict".to_owned(),
        opt_str_json(r.proof_acceptance.antt_verdict.clone()),
    );
    pa.insert(
        "antt_trust_clean".to_owned(),
        opt_bool_json(r.proof_acceptance.antt_trust_clean),
    );
    pa.insert(
        "kernel_items_on_trust".to_owned(),
        JsonValue::Int(r.proof_acceptance.kernel_items_on_trust as i64),
    );
    pa.insert(
        "modules_loaded_from_cache".to_owned(),
        str_vec_json(&r.proof_acceptance.modules_loaded_from_cache),
    );
    pa.insert(
        "modules_in_part".to_owned(),
        str_vec_json(&r.proof_acceptance.modules_in_part),
    );
    let mut gpin = BTreeMap::new();
    gpin.insert(
        "present".to_owned(),
        JsonValue::Bool(r.proof_acceptance.guarantee_pin.present),
    );
    gpin.insert(
        "file".to_owned(),
        opt_str_json(r.proof_acceptance.guarantee_pin.file.clone()),
    );
    gpin.insert(
        "checked_by_refl".to_owned(),
        JsonValue::Bool(r.proof_acceptance.guarantee_pin.checked_by_refl),
    );
    gpin.insert(
        "main_guarantee_sha256".to_owned(),
        opt_str_json(
            r.proof_acceptance
                .guarantee_pin
                .main_guarantee_sha256
                .as_ref()
                .map(|d| d.to_hex()),
        ),
    );
    pa.insert("guarantee_pin".to_owned(), JsonValue::Object(gpin));
    facets.insert("proof_acceptance".to_owned(), JsonValue::Object(pa));

    // checker_independence
    let mut ci = BTreeMap::new();
    ci.insert(
        "status".to_owned(),
        JsonValue::String(r.checker_independence.status.as_str().to_owned()),
    );
    ci.insert(
        "antt_core_exit_code".to_owned(),
        r.checker_independence
            .antt_core_exit_code
            .map(|c| JsonValue::Int(c as i64))
            .unwrap_or(JsonValue::Null),
    );
    ci.insert(
        "kernels_executed".to_owned(),
        str_vec_json(&r.checker_independence.kernels_executed),
    );
    ci.insert(
        "shown_theorem".to_owned(),
        opt_str_json(r.checker_independence.shown_theorem.clone()),
    );
    ci.insert(
        "content_hashes_sha256".to_owned(),
        opt_str_json(
            r.checker_independence
                .content_hashes_sha256
                .as_ref()
                .map(|d| d.to_hex()),
        ),
    );
    ci.insert(
        "elaborator_unverified_assumption".to_owned(),
        JsonValue::Bool(r.checker_independence.elaborator_unverified_assumption),
    );
    ci.insert(
        "known_open_soundness_rows_in_scope".to_owned(),
        str_vec_json(&r.checker_independence.known_open_soundness_rows_in_scope),
    );
    facets.insert("checker_independence".to_owned(), JsonValue::Object(ci));

    // binary_refinement
    let mut br = BTreeMap::new();
    br.insert(
        "status".to_owned(),
        JsonValue::String(r.binary_refinement.status.as_str().to_owned()),
    );
    br.insert(
        "executable_path".to_owned(),
        opt_str_json(r.binary_refinement.executable_path.clone()),
    );
    br.insert(
        "executable_sha256".to_owned(),
        opt_str_json(
            r.binary_refinement
                .executable_sha256
                .as_ref()
                .map(|d| d.to_hex()),
        ),
    );
    br.insert(
        "optimization_profile".to_owned(),
        JsonValue::String(r.binary_refinement.optimization_profile.as_str().to_owned()),
    );
    br.insert(
        "max_type_depth".to_owned(),
        JsonValue::String(r.binary_refinement.max_type_depth.clone()),
    );
    br.insert(
        "processor_target".to_owned(),
        JsonValue::String(r.binary_refinement.processor_target.as_str().to_owned()),
    );
    br.insert(
        "elf_audit".to_owned(),
        match &r.binary_refinement.elf_audit {
            None => JsonValue::Null,
            Some(ea) => {
                let mut m = BTreeMap::new();
                m.insert(
                    "is_static_self_contained".to_owned(),
                    JsonValue::Bool(ea.is_static_self_contained),
                );
                m.insert("pt_interp".to_owned(), opt_str_json(ea.pt_interp.clone()));
                m.insert("dt_needed".to_owned(), str_vec_json(&ea.dt_needed));
                m.insert("has_relro".to_owned(), JsonValue::Bool(ea.has_relro));
                m.insert("has_nx_stack".to_owned(), JsonValue::Bool(ea.has_nx_stack));
                m.insert(
                    "foreign_shims_linked".to_owned(),
                    str_vec_json(&ea.foreign_shims_linked),
                );
                m.insert(
                    "musl_or_libc_linked".to_owned(),
                    JsonValue::Bool(ea.musl_or_libc_linked),
                );
                JsonValue::Object(m)
            }
        },
    );
    let mut caveat = BTreeMap::new();
    caveat.insert(
        "stack_overflow_allowed_by_theorem".to_owned(),
        JsonValue::Bool(r.binary_refinement.stack_overflow_allowed_by_theorem),
    );
    caveat.insert(
        "heap_oom_excluded_by_main_limit".to_owned(),
        JsonValue::Bool(r.binary_refinement.heap_oom_excluded_by_main_limit),
    );
    caveat.insert(
        "type_depth_abort_possible".to_owned(),
        JsonValue::Bool(r.binary_refinement.type_depth_abort_possible),
    );
    br.insert(
        "stack_and_heap_abort_caveat".to_owned(),
        JsonValue::Object(caveat),
    );
    facets.insert("binary_refinement".to_owned(), JsonValue::Object(br));

    // axiom_and_ffi_surface
    let mut ax = BTreeMap::new();
    ax.insert(
        "status".to_owned(),
        JsonValue::String(r.axiom_and_ffi_surface.status.as_str().to_owned()),
    );
    ax.insert(
        "logic_axioms".to_owned(),
        JsonValue::Array(
            r.axiom_and_ffi_surface
                .logic_axioms
                .iter()
                .map(|a| {
                    let mut m = BTreeMap::new();
                    m.insert("name".to_owned(), JsonValue::String(a.name.clone()));
                    m.insert("source".to_owned(), JsonValue::String(a.source.clone()));
                    m.insert(
                        "statement_sha256".to_owned(),
                        JsonValue::String(a.statement_sha256.to_hex()),
                    );
                    m.insert("reviewed".to_owned(), JsonValue::Bool(a.reviewed));
                    m.insert(
                        "custom_axiom_hazards".to_owned(),
                        str_vec_json(&a.custom_axiom_hazards),
                    );
                    JsonValue::Object(m)
                })
                .collect(),
        ),
    );
    ax.insert(
        "foreign_axioms".to_owned(),
        JsonValue::Array(
            r.axiom_and_ffi_surface
                .foreign_axioms
                .iter()
                .map(|a| {
                    let mut m = BTreeMap::new();
                    m.insert("symbol".to_owned(), JsonValue::String(a.symbol.clone()));
                    m.insert("crate".to_owned(), JsonValue::String(a.crate_name.clone()));
                    m.insert(
                        "verdict_block_sha256".to_owned(),
                        JsonValue::String(a.verdict_block_sha256.to_hex()),
                    );
                    m.insert(
                        "raw_pointer_without_starred_clause".to_owned(),
                        JsonValue::Bool(a.raw_pointer_without_starred_clause),
                    );
                    m.insert("reviewed".to_owned(), JsonValue::Bool(a.reviewed));
                    JsonValue::Object(m)
                })
                .collect(),
        ),
    );
    ax.insert(
        "native_extensions".to_owned(),
        str_vec_json(&r.axiom_and_ffi_surface.native_extensions),
    );
    ax.insert(
        "custom_rattle_logic_libraries".to_owned(),
        str_vec_json(&r.axiom_and_ffi_surface.custom_rattle_logic_libraries),
    );
    facets.insert("axiom_and_ffi_surface".to_owned(), JsonValue::Object(ax));

    // static_and_contract_hazards
    let mut hz = BTreeMap::new();
    hz.insert(
        "status".to_owned(),
        JsonValue::String(r.static_and_contract_hazards.status.as_str().to_owned()),
    );
    hz.insert(
        "findings".to_owned(),
        JsonValue::Array(
            r.static_and_contract_hazards
                .findings
                .iter()
                .map(|f| {
                    let mut m = BTreeMap::new();
                    m.insert("id".to_owned(), JsonValue::String(f.id.as_str().to_owned()));
                    m.insert(
                        "severity".to_owned(),
                        JsonValue::String(f.severity.as_str().to_owned()),
                    );
                    m.insert("file".to_owned(), JsonValue::String(f.file.clone()));
                    m.insert("line".to_owned(), JsonValue::Int(f.line as i64));
                    m.insert("evidence".to_owned(), JsonValue::String(f.evidence.clone()));
                    m.insert(
                        "threat_model_ref".to_owned(),
                        JsonValue::String(f.threat_model_ref.clone()),
                    );
                    JsonValue::Object(m)
                })
                .collect(),
        ),
    );
    facets.insert(
        "static_and_contract_hazards".to_owned(),
        JsonValue::Object(hz),
    );

    // environment_assumptions
    let mut env = BTreeMap::new();
    env.insert(
        "status".to_owned(),
        JsonValue::String(r.environment_assumptions.status.to_owned()),
    );
    env.insert(
        "isa_assumption".to_owned(),
        JsonValue::String(r.environment_assumptions.isa_assumption.clone()),
    );
    env.insert(
        "kernel_assumption".to_owned(),
        JsonValue::String(r.environment_assumptions.kernel_assumption.clone()),
    );
    env.insert(
        "unchecked_runtime_preconditions".to_owned(),
        str_vec_json(&r.environment_assumptions.unchecked_runtime_preconditions),
    );
    let mut io = BTreeMap::new();
    io.insert(
        "main_total".to_owned(),
        JsonValue::Bool(r.environment_assumptions.io_and_termination_posture.main_total),
    );
    io.insert(
        "main_never_panics".to_owned(),
        JsonValue::Bool(
            r.environment_assumptions
                .io_and_termination_posture
                .main_never_panics,
        ),
    );
    io.insert(
        "main_has_io_contract".to_owned(),
        JsonValue::Bool(
            r.environment_assumptions
                .io_and_termination_posture
                .main_has_io_contract,
        ),
    );
    io.insert(
        "allows_file_present".to_owned(),
        JsonValue::Bool(
            r.environment_assumptions
                .io_and_termination_posture
                .allows_file_present,
        ),
    );
    env.insert(
        "io_and_termination_posture".to_owned(),
        JsonValue::Object(io),
    );
    facets.insert(
        "environment_assumptions".to_owned(),
        JsonValue::Object(env),
    );

    root.insert("facets".to_owned(), JsonValue::Object(facets));

    // policy_evaluation
    let mut pe = BTreeMap::new();
    pe.insert(
        "policy_file_sha256".to_owned(),
        JsonValue::String(r.policy_evaluation.policy_file_sha256.to_hex()),
    );
    pe.insert("passed".to_owned(), JsonValue::Bool(r.policy_evaluation.passed));
    pe.insert(
        "exit_code".to_owned(),
        JsonValue::Int(r.policy_evaluation.exit_code.code() as i64),
    );
    pe.insert(
        "failed_gates".to_owned(),
        JsonValue::Array(
            r.policy_evaluation
                .failed_gates
                .iter()
                .map(|g| {
                    let mut m = BTreeMap::new();
                    m.insert("gate".to_owned(), JsonValue::String(g.gate.clone()));
                    m.insert(
                        "exit_code".to_owned(),
                        JsonValue::Int(g.exit_code.code() as i64),
                    );
                    m.insert("reason".to_owned(), JsonValue::String(g.reason.clone()));
                    JsonValue::Object(m)
                })
                .collect(),
        ),
    );
    root.insert("policy_evaluation".to_owned(), JsonValue::Object(pe));

    root.insert(
        "not_proved_or_out_of_scope".to_owned(),
        str_vec_json(&r.not_proved_or_out_of_scope),
    );

    JsonValue::Object(root)
}

pub fn render_json(r: &FactoredTrustReport) -> String {
    report_to_json_value(r).to_pretty_string()
}

/// Renders the deterministic 6-section Markdown summary per Spec 1 §3.
pub fn render_markdown(r: &FactoredTrustReport) -> String {
    let mut out = String::new();
    let gate_banner = if r.policy_evaluation.passed {
        "PASS (exit 0)"
    } else {
        "FAIL"
    };
    out.push_str(&format!(
        "# Rattle Factored Trust Report — `{}`\n\n",
        r.metadata.target
    ));
    out.push_str(&format!(
        "- **Schema**: `{}` | **Mode**: `{}` | **Policy Verdict**: **{}** (exit `{}`)\n",
        r.schema_version,
        r.metadata.mode.as_str(),
        gate_banner,
        r.policy_evaluation.exit_code.code()
    ));
    out.push_str(&format!(
        "- **Commit**: `{}` (dirty: `{}`) | **Compiler Bootstrap**: `{}`\n\n",
        r.metadata.workspace_commit, r.metadata.workspace_dirty, r.metadata.rattle_bootstrap_status
    ));

    // 1. Verdict Banner Table
    out.push_str("## 1. Verdict Banner Table\n\n");
    out.push_str("| Facet | Status | Details |\n|---|---|---|\n");
    out.push_str(&format!(
        "| `proof_acceptance` | `{}` | proved={:?}, trust.clean={:?}, on_trust={}, checked_take={} |\n",
        r.proof_acceptance.status.as_str(),
        r.proof_acceptance.bazel_proved_attr,
        r.proof_acceptance.antt_trust_clean,
        r.proof_acceptance.kernel_items_on_trust,
        r.proof_acceptance.used_checked_take
    ));
    out.push_str(&format!(
        "| `checker_independence` | `{}` | kernels={:?}, antt-core exit={:?} |\n",
        r.checker_independence.status.as_str(),
        r.checker_independence.kernels_executed,
        r.checker_independence.antt_core_exit_code
    ));
    out.push_str(&format!(
        "| `binary_refinement` | `{}` | profile={}, processor={}, heap_oom_excluded={} |\n",
        r.binary_refinement.status.as_str(),
        r.binary_refinement.optimization_profile.as_str(),
        r.binary_refinement.processor_target.as_str(),
        r.binary_refinement.heap_oom_excluded_by_main_limit
    ));
    out.push_str(&format!(
        "| `axiom_and_ffi_surface` | `{}` | logic={}, foreign={} |\n",
        r.axiom_and_ffi_surface.status.as_str(),
        r.axiom_and_ffi_surface.logic_axioms.len(),
        r.axiom_and_ffi_surface.foreign_axioms.len()
    ));
    out.push_str(&format!(
        "| `static_and_contract_hazards` | `{}` | findings={} |\n",
        r.static_and_contract_hazards.status.as_str(),
        r.static_and_contract_hazards.findings.len()
    ));
    out.push_str(&format!(
        "| `environment_assumptions` | `{}` | {} preconditions unchecked at runtime |\n\n",
        r.environment_assumptions.status,
        r.environment_assumptions.unchecked_runtime_preconditions.len()
    ));

    if !r.policy_evaluation.failed_gates.is_empty() {
        out.push_str("### Failed Policy Gates\n\n");
        for g in &r.policy_evaluation.failed_gates {
            out.push_str(&format!(
                "- `[exit {}]` **{}**: {}\n",
                g.exit_code.code(),
                g.gate,
                g.reason
            ));
        }
        out.push('\n');
    }

    // 2. Axiom & FFI Inventory
    out.push_str("## 2. Axiom & FFI Inventory\n\n");
    if r.axiom_and_ffi_surface.logic_axioms.is_empty()
        && r.axiom_and_ffi_surface.foreign_axioms.is_empty()
    {
        out.push_str("None (`ZERO_AXIOMS`).\n\n");
    } else {
        out.push_str("| Kind | Name / Symbol | Source / Crate | SHA-256 | Reviewed |\n|---|---|---|---|---|\n");
        for la in &r.axiom_and_ffi_surface.logic_axioms {
            out.push_str(&format!(
                "| logic | `{}` | `{}` | `{}` | `{}` |\n",
                la.name, la.source, la.statement_sha256, la.reviewed
            ));
        }
        for fa in &r.axiom_and_ffi_surface.foreign_axioms {
            out.push_str(&format!(
                "| foreign | `{}` | `{}` | `{}` | `{}` |\n",
                fa.symbol, fa.crate_name, fa.verdict_block_sha256, fa.reviewed
            ));
        }
        out.push('\n');
    }

    // 3. ELF & Linkage Audit
    out.push_str("## 3. ELF & Linkage Audit\n\n");
    out.push_str(&format!(
        "- **Executable Path**: `{}`\n- **Executable SHA-256**: `{}`\n",
        r.binary_refinement
            .executable_path
            .as_deref()
            .unwrap_or("<none>"),
        r.binary_refinement
            .executable_sha256
            .as_ref()
            .map(|d| d.to_hex())
            .unwrap_or_else(|| "<none>".to_owned())
    ));
    if let Some(ea) = &r.binary_refinement.elf_audit {
        out.push_str(&format!(
            "- **Static Self-Contained**: `{}` | **PT_INTERP**: `{}` | **DT_NEEDED**: `{:?}`\n",
            ea.is_static_self_contained,
            ea.pt_interp.as_deref().unwrap_or("<none>"),
            ea.dt_needed
        ));
        out.push_str(&format!(
            "- **RELRO**: `{}` | **NX Stack**: `{}` | **libc/musl**: `{}` | **Foreign Shims**: `{:?}`\n\n",
            ea.has_relro, ea.has_nx_stack, ea.musl_or_libc_linked, ea.foreign_shims_linked
        ));
    } else {
        out.push_str("- **ELF Audit**: not provided.\n\n");
    }

    // 4. Blocking & Warning Hazards
    out.push_str("## 4. Blocking & Warning Hazards\n\n");
    if r.static_and_contract_hazards.findings.is_empty() {
        out.push_str("No static or contract hazards detected.\n\n");
    } else {
        for f in &r.static_and_contract_hazards.findings {
            out.push_str(&format!(
                "- **[{} / {}]** `{}:{}` — {} (*{}*)\n",
                f.severity.as_str(),
                f.id.as_str(),
                f.file,
                f.line,
                f.evidence,
                f.threat_model_ref
            ));
        }
        out.push('\n');
    }

    // 5. Open Environment Assumptions
    out.push_str("## 5. Open Environment Assumptions\n\n");
    out.push_str(&format!("- **ISA**: {}\n", r.environment_assumptions.isa_assumption));
    out.push_str(&format!(
        "- **Kernel**: {}\n",
        r.environment_assumptions.kernel_assumption
    ));
    for pre in &r.environment_assumptions.unchecked_runtime_preconditions {
        out.push_str(&format!("- {pre}\n"));
    }
    out.push('\n');

    // 6. Not Proved / Out of Scope
    out.push_str("## 6. Not Proved / Out of Scope\n\n");
    for item in &r.not_proved_or_out_of_scope {
        out.push_str(&format!("- {item}\n"));
    }

    out
}

/// Result of diffing two `rattle-tcb-report/v1` JSON documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportDiff {
    pub facet_changes: Vec<(String, String, String)>,
    pub added_logic_axioms: Vec<String>,
    pub removed_logic_axioms: Vec<String>,
    pub added_foreign_axioms: Vec<String>,
    pub removed_foreign_axioms: Vec<String>,
    pub added_dt_needed: Vec<String>,
    pub added_hazards: Vec<String>,
    pub has_regressions: bool,
}

impl ReportDiff {
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# Rattle TCB Report Diff\n\n");
        if self.facet_changes.is_empty()
            && self.added_logic_axioms.is_empty()
            && self.removed_logic_axioms.is_empty()
            && self.added_foreign_axioms.is_empty()
            && self.removed_foreign_axioms.is_empty()
            && self.added_dt_needed.is_empty()
            && self.added_hazards.is_empty()
        {
            out.push_str("No trust posture changes detected.\n");
            return out;
        }
        if !self.facet_changes.is_empty() {
            out.push_str("## Facet Status Changes\n\n| Facet | Baseline | Current |\n|---|---|---|\n");
            for (f, old, new) in &self.facet_changes {
                out.push_str(&format!("| `{f}` | `{old}` | `{new}` |\n"));
            }
            out.push('\n');
        }
        if !self.added_logic_axioms.is_empty() {
            out.push_str("## Newly Added Logic Axioms\n\n");
            for a in &self.added_logic_axioms {
                out.push_str(&format!("- `{a}`\n"));
            }
            out.push('\n');
        }
        if !self.added_foreign_axioms.is_empty() {
            out.push_str("## Newly Added Foreign Axioms\n\n");
            for a in &self.added_foreign_axioms {
                out.push_str(&format!("- `{a}`\n"));
            }
            out.push('\n');
        }
        if !self.added_dt_needed.is_empty() {
            out.push_str("## Newly Added ELF DT_NEEDED Dependencies\n\n");
            for lib in &self.added_dt_needed {
                out.push_str(&format!("- `{lib}`\n"));
            }
            out.push('\n');
        }
        if !self.added_hazards.is_empty() {
            out.push_str("## Newly Added Static/Contract Hazards\n\n");
            for h in &self.added_hazards {
                out.push_str(&format!("- {h}\n"));
            }
            out.push('\n');
        }
        out
    }
}

pub fn diff_report_json(baseline_str: &str, current_str: &str) -> Result<ReportDiff, AuditError> {
    let base = parse_json(baseline_str).map_err(|e| AuditError::Input(format!("baseline: {e}")))?;
    let curr = parse_json(current_str).map_err(|e| AuditError::Input(format!("current: {e}")))?;

    for (label, doc) in [("baseline", &base), ("current", &curr)] {
        let ver = doc.get("schema_version").and_then(JsonValue::as_str);
        if ver != Some(SCHEMA_VERSION) {
            return Err(AuditError::Input(format!(
                "{label} schema_version mismatch: expected '{SCHEMA_VERSION}', got {ver:?}"
            )));
        }
    }

    let mut facet_changes = Vec::new();
    for facet in [
        "proof_acceptance",
        "checker_independence",
        "binary_refinement",
        "axiom_and_ffi_surface",
        "static_and_contract_hazards",
    ] {
        let old = base
            .get("facets")
            .and_then(|f| f.get(facet))
            .and_then(|s| s.get("status"))
            .and_then(JsonValue::as_str)
            .unwrap_or("UNKNOWN");
        let new = curr
            .get("facets")
            .and_then(|f| f.get(facet))
            .and_then(|s| s.get("status"))
            .and_then(JsonValue::as_str)
            .unwrap_or("UNKNOWN");
        if old != new {
            facet_changes.push((facet.to_owned(), old.to_owned(), new.to_owned()));
        }
    }

    let base_logic = extract_named_set(&base, &["facets", "axiom_and_ffi_surface", "logic_axioms"], "name");
    let curr_logic = extract_named_set(&curr, &["facets", "axiom_and_ffi_surface", "logic_axioms"], "name");
    let base_foreign = extract_named_set(&base, &["facets", "axiom_and_ffi_surface", "foreign_axioms"], "symbol");
    let curr_foreign = extract_named_set(&curr, &["facets", "axiom_and_ffi_surface", "foreign_axioms"], "symbol");
    let base_dt = extract_str_array_set(&base, &["facets", "binary_refinement", "elf_audit", "dt_needed"]);
    let curr_dt = extract_str_array_set(&curr, &["facets", "binary_refinement", "elf_audit", "dt_needed"]);
    let base_hz = extract_hazard_set(&base);
    let curr_hz = extract_hazard_set(&curr);

    let added_logic_axioms: Vec<String> = curr_logic.difference(&base_logic).cloned().collect();
    let removed_logic_axioms: Vec<String> = base_logic.difference(&curr_logic).cloned().collect();
    let added_foreign_axioms: Vec<String> = curr_foreign.difference(&base_foreign).cloned().collect();
    let removed_foreign_axioms: Vec<String> = base_foreign.difference(&curr_foreign).cloned().collect();
    let added_dt_needed: Vec<String> = curr_dt.difference(&base_dt).cloned().collect();
    let added_hazards: Vec<String> = curr_hz.difference(&base_hz).cloned().collect();

    let has_regressions = !added_logic_axioms.is_empty()
        || !added_foreign_axioms.is_empty()
        || !added_dt_needed.is_empty()
        || !added_hazards.is_empty()
        || !facet_changes.is_empty();

    Ok(ReportDiff {
        facet_changes,
        added_logic_axioms,
        removed_logic_axioms,
        added_foreign_axioms,
        removed_foreign_axioms,
        added_dt_needed,
        added_hazards,
        has_regressions,
    })
}

fn walk_path<'a>(mut cur: &'a JsonValue, path: &[&str]) -> Option<&'a JsonValue> {
    for key in path {
        cur = cur.get(key)?;
    }
    Some(cur)
}

fn extract_named_set(doc: &JsonValue, path: &[&str], key: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) = walk_path(doc, path).and_then(JsonValue::as_array) {
        for item in arr {
            if let Some(name) = item.get(key).and_then(JsonValue::as_str) {
                set.insert(name.to_owned());
            }
        }
    }
    set
}

fn extract_str_array_set(doc: &JsonValue, path: &[&str]) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) = walk_path(doc, path).and_then(JsonValue::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                set.insert(s.to_owned());
            }
        }
    }
    set
}

fn extract_hazard_set(doc: &JsonValue) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) =
        walk_path(doc, &["facets", "static_and_contract_hazards", "findings"])
            .and_then(JsonValue::as_array)
    {
        for item in arr {
            let id = item.get("id").and_then(JsonValue::as_str).unwrap_or("?");
            let file = item.get("file").and_then(JsonValue::as_str).unwrap_or("?");
            let line = item.get("line").and_then(JsonValue::as_i64).unwrap_or(0);
            set.insert(format!("[{id}] {file}:{line}"));
        }
    }
    set
}

fn opt_str_json(opt: Option<String>) -> JsonValue {
    opt.map(JsonValue::String).unwrap_or(JsonValue::Null)
}

fn opt_bool_json(opt: Option<bool>) -> JsonValue {
    opt.map(JsonValue::Bool).unwrap_or(JsonValue::Null)
}

fn str_vec_json(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().cloned().map(JsonValue::String).collect())
}

/// Renders a `TreeScanReport` (`rattle-tcb-tree-scan/v1`) as canonical pretty JSON.
pub fn render_tree_scan_json(r: &TreeScanReport) -> String {
    let mut root = BTreeMap::new();
    root.insert(
        "schema_version".to_owned(),
        JsonValue::String(r.schema_version.clone()),
    );
    root.insert("root_dir".to_owned(), JsonValue::String(r.root_dir.clone()));
    root.insert(
        "crates_scanned".to_owned(),
        JsonValue::Int(r.crates_scanned as i64),
    );
    root.insert(
        "blocking_findings".to_owned(),
        JsonValue::Int(r.blocking_findings as i64),
    );
    root.insert(
        "warning_findings".to_owned(),
        JsonValue::Int(r.warning_findings as i64),
    );

    let crates_arr = r
        .crates
        .iter()
        .map(|c| {
            let mut cm = BTreeMap::new();
            cm.insert("crate_dir".to_owned(), JsonValue::String(c.crate_dir.clone()));
            cm.insert(
                "guarantee_pinned_by_refl".to_owned(),
                JsonValue::Bool(
                    c.guarantee_pin
                        .as_ref()
                        .map(|g| g.checked_by_refl)
                        .unwrap_or(false),
                ),
            );
            cm.insert(
                "main_excludes_heap_oom".to_owned(),
                JsonValue::Bool(c.source_posture.main_excludes_heap_oom),
            );
            cm.insert(
                "targets".to_owned(),
                JsonValue::Array(
                    c.build_inventory
                        .rattle_targets
                        .iter()
                        .map(|t| {
                            let mut tm = BTreeMap::new();
                            tm.insert("rule".to_owned(), JsonValue::String(t.rule.clone()));
                            tm.insert("name".to_owned(), JsonValue::String(t.name.clone()));
                            tm.insert("proved_false".to_owned(), JsonValue::Bool(t.proved_false));
                            tm.insert(
                                "used_rattle_join".to_owned(),
                                JsonValue::Bool(t.used_rattle_join),
                            );
                            tm.insert(
                                "has_foreign_deps".to_owned(),
                                JsonValue::Bool(t.has_foreign_deps),
                            );
                            tm.insert(
                                "unproved_modules".to_owned(),
                                str_vec_json(&t.unproved_modules),
                            );
                            tm.insert("axioms".to_owned(), str_vec_json(&t.axioms));
                            tm.insert("processor".to_owned(), opt_str_json(t.processor.clone()));
                            JsonValue::Object(tm)
                        })
                        .collect(),
                ),
            );
            cm.insert(
                "findings".to_owned(),
                JsonValue::Array(
                    c.findings
                        .iter()
                        .map(|f| {
                            let mut fm = BTreeMap::new();
                            fm.insert("id".to_owned(), JsonValue::String(f.id.as_str().to_owned()));
                            fm.insert(
                                "severity".to_owned(),
                                JsonValue::String(f.severity.as_str().to_owned()),
                            );
                            fm.insert("file".to_owned(), JsonValue::String(f.file.clone()));
                            fm.insert("line".to_owned(), JsonValue::Int(f.line as i64));
                            fm.insert("evidence".to_owned(), JsonValue::String(f.evidence.clone()));
                            fm.insert(
                                "threat_model_ref".to_owned(),
                                JsonValue::String(f.threat_model_ref.clone()),
                            );
                            JsonValue::Object(fm)
                        })
                        .collect(),
                ),
            );
            JsonValue::Object(cm)
        })
        .collect();
    root.insert("crates".to_owned(), JsonValue::Array(crates_arr));

    JsonValue::Object(root).to_pretty_string()
}

/// Renders a concise Markdown inventory and findings report for `scan-tree`.
pub fn render_tree_scan_markdown(r: &TreeScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("# Rattle Tree Static Audit — `{}`\n\n", r.root_dir));
    out.push_str(&format!(
        "- **Crates scanned**: {} | **Blocking findings**: {} | **Warnings**: {}\n\n",
        r.crates_scanned, r.blocking_findings, r.warning_findings
    ));

    let mut proved_false = 0usize;
    let mut with_unproved = 0usize;
    let mut with_foreign = 0usize;
    let mut with_join = 0usize;
    let mut with_axioms = 0usize;
    let mut with_guarantee = 0usize;

    for c in &r.crates {
        if c.guarantee_pin.as_ref().map(|g| g.checked_by_refl).unwrap_or(false) {
            with_guarantee += 1;
        }
        for t in &c.build_inventory.rattle_targets {
            if t.proved_false {
                proved_false += 1;
            }
            if !t.unproved_modules.is_empty() {
                with_unproved += 1;
            }
            if t.has_foreign_deps {
                with_foreign += 1;
            }
            if t.used_rattle_join {
                with_join += 1;
            }
            if !t.axioms.is_empty() {
                with_axioms += 1;
            }
        }
    }

    out.push_str("## Build Target Inventory Summary\n\n");
    out.push_str(&format!(
        "| Metric | Count |\n|---|---:|\n| Crates with `Guarantee.antt` (`refl`) | {with_guarantee} |\n| Targets with `proved = False` | {proved_false} |\n| Targets with `unproved = [...]` | {with_unproved} |\n| Targets with `cc_deps`/`rust_deps` | {with_foreign} |\n| Targets using `rattle_join` | {with_join} |\n| Targets declaring `axioms = [...]` | {with_axioms} |\n\n"
    ));

    out.push_str("## Findings by Crate\n\n");
    let mut any = false;
    for c in &r.crates {
        if c.findings.is_empty() {
            continue;
        }
        any = true;
        out.push_str(&format!("### `{}`\n\n", c.crate_dir));
        for f in &c.findings {
            out.push_str(&format!(
                "- **[{} / {}]** `{}:{}` — {} (*{}*)\n",
                f.severity.as_str(),
                f.id.as_str(),
                f.file,
                f.line,
                f.evidence,
                f.threat_model_ref
            ));
        }
        out.push('\n');
    }
    if !any {
        out.push_str("No static or contract hazards detected.\n");
    }
    out
}
