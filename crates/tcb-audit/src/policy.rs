//! Strict `tcb-policy.toml` parser and validated `PolicyConfig`.
//!
//! Enforces `deny_unknown_fields`, requires `schema_version = 1`, and pins every
//! allowed logic or foreign axiom to an exact 64-char SHA-256 digest.

use crate::sha256::Sha256Digest;
use crate::toml::{parse_toml, TomlValue};
use crate::types::{AuditError, HazardKind, ProcessorLevel, RequiredKernel};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    pub raw_sha256: Sha256Digest,
    pub require_proved_verdict: bool,
    pub forbid_prechecked_take: bool,
    pub require_clean_antt_cache: bool,
    pub require_antt_core_kernel: RequiredKernel,
    pub require_full_executable_refinement: bool,
    pub require_guarantee_pin: bool,
    pub forbid_heap_oom_loophole: bool,
    pub max_processor_level: ProcessorLevel,
    pub forbid_spec_lemma_imports: bool,
    pub forbid_tactic_in_axioms: bool,
    pub fail_on_contract_hazards: BTreeSet<HazardKind>,
    pub allowed_logic_axioms: BTreeMap<String, AllowedLogicAxiom>,
    pub allowed_foreign_axioms: BTreeMap<String, AllowedForeignAxiom>,
    pub allow_dynamic_elf: bool,
    pub allowed_dt_needed: BTreeSet<String>,
    pub allowed_foreign_crates: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedLogicAxiom {
    pub name: String,
    pub statement_sha256: Sha256Digest,
    pub reviewer: Option<String>,
    pub ticket: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedForeignAxiom {
    pub symbol: String,
    pub crate_name: String,
    pub verdict_block_sha256: Sha256Digest,
    pub reviewer: Option<String>,
    pub ticket: Option<String>,
}

impl PolicyConfig {
    /// Strict zero-axiom, full-executable, dual-kernel default posture.
    pub fn strict_zero() -> Self {
        let mut hazards = BTreeSet::new();
        hazards.insert(HazardKind::PatternBindingConst);
        hazards.insert(HazardKind::ConfusableIdent);
        hazards.insert(HazardKind::StaticInvariantInProofs);
        hazards.insert(HazardKind::StaleAxiomsFile);

        Self {
            raw_sha256: Sha256Digest::of(b"<built-in:strict-zero-v1>"),
            require_proved_verdict: true,
            forbid_prechecked_take: true,
            require_clean_antt_cache: true,
            require_antt_core_kernel: RequiredKernel::Both,
            require_full_executable_refinement: true,
            require_guarantee_pin: false,
            forbid_heap_oom_loophole: false,
            max_processor_level: ProcessorLevel::X86_64V3,
            forbid_spec_lemma_imports: true,
            forbid_tactic_in_axioms: true,
            fail_on_contract_hazards: hazards,
            allowed_logic_axioms: BTreeMap::new(),
            allowed_foreign_axioms: BTreeMap::new(),
            allow_dynamic_elf: false,
            allowed_dt_needed: BTreeSet::new(),
            allowed_foreign_crates: BTreeSet::new(),
        }
    }

    /// Parses and validates a `tcb-policy.toml` document with strict unknown-key rejection.
    pub fn parse_toml_str(input: &str) -> Result<Self, AuditError> {
        let raw_sha256 = Sha256Digest::of(input.as_bytes());
        let doc = parse_toml(input).map_err(|e| AuditError::Input(e.to_string()))?;

        reject_unknown_keys(
            &doc,
            &[
                "schema_version",
                "gates",
                "allowed_axioms",
                "allowed_foreign_linkage",
            ],
            "root",
        )?;

        let version = doc
            .get("schema_version")
            .and_then(TomlValue::as_i64)
            .ok_or_else(|| {
                AuditError::Input("policy missing integer 'schema_version = 1'".to_owned())
            })?;
        if version != 1 {
            return Err(AuditError::Input(format!(
                "unsupported policy schema_version {version}: expected 1"
            )));
        }

        let mut cfg = Self::strict_zero();
        cfg.raw_sha256 = raw_sha256;

        if let Some(gates_val) = doc.get("gates") {
            let gates = gates_val
                .as_table()
                .ok_or_else(|| AuditError::Input("[gates] must be a table".to_owned()))?;
            reject_unknown_keys(
                gates,
                &[
                    "require_proved_verdict",
                    "forbid_prechecked_take",
                    "require_clean_antt_cache",
                    "require_antt_core_kernel",
                    "require_full_executable_refinement",
                    "require_guarantee_pin",
                    "forbid_heap_oom_loophole",
                    "max_processor_level",
                    "forbid_spec_lemma_imports",
                    "forbid_tactic_in_axioms",
                    "fail_on_contract_hazards",
                ],
                "gates",
            )?;

            if let Some(v) = opt_bool(gates, "require_proved_verdict")? {
                cfg.require_proved_verdict = v;
            }
            if let Some(v) = opt_bool(gates, "forbid_prechecked_take")? {
                cfg.forbid_prechecked_take = v;
            }
            if let Some(v) = opt_bool(gates, "require_clean_antt_cache")? {
                cfg.require_clean_antt_cache = v;
            }
            if let Some(s) = opt_str(gates, "require_antt_core_kernel")? {
                cfg.require_antt_core_kernel =
                    RequiredKernel::parse(s).map_err(AuditError::Input)?;
            }
            if let Some(v) = opt_bool(gates, "require_full_executable_refinement")? {
                cfg.require_full_executable_refinement = v;
            }
            if let Some(v) = opt_bool(gates, "require_guarantee_pin")? {
                cfg.require_guarantee_pin = v;
            }
            if let Some(v) = opt_bool(gates, "forbid_heap_oom_loophole")? {
                cfg.forbid_heap_oom_loophole = v;
            }
            if let Some(s) = opt_str(gates, "max_processor_level")? {
                cfg.max_processor_level = ProcessorLevel::parse(s).map_err(AuditError::Input)?;
            }
            if let Some(v) = opt_bool(gates, "forbid_spec_lemma_imports")? {
                cfg.forbid_spec_lemma_imports = v;
            }
            if let Some(v) = opt_bool(gates, "forbid_tactic_in_axioms")? {
                cfg.forbid_tactic_in_axioms = v;
            }
            if let Some(arr) = opt_str_array(gates, "fail_on_contract_hazards")? {
                cfg.fail_on_contract_hazards.clear();
                for key in arr {
                    let kind = HazardKind::parse_policy_key(&key).map_err(AuditError::Input)?;
                    cfg.fail_on_contract_hazards.insert(kind);
                }
            }
        }

        if let Some(axioms_val) = doc.get("allowed_axioms") {
            let axioms = axioms_val
                .as_table()
                .ok_or_else(|| AuditError::Input("[allowed_axioms] must be a table".to_owned()))?;
            reject_unknown_keys(axioms, &["logic", "foreign"], "allowed_axioms")?;

            if let Some(logic_val) = axioms.get("logic") {
                let items = logic_val.as_array().ok_or_else(|| {
                    AuditError::Input("allowed_axioms.logic must be an array".to_owned())
                })?;
                for item in items {
                    let t = item.as_table().ok_or_else(|| {
                        AuditError::Input(
                            "each allowed_axioms.logic entry must be an inline table".to_owned(),
                        )
                    })?;
                    reject_unknown_keys(
                        t,
                        &["name", "statement_sha256", "reviewer", "ticket"],
                        "allowed_axioms.logic[]",
                    )?;
                    let name = req_str(t, "name", "allowed_axioms.logic[]")?.to_owned();
                    let hash_str =
                        req_str(t, "statement_sha256", "allowed_axioms.logic[]")?;
                    let digest = Sha256Digest::parse_hex(hash_str).map_err(|e| {
                        AuditError::Input(format!(
                            "allowed_axioms.logic '{name}' statement_sha256: {e}"
                        ))
                    })?;
                    let reviewer = opt_str(t, "reviewer")?.map(str::to_owned);
                    let ticket = opt_str(t, "ticket")?.map(str::to_owned);
                    if cfg.allowed_logic_axioms.contains_key(&name) {
                        return Err(AuditError::Input(format!(
                            "duplicate allowed logic axiom '{name}'"
                        )));
                    }
                    cfg.allowed_logic_axioms.insert(
                        name.clone(),
                        AllowedLogicAxiom {
                            name,
                            statement_sha256: digest,
                            reviewer,
                            ticket,
                        },
                    );
                }
            }

            if let Some(foreign_val) = axioms.get("foreign") {
                let items = foreign_val.as_array().ok_or_else(|| {
                    AuditError::Input("allowed_axioms.foreign must be an array".to_owned())
                })?;
                for item in items {
                    let t = item.as_table().ok_or_else(|| {
                        AuditError::Input(
                            "each allowed_axioms.foreign entry must be an inline table".to_owned(),
                        )
                    })?;
                    reject_unknown_keys(
                        t,
                        &["symbol", "crate", "verdict_block_sha256", "reviewer", "ticket"],
                        "allowed_axioms.foreign[]",
                    )?;
                    let symbol = req_str(t, "symbol", "allowed_axioms.foreign[]")?.to_owned();
                    let crate_name = req_str(t, "crate", "allowed_axioms.foreign[]")?.to_owned();
                    let hash_str =
                        req_str(t, "verdict_block_sha256", "allowed_axioms.foreign[]")?;
                    let digest = Sha256Digest::parse_hex(hash_str).map_err(|e| {
                        AuditError::Input(format!(
                            "allowed_axioms.foreign '{symbol}' verdict_block_sha256: {e}"
                        ))
                    })?;
                    let reviewer = opt_str(t, "reviewer")?.map(str::to_owned);
                    let ticket = opt_str(t, "ticket")?.map(str::to_owned);
                    if cfg.allowed_foreign_axioms.contains_key(&symbol) {
                        return Err(AuditError::Input(format!(
                            "duplicate allowed foreign axiom '{symbol}'"
                        )));
                    }
                    cfg.allowed_foreign_axioms.insert(
                        symbol.clone(),
                        AllowedForeignAxiom {
                            symbol,
                            crate_name,
                            verdict_block_sha256: digest,
                            reviewer,
                            ticket,
                        },
                    );
                }
            }
        }

        if let Some(link_val) = doc.get("allowed_foreign_linkage") {
            let link = link_val.as_table().ok_or_else(|| {
                AuditError::Input("[allowed_foreign_linkage] must be a table".to_owned())
            })?;
            reject_unknown_keys(
                link,
                &[
                    "allow_dynamic_elf",
                    "allowed_dt_needed",
                    "allowed_foreign_crates",
                ],
                "allowed_foreign_linkage",
            )?;
            if let Some(v) = opt_bool(link, "allow_dynamic_elf")? {
                cfg.allow_dynamic_elf = v;
            }
            if let Some(arr) = opt_str_array(link, "allowed_dt_needed")? {
                cfg.allowed_dt_needed = arr.into_iter().collect();
            }
            if let Some(arr) = opt_str_array(link, "allowed_foreign_crates")? {
                cfg.allowed_foreign_crates = arr.into_iter().collect();
            }
        }

        Ok(cfg)
    }
}

fn reject_unknown_keys(
    table: &BTreeMap<String, TomlValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), AuditError> {
    for key in table.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(AuditError::Input(format!(
                "unknown key '{key}' in policy section '{context}'"
            )));
        }
    }
    Ok(())
}

fn opt_bool(table: &BTreeMap<String, TomlValue>, key: &str) -> Result<Option<bool>, AuditError> {
    match table.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| AuditError::Input(format!("policy key '{key}' must be a boolean"))),
    }
}

fn opt_str<'a>(
    table: &'a BTreeMap<String, TomlValue>,
    key: &str,
) -> Result<Option<&'a str>, AuditError> {
    match table.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| AuditError::Input(format!("policy key '{key}' must be a string"))),
    }
}

fn req_str<'a>(
    table: &'a BTreeMap<String, TomlValue>,
    key: &str,
    ctx: &str,
) -> Result<&'a str, AuditError> {
    opt_str(table, key)?
        .ok_or_else(|| AuditError::Input(format!("missing required string '{key}' in {ctx}")))
}

fn opt_str_array(
    table: &BTreeMap<String, TomlValue>,
    key: &str,
) -> Result<Option<Vec<String>>, AuditError> {
    match table.get(key) {
        None => Ok(None),
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| AuditError::Input(format!("policy key '{key}' must be an array")))?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    AuditError::Input(format!("policy key '{key}' must contain only strings"))
                })?;
                out.push(s.to_owned());
            }
            Ok(Some(out))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_policy_key() {
        let src = r#"
schema_version = 1
[gates]
made_up_gate = true
"#;
        let err = PolicyConfig::parse_toml_str(src).unwrap_err();
        assert_eq!(err.exit_code(), crate::types::ExitCode::InputOrUsageError);
    }

    #[test]
    fn rejects_bad_schema_version() {
        let src = "schema_version = 2\n";
        assert!(PolicyConfig::parse_toml_str(src).is_err());
    }

    #[test]
    fn parses_reviewed_axiom_allowlist() {
        let hash = Sha256Digest::of(b"axiom").to_hex();
        let src = format!(
            r#"
schema_version = 1
[gates]
require_antt_core_kernel = "both"
[allowed_axioms]
logic = [
  {{ name = "Prim.Axiom.lem", statement_sha256 = "{hash}", reviewer = "alice", ticket = "SEC-1" }},
]
"#
        );
        let cfg = PolicyConfig::parse_toml_str(&src).expect("valid policy");
        assert!(cfg.allowed_logic_axioms.contains_key("Prim.Axiom.lem"));
        assert_eq!(cfg.require_antt_core_kernel, RequiredKernel::Both);
    }
}
