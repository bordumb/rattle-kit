//! Domain types for Spec 1 (`rattle-tcb-audit`).
//!
//! Enforces "Parse, Don't Validate" and separates raw collected facts
//! (`RawAuditInputs`) from evaluator-derived verdicts (`FactoredTrustReport`).

use crate::sha256::Sha256Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const SCHEMA_VERSION: &str = "rattle-tcb-report/v1";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Normative exit codes per Spec 1 §3.
/// When multiple policy gates fail, the lowest policy code (`10 < 11 < 12 < 13`) wins.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExitCode {
    Pass = 0,
    InputOrUsageError = 2,
    UpstreamToolLimitOrFail = 3,
    PolicyFailProofOrCache = 10,
    PolicyFailNewAxiom = 11,
    PolicyFailBoundaryChange = 12,
    PolicyFailStaticHazard = 13,
}

impl ExitCode {
    pub fn code(self) -> i32 {
        self as i32
    }
}

/// Typed errors across ingress, parsing, and upstream subprocess execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    Usage(String),
    Input(String),
    Upstream(String),
}

impl AuditError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::Usage(_) | Self::Input(_) => ExitCode::InputOrUsageError,
            Self::Upstream(_) => ExitCode::UpstreamToolLimitOrFail,
        }
    }
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(m) => write!(f, "usage error: {m}"),
            Self::Input(m) => write!(f, "input error: {m}"),
            Self::Upstream(m) => write!(f, "upstream tool error: {m}"),
        }
    }
}

impl std::error::Error for AuditError {}

/// Checks whether a string contains ASCII control characters that could spoof terminal output
/// (mitigating `THREAT_MODEL_DETAILS.md#L85` and `what-accepted-says.md#L19`).
pub fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditMode {
    Live,
    Offline,
}

impl AuditMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Offline => "offline",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProcessorLevel {
    X86_64V3,
    X86_64V4Avx512,
}

impl ProcessorLevel {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim() {
            "" | "x86-64-v3" => Ok(Self::X86_64V3),
            "x86-64-v4+vbmi2+vnni+vpopcntdq" => Ok(Self::X86_64V4Avx512),
            other => Err(format!("unsupported processor level '{other}'")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86_64V3 => "x86-64-v3",
            Self::X86_64V4Avx512 => "x86-64-v4+vbmi2+vnni+vpopcntdq",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredKernel {
    None,
    New,
    Proved,
    Both,
}

impl RequiredKernel {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim() {
            "none" => Ok(Self::None),
            "new" => Ok(Self::New),
            "proved" => Ok(Self::Proved),
            "both" => Ok(Self::Both),
            other => Err(format!(
                "invalid kernel requirement '{other}': expected none|new|proved|both"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::New => "new",
            Self::Proved => "proved",
            Self::Both => "both",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptimizationProfile {
    O3,
    Dev,
    Baseline,
    Unknown,
}

impl OptimizationProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::O3 => "o3",
            Self::Dev => "dev",
            Self::Baseline => "baseline",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofAcceptanceStatus {
    AcceptedClean,
    AcceptedWithAxioms,
    AcceptedCachedOnTrust,
    PrecheckedTake,
    PartialUnproved,
    Unproved,
    Refused,
    Unknown,
}

impl ProofAcceptanceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AcceptedClean => "ACCEPTED_CLEAN",
            Self::AcceptedWithAxioms => "ACCEPTED_WITH_AXIOMS",
            Self::AcceptedCachedOnTrust => "ACCEPTED_CACHED_ON_TRUST",
            Self::PrecheckedTake => "PRECHECKED_TAKE",
            Self::PartialUnproved => "PARTIAL_UNPROVED",
            Self::Unproved => "UNPROVED",
            Self::Refused => "REFUSED",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckerIndependenceStatus {
    AnttCoreBoth,
    AnttCoreProved,
    AnttCoreNew,
    MainKernelOnly,
    NotRechecked,
}

impl CheckerIndependenceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AnttCoreBoth => "ANTT_CORE_BOTH",
            Self::AnttCoreProved => "ANTT_CORE_PROVED",
            Self::AnttCoreNew => "ANTT_CORE_NEW",
            Self::MainKernelOnly => "MAIN_KERNEL_ONLY",
            Self::NotRechecked => "NOT_RECHECKED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryRefinementStatus {
    FullExecutableIsBuiltFrom,
    MirOnlyForeign,
    UnprovedBinary,
    LibraryNoVerdict,
}

impl BinaryRefinementStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FullExecutableIsBuiltFrom => "FULL_EXECUTABLE_IS_BUILT_FROM",
            Self::MirOnlyForeign => "MIR_ONLY_FOREIGN",
            Self::UnprovedBinary => "UNPROVED_BINARY",
            Self::LibraryNoVerdict => "LIBRARY_NO_VERDICT",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AxiomSurfaceStatus {
    ZeroAxioms,
    ReviewedOnly,
    UnreviewedAxiomsPresent,
}

impl AxiomSurfaceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZeroAxioms => "ZERO_AXIOMS",
            Self::ReviewedOnly => "REVIEWED_ONLY",
            Self::UnreviewedAxiomsPresent => "UNREVIEWED_AXIOMS_PRESENT",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HazardStatus {
    Clean,
    WarningsOnly,
    BlockingHazards,
}

impl HazardStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "CLEAN",
            Self::WarningsOnly => "WARNINGS_ONLY",
            Self::BlockingHazards => "BLOCKING_HAZARDS",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HazardKind {
    SpecImportsLemmas,
    PatternBindingConst,
    TacticInAxiom,
    AllowsMismatch,
    StaticInvariantInProofs,
    ConfusableIdent,
    StaleAxiomsFile,
    HeapOomLoophole,
    NewInPrecondition,
    IoWithoutAlways,
    RawPtrExternUnstarred,
}

impl HazardKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SpecImportsLemmas => "SPEC_IMPORTS_LEMMAS",
            Self::PatternBindingConst => "PATTERN_BINDING_CONST",
            Self::TacticInAxiom => "TACTIC_IN_AXIOM",
            Self::AllowsMismatch => "ALLOWS_MISMATCH",
            Self::StaticInvariantInProofs => "STATIC_INVARIANT_IN_PROOFS",
            Self::ConfusableIdent => "CONFUSABLE_IDENT",
            Self::StaleAxiomsFile => "STALE_AXIOMS_FILE",
            Self::HeapOomLoophole => "HEAP_OOM_LOOPHOLE",
            Self::NewInPrecondition => "NEW_IN_PRECONDITION",
            Self::IoWithoutAlways => "IO_WITHOUT_ALWAYS",
            Self::RawPtrExternUnstarred => "RAW_PTR_EXTERN_UNSTARRED",
        }
    }

    pub fn policy_key(self) -> &'static str {
        match self {
            Self::SpecImportsLemmas => "spec_imports_lemmas",
            Self::PatternBindingConst => "pattern_binding_const",
            Self::TacticInAxiom => "tactic_in_axiom",
            Self::AllowsMismatch => "allows_mismatch",
            Self::StaticInvariantInProofs => "unpinned_static_invariant",
            Self::ConfusableIdent => "confusable_ident",
            Self::StaleAxiomsFile => "stale_axioms_file",
            Self::HeapOomLoophole => "heap_oom_loophole",
            Self::NewInPrecondition => "new_in_precondition",
            Self::IoWithoutAlways => "io_without_always",
            Self::RawPtrExternUnstarred => "raw_ptr_extern_unstarred",
        }
    }

    pub fn parse_policy_key(s: &str) -> Result<Self, String> {
        match s.trim() {
            "spec_imports_lemmas" => Ok(Self::SpecImportsLemmas),
            "pattern_binding_const" => Ok(Self::PatternBindingConst),
            "tactic_in_axiom" => Ok(Self::TacticInAxiom),
            "allows_mismatch" => Ok(Self::AllowsMismatch),
            "unpinned_static_invariant" | "static_invariant_in_proofs" => {
                Ok(Self::StaticInvariantInProofs)
            }
            "confusable_ident" => Ok(Self::ConfusableIdent),
            "stale_axioms_file" => Ok(Self::StaleAxiomsFile),
            "heap_oom_loophole" => Ok(Self::HeapOomLoophole),
            "new_in_precondition" => Ok(Self::NewInPrecondition),
            "io_without_always" => Ok(Self::IoWithoutAlways),
            "raw_ptr_extern_unstarred" => Ok(Self::RawPtrExternUnstarred),
            other => Err(format!("unknown hazard policy key '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HazardSeverity {
    Blocking,
    Warning,
}

impl HazardSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blocking => "blocking",
            Self::Warning => "warning",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HazardFinding {
    pub id: HazardKind,
    pub severity: HazardSeverity,
    pub file: String,
    pub line: usize,
    pub evidence: String,
    pub threat_model_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfAudit {
    pub is_static_self_contained: bool,
    pub pt_interp: Option<String>,
    pub dt_needed: Vec<String>,
    pub has_relro: bool,
    pub has_nx_stack: bool,
    pub foreign_shims_linked: Vec<String>,
    pub musl_or_libc_linked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuaranteePin {
    pub present: bool,
    pub file: Option<String>,
    pub checked_by_refl: bool,
    pub main_guarantee_sha256: Option<Sha256Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicAxiomRecord {
    pub name: String,
    pub source: String,
    pub statement_sha256: Sha256Digest,
    pub reviewed: bool,
    pub custom_axiom_hazards: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignAxiomRecord {
    pub symbol: String,
    pub crate_name: String,
    pub verdict_block_sha256: Sha256Digest,
    pub raw_pointer_without_starred_clause: bool,
    pub reviewed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedGate {
    pub gate: String,
    pub exit_code: ExitCode,
    pub reason: String,
}

/// Producer-side collected facts (cannot self-certify a verdict).
#[derive(Debug, Clone, Default)]
pub struct RawAuditInputs {
    pub mode: Option<AuditMode>,
    pub workspace_commit: String,
    pub workspace_dirty: bool,
    pub target: String,
    pub rattle_binary_sha256: Option<Sha256Digest>,
    pub rattle_bootstrap_status: String,
    pub executable_path: Option<String>,
    pub executable_sha256: Option<Sha256Digest>,
    pub elf_audit: Option<ElfAudit>,
    pub bazel: BazelFacts,
    pub antt_report: Option<AnttReportFacts>,
    pub oantt_headers: Vec<OanttHeaderFacts>,
    pub antt_core: Option<AnttCoreFacts>,
    pub verdict_axioms: Option<VerdictAxiomsFacts>,
    pub guarantee_pin: Option<GuaranteePin>,
    pub static_hazards: Vec<HazardFinding>,
    pub open_soundness_rows: Vec<String>,
    pub source_posture: SourceIoPosture,
    pub generated_at: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SourceIoPosture {
    pub main_total: bool,
    pub main_never_panics: bool,
    pub main_has_io_contract: bool,
    pub main_excludes_heap_oom: bool,
    pub allows_file_present: bool,
}

#[derive(Debug, Clone)]
pub struct BazelFacts {
    pub is_binary: bool,
    pub bazel_proved_attr: Option<bool>,
    pub unproved_modules: BTreeSet<String>,
    pub used_rattle_join: bool,
    pub used_checked_take: bool,
    pub foreign_crates: BTreeSet<String>,
    pub declared_logic_axioms: BTreeSet<String>,
    pub declared_foreign_axioms: BTreeSet<String>,
    pub expects_verdict_axioms_file: bool,
    pub optimization_profile: OptimizationProfile,
    pub max_type_depth: String,
    pub processor_target: ProcessorLevel,
    pub custom_rattle_logic_libraries: BTreeSet<String>,
}

impl Default for BazelFacts {
    fn default() -> Self {
        Self {
            is_binary: true,
            bazel_proved_attr: None,
            unproved_modules: BTreeSet::new(),
            used_rattle_join: false,
            used_checked_take: false,
            foreign_crates: BTreeSet::new(),
            declared_logic_axioms: BTreeSet::new(),
            declared_foreign_axioms: BTreeSet::new(),
            expects_verdict_axioms_file: false,
            optimization_profile: OptimizationProfile::Unknown,
            max_type_depth: "default".to_owned(),
            processor_target: ProcessorLevel::X86_64V3,
            custom_rattle_logic_libraries: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AnttReportFacts {
    pub antt_version: String,
    pub antt_kernel_build: String,
    pub verdict: String,
    pub exit_status: i64,
    pub trust_clean: bool,
    pub kernel_items_on_trust: u64,
    pub on_trust_by_module: BTreeMap<String, u64>,
    pub modules_loaded_from_cache: BTreeSet<String>,
    pub modules_in_part: BTreeSet<String>,
    pub axioms: BTreeSet<String>,
    pub axioms_reached: BTreeSet<String>,
    pub axioms_not_accepted: BTreeSet<String>,
    pub axioms_only_in_dependencies: BTreeSet<String>,
    pub native_extensions: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct OanttHeaderFacts {
    pub file: String,
    pub module: Option<String>,
    pub written_by_this_build: bool,
    pub over_parts: bool,
    pub refused: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AnttCoreFacts {
    pub exit_code: i32,
    pub passed: bool,
    pub kernels_executed: Vec<String>,
    pub shown_theorem: Option<String>,
    pub content_hashes_sha256: Option<Sha256Digest>,
    pub reported_axioms: BTreeSet<String>,
}

#[derive(Debug, Clone, Default)]
pub struct VerdictAxiomsFacts {
    pub file_path: String,
    pub has_foreign_section: bool,
    pub foreign_axioms: Vec<ParsedForeignAxiom>,
    pub logic_axioms: Vec<ParsedLogicAxiom>,
}

#[derive(Debug, Clone)]
pub struct ParsedForeignAxiom {
    pub rust_path: String,
    pub crate_name: String,
    pub link_symbol: String,
    pub raw_block: String,
    pub block_sha256: Sha256Digest,
    pub raw_pointer_without_starred_clause: bool,
}

#[derive(Debug, Clone)]
pub struct ParsedLogicAxiom {
    pub name: String,
    pub raw_block: String,
    pub block_sha256: Sha256Digest,
    pub hazards: Vec<String>,
}

/// Final evaluated Factored Trust Report (`rattle-tcb-report/v1`).
#[derive(Debug, Clone)]
pub struct FactoredTrustReport {
    pub schema_version: String,
    pub metadata: ReportMetadata,
    pub proof_acceptance: ProofAcceptanceFacet,
    pub checker_independence: CheckerIndependenceFacet,
    pub binary_refinement: BinaryRefinementFacet,
    pub axiom_and_ffi_surface: AxiomAndFfiFacet,
    pub static_and_contract_hazards: StaticHazardsFacet,
    pub environment_assumptions: EnvironmentAssumptionsFacet,
    pub policy_evaluation: PolicyEvaluation,
    pub not_proved_or_out_of_scope: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ReportMetadata {
    pub tool_version: String,
    pub mode: AuditMode,
    pub generated_at: Option<String>,
    pub workspace_commit: String,
    pub workspace_dirty: bool,
    pub target: String,
    pub rattle_binary_sha256: Option<Sha256Digest>,
    pub rattle_bootstrap_status: String,
    pub antt_version: Option<String>,
    pub antt_kernel_build: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProofAcceptanceFacet {
    pub status: ProofAcceptanceStatus,
    pub bazel_proved_attr: Option<bool>,
    pub unproved_modules: Vec<String>,
    pub used_rattle_join: bool,
    pub used_checked_take: bool,
    pub antt_verdict: Option<String>,
    pub antt_trust_clean: Option<bool>,
    pub kernel_items_on_trust: u64,
    pub modules_loaded_from_cache: Vec<String>,
    pub modules_in_part: Vec<String>,
    pub guarantee_pin: GuaranteePin,
}

#[derive(Debug, Clone)]
pub struct CheckerIndependenceFacet {
    pub status: CheckerIndependenceStatus,
    pub antt_core_exit_code: Option<i32>,
    pub kernels_executed: Vec<String>,
    pub shown_theorem: Option<String>,
    pub content_hashes_sha256: Option<Sha256Digest>,
    pub elaborator_unverified_assumption: bool,
    pub known_open_soundness_rows_in_scope: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct BinaryRefinementFacet {
    pub status: BinaryRefinementStatus,
    pub executable_path: Option<String>,
    pub executable_sha256: Option<Sha256Digest>,
    pub optimization_profile: OptimizationProfile,
    pub max_type_depth: String,
    pub processor_target: ProcessorLevel,
    pub elf_audit: Option<ElfAudit>,
    pub stack_overflow_allowed_by_theorem: bool,
    pub heap_oom_excluded_by_main_limit: bool,
    pub type_depth_abort_possible: bool,
}

#[derive(Debug, Clone)]
pub struct AxiomAndFfiFacet {
    pub status: AxiomSurfaceStatus,
    pub logic_axioms: Vec<LogicAxiomRecord>,
    pub foreign_axioms: Vec<ForeignAxiomRecord>,
    pub native_extensions: Vec<String>,
    pub custom_rattle_logic_libraries: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct StaticHazardsFacet {
    pub status: HazardStatus,
    pub findings: Vec<HazardFinding>,
}

#[derive(Debug, Clone)]
pub struct EnvironmentAssumptionsFacet {
    pub status: &'static str,
    pub isa_assumption: String,
    pub kernel_assumption: String,
    pub unchecked_runtime_preconditions: Vec<String>,
    pub io_and_termination_posture: SourceIoPosture,
}

#[derive(Debug, Clone)]
pub struct PolicyEvaluation {
    pub policy_file_sha256: Sha256Digest,
    pub passed: bool,
    pub exit_code: ExitCode,
    pub failed_gates: Vec<FailedGate>,
}

/// Static inventory extracted from a single `BUILD.bazel` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CrateBuildInventory {
    pub rattle_targets: Vec<BuildTargetEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildTargetEntry {
    pub rule: String,
    pub name: String,
    pub proved_false: bool,
    pub used_rattle_join: bool,
    pub has_foreign_deps: bool,
    pub unproved_modules: Vec<String>,
    pub axioms: Vec<String>,
    pub processor: Option<String>,
}

/// Per-crate summary emitted by `rattle-tcb-audit scan-tree`.
#[derive(Debug, Clone)]
pub struct CrateScanSummary {
    pub crate_dir: String,
    pub build_inventory: CrateBuildInventory,
    pub guarantee_pin: Option<GuaranteePin>,
    pub source_posture: SourceIoPosture,
    pub findings: Vec<HazardFinding>,
}

/// Workspace-wide `scan-tree` report (`rattle-tcb-tree-scan/v1`).
#[derive(Debug, Clone)]
pub struct TreeScanReport {
    pub schema_version: String,
    pub root_dir: String,
    pub crates_scanned: usize,
    pub blocking_findings: usize,
    pub warning_findings: usize,
    pub crates: Vec<CrateScanSummary>,
}
