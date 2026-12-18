//! Strong domain types for Spec 3 (`rattle-diff-fuzz`).
//!
//! Separates observed execution facts (`ObservedExecutionSummary`, `HostFingerprint`)
//! from triage verdicts (`TriageDecision`, `TriageClass`).

use crate::json::JsonValue;
use crate::sha256::Sha256Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const REPRO_SCHEMA_VERSION: &str = "rattle-diff-repro/v1";

/// Normative exit codes per Spec 3 §3.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExitCode {
    Clean = 0,
    InputOrEnvError = 2,
    InfraFailure = 3,
    TrueModelDivergence = 10,
    CompilerOrAbiDivergence = 11,
}

impl ExitCode {
    pub fn code(self) -> i32 {
        self as i32
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuzzError {
    InputOrEnv(String),
    Infra(String),
}

impl FuzzError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::InputOrEnv(_) => ExitCode::InputOrEnvError,
            Self::Infra(_) => ExitCode::InfraFailure,
        }
    }
}

impl fmt::Display for FuzzError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputOrEnv(m) => write!(f, "input/environment error: {m}"),
            Self::Infra(m) => write!(f, "infrastructure error: {m}"),
        }
    }
}

impl std::error::Error for FuzzError {}

/// Normative 5-way triage classification per Spec 3 §3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TriageClass {
    TrueModelDivergence,
    CompilerOrAbiDivergence,
    RunnerChoiceOrLimitation,
    AssumptionViolationOrKernelDrift,
    HarnessNoise,
}

impl TriageClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TrueModelDivergence => "TRUE_MODEL_DIVERGENCE",
            Self::CompilerOrAbiDivergence => "COMPILER_OR_ABI_DIVERGENCE",
            Self::RunnerChoiceOrLimitation => "RUNNER_CHOICE_OR_LIMITATION",
            Self::AssumptionViolationOrKernelDrift => "ASSUMPTION_VIOLATION_OR_KERNEL_DRIFT",
            Self::HarnessNoise => "HARNESS_NOISE",
        }
    }

    pub fn parse(s: &str) -> Result<Self, FuzzError> {
        match s {
            "TRUE_MODEL_DIVERGENCE" => Ok(Self::TrueModelDivergence),
            "COMPILER_OR_ABI_DIVERGENCE" => Ok(Self::CompilerOrAbiDivergence),
            "RUNNER_CHOICE_OR_LIMITATION" => Ok(Self::RunnerChoiceOrLimitation),
            "ASSUMPTION_VIOLATION_OR_KERNEL_DRIFT" => Ok(Self::AssumptionViolationOrKernelDrift),
            "HARNESS_NOISE" => Ok(Self::HarnessNoise),
            other => Err(FuzzError::InputOrEnv(format!(
                "unknown triage_class '{other}'"
            ))),
        }
    }
}

/// Five boundary coverage classes per Spec 3 §3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TargetClass {
    T1SyscallsAndErrors,
    T2AlignmentStackOom,
    T3SignalsAndInterrupts,
    T4IsaFloatsVdso,
    T5LinkingFfiAbi,
}

impl TargetClass {
    pub fn code(self) -> &'static str {
        match self {
            Self::T1SyscallsAndErrors => "T1",
            Self::T2AlignmentStackOom => "T2",
            Self::T3SignalsAndInterrupts => "T3",
            Self::T4IsaFloatsVdso => "T4",
            Self::T5LinkingFfiAbi => "T5",
        }
    }

    pub fn parse(s: &str) -> Result<Self, FuzzError> {
        match s.trim().to_ascii_uppercase().as_str() {
            "T1" => Ok(Self::T1SyscallsAndErrors),
            "T2" => Ok(Self::T2AlignmentStackOom),
            "T3" => Ok(Self::T3SignalsAndInterrupts),
            "T4" => Ok(Self::T4IsaFloatsVdso),
            "T5" => Ok(Self::T5LinkingFfiAbi),
            other => Err(FuzzError::InputOrEnv(format!(
                "invalid target class '{other}': expected T1|T2|T3|T4|T5"
            ))),
        }
    }

    pub fn default_claim_refs(self) -> Vec<String> {
        match self {
            Self::T1SyscallsAndErrors => vec![
                "x86-user/CLAIM.md#Calls".to_owned(),
                "THREAT_MODEL_DETAILS.md#L242".to_owned(),
            ],
            Self::T2AlignmentStackOom => vec![
                "x86-user/CLAIM.md#L13".to_owned(),
                "x86-user/CLAIM.md#L17".to_owned(),
                "THREAT_MODEL_DETAILS.md#L21".to_owned(),
            ],
            Self::T3SignalsAndInterrupts => vec![
                "x86-user/CLAIM.md#Signals".to_owned(),
                "x86-run/DETAILS.md#L11".to_owned(),
            ],
            Self::T4IsaFloatsVdso => vec![
                "x86-user/CLAIM.md#L1".to_owned(),
                "x86-user/CLAIM.md#L11".to_owned(),
                "x86/ERRATA.md".to_owned(),
            ],
            Self::T5LinkingFfiAbi => vec![
                "THREAT_MODEL_DETAILS.md#with-foreign-code".to_owned(),
                "THREAT_MODEL_DETAILS.md#L296".to_owned(),
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleMode {
    ModelVsLinux,
    ThreeWay,
}

impl OracleMode {
    pub fn parse(s: &str) -> Result<Self, FuzzError> {
        match s.trim() {
            "model-vs-linux" => Ok(Self::ModelVsLinux),
            "3way" => Ok(Self::ThreeWay),
            other => Err(FuzzError::InputOrEnv(format!(
                "invalid --oracle '{other}': expected model-vs-linux|3way"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelProfile {
    Linux6_18_66,
    HostBestEffort,
}

impl KernelProfile {
    pub fn parse(s: &str) -> Result<Self, FuzzError> {
        match s.trim() {
            "linux-6.18.66" => Ok(Self::Linux6_18_66),
            "host-best-effort" => Ok(Self::HostBestEffort),
            other => Err(FuzzError::InputOrEnv(format!(
                "invalid --kernel-profile '{other}': expected linux-6.18.66|host-best-effort"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux6_18_66 => "linux-6.18.66",
            Self::HostBestEffort => "host-best-effort",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    Vm,
    Container,
    UnconfinedIUnderstandRisk,
}

impl SandboxMode {
    pub fn parse(s: &str) -> Result<Self, FuzzError> {
        match s.trim() {
            "vm" => Ok(Self::Vm),
            "container" => Ok(Self::Container),
            "unconfined-i-understand-risk" => Ok(Self::UnconfinedIUnderstandRisk),
            other => Err(FuzzError::InputOrEnv(format!(
                "invalid --sandbox '{other}': expected vm|container|unconfined-i-understand-risk"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vm => "vm",
            Self::Container => "container",
            Self::UnconfinedIUnderstandRisk => "unconfined",
        }
    }
}

/// Deterministic launch specification shared by `x86-run` and native Linux oracles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchManifest {
    pub argv: Vec<String>,
    pub envp: BTreeMap<String, String>,
    pub addr_no_randomize: bool,
    pub stack_mib: u32,
    pub threads: u32,
    pub cpus: u32,
    pub use_chip: bool,
    pub open_fds: Vec<u32>,
    pub timeout_ms_model: u64,
    pub timeout_ms_native: u64,
    /// Optional metadata hints describing syscalls/features exercised by this test case.
    pub declared_syscalls: BTreeSet<u32>,
    pub uses_clock_or_aslr: bool,
    pub kernel_version_sensitive: bool,
    pub triggers_undefined_act: Option<String>,
    pub uses_amd_fma_or_avx512_nan: bool,
}

impl Default for LaunchManifest {
    fn default() -> Self {
        Self {
            argv: Vec::new(),
            envp: BTreeMap::new(),
            addr_no_randomize: true,
            stack_mib: 8,
            threads: 1,
            cpus: 1,
            use_chip: true,
            open_fds: vec![0, 1, 2],
            timeout_ms_model: 5000,
            timeout_ms_native: 1000,
            declared_syscalls: BTreeSet::new(),
            uses_clock_or_aslr: false,
            kernel_version_sensitive: false,
            triggers_undefined_act: None,
            uses_amd_fma_or_avx512_nan: false,
        }
    }
}

impl LaunchManifest {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "argv".to_owned(),
            JsonValue::Array(self.argv.iter().cloned().map(JsonValue::String).collect()),
        );
        let env_obj: BTreeMap<String, JsonValue> = self
            .envp
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
            .collect();
        m.insert("envp".to_owned(), JsonValue::Object(env_obj));
        m.insert(
            "addr_no_randomize".to_owned(),
            JsonValue::Bool(self.addr_no_randomize),
        );
        m.insert("stack_mib".to_owned(), JsonValue::Int(self.stack_mib as i64));
        m.insert("threads".to_owned(), JsonValue::Int(self.threads as i64));
        m.insert("cpus".to_owned(), JsonValue::Int(self.cpus as i64));
        m.insert("use_chip".to_owned(), JsonValue::Bool(self.use_chip));
        m.insert(
            "open_fds".to_owned(),
            JsonValue::Array(
                self.open_fds
                    .iter()
                    .map(|&fd| JsonValue::Int(fd as i64))
                    .collect(),
            ),
        );
        m.insert(
            "timeout_ms_model".to_owned(),
            JsonValue::Int(self.timeout_ms_model as i64),
        );
        m.insert(
            "timeout_ms_native".to_owned(),
            JsonValue::Int(self.timeout_ms_native as i64),
        );
        m.insert(
            "declared_syscalls".to_owned(),
            JsonValue::Array(
                self.declared_syscalls
                    .iter()
                    .map(|&s| JsonValue::Int(s as i64))
                    .collect(),
            ),
        );
        m.insert(
            "uses_clock_or_aslr".to_owned(),
            JsonValue::Bool(self.uses_clock_or_aslr),
        );
        m.insert(
            "kernel_version_sensitive".to_owned(),
            JsonValue::Bool(self.kernel_version_sensitive),
        );
        m.insert(
            "triggers_undefined_act".to_owned(),
            self.triggers_undefined_act
                .clone()
                .map(JsonValue::String)
                .unwrap_or(JsonValue::Null),
        );
        m.insert(
            "uses_amd_fma_or_avx512_nan".to_owned(),
            JsonValue::Bool(self.uses_amd_fma_or_avx512_nan),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, FuzzError> {
        let mut m = Self::default();
        if let Some(arr) = v.get("argv").and_then(JsonValue::as_array) {
            m.argv = arr
                .iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_owned)
                .collect();
        }
        if let Some(obj) = v.get("envp").and_then(JsonValue::as_object) {
            for (k, val) in obj {
                if let Some(s) = val.as_str() {
                    m.envp.insert(k.clone(), s.to_owned());
                }
            }
        }
        if let Some(b) = v.get("addr_no_randomize").and_then(JsonValue::as_bool) {
            m.addr_no_randomize = b;
        }
        if let Some(n) = v.get("stack_mib").and_then(JsonValue::as_u64) {
            m.stack_mib = n as u32;
        }
        if let Some(n) = v.get("threads").and_then(JsonValue::as_u64) {
            m.threads = n as u32;
        }
        if let Some(n) = v.get("cpus").and_then(JsonValue::as_u64) {
            m.cpus = n as u32;
        }
        if let Some(b) = v.get("use_chip").and_then(JsonValue::as_bool) {
            m.use_chip = b;
        }
        if let Some(arr) = v.get("open_fds").and_then(JsonValue::as_array) {
            m.open_fds = arr
                .iter()
                .filter_map(JsonValue::as_u64)
                .map(|n| n as u32)
                .collect();
        }
        if let Some(n) = v.get("timeout_ms_model").and_then(JsonValue::as_u64) {
            m.timeout_ms_model = n;
        }
        if let Some(n) = v.get("timeout_ms_native").and_then(JsonValue::as_u64) {
            m.timeout_ms_native = n;
        }
        if let Some(arr) = v.get("declared_syscalls").and_then(JsonValue::as_array) {
            m.declared_syscalls = arr
                .iter()
                .filter_map(JsonValue::as_u64)
                .map(|n| n as u32)
                .collect();
        }
        if let Some(b) = v.get("uses_clock_or_aslr").and_then(JsonValue::as_bool) {
            m.uses_clock_or_aslr = b;
        }
        if let Some(b) = v
            .get("kernel_version_sensitive")
            .and_then(JsonValue::as_bool)
        {
            m.kernel_version_sensitive = b;
        }
        m.triggers_undefined_act = v
            .get("triggers_undefined_act")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        if let Some(b) = v
            .get("uses_amd_fma_or_avx512_nan")
            .and_then(JsonValue::as_bool)
        {
            m.uses_amd_fma_or_avx512_nan = b;
        }
        Ok(m)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminationKind {
    Exited(i32),
    Signaled(i32),
    RunnerStopped125,
    TimedOut,
}

impl TerminationKind {
    pub fn as_label(self) -> String {
        match self {
            Self::Exited(c) => format!("exited:{c}"),
            Self::Signaled(s) => format!("signaled:{s}"),
            Self::RunnerStopped125 => "runner_stopped:125".to_owned(),
            Self::TimedOut => "timed_out".to_owned(),
        }
    }
}

/// Unified Observed Execution Summary (OES) produced by both `x86-run` and native Linux.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedExecutionSummary {
    pub termination: TerminationKind,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_sha256: Sha256Digest,
    pub stderr_sha256: Sha256Digest,
    pub box_tree_sha256: Sha256Digest,
    pub instruction_count: Option<u64>,
    pub observed_syscalls: Vec<(u32, String)>,
}

impl ObservedExecutionSummary {
    pub fn from_raw(
        termination: TerminationKind,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        box_tree_sha256: Sha256Digest,
        instruction_count: Option<u64>,
    ) -> Self {
        let stdout_sha256 = Sha256Digest::of(&stdout);
        let stderr_sha256 = Sha256Digest::of(&stderr);
        Self {
            termination,
            stdout,
            stderr,
            stdout_sha256,
            stderr_sha256,
            box_tree_sha256,
            instruction_count,
            observed_syscalls: Vec::new(),
        }
    }

    /// Semantic equivalence comparison across deterministic observable outputs.
    pub fn matches(&self, other: &Self) -> bool {
        self.termination == other.termination
            && self.stdout_sha256 == other.stdout_sha256
            && self.stderr_sha256 == other.stderr_sha256
            && self.box_tree_sha256 == other.box_tree_sha256
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "termination".to_owned(),
            JsonValue::String(self.termination.as_label()),
        );
        m.insert(
            "stdout_len".to_owned(),
            JsonValue::Int(self.stdout.len() as i64),
        );
        m.insert(
            "stderr_len".to_owned(),
            JsonValue::Int(self.stderr.len() as i64),
        );
        m.insert(
            "stdout_sha256".to_owned(),
            JsonValue::String(self.stdout_sha256.to_hex()),
        );
        m.insert(
            "stderr_sha256".to_owned(),
            JsonValue::String(self.stderr_sha256.to_hex()),
        );
        m.insert(
            "box_tree_sha256".to_owned(),
            JsonValue::String(self.box_tree_sha256.to_hex()),
        );
        m.insert(
            "instruction_count".to_owned(),
            self.instruction_count
                .map(|c| JsonValue::Int(c as i64))
                .unwrap_or(JsonValue::Null),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFingerprint {
    pub uname_release: String,
    pub arch: String,
    pub cpu_vendor: String,
    pub cpu_model_name: String,
    pub cpu_flags_subset: Vec<String>,
    pub microcode_rev: String,
    pub kernel_profile: KernelProfile,
    pub sandbox_mode: SandboxMode,
}

impl HostFingerprint {
    pub fn is_linux_6_18_model_window(&self) -> bool {
        // Matches CLAIM.md#L327: Linux 6.18.63 to 6.18.66
        let clean = self
            .uname_release
            .split(|c: char| !c.is_ascii_digit() && c != '.')
            .next()
            .unwrap_or("");
        let parts: Vec<u32> = clean.split('.').filter_map(|p| p.parse().ok()).collect();
        if parts.len() >= 3 && parts[0] == 6 && parts[1] == 18 {
            return (63..=66).contains(&parts[2]);
        }
        false
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "uname_release".to_owned(),
            JsonValue::String(self.uname_release.clone()),
        );
        m.insert("arch".to_owned(), JsonValue::String(self.arch.clone()));
        m.insert(
            "cpu_vendor".to_owned(),
            JsonValue::String(self.cpu_vendor.clone()),
        );
        m.insert(
            "cpu_model_name".to_owned(),
            JsonValue::String(self.cpu_model_name.clone()),
        );
        m.insert(
            "cpu_flags_subset".to_owned(),
            JsonValue::Array(
                self.cpu_flags_subset
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        m.insert(
            "microcode_rev".to_owned(),
            JsonValue::String(self.microcode_rev.clone()),
        );
        m.insert(
            "kernel_profile".to_owned(),
            JsonValue::String(self.kernel_profile.as_str().to_owned()),
        );
        m.insert(
            "in_vm_or_container".to_owned(),
            JsonValue::String(self.sandbox_mode.as_str().to_owned()),
        );
        JsonValue::Object(m)
    }
}

/// A single self-contained differential fuzz test case.
#[derive(Debug, Clone)]
pub struct FuzzCase {
    pub id: String,
    pub target_class: TargetClass,
    pub elf_bytes: Vec<u8>,
    pub launch: LaunchManifest,
    pub stdin: Vec<u8>,
    pub box_init: BTreeMap<String, Vec<u8>>,
    pub claim_refs: Vec<String>,
    pub source_note: Option<(String, String)>,
}

/// Output of the 5-rule triage decision tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageDecision {
    pub class: TriageClass,
    pub rule_cited: String,
    pub reason: String,
    pub reproducible_runs: String,
}

/// Complete differential outcome for one fuzz case.
#[derive(Debug, Clone)]
pub struct ComparisonOutcome {
    pub matched: bool,
    pub oes_native: ObservedExecutionSummary,
    pub oes_model: ObservedExecutionSummary,
    pub oes_mir: Option<ObservedExecutionSummary>,
    pub oes_o3: Option<ObservedExecutionSummary>,
    pub triage: Option<TriageDecision>,
}

#[derive(Debug, Clone, Default)]
pub struct CampaignSummary {
    pub total_runs: u64,
    pub matched_runs: u64,
    pub by_target: BTreeMap<String, u64>,
    pub by_triage: BTreeMap<String, u64>,
    pub syscall_return_matrix: BTreeSet<String>,
    pub claim_clauses_hit: BTreeSet<String>,
    pub reproducers_written: Vec<String>,
    pub sysv_shm_before: Option<usize>,
    pub sysv_shm_after: Option<usize>,
}

impl CampaignSummary {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("total_runs".to_owned(), JsonValue::Int(self.total_runs as i64));
        m.insert(
            "matched_runs".to_owned(),
            JsonValue::Int(self.matched_runs as i64),
        );
        m.insert(
            "by_target".to_owned(),
            JsonValue::Object(
                self.by_target
                    .iter()
                    .map(|(k, &v)| (k.clone(), JsonValue::Int(v as i64)))
                    .collect(),
            ),
        );
        m.insert(
            "by_triage".to_owned(),
            JsonValue::Object(
                self.by_triage
                    .iter()
                    .map(|(k, &v)| (k.clone(), JsonValue::Int(v as i64)))
                    .collect(),
            ),
        );
        m.insert(
            "syscall_return_matrix".to_owned(),
            JsonValue::Array(
                self.syscall_return_matrix
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        m.insert(
            "claim_clauses_hit".to_owned(),
            JsonValue::Array(
                self.claim_clauses_hit
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        m.insert(
            "reproducers_written".to_owned(),
            JsonValue::Array(
                self.reproducers_written
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        m.insert(
            "sysv_shm_before".to_owned(),
            self.sysv_shm_before
                .map(|n| JsonValue::Int(n as i64))
                .unwrap_or(JsonValue::Null),
        );
        m.insert(
            "sysv_shm_after".to_owned(),
            self.sysv_shm_after
                .map(|n| JsonValue::Int(n as i64))
                .unwrap_or(JsonValue::Null),
        );
        JsonValue::Object(m)
    }
}
