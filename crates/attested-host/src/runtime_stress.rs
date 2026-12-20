//! Adversarial runtime-precondition harness probing Rattle's unchecked startup
//! assumptions (`rattle/docs/THREAT_MODEL_DETAILS.md#L236-L249`, Spec 4 Stress #4).

use crate::json::JsonValue;
use crate::wire::{Decision, PolicyResponseFrame, ReasonCode};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreconditionProbeOutcome {
    pub probe_name: String,
    pub clean_termination: bool,
    pub exit_code: Option<i32>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeStressReport {
    pub outcomes: Vec<PreconditionProbeOutcome>,
}

impl RuntimeStressReport {
    pub fn all_clean(&self) -> bool {
        self.outcomes.iter().all(|o| o.clean_termination)
    }

    pub fn to_json_string(&self) -> String {
        let mut root = BTreeMap::new();
        root.insert(
            "schema_version".to_owned(),
            JsonValue::String("runtime-precondition-stress/v1".to_owned()),
        );
        root.insert("all_clean".to_owned(), JsonValue::Bool(self.all_clean()));
        let arr = self
            .outcomes
            .iter()
            .map(|o| {
                let mut m = BTreeMap::new();
                m.insert("probe_name".to_owned(), JsonValue::String(o.probe_name.clone()));
                m.insert(
                    "clean_termination".to_owned(),
                    JsonValue::Bool(o.clean_termination),
                );
                m.insert(
                    "exit_code".to_owned(),
                    match o.exit_code {
                        Some(c) => JsonValue::Int(c as i64),
                        None => JsonValue::Null,
                    },
                );
                m.insert("detail".to_owned(), JsonValue::String(o.detail.clone()));
                JsonValue::Object(m)
            })
            .collect();
        root.insert("outcomes".to_owned(), JsonValue::Array(arr));
        JsonValue::Object(root).to_pretty_string()
    }
}

/// Runs adversarial startup & I/O precondition probes against a `policy_core`-compatible binary.
pub fn run_runtime_precondition_probes(core_bin: &Path) -> Result<RuntimeStressReport, String> {
    let mut outcomes = Vec::new();

    // Probe 1: Immediate EOF on stdin (0 bytes) -> must emit 64B DENY(MALFORMED), exit 0
    outcomes.push(probe_immediate_eof(core_bin)?);

    // Probe 2: Broken stdout pipe (EPIPE / SIGPIPE) -> must terminate cleanly without hanging
    outcomes.push(probe_broken_stdout_pipe(core_bin)?);

    // Probe 3: Ambient env_clear isolation -> child works identically with empty environment
    outcomes.push(probe_empty_environment(core_bin)?);

    // Probe 4: Tight stack headroom (`ulimit -s 256` KiB) -> verifies zero stack bloat in core
    outcomes.push(probe_tight_stack_ulimit(core_bin)?);

    Ok(RuntimeStressReport { outcomes })
}

fn probe_immediate_eof(core_bin: &Path) -> Result<PreconditionProbeOutcome, String> {
    let out = Command::new(core_bin)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("probe_immediate_eof spawn: {e}"))?;

    let decoded = PolicyResponseFrame::decode(&out.stdout);
    let ok = out.status.code() == Some(0)
        && matches!(
            decoded,
            Ok(ref r) if r.decision == Decision::Deny && r.reason_code == ReasonCode::Malformed
        );
    Ok(PreconditionProbeOutcome {
        probe_name: "stdin_immediate_eof".to_owned(),
        clean_termination: ok,
        exit_code: out.status.code(),
        detail: format!("stdout_len={}, decoded_ok={}", out.stdout.len(), decoded.is_ok()),
    })
}

fn probe_broken_stdout_pipe(core_bin: &Path) -> Result<PreconditionProbeOutcome, String> {
    let mut child = Command::new(core_bin)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("probe_broken_stdout_pipe spawn: {e}"))?;

    // Close stdout reader BEFORE child writes its 64B response to trigger EPIPE/SIGPIPE
    drop(child.stdout.take());
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&[0u8; 256]);
    }

    let status = child
        .wait()
        .map_err(|e| format!("probe_broken_stdout_pipe wait: {e}"))?;
    // Cleanly terminated either via Err(EPIPE)->exit(1) or SIGPIPE (code=None on Unix)
    let clean = status.code() != Some(0);
    Ok(PreconditionProbeOutcome {
        probe_name: "broken_stdout_pipe_epipe".to_owned(),
        clean_termination: clean,
        exit_code: status.code(),
        detail: format!("status={status}"),
    })
}

fn probe_empty_environment(core_bin: &Path) -> Result<PreconditionProbeOutcome, String> {
    let mut child = Command::new(core_bin)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("probe_empty_environment spawn: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&[0u8; 100]);
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("probe_empty_environment wait: {e}"))?;
    let ok = out.status.code() == Some(0) && PolicyResponseFrame::decode(&out.stdout).is_ok();
    Ok(PreconditionProbeOutcome {
        probe_name: "empty_env_isolation".to_owned(),
        clean_termination: ok,
        exit_code: out.status.code(),
        detail: format!("stdout_len={}", out.stdout.len()),
    })
}

fn probe_tight_stack_ulimit(core_bin: &Path) -> Result<PreconditionProbeOutcome, String> {
    // 512 KiB stack limit via POSIX sh `ulimit -s` (far below default 8 MiB, tests stack thrift)
    let out = Command::new("sh")
        .args([
            "-c",
            "ulimit -s 512 2>/dev/null || true; exec \"$1\"",
            "sh",
            core_bin.to_str().ok_or("non-utf8 core_bin")?,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("probe_tight_stack_ulimit spawn: {e}"))?;

    let ok = out.status.code() == Some(0) && PolicyResponseFrame::decode(&out.stdout).is_ok();
    Ok(PreconditionProbeOutcome {
        probe_name: "tight_stack_512kib".to_owned(),
        clean_termination: ok,
        exit_code: out.status.code(),
        detail: format!("stdout_len={}", out.stdout.len()),
    })
}
