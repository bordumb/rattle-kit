//! Facts-only execution receipt (`execution-receipt/v1`) produced by `policy-boundary`
//! and independently audited by `rattle-verify-bundle`.
//!
//! Per AGENTS.md Rule 6 (Factored Evidence), `policy-boundary` records ONLY observed
//! execution facts and never emits a PASS/FAIL verdict.

use crate::json::{parse_json, JsonValue};
use crate::sha256::{hex_decode, hex_encode, Sha256Digest};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;
use std::process::Command;

pub const RECEIPT_SCHEMA_VERSION: &str = "execution-receipt/v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptError(pub String);

impl fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainmentFacts {
    pub seccomp_enforced: bool,
    pub landlock_enforced: bool,
    pub fds_0_1_2_open: bool,
    pub tracer_pid_zero: bool,
    pub rlimits_within_headroom: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFacts {
    pub uname_release: String,
    pub arch: String,
    pub cpu_v3_ready: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionReceipt {
    pub schema_version: String,
    pub executable_sha256: Sha256Digest,
    pub stdin_sha256: Sha256Digest,
    pub stdout_sha256: Sha256Digest,
    pub stdout_bytes: Vec<u8>,
    pub core_exit_code: i32,
    pub containment: ContainmentFacts,
    pub host: HostFacts,
}

impl ExecutionReceipt {
    pub fn to_json_value(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        root.insert(
            "executable_sha256".to_owned(),
            JsonValue::String(self.executable_sha256.to_hex()),
        );
        root.insert(
            "stdin_sha256".to_owned(),
            JsonValue::String(self.stdin_sha256.to_hex()),
        );
        root.insert(
            "stdout_sha256".to_owned(),
            JsonValue::String(self.stdout_sha256.to_hex()),
        );
        root.insert(
            "stdout_hex".to_owned(),
            JsonValue::String(hex_encode(&self.stdout_bytes)),
        );
        root.insert(
            "stdout_len".to_owned(),
            JsonValue::Int(self.stdout_bytes.len() as i64),
        );
        root.insert(
            "core_exit_code".to_owned(),
            JsonValue::Int(self.core_exit_code as i64),
        );

        let mut c = BTreeMap::new();
        c.insert(
            "seccomp_enforced".to_owned(),
            JsonValue::Bool(self.containment.seccomp_enforced),
        );
        c.insert(
            "landlock_enforced".to_owned(),
            JsonValue::Bool(self.containment.landlock_enforced),
        );
        c.insert(
            "fds_0_1_2_open".to_owned(),
            JsonValue::Bool(self.containment.fds_0_1_2_open),
        );
        c.insert(
            "tracer_pid_zero".to_owned(),
            JsonValue::Bool(self.containment.tracer_pid_zero),
        );
        c.insert(
            "rlimits_within_headroom".to_owned(),
            JsonValue::Bool(self.containment.rlimits_within_headroom),
        );
        root.insert("containment".to_owned(), JsonValue::Object(c));

        let mut h = BTreeMap::new();
        h.insert(
            "uname_release".to_owned(),
            JsonValue::String(self.host.uname_release.clone()),
        );
        h.insert("arch".to_owned(), JsonValue::String(self.host.arch.clone()));
        h.insert(
            "cpu_v3_ready".to_owned(),
            JsonValue::Bool(self.host.cpu_v3_ready),
        );
        root.insert("host".to_owned(), JsonValue::Object(h));

        JsonValue::Object(root)
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_pretty_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, ReceiptError> {
        let v =
            parse_json(input).map_err(|e| ReceiptError(format!("invalid receipt JSON: {e}")))?;
        let schema_version = get_str(&v, "schema_version")?.to_owned();
        if schema_version != RECEIPT_SCHEMA_VERSION {
            return Err(ReceiptError(format!(
                "unsupported receipt schema_version {schema_version:?}; expected {RECEIPT_SCHEMA_VERSION:?}"
            )));
        }
        let executable_sha256 = Sha256Digest::parse_hex(get_str(&v, "executable_sha256")?)
            .map_err(|e| ReceiptError(format!("executable_sha256: {e}")))?;
        let stdin_sha256 = Sha256Digest::parse_hex(get_str(&v, "stdin_sha256")?)
            .map_err(|e| ReceiptError(format!("stdin_sha256: {e}")))?;
        let stdout_sha256 = Sha256Digest::parse_hex(get_str(&v, "stdout_sha256")?)
            .map_err(|e| ReceiptError(format!("stdout_sha256: {e}")))?;
        let stdout_bytes = hex_decode(get_str(&v, "stdout_hex")?)
            .map_err(|e| ReceiptError(format!("stdout_hex: {e}")))?;
        let stdout_len = v
            .get("stdout_len")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| ReceiptError("missing or invalid stdout_len".to_owned()))?
            as usize;
        if stdout_len != stdout_bytes.len() {
            return Err(ReceiptError(format!(
                "receipt stdout_len ({stdout_len}) disagrees with stdout_hex byte length ({})",
                stdout_bytes.len()
            )));
        }
        let core_exit_code = v
            .get("core_exit_code")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| ReceiptError("missing or invalid core_exit_code".to_owned()))?
            as i32;

        let c = v
            .get("containment")
            .ok_or_else(|| ReceiptError("missing containment object".to_owned()))?;
        let containment = ContainmentFacts {
            seccomp_enforced: get_bool(c, "seccomp_enforced")?,
            landlock_enforced: get_bool(c, "landlock_enforced")?,
            fds_0_1_2_open: get_bool(c, "fds_0_1_2_open")?,
            tracer_pid_zero: get_bool(c, "tracer_pid_zero")?,
            rlimits_within_headroom: get_bool(c, "rlimits_within_headroom")?,
        };

        let h = v
            .get("host")
            .ok_or_else(|| ReceiptError("missing host object".to_owned()))?;
        let host = HostFacts {
            uname_release: get_str(h, "uname_release")?.to_owned(),
            arch: get_str(h, "arch")?.to_owned(),
            cpu_v3_ready: get_bool(h, "cpu_v3_ready")?,
        };

        Ok(Self {
            schema_version,
            executable_sha256,
            stdin_sha256,
            stdout_sha256,
            stdout_bytes,
            core_exit_code,
            containment,
            host,
        })
    }
}

/// Probes observable host environment facts using pure `std` (zero `unsafe`).
pub fn probe_host_facts() -> HostFacts {
    let arch = std::env::consts::ARCH.to_owned();
    let uname_release = probe_uname_release();
    let cpu_v3_ready = probe_cpu_v3_ready(&arch);
    HostFacts {
        uname_release,
        arch,
        cpu_v3_ready,
    }
}

/// Probes Rattle's unchecked runtime assumptions (Spec 4 §2 / `THREAT_MODEL_DETAILS.md#L236-L249`).
pub fn probe_containment_baseline() -> ContainmentFacts {
    ContainmentFacts {
        seccomp_enforced: probe_linux_seccomp_filter_active(),
        landlock_enforced: false,
        fds_0_1_2_open: probe_fds_0_1_2_open(),
        tracer_pid_zero: probe_tracer_pid_zero(),
        rlimits_within_headroom: probe_rlimits_within_headroom(),
    }
}

fn probe_uname_release() -> String {
    if let Ok(s) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        let t = s.trim();
        if !t.is_empty() {
            return t.to_owned();
        }
    }
    if let Ok(out) = Command::new("uname").arg("-r").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "unknown".to_owned()
}

fn probe_cpu_v3_ready(arch: &str) -> bool {
    if arch != "x86_64" {
        return false;
    }
    let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") else {
        return false;
    };
    let Some(flags_line) = cpuinfo.lines().find(|l| l.starts_with("flags")) else {
        return false;
    };
    let flags: Vec<&str> = flags_line.split_whitespace().collect();
    let has = |f: &str| flags.contains(&f);
    // x86-64-v3 required ISA extensions
    has("avx")
        && has("avx2")
        && has("bmi1")
        && has("bmi2")
        && has("f16c")
        && has("fma")
        && (has("abm") || has("lzcnt"))
        && has("movbe")
        && (has("xsave") || has("osxsave"))
        && has("sse4_2")
        && has("popcnt")
}

fn probe_fds_0_1_2_open() -> bool {
    let base = if Path::new("/proc/self/fd").is_dir() {
        "/proc/self/fd"
    } else if Path::new("/dev/fd").is_dir() {
        "/dev/fd"
    } else {
        return false;
    };
    ["0", "1", "2"]
        .iter()
        .all(|fd| fs::symlink_metadata(format!("{base}/{fd}")).is_ok())
}

fn probe_tracer_pid_zero() -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status
        .lines()
        .find_map(|l| l.strip_prefix("TracerPid:"))
        .map(|rest| rest.trim() == "0")
        .unwrap_or(false)
}

fn probe_linux_seccomp_filter_active() -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp:"))
        .map(|rest| rest.trim() == "2")
        .unwrap_or(false)
}

fn probe_rlimits_within_headroom() -> bool {
    let Ok(limits) = fs::read_to_string("/proc/self/limits") else {
        return false;
    };
    for line in limits.lines() {
        if let Some(rest) = line.strip_prefix("Max stack size") {
            let mut cols = rest.split_whitespace();
            if let Some(soft) = cols.next() {
                if soft == "unlimited" {
                    return true;
                }
                if let Ok(bytes) = soft.parse::<u64>() {
                    return bytes >= 8 * 1024 * 1024;
                }
            }
        }
    }
    false
}

fn get_str<'a>(v: &'a JsonValue, key: &str) -> Result<&'a str, ReceiptError> {
    v.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ReceiptError(format!("missing or non-string field {key:?}")))
}

fn get_bool(v: &JsonValue, key: &str) -> Result<bool, ReceiptError> {
    v.get(key)
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| ReceiptError(format!("missing or non-boolean field {key:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_roundtrip_is_deterministic() {
        let receipt = ExecutionReceipt {
            schema_version: RECEIPT_SCHEMA_VERSION.to_owned(),
            executable_sha256: Sha256Digest::of(b"elf"),
            stdin_sha256: Sha256Digest::of(b"stdin"),
            stdout_sha256: Sha256Digest::of(b"stdout"),
            stdout_bytes: b"stdout".to_vec(),
            core_exit_code: 0,
            containment: ContainmentFacts {
                seccomp_enforced: true,
                landlock_enforced: true,
                fds_0_1_2_open: true,
                tracer_pid_zero: true,
                rlimits_within_headroom: true,
            },
            host: HostFacts {
                uname_release: "6.18.66".to_owned(),
                arch: "x86_64".to_owned(),
                cpu_v3_ready: true,
            },
        };
        let s1 = receipt.to_json_string();
        let parsed = ExecutionReceipt::from_json_str(&s1).expect("parse receipt");
        assert_eq!(parsed, receipt);
        assert_eq!(parsed.to_json_string(), s1);
    }
}
