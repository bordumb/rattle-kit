//! Kernel & microarchitecture portability probe matrix against `x86-user/docs/CLAIM.md`
//! (Spec 4 Stress #6).

use crate::json::JsonValue;
use crate::receipt::probe_host_facts;
use std::collections::BTreeMap;
use std::fs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelWindowClass {
    /// Linux 6.18.63..=6.18.66 — exact modeled window in `x86-user/docs/CLAIM.md`.
    InModeledWindow,
    /// Linux >= 6.7 outside 6.18.63..=6.18.66 — runs `x86-run` with recorded drift.
    SupportsX86RunWithDrift,
    /// Linux < 6.7 or non-Linux host — cannot run `x86-run` natively.
    UnsupportedForX86Run,
}

impl KernelWindowClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InModeledWindow => "IN_MODELED_6_18_WINDOW",
            Self::SupportsX86RunWithDrift => "SUPPORTS_X86_RUN_WITH_DRIFT",
            Self::UnsupportedForX86Run => "UNSUPPORTED_FOR_X86_RUN",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortabilityReport {
    pub os: String,
    pub arch: String,
    pub uname_release: String,
    pub kernel_parsed: Option<(u32, u32, u32)>,
    pub kernel_window: KernelWindowClass,
    pub cpu_v3_ready: bool,
    pub supports_madv_guard_install: bool,
    pub sysv_shmmax_sufficient: Option<bool>,
    pub notes: Vec<String>,
}

/// Pure classifier for any `(os, arch, uname_release, cpu_v3_ready, shmmax_bytes)` tuple.
pub fn classify_host_portability(
    os: &str,
    arch: &str,
    uname_release: &str,
    cpu_v3_ready: bool,
    shmmax_bytes: Option<u64>,
) -> PortabilityReport {
    let kernel_parsed = if os == "linux" {
        parse_kernel_triplet(uname_release)
    } else {
        None
    };

    let mut notes = Vec::new();
    let kernel_window = match kernel_parsed {
        Some((6, 18, p)) if (63..=66).contains(&p) => KernelWindowClass::InModeledWindow,
        Some((maj, min, _)) if maj > 6 || (maj == 6 && min >= 7) => {
            notes.push(format!(
                "Linux {uname_release} satisfies x86-run (>= 6.7) but drifts from CLAIM.md 6.18.63-6.18.66"
            ));
            KernelWindowClass::SupportsX86RunWithDrift
        }
        Some(_) => {
            notes.push(format!(
                "Linux {uname_release} is older than x86-run minimum (6.7)"
            ));
            KernelWindowClass::UnsupportedForX86Run
        }
        None => {
            notes.push(format!(
                "Host OS '{os}' / arch '{arch}' cannot execute Linux x86-64 ELF or x86-run natively; use offline replay or Linux VM"
            ));
            KernelWindowClass::UnsupportedForX86Run
        }
    };

    // MADV_GUARD_INSTALL landed in Linux 6.13 (`x86-user/docs/CLAIM.md`)
    let supports_madv_guard_install = matches!(
        kernel_parsed,
        Some((maj, min, _)) if maj > 6 || (maj == 6 && min >= 13)
    );
    if os == "linux" && !supports_madv_guard_install {
        notes.push(
            "Kernel < 6.13 lacks MADV_GUARD_INSTALL (used by CLAIM.md guard-page scenarios)"
                .to_owned(),
        );
    }

    if arch != "x86_64" || !cpu_v3_ready {
        notes.push(format!(
            "CPU/arch ({arch}, v3_ready={cpu_v3_ready}) does not meet x86-64-v3 baseline (AVX2/FMA/BMI1/BMI2)"
        ));
    }

    // x86-run requires ~5.1 GiB SysV shm headroom
    const FIVE_POINT_ONE_GIB: u64 = 5_476_083_302;
    let sysv_shmmax_sufficient = shmmax_bytes.map(|b| b >= FIVE_POINT_ONE_GIB);
    if sysv_shmmax_sufficient == Some(false) {
        notes.push(
            "kernel.shmmax < 5.1 GiB: x86-run may fail allocating guest address space".to_owned(),
        );
    }

    PortabilityReport {
        os: os.to_owned(),
        arch: arch.to_owned(),
        uname_release: uname_release.to_owned(),
        kernel_parsed,
        kernel_window,
        cpu_v3_ready,
        supports_madv_guard_install,
        sysv_shmmax_sufficient,
        notes,
    }
}

/// Probes the live host and classifies its Rattle/x86-run portability posture.
pub fn probe_current_host_portability() -> PortabilityReport {
    let host = probe_host_facts();
    let shmmax = fs::read_to_string("/proc/sys/kernel/shmmax")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    classify_host_portability(
        std::env::consts::OS,
        &host.arch,
        &host.uname_release,
        host.cpu_v3_ready,
        shmmax,
    )
}

impl PortabilityReport {
    pub fn to_json_string(&self) -> String {
        let mut root = BTreeMap::new();
        root.insert(
            "schema_version".to_owned(),
            JsonValue::String("rattle-portability-probe/v1".to_owned()),
        );
        root.insert("os".to_owned(), JsonValue::String(self.os.clone()));
        root.insert("arch".to_owned(), JsonValue::String(self.arch.clone()));
        root.insert(
            "uname_release".to_owned(),
            JsonValue::String(self.uname_release.clone()),
        );
        root.insert(
            "kernel_window".to_owned(),
            JsonValue::String(self.kernel_window.as_str().to_owned()),
        );
        root.insert(
            "cpu_v3_ready".to_owned(),
            JsonValue::Bool(self.cpu_v3_ready),
        );
        root.insert(
            "supports_madv_guard_install".to_owned(),
            JsonValue::Bool(self.supports_madv_guard_install),
        );
        root.insert(
            "sysv_shmmax_sufficient".to_owned(),
            match self.sysv_shmmax_sufficient {
                Some(b) => JsonValue::Bool(b),
                None => JsonValue::Null,
            },
        );
        root.insert(
            "notes".to_owned(),
            JsonValue::Array(self.notes.iter().cloned().map(JsonValue::String).collect()),
        );
        JsonValue::Object(root).to_pretty_string()
    }
}

fn parse_kernel_triplet(release: &str) -> Option<(u32, u32, u32)> {
    let mut parts = release.split('.');
    let maj = parts.next()?.parse::<u32>().ok()?;
    let min = parts.next()?.parse::<u32>().ok()?;
    let patch_raw = parts.next()?;
    let patch_digits: String = patch_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let patch = patch_digits.parse::<u32>().ok()?;
    Some((maj, min, patch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_linux_6_18_fly_6_12_old_6_6_and_macos() {
        let r_618 = classify_host_portability("linux", "x86_64", "6.18.66", true, Some(u64::MAX));
        assert_eq!(r_618.kernel_window, KernelWindowClass::InModeledWindow);
        assert!(r_618.supports_madv_guard_install);
        assert_eq!(r_618.sysv_shmmax_sufficient, Some(true));
        assert!(r_618.notes.is_empty());

        let r_fly =
            classify_host_portability("linux", "x86_64", "6.12.122-fly", true, Some(u64::MAX));
        assert_eq!(
            r_fly.kernel_window,
            KernelWindowClass::SupportsX86RunWithDrift
        );
        assert!(!r_fly.supports_madv_guard_install);

        let r_old = classify_host_portability("linux", "x86_64", "6.6.10", true, Some(1024));
        assert_eq!(
            r_old.kernel_window,
            KernelWindowClass::UnsupportedForX86Run
        );
        assert_eq!(r_old.sysv_shmmax_sufficient, Some(false));

        let r_mac = classify_host_portability("macos", "aarch64", "24.3.0", false, None);
        assert_eq!(
            r_mac.kernel_window,
            KernelWindowClass::UnsupportedForX86Run
        );
    }
}
