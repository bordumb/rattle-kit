//! Dual oracle runner (`x86-run` Lean model vs. isolated native x86-64 Linux)
//! plus optional 3-way compiler oracle hooks and sandbox hygiene checks.
//!
//! `x86-run` CLI flags verified directly from `x86-model/x86-run/X86Run/Run/Main.lean:26-36`:
//!   `--box DIR`, `--seed N`, `--stack MiB`, `--threads N`, `--cpus N`, `--chip`, `--count`
//!   (NEVER `--net`).

use crate::sha256::Sha256Digest;
use crate::types::{
    FuzzCase, FuzzError, HostFingerprint, KernelProfile, LaunchManifest, ObservedExecutionSummary,
    SandboxMode, TerminationKind,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Pluggable execution oracle interface (one of the few justified traits per AGENTS.md Rule 2).
pub trait OracleBackend {
    fn host_fingerprint(&self) -> HostFingerprint;
    fn run_native(&self, case: &FuzzCase) -> Result<ObservedExecutionSummary, FuzzError>;
    fn run_model(&self, case: &FuzzCase, seed: u64) -> Result<ObservedExecutionSummary, FuzzError>;

    /// Optional 3-way compiler tier hooks (MIR interpreter & O3 binary).
    fn run_mir(&self, _case: &FuzzCase) -> Result<Option<ObservedExecutionSummary>, FuzzError> {
        Ok(None)
    }
    fn run_o3(&self, _case: &FuzzCase) -> Result<Option<ObservedExecutionSummary>, FuzzError> {
        Ok(None)
    }
}

/// Live x86-64 Linux oracle executing binaries on real Linux and `x86-run`.
#[derive(Debug, Clone)]
pub struct LiveLinuxOracle {
    pub x86_run_bin: PathBuf,
    pub work_root: PathBuf,
    pub fingerprint: HostFingerprint,
}

impl LiveLinuxOracle {
    pub fn new(
        x86_run_bin: PathBuf,
        work_root: PathBuf,
        kernel_profile: KernelProfile,
        sandbox_mode: SandboxMode,
    ) -> Result<Self, FuzzError> {
        if !x86_run_bin.is_file() {
            return Err(FuzzError::InputOrEnv(format!(
                "x86-run binary not found at {}",
                x86_run_bin.display()
            )));
        }
        verify_sandbox_posture(sandbox_mode)?;
        let fingerprint = probe_host_fingerprint(kernel_profile, sandbox_mode);
        if fingerprint.arch != "x86_64" {
            return Err(FuzzError::InputOrEnv(format!(
                "live x86-run oracle requires x86_64 Linux (detected arch='{}')",
                fingerprint.arch
            )));
        }
        fs::create_dir_all(&work_root).map_err(|e| {
            FuzzError::Infra(format!(
                "failed to create work_root {}: {e}",
                work_root.display()
            ))
        })?;
        Ok(Self {
            x86_run_bin,
            work_root,
            fingerprint,
        })
    }

    /// Builds exact `x86-run` argument vector matching `X86Run/Run/Main.lean:26-36`.
    pub fn build_x86_run_args(
        launch: &LaunchManifest,
        box_dir: &Path,
        elf_path: &Path,
        seed: u64,
    ) -> Vec<String> {
        let mut args = vec![
            "--box".to_owned(),
            box_dir.display().to_string(),
            "--seed".to_owned(),
            seed.to_string(),
            "--stack".to_owned(),
            launch.stack_mib.max(1).to_string(),
            "--threads".to_owned(),
            launch.threads.max(1).to_string(),
            "--cpus".to_owned(),
            launch.cpus.max(1).to_string(),
            "--count".to_owned(),
        ];
        if launch.use_chip {
            args.push("--chip".to_owned());
        }
        // SECURITY: Never pass `--net` to x86-run (Spec 3 §4).
        args.push(elf_path.display().to_string());
        args.extend(launch.argv.iter().cloned());
        args
    }
}

impl OracleBackend for LiveLinuxOracle {
    fn host_fingerprint(&self) -> HostFingerprint {
        self.fingerprint.clone()
    }

    fn run_native(&self, case: &FuzzCase) -> Result<ObservedExecutionSummary, FuzzError> {
        let stage = stage_case_dir(&self.work_root, &format!("native_{}", case.id), case)?;
        let elf_path = stage.join("program.elf");
        let box_dir = stage.join("box");

        // Disable ASLR via `setarch x86_64 -R` when requested (preserves CLAIM.md U7 without ptrace).
        let mut cmd = if case.launch.addr_no_randomize && command_exists("setarch") {
            let mut c = Command::new("setarch");
            c.args(["x86_64", "-R"]).arg(&elf_path);
            c
        } else {
            Command::new(&elf_path)
        };
        cmd.args(&case.launch.argv)
            .current_dir(&box_dir)
            .env_clear();
        for (k, v) in &case.launch.envp {
            cmd.env(k, v);
        }
        cmd.env("TMPDIR", &box_dir);

        let oes = run_with_timeout(cmd, &case.stdin, &box_dir, case.launch.timeout_ms_native, false)?;
        let _ = fs::remove_dir_all(&stage);
        Ok(oes)
    }

    fn run_model(&self, case: &FuzzCase, seed: u64) -> Result<ObservedExecutionSummary, FuzzError> {
        let stage = stage_case_dir(&self.work_root, &format!("model_{}_{seed}", case.id), case)?;
        let elf_path = stage.join("program.elf");
        let box_dir = stage.join("box");

        let args = Self::build_x86_run_args(&case.launch, &box_dir, &elf_path, seed);
        let mut cmd = Command::new(&self.x86_run_bin);
        cmd.args(&args).current_dir(&box_dir).env_clear();
        for (k, v) in &case.launch.envp {
            cmd.env(k, v);
        }
        cmd.env("TMPDIR", &box_dir);

        let oes = run_with_timeout(cmd, &case.stdin, &box_dir, case.launch.timeout_ms_model, true)?;
        let _ = fs::remove_dir_all(&stage);
        Ok(oes)
    }
}

/// Checks whether the current process is inside a container/VM when required by `--sandbox`.
pub fn verify_sandbox_posture(mode: SandboxMode) -> Result<(), FuzzError> {
    match mode {
        SandboxMode::UnconfinedIUnderstandRisk => Ok(()),
        SandboxMode::Container => {
            let in_container = Path::new("/.dockerenv").exists()
                || Path::new("/run/.containerenv").exists()
                || fs::read_to_string("/proc/1/cgroup")
                    .map(|c| {
                        c.contains("docker")
                            || c.contains("containerd")
                            || c.contains("kubepods")
                            || c.contains("podman")
                    })
                    .unwrap_or(false)
                || std::env::var("RATTLE_DIFF_FUZZ_SANDBOX_CONTAINER").is_ok();
            if !in_container {
                return Err(FuzzError::InputOrEnv(
                    "--sandbox container requested, but no container runtime marker (/.dockerenv, /run/.containerenv, cgroup) detected. Run inside the Docker harness or pass --sandbox unconfined-i-understand-risk.".to_owned(),
                ));
            }
            Ok(())
        }
        SandboxMode::Vm => {
            let is_vm = fs::read_to_string("/proc/cpuinfo")
                .map(|c| c.contains("hypervisor"))
                .unwrap_or(false)
                || std::env::var("RATTLE_DIFF_FUZZ_SANDBOX_VM").is_ok();
            if !is_vm {
                return Err(FuzzError::InputOrEnv(
                    "--sandbox vm requested, but no hypervisor/VM marker detected.".to_owned(),
                ));
            }
            Ok(())
        }
    }
}

/// Probes host OS/CPU metadata for `repro.json` and `ERRATA.md` triage.
pub fn probe_host_fingerprint(
    kernel_profile: KernelProfile,
    sandbox_mode: SandboxMode,
) -> HostFingerprint {
    let uname_release = run_capture("uname", &["-r"]).unwrap_or_else(|| "unknown".to_owned());
    let arch = run_capture("uname", &["-m"]).unwrap_or_else(|| std::env::consts::ARCH.to_owned());

    let mut cpu_vendor = "unknown".to_owned();
    let mut cpu_model_name = "unknown".to_owned();
    let mut cpu_flags_subset = Vec::new();
    let mut microcode_rev = "unknown".to_owned();

    if let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") {
        for line in cpuinfo.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                match key {
                    "vendor_id" if cpu_vendor == "unknown" => cpu_vendor = val.to_owned(),
                    "model name" if cpu_model_name == "unknown" => cpu_model_name = val.to_owned(),
                    "microcode" if microcode_rev == "unknown" => microcode_rev = val.to_owned(),
                    "flags" if cpu_flags_subset.is_empty() => {
                        for interesting in [
                            "avx2",
                            "fma",
                            "bmi1",
                            "bmi2",
                            "avx512f",
                            "avx512vbmi2",
                            "avx512vnni",
                            "avx512vpopcntdq",
                        ] {
                            if val.split_whitespace().any(|f| f == interesting) {
                                cpu_flags_subset.push(interesting.to_owned());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    HostFingerprint {
        uname_release,
        arch,
        cpu_vendor,
        cpu_model_name,
        cpu_flags_subset,
        microcode_rev,
        kernel_profile,
        sandbox_mode,
    }
}

/// Counts active System V shared memory segments via `ipcs -m` (returns None on non-Linux/unavailable).
pub fn count_sysv_shm_segments() -> Option<usize> {
    let out = Command::new("ipcs").arg("-m").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let count = text
        .lines()
        .filter(|l| l.trim_start().starts_with("0x"))
        .count();
    Some(count)
}

/// Deterministic SHA-256 digest of all files in a `--box` directory tree.
pub fn hash_box_tree(box_dir: &Path) -> Result<Sha256Digest, FuzzError> {
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    collect_box_files(box_dir, box_dir, &mut files)?;
    let mut acc = Vec::new();
    for (rel, bytes) in files {
        acc.extend_from_slice(rel.as_bytes());
        acc.push(0);
        acc.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        acc.extend_from_slice(&bytes);
    }
    Ok(Sha256Digest::of(&acc))
}

fn collect_box_files(
    dir: &Path,
    base: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), FuzzError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| FuzzError::Infra(format!("read_dir {}: {e}", dir.display())))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_box_files(&p, base, out)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(base)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let data =
                fs::read(&p).map_err(|e| FuzzError::Infra(format!("read {}: {e}", p.display())))?;
            out.insert(rel, data);
        }
    }
    Ok(())
}

fn stage_case_dir(root: &Path, tag: &str, case: &FuzzCase) -> Result<PathBuf, FuzzError> {
    let dir = root.join(tag);
    let _ = fs::remove_dir_all(&dir);
    let box_dir = dir.join("box");
    fs::create_dir_all(&box_dir)
        .map_err(|e| FuzzError::Infra(format!("mkdir {}: {e}", box_dir.display())))?;

    let elf_path = dir.join("program.elf");
    fs::write(&elf_path, &case.elf_bytes)
        .map_err(|e| FuzzError::Infra(format!("write elf: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&elf_path, fs::Permissions::from_mode(0o755));
    }

    for (rel, content) in &case.box_init {
        let dest = box_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| FuzzError::Infra(format!("mkdir box parent: {e}")))?;
        }
        fs::write(&dest, content).map_err(|e| FuzzError::Infra(format!("write box file: {e}")))?;
    }
    Ok(dir)
}

fn run_with_timeout(
    mut cmd: Command,
    stdin_bytes: &[u8],
    box_dir: &Path,
    timeout_ms: u64,
    is_x86_run: bool,
) -> Result<ObservedExecutionSummary, FuzzError> {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| FuzzError::Infra(format!("failed to spawn process: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(50));
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(FuzzError::Infra(format!("wait error: {e}"))),
        }
    };

    let box_hash = hash_box_tree(box_dir)?;
    let Some(_st) = status else {
        return Ok(ObservedExecutionSummary::from_raw(
            TerminationKind::TimedOut,
            Vec::new(),
            Vec::new(),
            box_hash,
            None,
        ));
    };

    let output = child
        .wait_with_output()
        .map_err(|e| FuzzError::Infra(format!("wait_with_output: {e}")))?;
    let term = decode_termination(&output.status, is_x86_run);

    // If `--count` printed an instruction count on stderr for x86-run, extract it cleanly.
    let (stderr_clean, insn_count) = if is_x86_run {
        strip_x86_run_count(&output.stderr)
    } else {
        (output.stderr, None)
    };

    Ok(ObservedExecutionSummary::from_raw(
        term,
        output.stdout,
        stderr_clean,
        box_hash,
        insn_count,
    ))
}

fn decode_termination(status: &std::process::ExitStatus, is_x86_run: bool) -> TerminationKind {
    if let Some(code) = status.code() {
        if is_x86_run && code == 125 {
            TerminationKind::RunnerStopped125
        } else {
            TerminationKind::Exited(code)
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if let Some(sig) = status.signal() {
                return TerminationKind::Signaled(sig);
            }
        }
        TerminationKind::Signaled(9)
    }
}

fn strip_x86_run_count(stderr: &[u8]) -> (Vec<u8>, Option<u64>) {
    let text = String::from_utf8_lossy(stderr);
    let mut kept = Vec::new();
    let mut count = None;
    for line in text.lines() {
        let parsed = line
            .strip_prefix("x86-run: ")
            .and_then(|s| s.strip_suffix(" steps"))
            .or_else(|| line.strip_suffix(" instructions"))
            .and_then(|s| s.trim().parse::<u64>().ok());
        if let Some(n) = parsed {
            count = Some(n);
            continue;
        }
        kept.push(line);
    }
    if count.is_some() {
        let joined = if kept.is_empty() {
            String::new()
        } else {
            format!("{}\n", kept.join("\n"))
        };
        (joined.into_bytes(), count)
    } else {
        (stderr.to_vec(), None)
    }
}

fn command_exists(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_capture(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_run_args_match_main_lean_and_never_pass_net() {
        let launch = LaunchManifest {
            stack_mib: 4,
            threads: 2,
            cpus: 2,
            use_chip: true,
            argv: vec!["--flag".to_owned(), "val".to_owned()],
            ..LaunchManifest::default()
        };

        let args = LiveLinuxOracle::build_x86_run_args(
            &launch,
            Path::new("/tmp/box"),
            Path::new("/tmp/prog.elf"),
            42,
        );
        assert!(args.windows(2).any(|w| w == ["--box", "/tmp/box"]));
        assert!(args.windows(2).any(|w| w == ["--seed", "42"]));
        assert!(args.windows(2).any(|w| w == ["--stack", "4"]));
        assert!(args.contains(&"--chip".to_owned()));
        assert!(args.contains(&"--count".to_owned()));
        assert!(!args.contains(&"--net".to_owned()));
    }

    #[test]
    fn strips_real_x86_run_count_stderr_line() {
        let (clean, count) = strip_x86_run_count(b"x86-run: 24939 steps\n");
        assert!(clean.is_empty());
        assert_eq!(count, Some(24939));

        let (clean2, count2) = strip_x86_run_count(b"guest err\nx86-run: 42 steps\n");
        assert_eq!(clean2, b"guest err\n");
        assert_eq!(count2, Some(42));
    }
}
