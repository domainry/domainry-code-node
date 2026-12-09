use crate::docker::RuntimeVolumeConfig;
use praxis_protocol::{
    CpuArchitecture, NodeCapabilities, NodeResources, OperatingSystem, RuntimeDriverKind,
};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

pub fn collect(
    data_dir: &Path,
    runtime_volume: Option<&RuntimeVolumeConfig>,
    signed_message_admission: bool,
) -> NodeCapabilities {
    let cpu_total_millis = std::thread::available_parallelism()
        .map(|count| count.get() as u64 * 1000)
        .unwrap_or(1000);
    let (memory_total_bytes, memory_available_bytes) = memory();
    let (disk_total_bytes, disk_available_bytes) = disk(data_dir);
    let mut labels = BTreeMap::new();
    if let Some(config) = runtime_volume {
        labels.insert(
            "io.praxis.runtime-volume-hard-quota".to_string(),
            "true".to_string(),
        );
        labels.insert(
            "io.praxis.runtime-volume-driver".to_string(),
            config.driver().to_string(),
        );
    }
    if signed_message_admission {
        labels.insert(
            "io.praxis.runtime-message-admission".to_string(),
            "signed-artifact-v1".to_string(),
        );
    }
    NodeCapabilities {
        operating_system: operating_system(),
        architecture: architecture(),
        runtime_drivers: vec![RuntimeDriverKind::Docker],
        resources: NodeResources {
            cpu_total_millis,
            cpu_available_millis: cpu_total_millis,
            memory_total_bytes,
            memory_available_bytes,
            disk_total_bytes,
            disk_available_bytes,
        },
        max_active_runtimes: u32::try_from((cpu_total_millis / 1000).clamp(1, 1024))
            .unwrap_or(1024),
        supports_persistent_volumes: true,
        supports_snapshots: true,
        supports_migration_source: false,
        supports_migration_target: false,
        supports_direct_connection: true,
        supports_encrypted_relay: true,
        labels,
    }
}

fn operating_system() -> OperatingSystem {
    if cfg!(target_os = "macos") {
        OperatingSystem::Macos
    } else if cfg!(target_os = "windows") {
        OperatingSystem::Windows
    } else {
        OperatingSystem::Linux
    }
}

fn architecture() -> CpuArchitecture {
    if cfg!(target_arch = "aarch64") {
        CpuArchitecture::Aarch64
    } else {
        CpuArchitecture::X86_64
    }
}

fn memory() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let contents = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let value = |name: &str| {
            contents
                .lines()
                .find(|line| line.starts_with(name))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0)
                * 1024
        };
        return (value("MemTotal:"), value("MemAvailable:"));
    }
    #[cfg(target_os = "macos")]
    {
        let total = command_number("sysctl", &["-n", "hw.memsize"]);
        return (total, total);
    }
    #[cfg(target_os = "windows")]
    {
        let (total, available) = powershell_numbers(
            "$os=Get-CimInstance Win32_OperatingSystem; [Console]::WriteLine($os.TotalVisibleMemorySize); [Console]::WriteLine($os.FreePhysicalMemory)",
            None,
        );
        return (total.saturating_mul(1024), available.saturating_mul(1024));
    }
    #[allow(unreachable_code)]
    (0, 0)
}

#[cfg(not(target_os = "windows"))]
fn disk(path: &Path) -> (u64, u64) {
    let output = Command::new("df").arg("-k").arg(path).output();
    let Ok(output) = output else {
        return (0, 0);
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let Some(line) = text.lines().last() else {
        return (0, 0);
    };
    let fields = line.split_whitespace().collect::<Vec<_>>();
    if fields.len() < 4 {
        return (0, 0);
    }
    let total = fields[1].parse::<u64>().unwrap_or(0) * 1024;
    let available = fields[3].parse::<u64>().unwrap_or(0) * 1024;
    (total, available)
}

#[cfg(target_os = "windows")]
fn disk(path: &Path) -> (u64, u64) {
    powershell_numbers(
        "$item=Get-Item -LiteralPath $env:PRAXIS_CAPABILITY_PATH; $drive=Get-PSDrive -Name $item.PSDrive.Name; [Console]::WriteLine($drive.Used + $drive.Free); [Console]::WriteLine($drive.Free)",
        Some(path),
    )
}

#[cfg(target_os = "windows")]
fn powershell_numbers(script: &str, path: Option<&Path>) -> (u64, u64) {
    let mut command = Command::new("powershell.exe");
    command.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    if let Some(path) = path {
        command.env("PRAXIS_CAPABILITY_PATH", path);
    }
    let Ok(output) = command.output() else {
        return (0, 0);
    };
    if !output.status.success() {
        return (0, 0);
    }
    let output = String::from_utf8_lossy(&output.stdout);
    let mut values = output
        .lines()
        .filter_map(|line| line.trim().parse::<u64>().ok());
    (values.next().unwrap_or(0), values.next().unwrap_or(0))
}

#[cfg(target_os = "macos")]
fn command_number(command: &str, args: &[&str]) -> u64 {
    Command::new(command)
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0)
}
