use crate::docker::RuntimeDriver;
use crate::state::NodeStore;
use anyhow::Result;
use domainry_code_protocol::RuntimeStatus;
use std::sync::Arc;
use std::time::Duration;
#[cfg(not(target_os = "windows"))]
use tokio::process::{Child, Command};

pub async fn monitor(store: Arc<NodeStore>, driver: Arc<dyn RuntimeDriver>) {
    let mut inhibitor = HostSleepInhibitor::default();
    loop {
        let required = match active_run_exists(&store, &driver).await {
            Ok(required) => required,
            Err(error) => {
                tracing::warn!(%error, "Failed to inspect Runtime activity for host sleep");
                true
            }
        };
        if let Err(error) = inhibitor.set_required(required).await {
            tracing::warn!(%error, "Failed to update host sleep inhibition");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn active_run_exists(store: &NodeStore, driver: &Arc<dyn RuntimeDriver>) -> Result<bool> {
    for stored in store.list_runtimes().await? {
        if stored.runtime.status == RuntimeStatus::Ready
            && driver.active_runs(&stored.runtime.runtime_id).await? > 0
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Default)]
#[cfg(not(target_os = "windows"))]
struct HostSleepInhibitor {
    child: Option<Child>,
}

#[cfg(not(target_os = "windows"))]
impl HostSleepInhibitor {
    async fn set_required(&mut self, required: bool) -> Result<()> {
        if let Some(child) = &mut self.child {
            if child.try_wait()?.is_none() {
                if required {
                    return Ok(());
                }
                child.kill().await?;
            }
            self.child = None;
        }
        if required {
            self.child = inhibitor_command()
                .map(|mut command| {
                    command.kill_on_drop(true);
                    command.spawn()
                })
                .transpose()?;
        }
        Ok(())
    }
}

#[cfg(not(target_os = "windows"))]
fn inhibitor_command() -> Option<Command> {
    #[cfg(target_os = "macos")]
    {
        let mut command = Command::new("caffeinate");
        command.args(["-d", "-i", "-m", "-s"]);
        return Some(command);
    }
    #[cfg(target_os = "linux")]
    {
        let mut command = Command::new("systemd-inhibit");
        command.args([
            "--what=sleep",
            "--who=Domainry Code Node",
            "--why=An Agent Run is active",
            "--mode=block",
            "sleep",
            "infinity",
        ]);
        return Some(command);
    }
    #[allow(unreachable_code)]
    None
}

#[cfg(target_os = "windows")]
struct HostSleepInhibitor {
    sender: std::sync::mpsc::Sender<bool>,
}

#[cfg(target_os = "windows")]
impl Default for HostSleepInhibitor {
    fn default() -> Self {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || windows_power_worker(receiver));
        Self { sender }
    }
}

#[cfg(target_os = "windows")]
impl HostSleepInhibitor {
    async fn set_required(&mut self, required: bool) -> Result<()> {
        self.sender
            .send(required)
            .map_err(|_| anyhow::anyhow!("Windows power worker stopped"))
    }
}

#[cfg(target_os = "windows")]
fn windows_power_worker(receiver: std::sync::mpsc::Receiver<bool>) {
    use windows::Win32::System::Power::{
        ES_CONTINUOUS, ES_SYSTEM_REQUIRED, SetThreadExecutionState,
    };

    let mut current = false;
    while let Ok(required) = receiver.recv() {
        if required == current {
            continue;
        }
        let flags = if required {
            ES_CONTINUOUS | ES_SYSTEM_REQUIRED
        } else {
            ES_CONTINUOUS
        };
        if unsafe { SetThreadExecutionState(flags) }.0 == 0 {
            tracing::warn!("Windows rejected the host sleep inhibition update");
        } else {
            current = required;
        }
    }
    if current {
        unsafe {
            SetThreadExecutionState(ES_CONTINUOUS);
        }
    }
}
