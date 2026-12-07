use crate::state::{NodeStore, StoredRuntime, StoredSnapshot};
use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use domainry_code_protocol::{
    CreateRuntimeCommand, CreateSnapshotCommand, DeleteRuntimeCommand, DeleteSnapshotCommand,
    InspectRuntimeCommand, InspectSnapshotCommand, NodeId, RUNTIME_BOOTSTRAP_VERSION, Runtime,
    RuntimeBootstrap, RuntimeCodeEventBootstrap, RuntimeCodingAgentBootstrap,
    RuntimeConversationScope, RuntimeGuardBootstrap, RuntimeId, RuntimeLifecycleCommand,
    RuntimeModelBootstrap, RuntimeRepositoryBootstrap, RuntimeStatus, RuntimeUsageBootstrap,
    SafeCheckpoint, Snapshot, SnapshotCommand, SnapshotStatus, StartRuntimeCommand,
    StopRuntimeCommand, UnixMillis, WorkspaceActivity,
};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

const RUNTIME_UID_GID: &str = "10001:10001";
const RUNTIME_PORT: &str = "3000/tcp";
const VOLUME_WORKSPACE_LABEL: &str = "io.domainry.workspace";
const VOLUME_DISK_BYTES_LABEL: &str = "io.domainry.workspace.disk-bytes";
const VOLUME_QUOTA_LABEL: &str = "io.domainry.workspace.quota";

#[derive(Debug, Clone)]
pub struct WorkspaceVolumeConfig {
    driver: String,
    quota_option_template: String,
    options: Vec<String>,
}

impl WorkspaceVolumeConfig {
    pub fn from_args(
        driver: Option<String>,
        quota_option_template: Option<String>,
        options: Vec<String>,
    ) -> Result<Option<Self>> {
        match (driver, quota_option_template) {
            (None, None) => {
                ensure!(
                    options.is_empty(),
                    "--workspace-volume-option requires --workspace-volume-driver"
                );
                Ok(None)
            }
            (Some(driver), Some(quota_option_template)) => {
                ensure!(
                    !driver.trim().is_empty(),
                    "--workspace-volume-driver cannot be empty"
                );
                ensure!(
                    quota_option_template.matches("{bytes}").count() == 1
                        && quota_option_template
                            .split_once('=')
                            .is_some_and(
                                |(key, value)| !key.trim().is_empty() && !value.trim().is_empty()
                            ),
                    "--workspace-volume-quota-option must use key=value syntax and contain exactly one {{bytes}} placeholder"
                );
                ensure!(
                    options.iter().all(|option| {
                        let mut parts = option.splitn(2, '=');
                        parts.next().is_some_and(|key| !key.trim().is_empty())
                            && parts.next().is_some_and(|value| !value.trim().is_empty())
                    }),
                    "--workspace-volume-option must use non-empty key=value syntax"
                );
                Ok(Some(Self {
                    driver,
                    quota_option_template,
                    options,
                }))
            }
            _ => bail!(
                "--workspace-volume-driver and --workspace-volume-quota-option must be configured together"
            ),
        }
    }

    pub fn driver(&self) -> &str {
        &self.driver
    }

    fn quota_option(&self, bytes: u64) -> String {
        self.quota_option_template
            .replace("{bytes}", &bytes.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct RuntimeCommandOutput {
    pub runtime: Runtime,
    pub endpoint: Option<String>,
}

#[async_trait]
pub trait RuntimeDriver: Send + Sync {
    async fn execute(&self, command: RuntimeLifecycleCommand) -> Result<RuntimeCommandOutput>;
    async fn execute_snapshot(&self, command: SnapshotCommand) -> Result<Snapshot>;
    async fn active_runs(&self, runtime_id: &RuntimeId) -> Result<u32>;
    async fn control_endpoint(&self, runtime_id: &RuntimeId) -> Result<String>;
}

pub struct DockerRuntimeDriver {
    store: Arc<NodeStore>,
    node_id: NodeId,
    bind_address: IpAddr,
    advertise_host: String,
    control_advertise_host: String,
    snapshot_dir: PathBuf,
    workspace_volume: Option<WorkspaceVolumeConfig>,
    runtime_sources: Arc<crate::source::RuntimeSources>,
    runtime_guard: Arc<RuntimeGuardBootstrap>,
    runtime_notification: Arc<crate::notification::RuntimeNotification>,
}

impl DockerRuntimeDriver {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<NodeStore>,
        node_id: NodeId,
        bind_address: IpAddr,
        advertise_host: String,
        control_advertise_host: String,
        snapshot_dir: PathBuf,
        workspace_volume: Option<WorkspaceVolumeConfig>,
        runtime_sources: Arc<crate::source::RuntimeSources>,
        runtime_guard: Arc<RuntimeGuardBootstrap>,
        runtime_notification: Arc<crate::notification::RuntimeNotification>,
    ) -> Self {
        Self {
            store,
            node_id,
            bind_address,
            advertise_host,
            control_advertise_host,
            snapshot_dir,
            workspace_volume,
            runtime_sources,
            runtime_guard,
            runtime_notification,
        }
    }

    pub async fn preflight(&self) -> Result<()> {
        docker(&["version", "--format", "{{.Server.Version}}"])
            .await
            .context("Docker daemon is unavailable")?;
        Ok(())
    }

    pub async fn reconcile(&self) -> Result<()> {
        for mut stored in self.store.list_runtimes().await? {
            let inspected = self
                .inspect(InspectRuntimeCommand {
                    command_id: domainry_code_protocol::CommandId(format!(
                        "reconcile_{}",
                        stored.runtime.runtime_id.0
                    )),
                    runtime_id: stored.runtime.runtime_id.clone(),
                })
                .await;
            if let Err(error) = inspected {
                tracing::warn!(
                    runtime_id = %stored.runtime.runtime_id.0,
                    %error,
                    "Runtime reconciliation failed"
                );
                stored.runtime.status = RuntimeStatus::Failed;
                stored.runtime.updated_at = now();
                stored.endpoint = None;
                self.store.save_runtime(&stored).await?;
            }
        }
        Ok(())
    }

    async fn create(&self, command: CreateRuntimeCommand) -> Result<RuntimeCommandOutput> {
        self.validate_lease(&command.lease)?;
        ensure!(
            matches!(
                command.spec.driver,
                domainry_code_protocol::RuntimeDriverKind::Docker
            ),
            "unsupported Runtime driver"
        );
        ensure!(
            command.spec.image.digest.starts_with("sha256:")
                && command.spec.image.digest.len() > "sha256:".len(),
            "Runtime image must be pinned by sha256 digest"
        );
        ensure!(
            !command.spec.image.reference.contains('@'),
            "Runtime image reference and digest must be separate"
        );
        self.store.claim_lease(&command.lease).await?;
        let workspace = safe_component(&command.lease.workspace_id.0)?.to_owned();
        let runtime = safe_component(&command.lease.runtime_id.0)?.to_owned();
        let created_at = now();
        let mut recreate = false;
        let mut stored = match self.store.runtime(&command.lease.runtime_id).await? {
            Some(mut stored) => {
                ensure!(
                    stored.runtime.workspace_id == command.lease.workspace_id,
                    "Runtime create replay targets another Workspace"
                );
                if stored.runtime.spec != command.spec {
                    ensure!(
                        matches!(
                            stored.runtime.status,
                            RuntimeStatus::Stopped | RuntimeStatus::Failed
                        ),
                        "Runtime specification can only change while stopped"
                    );
                    stored.runtime.spec = command.spec;
                    stored.runtime.status = RuntimeStatus::Creating;
                    recreate = true;
                }
                stored.runtime.lease = command.lease.clone();
                stored.runtime.updated_at = created_at;
                self.store.save_runtime(&stored).await?;
                stored
            }
            None => {
                let stored = StoredRuntime {
                    runtime: Runtime {
                        runtime_id: command.lease.runtime_id.clone(),
                        workspace_id: command.lease.workspace_id.clone(),
                        node_id: self.node_id.clone(),
                        spec: command.spec,
                        status: RuntimeStatus::Creating,
                        lease: command.lease,
                        created_at,
                        updated_at: created_at,
                    },
                    container_name: format!("domainry-runtime-{runtime}"),
                    volume_name: format!("domainry-workspace-{workspace}"),
                    secret_key: format!("runtime_secret_{}", uuid::Uuid::now_v7()),
                    endpoint: None,
                    last_checkpoint: None,
                };
                self.store.save_runtime(&stored).await?;
                stored
            }
        };
        if recreate && container_exists(&stored.container_name).await {
            docker(&["rm", "--force", &stored.container_name]).await?;
        }
        if container_exists(&stored.container_name).await {
            return self
                .inspect(InspectRuntimeCommand {
                    command_id: command.command_id,
                    runtime_id: stored.runtime.runtime_id,
                })
                .await;
        }

        let image = format!(
            "{}@{}",
            stored.runtime.spec.image.reference, stored.runtime.spec.image.digest
        );

        docker(&["pull", &image]).await?;
        self.ensure_workspace_volume(&stored).await?;
        docker(&[
            "run",
            "--rm",
            "--user",
            "0:0",
            "--entrypoint",
            "/bin/chown",
            "--mount",
            &format!("type=volume,src={},dst=/workspace", stored.volume_name),
            &image,
            "-R",
            RUNTIME_UID_GID,
            "/workspace",
        ])
        .await?;

        let cpus = format!(
            "{:.3}",
            stored.runtime.spec.resources.cpu_millis as f64 / 1000.0
        );
        let memory = stored.runtime.spec.resources.memory_bytes.to_string();
        let pids = stored.runtime.spec.resources.pids_limit.to_string();
        let mount = format!("type=volume,src={},dst=/workspace", stored.volume_name);
        let published_port = format!("{}::3000", self.bind_address);
        docker(&[
            "create",
            "--name",
            &stored.container_name,
            "--label",
            &format!("io.domainry.workspace={}", stored.runtime.workspace_id.0),
            "--label",
            &format!("io.domainry.runtime={}", stored.runtime.runtime_id.0),
            "--user",
            RUNTIME_UID_GID,
            "--workdir",
            "/workspace",
            "--mount",
            &mount,
            "--publish",
            &published_port,
            "--cpus",
            &cpus,
            "--memory",
            &memory,
            "--pids-limit",
            &pids,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges=true",
            "--add-host",
            "host.docker.internal:host-gateway",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=256m",
            "--env",
            &format!("DOMAINRY_WORKSPACE_ID={}", stored.runtime.workspace_id.0),
            &image,
        ])
        .await
        .with_context(|| {
            format!(
                "failed to create Runtime container {}",
                stored.container_name
            )
        })?;

        stored.runtime.status = RuntimeStatus::Stopped;
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        Ok(output(&stored))
    }

    async fn ensure_workspace_volume(&self, stored: &StoredRuntime) -> Result<()> {
        let disk_bytes = stored.runtime.spec.resources.workspace_disk_bytes;
        if disk_bytes > 0 {
            ensure!(
                self.workspace_volume.is_some(),
                "Workspace requests a hard disk quota but this Node has no quota-capable volume driver"
            );
        }
        if !volume_exists(&stored.volume_name).await {
            let mut arguments = vec![
                "volume".to_string(),
                "create".to_string(),
                "--label".to_string(),
                format!("{VOLUME_WORKSPACE_LABEL}={}", stored.runtime.workspace_id.0),
                "--label".to_string(),
                format!("{VOLUME_DISK_BYTES_LABEL}={disk_bytes}"),
                "--label".to_string(),
                format!(
                    "{VOLUME_QUOTA_LABEL}={}",
                    if disk_bytes > 0 { "hard" } else { "unbounded" }
                ),
            ];
            if let Some(config) = &self.workspace_volume {
                arguments.extend(["--driver".to_string(), config.driver.clone()]);
                for option in &config.options {
                    arguments.extend(["--opt".to_string(), option.clone()]);
                }
                if disk_bytes > 0 {
                    arguments.extend(["--opt".to_string(), config.quota_option(disk_bytes)]);
                }
            }
            arguments.push(stored.volume_name.clone());
            docker_owned(&arguments).await?;
        }
        self.verify_workspace_volume(stored).await
    }

    async fn verify_workspace_volume(&self, stored: &StoredRuntime) -> Result<()> {
        let raw = docker(&[
            "volume",
            "inspect",
            "--format",
            "{{json .}}",
            &stored.volume_name,
        ])
        .await?;
        let inspected: serde_json::Value = serde_json::from_str(&raw)?;
        let driver = inspected
            .get("Driver")
            .and_then(serde_json::Value::as_str)
            .context("Workspace volume has no Docker driver")?;
        let labels = inspected
            .get("Labels")
            .and_then(serde_json::Value::as_object)
            .context("Workspace volume has no ownership labels")?;
        let label = |name: &str| labels.get(name).and_then(serde_json::Value::as_str);
        ensure!(
            label(VOLUME_WORKSPACE_LABEL) == Some(stored.runtime.workspace_id.0.as_str()),
            "Workspace volume belongs to another Workspace"
        );
        let disk_bytes = stored.runtime.spec.resources.workspace_disk_bytes;
        let expected_disk_bytes = disk_bytes.to_string();
        ensure!(
            label(VOLUME_DISK_BYTES_LABEL) == Some(expected_disk_bytes.as_str()),
            "Workspace volume disk quota does not match the Runtime specification"
        );
        ensure!(
            label(VOLUME_QUOTA_LABEL) == Some(if disk_bytes > 0 { "hard" } else { "unbounded" }),
            "Workspace volume quota mode does not match the Runtime specification"
        );
        if let Some(config) = &self.workspace_volume {
            ensure!(
                driver == config.driver,
                "Workspace volume uses a different Docker volume driver"
            );
        }
        Ok(())
    }

    async fn start(&self, command: StartRuntimeCommand) -> Result<RuntimeCommandOutput> {
        self.validate_lease(&command.lease)?;
        self.store.claim_lease(&command.lease).await?;
        let mut stored = self.required(&command.lease.runtime_id).await?;
        let mut running = container_running(&stored.container_name).await;
        let already_ready = running && runtime_activity(&stored).await.is_ok();
        let bootstrap_in_progress =
            running && !already_ready && runtime_bootstrap_consumed(&stored.container_name).await;
        if running && !already_ready && !bootstrap_in_progress {
            docker(&["stop", "--time", "5", &stored.container_name]).await?;
            running = false;
        }
        if !running {
            docker(&["start", &stored.container_name]).await?;
        }
        if !already_ready && !bootstrap_in_progress {
            let repository_requires_credential = command
                .launch
                .repository
                .as_ref()
                .is_some_and(|repository| repository.credential_secret_id.is_some())
                && !runtime_repository_initialized(&stored.container_name).await;
            let sources = self
                .runtime_sources
                .resolve(
                    &command.launch,
                    &stored.runtime.runtime_id.0,
                    repository_requires_credential,
                )
                .await;
            let (coding_agent, model, usage, repository) = match sources {
                Ok(sources) => sources,
                Err(error) => {
                    let _ = docker(&["stop", "--time", "5", &stored.container_name]).await;
                    return Err(error);
                }
            };
            let code_events = self.runtime_notification.bind(&command.launch);
            if let Err(error) = provision_runtime_bootstrap(
                &stored,
                &coding_agent,
                &model,
                &self.runtime_guard,
                &RuntimeConversationScope {
                    tenant_id: command.launch.usage.tenant_id.clone(),
                    organization_id: command.launch.usage.organization_id.clone(),
                    user_id: command.launch.usage.user_id.clone(),
                    role_key: command.launch.usage.role.clone(),
                    workspace_id: command.launch.usage.workspace_id.clone(),
                },
                &usage,
                &code_events,
                repository.as_ref(),
            )
            .await
            {
                let _ = docker(&["stop", "--time", "5", &stored.container_name]).await;
                return Err(error);
            }
        }
        if let Err(error) = wait_runtime_ready(&stored).await {
            let _ = docker(&["stop", "--time", "5", &stored.container_name]).await;
            return Err(error);
        }
        if stored.last_checkpoint.is_some() {
            resume_runtime(&stored).await?;
        }
        stored.endpoint =
            Some(runtime_endpoint(&stored.container_name, &self.advertise_host).await?);
        stored.runtime.status = RuntimeStatus::Ready;
        stored.runtime.lease = command.lease;
        stored.runtime.updated_at = now();
        stored.last_checkpoint = None;
        self.store.save_runtime(&stored).await?;
        Ok(output(&stored))
    }

    async fn stop(&self, command: StopRuntimeCommand) -> Result<RuntimeCommandOutput> {
        self.validate_lease(&command.lease)?;
        self.store.claim_lease(&command.lease).await?;
        let mut stored = self.required(&command.lease.runtime_id).await?;
        let checkpoint = if command.sleep {
            if stored.runtime.status == RuntimeStatus::Stopped {
                Some(
                    stored
                        .last_checkpoint
                        .clone()
                        .context("Stopped Runtime has no safe checkpoint")?,
                )
            } else {
                let checkpoint = self.ensure_sleep_safe(&stored).await?;
                stored.last_checkpoint = Some(checkpoint.clone());
                self.store.save_runtime(&stored).await?;
                Some(checkpoint)
            }
        } else {
            None
        };
        if container_running(&stored.container_name).await {
            if let Err(error) = docker(&["stop", "--time", "20", &stored.container_name]).await {
                if checkpoint.is_some() {
                    if resume_runtime(&stored).await.is_ok() {
                        stored.last_checkpoint = None;
                    }
                    let _ = self.store.save_runtime(&stored).await;
                }
                return Err(error);
            }
        }
        stored.endpoint = None;
        stored.runtime.status = RuntimeStatus::Stopped;
        stored.runtime.lease = command.lease;
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        Ok(output(&stored))
    }

    async fn ensure_sleep_safe(&self, stored: &StoredRuntime) -> Result<SafeCheckpoint> {
        ensure!(
            stored.runtime.status == RuntimeStatus::Ready,
            "Runtime activity cannot be verified before sleep"
        );
        let activity = quiesce_runtime(stored).await?;
        ensure!(
            activity.active_runs == 0,
            "Workspace has an active Run and cannot sleep"
        );
        activity
            .safe_checkpoint
            .context("Runtime did not return a safe checkpoint")
    }

    async fn delete(&self, command: DeleteRuntimeCommand) -> Result<RuntimeCommandOutput> {
        self.validate_lease(&command.lease)?;
        self.store.claim_lease(&command.lease).await?;
        let mut stored = self.required(&command.lease.runtime_id).await?;
        if container_exists(&stored.container_name).await {
            docker(&["rm", "--force", &stored.container_name]).await?;
        }
        stored.endpoint = None;
        stored.runtime.status = RuntimeStatus::Deleting;
        stored.runtime.lease = command.lease;
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        Ok(output(&stored))
    }

    async fn inspect(&self, command: InspectRuntimeCommand) -> Result<RuntimeCommandOutput> {
        let mut stored = self.required(&command.runtime_id).await?;
        let status = docker(&[
            "inspect",
            "--format",
            "{{.State.Status}}",
            &stored.container_name,
        ])
        .await?;
        stored.runtime.status = match status.trim() {
            "running" => RuntimeStatus::Ready,
            "created" | "exited" => RuntimeStatus::Stopped,
            _ => RuntimeStatus::Failed,
        };
        stored.endpoint = if stored.runtime.status == RuntimeStatus::Ready {
            Some(runtime_endpoint(&stored.container_name, &self.advertise_host).await?)
        } else {
            None
        };
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        Ok(output(&stored))
    }

    async fn create_snapshot(&self, command: CreateSnapshotCommand) -> Result<Snapshot> {
        self.validate_lease(&command.lease)?;
        self.store.claim_lease(&command.lease).await?;
        let mut stored = self.required(&command.lease.runtime_id).await?;
        ensure!(
            stored.runtime.status == RuntimeStatus::Stopped,
            "Workspace Runtime must be stopped before creating a snapshot"
        );
        ensure!(
            !container_running(&stored.container_name).await,
            "Workspace Runtime container is still running"
        );
        ensure!(
            stored.last_checkpoint.as_ref() == Some(&command.checkpoint),
            "Snapshot checkpoint does not match the Runtime safe checkpoint"
        );
        stored.runtime.lease = command.lease.clone();
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        let snapshot_id = safe_component(&command.snapshot_id.0)?;
        std::fs::create_dir_all(&self.snapshot_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.snapshot_dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let archive_path = self.snapshot_dir.join(format!("{snapshot_id}.tar"));
        let mut stored_snapshot = match self.store.snapshot(&command.snapshot_id).await? {
            Some(existing) => {
                ensure!(
                    existing.snapshot.workspace_id == command.lease.workspace_id
                        && existing.snapshot.source_node_id == self.node_id
                        && existing.snapshot.checkpoint == command.checkpoint,
                    "snapshot_id was already used for another snapshot"
                );
                ensure!(
                    existing.snapshot.status != SnapshotStatus::Deleted,
                    "snapshot_id refers to a deleted snapshot"
                );
                existing
            }
            None => StoredSnapshot {
                snapshot: Snapshot {
                    snapshot_id: command.snapshot_id,
                    workspace_id: command.lease.workspace_id,
                    source_node_id: self.node_id.clone(),
                    checkpoint: command.checkpoint,
                    status: SnapshotStatus::Creating,
                    content_digest: None,
                    size_bytes: None,
                    created_at: now(),
                },
                archive_path: archive_path.clone(),
            },
        };
        if stored_snapshot.snapshot.status == SnapshotStatus::Ready
            && tokio::fs::try_exists(&stored_snapshot.archive_path).await?
        {
            return Ok(stored_snapshot.snapshot);
        }
        stored_snapshot.archive_path = archive_path.clone();
        stored_snapshot.snapshot.status = SnapshotStatus::Creating;
        self.store.save_snapshot(&stored_snapshot).await?;
        if !tokio::fs::try_exists(&archive_path).await? {
            self.write_snapshot_archive(&stored, &archive_path).await?;
        }
        let (content_digest, size_bytes) = digest_file(&archive_path).await?;
        stored_snapshot.snapshot.status = SnapshotStatus::Ready;
        stored_snapshot.snapshot.content_digest = Some(content_digest);
        stored_snapshot.snapshot.size_bytes = Some(size_bytes);
        self.store.save_snapshot(&stored_snapshot).await?;
        Ok(stored_snapshot.snapshot)
    }

    async fn write_snapshot_archive(&self, stored: &StoredRuntime, path: &Path) -> Result<()> {
        let temporary = path.with_extension(format!("tar.tmp-{}", uuid::Uuid::now_v7()));
        let result = async {
            let mut destination = tokio::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&temporary)
                .await?;
            let image = format!(
                "{}@{}",
                stored.runtime.spec.image.reference, stored.runtime.spec.image.digest
            );
            let mount = format!(
                "type=volume,src={},dst=/workspace,readonly",
                stored.volume_name
            );
            let mut child = Command::new("docker")
                .args([
                    "run",
                    "--rm",
                    "--user",
                    RUNTIME_UID_GID,
                    "--entrypoint",
                    "/bin/tar",
                    "--mount",
                    &mount,
                    &image,
                    "-C",
                    "/workspace",
                    "-cf",
                    "-",
                    ".",
                ])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            let mut stdout = child
                .stdout
                .take()
                .context("Docker stdout is unavailable")?;
            tokio::io::copy(&mut stdout, &mut destination).await?;
            destination.flush().await?;
            destination.sync_all().await?;
            drop(destination);
            let output = child.wait_with_output().await?;
            ensure!(
                output.status.success(),
                "Docker snapshot command failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
            tokio::fs::rename(&temporary, path).await?;
            Ok(())
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&temporary).await;
        }
        result
    }

    async fn delete_snapshot(&self, command: DeleteSnapshotCommand) -> Result<Snapshot> {
        safe_component(&command.snapshot_id.0)?;
        let mut stored = self
            .store
            .snapshot(&command.snapshot_id)
            .await?
            .context("Snapshot does not exist")?;
        if tokio::fs::try_exists(&stored.archive_path).await? {
            tokio::fs::remove_file(&stored.archive_path).await?;
        }
        stored.snapshot.status = SnapshotStatus::Deleted;
        self.store.save_snapshot(&stored).await?;
        Ok(stored.snapshot)
    }

    async fn inspect_snapshot(&self, command: InspectSnapshotCommand) -> Result<Snapshot> {
        let mut stored = self
            .store
            .snapshot(&command.snapshot_id)
            .await?
            .context("Snapshot does not exist")?;
        if stored.snapshot.status == SnapshotStatus::Ready
            && !tokio::fs::try_exists(&stored.archive_path).await?
        {
            stored.snapshot.status = SnapshotStatus::Failed;
            self.store.save_snapshot(&stored).await?;
        }
        Ok(stored.snapshot)
    }

    async fn required(&self, runtime_id: &RuntimeId) -> Result<StoredRuntime> {
        self.store
            .runtime(runtime_id)
            .await?
            .with_context(|| format!("Runtime {} does not exist", runtime_id.0))
    }

    fn validate_lease(&self, lease: &domainry_code_protocol::RuntimeLease) -> Result<()> {
        ensure!(
            lease.node_id == self.node_id,
            "Runtime lease targets another Node"
        );
        ensure!(lease.expires_at.0 > now().0, "Runtime lease has expired");
        safe_component(&lease.workspace_id.0)?;
        safe_component(&lease.runtime_id.0)?;
        Ok(())
    }
}

#[async_trait]
impl RuntimeDriver for DockerRuntimeDriver {
    async fn execute(&self, command: RuntimeLifecycleCommand) -> Result<RuntimeCommandOutput> {
        match command {
            RuntimeLifecycleCommand::Create(command) => self.create(command).await,
            RuntimeLifecycleCommand::Start(command) => self.start(command).await,
            RuntimeLifecycleCommand::Stop(command) => self.stop(command).await,
            RuntimeLifecycleCommand::Delete(command) => self.delete(command).await,
            RuntimeLifecycleCommand::Inspect(command) => self.inspect(command).await,
        }
    }

    async fn execute_snapshot(&self, command: SnapshotCommand) -> Result<Snapshot> {
        match command {
            SnapshotCommand::Create(command) => self.create_snapshot(command).await,
            SnapshotCommand::Delete(command) => self.delete_snapshot(command).await,
            SnapshotCommand::Inspect(command) => self.inspect_snapshot(command).await,
        }
    }

    async fn active_runs(&self, runtime_id: &RuntimeId) -> Result<u32> {
        let stored = self.required(runtime_id).await?;
        ensure!(
            stored.runtime.status == RuntimeStatus::Ready,
            "Runtime is not ready"
        );
        Ok(runtime_activity(&stored).await?.active_runs)
    }

    async fn control_endpoint(&self, runtime_id: &RuntimeId) -> Result<String> {
        let stored = self.required(runtime_id).await?;
        ensure!(
            stored.runtime.status == RuntimeStatus::Ready,
            "Runtime is not ready"
        );
        runtime_endpoint(&stored.container_name, &self.control_advertise_host).await
    }
}

fn output(stored: &StoredRuntime) -> RuntimeCommandOutput {
    RuntimeCommandOutput {
        runtime: stored.runtime.clone(),
        endpoint: stored.endpoint.clone(),
    }
}

fn safe_component(value: &str) -> Result<&str> {
    ensure!(
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "identity contains unsafe characters"
    );
    Ok(value)
}

async fn runtime_endpoint(container_name: &str, advertise_host: &str) -> Result<String> {
    let port = docker(&["port", container_name, RUNTIME_PORT]).await?;
    let address = port
        .lines()
        .next()
        .context("Runtime has no published port mapping")?;
    let port = address
        .rsplit(':')
        .next()
        .context("Runtime port mapping is invalid")?
        .parse::<u16>()
        .context("Runtime host port is invalid")?;
    let host = if advertise_host.contains(':') && !advertise_host.starts_with('[') {
        format!("[{advertise_host}]")
    } else {
        advertise_host.to_string()
    };
    Ok(format!("http://{host}:{port}"))
}

async fn container_exists(container_name: &str) -> bool {
    Command::new("docker")
        .args(["container", "inspect", container_name])
        .output()
        .await
        .is_ok_and(|output| output.status.success())
}

async fn volume_exists(volume_name: &str) -> bool {
    Command::new("docker")
        .args(["volume", "inspect", volume_name])
        .output()
        .await
        .is_ok_and(|output| output.status.success())
}

async fn container_running(container_name: &str) -> bool {
    docker(&["inspect", "--format", "{{.State.Running}}", container_name])
        .await
        .is_ok_and(|running| running == "true")
}

async fn runtime_activity(stored: &StoredRuntime) -> Result<WorkspaceActivity> {
    runtime_activity_request(stored, "", false).await
}

async fn quiesce_runtime(stored: &StoredRuntime) -> Result<WorkspaceActivity> {
    runtime_activity_request(stored, "/quiesce", true).await
}

async fn resume_runtime(stored: &StoredRuntime) -> Result<WorkspaceActivity> {
    runtime_activity_request(stored, "/resume", true).await
}

async fn runtime_activity_request(
    stored: &StoredRuntime,
    suffix: &str,
    post: bool,
) -> Result<WorkspaceActivity> {
    let url = format!(
        "http://127.0.0.1:3000/domainry/v1/workspaces/{}/activity{}",
        stored.runtime.workspace_id.0, suffix
    );
    let activity_token = crate::access::issue_activity(&stored.secret_key, now())?;
    let mut curl_config = format!(
        "fail\nsilent\nshow-error\nmax-time = 5\nurl = \"{url}\"\nheader = \"X-Domainry-Activity-Token: {activity_token}\"\n"
    );
    if post {
        curl_config.push_str("request = \"POST\"\n");
    }
    let output = docker_with_stdin(
        &[
            "exec",
            "--interactive",
            &stored.container_name,
            "curl",
            "--config",
            "-",
        ],
        curl_config.as_bytes(),
    )
    .await?;
    Ok(serde_json::from_str(&output)?)
}

async fn digest_file(path: &Path) -> Result<(String, u64)> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut size = 0_u64;
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
        size = size.saturating_add(read as u64);
    }
    Ok((format!("sha256:{:x}", digest.finalize()), size))
}

#[allow(clippy::too_many_arguments)]
async fn provision_runtime_bootstrap(
    stored: &StoredRuntime,
    coding_agent: &RuntimeCodingAgentBootstrap,
    model: &RuntimeModelBootstrap,
    guard: &RuntimeGuardBootstrap,
    conversation: &RuntimeConversationScope,
    usage: &RuntimeUsageBootstrap,
    code_events: &RuntimeCodeEventBootstrap,
    repository: Option<&RuntimeRepositoryBootstrap>,
) -> Result<()> {
    let bootstrap = serde_json::to_vec(&RuntimeBootstrap {
        version: RUNTIME_BOOTSTRAP_VERSION,
        access_secret: stored.secret_key.clone(),
        coding_agent: coding_agent.clone(),
        model: model.clone(),
        guard: guard.clone(),
        conversation: conversation.clone(),
        usage: usage.clone(),
        code_events: code_events.clone(),
        repository: repository.cloned(),
    })?;
    docker_with_stdin(
        &[
            "exec",
            "--interactive",
            &stored.container_name,
            "sh",
            "-c",
            "rm -f /tmp/domainry-runtime-bootstrap-consumed /tmp/domainry-runtime-bootstrap; umask 077; temporary=/tmp/domainry-runtime-bootstrap.tmp; cat > \"$temporary\"; mv \"$temporary\" /tmp/domainry-runtime-bootstrap",
        ],
        &bootstrap,
    )
    .await?;
    for _ in 0..50 {
        if runtime_bootstrap_consumed(&stored.container_name).await {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    bail!("Runtime did not consume its one-time bootstrap")
}

async fn runtime_bootstrap_consumed(container_name: &str) -> bool {
    docker(&[
        "exec",
        container_name,
        "test",
        "-f",
        "/tmp/domainry-runtime-bootstrap-consumed",
    ])
    .await
    .is_ok()
}

async fn runtime_repository_initialized(container_name: &str) -> bool {
    docker(&["exec", container_name, "test", "-d", "/workspace/.git"])
        .await
        .is_ok()
}

async fn wait_runtime_ready(stored: &StoredRuntime) -> Result<()> {
    let mut last_error = None;
    for _ in 0..60 {
        match runtime_activity(stored).await {
            Ok(_) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("Runtime did not become ready")))
}

async fn docker(args: &[&str]) -> Result<String> {
    let output = Command::new("docker").args(args).output().await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!("Docker command failed: {stderr}");
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

async fn docker_owned(args: &[String]) -> Result<String> {
    let output = Command::new("docker").args(args).output().await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!("Docker command failed: {stderr}");
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

async fn docker_with_stdin(args: &[&str], input: &[u8]) -> Result<String> {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child.stdin.take().context("Docker stdin is unavailable")?;
    stdin.write_all(input).await?;
    drop(stdin);
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!("docker {} failed: {stderr}", args.join(" "));
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

fn now() -> UnixMillis {
    UnixMillis(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64,
    )
}
