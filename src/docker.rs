use crate::artifact_upload::ArtifactUploader;
use crate::egress::{EgressPolicyStore, RuntimeEgressGrant};
use crate::state::{NodeStore, StoredRuntime, StoredSnapshot};
use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use praxis_protocol::{
    CreateRuntimeCommand, CreateSnapshotCommand, DeleteRuntimeCommand, DeleteSnapshotCommand,
    InspectRuntimeCommand, InspectSnapshotCommand, NodeId, RUNTIME_BOOTSTRAP_VERSION,
    RenewRuntimeLeaseCommand, Runtime, RuntimeBootstrap, RuntimeId, RuntimeLaunchReceipt,
    RuntimeLifecycleCommand, RuntimePrincipalAccess, RuntimeResources, RuntimeSpec, RuntimeStatus,
    SafeCheckpoint, Snapshot, SnapshotCommand, SnapshotStatus, StartRuntimeCommand,
    StopRuntimeCommand, UnixMillis, WorkspaceActivity,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use zeroize::{Zeroize, Zeroizing};

const RUNTIME_UID_GID: &str = "10001:10001";
const RUNTIME_PORT: &str = "3000/tcp";
const RUNTIME_ADMISSION_TRUST_BUNDLE_PATH: &str = "/run/praxis/admission-trust-bundle.json";
const RUNTIME_SECCOMP_PROFILE: &str = "seccomp=builtin";
const RUNTIME_SECURITY_PROFILE_REVISION: &str = "runtime-security-v1";
const RUNTIME_NETWORK_POLICY_REVISION: &str = "runtime-network-v1";
const RUNTIME_TMPFS: &str = "/tmp:rw,noexec,nosuid,nodev,size=256m";
const RUNTIME_CORE_ULIMIT: &str = "core=0";
const RUNTIME_NOFILE_ULIMIT: &str = "nofile=4096:4096";
const OWNER_VOLUME_MOUNT: &str = "/owner";
const RUNTIME_WORKSPACES_PATH: &str = "/workspaces";
const RUNTIME_STATE_PATH: &str = "/var/lib/praxis";
const RUNTIME_HOME_PATH: &str = "/home/praxis";
const RUNTIME_OWNER_LABEL: &str = "io.praxis.runtime-owner";
const RUNTIME_ID_LABEL: &str = "io.praxis.runtime";
const VOLUME_OWNER_LABEL: &str = "io.praxis.runtime-owner";
const VOLUME_DISK_BYTES_LABEL: &str = "io.praxis.runtime.volume-bytes";
const VOLUME_QUOTA_LABEL: &str = "io.praxis.runtime.volume-quota";
const NETWORK_INTER_CONTAINER_OPTION: &str = "com.docker.network.bridge.enable_icc";
const NETWORK_HOST_BINDING_OPTION: &str = "com.docker.network.bridge.host_binding_ipv4";
const EGRESS_BROKER_CONTAINER: &str = "praxis-runtime-egress";
const EGRESS_BROKER_ALIAS: &str = "praxis-egress";
const EGRESS_OUTBOUND_NETWORK: &str = "praxis-egress-outbound";
const EGRESS_POLICY_CONTAINER_PATH: &str = "/run/praxis-egress/policy.json";
const EGRESS_PROXY_URL: &str = "http://praxis-egress:32100";
const EGRESS_NO_PROXY: &str = "127.0.0.1,localhost";
const EGRESS_BROKER_LABEL: &str = "io.praxis.egress-broker";
const DEVELOPMENT_GATEWAY_ALIAS: &str = "praxis-model";
const DEVELOPMENT_GIT_BROKER_ALIAS: &str = "praxis-git-broker";
const DEVELOPMENT_IDENTITY_ALIAS: &str = "praxis-identity";

pub struct RuntimeEgressConfig {
    broker_image: String,
    policy: EgressPolicyStore,
}

impl RuntimeEgressConfig {
    pub fn from_args(
        data_dir: &Path,
        broker_image: String,
        destinations: Vec<String>,
    ) -> Result<Self> {
        validate_pinned_image(&broker_image)?;
        Ok(Self {
            broker_image,
            policy: EgressPolicyStore::open(data_dir, &destinations)?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct RuntimeVolumeConfig {
    driver: String,
    quota_option_template: String,
    options: Vec<String>,
}

impl RuntimeVolumeConfig {
    pub fn from_args(
        driver: Option<String>,
        quota_option_template: Option<String>,
        options: Vec<String>,
    ) -> Result<Option<Self>> {
        match (driver, quota_option_template) {
            (None, None) => {
                ensure!(
                    options.is_empty(),
                    "--runtime-volume-option requires --runtime-volume-driver"
                );
                Ok(None)
            }
            (Some(driver), Some(quota_option_template)) => {
                ensure!(
                    !driver.trim().is_empty(),
                    "--runtime-volume-driver cannot be empty"
                );
                ensure!(
                    quota_option_template.matches("{bytes}").count() == 1
                        && quota_option_template
                            .split_once('=')
                            .is_some_and(
                                |(key, value)| !key.trim().is_empty() && !value.trim().is_empty()
                            ),
                    "--runtime-volume-quota-option must use key=value syntax and contain exactly one {{bytes}} placeholder"
                );
                ensure!(
                    options.iter().all(|option| {
                        let mut parts = option.splitn(2, '=');
                        parts.next().is_some_and(|key| !key.trim().is_empty())
                            && parts.next().is_some_and(|value| !value.trim().is_empty())
                    }),
                    "--runtime-volume-option must use non-empty key=value syntax"
                );
                Ok(Some(Self {
                    driver,
                    quota_option_template,
                    options,
                }))
            }
            _ => bail!(
                "--runtime-volume-driver and --runtime-volume-quota-option must be configured together"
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

struct RuntimeCreatePlan<'a> {
    container_name: &'a str,
    network_name: &'a str,
    runtime_owner_key: &'a str,
    runtime_id: &'a str,
    volume_name: &'a str,
    published_port: &'a str,
    cpus: &'a str,
    memory: &'a str,
    pids: &'a str,
    admission_trust_bundle_mount: Option<&'a str>,
    development_gateway_host: Option<&'a str>,
    development_git_broker_host: Option<&'a str>,
    image: &'a str,
}

impl RuntimeCreatePlan<'_> {
    fn arguments(&self) -> Vec<String> {
        let mut arguments = vec![
            "create".to_string(),
            "--name".to_string(),
            self.container_name.to_string(),
            "--label".to_string(),
            format!("{RUNTIME_OWNER_LABEL}={}", self.runtime_owner_key),
            "--label".to_string(),
            format!("{RUNTIME_ID_LABEL}={}", self.runtime_id),
            "--network".to_string(),
            self.network_name.to_string(),
            "--user".to_string(),
            RUNTIME_UID_GID.to_string(),
            "--workdir".to_string(),
            RUNTIME_WORKSPACES_PATH.to_string(),
            "--publish".to_string(),
            self.published_port.to_string(),
            "--cpus".to_string(),
            self.cpus.to_string(),
            "--memory".to_string(),
            self.memory.to_string(),
            "--memory-swap".to_string(),
            self.memory.to_string(),
            "--pids-limit".to_string(),
            self.pids.to_string(),
            "--cap-drop".to_string(),
            "ALL".to_string(),
            "--security-opt".to_string(),
            "no-new-privileges=true".to_string(),
            "--security-opt".to_string(),
            RUNTIME_SECCOMP_PROFILE.to_string(),
            "--ipc".to_string(),
            "private".to_string(),
            "--cgroupns".to_string(),
            "private".to_string(),
            "--restart".to_string(),
            "no".to_string(),
            "--log-driver".to_string(),
            "none".to_string(),
            "--init".to_string(),
            "--read-only".to_string(),
            "--tmpfs".to_string(),
            RUNTIME_TMPFS.to_string(),
            "--ulimit".to_string(),
            RUNTIME_CORE_ULIMIT.to_string(),
            "--ulimit".to_string(),
            RUNTIME_NOFILE_ULIMIT.to_string(),
            "--env".to_string(),
            format!("HTTPS_PROXY={EGRESS_PROXY_URL}"),
            "--env".to_string(),
            format!("https_proxy={EGRESS_PROXY_URL}"),
            "--env".to_string(),
            format!("NO_PROXY={EGRESS_NO_PROXY}"),
            "--env".to_string(),
            format!("no_proxy={EGRESS_NO_PROXY}"),
            "--env".to_string(),
            format!("HOME={RUNTIME_HOME_PATH}"),
            "--env".to_string(),
            format!("GOOSE_PATH_ROOT={RUNTIME_STATE_PATH}/goose"),
            "--env".to_string(),
            format!("XDG_CONFIG_HOME={RUNTIME_STATE_PATH}/config"),
            "--env".to_string(),
            format!("XDG_DATA_HOME={RUNTIME_STATE_PATH}/data"),
        ];
        for (subpath, destination) in [
            ("workspaces", RUNTIME_WORKSPACES_PATH),
            ("runtime", RUNTIME_STATE_PATH),
            ("home", RUNTIME_HOME_PATH),
        ] {
            arguments.extend([
                "--mount".to_string(),
                format!(
                    "type=volume,src={},dst={destination},volume-subpath={subpath}",
                    self.volume_name
                ),
            ]);
        }
        if let Some(mount) = self.admission_trust_bundle_mount {
            arguments.extend([
                "--mount".to_string(),
                mount.to_string(),
                "--env".to_string(),
                format!("PRAXIS_ADMISSION_TRUST_BUNDLE_FILE={RUNTIME_ADMISSION_TRUST_BUNDLE_PATH}"),
            ]);
        }
        arguments.push(self.image.to_string());
        if let Some(host) = self.development_gateway_host {
            arguments.extend(["--development-gateway-host".to_string(), host.to_string()]);
        }
        if let Some(host) = self.development_git_broker_host {
            arguments.extend([
                "--development-git-broker-host".to_string(),
                host.to_string(),
            ]);
        }
        arguments
    }
}

struct RuntimeNetworkPlan<'a> {
    network_name: &'a str,
    runtime_owner_key: &'a str,
    runtime_id: &'a str,
    host_binding: IpAddr,
}

impl RuntimeNetworkPlan<'_> {
    fn arguments(&self) -> Vec<String> {
        vec![
            "network".to_string(),
            "create".to_string(),
            "--driver".to_string(),
            "bridge".to_string(),
            "--internal".to_string(),
            "--ipv6=false".to_string(),
            "--label".to_string(),
            format!("{RUNTIME_OWNER_LABEL}={}", self.runtime_owner_key),
            "--label".to_string(),
            format!("{RUNTIME_ID_LABEL}={}", self.runtime_id),
            "--opt".to_string(),
            format!("{NETWORK_INTER_CONTAINER_OPTION}=true"),
            "--opt".to_string(),
            format!("{NETWORK_HOST_BINDING_OPTION}={}", self.host_binding),
            self.network_name.to_string(),
        ]
    }
}

struct EgressOutboundNetworkPlan;

impl EgressOutboundNetworkPlan {
    fn arguments(&self) -> Vec<String> {
        vec![
            "network".to_string(),
            "create".to_string(),
            "--driver".to_string(),
            "bridge".to_string(),
            "--ipv6=false".to_string(),
            "--label".to_string(),
            format!("{EGRESS_BROKER_LABEL}=true"),
            "--opt".to_string(),
            format!("{NETWORK_INTER_CONTAINER_OPTION}=false"),
            "--opt".to_string(),
            format!("{NETWORK_HOST_BINDING_OPTION}=127.0.0.1"),
            EGRESS_OUTBOUND_NETWORK.to_string(),
        ]
    }
}

struct EgressBrokerCreatePlan<'a> {
    image: &'a str,
    policy_directory: &'a Path,
    user: &'a str,
}

impl EgressBrokerCreatePlan<'_> {
    fn arguments(&self) -> Vec<String> {
        vec![
            "create".to_string(),
            "--name".to_string(),
            EGRESS_BROKER_CONTAINER.to_string(),
            "--label".to_string(),
            format!("{EGRESS_BROKER_LABEL}=true"),
            "--network".to_string(),
            EGRESS_OUTBOUND_NETWORK.to_string(),
            "--user".to_string(),
            self.user.to_string(),
            "--cap-drop".to_string(),
            "ALL".to_string(),
            "--security-opt".to_string(),
            "no-new-privileges=true".to_string(),
            "--security-opt".to_string(),
            RUNTIME_SECCOMP_PROFILE.to_string(),
            "--read-only".to_string(),
            "--tmpfs".to_string(),
            "/tmp:rw,noexec,nosuid,nodev,size=16m".to_string(),
            "--pids-limit".to_string(),
            "128".to_string(),
            "--memory".to_string(),
            "256m".to_string(),
            "--memory-swap".to_string(),
            "256m".to_string(),
            "--cpus".to_string(),
            "0.500".to_string(),
            "--restart".to_string(),
            "no".to_string(),
            "--log-driver".to_string(),
            "local".to_string(),
            "--log-opt".to_string(),
            "max-size=10m".to_string(),
            "--log-opt".to_string(),
            "max-file=3".to_string(),
            "--mount".to_string(),
            format!(
                "type=bind,src={},dst=/run/praxis-egress,readonly",
                self.policy_directory.display()
            ),
            self.image.to_string(),
            "egress".to_string(),
            "--policy-file".to_string(),
            EGRESS_POLICY_CONTAINER_PATH.to_string(),
            "--listen".to_string(),
            "0.0.0.0:32100".to_string(),
        ]
    }
}

#[derive(Deserialize)]
struct DockerNetworkInspection {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Driver")]
    driver: String,
    #[serde(rename = "Internal")]
    internal: bool,
    #[serde(rename = "Attachable")]
    attachable: bool,
    #[serde(rename = "Ingress")]
    ingress: bool,
    #[serde(rename = "EnableIPv6")]
    enable_ipv6: bool,
    #[serde(rename = "Labels", default)]
    labels: BTreeMap<String, String>,
    #[serde(rename = "Options", default)]
    options: BTreeMap<String, String>,
    #[serde(rename = "Containers", default)]
    containers: BTreeMap<String, DockerNetworkContainer>,
}

#[derive(Deserialize)]
struct DockerNetworkContainer {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "IPv4Address", default)]
    ipv4_address: String,
}

#[derive(Deserialize)]
struct DockerContainerInspection {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Config")]
    config: DockerContainerConfig,
    #[serde(rename = "HostConfig")]
    host_config: DockerContainerHostConfig,
    #[serde(rename = "State")]
    state: DockerContainerState,
    #[serde(rename = "NetworkSettings")]
    network_settings: DockerContainerNetworkSettings,
    #[serde(rename = "Mounts", default)]
    mounts: Vec<DockerContainerMount>,
    #[serde(rename = "Args", default)]
    args: Vec<String>,
}

#[derive(Deserialize)]
struct DockerContainerState {
    #[serde(rename = "Running")]
    running: bool,
    #[serde(rename = "StartedAt")]
    started_at: String,
}

#[derive(Deserialize)]
struct DockerContainerNetworkSettings {
    #[serde(rename = "Ports", default)]
    ports: BTreeMap<String, Option<Vec<DockerPortBinding>>>,
    #[serde(rename = "Networks", default)]
    networks: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct DockerContainerConfig {
    #[serde(rename = "User")]
    user: String,
    #[serde(rename = "Image")]
    image: String,
    #[serde(rename = "WorkingDir")]
    working_dir: String,
    #[serde(rename = "Labels", default)]
    labels: BTreeMap<String, String>,
    #[serde(rename = "Env", default)]
    environment: Vec<String>,
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct DockerContainerHostConfig {
    #[serde(rename = "Privileged")]
    privileged: bool,
    #[serde(rename = "ReadonlyRootfs")]
    readonly_rootfs: bool,
    #[serde(rename = "AutoRemove")]
    auto_remove: bool,
    #[serde(rename = "Init")]
    init: Option<bool>,
    #[serde(rename = "PidMode")]
    pid_mode: String,
    #[serde(rename = "IpcMode")]
    ipc_mode: String,
    #[serde(rename = "UTSMode")]
    uts_mode: String,
    #[serde(rename = "CgroupnsMode")]
    cgroupns_mode: String,
    #[serde(rename = "NetworkMode")]
    network_mode: String,
    #[serde(rename = "CapAdd", default)]
    cap_add: Option<Vec<String>>,
    #[serde(rename = "CapDrop", default)]
    cap_drop: Option<Vec<String>>,
    #[serde(rename = "SecurityOpt", default)]
    security_opt: Option<Vec<String>>,
    #[serde(rename = "Devices", default)]
    devices: Vec<serde_json::Value>,
    #[serde(rename = "DeviceRequests", default)]
    device_requests: Option<Vec<serde_json::Value>>,
    #[serde(rename = "Binds", default)]
    binds: Option<Vec<String>>,
    #[serde(rename = "Mounts", default)]
    mounts: Vec<DockerMountSpec>,
    #[serde(rename = "Links", default)]
    links: Option<Vec<String>>,
    #[serde(rename = "VolumesFrom", default)]
    volumes_from: Option<Vec<String>>,
    #[serde(rename = "ExtraHosts", default)]
    extra_hosts: Option<Vec<String>>,
    #[serde(rename = "Sysctls", default)]
    sysctls: Option<BTreeMap<String, String>>,
    #[serde(rename = "Tmpfs", default)]
    tmpfs: Option<BTreeMap<String, String>>,
    #[serde(rename = "PortBindings", default)]
    port_bindings: BTreeMap<String, Option<Vec<DockerPortBinding>>>,
    #[serde(rename = "RestartPolicy")]
    restart_policy: DockerRestartPolicy,
    #[serde(rename = "LogConfig")]
    log_config: DockerLogConfig,
    #[serde(rename = "Memory")]
    memory: i64,
    #[serde(rename = "MemorySwap")]
    memory_swap: i64,
    #[serde(rename = "NanoCpus")]
    nano_cpus: i64,
    #[serde(rename = "PidsLimit")]
    pids_limit: Option<i64>,
    #[serde(rename = "Ulimits", default)]
    ulimits: Option<Vec<DockerUlimit>>,
}

#[derive(Deserialize)]
struct DockerMountSpec {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Source")]
    source: String,
    #[serde(rename = "Target")]
    target: String,
    #[serde(rename = "ReadOnly")]
    read_only: bool,
    #[serde(rename = "VolumeOptions", default)]
    volume_options: Option<DockerVolumeOptions>,
}

#[derive(Deserialize)]
struct DockerVolumeOptions {
    #[serde(rename = "Subpath", default)]
    subpath: String,
}

#[derive(Deserialize)]
struct DockerPortBinding {
    #[serde(rename = "HostIp")]
    host_ip: String,
    #[serde(rename = "HostPort")]
    host_port: String,
}

#[derive(Deserialize)]
struct DockerRestartPolicy {
    #[serde(rename = "Name")]
    name: String,
}

#[derive(Deserialize)]
struct DockerLogConfig {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Config", default)]
    config: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct DockerUlimit {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Soft")]
    soft: i64,
    #[serde(rename = "Hard")]
    hard: i64,
}

#[derive(Deserialize)]
struct DockerContainerMount {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Source")]
    source: String,
    #[serde(rename = "Destination")]
    destination: String,
    #[serde(rename = "RW")]
    read_write: bool,
}

struct RuntimeContainerExpectation<'a> {
    container_name: &'a str,
    network_name: &'a str,
    runtime_owner_key: &'a str,
    runtime_id: &'a str,
    volume_name: &'a str,
    image: &'a str,
    resources: &'a RuntimeResources,
    bind_address: IpAddr,
    image_environment: &'a [String],
    admission_trust_bundle_file: Option<&'a Path>,
    development_gateway_container: Option<&'a str>,
    development_git_broker_container: Option<&'a str>,
}

#[async_trait]
pub trait RuntimeDriver: Send + Sync {
    async fn execute(&self, command: RuntimeLifecycleCommand) -> Result<RuntimeCommandOutput>;
    async fn execute_snapshot(&self, command: SnapshotCommand) -> Result<Snapshot>;
    async fn active_runs(&self, runtime_id: &RuntimeId) -> Result<u32>;
    async fn principal_access(&self, runtime_id: &RuntimeId) -> Result<RuntimePrincipalAccess>;
    async fn control_endpoint(&self, runtime_id: &RuntimeId) -> Result<String>;
    async fn launch_receipt(&self, runtime_id: &RuntimeId) -> Result<RuntimeLaunchReceipt>;
}

pub struct DockerRuntimeDriver {
    store: Arc<NodeStore>,
    node_id: NodeId,
    bind_address: IpAddr,
    advertise_host: String,
    control_advertise_host: String,
    snapshot_dir: PathBuf,
    runtime_volume: Option<RuntimeVolumeConfig>,
    runtime_egress: RuntimeEgressConfig,
    admission_trust_bundle_file: Option<PathBuf>,
    development_identity_container: Option<String>,
    development_gateway_container: Option<String>,
    development_git_broker_container: Option<String>,
    artifact_uploader: Option<Arc<dyn ArtifactUploader>>,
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
        runtime_volume: Option<RuntimeVolumeConfig>,
        runtime_egress: RuntimeEgressConfig,
        admission_trust_bundle_file: Option<PathBuf>,
        development_identity_container: Option<String>,
        development_gateway_container: Option<String>,
        development_git_broker_container: Option<String>,
    ) -> Self {
        Self {
            store,
            node_id,
            bind_address,
            advertise_host,
            control_advertise_host,
            snapshot_dir,
            runtime_volume,
            runtime_egress,
            admission_trust_bundle_file,
            development_identity_container,
            development_gateway_container,
            development_git_broker_container,
            artifact_uploader: None,
        }
    }

    pub fn with_artifact_uploader(mut self, uploader: Arc<dyn ArtifactUploader>) -> Self {
        self.artifact_uploader = Some(uploader);
        self
    }

    pub async fn preflight(&self) -> Result<()> {
        let docker_version = docker(&["version", "--format", "{{.Server.Version}}"])
            .await
            .context("Docker daemon is unavailable")?;
        validate_docker_version(&docker_version)?;
        validate_runtime_bind_address(self.bind_address)?;
        let security_options = docker(&["info", "--format", "{{json .SecurityOptions}}"])
            .await
            .context("Docker security capabilities are unavailable")?;
        validate_docker_security_options(&security_options)?;
        if let Some(container) = &self.development_identity_container {
            ensure!(
                container_exists(container).await && container_running(container).await,
                "Development Identity container is unavailable"
            );
        }
        if let Some(container) = &self.development_gateway_container {
            ensure!(
                container_exists(container).await && container_running(container).await,
                "Development Gateway container is unavailable"
            );
        }
        if let Some(container) = &self.development_git_broker_container {
            ensure!(
                container_exists(container).await && container_running(container).await,
                "Development Git Broker container is unavailable"
            );
        }
        self.ensure_egress_broker().await?;
        Ok(())
    }

    pub async fn reconcile(&self) -> Result<()> {
        for mut stored in self.store.list_runtimes().await? {
            let inspected = self
                .inspect(InspectRuntimeCommand {
                    command_id: praxis_protocol::CommandId(format!(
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
        self.refresh_egress_policy().await?;
        Ok(())
    }

    async fn ensure_egress_broker(&self) -> Result<()> {
        ensure_image_available(&self.runtime_egress.broker_image).await?;
        if !network_exists(EGRESS_OUTBOUND_NETWORK).await {
            docker_owned(&EgressOutboundNetworkPlan.arguments()).await?;
        }
        validate_egress_outbound_network(
            &docker(&[
                "network",
                "inspect",
                "--format",
                "{{json .}}",
                EGRESS_OUTBOUND_NETWORK,
            ])
            .await?,
        )?;
        if !container_exists(EGRESS_BROKER_CONTAINER).await {
            let policy_directory = self
                .runtime_egress
                .policy
                .path()
                .parent()
                .context("Runtime egress policy has no parent directory")?;
            let user = current_docker_user()?;
            docker_owned(
                &EgressBrokerCreatePlan {
                    image: &self.runtime_egress.broker_image,
                    policy_directory,
                    user: &user,
                }
                .arguments(),
            )
            .await?;
        }
        if !container_running(EGRESS_BROKER_CONTAINER).await {
            docker(&["start", EGRESS_BROKER_CONTAINER]).await?;
        }
        validate_egress_broker_container(
            &docker(&["inspect", "--format", "{{json .}}", EGRESS_BROKER_CONTAINER]).await?,
            &self.runtime_egress.broker_image,
            self.runtime_egress.policy.path(),
            &current_docker_user()?,
        )
    }

    pub async fn refresh_egress_policy(&self) -> Result<()> {
        let mut grants = Vec::new();
        for stored in self.store.list_runtimes().await? {
            if matches!(stored.runtime.status, RuntimeStatus::Deleting)
                || !container_exists(&stored.container_name).await
            {
                continue;
            }
            self.verify_runtime_network(&stored).await?;
            grants.push(self.runtime_egress_grant(&stored).await?);
        }
        self.runtime_egress.policy.replace(&grants)
    }

    async fn runtime_egress_grant(&self, stored: &StoredRuntime) -> Result<RuntimeEgressGrant> {
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        let raw = docker(&[
            "network",
            "inspect",
            "--format",
            "{{json .}}",
            &network_name,
        ])
        .await?;
        let inspected: DockerNetworkInspection =
            serde_json::from_str(&raw).context("Runtime network inspection is invalid")?;
        let source = inspected
            .containers
            .values()
            .find(|container| container.name == stored.container_name)
            .context("Runtime network has no Runtime address")?
            .ipv4_address
            .split_once('/')
            .map(|(address, _)| address)
            .unwrap_or_default()
            .parse::<IpAddr>()
            .context("Runtime network address is invalid")?;
        RuntimeEgressGrant::new(&stored.runtime.runtime_id.0, source)
    }

    async fn create(&self, command: CreateRuntimeCommand) -> Result<RuntimeCommandOutput> {
        self.validate_lease(&command.lease)?;
        ensure!(
            matches!(
                command.spec.driver,
                praxis_protocol::RuntimeDriverKind::Docker
            ),
            "unsupported Runtime driver"
        );
        validate_runtime_policy_revisions(&command.spec)?;
        ensure!(
            command.spec.image.digest.starts_with("sha256:")
                && command.spec.image.digest.len() > "sha256:".len(),
            "Runtime image must be pinned by sha256 digest"
        );
        ensure!(
            !command.spec.image.reference.contains('@'),
            "Runtime image reference and digest must be separate"
        );
        validate_runtime_resources(&command.spec.resources)?;
        self.store.claim_lease(&command.lease).await?;
        safe_component(&command.lease.runtime_owner_key.0)?;
        let owner_volume_name = owner_volume_name(&command.lease.runtime_owner_key.0)?;
        let runtime = safe_component(&command.lease.runtime_id.0)?.to_owned();
        let created_at = now();
        let mut recreate = false;
        let mut stored = match self.store.runtime(&command.lease.runtime_id).await? {
            Some(mut stored) => {
                ensure!(
                    stored.runtime.runtime_owner_key == command.lease.runtime_owner_key,
                    "Runtime create replay targets another Runtime owner"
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
                        runtime_owner_key: command.lease.runtime_owner_key.clone(),
                        node_id: self.node_id.clone(),
                        spec: command.spec,
                        status: RuntimeStatus::Creating,
                        lease: command.lease,
                        created_at,
                        updated_at: created_at,
                    },
                    container_name: format!("praxis-runtime-{runtime}"),
                    volume_name: owner_volume_name,
                    secret_key: crate::access::RuntimeAccessSecret::generate()?,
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
            self.enforce_runtime_isolation(&stored).await?;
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

        ensure_image_available(&image).await?;
        self.ensure_runtime_volume(&stored).await?;
        self.ensure_runtime_network(&stored).await?;
        docker(&[
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            "0:0",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "CHOWN",
            "--security-opt",
            "no-new-privileges=true",
            "--security-opt",
            RUNTIME_SECCOMP_PROFILE,
            "--read-only",
            "--pids-limit",
            "32",
            "--memory",
            "64m",
            "--memory-swap",
            "64m",
            "--cpus",
            "0.250",
            "--entrypoint",
            "/bin/sh",
            "--mount",
            &format!("type=volume,src={},dst={OWNER_VOLUME_MOUNT}", stored.volume_name),
            &image,
            "-c",
            "set -eu; umask 077; mkdir -p /owner/workspaces /owner/runtime /owner/home; chown -R 10001:10001 /owner/workspaces /owner/runtime /owner/home; chmod 0700 /owner/workspaces /owner/runtime /owner/home",
        ])
        .await?;

        let cpus = format!(
            "{:.3}",
            stored.runtime.spec.resources.cpu_millis as f64 / 1000.0
        );
        let memory = stored.runtime.spec.resources.memory_bytes.to_string();
        let pids = stored.runtime.spec.resources.pids_limit.to_string();
        let admission_trust_bundle_mount = self.admission_trust_bundle_file.as_ref().map(|path| {
            format!(
                "type=bind,src={},dst={RUNTIME_ADMISSION_TRUST_BUNDLE_PATH},readonly",
                path.display()
            )
        });
        let published_port = runtime_publish_argument(self.bind_address);
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        let plan = RuntimeCreatePlan {
            container_name: &stored.container_name,
            network_name: &network_name,
            runtime_owner_key: &stored.runtime.runtime_owner_key.0,
            runtime_id: &stored.runtime.runtime_id.0,
            volume_name: &stored.volume_name,
            published_port: &published_port,
            cpus: &cpus,
            memory: &memory,
            pids: &pids,
            admission_trust_bundle_mount: admission_trust_bundle_mount.as_deref(),
            development_gateway_host: self
                .development_gateway_container
                .as_ref()
                .map(|_| DEVELOPMENT_GATEWAY_ALIAS),
            development_git_broker_host: self
                .development_git_broker_container
                .as_ref()
                .map(|_| DEVELOPMENT_GIT_BROKER_ALIAS),
            image: &image,
        };
        docker_owned(&plan.arguments()).await.with_context(|| {
            format!(
                "failed to create Runtime container {}",
                stored.container_name
            )
        })?;
        self.enforce_runtime_isolation(&stored).await?;
        self.refresh_egress_policy().await?;

        stored.runtime.status = RuntimeStatus::Stopped;
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        Ok(output(&stored))
    }

    async fn ensure_runtime_volume(&self, stored: &StoredRuntime) -> Result<()> {
        let disk_bytes = stored.runtime.spec.resources.volume_bytes;
        if disk_bytes > 0 {
            ensure!(
                self.runtime_volume.is_some(),
                "Runtime requests a hard disk quota but this Node has no quota-capable volume driver"
            );
        }
        if !volume_exists(&stored.volume_name).await {
            let mut arguments = vec![
                "volume".to_string(),
                "create".to_string(),
                "--label".to_string(),
                format!(
                    "{VOLUME_OWNER_LABEL}={}",
                    stored.runtime.runtime_owner_key.0
                ),
                "--label".to_string(),
                format!("{VOLUME_DISK_BYTES_LABEL}={disk_bytes}"),
                "--label".to_string(),
                format!(
                    "{VOLUME_QUOTA_LABEL}={}",
                    if disk_bytes > 0 { "hard" } else { "unbounded" }
                ),
            ];
            if let Some(config) = &self.runtime_volume {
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
        self.verify_runtime_volume(stored).await
    }

    async fn verify_runtime_volume(&self, stored: &StoredRuntime) -> Result<()> {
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
            .context("Runtime volume has no Docker driver")?;
        let labels = inspected
            .get("Labels")
            .and_then(serde_json::Value::as_object)
            .context("Runtime volume has no ownership labels")?;
        let label = |name: &str| labels.get(name).and_then(serde_json::Value::as_str);
        ensure!(
            label(VOLUME_OWNER_LABEL) == Some(stored.runtime.runtime_owner_key.0.as_str()),
            "Runtime volume belongs to another Runtime owner"
        );
        let disk_bytes = stored.runtime.spec.resources.volume_bytes;
        let expected_disk_bytes = disk_bytes.to_string();
        ensure!(
            label(VOLUME_DISK_BYTES_LABEL) == Some(expected_disk_bytes.as_str()),
            "Runtime volume disk quota does not match the Runtime specification"
        );
        ensure!(
            label(VOLUME_QUOTA_LABEL) == Some(if disk_bytes > 0 { "hard" } else { "unbounded" }),
            "Runtime volume quota mode does not match the Runtime specification"
        );
        if let Some(config) = &self.runtime_volume {
            ensure!(
                driver == config.driver,
                "Runtime volume uses a different Docker volume driver"
            );
        }
        Ok(())
    }

    async fn ensure_runtime_network(&self, stored: &StoredRuntime) -> Result<()> {
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        let plan = RuntimeNetworkPlan {
            network_name: &network_name,
            runtime_owner_key: &stored.runtime.runtime_owner_key.0,
            runtime_id: &stored.runtime.runtime_id.0,
            host_binding: self.bind_address,
        };
        if !network_exists(&network_name).await {
            docker_owned(&plan.arguments()).await?;
        }
        let raw = docker(&[
            "network",
            "inspect",
            "--format",
            "{{json .}}",
            &network_name,
        ])
        .await?;
        let inspected: DockerNetworkInspection =
            serde_json::from_str(&raw).context("Runtime network inspection is invalid")?;
        if !inspected
            .containers
            .values()
            .any(|container| container.name == EGRESS_BROKER_CONTAINER)
        {
            docker(&[
                "network",
                "connect",
                "--alias",
                EGRESS_BROKER_ALIAS,
                &network_name,
                EGRESS_BROKER_CONTAINER,
            ])
            .await?;
        }
        if let Some(container) = &self.development_identity_container {
            if !inspected
                .containers
                .values()
                .any(|attached| attached.name == *container)
            {
                ensure!(
                    container_exists(container).await && container_running(container).await,
                    "Development Identity container is unavailable"
                );
                docker(&[
                    "network",
                    "connect",
                    "--alias",
                    DEVELOPMENT_IDENTITY_ALIAS,
                    &network_name,
                    container,
                ])
                .await?;
            }
        }
        if let Some(container) = &self.development_gateway_container {
            if !inspected
                .containers
                .values()
                .any(|attached| attached.name == *container)
            {
                ensure!(
                    container_exists(container).await && container_running(container).await,
                    "Development Gateway container is unavailable"
                );
                docker(&[
                    "network",
                    "connect",
                    "--alias",
                    DEVELOPMENT_GATEWAY_ALIAS,
                    &network_name,
                    container,
                ])
                .await?;
            }
        }
        if let Some(container) = &self.development_git_broker_container {
            if !inspected
                .containers
                .values()
                .any(|attached| attached.name == *container)
            {
                ensure!(
                    container_exists(container).await && container_running(container).await,
                    "Development Git Broker container is unavailable"
                );
                docker(&[
                    "network",
                    "connect",
                    "--alias",
                    DEVELOPMENT_GIT_BROKER_ALIAS,
                    &network_name,
                    container,
                ])
                .await?;
            }
        }
        self.verify_runtime_network(stored).await
    }

    async fn verify_runtime_network(&self, stored: &StoredRuntime) -> Result<()> {
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        let raw = docker(&[
            "network",
            "inspect",
            "--format",
            "{{json .}}",
            &network_name,
        ])
        .await?;
        validate_runtime_network(
            &raw,
            &network_name,
            &stored.runtime.runtime_owner_key.0,
            &stored.runtime.runtime_id.0,
            self.bind_address,
            &stored.container_name,
            self.development_identity_container.as_deref(),
            self.development_gateway_container.as_deref(),
            self.development_git_broker_container.as_deref(),
        )
    }

    async fn verify_runtime_container_network(&self, stored: &StoredRuntime) -> Result<()> {
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        let raw = docker(&[
            "inspect",
            "--format",
            "{{json .NetworkSettings.Networks}}",
            &stored.container_name,
        ])
        .await?;
        validate_runtime_container_networks(&raw, &network_name)
    }

    async fn verify_runtime_container_security(&self, stored: &StoredRuntime) -> Result<()> {
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        let image = format!(
            "{}@{}",
            stored.runtime.spec.image.reference, stored.runtime.spec.image.digest
        );
        let image_environment = docker(&[
            "image",
            "inspect",
            "--format",
            "{{json .Config.Env}}",
            &image,
        ])
        .await?;
        let image_environment: Option<Vec<String>> = serde_json::from_str(&image_environment)
            .context("Runtime image environment inspection is invalid")?;
        let image_environment = image_environment.unwrap_or_default();
        let raw = docker(&["inspect", "--format", "{{json .}}", &stored.container_name]).await?;
        validate_runtime_container_security(
            &raw,
            &RuntimeContainerExpectation {
                container_name: &stored.container_name,
                network_name: &network_name,
                runtime_owner_key: &stored.runtime.runtime_owner_key.0,
                runtime_id: &stored.runtime.runtime_id.0,
                volume_name: &stored.volume_name,
                image: &image,
                resources: &stored.runtime.spec.resources,
                bind_address: self.bind_address,
                image_environment: &image_environment,
                admission_trust_bundle_file: self.admission_trust_bundle_file.as_deref(),
                development_gateway_container: self.development_gateway_container.as_deref(),
                development_git_broker_container: self.development_git_broker_container.as_deref(),
            },
        )
    }

    async fn enforce_runtime_isolation(&self, stored: &StoredRuntime) -> Result<()> {
        let result = async {
            self.verify_runtime_volume(stored).await?;
            self.verify_runtime_network(stored).await?;
            self.verify_runtime_container_network(stored).await?;
            self.verify_runtime_container_security(stored).await
        }
        .await;
        if let Err(error) = &result {
            if container_running(&stored.container_name).await {
                let _ = docker(&["stop", "--time", "5", &stored.container_name]).await;
            }
            tracing::error!(
                runtime_id = %stored.runtime.runtime_id.0,
                %error,
                "Runtime stopped after Docker isolation validation failed"
            );
        }
        result
    }

    async fn start(&self, command: StartRuntimeCommand) -> Result<RuntimeCommandOutput> {
        self.validate_lease(&command.lease)?;
        self.store.claim_lease(&command.lease).await?;
        let mut stored = self.required(&command.lease.runtime_id).await?;
        self.enforce_runtime_isolation(&stored).await?;
        self.refresh_egress_policy().await?;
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
            self.enforce_runtime_isolation(&stored).await?;
        }
        if !already_ready && !bootstrap_in_progress {
            validate_identity_bootstrap(&command.identity)?;
            if let Err(error) = provision_runtime_bootstrap(&stored, &command.identity).await {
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

    async fn renew(&self, command: RenewRuntimeLeaseCommand) -> Result<RuntimeCommandOutput> {
        self.validate_lease(&command.lease)?;
        self.store.claim_lease(&command.lease).await?;
        let mut stored = self.required(&command.lease.runtime_id).await?;
        ensure!(
            stored.runtime.runtime_owner_key == command.lease.runtime_owner_key,
            "Runtime lease owner does not match"
        );
        ensure!(
            command.lease.fencing_token >= stored.runtime.lease.fencing_token,
            "Runtime lease fencing token is stale"
        );
        stored.runtime.lease = command.lease;
        stored.runtime.updated_at = now();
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
        if container_running(&stored.container_name).await
            && let Err(error) = docker(&["stop", "--time", "20", &stored.container_name]).await
        {
            if checkpoint.is_some() {
                if resume_runtime(&stored).await.is_ok() {
                    stored.last_checkpoint = None;
                }
                let _ = self.store.save_runtime(&stored).await;
            }
            return Err(error);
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
        let network_name = runtime_network_name(&stored.runtime.runtime_id)?;
        if network_exists(&network_name).await {
            self.verify_runtime_network(&stored).await?;
            docker(&[
                "network",
                "disconnect",
                &network_name,
                EGRESS_BROKER_CONTAINER,
            ])
            .await?;
            if let Some(container) = &self.development_gateway_container {
                docker(&["network", "disconnect", &network_name, container]).await?;
            }
            if let Some(container) = &self.development_git_broker_container {
                docker(&["network", "disconnect", &network_name, container]).await?;
            }
            docker(&["network", "rm", &network_name]).await?;
        }
        stored.endpoint = None;
        stored.runtime.status = RuntimeStatus::Deleting;
        stored.runtime.lease = command.lease;
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        self.refresh_egress_policy().await?;
        Ok(output(&stored))
    }

    async fn inspect(&self, command: InspectRuntimeCommand) -> Result<RuntimeCommandOutput> {
        let mut stored = self.required(&command.runtime_id).await?;
        self.enforce_runtime_isolation(&stored).await?;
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
        ensure!(
            command.upload.purpose == praxis_protocol::ArtifactUploadPurpose::RuntimeSnapshot
                && command.upload.runtime_id == command.lease.runtime_id
                && command.upload.snapshot_id == command.snapshot_id
                && command.upload.node_id == self.node_id
                && command.upload.max_bytes > 0
                && command.upload.expires_at.0 > now().0,
            "Snapshot upload capability does not match the Runtime"
        );
        self.store.claim_lease(&command.lease).await?;
        let mut stored = self.required(&command.lease.runtime_id).await?;
        ensure!(
            stored.runtime.status == RuntimeStatus::Stopped,
            "Runtime must be stopped before creating a snapshot"
        );
        ensure!(
            !container_running(&stored.container_name).await,
            "Runtime container is still running"
        );
        ensure!(
            stored.last_checkpoint.as_ref() == Some(&command.checkpoint),
            "Snapshot checkpoint does not match the Runtime safe checkpoint"
        );
        stored.runtime.lease = command.lease.clone();
        stored.runtime.updated_at = now();
        self.store.save_runtime(&stored).await?;
        let snapshot_id = safe_component(&command.snapshot_id.0)?;
        crate::secure_file::prepare_private_directory(
            &self.snapshot_dir,
            "Node snapshot directory",
        )?;
        let archive_path = self.snapshot_dir.join(format!("{snapshot_id}.tar"));
        let mut stored_snapshot = match self.store.snapshot(&command.snapshot_id).await? {
            Some(existing) => {
                ensure!(
                    existing.snapshot.runtime_owner_key == command.lease.runtime_owner_key
                        && existing.snapshot.runtime_id == command.lease.runtime_id
                        && existing.snapshot.source_node_id == self.node_id
                        && existing.snapshot.fencing_token == command.lease.fencing_token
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
                    runtime_owner_key: command.lease.runtime_owner_key,
                    runtime_id: command.lease.runtime_id,
                    source_node_id: self.node_id.clone(),
                    fencing_token: command.lease.fencing_token,
                    checkpoint: command.checkpoint,
                    status: SnapshotStatus::Creating,
                    artifact_upload_id: None,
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
        stored_snapshot.snapshot.artifact_upload_id = None;
        stored_snapshot.snapshot.content_digest = None;
        stored_snapshot.snapshot.size_bytes = None;
        self.store.save_snapshot(&stored_snapshot).await?;
        let upload = async {
            if !tokio::fs::try_exists(&archive_path).await? {
                self.write_snapshot_archive(&stored, &archive_path).await?;
            }
            let (content_digest, size_bytes) = digest_file(&archive_path).await?;
            ensure!(
                size_bytes > 0 && size_bytes <= command.upload.max_bytes,
                "Snapshot archive exceeds the upload capability"
            );
            let uploader = self
                .artifact_uploader
                .as_ref()
                .context("Artifact upload is unavailable")?;
            let receipt = uploader
                .upload(command.upload, &archive_path, &content_digest, size_bytes)
                .await?;
            Ok::<_, anyhow::Error>((receipt, content_digest, size_bytes))
        }
        .await;
        let (receipt, content_digest, size_bytes) = match upload {
            Ok(value) => value,
            Err(error) => {
                stored_snapshot.snapshot.status = SnapshotStatus::Failed;
                stored_snapshot.snapshot.artifact_upload_id = None;
                stored_snapshot.snapshot.content_digest = None;
                stored_snapshot.snapshot.size_bytes = None;
                self.store.save_snapshot(&stored_snapshot).await?;
                return Err(error);
            }
        };
        stored_snapshot.snapshot.status = SnapshotStatus::Ready;
        stored_snapshot.snapshot.artifact_upload_id = Some(receipt.upload_id);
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
                "type=volume,src={},dst={RUNTIME_WORKSPACES_PATH},readonly,volume-subpath=workspaces",
                stored.volume_name
            );
            let mut child = Command::new("docker")
                .args([
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "--user",
                    RUNTIME_UID_GID,
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges=true",
                    "--security-opt",
                    RUNTIME_SECCOMP_PROFILE,
                    "--read-only",
                    "--pids-limit",
                    "32",
                    "--memory",
                    "64m",
                    "--memory-swap",
                    "64m",
                    "--cpus",
                    "0.250",
                    "--entrypoint",
                    "/bin/tar",
                    "--mount",
                    &mount,
                    &image,
                    "-C",
                    RUNTIME_WORKSPACES_PATH,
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

    fn validate_lease(&self, lease: &praxis_protocol::RuntimeLease) -> Result<()> {
        ensure!(
            lease.node_id == self.node_id,
            "Runtime lease targets another Node"
        );
        ensure!(lease.expires_at.0 > now().0, "Runtime lease has expired");
        ensure!(
            lease.fencing_token > 0
                && !lease.lease_id.0.is_empty()
                && lease.issued_at.0 > 0
                && lease.expires_at.0 > lease.issued_at.0
                && lease.issued_at.0 <= now().0.saturating_add(120_000),
            "Runtime lease is invalid"
        );
        safe_component(&lease.runtime_owner_key.0)?;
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
            RuntimeLifecycleCommand::Renew(command) => self.renew(command).await,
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
        self.enforce_runtime_isolation(&stored).await?;
        Ok(runtime_activity(&stored).await?.active_runs)
    }

    async fn principal_access(&self, runtime_id: &RuntimeId) -> Result<RuntimePrincipalAccess> {
        let stored = self.required(runtime_id).await?;
        ensure!(
            stored.runtime.status == RuntimeStatus::Ready,
            "Runtime is not ready"
        );
        self.enforce_runtime_isolation(&stored).await?;
        let principal = runtime_principal_access(&stored).await?;
        ensure!(
            principal.runtime_id == stored.runtime.runtime_id,
            "Runtime Principal is bound to another Runtime"
        );
        ensure!(
            principal.expires_at.0 > now().0,
            "Runtime Principal has expired"
        );
        Ok(principal)
    }

    async fn control_endpoint(&self, runtime_id: &RuntimeId) -> Result<String> {
        let stored = self.required(runtime_id).await?;
        ensure!(
            stored.runtime.status == RuntimeStatus::Ready,
            "Runtime is not ready"
        );
        self.enforce_runtime_isolation(&stored).await?;
        runtime_endpoint(&stored.container_name, &self.control_advertise_host).await
    }

    async fn launch_receipt(&self, runtime_id: &RuntimeId) -> Result<RuntimeLaunchReceipt> {
        let stored = self.required(runtime_id).await?;
        ensure!(
            stored.runtime.status == RuntimeStatus::Ready,
            "Runtime is not ready"
        );
        self.enforce_runtime_isolation(&stored).await?;

        let container_raw =
            docker(&["inspect", "--format", "{{json .}}", &stored.container_name]).await?;
        let container: DockerContainerInspection = serde_json::from_str(&container_raw)
            .context("Runtime container inspection is invalid")?;
        ensure!(container.state.running, "Runtime container is not running");
        ensure!(
            valid_docker_resource_id(&container.id),
            "Runtime workload identity is invalid"
        );
        let launched_at = OffsetDateTime::parse(&container.state.started_at, &Rfc3339)
            .context("Runtime launch time is invalid")?
            .unix_timestamp_nanos()
            / 1_000_000;
        let launched_at = i64::try_from(launched_at).context("Runtime launch time is invalid")?;
        ensure!(launched_at > 0, "Runtime launch time is invalid");

        let network_name = runtime_network_name(runtime_id)?;
        let network_raw = docker(&[
            "network",
            "inspect",
            "--format",
            "{{json .}}",
            &network_name,
        ])
        .await?;
        let network: DockerNetworkInspection =
            serde_json::from_str(&network_raw).context("Runtime network inspection is invalid")?;
        ensure!(
            valid_docker_resource_id(&network.id),
            "Runtime network identity is invalid"
        );

        Ok(RuntimeLaunchReceipt {
            runtime_id: stored.runtime.runtime_id.clone(),
            node_id: self.node_id.clone(),
            driver: stored.runtime.spec.driver,
            image_digest: stored.runtime.spec.image.digest.clone(),
            security_profile_revision: stored.runtime.spec.security_profile_revision.clone(),
            network_policy_revision: stored.runtime.spec.network_policy_revision.clone(),
            fencing_token: stored.runtime.lease.fencing_token,
            workload_id: container.id,
            volume_id: stored.volume_name,
            network_id: network.id,
            launched_at: UnixMillis(launched_at),
        })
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

fn runtime_network_name(runtime_id: &RuntimeId) -> Result<String> {
    Ok(format!("praxis-network-{}", safe_component(&runtime_id.0)?))
}

fn owner_volume_name(runtime_owner_key: &str) -> Result<String> {
    safe_component(runtime_owner_key)?;
    Ok(format!(
        "praxis-owner-{:x}-data",
        Sha256::digest(runtime_owner_key.as_bytes())
    ))
}

fn valid_docker_resource_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn runtime_publish_argument(bind_address: IpAddr) -> String {
    match bind_address {
        IpAddr::V4(address) => format!("{address}::3000"),
        IpAddr::V6(address) => format!("[{address}]::3000"),
    }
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

async fn ensure_image_available(image: &str) -> Result<()> {
    ensure_image_available_with(
        || image_exists(image),
        || async { docker(&["pull", image]).await.map(|_| ()) },
    )
    .await
}

async fn ensure_image_available_with<Inspect, InspectFuture, Pull, PullFuture>(
    inspect: Inspect,
    pull: Pull,
) -> Result<()>
where
    Inspect: FnOnce() -> InspectFuture,
    InspectFuture: std::future::Future<Output = Result<bool>>,
    Pull: FnOnce() -> PullFuture,
    PullFuture: std::future::Future<Output = Result<()>>,
{
    if inspect().await? {
        return Ok(());
    }
    pull().await
}

async fn image_exists(image: &str) -> Result<bool> {
    Ok(Command::new("docker")
        .args(["image", "inspect", image])
        .output()
        .await?
        .status
        .success())
}

async fn volume_exists(volume_name: &str) -> bool {
    Command::new("docker")
        .args(["volume", "inspect", volume_name])
        .output()
        .await
        .is_ok_and(|output| output.status.success())
}

async fn network_exists(network_name: &str) -> bool {
    Command::new("docker")
        .args(["network", "inspect", network_name])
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

async fn runtime_principal_access(stored: &StoredRuntime) -> Result<RuntimePrincipalAccess> {
    let url = "http://127.0.0.1:3000/praxis/v1/principal";
    let activity_token = Zeroizing::new(crate::access::issue_activity(&stored.secret_key, now())?);
    let curl_config = Zeroizing::new(format!(
        "fail\nsilent\nshow-error\nmax-time = 5\nurl = \"{url}\"\nheader = \"X-Praxis-Activity-Token: {}\"\n",
        activity_token.as_str()
    ));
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
    let url = format!("http://127.0.0.1:3000/praxis/v1/activity{suffix}");
    let activity_token = Zeroizing::new(crate::access::issue_activity(&stored.secret_key, now())?);
    let mut curl_config = Zeroizing::new(format!(
        "fail\nsilent\nshow-error\nmax-time = 5\nurl = \"{url}\"\nheader = \"X-Praxis-Activity-Token: {}\"\n",
        activity_token.as_str()
    ));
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

async fn provision_runtime_bootstrap(
    stored: &StoredRuntime,
    identity: &praxis_protocol::RuntimeIdentityBootstrap,
) -> Result<()> {
    let mut contract = RuntimeBootstrap {
        version: RUNTIME_BOOTSTRAP_VERSION,
        access_secret: stored.secret_key.expose().to_owned(),
        runtime_id: stored.runtime.runtime_id.clone(),
        runtime_owner_key: stored.runtime.runtime_owner_key.clone(),
        identity: identity.clone(),
    };
    let encoded = serde_json::to_vec(&contract);
    contract.access_secret.zeroize();
    let bootstrap = Zeroizing::new(encoded?);
    docker_with_stdin(
        &[
            "exec",
            "--interactive",
            &stored.container_name,
            "sh",
            "-c",
            "rm -f /tmp/praxis-runtime-bootstrap-consumed /tmp/praxis-runtime-bootstrap; umask 077; temporary=/tmp/praxis-runtime-bootstrap.tmp; cat > \"$temporary\"; mv \"$temporary\" /tmp/praxis-runtime-bootstrap",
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
        "/tmp/praxis-runtime-bootstrap-consumed",
    ])
    .await
    .is_ok()
}

fn validate_identity_bootstrap(identity: &praxis_protocol::RuntimeIdentityBootstrap) -> Result<()> {
    ensure!(
        identity.expires_at.0 > now().0,
        "Runtime identity bootstrap has expired"
    );
    ensure!(
        !identity.identity_endpoint.trim().is_empty()
            && !identity.bootstrap_id.trim().is_empty()
            && !identity.bootstrap_secret.trim().is_empty()
            && !identity.audience.trim().is_empty()
            && !identity.execution_profile.trim().is_empty(),
        "Runtime identity bootstrap is incomplete"
    );
    Ok(())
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

fn validate_pinned_image(image: &str) -> Result<()> {
    let (reference, digest) = if let Some(digest) = image.strip_prefix("sha256:") {
        (None, digest)
    } else {
        let (reference, digest) = image
            .split_once("@sha256:")
            .context("Egress Broker image must be pinned by sha256 digest")?;
        (Some(reference), digest)
    };
    ensure!(
        reference.is_none_or(|reference| {
            !reference.is_empty() && !reference.chars().any(char::is_whitespace)
        }) && digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "Egress Broker image must be pinned by sha256 digest"
    );
    Ok(())
}

fn current_docker_user() -> Result<String> {
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        ensure!(uid != 0, "Praxis Node must not run as root");
        Ok(format!("{uid}:{gid}"))
    }
    #[cfg(windows)]
    {
        Ok("10001:10001".to_string())
    }
}

fn validate_egress_outbound_network(raw: &str) -> Result<()> {
    let inspected: DockerNetworkInspection =
        serde_json::from_str(raw).context("Egress outbound network inspection is invalid")?;
    ensure!(
        inspected.name == EGRESS_OUTBOUND_NETWORK
            && inspected.driver == "bridge"
            && !inspected.internal
            && !inspected.attachable
            && !inspected.ingress
            && !inspected.enable_ipv6,
        "Egress outbound network topology does not match"
    );
    ensure!(
        inspected
            .labels
            .get(EGRESS_BROKER_LABEL)
            .map(String::as_str)
            == Some("true")
            && inspected
                .options
                .get(NETWORK_INTER_CONTAINER_OPTION)
                .map(String::as_str)
                == Some("false")
            && inspected
                .options
                .get(NETWORK_HOST_BINDING_OPTION)
                .map(String::as_str)
                == Some("127.0.0.1"),
        "Egress outbound network policy does not match"
    );
    ensure!(
        inspected.containers.len() <= 1
            && inspected
                .containers
                .values()
                .all(|container| container.name == EGRESS_BROKER_CONTAINER),
        "Egress outbound network contains an unexpected container"
    );
    Ok(())
}

fn validate_egress_broker_container(
    raw: &str,
    image: &str,
    policy_path: &Path,
    user: &str,
) -> Result<()> {
    let inspected: DockerContainerInspection =
        serde_json::from_str(raw).context("Egress Broker inspection is invalid")?;
    ensure!(
        inspected.name.trim_start_matches('/') == EGRESS_BROKER_CONTAINER
            && inspected.config.image == image
            && inspected.config.user == user
            && inspected.config.entrypoint.as_deref()
                == Some(["/usr/local/bin/praxis-node".to_string()].as_slice())
            && inspected
                .config
                .labels
                .get(EGRESS_BROKER_LABEL)
                .map(String::as_str)
                == Some("true")
            && inspected.state.running,
        "Egress Broker identity does not match"
    );
    ensure!(
        inspected.args
            == [
                "egress",
                "--policy-file",
                EGRESS_POLICY_CONTAINER_PATH,
                "--listen",
                "0.0.0.0:32100",
            ],
        "Egress Broker command does not match"
    );
    ensure!(
        inspected.config.environment.iter().all(|entry| {
            entry
                .split_once('=')
                .is_some_and(|(name, _)| !forbidden_broker_environment(name))
        }),
        "Egress Broker image contains credential or proxy environment"
    );
    let host = &inspected.host_config;
    ensure!(
        !host.privileged
            && host.readonly_rootfs
            && !host.auto_remove
            && option_vec_is_empty(&host.cap_add)
            && host
                .cap_drop
                .as_deref()
                .is_some_and(|capabilities| capabilities == ["ALL"])
            && host.restart_policy.name == "no"
            && host.network_mode == EGRESS_OUTBOUND_NETWORK,
        "Egress Broker privilege policy does not match"
    );
    let security_options = host.security_opt.as_deref().unwrap_or_default();
    ensure!(
        security_options.iter().any(|option| {
            option == "no-new-privileges:true" || option == "no-new-privileges=true"
        }) && security_options
            .iter()
            .any(|option| option == RUNTIME_SECCOMP_PROFILE)
            && !security_options
                .iter()
                .any(|option| option.contains("unconfined")),
        "Egress Broker security options do not match"
    );
    ensure!(
        host.devices.is_empty()
            && option_vec_is_empty(&host.device_requests)
            && option_vec_is_empty(&host.binds)
            && option_vec_is_empty(&host.links)
            && option_vec_is_empty(&host.volumes_from)
            && option_vec_is_empty(&host.extra_hosts)
            && host.sysctls.as_ref().is_none_or(BTreeMap::is_empty)
            && host.port_bindings.is_empty()
            && inspected
                .network_settings
                .ports
                .values()
                .all(Option::is_none),
        "Egress Broker exposes a forbidden host attachment or port"
    );
    let policy_directory = policy_path
        .parent()
        .context("Runtime egress policy has no parent directory")?;
    ensure!(
        inspected.mounts.len() == 1
            && inspected.mounts[0].kind == "bind"
            && inspected.mounts[0].source == policy_directory.to_string_lossy()
            && inspected.mounts[0].destination == "/run/praxis-egress"
            && !inspected.mounts[0].read_write,
        "Egress Broker mount policy does not match"
    );
    ensure!(
        inspected
            .network_settings
            .networks
            .contains_key(EGRESS_OUTBOUND_NETWORK)
            && inspected.network_settings.networks.keys().all(|network| {
                network == EGRESS_OUTBOUND_NETWORK || network.starts_with("praxis-network-")
            }),
        "Egress Broker network attachments do not match"
    );
    Ok(())
}

fn forbidden_broker_environment(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    name.contains("PROXY")
        || name.ends_with("_TOKEN")
        || name.ends_with("_SECRET")
        || name.ends_with("_SECRET_KEY")
        || name.ends_with("_PRIVATE_KEY")
        || name.ends_with("_PASSWORD")
        || name.ends_with("_CREDENTIAL")
        || name.ends_with("_CREDENTIALS")
        || name.ends_with("_DATABASE_URL")
        || name.ends_with("_DSN")
}

fn validate_docker_security_options(raw: &str) -> Result<()> {
    let options: Vec<String> = serde_json::from_str(raw)
        .context("Docker security capabilities have an invalid response")?;
    ensure!(
        options
            .iter()
            .any(|option| option == "name=seccomp,profile=builtin"),
        "Docker daemon must provide the builtin seccomp profile"
    );
    Ok(())
}

fn validate_docker_version(raw: &str) -> Result<()> {
    let major = raw
        .trim()
        .split('.')
        .next()
        .context("Docker version is empty")?
        .parse::<u32>()
        .context("Docker version is invalid")?;
    ensure!(
        major >= 28,
        "Docker Engine 28 or newer is required for loopback port isolation"
    );
    Ok(())
}

fn validate_runtime_bind_address(address: IpAddr) -> Result<()> {
    ensure!(
        address.is_loopback(),
        "Runtime ports must bind to a Node loopback address"
    );
    Ok(())
}

fn validate_runtime_network(
    raw: &str,
    expected_name: &str,
    runtime_owner_key: &str,
    runtime_id: &str,
    host_binding: IpAddr,
    container_name: &str,
    development_identity_container: Option<&str>,
    development_gateway_container: Option<&str>,
    development_git_broker_container: Option<&str>,
) -> Result<()> {
    let inspected: DockerNetworkInspection =
        serde_json::from_str(raw).context("Runtime network inspection is invalid")?;
    ensure!(
        inspected.name == expected_name,
        "Runtime network has an unexpected name"
    );
    ensure!(
        inspected.driver == "bridge" && inspected.internal,
        "Runtime network must be an internal dedicated bridge"
    );
    ensure!(
        !inspected.attachable && !inspected.ingress && !inspected.enable_ipv6,
        "Runtime network exposes an unsupported attachment or ingress mode"
    );
    ensure!(
        inspected
            .labels
            .get(RUNTIME_OWNER_LABEL)
            .map(String::as_str)
            == Some(runtime_owner_key)
            && inspected.labels.get(RUNTIME_ID_LABEL).map(String::as_str) == Some(runtime_id),
        "Runtime network ownership labels do not match the Runtime"
    );
    ensure!(
        inspected
            .options
            .get(NETWORK_INTER_CONTAINER_OPTION)
            .map(String::as_str)
            == Some("true"),
        "Runtime network must allow only the validated Egress Broker peer"
    );
    let expected_binding = host_binding.to_string();
    ensure!(
        inspected
            .options
            .get(NETWORK_HOST_BINDING_OPTION)
            .map(String::as_str)
            == Some(expected_binding.as_str()),
        "Runtime network host binding does not match the Node configuration"
    );
    ensure!(
        (1..=(2
            + usize::from(development_identity_container.is_some())
            + usize::from(development_gateway_container.is_some())
            + usize::from(development_git_broker_container.is_some())))
            .contains(&inspected.containers.len())
            && inspected
                .containers
                .values()
                .any(|container| container.name == EGRESS_BROKER_CONTAINER)
            && inspected.containers.values().all(|container| {
                container.name == container_name
                    || container.name == EGRESS_BROKER_CONTAINER
                    || development_identity_container == Some(container.name.as_str())
                    || development_gateway_container == Some(container.name.as_str())
                    || development_git_broker_container == Some(container.name.as_str())
            })
            && development_identity_container.is_none_or(|identity| {
                inspected
                    .containers
                    .values()
                    .any(|container| container.name == identity)
            })
            && development_gateway_container.is_none_or(|gateway| {
                inspected
                    .containers
                    .values()
                    .any(|container| container.name == gateway)
            })
            && development_git_broker_container.is_none_or(|broker| {
                inspected
                    .containers
                    .values()
                    .any(|container| container.name == broker)
            }),
        "Runtime network contains an unexpected container"
    );
    Ok(())
}

fn validate_runtime_container_networks(raw: &str, expected_name: &str) -> Result<()> {
    let networks: BTreeMap<String, serde_json::Value> =
        serde_json::from_str(raw).context("Runtime container network inspection is invalid")?;
    ensure!(
        networks.len() == 1 && networks.contains_key(expected_name),
        "Runtime container must attach only to its dedicated network"
    );
    Ok(())
}

fn validate_runtime_container_security(
    raw: &str,
    expected: &RuntimeContainerExpectation<'_>,
) -> Result<()> {
    let inspected: DockerContainerInspection =
        serde_json::from_str(raw).context("Runtime container inspection is invalid")?;
    ensure!(
        inspected.name.trim_start_matches('/') == expected.container_name,
        "Runtime container has an unexpected name"
    );
    ensure!(
        inspected.config.user == RUNTIME_UID_GID,
        "Runtime container must use the fixed non-root identity"
    );
    ensure!(
        inspected.config.image == expected.image,
        "Runtime container image does not match the pinned specification"
    );
    ensure!(
        inspected.config.working_dir == "/workspaces",
        "Runtime container must use the isolated Runtime workspace root"
    );
    let mut expected_arguments = Vec::new();
    if expected.development_gateway_container.is_some() {
        expected_arguments.extend([
            "--development-gateway-host".to_string(),
            DEVELOPMENT_GATEWAY_ALIAS.to_string(),
        ]);
    }
    if expected.development_git_broker_container.is_some() {
        expected_arguments.extend([
            "--development-git-broker-host".to_string(),
            DEVELOPMENT_GIT_BROKER_ALIAS.to_string(),
        ]);
    }
    ensure!(
        inspected.args == expected_arguments,
        "Runtime container Gateway development arguments do not match Node policy"
    );
    ensure!(
        inspected
            .config
            .labels
            .get(RUNTIME_OWNER_LABEL)
            .map(String::as_str)
            == Some(expected.runtime_owner_key)
            && inspected
                .config
                .labels
                .get(RUNTIME_ID_LABEL)
                .map(String::as_str)
                == Some(expected.runtime_id),
        "Runtime container ownership labels do not match"
    );
    let mut expected_environment = environment_map(expected.image_environment)?;
    ensure!(
        expected_environment
            .keys()
            .all(|name| !forbidden_runtime_image_environment(name)),
        "Runtime image contains credential or network-control environment"
    );
    expected_environment.insert("HTTPS_PROXY".to_string(), EGRESS_PROXY_URL.to_string());
    expected_environment.insert("https_proxy".to_string(), EGRESS_PROXY_URL.to_string());
    expected_environment.insert("NO_PROXY".to_string(), EGRESS_NO_PROXY.to_string());
    expected_environment.insert("no_proxy".to_string(), EGRESS_NO_PROXY.to_string());
    expected_environment.insert("HOME".to_string(), RUNTIME_HOME_PATH.to_string());
    expected_environment.insert(
        "GOOSE_PATH_ROOT".to_string(),
        format!("{RUNTIME_STATE_PATH}/goose"),
    );
    expected_environment.insert(
        "XDG_CONFIG_HOME".to_string(),
        format!("{RUNTIME_STATE_PATH}/config"),
    );
    expected_environment.insert(
        "XDG_DATA_HOME".to_string(),
        format!("{RUNTIME_STATE_PATH}/data"),
    );
    if expected.admission_trust_bundle_file.is_some() {
        expected_environment.insert(
            "PRAXIS_ADMISSION_TRUST_BUNDLE_FILE".to_string(),
            RUNTIME_ADMISSION_TRUST_BUNDLE_PATH.to_string(),
        );
    }
    ensure!(
        environment_map(&inspected.config.environment)? == expected_environment,
        "Runtime container environment does not match the pinned image and Node policy"
    );

    let host = &inspected.host_config;
    ensure!(
        !host.privileged && host.readonly_rootfs && !host.auto_remove && host.init == Some(true),
        "Runtime container privilege or root filesystem policy does not match"
    );
    ensure!(
        host.pid_mode.is_empty()
            && host.ipc_mode == "private"
            && host.uts_mode.is_empty()
            && host.cgroupns_mode == "private",
        "Runtime container must use private PID, IPC, UTS, and cgroup namespaces"
    );
    ensure!(
        host.network_mode == expected.network_name,
        "Runtime container network mode does not match"
    );
    ensure!(
        option_vec_is_empty(&host.cap_add)
            && host
                .cap_drop
                .as_deref()
                .is_some_and(|capabilities| capabilities.len() == 1 && capabilities[0] == "ALL"),
        "Runtime container capabilities do not match the deny-all policy"
    );
    let security_options = host.security_opt.as_deref().unwrap_or_default();
    ensure!(
        security_options.iter().any(|option| {
            option == "no-new-privileges:true" || option == "no-new-privileges=true"
        }) && security_options
            .iter()
            .any(|option| option == RUNTIME_SECCOMP_PROFILE)
            && !security_options
                .iter()
                .any(|option| option.contains("unconfined")),
        "Runtime container security options do not match"
    );
    ensure!(
        host.devices.is_empty()
            && option_vec_is_empty(&host.device_requests)
            && option_vec_is_empty(&host.binds)
            && option_vec_is_empty(&host.links)
            && option_vec_is_empty(&host.volumes_from)
            && option_vec_is_empty(&host.extra_hosts)
            && host.sysctls.as_ref().is_none_or(BTreeMap::is_empty),
        "Runtime container exposes a forbidden host or device attachment"
    );
    validate_runtime_mount_specs(&host.mounts, expected)?;
    ensure!(
        host.restart_policy.name == "no",
        "Runtime container restart policy must be controlled by Node"
    );
    ensure!(
        host.log_config.kind == "none" && host.log_config.config.is_empty(),
        "Runtime container logs must not persist untrusted Coding data on the Node"
    );

    let memory = i64::try_from(expected.resources.memory_bytes)
        .context("Runtime memory limit exceeds Docker range")?;
    let pids = i64::from(expected.resources.pids_limit);
    let nano_cpus = i64::from(expected.resources.cpu_millis)
        .checked_mul(1_000_000)
        .context("Runtime CPU limit exceeds Docker range")?;
    ensure!(
        host.memory == memory
            && host.memory_swap == memory
            && host.nano_cpus == nano_cpus
            && host.pids_limit == Some(pids),
        "Runtime container resource limits do not match"
    );
    ensure!(
        runtime_tmpfs_is_expected(host.tmpfs.as_ref()),
        "Runtime container temporary filesystem policy does not match"
    );
    ensure!(
        runtime_ulimits_are_expected(host.ulimits.as_deref()),
        "Runtime container ulimits do not match"
    );
    validate_runtime_port_binding(
        &host.port_bindings,
        &inspected.network_settings.ports,
        inspected.state.running,
        expected.bind_address,
    )?;
    validate_runtime_mounts(&inspected.mounts, expected)?;
    Ok(())
}

fn option_vec_is_empty<T>(value: &Option<Vec<T>>) -> bool {
    value.as_ref().is_none_or(Vec::is_empty)
}

fn forbidden_runtime_image_environment(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    name.contains("PROXY")
        || name == "DOCKER_HOST"
        || name == "KUBECONFIG"
        || name == "SSH_AUTH_SOCK"
        || name.ends_with("_API_KEY")
        || name.ends_with("_ACCESS_KEY")
        || name.ends_with("_AUTH_TOKEN")
        || name.ends_with("_TOKEN")
        || name.ends_with("_SECRET")
        || name.ends_with("_SECRET_KEY")
        || name.ends_with("_PRIVATE_KEY")
        || name.ends_with("_PASSWORD")
        || name.ends_with("_CREDENTIAL")
        || name.ends_with("_CREDENTIALS")
        || name.ends_with("_DATABASE_URL")
        || name.ends_with("_DSN")
}

fn environment_map(entries: &[String]) -> Result<BTreeMap<String, String>> {
    let mut environment = BTreeMap::new();
    for entry in entries {
        let (name, value) = entry
            .split_once('=')
            .context("Runtime container environment entry is invalid")?;
        ensure!(
            !name.is_empty()
                && environment
                    .insert(name.to_string(), value.to_string())
                    .is_none(),
            "Runtime container environment contains an invalid or duplicate name"
        );
    }
    Ok(environment)
}

fn runtime_tmpfs_is_expected(tmpfs: Option<&BTreeMap<String, String>>) -> bool {
    let Some(tmpfs) = tmpfs else {
        return false;
    };
    if tmpfs.len() != 1 {
        return false;
    }
    let Some(options) = tmpfs.get("/tmp") else {
        return false;
    };
    let values = options.split(',').collect::<BTreeSet<_>>();
    ["rw", "noexec", "nosuid", "nodev"]
        .iter()
        .all(|required| values.contains(required))
        && values
            .iter()
            .any(|value| *value == "size=256m" || *value == "size=268435456")
}

fn runtime_ulimits_are_expected(ulimits: Option<&[DockerUlimit]>) -> bool {
    let Some(ulimits) = ulimits else {
        return false;
    };
    if ulimits.len() != 2 {
        return false;
    }
    ulimits
        .iter()
        .any(|limit| limit.name == "core" && limit.soft == 0 && limit.hard == 0)
        && ulimits
            .iter()
            .any(|limit| limit.name == "nofile" && limit.soft == 4096 && limit.hard == 4096)
}

fn validate_runtime_port_binding(
    configured_bindings: &BTreeMap<String, Option<Vec<DockerPortBinding>>>,
    active_bindings: &BTreeMap<String, Option<Vec<DockerPortBinding>>>,
    running: bool,
    bind_address: IpAddr,
) -> Result<()> {
    ensure!(
        configured_bindings.len() == 1 && configured_bindings.contains_key(RUNTIME_PORT),
        "Runtime container publishes an unexpected port"
    );
    let binding = configured_bindings
        .get(RUNTIME_PORT)
        .and_then(Option::as_deref)
        .filter(|bindings| bindings.len() == 1)
        .and_then(|bindings| bindings.first())
        .context("Runtime container port binding is missing")?;
    ensure!(
        binding.host_ip == bind_address.to_string()
            && (binding.host_port.is_empty()
                || binding.host_port.parse::<u16>().is_ok_and(|port| port > 0)),
        "Runtime container port must use the configured loopback address"
    );
    if running {
        ensure!(
            active_bindings.len() == 1 && active_bindings.contains_key(RUNTIME_PORT),
            "Running Runtime container has an unexpected active port"
        );
        let active = active_bindings
            .get(RUNTIME_PORT)
            .and_then(Option::as_deref)
            .filter(|bindings| bindings.len() == 1)
            .and_then(|bindings| bindings.first())
            .context("Running Runtime container port binding is missing")?;
        ensure!(
            active.host_ip == bind_address.to_string()
                && active.host_port.parse::<u16>().is_ok_and(|port| port > 0),
            "Running Runtime container port must use the configured loopback address"
        );
    }
    Ok(())
}

fn validate_runtime_mounts(
    mounts: &[DockerContainerMount],
    expected: &RuntimeContainerExpectation<'_>,
) -> Result<()> {
    let expected_count = if expected.admission_trust_bundle_file.is_some() {
        4
    } else {
        3
    };
    ensure!(
        mounts.len() == expected_count,
        "Runtime container has an unexpected mount"
    );
    for destination in [
        RUNTIME_WORKSPACES_PATH,
        RUNTIME_STATE_PATH,
        RUNTIME_HOME_PATH,
    ] {
        ensure!(
            mounts.iter().any(|mount| {
                mount.kind == "volume"
                    && mount.name == expected.volume_name
                    && mount.destination == destination
                    && mount.read_write
            }),
            "Runtime container owner volume layout does not match"
        );
    }
    if let Some(path) = expected.admission_trust_bundle_file {
        let source = path.to_string_lossy();
        ensure!(
            mounts.iter().any(|mount| {
                mount.kind == "bind"
                    && mount.source == source
                    && mount.destination == RUNTIME_ADMISSION_TRUST_BUNDLE_PATH
                    && !mount.read_write
            }),
            "Runtime Admission Trust Bundle mount does not match"
        );
    }
    Ok(())
}

fn validate_runtime_mount_specs(
    mounts: &[DockerMountSpec],
    expected: &RuntimeContainerExpectation<'_>,
) -> Result<()> {
    let expected_count = if expected.admission_trust_bundle_file.is_some() {
        4
    } else {
        3
    };
    ensure!(
        mounts.len() == expected_count,
        "Runtime container mount specification changed"
    );
    for (subpath, target) in [
        ("workspaces", RUNTIME_WORKSPACES_PATH),
        ("runtime", RUNTIME_STATE_PATH),
        ("home", RUNTIME_HOME_PATH),
    ] {
        ensure!(
            mounts.iter().any(|mount| {
                mount.kind == "volume"
                    && mount.source == expected.volume_name
                    && mount.target == target
                    && !mount.read_only
                    && mount
                        .volume_options
                        .as_ref()
                        .is_some_and(|options| options.subpath == subpath)
            }),
            "Runtime container owner volume subpath changed"
        );
    }
    if let Some(path) = expected.admission_trust_bundle_file {
        ensure!(
            mounts.iter().any(|mount| {
                mount.kind == "bind"
                    && mount.source == path.to_string_lossy().as_ref()
                    && mount.target == RUNTIME_ADMISSION_TRUST_BUNDLE_PATH
                    && mount.read_only
                    && mount.volume_options.is_none()
            }),
            "Runtime Admission Trust Bundle mount specification changed"
        );
    }
    Ok(())
}

fn validate_runtime_resources(resources: &RuntimeResources) -> Result<()> {
    ensure!(
        resources.cpu_millis > 0,
        "Runtime CPU limit must be greater than zero"
    );
    ensure!(
        resources.memory_bytes > 0,
        "Runtime memory limit must be greater than zero"
    );
    ensure!(
        resources.pids_limit > 0,
        "Runtime PID limit must be greater than zero"
    );
    Ok(())
}

fn validate_runtime_policy_revisions(spec: &RuntimeSpec) -> Result<()> {
    ensure!(
        spec.security_profile_revision == RUNTIME_SECURITY_PROFILE_REVISION,
        "unsupported Runtime security profile revision"
    );
    ensure!(
        spec.network_policy_revision == RUNTIME_NETWORK_POLICY_REVISION,
        "unsupported Runtime network policy revision"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        DEVELOPMENT_GATEWAY_ALIAS, DEVELOPMENT_GIT_BROKER_ALIAS, EGRESS_BROKER_CONTAINER,
        EGRESS_OUTBOUND_NETWORK, EgressBrokerCreatePlan, EgressOutboundNetworkPlan,
        RUNTIME_CORE_ULIMIT, RUNTIME_NETWORK_POLICY_REVISION, RUNTIME_NOFILE_ULIMIT,
        RUNTIME_SECCOMP_PROFILE, RUNTIME_SECURITY_PROFILE_REVISION, RUNTIME_TMPFS, RUNTIME_UID_GID,
        RuntimeContainerExpectation, RuntimeCreatePlan, RuntimeNetworkPlan,
        ensure_image_available_with, owner_volume_name, runtime_publish_argument,
        valid_docker_resource_id, validate_docker_security_options, validate_docker_version,
        validate_pinned_image, validate_runtime_bind_address, validate_runtime_container_networks,
        validate_runtime_container_security, validate_runtime_network,
        validate_runtime_policy_revisions, validate_runtime_resources,
    };
    use praxis_protocol::{OciImage, RuntimeDriverKind, RuntimeResources, RuntimeSpec};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[tokio::test]
    async fn available_image_is_not_pulled() {
        let pulls = Arc::new(AtomicUsize::new(0));
        let pull_count = pulls.clone();

        ensure_image_available_with(
            || async { Ok(true) },
            || async move {
                pull_count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .unwrap();

        assert_eq!(pulls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn missing_image_is_pulled_once() {
        let pulls = Arc::new(AtomicUsize::new(0));
        let pull_count = pulls.clone();

        ensure_image_available_with(
            || async { Ok(false) },
            || async move {
                pull_count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .unwrap();

        assert_eq!(pulls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn owner_volume_identity_is_stable_and_does_not_expose_the_owner_key() {
        let first = owner_volume_name("owner-user-a").unwrap();
        let second = owner_volume_name("owner-user-a").unwrap();
        let other = owner_volume_name("owner-user-b").unwrap();

        assert_eq!(first, second);
        assert_ne!(first, other);
        assert!(first.starts_with("praxis-owner-") && first.ends_with("-data"));
        assert!(!first.contains("owner-user-a"));
    }

    #[test]
    fn runtime_policy_revisions_are_code_owned() {
        let valid = RuntimeSpec {
            driver: RuntimeDriverKind::Docker,
            image: OciImage {
                reference: "registry.example/runtime".into(),
                digest: format!("sha256:{}", "a".repeat(64)),
            },
            resources: RuntimeResources {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
                volume_bytes: 10 << 30,
                pids_limit: 256,
            },
            security_profile_revision: RUNTIME_SECURITY_PROFILE_REVISION.into(),
            network_policy_revision: RUNTIME_NETWORK_POLICY_REVISION.into(),
        };
        validate_runtime_policy_revisions(&valid).unwrap();

        let mut changed = valid.clone();
        changed.security_profile_revision = "attacker-security".into();
        assert!(validate_runtime_policy_revisions(&changed).is_err());
        changed = valid;
        changed.network_policy_revision = "attacker-network".into();
        assert!(validate_runtime_policy_revisions(&changed).is_err());
    }

    #[test]
    fn docker_resource_identity_is_canonical_lower_hex() {
        assert!(valid_docker_resource_id(&"a".repeat(64)));
        assert!(!valid_docker_resource_id(&"A".repeat(64)));
        assert!(!valid_docker_resource_id("short"));
    }

    #[test]
    fn egress_broker_requires_an_immutable_image_and_minimal_container() {
        let digest = "a".repeat(64);
        validate_pinned_image(&format!("registry.example/praxis-node@sha256:{digest}")).unwrap();
        validate_pinned_image(&format!("sha256:{digest}")).unwrap();
        for invalid in [
            "registry.example/praxis-node:latest".to_string(),
            "registry.example/praxis-node@sha256:short".to_string(),
            format!("registry.example/bad image@sha256:{digest}"),
        ] {
            assert!(validate_pinned_image(&invalid).is_err());
        }

        let arguments = EgressBrokerCreatePlan {
            image: &format!("sha256:{digest}"),
            policy_directory: std::path::Path::new("/var/lib/praxis-node/egress"),
            user: "1000:1000",
        }
        .arguments();
        assert!(has_pair(&arguments, "--name", EGRESS_BROKER_CONTAINER));
        assert!(has_pair(&arguments, "--network", EGRESS_OUTBOUND_NETWORK));
        assert!(has_pair(&arguments, "--user", "1000:1000"));
        assert!(has_pair(&arguments, "--cap-drop", "ALL"));
        assert!(has_pair(
            &arguments,
            "--security-opt",
            "no-new-privileges=true"
        ));
        assert!(arguments.iter().any(|argument| argument == "--read-only"));
        assert!(!arguments.iter().any(|argument| {
            argument == "--publish"
                || argument == "--privileged"
                || argument.contains("docker.sock")
                || argument.contains("host.docker.internal")
        }));

        let network = EgressOutboundNetworkPlan.arguments();
        assert!(has_pair(&network, "--driver", "bridge"));
        assert!(!network.iter().any(|argument| argument == "--internal"));
        assert!(has_pair(
            &network,
            "--opt",
            "com.docker.network.bridge.enable_icc=false"
        ));
    }

    #[test]
    fn runtime_create_plan_keeps_host_and_privileged_controls_out() {
        let arguments = RuntimeCreatePlan {
            container_name: "praxis-runtime-test",
            network_name: "praxis-network-test",
            runtime_owner_key: "owner-test",
            runtime_id: "runtime-test",
            volume_name: "test",
            published_port: "127.0.0.1::3000",
            cpus: "1.000",
            memory: "1073741824",
            pids: "256",
            admission_trust_bundle_mount: None,
            development_gateway_host: None,
            development_git_broker_host: None,
            image: "registry.example/runtime@sha256:digest",
        }
        .arguments();

        assert!(has_pair(&arguments, "--user", RUNTIME_UID_GID));
        assert!(has_pair(&arguments, "--network", "praxis-network-test"));
        assert!(has_pair(&arguments, "--cap-drop", "ALL"));
        assert!(has_pair(
            &arguments,
            "--security-opt",
            "no-new-privileges=true"
        ));
        assert!(has_pair(
            &arguments,
            "--security-opt",
            RUNTIME_SECCOMP_PROFILE
        ));
        assert!(has_pair(&arguments, "--ipc", "private"));
        assert!(has_pair(&arguments, "--cgroupns", "private"));
        assert!(has_pair(&arguments, "--restart", "no"));
        assert!(has_pair(&arguments, "--log-driver", "none"));
        assert!(arguments.iter().any(|argument| argument == "--init"));
        assert!(arguments.iter().any(|argument| argument == "--read-only"));
        assert!(has_pair(&arguments, "--tmpfs", RUNTIME_TMPFS));
        assert!(has_pair(&arguments, "--ulimit", RUNTIME_CORE_ULIMIT));
        assert!(has_pair(&arguments, "--ulimit", RUNTIME_NOFILE_ULIMIT));
        assert!(has_pair(&arguments, "--pids-limit", "256"));
        assert!(has_pair(&arguments, "--memory", "1073741824"));
        assert!(has_pair(&arguments, "--memory-swap", "1073741824"));
        assert!(has_pair(&arguments, "--cpus", "1.000"));
        assert!(has_pair(
            &arguments,
            "--env",
            "HTTPS_PROXY=http://praxis-egress:32100"
        ));
        assert!(has_pair(
            &arguments,
            "--env",
            "https_proxy=http://praxis-egress:32100"
        ));
        assert!(has_pair(
            &arguments,
            "--env",
            "NO_PROXY=127.0.0.1,localhost"
        ));
        assert!(has_pair(
            &arguments,
            "--env",
            "no_proxy=127.0.0.1,localhost"
        ));
        for expected in [
            "type=volume,src=test,dst=/workspaces,volume-subpath=workspaces",
            "type=volume,src=test,dst=/var/lib/praxis,volume-subpath=runtime",
            "type=volume,src=test,dst=/home/praxis,volume-subpath=home",
        ] {
            assert!(has_pair(&arguments, "--mount", expected));
        }
        for expected in [
            "HOME=/home/praxis",
            "GOOSE_PATH_ROOT=/var/lib/praxis/goose",
            "XDG_CONFIG_HOME=/var/lib/praxis/config",
            "XDG_DATA_HOME=/var/lib/praxis/data",
        ] {
            assert!(has_pair(&arguments, "--env", expected));
        }
        assert!(!arguments.iter().any(|argument| {
            matches!(
                argument.as_str(),
                "--privileged" | "--pid" | "--uts" | "--device" | "--add-host"
            ) || argument.contains("host.docker.internal")
                || argument.contains("/var/run/docker.sock")
        }));
    }

    #[test]
    fn docker_preflight_requires_builtin_seccomp() {
        validate_docker_security_options(r#"["name=seccomp,profile=builtin","name=cgroupns"]"#)
            .unwrap();

        for unavailable in [
            r#"["name=cgroupns"]"#,
            r#"["name=seccomp,profile=unconfined"]"#,
            "not-json",
        ] {
            assert!(validate_docker_security_options(unavailable).is_err());
        }
    }

    #[test]
    fn runtime_resources_must_create_real_limits() {
        let valid = RuntimeResources {
            cpu_millis: 1,
            memory_bytes: 1,
            volume_bytes: 0,
            pids_limit: 1,
        };
        validate_runtime_resources(&valid).unwrap();

        for invalid in [
            RuntimeResources {
                cpu_millis: 0,
                ..valid.clone()
            },
            RuntimeResources {
                memory_bytes: 0,
                ..valid.clone()
            },
            RuntimeResources {
                pids_limit: 0,
                ..valid
            },
        ] {
            assert!(validate_runtime_resources(&invalid).is_err());
        }
    }

    #[test]
    fn runtime_create_plan_mounts_only_public_admission_trust() {
        let mount = "type=bind,src=/etc/praxis/admission-trust-bundle.json,dst=/run/praxis/admission-trust-bundle.json,readonly";
        let arguments = RuntimeCreatePlan {
            container_name: "praxis-runtime-test",
            network_name: "praxis-network-test",
            runtime_owner_key: "owner-test",
            runtime_id: "runtime-test",
            volume_name: "test",
            published_port: "127.0.0.1::3000",
            cpus: "1.000",
            memory: "1073741824",
            pids: "256",
            admission_trust_bundle_mount: Some(mount),
            development_gateway_host: None,
            development_git_broker_host: None,
            image: "registry.example/runtime@sha256:digest",
        }
        .arguments();

        assert!(has_pair(&arguments, "--mount", mount));
        assert!(has_pair(
            &arguments,
            "--env",
            "PRAXIS_ADMISSION_TRUST_BUNDLE_FILE=/run/praxis/admission-trust-bundle.json"
        ));
        assert!(!arguments.iter().any(|argument| {
            argument.contains("GUARD_TOKEN")
                || argument.contains("SERVICE_TOKEN")
                || argument.contains("ADMISSION_ARTIFACT")
        }));
    }

    #[test]
    fn runtime_create_plan_pins_development_service_aliases() {
        let arguments = RuntimeCreatePlan {
            container_name: "praxis-runtime-test",
            network_name: "praxis-network-test",
            runtime_owner_key: "owner-test",
            runtime_id: "runtime-test",
            volume_name: "test",
            published_port: "127.0.0.1::3000",
            cpus: "1.000",
            memory: "1073741824",
            pids: "256",
            admission_trust_bundle_mount: None,
            development_gateway_host: Some(DEVELOPMENT_GATEWAY_ALIAS),
            development_git_broker_host: Some(DEVELOPMENT_GIT_BROKER_ALIAS),
            image: "registry.example/runtime@sha256:digest",
        }
        .arguments();

        assert_eq!(
            arguments[arguments.len() - 5..],
            [
                "registry.example/runtime@sha256:digest",
                "--development-gateway-host",
                DEVELOPMENT_GATEWAY_ALIAS,
                "--development-git-broker-host",
                DEVELOPMENT_GIT_BROKER_ALIAS,
            ]
        );
        assert!(!arguments.iter().any(|argument| argument.contains("TOKEN")));
    }

    #[test]
    fn runtime_network_plan_is_dedicated_and_owned() {
        let arguments = RuntimeNetworkPlan {
            network_name: "praxis-network-runtime-test",
            runtime_owner_key: "owner-test",
            runtime_id: "runtime-test",
            host_binding: "127.0.0.1".parse().unwrap(),
        }
        .arguments();

        assert!(has_pair(&arguments, "--driver", "bridge"));
        assert!(arguments.iter().any(|argument| argument == "--internal"));
        assert!(arguments.iter().any(|argument| argument == "--ipv6=false"));
        assert!(has_pair(
            &arguments,
            "--label",
            "io.praxis.runtime-owner=owner-test"
        ));
        assert!(has_pair(
            &arguments,
            "--label",
            "io.praxis.runtime=runtime-test"
        ));
        assert!(has_pair(
            &arguments,
            "--opt",
            "com.docker.network.bridge.enable_icc=true"
        ));
        assert!(has_pair(
            &arguments,
            "--opt",
            "com.docker.network.bridge.host_binding_ipv4=127.0.0.1"
        ));
        assert_eq!(
            arguments.last().map(String::as_str),
            Some("praxis-network-runtime-test")
        );
    }

    #[test]
    fn runtime_network_inspection_rejects_topology_drift() {
        let valid = r#"{
            "Id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "Name":"praxis-network-runtime-test",
            "Driver":"bridge",
            "Internal":true,
            "Attachable":false,
            "Ingress":false,
            "EnableIPv6":false,
            "Labels":{"io.praxis.runtime-owner":"owner-test","io.praxis.runtime":"runtime-test"},
            "Options":{"com.docker.network.bridge.enable_icc":"true","com.docker.network.bridge.host_binding_ipv4":"127.0.0.1"},
            "Containers":{
                "broker-id":{"Name":"praxis-runtime-egress"},
                "container-id":{"Name":"praxis-runtime-runtime-test"}
            }
        }"#;
        let validate = |raw: &str| {
            validate_runtime_network(
                raw,
                "praxis-network-runtime-test",
                "owner-test",
                "runtime-test",
                "127.0.0.1".parse().unwrap(),
                "praxis-runtime-runtime-test",
                None,
                None,
                None,
            )
        };
        validate(valid).unwrap();

        for invalid in [
            valid.replace("\"Internal\":true", "\"Internal\":false"),
            valid.replace("\"Attachable\":false", "\"Attachable\":true"),
            valid.replace("\"EnableIPv6\":false", "\"EnableIPv6\":true"),
            valid.replace("enable_icc\":\"true", "enable_icc\":\"false"),
            valid.replace("owner-test\"", "owner-other\""),
            valid.replace(
                "\"Name\":\"praxis-runtime-runtime-test\"",
                "\"Name\":\"praxis-runtime-other\"",
            ),
        ] {
            assert!(validate(&invalid).is_err());
        }
    }

    #[test]
    fn configured_development_services_are_the_only_additional_runtime_network_peers() {
        let valid = r#"{
            "Id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "Name":"praxis-network-runtime-test",
            "Driver":"bridge",
            "Internal":true,
            "Attachable":false,
            "Ingress":false,
            "EnableIPv6":false,
            "Labels":{"io.praxis.runtime-owner":"owner-test","io.praxis.runtime":"runtime-test"},
            "Options":{"com.docker.network.bridge.enable_icc":"true","com.docker.network.bridge.host_binding_ipv4":"127.0.0.1"},
            "Containers":{
                "broker-id":{"Name":"praxis-runtime-egress"},
                "container-id":{"Name":"praxis-runtime-runtime-test"},
                "gateway-id":{"Name":"praxis-model-development"}
            }
        }"#;
        let validate = |raw: &str| {
            validate_runtime_network(
                raw,
                "praxis-network-runtime-test",
                "owner-test",
                "runtime-test",
                "127.0.0.1".parse().unwrap(),
                "praxis-runtime-runtime-test",
                None,
                Some("praxis-model-development"),
                None,
            )
        };
        validate(valid).unwrap();
        assert!(
            validate(&valid.replace("praxis-model-development", "attacker-container")).is_err()
        );
        assert!(
            validate_runtime_network(
                valid,
                "praxis-network-runtime-test",
                "owner-test",
                "runtime-test",
                "127.0.0.1".parse().unwrap(),
                "praxis-runtime-runtime-test",
                None,
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn runtime_container_must_have_exactly_one_dedicated_network() {
        validate_runtime_container_networks(
            r#"{"praxis-network-runtime-test":{"NetworkID":"network-id"}}"#,
            "praxis-network-runtime-test",
        )
        .unwrap();

        for invalid in [
            r#"{}"#,
            r#"{"bridge":{"NetworkID":"network-id"}}"#,
            r#"{"praxis-network-runtime-test":{},"bridge":{}}"#,
            "not-json",
        ] {
            assert!(
                validate_runtime_container_networks(invalid, "praxis-network-runtime-test")
                    .is_err()
            );
        }
    }

    #[test]
    fn runtime_container_security_is_revalidated_from_docker_inspect() {
        let resources = RuntimeResources {
            cpu_millis: 1000,
            memory_bytes: 1_073_741_824,
            volume_bytes: 0,
            pids_limit: 256,
        };
        let image_environment = vec!["PATH=/usr/local/bin:/usr/bin:/bin".to_string()];
        let expected = RuntimeContainerExpectation {
            container_name: "praxis-runtime-runtime-test",
            network_name: "praxis-network-runtime-test",
            runtime_owner_key: "owner-test",
            runtime_id: "runtime-test",
            volume_name: "praxis-runtime-runtime-test-data",
            image: "registry.example/runtime@sha256:digest",
            resources: &resources,
            bind_address: "127.0.0.1".parse().unwrap(),
            image_environment: &image_environment,
            admission_trust_bundle_file: None,
            development_gateway_container: None,
            development_git_broker_container: None,
        };
        let valid = serde_json::json!({
            "Name": "/praxis-runtime-runtime-test",
            "Config": {
                "User": "10001:10001",
                "Image": "registry.example/runtime@sha256:digest",
                "WorkingDir": "/workspaces",
                "Env": [
                    "PATH=/usr/local/bin:/usr/bin:/bin",
                    "HTTPS_PROXY=http://praxis-egress:32100",
                    "https_proxy=http://praxis-egress:32100",
                    "NO_PROXY=127.0.0.1,localhost",
                    "no_proxy=127.0.0.1,localhost",
                    "HOME=/home/praxis",
                    "GOOSE_PATH_ROOT=/var/lib/praxis/goose",
                    "XDG_CONFIG_HOME=/var/lib/praxis/config",
                    "XDG_DATA_HOME=/var/lib/praxis/data"
                ],
                "Labels": {
                    "io.praxis.runtime-owner": "owner-test",
                    "io.praxis.runtime": "runtime-test"
                }
            },
            "HostConfig": {
                "Privileged": false,
                "ReadonlyRootfs": true,
                "AutoRemove": false,
                "Init": true,
                "PidMode": "",
                "IpcMode": "private",
                "UTSMode": "",
                "CgroupnsMode": "private",
                "NetworkMode": "praxis-network-runtime-test",
                "CapAdd": null,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges:true", "seccomp=builtin"],
                "Devices": [],
                "DeviceRequests": null,
                "Binds": null,
                "Mounts": [
                    {
                        "Type": "volume",
                        "Source": "praxis-runtime-runtime-test-data",
                        "Target": "/workspaces",
                        "ReadOnly": false,
                        "VolumeOptions": {"Subpath": "workspaces"}
                    },
                    {
                        "Type": "volume",
                        "Source": "praxis-runtime-runtime-test-data",
                        "Target": "/var/lib/praxis",
                        "ReadOnly": false,
                        "VolumeOptions": {"Subpath": "runtime"}
                    },
                    {
                        "Type": "volume",
                        "Source": "praxis-runtime-runtime-test-data",
                        "Target": "/home/praxis",
                        "ReadOnly": false,
                        "VolumeOptions": {"Subpath": "home"}
                    }
                ],
                "Links": null,
                "VolumesFrom": null,
                "ExtraHosts": null,
                "Sysctls": null,
                "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=268435456"},
                "PortBindings": {
                    "3000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "49152"}]
                },
                "RestartPolicy": {"Name": "no"},
                "LogConfig": {"Type": "none", "Config": {}},
                "Memory": 1073741824_i64,
                "MemorySwap": 1073741824_i64,
                "NanoCpus": 1000000000_i64,
                "PidsLimit": 256,
                "Ulimits": [
                    {"Name": "core", "Soft": 0, "Hard": 0},
                    {"Name": "nofile", "Soft": 4096, "Hard": 4096}
                ]
            },
            "Id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "State": {"Running": true, "StartedAt": "2026-12-10T01:02:03.123456789Z"},
            "NetworkSettings": {
                "Ports": {
                    "3000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "49152"}]
                }
            },
            "Mounts": [
                {
                    "Type": "volume",
                    "Name": "praxis-runtime-runtime-test-data",
                    "Source": "/var/lib/docker/volumes/praxis-runtime-runtime-test-data/_data/workspaces",
                    "Destination": "/workspaces",
                    "RW": true
                },
                {
                    "Type": "volume",
                    "Name": "praxis-runtime-runtime-test-data",
                    "Source": "/var/lib/docker/volumes/praxis-runtime-runtime-test-data/_data/runtime",
                    "Destination": "/var/lib/praxis",
                    "RW": true
                },
                {
                    "Type": "volume",
                    "Name": "praxis-runtime-runtime-test-data",
                    "Source": "/var/lib/docker/volumes/praxis-runtime-runtime-test-data/_data/home",
                    "Destination": "/home/praxis",
                    "RW": true
                }
            ]
        });
        validate_runtime_container_security(&valid.to_string(), &expected).unwrap();

        let changed = |pointer: &str, value: serde_json::Value| {
            let mut document = valid.clone();
            *document.pointer_mut(pointer).unwrap() = value;
            document.to_string()
        };
        let rejected = [
            changed("/Config/User", serde_json::json!("0:0")),
            changed(
                "/Config/Env",
                serde_json::json!([
                    "PATH=/usr/local/bin:/usr/bin:/bin",
                    "HTTPS_PROXY=http://praxis-egress:32100",
                    "https_proxy=http://praxis-egress:32100",
                    "NO_PROXY=127.0.0.1,localhost",
                    "no_proxy=127.0.0.1,localhost",
                    "HOME=/home/praxis",
                    "GOOSE_PATH_ROOT=/var/lib/praxis/goose",
                    "XDG_CONFIG_HOME=/var/lib/praxis/config",
                    "XDG_DATA_HOME=/var/lib/praxis/data",
                    "AWS_SECRET_ACCESS_KEY=attacker-controlled"
                ]),
            ),
            changed(
                "/Config/Image",
                serde_json::json!("registry.example/other:latest"),
            ),
            changed(
                "/Config/Labels/io.praxis.runtime",
                serde_json::json!("runtime-other"),
            ),
            changed("/HostConfig/Privileged", serde_json::json!(true)),
            changed("/HostConfig/ReadonlyRootfs", serde_json::json!(false)),
            changed("/HostConfig/Init", serde_json::json!(false)),
            changed("/HostConfig/PidMode", serde_json::json!("host")),
            changed("/HostConfig/IpcMode", serde_json::json!("host")),
            changed("/HostConfig/UTSMode", serde_json::json!("host")),
            changed("/HostConfig/CgroupnsMode", serde_json::json!("host")),
            changed("/HostConfig/NetworkMode", serde_json::json!("host")),
            changed("/HostConfig/CapAdd", serde_json::json!(["SYS_ADMIN"])),
            changed("/HostConfig/CapDrop", serde_json::json!([])),
            changed(
                "/HostConfig/SecurityOpt",
                serde_json::json!(["seccomp=unconfined"]),
            ),
            changed(
                "/HostConfig/Devices",
                serde_json::json!([{"PathOnHost": "/dev/kvm"}]),
            ),
            changed(
                "/HostConfig/Binds",
                serde_json::json!(["/var/run/docker.sock:/var/run/docker.sock"]),
            ),
            changed(
                "/HostConfig/Mounts/0/VolumeOptions/Subpath",
                serde_json::json!("home"),
            ),
            changed(
                "/HostConfig/ExtraHosts",
                serde_json::json!(["host.docker.internal:host-gateway"]),
            ),
            changed("/HostConfig/MemorySwap", serde_json::json!(-1)),
            changed("/HostConfig/LogConfig/Type", serde_json::json!("json-file")),
            changed(
                "/HostConfig/Tmpfs/~1tmp",
                serde_json::json!("rw,size=268435456"),
            ),
            changed("/HostConfig/Ulimits/1/Hard", serde_json::json!(65535)),
            changed(
                "/HostConfig/PortBindings/3000~1tcp/0/HostIp",
                serde_json::json!("0.0.0.0"),
            ),
            changed(
                "/NetworkSettings/Ports/3000~1tcp/0/HostIp",
                serde_json::json!("0.0.0.0"),
            ),
            changed(
                "/Mounts/0/Name",
                serde_json::json!("other-user-runtime-data"),
            ),
        ];
        for inspection in rejected {
            assert!(validate_runtime_container_security(&inspection, &expected).is_err());
        }

        let mut extra_mount = valid;
        extra_mount["Mounts"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "Type": "bind",
                "Name": "",
                "Source": "/var/run/docker.sock",
                "Destination": "/var/run/docker.sock",
                "RW": true
            }));
        assert!(validate_runtime_container_security(&extra_mount.to_string(), &expected).is_err());
    }

    #[test]
    fn docker_version_must_protect_loopback_published_ports() {
        for supported in ["28.0.0", "29.10.1", "100.0.0"] {
            validate_docker_version(supported).unwrap();
        }
        for unsupported in ["27.5.1", "", "not-a-version"] {
            assert!(validate_docker_version(unsupported).is_err());
        }
    }

    #[test]
    fn runtime_publish_argument_handles_ipv4_and_ipv6_loopback() {
        assert_eq!(
            runtime_publish_argument("127.0.0.1".parse().unwrap()),
            "127.0.0.1::3000"
        );
        assert_eq!(
            runtime_publish_argument("::1".parse().unwrap()),
            "[::1]::3000"
        );
    }

    #[test]
    fn runtime_ports_must_bind_only_to_loopback() {
        for allowed in ["127.0.0.1", "::1"] {
            validate_runtime_bind_address(allowed.parse().unwrap()).unwrap();
        }
        for rejected in ["0.0.0.0", "10.0.0.5", "169.254.169.254", "::"] {
            assert!(validate_runtime_bind_address(rejected.parse().unwrap()).is_err());
        }
    }

    fn has_pair(arguments: &[String], key: &str, value: &str) -> bool {
        arguments
            .windows(2)
            .any(|pair| pair[0] == key && pair[1] == value)
    }
}
