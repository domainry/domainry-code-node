mod access;
mod api;
mod capabilities;
mod control;
mod docker;
mod guard;
mod host_power;
mod identity;
mod notification;
mod relay;
mod source;
mod state;

use anyhow::{Context, Result, ensure};
use clap::{Parser, ValueEnum};
use domainry_code_protocol::NodePlacement;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const NODE_PORT: u16 = 31888;

#[derive(Debug, Parser)]
#[command(name = "domainry-code-node")]
struct Args {
    #[arg(long, default_value_os_t = default_data_dir())]
    data_dir: PathBuf,
    #[arg(long)]
    control_url: Option<String>,
    #[arg(long)]
    control_enrollment_key_file: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = PlacementKind::Local)]
    placement: PlacementKind,
    #[arg(long)]
    cloud_provider: Option<String>,
    #[arg(long)]
    cloud_region: Option<String>,
    #[arg(long)]
    cloud_availability_zone: Option<String>,
    #[arg(long)]
    enterprise_site_id: Option<String>,
    #[arg(long)]
    enterprise_network_zone: Option<String>,
    #[arg(long, default_value_t = false)]
    enterprise_air_gapped: bool,
    #[arg(long, default_value = "127.0.0.1")]
    runtime_bind_address: IpAddr,
    #[arg(long, default_value = "127.0.0.1")]
    runtime_advertise_host: String,
    #[arg(long)]
    runtime_control_advertise_host: Option<String>,
    #[arg(long)]
    workspace_volume_driver: Option<String>,
    #[arg(long)]
    workspace_volume_quota_option: Option<String>,
    #[arg(long = "workspace-volume-option")]
    workspace_volume_options: Vec<String>,
    #[arg(long)]
    runtime_guard_file: Option<PathBuf>,
    #[arg(long)]
    runtime_notification_file: Option<PathBuf>,
    #[arg(long, default_value = "http://127.0.0.1:31942")]
    secret_endpoint: String,
    #[arg(long)]
    secret_token_file: Option<PathBuf>,
    #[arg(long, default_value = "http://127.0.0.1:31941")]
    usage_endpoint: String,
    #[arg(long)]
    usage_token_file: Option<PathBuf>,
    #[arg(long, default_value = "domainry-code-node")]
    source_caller_id: String,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PlacementKind {
    Local,
    Cloud,
    Enterprise,
}

impl Args {
    fn node_placement(&self) -> Result<NodePlacement> {
        match self.placement {
            PlacementKind::Local => Ok(NodePlacement::Local {
                requires_user_session: cfg!(any(target_os = "macos", target_os = "windows")),
            }),
            PlacementKind::Cloud => Ok(NodePlacement::Cloud {
                provider: self
                    .cloud_provider
                    .clone()
                    .context("--cloud-provider is required for cloud placement")?,
                region: self
                    .cloud_region
                    .clone()
                    .context("--cloud-region is required for cloud placement")?,
                availability_zone: self.cloud_availability_zone.clone(),
            }),
            PlacementKind::Enterprise => Ok(NodePlacement::Enterprise {
                site_id: self
                    .enterprise_site_id
                    .clone()
                    .context("--enterprise-site-id is required for enterprise placement")?,
                network_zone: self
                    .enterprise_network_zone
                    .clone()
                    .context("--enterprise-network-zone is required for enterprise placement")?,
                air_gapped: self.enterprise_air_gapped,
            }),
        }
    }
}

fn default_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        return std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Domainry")
            .join("CodeNode");
    }
    #[cfg(not(target_os = "windows"))]
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".domainry-code-node")
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_target(false).init();
    let args = Args::parse();
    let placement = args.node_placement()?;
    ensure!(
        valid_advertise_host(&args.runtime_advertise_host),
        "--runtime-advertise-host must be a hostname or IP address"
    );
    let runtime_control_advertise_host = args
        .runtime_control_advertise_host
        .clone()
        .unwrap_or_else(|| args.runtime_advertise_host.clone());
    ensure!(
        valid_advertise_host(&runtime_control_advertise_host),
        "--runtime-control-advertise-host must be a hostname or IP address"
    );
    let workspace_volume_driver = args
        .workspace_volume_driver
        .or_else(|| nonempty_environment("DOMAINRY_WORKSPACE_VOLUME_DRIVER"));
    let workspace_volume_quota_option = args
        .workspace_volume_quota_option
        .or_else(|| nonempty_environment("DOMAINRY_WORKSPACE_VOLUME_QUOTA_OPTION"));
    let workspace_volume_options = if args.workspace_volume_options.is_empty() {
        match nonempty_environment("DOMAINRY_WORKSPACE_VOLUME_OPTIONS") {
            Some(value) => serde_json::from_str::<Vec<String>>(&value).context(
                "DOMAINRY_WORKSPACE_VOLUME_OPTIONS must be a JSON array of key=value strings",
            )?,
            None => Vec::new(),
        }
    } else {
        args.workspace_volume_options
    };
    let workspace_volume = docker::WorkspaceVolumeConfig::from_args(
        workspace_volume_driver,
        workspace_volume_quota_option,
        workspace_volume_options,
    )?;
    let runtime_guard_file = args
        .runtime_guard_file
        .or_else(|| nonempty_environment("DOMAINRY_RUNTIME_GUARD_FILE").map(PathBuf::from))
        .context("--runtime-guard-file or DOMAINRY_RUNTIME_GUARD_FILE is required")?;
    let runtime_guard = Arc::new(guard::load(&runtime_guard_file)?);
    let runtime_notification_file = args
        .runtime_notification_file
        .or_else(|| nonempty_environment("DOMAINRY_RUNTIME_NOTIFICATION_FILE").map(PathBuf::from))
        .context("--runtime-notification-file or DOMAINRY_RUNTIME_NOTIFICATION_FILE is required")?;
    let runtime_notification = Arc::new(notification::load(&runtime_notification_file)?);
    let secret_token_file = args
        .secret_token_file
        .or_else(|| nonempty_environment("DOMAINRY_SECRET_TOKEN_FILE").map(PathBuf::from))
        .context("--secret-token-file or DOMAINRY_SECRET_TOKEN_FILE is required")?;
    let usage_token_file = args
        .usage_token_file
        .or_else(|| nonempty_environment("DOMAINRY_USAGE_TOKEN_FILE").map(PathBuf::from))
        .context("--usage-token-file or DOMAINRY_USAGE_TOKEN_FILE is required")?;
    let runtime_sources = Arc::new(source::RuntimeSources::new(
        args.secret_endpoint,
        secret_token_file,
        args.usage_endpoint,
        usage_token_file,
        args.source_caller_id,
    )?);
    let relay_state = Arc::new(relay::RelayState::default());
    let store = Arc::new(state::NodeStore::open(args.data_dir.clone()).await?);
    let local_api_token = local_api_token(&args.data_dir)?;
    let signing_identity = Arc::new(identity::NodeSigningIdentity::load(&args.data_dir)?);
    let node_id = store.node_id().await?;
    let driver = Arc::new(docker::DockerRuntimeDriver::new(
        store.clone(),
        node_id,
        args.runtime_bind_address,
        args.runtime_advertise_host.clone(),
        runtime_control_advertise_host,
        args.data_dir.join("snapshots"),
        workspace_volume.clone(),
        runtime_sources,
        runtime_guard,
        runtime_notification,
    ));
    driver.preflight().await?;
    driver.reconcile().await?;
    tokio::spawn(host_power::monitor(store.clone(), driver.clone()));
    if let Some(control_url) = args.control_url.clone() {
        let control_enrollment_key_file = args
            .control_enrollment_key_file
            .or_else(|| {
                nonempty_environment("DOMAINRY_NODE_ENROLLMENT_KEY_FILE").map(PathBuf::from)
            })
            .context(
                "--control-enrollment-key-file or DOMAINRY_NODE_ENROLLMENT_KEY_FILE is required when --control-url is configured",
            )?;
        let enrollment_identity = Arc::new(identity::NodeEnrollmentIdentity::load(
            &control_enrollment_key_file,
        )?);
        tokio::spawn(control::run(
            control_url,
            store.clone(),
            driver.clone(),
            args.data_dir.clone(),
            placement,
            signing_identity,
            enrollment_identity,
            workspace_volume.clone(),
            relay_state.clone(),
        ));
    }
    let app = api::router(
        api::AppState::new(store, driver, args.data_dir, workspace_volume, relay_state),
        local_api_token,
    );
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), NODE_PORT);
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!(%address, "Domainry Code Node started");
    axum::serve(listener, app).await?;
    Ok(())
}

fn valid_advertise_host(value: &str) -> bool {
    !value.trim().is_empty() && !value.contains('/') && !value.contains("://")
}

fn nonempty_environment(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn local_api_token(data_dir: &Path) -> Result<String> {
    let path = data_dir.join("node-api-token");
    if path.exists() {
        let token = std::fs::read_to_string(&path)?;
        let token = token.trim().to_string();
        ensure!(!token.is_empty(), "Node API token file is empty");
        return Ok(token);
    }
    let token = format!("node_token_{}", uuid::Uuid::now_v7());
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    writeln!(options.open(path)?, "{token}")?;
    Ok(token)
}
