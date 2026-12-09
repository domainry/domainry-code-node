mod access;
mod api;
mod artifact_upload;
mod capabilities;
mod control;
mod control_commands;
mod docker;
mod egress;
mod host_power;
mod identity;
mod relay;
mod runtime_gateway;
mod secure_file;
mod state;

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use praxis_protocol::NodePlacement;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

const NODE_PORT: u16 = 31888;

#[derive(Debug, Parser)]
#[command(name = "praxis-node")]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,
    #[arg(long, default_value_os_t = default_data_dir())]
    data_dir: PathBuf,
    #[arg(long)]
    node_id: Option<String>,
    #[arg(long)]
    control_url: Option<String>,
    #[arg(long)]
    control_ca_bundle_file: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    development: bool,
    #[arg(long)]
    control_enrollment_key_file: Option<PathBuf>,
    #[arg(long)]
    control_command_trust_bundle_file: Option<PathBuf>,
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
    runtime_admission_trust_bundle_file: Option<PathBuf>,
    #[arg(long)]
    runtime_development_identity_container: Option<String>,
    #[arg(long)]
    runtime_development_gateway_container: Option<String>,
    #[arg(long)]
    runtime_development_git_broker_container: Option<String>,
    #[arg(long)]
    runtime_volume_driver: Option<String>,
    #[arg(long)]
    runtime_volume_quota_option: Option<String>,
    #[arg(long = "runtime-volume-option")]
    runtime_volume_options: Vec<String>,
    #[arg(long)]
    runtime_egress_broker_image: Option<String>,
    #[arg(long = "runtime-egress-destination")]
    runtime_egress_destinations: Vec<String>,
}

#[derive(Debug, Clone, Subcommand)]
enum Command {
    Egress(egress::EgressArgs),
    Gateway(runtime_gateway::RuntimeGatewayArgs),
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
            .join("Praxis")
            .join("Node");
    }
    #[cfg(not(target_os = "windows"))]
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".praxis-node")
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_target(false).init();
    let args = Args::parse();
    if let Some(Command::Egress(egress)) = args.command.clone() {
        return egress::run(egress).await;
    }
    if let Some(Command::Gateway(gateway)) = args.command.clone() {
        return runtime_gateway::run(gateway).await;
    }
    let placement = args.node_placement()?;
    let control_url = args
        .control_url
        .as_deref()
        .map(|value| artifact_upload::validate_control_origin(value, args.development))
        .transpose()?
        .map(|value| value.as_str().trim_end_matches('/').to_string());
    let control_root_certificates = control_root_certificates(&args, control_url.as_deref())?;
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
    let runtime_admission_trust_bundle_file = admission_trust_bundle_file(&args)?;
    let control_command_verifier = control_command_verifier(&args)?;
    let runtime_development_identity_container = args
        .runtime_development_identity_container
        .as_deref()
        .map(validate_development_service_container)
        .transpose()?;
    let runtime_development_gateway_container = args
        .runtime_development_gateway_container
        .as_deref()
        .map(validate_development_service_container)
        .transpose()?;
    let runtime_development_git_broker_container = args
        .runtime_development_git_broker_container
        .as_deref()
        .map(validate_development_service_container)
        .transpose()?;
    ensure!(
        control_url.is_none()
            || (runtime_admission_trust_bundle_file.is_some()
                && control_command_verifier.is_some()),
        "Control-managed Nodes require Runtime Admission and Control Command trust bundles"
    );
    let signed_message_admission = runtime_admission_trust_bundle_file.is_some();
    let runtime_volume_driver = args
        .runtime_volume_driver
        .or_else(|| nonempty_environment("PRAXIS_RUNTIME_VOLUME_DRIVER"));
    let runtime_volume_quota_option = args
        .runtime_volume_quota_option
        .or_else(|| nonempty_environment("PRAXIS_RUNTIME_VOLUME_QUOTA_OPTION"));
    let runtime_volume_options = if args.runtime_volume_options.is_empty() {
        match nonempty_environment("PRAXIS_RUNTIME_VOLUME_OPTIONS") {
            Some(value) => serde_json::from_str::<Vec<String>>(&value).context(
                "PRAXIS_RUNTIME_VOLUME_OPTIONS must be a JSON array of key=value strings",
            )?,
            None => Vec::new(),
        }
    } else {
        args.runtime_volume_options
    };
    let runtime_volume = docker::RuntimeVolumeConfig::from_args(
        runtime_volume_driver,
        runtime_volume_quota_option,
        runtime_volume_options,
    )?;
    let runtime_egress = docker::RuntimeEgressConfig::from_args(
        &args.data_dir,
        args.runtime_egress_broker_image
            .context("--runtime-egress-broker-image is required")?,
        args.runtime_egress_destinations,
    )?;
    let store = Arc::new(state::NodeStore::open(args.data_dir.clone()).await?);
    let local_api_token = local_api_token(&args.data_dir)?;
    let signing_identity = Arc::new(identity::NodeSigningIdentity::load(&args.data_dir)?);
    let relay_manager = Arc::new(relay::RelayManager::default());
    let node_id = store.resolve_node_id(args.node_id).await?;
    let artifact_uploader = control_url
        .as_deref()
        .map(|value| {
            artifact_upload::ControlArtifactUploader::new(
                value,
                args.development,
                &control_root_certificates,
            )
        })
        .transpose()?
        .map(Arc::new);
    let mut driver_value = docker::DockerRuntimeDriver::new(
        store.clone(),
        node_id,
        args.runtime_bind_address,
        args.runtime_advertise_host.clone(),
        runtime_control_advertise_host,
        args.data_dir.join("snapshots"),
        runtime_volume.clone(),
        runtime_egress,
        runtime_admission_trust_bundle_file,
        runtime_development_identity_container,
        runtime_development_gateway_container,
        runtime_development_git_broker_container,
    );
    if let Some(uploader) = artifact_uploader {
        driver_value = driver_value.with_artifact_uploader(uploader);
    }
    let driver = Arc::new(driver_value);
    driver.preflight().await?;
    driver.reconcile().await?;
    let egress_driver = driver.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5 * 60));
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(error) = egress_driver.refresh_egress_policy().await {
                tracing::error!(%error, "Runtime egress policy refresh failed");
            }
        }
    });
    tokio::spawn(host_power::monitor(store.clone(), driver.clone()));
    if let Some(control_url) = control_url {
        let control_enrollment_key_file = args
            .control_enrollment_key_file
            .or_else(|| {
                nonempty_environment("PRAXIS_NODE_ENROLLMENT_KEY_FILE").map(PathBuf::from)
            })
            .context(
                "--control-enrollment-key-file or PRAXIS_NODE_ENROLLMENT_KEY_FILE is required when --control-url is configured",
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
            control_command_verifier.expect("Control-managed Node verifier was validated"),
            relay_manager,
            runtime_volume.clone(),
            signed_message_admission,
            control_root_certificates,
        ));
    }
    let app = api::router(
        api::AppState::new(
            store,
            driver,
            args.data_dir,
            runtime_volume,
            signed_message_admission,
        ),
        local_api_token,
    );
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), NODE_PORT);
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!(%address, "Praxis Node started");
    axum::serve(listener, app).await?;
    Ok(())
}

fn validate_development_service_container(value: &str) -> Result<String> {
    let value = value.trim();
    ensure!(
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| { byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-') }),
        "--runtime-development-gateway-container must be an exact Docker container name"
    );
    Ok(value.to_string())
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

fn control_root_certificates(
    args: &Args,
    control_url: Option<&str>,
) -> Result<Vec<reqwest::Certificate>> {
    let path = args
        .control_ca_bundle_file
        .clone()
        .or_else(|| nonempty_environment("PRAXIS_CONTROL_CA_BUNDLE_FILE").map(PathBuf::from));
    if control_url.is_none() {
        ensure!(
            path.is_none(),
            "Control CA Bundle cannot be configured without --control-url"
        );
        return Ok(Vec::new());
    }
    if control_url.is_some_and(|value| value.starts_with("http://")) {
        ensure!(
            path.is_none(),
            "Control CA Bundle cannot be used with development HTTP"
        );
        return Ok(Vec::new());
    }
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    ensure!(
        path.is_absolute(),
        "Control CA Bundle path must be absolute"
    );
    let encoded = path.to_string_lossy();
    ensure!(
        !encoded.contains([',', '\r', '\n', '\0']),
        "Control CA Bundle path contains unsupported characters"
    );
    let payload = secure_file::read_public_bytes(&path, "Control CA Bundle", 1 << 20)?;
    let certificates = reqwest::Certificate::from_pem_bundle(&payload)
        .context("Control CA Bundle must contain PEM certificates")?;
    ensure!(
        !certificates.is_empty(),
        "Control CA Bundle must contain at least one certificate"
    );
    Ok(certificates)
}

fn admission_trust_bundle_file(args: &Args) -> Result<Option<PathBuf>> {
    let path = args
        .runtime_admission_trust_bundle_file
        .clone()
        .or_else(|| {
            nonempty_environment("PRAXIS_RUNTIME_ADMISSION_TRUST_BUNDLE_FILE").map(PathBuf::from)
        });
    let Some(path) = path else {
        return Ok(None);
    };
    ensure!(
        path.is_absolute(),
        "Runtime Admission Trust Bundle path must be absolute"
    );
    let encoded = path.to_string_lossy();
    ensure!(
        !encoded.contains([',', '\r', '\n', '\0']),
        "Runtime Admission Trust Bundle path contains unsupported characters"
    );
    let payload = secure_file::read_public_bytes(&path, "Runtime Admission Trust Bundle", 1 << 20)?;
    let document: serde_json::Value =
        serde_json::from_slice(&payload).context("Runtime Admission Trust Bundle must be JSON")?;
    ensure!(
        document.is_object(),
        "Runtime Admission Trust Bundle must be a JSON object"
    );
    Ok(Some(path))
}

fn control_command_verifier(
    args: &Args,
) -> Result<Option<Arc<control_commands::ControlCommandVerifier>>> {
    let path = args.control_command_trust_bundle_file.clone().or_else(|| {
        nonempty_environment("PRAXIS_CONTROL_COMMAND_TRUST_BUNDLE_FILE").map(PathBuf::from)
    });
    let Some(path) = path else {
        return Ok(None);
    };
    ensure!(
        path.is_absolute(),
        "Control Command Trust Bundle path must be absolute"
    );
    let encoded = path.to_string_lossy();
    ensure!(
        !encoded.contains([',', '\r', '\n', '\0']),
        "Control Command Trust Bundle path contains unsupported characters"
    );
    Ok(Some(Arc::new(
        control_commands::ControlCommandVerifier::load(&path)?,
    )))
}

fn local_api_token(data_dir: &Path) -> Result<Zeroizing<String>> {
    let path = data_dir.join("node-api-token");
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            let token = secure_file::read_private_string(
                &path,
                "Node API token",
                secure_file::MAX_CREDENTIAL_BYTES,
            )?;
            let normalized = token.trim();
            ensure!(!normalized.is_empty(), "Node API token file is empty");
            Ok(Zeroizing::new(normalized.to_owned()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let token = Zeroizing::new(format!("node_token_{}", uuid::Uuid::now_v7()));
            let serialized = Zeroizing::new(format!("{}\n", token.as_str()));
            secure_file::write_private_new(
                &path,
                "Node API token",
                serialized.as_bytes(),
                secure_file::MAX_CREDENTIAL_BYTES,
            )?;
            Ok(token)
        }
        Err(error) => Err(error).context("inspect Node API token"),
    }
}
