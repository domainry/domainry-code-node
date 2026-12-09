use crate::capabilities;
use crate::control_commands::ControlCommandVerifier;
use crate::docker::{RuntimeDriver, RuntimeVolumeConfig};
use crate::identity::{NodeEnrollmentIdentity, NodeSigningIdentity};
use crate::relay::RelayManager;
use crate::state::NodeStore;
use praxis_protocol::{
    NodeAuthentication, NodeCommand, NodeEnrollmentAuthentication, NodeHeartbeatRequest,
    NodeHeartbeatResponse, NodePlacement, NodeStatus, PROTOCOL_MAJOR, PROTOCOL_MINOR,
    PROTOCOL_PATCH, ProtocolVersion, RegisterNodeRequest, RegisterNodeResponse,
    RuntimeLifecycleCommand, RuntimeObservation, RuntimeStatus, StopRuntimeCommand, UnixMillis,
    node_heartbeat_signing_payload, register_node_enrollment_payload,
    register_node_signing_payload,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[allow(clippy::too_many_arguments)]
pub async fn run(
    control_url: String,
    store: Arc<NodeStore>,
    driver: Arc<dyn RuntimeDriver>,
    data_dir: PathBuf,
    placement: NodePlacement,
    identity: Arc<NodeSigningIdentity>,
    enrollment: Arc<NodeEnrollmentIdentity>,
    command_verifier: Arc<ControlCommandVerifier>,
    relay: Arc<RelayManager>,
    runtime_volume: Option<RuntimeVolumeConfig>,
    signed_message_admission: bool,
    root_certificates: Vec<reqwest::Certificate>,
) {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(control_url.starts_with("https://"));
    for certificate in root_certificates {
        builder = builder.add_root_certificate(certificate);
    }
    let client = match builder.build() {
        Ok(client) => client,
        Err(error) => {
            tracing::error!(%error, "Failed to initialize Control HTTP client");
            return;
        }
    };
    let base = control_url.trim_end_matches('/').to_string();
    loop {
        match register(
            &client,
            &base,
            &store,
            &data_dir,
            placement.clone(),
            &identity,
            &enrollment,
            runtime_volume.as_ref(),
            signed_message_admission,
        )
        .await
        {
            Ok(response) => {
                heartbeat_loop(
                    &client,
                    &base,
                    &store,
                    &driver,
                    &data_dir,
                    response.heartbeat_interval_seconds,
                    &identity,
                    &command_verifier,
                    &relay,
                    runtime_volume.as_ref(),
                    signed_message_admission,
                )
                .await;
            }
            Err(error) => tracing::warn!(%error, "Node registration failed"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn register(
    client: &reqwest::Client,
    base: &str,
    store: &NodeStore,
    data_dir: &std::path::Path,
    placement: NodePlacement,
    identity: &NodeSigningIdentity,
    enrollment: &NodeEnrollmentIdentity,
    runtime_volume: Option<&RuntimeVolumeConfig>,
    signed_message_admission: bool,
) -> anyhow::Result<RegisterNodeResponse> {
    let node_id = store.node_id().await?;
    let mut request = RegisterNodeRequest {
        node_id: node_id.clone(),
        display_name: std::env::var("HOSTNAME").unwrap_or_else(|_| node_id.0.clone()),
        public_key: identity.public_key(),
        placement,
        capabilities: capabilities::collect(data_dir, runtime_volume, signed_message_admission),
        protocol_version: ProtocolVersion {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            patch: PROTOCOL_PATCH,
        },
        authentication: None,
        enrollment: None,
    };
    let issued_at = now();
    request.enrollment = Some(NodeEnrollmentAuthentication {
        issued_at,
        mac: enrollment.authenticate(&register_node_enrollment_payload(&request, issued_at)?),
    });
    request.authentication = Some(NodeAuthentication {
        issued_at,
        signature: identity.sign(&register_node_signing_payload(&request, issued_at)?),
    });
    post(client, &format!("{base}/v1/nodes/register"), &request).await
}

#[allow(clippy::too_many_arguments)]
async fn heartbeat_loop(
    client: &reqwest::Client,
    base: &str,
    store: &Arc<NodeStore>,
    driver: &Arc<dyn RuntimeDriver>,
    data_dir: &std::path::Path,
    interval_seconds: u32,
    identity: &Arc<NodeSigningIdentity>,
    command_verifier: &Arc<ControlCommandVerifier>,
    relay: &Arc<RelayManager>,
    runtime_volume: Option<&RuntimeVolumeConfig>,
    signed_message_admission: bool,
) {
    let mut sequence = 1_u64;
    loop {
        let runtimes = match store.list_runtimes().await {
            Ok(runtimes) => runtimes,
            Err(error) => {
                tracing::warn!(%error, "Failed to read local Runtime state");
                tokio::time::sleep(Duration::from_secs(interval_seconds.into())).await;
                continue;
            }
        };
        let status = if runtimes
            .iter()
            .any(|runtime| runtime.runtime.status == praxis_protocol::RuntimeStatus::Ready)
        {
            NodeStatus::Busy
        } else {
            NodeStatus::Online
        };
        let sent_at = now();
        let mut observed_runtimes = Vec::with_capacity(runtimes.len());
        for stored in &runtimes {
            let ready = stored.runtime.status == RuntimeStatus::Ready && stored.endpoint.is_some();
            let access = if ready {
                crate::access::issue(&stored.secret_key, sent_at).ok()
            } else {
                None
            };
            if let Some(access) = access.as_ref() {
                relay
                    .record_access(stored.runtime.runtime_id.clone(), access.clone())
                    .await;
            }
            let control_endpoint = if ready {
                match driver.control_endpoint(&stored.runtime.runtime_id).await {
                    Ok(endpoint) => Some(endpoint),
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            runtime_id = %stored.runtime.runtime_id.0,
                            "Failed to resolve Runtime Control endpoint"
                        );
                        None
                    }
                }
            } else {
                None
            };
            let launch_receipt = if ready {
                match driver.launch_receipt(&stored.runtime.runtime_id).await {
                    Ok(receipt) => Some(receipt),
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            runtime_id = %stored.runtime.runtime_id.0,
                            "Failed to attest Runtime launch"
                        );
                        None
                    }
                }
            } else {
                None
            };
            let control_access = if ready {
                crate::access::issue_control(&stored.secret_key, sent_at).ok()
            } else {
                None
            };
            let active_runs = if ready {
                match driver.active_runs(&stored.runtime.runtime_id).await {
                    Ok(active_runs) => Some(active_runs),
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            runtime_id = %stored.runtime.runtime_id.0,
                            "Failed to inspect Runtime activity"
                        );
                        None
                    }
                }
            } else {
                None
            };
            let principal_access = if ready {
                match driver.principal_access(&stored.runtime.runtime_id).await {
                    Ok(access) => Some(access),
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            runtime_id = %stored.runtime.runtime_id.0,
                            "Failed to inspect Runtime Principal"
                        );
                        None
                    }
                }
            } else {
                None
            };
            observed_runtimes.push(RuntimeObservation {
                runtime: stored.runtime.clone(),
                launch_receipt,
                endpoint: stored.endpoint.clone(),
                control_endpoint,
                access,
                control_access,
                principal_access,
                active_runs,
                safe_checkpoint: stored.last_checkpoint.clone(),
            });
        }
        let observed_snapshots = match store.list_snapshots().await {
            Ok(snapshots) => snapshots
                .into_iter()
                .filter(|stored| {
                    matches!(
                        stored.snapshot.status,
                        praxis_protocol::SnapshotStatus::Ready
                            | praxis_protocol::SnapshotStatus::Failed
                    )
                })
                .map(|stored| stored.snapshot)
                .collect(),
            Err(error) => {
                tracing::warn!(%error, "Failed to read local Snapshot state");
                tokio::time::sleep(Duration::from_secs(interval_seconds.into())).await;
                continue;
            }
        };
        let mut request = NodeHeartbeatRequest {
            node_id: match store.node_id().await {
                Ok(node_id) => node_id,
                Err(error) => {
                    tracing::warn!(%error, "Failed to load Node identity");
                    break;
                }
            },
            sequence,
            status,
            capabilities: capabilities::collect(data_dir, runtime_volume, signed_message_admission),
            active_leases: runtimes
                .iter()
                .map(|runtime| runtime.runtime.lease.clone())
                .collect(),
            observed_runtimes,
            observed_snapshots,
            sent_at,
            authentication: None,
        };
        request.authentication = match node_heartbeat_signing_payload(&request, sent_at) {
            Ok(payload) => Some(NodeAuthentication {
                issued_at: sent_at,
                signature: identity.sign(&payload),
            }),
            Err(error) => {
                tracing::error!(%error, "Failed to sign Node heartbeat");
                return;
            }
        };
        match post::<_, NodeHeartbeatResponse>(
            client,
            &format!("{base}/v1/nodes/heartbeat"),
            &request,
        )
        .await
        {
            Ok(response) => {
                let node_id = request.node_id.clone();
                if let Err(error) = command_verifier.verify(&node_id, sequence, &response, now()) {
                    tracing::error!(%error, sequence, "Control command response verification failed");
                    return;
                }
                sequence = sequence.saturating_add(1);
                for command in response.commands {
                    let _ = execute_command(store, driver, identity, relay, command).await;
                }
                if let Err(error) = store.cleanup_deleted_runtimes().await {
                    tracing::error!(%error, "Failed to clean deleted Runtime records");
                }
            }
            Err(error) => {
                tracing::warn!(%error, sequence, "Node heartbeat failed");
                return;
            }
        }
        tokio::time::sleep(Duration::from_secs(interval_seconds.into())).await;
    }
}

async fn execute_command(
    store: &Arc<NodeStore>,
    driver: &Arc<dyn RuntimeDriver>,
    identity: &Arc<NodeSigningIdentity>,
    relay: &Arc<RelayManager>,
    command: NodeCommand,
) -> bool {
    let command_id = command_id(&command).clone();
    let durable = !matches!(
        &command,
        NodeCommand::ConnectRelay(_) | NodeCommand::DisconnectRelay(_)
    );
    if durable && store.command_processed(&command_id).await.unwrap_or(false) {
        return true;
    }
    let result = match command {
        NodeCommand::Runtime(command) => driver.execute(command).await.map(|_| ()),
        NodeCommand::RevokeLease(command) => driver
            .execute(RuntimeLifecycleCommand::Stop(StopRuntimeCommand {
                command_id: command.command_id,
                lease: command.lease,
                reason: command.reason,
                sleep: false,
            }))
            .await
            .map(|_| ()),
        NodeCommand::Snapshot(command) => driver.execute_snapshot(command).await.map(|_| ()),
        NodeCommand::ConnectRelay(command) => {
            relay
                .connect(command, store.clone(), driver.clone(), identity.clone())
                .await
        }
        NodeCommand::DisconnectRelay(command) => relay.disconnect(command).await,
        NodeCommand::Migration(_) => {
            tracing::warn!("Migration command is not implemented by this Node");
            return false;
        }
    };
    match result {
        Ok(()) if !durable => true,
        Ok(()) => match store.mark_command_processed(&command_id).await {
            Ok(()) => true,
            Err(error) => {
                tracing::error!(%error, "Failed to persist command completion");
                false
            }
        },
        Err(error) => {
            tracing::error!(%error, "Node command failed");
            false
        }
    }
}

fn command_id(command: &NodeCommand) -> &praxis_protocol::CommandId {
    match command {
        NodeCommand::Runtime(RuntimeLifecycleCommand::Create(command)) => &command.command_id,
        NodeCommand::Runtime(RuntimeLifecycleCommand::Start(command)) => &command.command_id,
        NodeCommand::Runtime(RuntimeLifecycleCommand::Renew(command)) => &command.command_id,
        NodeCommand::Runtime(RuntimeLifecycleCommand::Stop(command)) => &command.command_id,
        NodeCommand::Runtime(RuntimeLifecycleCommand::Delete(command)) => &command.command_id,
        NodeCommand::Runtime(RuntimeLifecycleCommand::Inspect(command)) => &command.command_id,
        NodeCommand::Snapshot(command) => match command {
            praxis_protocol::SnapshotCommand::Create(command) => &command.command_id,
            praxis_protocol::SnapshotCommand::Delete(command) => &command.command_id,
            praxis_protocol::SnapshotCommand::Inspect(command) => &command.command_id,
        },
        NodeCommand::ConnectRelay(command) => &command.command_id,
        NodeCommand::DisconnectRelay(command) => &command.command_id,
        NodeCommand::Migration(command) => match command {
            praxis_protocol::MigrationCommand::Prepare(command) => &command.command_id,
            praxis_protocol::MigrationCommand::Restore(command) => &command.command_id,
            praxis_protocol::MigrationCommand::Commit(command) => &command.command_id,
            praxis_protocol::MigrationCommand::Abort(command) => &command.command_id,
        },
        NodeCommand::RevokeLease(command) => &command.command_id,
    }
}

async fn post<T, R>(client: &reqwest::Client, url: &str, body: &T) -> anyhow::Result<R>
where
    T: serde::Serialize + ?Sized,
    R: serde::de::DeserializeOwned,
{
    let response = client.post(url).json(body).send().await?;
    if !response.status().is_success() {
        anyhow::bail!(
            "Control Plane returned {}: {}",
            response.status(),
            response.text().await.unwrap_or_default()
        );
    }
    Ok(response.json().await?)
}

fn now() -> UnixMillis {
    UnixMillis(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64,
    )
}
