use crate::capabilities;
use crate::docker::{RuntimeCommandOutput, RuntimeDriver, WorkspaceVolumeConfig};
use crate::state::NodeStore;
use axum::extract::Request;
use axum::extract::State;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use domainry_code_protocol::{
    CommandId, NodeCapabilities, NodeId, NodeStatus, Runtime, RuntimeCommandResult,
    RuntimeLifecycleCommand,
};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct AppState {
    store: Arc<NodeStore>,
    driver: Arc<dyn RuntimeDriver>,
    data_dir: PathBuf,
    workspace_volume: Option<WorkspaceVolumeConfig>,
    relay_state: Arc<crate::relay::RelayState>,
    command_lock: Arc<Mutex<()>>,
}

impl AppState {
    pub fn new(
        store: Arc<NodeStore>,
        driver: Arc<dyn RuntimeDriver>,
        data_dir: PathBuf,
        workspace_volume: Option<WorkspaceVolumeConfig>,
        relay_state: Arc<crate::relay::RelayState>,
    ) -> Self {
        Self {
            store,
            driver,
            data_dir,
            workspace_volume,
            relay_state,
            command_lock: Arc::new(Mutex::new(())),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NodeSnapshot {
    node_id: NodeId,
    status: NodeStatus,
    capabilities: NodeCapabilities,
    runtimes: Vec<Runtime>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeCommandResponse {
    result: RuntimeCommandResult,
    endpoint: Option<String>,
}

pub fn router(state: AppState, local_api_token: String) -> Router {
    let runtime_routes = Router::new()
        .route("/v1/runtime/command", post(runtime_command))
        .route_layer(axum::middleware::from_fn_with_state(
            local_api_token,
            authorize_local_command,
        ));
    Router::new()
        .route("/health", get(health))
        .route("/v1/node", get(node))
        .merge(runtime_routes)
        .with_state(state)
}

async fn authorize_local_command(
    State(expected): State<String>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let supplied = request
        .headers()
        .get("x-domainry-node-token")
        .and_then(|value| value.to_str().ok());
    if supplied.is_some_and(|supplied| supplied == expected.as_str()) {
        Ok(next.run(request).await)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn health() -> &'static str {
    "ok"
}

async fn node(State(state): State<AppState>) -> Result<Json<NodeSnapshot>, (StatusCode, String)> {
    let node_id = state.store.node_id().await.map_err(internal_error)?;
    let stored = state.store.list_runtimes().await.map_err(internal_error)?;
    let status = if stored.iter().any(|item| {
        matches!(
            item.runtime.status,
            domainry_code_protocol::RuntimeStatus::Starting
                | domainry_code_protocol::RuntimeStatus::Ready
                | domainry_code_protocol::RuntimeStatus::Stopping
        )
    }) {
        NodeStatus::Busy
    } else {
        NodeStatus::Online
    };
    Ok(Json(NodeSnapshot {
        node_id,
        status,
        capabilities: capabilities::collect(
            &state.data_dir,
            state.workspace_volume.as_ref(),
            state.relay_state.connected(),
        ),
        runtimes: stored.into_iter().map(|item| item.runtime).collect(),
    }))
}

async fn runtime_command(
    State(state): State<AppState>,
    Json(command): Json<RuntimeLifecycleCommand>,
) -> Result<Json<RuntimeCommandResponse>, (StatusCode, String)> {
    let _guard = state.command_lock.lock().await;
    let command_id = command_id(&command).clone();
    let RuntimeCommandOutput { runtime, endpoint } =
        state.driver.execute(command).await.map_err(bad_request)?;
    Ok(Json(RuntimeCommandResponse {
        result: RuntimeCommandResult {
            command_id,
            runtime,
        },
        endpoint,
    }))
}

fn command_id(command: &RuntimeLifecycleCommand) -> &CommandId {
    match command {
        RuntimeLifecycleCommand::Create(command) => &command.command_id,
        RuntimeLifecycleCommand::Start(command) => &command.command_id,
        RuntimeLifecycleCommand::Stop(command) => &command.command_id,
        RuntimeLifecycleCommand::Delete(command) => &command.command_id,
        RuntimeLifecycleCommand::Inspect(command) => &command.command_id,
    }
}

fn bad_request(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, error.to_string())
}

fn internal_error(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
}
