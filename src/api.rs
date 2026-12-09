use crate::capabilities;
use crate::docker::{RuntimeCommandOutput, RuntimeDriver, RuntimeVolumeConfig};
use crate::state::NodeStore;
use axum::extract::Request;
use axum::extract::State;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use praxis_protocol::{
    CommandId, NodeCapabilities, NodeId, NodeStatus, Runtime, RuntimeCommandResult,
    RuntimeLifecycleCommand,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

const LOCAL_API_TOKEN_HEADER: &str = "x-praxis-node-token";

#[derive(Clone)]
struct LocalApiTokenDigest([u8; 32]);

impl LocalApiTokenDigest {
    fn new(token: &str) -> Self {
        Self(Sha256::digest(token.as_bytes()).into())
    }

    fn matches(&self, token: &str) -> bool {
        let supplied: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        bool::from(self.0.ct_eq(&supplied))
    }
}

#[derive(Clone)]
pub struct AppState {
    store: Arc<NodeStore>,
    driver: Arc<dyn RuntimeDriver>,
    data_dir: PathBuf,
    runtime_volume: Option<RuntimeVolumeConfig>,
    signed_message_admission: bool,
    command_lock: Arc<Mutex<()>>,
}

impl AppState {
    pub fn new(
        store: Arc<NodeStore>,
        driver: Arc<dyn RuntimeDriver>,
        data_dir: PathBuf,
        runtime_volume: Option<RuntimeVolumeConfig>,
        signed_message_admission: bool,
    ) -> Self {
        Self {
            store,
            driver,
            data_dir,
            runtime_volume,
            signed_message_admission,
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

pub fn router(state: AppState, local_api_token: Zeroizing<String>) -> Router {
    let protected_routes = Router::new()
        .route("/v1/node", get(node))
        .route("/v1/runtime/command", post(runtime_command))
        .route_layer(axum::middleware::from_fn_with_state(
            LocalApiTokenDigest::new(&local_api_token),
            authorize_local_api,
        ));
    Router::new()
        .route("/health", get(health))
        .merge(protected_routes)
        .with_state(state)
}

async fn authorize_local_api(
    State(expected): State<LocalApiTokenDigest>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let mut values = request.headers().get_all(LOCAL_API_TOKEN_HEADER).iter();
    let supplied = values.next().and_then(|value| value.to_str().ok());
    if values.next().is_none() && supplied.is_some_and(|token| expected.matches(token)) {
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
            praxis_protocol::RuntimeStatus::Starting
                | praxis_protocol::RuntimeStatus::Ready
                | praxis_protocol::RuntimeStatus::Stopping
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
            state.runtime_volume.as_ref(),
            state.signed_message_admission,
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
        RuntimeLifecycleCommand::Renew(command) => &command.command_id,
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

#[cfg(test)]
mod tests {
    use super::LocalApiTokenDigest;
    use super::{LOCAL_API_TOKEN_HEADER, authorize_local_api};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt;

    fn protected_router() -> Router {
        Router::new()
            .route("/protected", get(|| async { "protected" }))
            .route_layer(axum::middleware::from_fn_with_state(
                LocalApiTokenDigest::new("local-secret"),
                authorize_local_api,
            ))
    }

    #[tokio::test]
    async fn local_api_requires_exact_praxis_token_header() {
        let missing = protected_router()
            .oneshot(Request::get("/protected").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

        let legacy = protected_router()
            .oneshot(
                Request::get("/protected")
                    .header("x-domainry-node-token", "local-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(legacy.status(), StatusCode::UNAUTHORIZED);

        let wrong = protected_router()
            .oneshot(
                Request::get("/protected")
                    .header(LOCAL_API_TOKEN_HEADER, "wrong")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

        let mut duplicate_request = Request::get("/protected")
            .header(LOCAL_API_TOKEN_HEADER, "local-secret")
            .body(Body::empty())
            .unwrap();
        duplicate_request
            .headers_mut()
            .append(LOCAL_API_TOKEN_HEADER, "local-secret".parse().unwrap());
        let duplicate = protected_router().oneshot(duplicate_request).await.unwrap();
        assert_eq!(duplicate.status(), StatusCode::UNAUTHORIZED);

        let authorized = protected_router()
            .oneshot(
                Request::get("/protected")
                    .header(LOCAL_API_TOKEN_HEADER, "local-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authorized.status(), StatusCode::OK);
    }
}
