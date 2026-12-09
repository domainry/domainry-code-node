use crate::docker::RuntimeDriver;
use crate::identity::NodeSigningIdentity;
use crate::state::NodeStore;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use praxis_protocol::{
    ConnectRelayCommand, DisconnectRelayCommand, RelayRouteScope, RelayTunnelMessage,
    RuntimeAccess, RuntimeId, RuntimeStatus,
};
use reqwest::redirect::Policy;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderValue, header};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use zeroize::Zeroizing;

const KEY_CONTEXT: &[u8] = b"praxis-relay-http-v1\0";
const CLIENT_HTTP_DIRECTION: &str = "client-http";
const NODE_HTTP_START_DIRECTION: &str = "node-http-start";
const NODE_HTTP_CHUNK_DIRECTION: &str = "node-http-chunk";
const MAX_TUNNEL_MESSAGE_BYTES: usize = 6 << 20;
const MAX_HTTP_BODY_BYTES: usize = 4 << 20;
const MAX_HTTP_PATH_BYTES: usize = 4096;
const MAX_RESPONSE_CHUNK_BYTES: usize = 256 << 10;
const MAX_ACTIVE_REQUESTS: usize = 32;

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HttpEnvelope {
    method: String,
    path: String,
    content_type: Option<String>,
    body: Option<String>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpResponseHead {
    status: u16,
    content_type: Option<String>,
}

#[derive(Default)]
struct AccessRegistry {
    values: RwLock<HashMap<RuntimeId, Vec<RuntimeAccess>>>,
}

impl AccessRegistry {
    async fn record(&self, runtime_id: RuntimeId, access: RuntimeAccess) {
        let now = unix_millis();
        let mut values = self.values.write().await;
        let entries = values.entry(runtime_id).or_default();
        entries.retain(|candidate| candidate.expires_at.0 > now);
        if entries
            .iter()
            .all(|candidate| candidate.token != access.token)
        {
            entries.push(access);
        }
        entries.sort_by_key(|candidate| candidate.expires_at.0);
        if entries.len() > 8 {
            entries.drain(..entries.len() - 8);
        }
    }

    async fn candidates(&self, runtime_id: &RuntimeId) -> Vec<RuntimeAccess> {
        let now = unix_millis();
        self.values
            .read()
            .await
            .get(runtime_id)
            .into_iter()
            .flatten()
            .filter(|candidate| candidate.expires_at.0 > now)
            .cloned()
            .collect()
    }
}

#[derive(Default)]
pub struct RelayManager {
    access: Arc<AccessRegistry>,
    tunnels: Mutex<HashMap<String, JoinHandle<()>>>,
}

impl RelayManager {
    pub async fn record_access(&self, runtime_id: RuntimeId, access: RuntimeAccess) {
        self.access.record(runtime_id, access).await;
    }

    pub async fn connect(
        &self,
        command: ConnectRelayCommand,
        store: Arc<NodeStore>,
        driver: Arc<dyn RuntimeDriver>,
        identity: Arc<NodeSigningIdentity>,
    ) -> Result<()> {
        validate_scope(&command.access.scope)?;
        let node_id = store.node_id().await?;
        ensure!(
            command.access.scope.node_id == node_id,
            "Relay command targets another Node"
        );
        let stored = store
            .runtime(&command.access.scope.runtime_id)
            .await?
            .context("Relay command Runtime does not exist")?;
        ensure!(
            stored.runtime.status == RuntimeStatus::Ready
                && stored.runtime.node_id == node_id
                && stored.runtime.runtime_id == command.access.scope.runtime_id,
            "Relay command Runtime is not ready on this Node"
        );
        let expires_at = command.access.expires_at.0;
        let now = unix_millis();
        ensure!(
            expires_at > now && expires_at <= now.saturating_add(120_000),
            "Relay command lifetime is invalid"
        );
        let (endpoint, proof_target) =
            validate_tunnel_endpoint(&command.access.endpoint, &command.access.scope)?;
        let connection_ticket = Zeroizing::new(command.access.connection_ticket);
        validate_connection_ticket(&connection_ticket)?;
        let route_id = command.access.scope.route_id.clone();
        {
            let mut tunnels = self.tunnels.lock().await;
            if tunnels
                .get(&route_id)
                .is_some_and(|handle| !handle.is_finished())
            {
                return Ok(());
            }
            tunnels.remove(&route_id);
        }
        let access = self.access.clone();
        let scope = command.access.scope;
        let handle = tokio::spawn(async move {
            if let Err(error) = run_tunnel(
                endpoint,
                proof_target,
                connection_ticket,
                expires_at,
                scope,
                access,
                driver,
                identity,
            )
            .await
            {
                tracing::warn!(%error, "Relay tunnel stopped");
            }
        });
        let mut tunnels = self.tunnels.lock().await;
        tunnels.insert(route_id, handle);
        Ok(())
    }

    pub async fn disconnect(&self, command: DisconnectRelayCommand) -> Result<()> {
        validate_scope(&command.scope)?;
        ensure!(
            !command.reason.is_empty()
                && command.reason.len() <= 128
                && !command.reason.bytes().any(|byte| byte.is_ascii_control()),
            "Relay disconnect reason is invalid"
        );
        if let Some(handle) = self.tunnels.lock().await.remove(&command.scope.route_id) {
            handle.abort();
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tunnel(
    endpoint: String,
    proof_target: String,
    connection_ticket: Zeroizing<String>,
    expires_at: i64,
    scope: RelayRouteScope,
    access: Arc<AccessRegistry>,
    driver: Arc<dyn RuntimeDriver>,
    identity: Arc<NodeSigningIdentity>,
) -> Result<()> {
    let lifetime = expires_at.saturating_sub(unix_millis());
    ensure!(lifetime > 0, "Relay command expired before connection");
    tokio::time::timeout(
        std::time::Duration::from_millis(lifetime as u64),
        connect_and_serve(
            endpoint,
            proof_target,
            &connection_ticket,
            scope,
            access,
            driver,
            identity,
        ),
    )
    .await
    .context("Relay tunnel credential expired")??;
    Ok(())
}

async fn connect_and_serve(
    endpoint: String,
    proof_target: String,
    connection_ticket: &str,
    scope: RelayRouteScope,
    access: Arc<AccessRegistry>,
    driver: Arc<dyn RuntimeDriver>,
    identity: Arc<NodeSigningIdentity>,
) -> Result<()> {
    let mut request = endpoint.into_client_request()?;
    request.headers_mut().insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {connection_ticket}"))
            .context("Connection Ticket cannot be encoded as an HTTP header")?,
    );
    request.headers_mut().insert(
        "dpop",
        HeaderValue::from_str(&identity.connection_proof(
            connection_ticket,
            "GET",
            &proof_target,
            unix_seconds(),
        )?)
        .context("Connection proof cannot be encoded as an HTTP header")?,
    );
    let config = WebSocketConfig::default()
        .read_buffer_size(32 << 10)
        .write_buffer_size(32 << 10)
        .max_write_buffer_size(8 << 20)
        .max_message_size(Some(MAX_TUNNEL_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_TUNNEL_MESSAGE_BYTES));
    let (socket, _) = tokio_tungstenite::connect_async_with_config(request, Some(config), true)
        .await
        .context("connect Relay tunnel")?;
    serve(socket, scope, access, driver).await
}

async fn serve<S>(
    socket: tokio_tungstenite::WebSocketStream<S>,
    scope: RelayRouteScope,
    access: Arc<AccessRegistry>,
    driver: Arc<dyn RuntimeDriver>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut stream) = socket.split();
    let (outgoing, mut outbound) = mpsc::channel::<RelayTunnelMessage>(128);
    let writer = tokio::spawn(async move {
        while let Some(message) = outbound.recv().await {
            let text = serde_json::to_string(&message)?;
            ensure!(
                text.len() <= MAX_TUNNEL_MESSAGE_BYTES,
                "Relay response frame is too large"
            );
            sink.send(Message::Text(text.into())).await?;
        }
        Result::<()>::Ok(())
    });
    let requests = Arc::new(Mutex::new(HashMap::<String, oneshot::Sender<()>>::new()));
    let request_slots = Arc::new(Semaphore::new(MAX_ACTIVE_REQUESTS));
    while let Some(message) = stream.next().await {
        let message = message?;
        let Message::Text(text) = message else {
            if message.is_close() {
                break;
            }
            if message.is_ping() || message.is_pong() {
                continue;
            }
            bail!("Relay sent a non-text data frame")
        };
        ensure!(
            text.len() <= MAX_TUNNEL_MESSAGE_BYTES,
            "Relay request frame is too large"
        );
        match serde_json::from_str::<RelayTunnelMessage>(&text)? {
            RelayTunnelMessage::HttpRequest {
                request_id,
                runtime_id,
                payload,
            } => {
                ensure!(
                    runtime_id == scope.runtime_id && valid_request_id(&request_id),
                    "Relay request scope is invalid"
                );
                let permit = request_slots
                    .clone()
                    .try_acquire_owned()
                    .context("Relay request concurrency limit reached")?;
                let (cancel_sender, cancel_receiver) = oneshot::channel();
                {
                    let mut active = requests.lock().await;
                    ensure!(
                        !active.contains_key(&request_id),
                        "Relay request ID is already active"
                    );
                    active.insert(request_id.clone(), cancel_sender);
                }
                let access = access.clone();
                let driver = driver.clone();
                let outgoing = outgoing.clone();
                let requests = requests.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if proxy_http(
                        access,
                        driver,
                        &runtime_id,
                        &request_id,
                        &payload,
                        &outgoing,
                        cancel_receiver,
                    )
                    .await
                    .is_err()
                    {
                        let _ = outgoing
                            .send(RelayTunnelMessage::HttpResponseError {
                                request_id: request_id.clone(),
                                reason: "runtime_request_failed".to_owned(),
                            })
                            .await;
                    }
                    requests.lock().await.remove(&request_id);
                });
            }
            RelayTunnelMessage::HttpCancel { request_id } => {
                if let Some(cancel) = requests.lock().await.remove(&request_id) {
                    let _ = cancel.send(());
                }
            }
            RelayTunnelMessage::HttpResponseStart { .. }
            | RelayTunnelMessage::HttpResponseChunk { .. }
            | RelayTunnelMessage::HttpResponseEnd { .. }
            | RelayTunnelMessage::HttpResponseError { .. } => {
                bail!("Relay sent a response message to Node")
            }
        }
    }
    for (_, cancel) in requests.lock().await.drain() {
        let _ = cancel.send(());
    }
    drop(outgoing);
    match writer.await {
        Ok(result) => result,
        Err(error) => Err(error.into()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn proxy_http(
    access: Arc<AccessRegistry>,
    driver: Arc<dyn RuntimeDriver>,
    runtime_id: &RuntimeId,
    request_id: &str,
    payload: &str,
    outgoing: &mpsc::Sender<RelayTunnelMessage>,
    mut cancel: oneshot::Receiver<()>,
) -> Result<()> {
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(payload)
        .context("Relay request payload is not base64")?;
    ensure!(
        sealed.len() <= MAX_HTTP_BODY_BYTES + 4096,
        "Relay request payload is too large"
    );
    let (candidate, plaintext) = open_with_candidates(
        access.candidates(runtime_id).await,
        CLIENT_HTTP_DIRECTION,
        0,
        &sealed,
    )?;
    let request: HttpEnvelope = serde_json::from_slice(&plaintext)?;
    validate_http_envelope(&request)?;
    let method = reqwest::Method::from_bytes(request.method.as_bytes())?;
    ensure!(
        matches!(
            method,
            reqwest::Method::GET
                | reqwest::Method::POST
                | reqwest::Method::PUT
                | reqwest::Method::DELETE
        ),
        "Relay HTTP method is not allowed"
    );
    let endpoint = driver.control_endpoint(runtime_id).await?;
    let client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .redirect(Policy::none())
        .build()?;
    let mut outbound = client
        .request(
            method,
            format!("{}{}", endpoint.trim_end_matches('/'), request.path),
        )
        .header("X-Secret-Key", &candidate.token);
    if let Some(content_type) = request.content_type {
        outbound = outbound.header(reqwest::header::CONTENT_TYPE, content_type);
    }
    if let Some(body) = request.body {
        let decoded = base64::engine::general_purpose::STANDARD.decode(body)?;
        ensure!(
            decoded.len() <= MAX_HTTP_BODY_BYTES,
            "Relay HTTP body is too large"
        );
        outbound = outbound.body(decoded);
    }
    let mut response = tokio::select! {
        _ = &mut cancel => return Ok(()),
        response = outbound.send() => response?,
    };
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 256 && !value.bytes().any(|byte| byte.is_ascii_control()))
        .map(str::to_owned);
    let head = serde_json::to_vec(&HttpResponseHead {
        status,
        content_type,
    })?;
    outgoing
        .send(RelayTunnelMessage::HttpResponseStart {
            request_id: request_id.to_owned(),
            payload: seal(&candidate.token, NODE_HTTP_START_DIRECTION, 0, &head)?,
        })
        .await?;
    let mut sequence = 0_u64;
    loop {
        let chunk = tokio::select! {
            _ = &mut cancel => {
                outgoing.send(RelayTunnelMessage::HttpResponseEnd { request_id: request_id.to_owned() }).await?;
                return Ok(());
            }
            chunk = response.chunk() => chunk?,
        };
        let Some(chunk) = chunk else {
            outgoing
                .send(RelayTunnelMessage::HttpResponseEnd {
                    request_id: request_id.to_owned(),
                })
                .await?;
            return Ok(());
        };
        for part in chunk.chunks(MAX_RESPONSE_CHUNK_BYTES) {
            outgoing
                .send(RelayTunnelMessage::HttpResponseChunk {
                    request_id: request_id.to_owned(),
                    sequence,
                    payload: seal(&candidate.token, NODE_HTTP_CHUNK_DIRECTION, sequence, part)?,
                })
                .await?;
            sequence = sequence
                .checked_add(1)
                .context("Relay response sequence exhausted")?;
        }
    }
}

fn validate_scope(scope: &RelayRouteScope) -> Result<()> {
    ensure!(
        valid_identifier(&scope.tenant_id)
            && valid_identifier(&scope.user_id)
            && valid_identifier(&scope.runtime_id.0)
            && valid_identifier(&scope.node_id.0)
            && valid_identifier(&scope.route_id)
            && valid_identifier(&scope.authorization_revision),
        "Relay route scope is invalid"
    );
    Ok(())
}

fn validate_tunnel_endpoint(endpoint: &str, scope: &RelayRouteScope) -> Result<(String, String)> {
    ensure!(
        endpoint.len() <= 4096 && endpoint == endpoint.trim(),
        "Relay endpoint is invalid"
    );
    let parsed = url::Url::parse(endpoint)?;
    ensure!(
        parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none()
            && parsed.host_str().is_some(),
        "Relay endpoint is invalid"
    );
    let expected_path = format!(
        "/v1/nodes/{}/runtimes/{}/routes/{}/tunnel",
        scope.node_id.0, scope.runtime_id.0, scope.route_id
    );
    ensure!(
        parsed.path() == expected_path,
        "Relay endpoint scope is invalid"
    );
    let mut proof_target = parsed.clone();
    match parsed.scheme() {
        "wss" => proof_target
            .set_scheme("https")
            .map_err(|_| anyhow::anyhow!("Relay endpoint scheme is invalid"))?,
        "ws" if is_loopback_host(parsed.host_str().unwrap_or_default()) => proof_target
            .set_scheme("http")
            .map_err(|_| anyhow::anyhow!("Relay endpoint scheme is invalid"))?,
        _ => bail!("Relay endpoint must use WSS"),
    }
    Ok((parsed.to_string(), proof_target.to_string()))
}

fn validate_connection_ticket(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 16 * 1024
            && value == value.trim()
            && !value.bytes().any(|byte| byte.is_ascii_whitespace()),
        "Relay Connection Ticket is invalid"
    );
    Ok(())
}

fn validate_http_envelope(request: &HttpEnvelope) -> Result<()> {
    ensure!(
        request.path.len() <= MAX_HTTP_PATH_BYTES
            && request.path.starts_with("/praxis/v1/")
            && !request.path.starts_with("//")
            && !request.path.contains('\\')
            && !request.path.contains('\r')
            && !request.path.contains('\n')
            && !request.path.contains('\0')
            && !request.path.contains('#'),
        "Relay request path is invalid"
    );
    let normalized = request.path.to_ascii_lowercase();
    let path_only = request.path.split('?').next().unwrap_or_default();
    ensure!(
        !normalized.contains("%2e")
            && !normalized.contains("%2f")
            && !normalized.contains("%5c")
            && !path_only
                .split('/')
                .any(|segment| matches!(segment, "." | "..")),
        "Relay request path encoding is invalid"
    );
    if let Some(content_type) = &request.content_type {
        ensure!(
            !content_type.is_empty()
                && content_type.len() <= 256
                && !content_type.bytes().any(|byte| byte.is_ascii_control()),
            "Relay request content type is invalid"
        );
    }
    if let Some(body) = &request.body {
        ensure!(
            body.len() <= (MAX_HTTP_BODY_BYTES * 4 / 3) + 4,
            "Relay request body is too large"
        );
    }
    Ok(())
}

fn open_with_candidates(
    candidates: Vec<RuntimeAccess>,
    direction: &str,
    sequence: u64,
    sealed: &[u8],
) -> Result<(RuntimeAccess, Vec<u8>)> {
    for candidate in candidates {
        if let Ok(plaintext) = open(&candidate.token, direction, sequence, sealed) {
            return Ok((candidate, plaintext));
        }
    }
    bail!("Relay payload does not match an active Runtime access token")
}

fn seal(token: &str, direction: &str, sequence: u64, plaintext: &[u8]) -> Result<String> {
    let cipher = cipher(token)?;
    let mut nonce = Zeroizing::new([0_u8; 12]);
    getrandom::fill(&mut nonce[..]).context("secure randomness unavailable")?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce[..]),
            Payload {
                msg: plaintext,
                aad: &additional_data(direction, sequence),
            },
        )
        .map_err(|_| anyhow::anyhow!("Relay response encryption failed"))?;
    let mut output = Vec::with_capacity(20 + ciphertext.len());
    output.extend_from_slice(&sequence.to_be_bytes());
    output.extend_from_slice(&nonce[..]);
    output.extend_from_slice(&ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(output))
}

fn open(token: &str, direction: &str, sequence: u64, sealed: &[u8]) -> Result<Vec<u8>> {
    ensure!(sealed.len() >= 36, "Relay payload is truncated");
    ensure!(
        sealed[..8] == sequence.to_be_bytes(),
        "Relay payload sequence is invalid"
    );
    cipher(token)?
        .decrypt(
            Nonce::from_slice(&sealed[8..20]),
            Payload {
                msg: &sealed[20..],
                aad: &additional_data(direction, sequence),
            },
        )
        .map_err(|_| anyhow::anyhow!("Relay payload authentication failed"))
}

fn cipher(token: &str) -> Result<Aes256Gcm> {
    validate_connection_ticket(token)?;
    let mut hasher = Sha256::new();
    hasher.update(KEY_CONTEXT);
    hasher.update(token.as_bytes());
    let mut digest = hasher.finalize();
    let mut key = Zeroizing::new([0_u8; 32]);
    key.copy_from_slice(&digest);
    digest.fill(0);
    Aes256Gcm::new_from_slice(&key[..]).context("initialize Relay cipher")
}

fn additional_data(direction: &str, sequence: u64) -> Vec<u8> {
    format!("praxis-relay-http-v1:{direction}:{sequence}").into_bytes()
}

fn valid_request_id(value: &str) -> bool {
    valid_identifier(value) && value.len() <= 128
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn is_loopback_host(value: &str) -> bool {
    matches!(value, "localhost" | "127.0.0.1" | "::1")
}

fn unix_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_ciphertext_is_direction_and_sequence_bound() {
        let token = "v1.1800000000000.signature";
        let sealed = base64::engine::general_purpose::STANDARD
            .decode(seal(token, CLIENT_HTTP_DIRECTION, 0, b"secret").unwrap())
            .unwrap();
        assert_eq!(
            open(token, CLIENT_HTTP_DIRECTION, 0, &sealed).unwrap(),
            b"secret"
        );
        assert!(open(token, NODE_HTTP_START_DIRECTION, 0, &sealed).is_err());
        assert!(open(token, CLIENT_HTTP_DIRECTION, 1, &sealed).is_err());
        assert!(!String::from_utf8_lossy(&sealed).contains("secret"));
    }

    #[test]
    fn relay_path_rejects_traversal_and_non_runtime_routes() {
        for path in [
            "/praxis/v1/../admin",
            "/praxis/v1/%2e%2e/admin",
            "//attacker.example/praxis/v1/files",
            "/internal/secrets",
        ] {
            let request = HttpEnvelope {
                method: "GET".into(),
                path: path.into(),
                content_type: None,
                body: None,
            };
            assert!(validate_http_envelope(&request).is_err(), "accepted {path}");
        }
    }
}
