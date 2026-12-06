use crate::docker::RuntimeDriver;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use domainry_code_protocol::{
    NodeId, RelayAccess, RelayTunnelMessage, RuntimeAccess, RuntimeId, UnixMillis,
};
use futures_util::{SinkExt, StreamExt};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderValue, header};

const RELAY_KEY_CONTEXT: &[u8] = b"domainry-relay-v1\0";
const CLIENT_HTTP_DIRECTION: &str = "client-http";
const NODE_HTTP_START_DIRECTION: &str = "node-http-start";
const NODE_HTTP_CHUNK_DIRECTION: &str = "node-http-chunk";

#[derive(Clone)]
struct AccessCandidate {
    access: RuntimeAccess,
}

#[derive(Default)]
pub struct RelayState {
    connected: AtomicBool,
    access: RwLock<HashMap<RuntimeId, Vec<AccessCandidate>>>,
}

impl RelayState {
    pub fn connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    pub async fn record_access(&self, runtime_id: RuntimeId, access: RuntimeAccess) {
        let now = now().0;
        let mut entries = self.access.write().await;
        let candidates = entries.entry(runtime_id).or_default();
        candidates.retain(|candidate| candidate.access.expires_at.0 > now);
        if candidates
            .iter()
            .all(|candidate| candidate.access.token != access.token)
        {
            candidates.push(AccessCandidate { access });
        }
    }

    async fn candidates(&self, runtime_id: &RuntimeId) -> Vec<AccessCandidate> {
        let now = now().0;
        self.access
            .read()
            .await
            .get(runtime_id)
            .into_iter()
            .flatten()
            .filter(|candidate| candidate.access.expires_at.0 > now)
            .cloned()
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HttpEnvelope {
    method: String,
    path: String,
    content_type: Option<String>,
    body: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpResponseHead {
    status: u16,
    content_type: Option<String>,
}

pub async fn supervise(
    mut access_updates: tokio::sync::watch::Receiver<Option<RelayAccess>>,
    node_id: NodeId,
    state: Arc<RelayState>,
    driver: Arc<dyn RuntimeDriver>,
) {
    loop {
        let access = loop {
            if let Some(access) = access_updates.borrow().clone() {
                break access;
            }
            if access_updates.changed().await.is_err() {
                return;
            }
        };
        if let Err(error) = connect(&access, &node_id, state.clone(), driver.clone()).await {
            tracing::warn!(%error, "Encrypted Relay tunnel disconnected");
        }
        state.connected.store(false, Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

async fn connect(
    access: &RelayAccess,
    node_id: &NodeId,
    state: Arc<RelayState>,
    driver: Arc<dyn RuntimeDriver>,
) -> Result<()> {
    let endpoint =
        websocket_endpoint(&access.endpoint, &format!("/v1/nodes/{}/tunnel", node_id.0))?;
    let mut request = endpoint.into_client_request()?;
    let authorization = HeaderValue::from_str(&format!("Bearer {}", access.ticket))
        .context("Relay ticket is not a valid HTTP header value")?;
    request
        .headers_mut()
        .insert(header::AUTHORIZATION, authorization);
    let (socket, _) = tokio_tungstenite::connect_async(request).await?;
    state.connected.store(true, Ordering::Relaxed);
    tunnel(socket, state, driver).await
}

async fn tunnel<S>(
    socket: tokio_tungstenite::WebSocketStream<S>,
    state: Arc<RelayState>,
    driver: Arc<dyn RuntimeDriver>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut stream) = socket.split();
    let (outgoing, mut outbound) = mpsc::unbounded_channel::<RelayTunnelMessage>();
    let writer = tokio::spawn(async move {
        while let Some(message) = outbound.recv().await {
            let text = serde_json::to_string(&message)?;
            sink.send(Message::Text(text.into())).await?;
        }
        Result::<()>::Ok(())
    });
    let http_requests = Arc::new(Mutex::new(HashMap::<String, oneshot::Sender<()>>::new()));
    while let Some(message) = stream.next().await {
        let message = message?;
        let Message::Text(text) = message else {
            if message.is_close() {
                break;
            }
            continue;
        };
        match serde_json::from_str::<RelayTunnelMessage>(&text)? {
            RelayTunnelMessage::HttpRequest {
                request_id,
                runtime_id,
                payload,
            } => {
                let (cancel_sender, cancel_receiver) = oneshot::channel();
                if let Some(previous) = http_requests
                    .lock()
                    .await
                    .insert(request_id.clone(), cancel_sender)
                {
                    let _ = previous.send(());
                }
                let state = state.clone();
                let driver = driver.clone();
                let outgoing = outgoing.clone();
                let http_requests = http_requests.clone();
                tokio::spawn(async move {
                    if let Err(error) = proxy_http(
                        &state,
                        &driver,
                        &runtime_id,
                        &request_id,
                        &payload,
                        &outgoing,
                        cancel_receiver,
                    )
                    .await
                    {
                        tracing::warn!(%error, %request_id, "Relay HTTP request failed");
                        let _ = outgoing.send(RelayTunnelMessage::HttpResponseError {
                            request_id: request_id.clone(),
                            reason: "Node could not proxy the Runtime response".to_string(),
                        });
                    }
                    http_requests.lock().await.remove(&request_id);
                });
            }
            RelayTunnelMessage::HttpCancel { request_id } => {
                if let Some(cancel) = http_requests.lock().await.remove(&request_id) {
                    let _ = cancel.send(());
                }
            }
            RelayTunnelMessage::HttpResponseStart { .. }
            | RelayTunnelMessage::HttpResponseChunk { .. }
            | RelayTunnelMessage::HttpResponseEnd { .. }
            | RelayTunnelMessage::HttpResponseError { .. } => {
                bail!("Relay sent an invalid HTTP response message to Node")
            }
        }
    }
    for (_, cancel) in http_requests.lock().await.drain() {
        let _ = cancel.send(());
    }
    drop(outgoing);
    writer.abort();
    Ok(())
}

async fn proxy_http(
    state: &RelayState,
    driver: &Arc<dyn RuntimeDriver>,
    runtime_id: &RuntimeId,
    request_id: &str,
    sealed: &str,
    outgoing: &mpsc::UnboundedSender<RelayTunnelMessage>,
    mut cancel: oneshot::Receiver<()>,
) -> Result<()> {
    let (candidate, plaintext) = open_with_candidates(
        state.candidates(runtime_id).await,
        CLIENT_HTTP_DIRECTION,
        0,
        sealed,
    )?;
    let request: HttpEnvelope = serde_json::from_slice(&plaintext)?;
    ensure!(
        request.path.starts_with("/domainry/v1/") && !request.path.starts_with("//"),
        "Relay request path is outside the Runtime API"
    );
    let method = reqwest::Method::from_bytes(request.method.as_bytes())?;
    ensure!(
        matches!(
            method,
            reqwest::Method::GET
                | reqwest::Method::POST
                | reqwest::Method::PUT
                | reqwest::Method::DELETE
        ),
        "Relay request method is not allowed"
    );
    let endpoint = driver.control_endpoint(runtime_id).await?;
    let client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .build()?;
    let mut outbound = client
        .request(
            method,
            format!("{}{}", endpoint.trim_end_matches('/'), request.path),
        )
        .header("X-Secret-Key", &candidate.access.token);
    if let Some(content_type) = request.content_type {
        outbound = outbound.header(reqwest::header::CONTENT_TYPE, content_type);
    }
    if let Some(body) = request.body {
        outbound = outbound.body(base64::engine::general_purpose::STANDARD.decode(body)?);
    }
    let mut response = outbound.send().await?;
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let payload = serde_json::to_vec(&HttpResponseHead {
        status,
        content_type,
    })?;
    outgoing.send(RelayTunnelMessage::HttpResponseStart {
        request_id: request_id.to_string(),
        payload: seal(
            &candidate.access.token,
            NODE_HTTP_START_DIRECTION,
            0,
            &payload,
        )?,
    })?;

    let mut sequence = 0_u64;
    loop {
        let chunk = tokio::select! {
            _ = &mut cancel => {
                outgoing.send(RelayTunnelMessage::HttpResponseEnd {
                    request_id: request_id.to_string(),
                })?;
                return Ok(());
            }
            chunk = response.chunk() => chunk?,
        };
        let Some(chunk) = chunk else {
            outgoing.send(RelayTunnelMessage::HttpResponseEnd {
                request_id: request_id.to_string(),
            })?;
            return Ok(());
        };
        let payload = seal(
            &candidate.access.token,
            NODE_HTTP_CHUNK_DIRECTION,
            sequence,
            &chunk,
        )?;
        outgoing.send(RelayTunnelMessage::HttpResponseChunk {
            request_id: request_id.to_string(),
            sequence,
            payload,
        })?;
        sequence = sequence.saturating_add(1);
    }
}

fn open_with_candidates(
    candidates: Vec<AccessCandidate>,
    direction: &str,
    sequence: u64,
    value: &str,
) -> Result<(AccessCandidate, Vec<u8>)> {
    for candidate in candidates {
        if let Ok(plaintext) = open(&candidate.access.token, direction, sequence, value) {
            return Ok((candidate, plaintext));
        }
    }
    bail!("Relay payload does not match any active Runtime access ticket")
}

fn seal(token: &str, direction: &str, sequence: u64, plaintext: &[u8]) -> Result<String> {
    let cipher = cipher(token)?;
    let mut nonce = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &additional_data(direction, sequence),
            },
        )
        .map_err(|_| anyhow::anyhow!("Relay encryption failed"))?;
    let mut output = Vec::with_capacity(20 + ciphertext.len());
    output.extend_from_slice(&sequence.to_be_bytes());
    output.extend_from_slice(&nonce);
    output.extend_from_slice(&ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(output))
}

fn open(token: &str, direction: &str, sequence: u64, value: &str) -> Result<Vec<u8>> {
    let sealed = base64::engine::general_purpose::STANDARD.decode(value)?;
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
    let mut digest = Sha256::new();
    digest.update(RELAY_KEY_CONTEXT);
    digest.update(token.as_bytes());
    Aes256Gcm::new_from_slice(&digest.finalize())
        .map_err(|_| anyhow::anyhow!("Relay key derivation failed"))
}

fn additional_data(direction: &str, sequence: u64) -> Vec<u8> {
    format!("domainry-relay-v1:{direction}:{sequence}").into_bytes()
}

fn websocket_endpoint(base: &str, path: &str) -> Result<String> {
    let base = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        bail!("Relay endpoint must use http or https")
    };
    Ok(format!("{}{}", base.trim_end_matches('/'), path))
}

fn now() -> UnixMillis {
    UnixMillis(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64,
    )
}
