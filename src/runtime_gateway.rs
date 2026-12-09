use anyhow::{Context, Result, ensure};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{OriginalUri, Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use clap::Args;
use reqwest::redirect::Policy;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

const MAX_REQUEST_BODY_BYTES: usize = 4 << 20;
const MAX_QUERY_BYTES: usize = 8 << 10;
const MAX_CONNECTIONS: usize = 4096;
const RUNTIME_PORT: u16 = 3000;
const RUNTIME_SCOPE_BYTES: usize = 32;
const RUNTIME_PATH_PREFIX: &str = "praxis/v1/";

#[derive(Debug, Clone, Args)]
pub struct RuntimeGatewayArgs {
    #[arg(long)]
    runtime_namespace: String,
    #[arg(long, default_value = "0.0.0.0:32110")]
    listen: SocketAddr,
    #[arg(long, default_value_t = 1024)]
    max_connections: usize,
}

#[derive(Clone)]
struct GatewayState {
    namespace: Arc<str>,
    client: reqwest::Client,
    connections: Arc<Semaphore>,
}

#[derive(Debug, Clone, Copy)]
struct GatewayError(StatusCode);

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        let mut response = self.0.into_response();
        secure_response_headers(response.headers_mut());
        response
    }
}

pub async fn run(args: RuntimeGatewayArgs) -> Result<()> {
    ensure!(
        valid_dns_label(&args.runtime_namespace),
        "Runtime Gateway namespace is invalid"
    );
    ensure!(
        args.max_connections > 0 && args.max_connections <= MAX_CONNECTIONS,
        "Runtime Gateway max connections must be between 1 and {MAX_CONNECTIONS}"
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(4)
        .build()?;
    let state = GatewayState {
        namespace: Arc::from(args.runtime_namespace),
        client,
        connections: Arc::new(Semaphore::new(args.max_connections)),
    };
    let app = Router::new()
        .route("/health", get(health))
        .route(
            "/api/runtime/v1/runtimes/{runtime_scope}/{*runtime_path}",
            any(proxy_runtime),
        )
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("bind Praxis Runtime Gateway to {}", args.listen))?;
    tracing::info!(address = %args.listen, "Praxis Runtime Gateway started");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn health() -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    secure_response_headers(response.headers_mut());
    response
}

async fn proxy_runtime(
    State(state): State<GatewayState>,
    Path((runtime_scope, runtime_path)): Path<(String, String)>,
    OriginalUri(original_uri): OriginalUri,
    request: Request,
) -> Result<Response, GatewayError> {
    let _permit = state
        .connections
        .clone()
        .try_acquire_owned()
        .map_err(|_| GatewayError(StatusCode::SERVICE_UNAVAILABLE))?;
    validate_request(&request, &runtime_path)?;
    let target = runtime_target(
        &state.namespace,
        &runtime_scope,
        &runtime_path,
        original_uri.query(),
    )?;
    let (parts, body) = request.into_parts();
    let token = runtime_access_token(&parts.headers)?;
    let body = tokio::time::timeout(
        Duration::from_secs(15),
        to_bytes(body, MAX_REQUEST_BODY_BYTES),
    )
    .await
    .map_err(|_| GatewayError(StatusCode::REQUEST_TIMEOUT))?
    .map_err(|_| GatewayError(StatusCode::PAYLOAD_TOO_LARGE))?;
    let mut outbound = state
        .client
        .request(parts.method, target)
        .header("X-Secret-Key", token.as_str());
    for name in [
        header::ACCEPT,
        header::CONTENT_TYPE,
        HeaderName::from_static("last-event-id"),
    ] {
        if let Some(value) = unique_header(&parts.headers, &name)? {
            outbound = outbound.header(name, value);
        }
    }
    let idempotency = HeaderName::from_static("idempotency-key");
    if let Some(value) = unique_header(&parts.headers, &idempotency)? {
        outbound = outbound.header(idempotency, value);
    }
    let upstream = tokio::time::timeout(Duration::from_secs(15), outbound.body(body).send())
        .await
        .map_err(|_| GatewayError(StatusCode::GATEWAY_TIMEOUT))?
        .map_err(|_| GatewayError(StatusCode::BAD_GATEWAY))?;
    if upstream.headers().contains_key(header::CONTENT_ENCODING) {
        return Err(GatewayError(StatusCode::BAD_GATEWAY));
    }
    let status = upstream.status();
    let content_type = upstream.headers().get(header::CONTENT_TYPE).cloned();
    let cache_control = upstream.headers().get(header::CACHE_CONTROL).cloned();
    let mut response = Response::builder()
        .status(status)
        .body(Body::from_stream(upstream.bytes_stream()))
        .map_err(|_| GatewayError(StatusCode::BAD_GATEWAY))?;
    if let Some(value) = content_type {
        response.headers_mut().insert(header::CONTENT_TYPE, value);
    }
    if let Some(value) = cache_control {
        response.headers_mut().insert(header::CACHE_CONTROL, value);
    }
    secure_response_headers(response.headers_mut());
    Ok(response)
}

fn validate_request(request: &Request, runtime_path: &str) -> Result<(), GatewayError> {
    if !matches!(
        *request.method(),
        Method::GET | Method::POST | Method::DELETE
    ) || !valid_runtime_path(runtime_path)
        || request.headers().contains_key(header::AUTHORIZATION)
        || request.headers().contains_key(header::COOKIE)
        || request.headers().contains_key(header::CONTENT_ENCODING)
        || request.headers().contains_key(header::FORWARDED)
        || request.headers().contains_key("x-forwarded-for")
        || request.headers().contains_key("x-forwarded-host")
        || request.headers().contains_key("x-forwarded-proto")
    {
        return Err(GatewayError(StatusCode::BAD_REQUEST));
    }
    if let Some(length) = unique_header(request.headers(), &header::CONTENT_LENGTH)? {
        let length = length
            .to_str()
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .ok_or(GatewayError(StatusCode::BAD_REQUEST))?;
        if length > MAX_REQUEST_BODY_BYTES {
            return Err(GatewayError(StatusCode::PAYLOAD_TOO_LARGE));
        }
    }
    Ok(())
}

fn runtime_access_token(headers: &HeaderMap) -> Result<Zeroizing<String>, GatewayError> {
    let name = HeaderName::from_static("x-secret-key");
    let value = unique_header(headers, &name)?
        .ok_or(GatewayError(StatusCode::UNAUTHORIZED))?
        .to_str()
        .map_err(|_| GatewayError(StatusCode::UNAUTHORIZED))?;
    if value.is_empty()
        || value.len() > 16 << 10
        || value.trim() != value
        || value.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err(GatewayError(StatusCode::UNAUTHORIZED));
    }
    Ok(Zeroizing::new(value.to_string()))
}

fn unique_header<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
) -> Result<Option<&'a HeaderValue>, GatewayError> {
    let mut values = headers.get_all(name).iter();
    let value = values.next();
    if values.next().is_some() {
        return Err(GatewayError(StatusCode::BAD_REQUEST));
    }
    Ok(value)
}

fn runtime_target(
    namespace: &str,
    runtime_scope: &str,
    runtime_path: &str,
    query: Option<&str>,
) -> Result<reqwest::Url, GatewayError> {
    if !valid_dns_label(namespace)
        || runtime_scope.len() != RUNTIME_SCOPE_BYTES
        || !runtime_scope
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || !valid_runtime_path(runtime_path)
        || query.is_some_and(|value| {
            value.len() > MAX_QUERY_BYTES
                || value
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || byte == b'#')
        })
    {
        return Err(GatewayError(StatusCode::BAD_REQUEST));
    }
    let mut target = reqwest::Url::parse(&format!(
        "http://prx-runtime-{runtime_scope}.{namespace}.svc:{RUNTIME_PORT}/"
    ))
    .map_err(|_| GatewayError(StatusCode::BAD_REQUEST))?;
    target.set_path(&format!("/{runtime_path}"));
    target.set_query(query);
    Ok(target)
}

fn valid_runtime_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 8 << 10
        && value.starts_with(RUNTIME_PATH_PREFIX)
        && !value.contains(['\\', '%'])
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b':')
        })
        && !value
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
        && !value.bytes().any(|byte| byte.is_ascii_control())
}

fn valid_dns_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn secure_response_headers(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
}

#[cfg(test)]
mod tests {
    use super::{GatewayError, runtime_target, valid_runtime_path};
    use axum::http::StatusCode;

    #[test]
    fn target_is_fixed_to_runtime_service_and_namespace() {
        let scope = "0123456789abcdef0123456789abcdef";
        let target = runtime_target(
            "praxis-runtimes",
            scope,
            "praxis/v1/workspaces/workspace-a/events",
            Some("afterSequence=12"),
        )
        .unwrap();
        assert_eq!(
            target.as_str(),
            "http://prx-runtime-0123456789abcdef0123456789abcdef.praxis-runtimes.svc:3000/praxis/v1/workspaces/workspace-a/events?afterSequence=12"
        );
    }

    #[test]
    fn target_rejects_scope_path_and_query_bypass() {
        let scope = "0123456789abcdef0123456789abcdef";
        for path in [
            "admin",
            "praxis/v1/../admin",
            "praxis/v1/%2e%2e/admin",
            "praxis/v1//admin",
            "praxis\\v1\\admin",
        ] {
            assert!(!valid_runtime_path(path));
        }
        for invalid_scope in [
            "runtime-a",
            "0123456789abcdef0123456789abcdeg",
            "0123456789abcdef0123456789abcdef.evil",
        ] {
            assert!(matches!(
                runtime_target(
                    "praxis-runtimes",
                    invalid_scope,
                    "praxis/v1/runtime/identity",
                    None
                ),
                Err(GatewayError(StatusCode::BAD_REQUEST))
            ));
        }
        assert!(
            runtime_target(
                "praxis-runtimes",
                scope,
                "praxis/v1/runtime/identity",
                Some("value=#fragment")
            )
            .is_err()
        );
    }
}
