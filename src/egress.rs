use crate::secure_file;
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const MAX_POLICY_BYTES: usize = 1024 * 1024;
const MAX_RUNTIME_POLICIES: usize = 4096;
const MAX_DESTINATIONS: usize = 128;
const MAX_RESOLVED_ADDRESSES: usize = 16;
const MAX_CONNECT_HEAD_BYTES: usize = 16 * 1024;
const MAX_CAPABILITY_MILLIS: i64 = 60 * 60 * 1000;
const MAX_TUNNEL_SECONDS: u64 = 60 * 60;
const MAX_TUNNEL_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_RUNTIME_TUNNELS: usize = 256;
const CONNECT_HEAD_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MANAGED_POLICY_MILLIS: i64 = 10 * 60 * 1000;
const MANAGED_TUNNEL_SECONDS: u64 = 5 * 60;
const MANAGED_TUNNEL_BYTES: u64 = 256 * 1024 * 1024;
const MANAGED_RUNTIME_TUNNELS: usize = 64;
const RESPONSE_BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESPONSE_FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESPONSE_BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESPONSE_UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESPONSE_TOO_MANY_REQUESTS: &[u8] =
    b"HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESPONSE_ESTABLISHED: &[u8] =
    b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: praxis-egress\r\n\r\n";

#[derive(Debug, Clone, Args)]
pub struct EgressArgs {
    #[arg(long)]
    policy_file: PathBuf,
    #[arg(long, default_value_t = false)]
    public_policy_file: bool,
    #[arg(long, default_value = "0.0.0.0:32100")]
    listen: SocketAddr,
    #[arg(long, default_value_t = 1024)]
    max_connections: usize,
}

#[derive(Debug, Clone, Copy)]
enum PolicyFileAccess {
    Private,
    PublicReadOnly,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyDocument {
    version: u32,
    runtimes: Vec<RuntimePolicyDocument>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuntimePolicyDocument {
    runtime_id: String,
    source_ips: Vec<IpAddr>,
    issued_at_unix_millis: i64,
    expires_at_unix_millis: i64,
    max_tunnel_seconds: u64,
    max_tunnel_bytes: u64,
    max_concurrent_tunnels: usize,
    destinations: Vec<DestinationDocument>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DestinationDocument {
    host: String,
    port: u16,
}

#[derive(Debug, Clone)]
pub struct RuntimeEgressGrant {
    runtime_id: String,
    source_ip: IpAddr,
}

impl RuntimeEgressGrant {
    pub fn new(runtime_id: &str, source_ip: IpAddr) -> Result<Self> {
        ensure!(
            valid_identifier(runtime_id),
            "Runtime egress identity is invalid"
        );
        ensure!(
            valid_runtime_source_ip(source_ip),
            "Runtime egress source IP is invalid"
        );
        Ok(Self {
            runtime_id: runtime_id.to_string(),
            source_ip,
        })
    }
}

pub struct EgressPolicyStore {
    path: PathBuf,
    destinations: Vec<DestinationDocument>,
}

impl EgressPolicyStore {
    pub fn open(data_dir: &Path, destinations: &[String]) -> Result<Self> {
        ensure!(
            !destinations.is_empty() && destinations.len() <= MAX_DESTINATIONS,
            "Runtime egress destination count is invalid"
        );
        let directory = data_dir.join("egress");
        secure_file::prepare_private_directory(&directory, "Runtime egress directory")?;
        let directory = directory.canonicalize()?;
        let mut unique = BTreeSet::new();
        for destination in destinations {
            let host = canonical_hostname(destination)
                .context("Runtime egress destination hostname is invalid")?;
            ensure!(unique.insert(host), "duplicate Runtime egress destination");
        }
        let store = Self {
            path: directory.join("policy.json"),
            destinations: unique
                .into_iter()
                .map(|host| DestinationDocument { host, port: 443 })
                .collect(),
        };
        store.replace(&[])?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn replace(&self, grants: &[RuntimeEgressGrant]) -> Result<()> {
        ensure!(
            grants.len() <= MAX_RUNTIME_POLICIES,
            "Runtime egress policy count is invalid"
        );
        let issued_at_unix_millis = now_unix_millis();
        let expires_at_unix_millis = issued_at_unix_millis + MANAGED_POLICY_MILLIS;
        let document = PolicyDocument {
            version: 1,
            runtimes: grants
                .iter()
                .map(|grant| RuntimePolicyDocument {
                    runtime_id: grant.runtime_id.clone(),
                    source_ips: vec![grant.source_ip],
                    issued_at_unix_millis,
                    expires_at_unix_millis,
                    max_tunnel_seconds: MANAGED_TUNNEL_SECONDS,
                    max_tunnel_bytes: MANAGED_TUNNEL_BYTES,
                    max_concurrent_tunnels: MANAGED_RUNTIME_TUNNELS,
                    destinations: self.destinations.clone(),
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&document)?;
        secure_file::replace_private_file(
            &self.path,
            "Runtime egress policy",
            &bytes,
            MAX_POLICY_BYTES,
        )
    }
}

struct PolicySet {
    runtimes: Vec<RuntimePolicy>,
}

struct RuntimePolicy {
    runtime_id: String,
    source_ips: BTreeSet<IpAddr>,
    issued_at_unix_millis: i64,
    expires_at_unix_millis: i64,
    max_tunnel_seconds: u64,
    max_tunnel_bytes: u64,
    max_concurrent_tunnels: usize,
    destinations: BTreeSet<(String, u16)>,
}

struct ConnectRequest {
    host: String,
    port: u16,
    buffered_tunnel_bytes: Vec<u8>,
}

struct AuthorizedConnect {
    runtime_id: String,
    host: String,
    port: u16,
    tunnel_timeout: Duration,
    max_tunnel_bytes: u64,
    max_concurrent_tunnels: usize,
    buffered_tunnel_bytes: Vec<u8>,
}

#[derive(Default)]
struct RuntimeConnectionLimits {
    active: Mutex<HashMap<String, usize>>,
}

struct RuntimeConnectionPermit<'a> {
    limits: &'a RuntimeConnectionLimits,
    runtime_id: String,
}

#[derive(Debug, Clone, Copy)]
enum TunnelError {
    ByteLimit,
    Io,
}

struct TunnelBuffer([u8; 16 * 1024]);

impl Drop for TunnelBuffer {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

#[derive(Debug, Clone, Copy)]
struct Rejection {
    response: &'static [u8],
    reason: &'static str,
}

impl Rejection {
    const fn bad_request(reason: &'static str) -> Self {
        Self {
            response: RESPONSE_BAD_REQUEST,
            reason,
        }
    }

    const fn forbidden(reason: &'static str) -> Self {
        Self {
            response: RESPONSE_FORBIDDEN,
            reason,
        }
    }

    const fn bad_gateway(reason: &'static str) -> Self {
        Self {
            response: RESPONSE_BAD_GATEWAY,
            reason,
        }
    }

    const fn unavailable(reason: &'static str) -> Self {
        Self {
            response: RESPONSE_UNAVAILABLE,
            reason,
        }
    }

    const fn too_many_requests(reason: &'static str) -> Self {
        Self {
            response: RESPONSE_TOO_MANY_REQUESTS,
            reason,
        }
    }
}

pub async fn run(args: EgressArgs) -> Result<()> {
    ensure!(
        args.max_connections > 0 && args.max_connections <= 65_536,
        "Egress max connections must be between 1 and 65536"
    );
    let policy_access = if args.public_policy_file {
        PolicyFileAccess::PublicReadOnly
    } else {
        PolicyFileAccess::Private
    };
    load_policy(&args.policy_file, policy_access)?;
    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("bind Praxis Runtime Egress Broker to {}", args.listen))?;
    let limit = Arc::new(Semaphore::new(args.max_connections));
    let runtime_connections = Arc::new(RuntimeConnectionLimits::default());
    tracing::info!(address = %args.listen, "Praxis Runtime Egress Broker started");
    loop {
        let (mut stream, peer) = listener.accept().await?;
        let permit = match limit.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                let _ = stream.write_all(RESPONSE_UNAVAILABLE).await;
                continue;
            }
        };
        let policy_file = args.policy_file.clone();
        let policy_access = policy_access;
        let runtime_connections = runtime_connections.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(rejection) = serve_connection(
                &mut stream,
                peer,
                &policy_file,
                policy_access,
                &runtime_connections,
            )
            .await
            {
                let _ = stream.write_all(rejection.response).await;
                tracing::warn!(
                    source_ip = %peer.ip(),
                    reason = rejection.reason,
                    "Runtime egress connection rejected"
                );
            }
        });
    }
}

async fn serve_connection(
    inbound: &mut TcpStream,
    peer: SocketAddr,
    policy_file: &Path,
    policy_access: PolicyFileAccess,
    runtime_connections: &RuntimeConnectionLimits,
) -> std::result::Result<(), Rejection> {
    let request = read_connect_request(inbound).await?;
    let now = now_unix_millis();
    let policies = load_policy(policy_file, policy_access)
        .map_err(|_| Rejection::unavailable("egress policy unavailable"))?;
    let authorized = policies.authorize(request, peer.ip(), now)?;
    let _runtime_permit =
        runtime_connections.acquire(&authorized.runtime_id, authorized.max_concurrent_tunnels)?;
    let buffered_bytes = u64::try_from(authorized.buffered_tunnel_bytes.len())
        .map_err(|_| Rejection::forbidden("Runtime egress byte limit exceeded"))?;
    if buffered_bytes > authorized.max_tunnel_bytes {
        return Err(Rejection::forbidden("Runtime egress byte limit exceeded"));
    }
    let mut outbound = connect_destination(&authorized.host, authorized.port).await?;
    if !authorized.buffered_tunnel_bytes.is_empty() {
        outbound
            .write_all(&authorized.buffered_tunnel_bytes)
            .await
            .map_err(|_| Rejection::bad_gateway("destination write failed"))?;
    }
    inbound
        .write_all(RESPONSE_ESTABLISHED)
        .await
        .map_err(|_| Rejection::bad_gateway("client response failed"))?;
    let remaining_bytes = authorized.max_tunnel_bytes - buffered_bytes;
    let tunnel = copy_tunnel(inbound, &mut outbound, remaining_bytes);
    let end_reason = match tokio::time::timeout(authorized.tunnel_timeout, tunnel).await {
        Err(_) => "capability lifetime reached",
        Ok(Err(TunnelError::ByteLimit)) => "byte limit reached",
        Ok(Err(TunnelError::Io)) => "transport closed with error",
        Ok(Ok(())) => "peer closed",
    };
    tracing::info!(
        runtime_id = authorized.runtime_id,
        reason = end_reason,
        "Runtime egress tunnel closed"
    );
    Ok(())
}

async fn read_connect_request(
    stream: &mut TcpStream,
) -> std::result::Result<ConnectRequest, Rejection> {
    let mut bytes = Vec::with_capacity(2048);
    let header_end = tokio::time::timeout(CONNECT_HEAD_TIMEOUT, async {
        loop {
            if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                return Ok(index + 4);
            }
            if bytes.len() >= MAX_CONNECT_HEAD_BYTES {
                return Err(Rejection::bad_request("CONNECT headers exceed limit"));
            }
            let remaining = MAX_CONNECT_HEAD_BYTES - bytes.len();
            let mut buffer = [0_u8; 2048];
            let read_limit = remaining.min(buffer.len());
            let read = stream
                .read(&mut buffer[..read_limit])
                .await
                .map_err(|_| Rejection::bad_request("CONNECT read failed"))?;
            if read == 0 {
                return Err(Rejection::bad_request("CONNECT request is truncated"));
            }
            bytes.extend_from_slice(&buffer[..read]);
        }
    })
    .await
    .map_err(|_| Rejection::bad_request("CONNECT headers timed out"));
    let result = match header_end {
        Ok(Ok(header_end)) => {
            parse_connect_request(&bytes[..header_end], bytes[header_end..].to_vec())
        }
        Ok(Err(rejection)) | Err(rejection) => Err(rejection),
    };
    bytes.fill(0);
    result
}

fn parse_connect_request(
    head: &[u8],
    buffered_tunnel_bytes: Vec<u8>,
) -> std::result::Result<ConnectRequest, Rejection> {
    let head = std::str::from_utf8(head)
        .map_err(|_| Rejection::bad_request("CONNECT headers are not UTF-8"))?;
    let mut lines = head.strip_suffix("\r\n\r\n").unwrap_or(head).split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| Rejection::bad_request("CONNECT request line is missing"))?;
    let mut request_parts = request_line.split(' ');
    let method = request_parts.next().unwrap_or_default();
    let authority = request_parts.next().unwrap_or_default();
    let version = request_parts.next().unwrap_or_default();
    if method != "CONNECT" || version != "HTTP/1.1" || request_parts.next().is_some() {
        return Err(Rejection::bad_request("only HTTP/1.1 CONNECT is supported"));
    }
    let (host, port) = parse_authority(authority)?;
    let mut request_host = None;
    let mut header_count = 0_usize;
    for line in lines {
        header_count += 1;
        if header_count > 64 || line.starts_with([' ', '\t']) {
            return Err(Rejection::bad_request("CONNECT headers are invalid"));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| Rejection::bad_request("CONNECT header is invalid"))?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("proxy-authorization") {
            return Err(Rejection::bad_request(
                "proxy authentication is not accepted",
            ));
        }
        if name.eq_ignore_ascii_case("host") && request_host.replace(value).is_some() {
            return Err(Rejection::bad_request("duplicate Host header"));
        }
    }
    if request_host != Some(authority) {
        return Err(Rejection::bad_request("CONNECT Host does not match target"));
    }
    Ok(ConnectRequest {
        host,
        port,
        buffered_tunnel_bytes,
    })
}

fn parse_authority(authority: &str) -> std::result::Result<(String, u16), Rejection> {
    if authority.contains(['[', ']']) {
        return Err(Rejection::forbidden(
            "IP literal destinations are forbidden",
        ));
    }
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| Rejection::bad_request("CONNECT target must include a port"))?;
    if host.contains(':') || host.parse::<IpAddr>().is_ok() {
        return Err(Rejection::forbidden(
            "IP literal destinations are forbidden",
        ));
    }
    let host = canonical_hostname(host)
        .ok_or_else(|| Rejection::bad_request("CONNECT hostname is invalid"))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| Rejection::bad_request("CONNECT port is invalid"))?;
    if port != 443 {
        return Err(Rejection::forbidden("only HTTPS port 443 is allowed"));
    }
    Ok((host, port))
}

impl RuntimeConnectionLimits {
    fn acquire(
        &self,
        runtime_id: &str,
        maximum: usize,
    ) -> std::result::Result<RuntimeConnectionPermit<'_>, Rejection> {
        let mut active = self
            .active
            .lock()
            .map_err(|_| Rejection::unavailable("Runtime egress limits unavailable"))?;
        let count = active.entry(runtime_id.to_string()).or_default();
        if *count >= maximum {
            return Err(Rejection::too_many_requests(
                "Runtime egress connection limit reached",
            ));
        }
        *count += 1;
        Ok(RuntimeConnectionPermit {
            limits: self,
            runtime_id: runtime_id.to_string(),
        })
    }
}

impl Drop for RuntimeConnectionPermit<'_> {
    fn drop(&mut self) {
        let Ok(mut active) = self.limits.active.lock() else {
            return;
        };
        let Some(count) = active.get_mut(&self.runtime_id) else {
            return;
        };
        *count = count.saturating_sub(1);
        if *count == 0 {
            active.remove(&self.runtime_id);
        }
    }
}

impl PolicySet {
    fn authorize(
        &self,
        request: ConnectRequest,
        source_ip: IpAddr,
        now: i64,
    ) -> std::result::Result<AuthorizedConnect, Rejection> {
        let policy = self
            .runtimes
            .iter()
            .find(|policy| policy.source_ips.contains(&source_ip))
            .ok_or_else(|| Rejection::forbidden("Runtime network identity is unknown"))?;
        if now < policy.issued_at_unix_millis
            || now >= policy.expires_at_unix_millis
            || !policy.source_ips.contains(&source_ip)
            || !policy
                .destinations
                .contains(&(request.host.clone(), request.port))
        {
            return Err(Rejection::forbidden(
                "proxy capability scope does not match",
            ));
        }
        let remaining_millis = u64::try_from(policy.expires_at_unix_millis - now)
            .map_err(|_| Rejection::forbidden("proxy capability scope does not match"))?;
        let policy_millis = policy.max_tunnel_seconds.saturating_mul(1_000);
        Ok(AuthorizedConnect {
            runtime_id: policy.runtime_id.clone(),
            host: request.host,
            port: request.port,
            tunnel_timeout: Duration::from_millis(remaining_millis.min(policy_millis)),
            max_tunnel_bytes: policy.max_tunnel_bytes,
            max_concurrent_tunnels: policy.max_concurrent_tunnels,
            buffered_tunnel_bytes: request.buffered_tunnel_bytes,
        })
    }
}

fn load_policy(path: &Path, access: PolicyFileAccess) -> Result<PolicySet> {
    match access {
        PolicyFileAccess::Private => {
            let raw =
                secure_file::read_private_string(path, "Runtime egress policy", MAX_POLICY_BYTES)?;
            parse_policy(&raw)
        }
        PolicyFileAccess::PublicReadOnly => {
            let raw =
                secure_file::read_public_bytes(path, "Runtime egress policy", MAX_POLICY_BYTES)?;
            let raw = std::str::from_utf8(&raw).context("Runtime egress policy must be UTF-8")?;
            parse_policy(raw)
        }
    }
}

fn parse_policy(raw: &str) -> Result<PolicySet> {
    let document: PolicyDocument =
        serde_json::from_str(raw).context("Runtime egress policy is invalid")?;
    ensure!(
        document.version == 1,
        "unsupported Runtime egress policy version"
    );
    ensure!(
        document.runtimes.len() <= MAX_RUNTIME_POLICIES,
        "Runtime egress policy count is invalid"
    );
    let mut runtime_ids = HashSet::new();
    let mut source_ips = HashSet::new();
    let mut runtimes = Vec::with_capacity(document.runtimes.len());
    for policy in document.runtimes {
        ensure!(
            valid_identifier(&policy.runtime_id),
            "Runtime egress identity is invalid"
        );
        ensure!(
            runtime_ids.insert(policy.runtime_id.clone()),
            "duplicate Runtime egress policy"
        );
        ensure!(
            !policy.source_ips.is_empty()
                && policy.source_ips.len() <= 8
                && policy
                    .source_ips
                    .iter()
                    .all(|address| valid_runtime_source_ip(*address) && source_ips.insert(*address)),
            "Runtime egress source IP is invalid or shared"
        );
        ensure!(
            policy.issued_at_unix_millis >= 0
                && policy.expires_at_unix_millis > policy.issued_at_unix_millis
                && policy
                    .expires_at_unix_millis
                    .saturating_sub(policy.issued_at_unix_millis)
                    <= MAX_CAPABILITY_MILLIS,
            "Runtime egress capability lifetime is invalid"
        );
        ensure!(
            policy.max_tunnel_seconds > 0 && policy.max_tunnel_seconds <= MAX_TUNNEL_SECONDS,
            "Runtime egress tunnel lifetime is invalid"
        );
        ensure!(
            policy.max_tunnel_bytes > 0 && policy.max_tunnel_bytes <= MAX_TUNNEL_BYTES,
            "Runtime egress tunnel byte limit is invalid"
        );
        ensure!(
            policy.max_concurrent_tunnels > 0
                && policy.max_concurrent_tunnels <= MAX_RUNTIME_TUNNELS,
            "Runtime egress connection limit is invalid"
        );
        ensure!(
            !policy.destinations.is_empty() && policy.destinations.len() <= MAX_DESTINATIONS,
            "Runtime egress destinations are invalid"
        );
        let mut destinations = BTreeSet::new();
        for destination in policy.destinations {
            let host = canonical_hostname(&destination.host)
                .context("Runtime egress destination hostname is invalid")?;
            ensure!(
                host.parse::<IpAddr>().is_err() && destination.port == 443,
                "Runtime egress destinations must be HTTPS hostnames"
            );
            ensure!(
                destinations.insert((host, destination.port)),
                "duplicate Runtime egress destination"
            );
        }
        runtimes.push(RuntimePolicy {
            runtime_id: policy.runtime_id,
            source_ips: policy.source_ips.into_iter().collect(),
            issued_at_unix_millis: policy.issued_at_unix_millis,
            expires_at_unix_millis: policy.expires_at_unix_millis,
            max_tunnel_seconds: policy.max_tunnel_seconds,
            max_tunnel_bytes: policy.max_tunnel_bytes,
            max_concurrent_tunnels: policy.max_concurrent_tunnels,
            destinations,
        });
    }
    Ok(PolicySet { runtimes })
}

async fn copy_tunnel(
    inbound: &mut TcpStream,
    outbound: &mut TcpStream,
    byte_budget: u64,
) -> std::result::Result<(), TunnelError> {
    let remaining = Arc::new(AtomicU64::new(byte_budget));
    let (inbound_reader, inbound_writer) = inbound.split();
    let (outbound_reader, outbound_writer) = outbound.split();
    tokio::try_join!(
        copy_direction(inbound_reader, outbound_writer, remaining.clone()),
        copy_direction(outbound_reader, inbound_writer, remaining),
    )?;
    Ok(())
}

async fn copy_direction<R, W>(
    mut reader: R,
    mut writer: W,
    remaining: Arc<AtomicU64>,
) -> std::result::Result<(), TunnelError>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buffer = TunnelBuffer([0_u8; 16 * 1024]);
    loop {
        let read = reader
            .read(&mut buffer.0)
            .await
            .map_err(|_| TunnelError::Io)?;
        if read == 0 {
            writer.shutdown().await.map_err(|_| TunnelError::Io)?;
            return Ok(());
        }
        if !consume_byte_budget(&remaining, read as u64) {
            buffer.0.fill(0);
            return Err(TunnelError::ByteLimit);
        }
        let result = writer.write_all(&buffer.0[..read]).await;
        buffer.0[..read].fill(0);
        result.map_err(|_| TunnelError::Io)?;
    }
}

fn consume_byte_budget(remaining: &AtomicU64, amount: u64) -> bool {
    let mut available = remaining.load(Ordering::Acquire);
    loop {
        if amount > available {
            return false;
        }
        match remaining.compare_exchange_weak(
            available,
            available - amount,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(current) => available = current,
        }
    }
}

async fn connect_destination(host: &str, port: u16) -> std::result::Result<TcpStream, Rejection> {
    let resolved = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| Rejection::bad_gateway("destination DNS timed out"))?
        .map_err(|_| Rejection::bad_gateway("destination DNS failed"))?;
    let addresses: Vec<SocketAddr> = resolved.take(MAX_RESOLVED_ADDRESSES + 1).collect();
    if addresses.is_empty()
        || addresses.len() > MAX_RESOLVED_ADDRESSES
        || addresses
            .iter()
            .any(|address| denied_destination_ip(address.ip()))
    {
        return Err(Rejection::forbidden(
            "destination resolved to a forbidden network",
        ));
    }
    for address in addresses {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(OUTBOUND_CONNECT_TIMEOUT, TcpStream::connect(address)).await
        {
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }
    }
    Err(Rejection::bad_gateway("destination connection failed"))
}

fn canonical_hostname(value: &str) -> Option<String> {
    let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty()
        || value.len() > 253
        || value == "localhost"
        || value.ends_with(".localhost")
        || !value.contains('.')
        || !value.is_ascii()
    {
        return None;
    }
    let valid = value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    valid.then_some(value)
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_runtime_source_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_private(),
        IpAddr::V6(address) => (address.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn denied_destination_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => denied_ipv4(address),
        IpAddr::V6(address) => denied_ipv6(address),
    }
}

fn denied_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    octets[0] == 0
        || octets[0] == 10
        || octets[0] == 127
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 169 && octets[1] == 254)
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        || octets[0] >= 224
}

fn denied_ipv6(address: Ipv6Addr) -> bool {
    if let Some(embedded) = address.to_ipv4() {
        return denied_ipv4(embedded);
    }
    let segments = address.segments();
    address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] & 0xffc0) == 0xfec0
        || (segments[0] == 0x0064 && segments[1] == 0xff9b)
        || (segments[0] == 0x2001 && segments[1] == 0x0000)
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || segments[0] == 0x2002
}

fn now_unix_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::{
        EgressPolicyStore, PolicyFileAccess, PolicySet, RuntimeConnectionLimits,
        RuntimeEgressGrant, TunnelError, canonical_hostname, consume_byte_budget, copy_direction,
        denied_destination_ip, load_policy, parse_connect_request, parse_policy,
    };
    use std::net::IpAddr;

    const NOW: i64 = 1_800_000_000_000;

    fn policy_json(extra: &str) -> String {
        format!(
            r#"{{
                "version":1,
                "runtimes":[{{
                    "runtimeId":"runtime-a",
                    "sourceIps":["172.19.0.2"],
                    "issuedAtUnixMillis":{},
                    "expiresAtUnixMillis":{},
                    "maxTunnelSeconds":300,
                    "maxTunnelBytes":1048576,
                    "maxConcurrentTunnels":4,
                    "destinations":[{{"host":"api.example.com","port":443}}]
                    {extra}
                }}]
            }}"#,
            NOW - 1_000,
            NOW + 60_000,
        )
    }

    fn connect_request() -> Vec<u8> {
        b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n".to_vec()
    }

    #[test]
    fn policy_authorizes_exact_runtime_source_destination_and_time() {
        let policies = parse_policy(&policy_json("")).unwrap();
        let request = parse_connect_request(&connect_request(), Vec::new()).unwrap();
        let authorized = policies
            .authorize(request, "172.19.0.2".parse().unwrap(), NOW)
            .unwrap();
        assert_eq!(authorized.runtime_id, "runtime-a");
        assert_eq!(authorized.host, "api.example.com");
        assert_eq!(authorized.port, 443);
        assert_eq!(
            authorized.tunnel_timeout,
            std::time::Duration::from_secs(60)
        );
    }

    #[test]
    fn managed_policy_contains_no_runtime_secret_or_untrusted_tenant_label() {
        let directory = std::env::temp_dir().join(format!(
            "praxis-node-egress-policy-{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let store = EgressPolicyStore::open(
            &directory,
            &[
                "API.Example.com.".to_string(),
                "git.example.com".to_string(),
            ],
        )
        .unwrap();
        let grant = RuntimeEgressGrant::new("runtime-a", "172.19.0.2".parse().unwrap()).unwrap();
        store.replace(&[grant]).unwrap();
        let raw = std::fs::read_to_string(store.path()).unwrap();
        let parsed = parse_policy(&raw).unwrap();
        assert_eq!(parsed.runtimes.len(), 1);
        assert!(!raw.contains("tenant"));
        assert!(!raw.contains("user"));
        assert!(!raw.contains("token"));
        assert!(raw.contains("api.example.com"));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn public_policy_mode_accepts_read_only_config_map_file_only() {
        use std::os::unix::fs::PermissionsExt;

        let directory = std::env::temp_dir().join(format!(
            "praxis-node-egress-public-policy-{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let policy = directory.join("policy.json");
        std::fs::write(&policy, policy_json("")).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o444)).unwrap();

        assert!(load_policy(&policy, PolicyFileAccess::PublicReadOnly).is_ok());
        assert!(load_policy(&policy, PolicyFileAccess::Private).is_err());

        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(load_policy(&policy, PolicyFileAccess::PublicReadOnly).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn policy_rejects_unknown_duplicate_and_unsafe_configuration() {
        assert!(parse_policy(&policy_json(",\"unknown\":true")).is_err());
        let duplicate_field = policy_json("").replace(
            "\"maxTunnelBytes\":1048576,",
            "\"maxTunnelBytes\":1048576,\"maxTunnelBytes\":1048576,",
        );
        assert!(parse_policy(&duplicate_field).is_err());

        let mut duplicate_runtime: serde_json::Value =
            serde_json::from_str(&policy_json("")).unwrap();
        let duplicate = duplicate_runtime["runtimes"][0].clone();
        duplicate_runtime["runtimes"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        assert!(parse_policy(&duplicate_runtime.to_string()).is_err());

        let excessive_ttl = policy_json("").replace(
            &(NOW + 60_000).to_string(),
            &(NOW - 1_000 + super::MAX_CAPABILITY_MILLIS + 1).to_string(),
        );
        assert!(parse_policy(&excessive_ttl).is_err());

        let ip_destination = policy_json("").replace("api.example.com", "169.254.169.254");
        assert!(parse_policy(&ip_destination).is_err());

        let invalid_source = policy_json("").replace("172.19.0.2", "127.0.0.1");
        assert!(parse_policy(&invalid_source).is_err());
    }

    #[test]
    fn stale_or_future_policy_does_not_disable_other_runtime_entries() {
        let expired = policy_json("").replace(&(NOW + 60_000).to_string(), &(NOW - 1).to_string());
        let expired_policies = parse_policy(&expired).unwrap();
        let request = parse_connect_request(&connect_request(), Vec::new()).unwrap();
        assert!(
            expired_policies
                .authorize(request, "172.19.0.2".parse().unwrap(), NOW)
                .is_err()
        );

        let future = policy_json("").replace(&(NOW - 1_000).to_string(), &(NOW + 1).to_string());
        let future_policies = parse_policy(&future).unwrap();
        let request = parse_connect_request(&connect_request(), Vec::new()).unwrap();
        assert!(
            future_policies
                .authorize(request, "172.19.0.2".parse().unwrap(), NOW)
                .is_err()
        );
    }

    #[test]
    fn connect_parser_rejects_auth_and_destination_bypass() {
        for invalid in [
            "GET api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n",
            "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: Basic forbidden\r\n\r\n",
            "CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n",
            "CONNECT api.example.com:80 HTTP/1.1\r\nHost: api.example.com:80\r\n\r\n",
            "CONNECT api.example.com:443 HTTP/1.1\r\nHost: other.example.com:443\r\n\r\n",
        ] {
            assert!(parse_connect_request(invalid.as_bytes(), Vec::new()).is_err());
        }
    }

    #[test]
    fn authorization_scope_cannot_be_replayed_by_other_runtime_or_source() {
        let policies: PolicySet = parse_policy(&policy_json("")).unwrap();
        let request = parse_connect_request(&connect_request(), Vec::new()).unwrap();
        assert!(
            policies
                .authorize(request, "172.19.0.3".parse().unwrap(), NOW)
                .is_err()
        );

        let suffix_target =
            "CONNECT api.example.com.evil:443 HTTP/1.1\r\nHost: api.example.com.evil:443\r\n\r\n";
        let request = parse_connect_request(suffix_target.as_bytes(), Vec::new()).unwrap();
        assert!(
            policies
                .authorize(request, "172.19.0.2".parse().unwrap(), NOW)
                .is_err()
        );

        let request = parse_connect_request(&connect_request(), Vec::new()).unwrap();
        assert!(
            policies
                .authorize(request, "172.19.0.2".parse().unwrap(), NOW + 60_000)
                .is_err()
        );
    }

    #[test]
    fn per_runtime_connection_and_byte_limits_are_enforced() {
        let limits = RuntimeConnectionLimits::default();
        let first = limits.acquire("runtime-a", 1).unwrap();
        let rejection = limits.acquire("runtime-a", 1).err().unwrap();
        assert_eq!(rejection.response, super::RESPONSE_TOO_MANY_REQUESTS);
        drop(first);
        assert!(limits.acquire("runtime-a", 1).is_ok());

        let remaining = std::sync::atomic::AtomicU64::new(10);
        assert!(consume_byte_budget(&remaining, 6));
        assert!(!consume_byte_budget(&remaining, 5));
        assert_eq!(remaining.load(std::sync::atomic::Ordering::Acquire), 4);
        assert!(consume_byte_budget(&remaining, 4));
    }

    #[tokio::test]
    async fn tunnel_copy_stops_before_forwarding_bytes_beyond_budget() {
        use std::sync::{Arc, atomic::AtomicU64};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut source, source_reader) = tokio::io::duplex(64);
        let (destination_writer, mut destination) = tokio::io::duplex(64);
        let copier = tokio::spawn(copy_direction(
            source_reader,
            destination_writer,
            Arc::new(AtomicU64::new(5)),
        ));
        source.write_all(b"123456").await.unwrap();
        source.shutdown().await.unwrap();
        assert!(matches!(copier.await.unwrap(), Err(TunnelError::ByteLimit)));
        let mut received = Vec::new();
        destination.read_to_end(&mut received).await.unwrap();
        assert!(received.is_empty());
    }

    #[test]
    fn destination_ip_filter_rejects_metadata_private_and_reserved_networks() {
        for denied in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "::",
            "::1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "::ffff:169.254.169.254",
            "::169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "2001::1",
            "2002:a9fe:a9fe::1",
            "fec0::1",
        ] {
            assert!(denied_destination_ip(denied.parse::<IpAddr>().unwrap()));
        }
        for allowed in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(!denied_destination_ip(allowed.parse::<IpAddr>().unwrap()));
        }
    }

    #[test]
    fn hostname_canonicalization_is_exact_not_suffix_wildcard() {
        assert_eq!(
            canonical_hostname("API.Example.COM."),
            Some("api.example.com".to_string())
        );
        for invalid in [
            "",
            "localhost",
            "api.localhost",
            "internal",
            "-api.example",
            "api..example",
        ] {
            assert!(canonical_hostname(invalid).is_none());
        }
    }
}
