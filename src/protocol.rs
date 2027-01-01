//! SSH server, WebSocket client and the connection manager that coordinates
//! them.
//!
//! The SSH listener is used by hubs that dial the agent; the WebSocket client
//! is used when the agent dials the hub. The connection manager prefers the
//! WebSocket connection and falls back to SSH whenever it is unavailable.

use crate::agent::Agent;
use crate::config::{get_env, get_hub_headers, get_token, tcp_bind_addr};
use crate::health;
use crate::wire::{
    self, AgentResponse, FingerprintRequest, FingerprintResponse, HubRequest, ResponsePayload,
    ACTION_CHECK_FINGERPRINT, ACTION_GET_PROXMOX_GUEST_DETAILS, CONNECTION_TYPE_SSH,
    CONNECTION_TYPE_WEBSOCKET,
};
use crate::{MIN_VERSION_AGENT_RESPONSE, MIN_VERSION_CBOR, VERSION};
use ciborium::Value;
use futures_util::{SinkExt, StreamExt};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{Auth, Msg, Session};
use russh::{Channel, ChannelMsg, Preferred};
use std::borrow::Cow;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_tungstenite::tungstenite::http::HeaderName;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;

/// How long the hub may stay silent on a WebSocket connection before the
/// agent considers it dead.
pub const WS_DEADLINE: Duration = Duration::from_secs(120);
/// Interval between WebSocket connection attempts.
pub const WS_TICKER_INTERVAL: Duration = Duration::from_secs(10);
/// Minimum spacing between two WebSocket dials.
pub const WS_MIN_CONNECT_SPACING: Duration = Duration::from_secs(5);
/// Idle SSH connections are closed after this long.
pub const SSH_IDLE_TIMEOUT: Duration = Duration::from_secs(70);

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

/// Parse `major.minor.patch` from a semantic version string, ignoring any
/// pre-release or build suffix. Returns `None` when the prefix is malformed.
pub fn parse_semver(s: &str) -> Option<(u64, u64, u64)> {
    let core = s.trim().split(['-', '+']).next()?.trim();
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    Some((major, minor, patch))
}

/// Extract the hub version from an SSH client identification string such as
/// `SSH-2.0-beszel_0.21.2` (or `beszel_0.21.2`).
pub fn extract_hub_version(version_string: &str) -> Option<(u64, u64, u64)> {
    let (_, after) = version_string.split_once('_')?;
    parse_semver(after)
}

// ---------------------------------------------------------------------------
// Public keys
// ---------------------------------------------------------------------------

/// Parse one or more OpenSSH public keys, one per line. Blank lines and
/// `#` comments are skipped.
pub fn parse_keys(input: &str) -> Result<Vec<PublicKey>, String> {
    let mut keys = Vec::new();
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let key = PublicKey::from_openssh(line)
            .map_err(|e| format!("failed to parse key: {line}, error: {e}"))?;
        keys.push(key);
    }
    Ok(keys)
}

/// Verify a hub signature over `token` against any of the agent's public keys.
///
/// The hub signs with an SSH key and sends only the signature blob, so the
/// algorithm is taken from the public key, mirroring the Go agent's
/// `ssh.Signature{Format: pubKey.Type(), Blob: signature}`.
pub fn verify_signature(keys: &[PublicKey], token: &str, signature: &[u8]) -> bool {
    use russh::keys::signature::Verifier;
    use russh::keys::ssh_key::Signature;

    for key in keys {
        let Ok(sig) = Signature::new(key.algorithm(), signature.to_vec()) else {
            continue;
        };
        if Verifier::verify(key, token.as_bytes(), &sig).is_ok() {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// User agent / URL helpers
// ---------------------------------------------------------------------------

/// User-Agent header value. Alternates between a Windows and a macOS Chrome
/// identification, like the Go agent, to avoid anti-bot blocking.
pub fn user_agent() -> String {
    const BASE: &str =
        "Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";
    let platform = if unix_nanos() % 2 == 0 {
        "Windows NT 11.0; Win64; x64"
    } else {
        "Macintosh; Intel Mac OS X 14_0_0"
    };
    BASE.replace("%s", platform)
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn unix_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn invalid_hub_url(raw: &str) -> String {
    format!(
        "invalid HUB_URL {raw:?}: must include scheme and host (e.g. http://hub.example.com:8090)"
    )
}

/// Convert a hub HTTP(S) URL into the agent-connect WebSocket URL.
pub fn websocket_url(hub_url: &str) -> Result<url::Url, String> {
    let mut url = url::Url::parse(hub_url).map_err(|_| invalid_hub_url(hub_url))?;
    if url.host_str().map(str::is_empty).unwrap_or(true) {
        return Err(invalid_hub_url(hub_url));
    }
    let scheme = if url.scheme() == "https" || url.scheme() == "wss" {
        "wss"
    } else {
        "ws"
    };
    url.set_scheme(scheme)
        .map_err(|_| invalid_hub_url(hub_url))?;

    let base = url.path().trim_end_matches('/');
    let path = if base.is_empty() {
        "/api/beszel/agent-connect".to_string()
    } else {
        format!("{base}/api/beszel/agent-connect")
    };
    url.set_path(&path);
    Ok(url)
}

/// Split the port out of a listen address. Returns an empty string when the
/// address has no port, matching the Go agent's ignored `net.SplitHostPort`
/// error.
pub fn split_host_port(addr: &str) -> String {
    if let Some((_, port)) = addr.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return port.to_string();
        }
    }
    String::new()
}

// ---------------------------------------------------------------------------
// SSH server
// ---------------------------------------------------------------------------

/// Options for the SSH listener.
#[derive(Clone, Debug, Default)]
pub struct ServerOptions {
    /// Address to listen on, e.g. `:45876` or `/run/beszel.sock`.
    pub addr: String,
    /// `tcp` or `unix`.
    pub network: String,
    /// Public keys accepted from hubs.
    pub keys: Vec<PublicKey>,
}

#[derive(Clone)]
struct SshState {
    agent: Arc<Agent>,
    keys: Vec<PublicKey>,
    connections: Arc<AtomicUsize>,
    connection_notify: watch::Sender<usize>,
}

/// Handle to a running SSH listener. Dropping it stops the server.
pub struct SshServerHandle {
    addr: String,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl SshServerHandle {
    /// Actual bound address (useful when listening on port `0`).
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// Stop accepting connections and disconnect active sessions.
    pub async fn stop(mut self) {
        let _ = self.shutdown.send(true);
        // The accept loop aborts connection tasks when it exits.
        let _ = (&mut self.task).await;
    }
}

impl Drop for SshServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.task.abort();
    }
}

type BoxedStream = Box<dyn AsyncReadWrite>;
trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

/// Start the SSH listener used by hubs that dial the agent.
pub async fn start_ssh_server(
    agent: Arc<Agent>,
    options: ServerOptions,
) -> Result<SshServerHandle, String> {
    let (connection_notify, _) = watch::channel(0usize);
    start_ssh_server_with_state(
        agent,
        options,
        Arc::new(AtomicUsize::new(0)),
        connection_notify,
    )
    .await
}

/// Start the SSH listener, reporting authenticated connection counts through
/// `connection_notify`.
pub async fn start_ssh_server_with_state(
    agent: Arc<Agent>,
    options: ServerOptions,
    connections: Arc<AtomicUsize>,
    connection_notify: watch::Sender<usize>,
) -> Result<SshServerHandle, String> {
    if get_env("DISABLE_SSH").map(|v| v == "true").unwrap_or(false) {
        return Err("SSH disabled".to_string());
    }

    #[cfg(not(unix))]
    if options.network == "unix" {
        return Err("unix socket listening is not supported on this platform".to_string());
    }

    log::info!(
        "Starting SSH server addr={} network={}",
        options.addr,
        options.network
    );

    enum Listener {
        Tcp(TcpListener),
        #[cfg(unix)]
        Unix(UnixListener, std::path::PathBuf),
    }

    let (listener, bound_addr) = if options.network == "unix" && cfg!(unix) {
        #[cfg(unix)]
        {
        let path = std::path::PathBuf::from(&options.addr);
        if let Err(err) = tokio::fs::remove_file(&path).await {
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(err.to_string());
            }
        }
        let listener = UnixListener::bind(&path).map_err(|e| e.to_string())?;
        (Listener::Unix(listener, path.clone()), options.addr.clone())
        }
        #[cfg(not(unix))]
        unreachable!()
    } else {
        // NETWORK=tcp4/tcp6 binds that family; unknown networks fail
        // startup like Go net.Listen.
        let bind_addr = tcp_bind_addr(&options.network, &options.addr)?;
        let listener = match TcpListener::bind(&bind_addr).await {
            Ok(listener) => listener,
            Err(_) if bind_addr.starts_with("[::]:") => {
                let port = bind_addr.rsplit(':').next().unwrap_or_default();
                TcpListener::bind(format!("0.0.0.0:{port}"))
                    .await
                    .map_err(|e| e.to_string())?
            }
            Err(e) => return Err(e.to_string()),
        };
        let addr = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| options.addr.clone());
        (Listener::Tcp(listener), addr)
    };

    let host_key = generate_host_key()?;
    let config = ssh_server_config(host_key)?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let state = SshState {
        agent,
        keys: options.keys.clone(),
        connections,
        connection_notify,
    };

    let task = tokio::spawn(async move {
        let mut sessions: JoinSet<()> = JoinSet::new();
        loop {
            let accepted = tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = async {
                    match &listener {
                        Listener::Tcp(listener) => listener
                            .accept()
                            .await
                            .map(|(stream, peer)| {
                                let _ = stream.set_nodelay(true);
                                (Box::new(stream) as BoxedStream, Some(peer))
                            }),
                        #[cfg(unix)]
                        Listener::Unix(listener, _) => listener
                            .accept()
                            .await
                            .map(|(stream, _)| (Box::new(stream) as BoxedStream, None)),
                    }
                } => accepted,
            };
            let (stream, peer) = match accepted {
                Ok(v) => v,
                Err(e) => {
                    log::debug!("SSH accept failed: {e}");
                    continue;
                }
            };
            let handler = SshHandler::new(state.clone(), peer);
            let config = config.clone();
            sessions.spawn(async move {
                match russh::server::run_stream(config, stream, handler).await {
                    Ok(session) => {
                        let _ = session.await;
                    }
                    Err(e) => log::debug!("SSH connection failed: {e}"),
                }
            });
        }
        sessions.shutdown().await;
        #[cfg(unix)]
        if let Listener::Unix(_, path) = &listener {
            let _ = tokio::fs::remove_file(path).await;
        }
    });

    Ok(SshServerHandle {
        addr: bound_addr,
        shutdown: shutdown_tx,
        task,
    })
}

fn ssh_server_config(host_key: PrivateKey) -> Result<Arc<russh::server::Config>, String> {
    let config = russh::server::Config {
        server_id: russh::SshId::Standard(Cow::Owned(format!("SSH-2.0-beszel_{VERSION}"))),
        methods: russh::MethodSet::from(&[russh::MethodKind::PublicKey][..]),
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![host_key],
        preferred: Preferred {
            kex: Cow::Owned(vec![
                russh::kex::MLKEM768X25519_SHA256,
                russh::kex::CURVE25519,
            ]),
            cipher: Cow::Owned(vec![russh::cipher::CHACHA20_POLY1305]),
            mac: Cow::Owned(vec![russh::mac::HMAC_SHA256_ETM]),
            ..Default::default()
        },
        inactivity_timeout: Some(SSH_IDLE_TIMEOUT),
        ..Default::default()
    };
    Ok(Arc::new(config))
}

fn generate_host_key() -> Result<PrivateKey, String> {
    random_private_key(russh::keys::ssh_key::Algorithm::Ed25519)
}

/// Generate an SSH private key using the OS random source.
fn random_private_key(algorithm: russh::keys::ssh_key::Algorithm) -> Result<PrivateKey, String> {
    use russh::keys::ssh_key::rand_core::{TryCryptoRng, TryRng, UnwrapErr};

    struct OsRng;

    impl TryRng for OsRng {
        type Error = getrandom::Error;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut buf = [0u8; 4];
            getrandom::fill(&mut buf)?;
            Ok(u32::from_ne_bytes(buf))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut buf = [0u8; 8];
            getrandom::fill(&mut buf)?;
            Ok(u64::from_ne_bytes(buf))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            getrandom::fill(dst)
        }
    }

    impl TryCryptoRng for OsRng {}

    PrivateKey::random(&mut UnwrapErr(OsRng), algorithm).map_err(|e| e.to_string())
}

struct ConnGuard {
    connections: Arc<AtomicUsize>,
    notify: watch::Sender<usize>,
}

impl ConnGuard {
    fn new(connections: Arc<AtomicUsize>, notify: watch::Sender<usize>) -> Self {
        let count = connections.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = notify.send(count);
        Self {
            connections,
            notify,
        }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let count = self.connections.fetch_sub(1, Ordering::SeqCst) - 1;
        let _ = self.notify.send(count);
    }
}

struct SshHandler {
    state: SshState,
    channel: Option<Channel<Msg>>,
    _guard: Option<ConnGuard>,
    peer: Option<SocketAddr>,
}

impl SshHandler {
    fn new(state: SshState, peer: Option<SocketAddr>) -> Self {
        Self {
            state,
            channel: None,
            _guard: None,
            peer,
        }
    }
}

impl russh::server::Handler for SshHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if self
            .state
            .keys
            .iter()
            .any(|k| k.key_data() == key.public_key.key_data())
        {
            log::info!("SSH connected addr={:?}", self.peer);
            if self._guard.is_none() {
                self._guard = Some(ConnGuard::new(
                    self.state.connections.clone(),
                    self.state.connection_notify.clone(),
                ));
            }
            Ok(Auth::Accept)
        } else {
            log::warn!("Invalid SSH key addr={:?}", self.peer);
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if self
            .state
            .keys
            .iter()
            .any(|k| k.key_data() == offer.public_key.key_data())
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        self.channel = Some(channel);
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: russh::ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // The Go agent disables PTY allocation.
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: russh::ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let hub_version = extract_hub_version(&String::from_utf8_lossy(session.remote_sshid()));
        if let Some(channel) = self.channel.take() {
            let agent = self.state.agent.clone();
            tokio::spawn(async move {
                handle_ssh_session(agent, channel, hub_version).await;
            });
        }
        Ok(())
    }
}

/// Handle one SSH session: read one hub request (or fall back to the legacy
/// one-shot payload) and write the response.
async fn handle_ssh_session(
    agent: Arc<Agent>,
    channel: Channel<Msg>,
    hub_version: Option<(u64, u64, u64)>,
) {
    let (mut read_half, write_half) = channel.split();
    let legacy = hub_version
        .map(|v| v < MIN_VERSION_AGENT_RESPONSE)
        .unwrap_or(true);

    if legacy {
        write_legacy_stats(&agent, &write_half, hub_version).await;
        return;
    }

    let mut buf = Vec::new();
    let mut decoded: Option<Value> = None;
    loop {
        match read_half.wait().await {
            Some(ChannelMsg::Data { data }) => {
                buf.extend_from_slice(&data);
                if let Ok(value) = wire::decode_value(&buf) {
                    decoded = Some(value);
                    break;
                }
            }
            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
            _ => {}
        }
    }
    let value = decoded.or_else(|| wire::decode_value(&buf).ok());
    let Some(value) = value else {
        log::debug!("SSH request decode failed; using legacy stats payload");
        write_legacy_stats(&agent, &write_half, hub_version).await;
        return;
    };

    let Some(request) = HubRequest::from_value(&value) else {
        let response = AgentResponse::from_error("invalid request", None);
        write_response(&write_half, &response).await;
        return;
    };

    let response = match request.action {
        ACTION_CHECK_FINGERPRINT => AgentResponse::from_error("unsupported action", None),
        action => match agent
            .handle_request(action, &request.data, CONNECTION_TYPE_SSH)
            .await
        {
            Ok(payload) => AgentResponse::from_payload(payload, None),
            Err(err) => AgentResponse::from_error(err, None),
        },
    };
    write_response(&write_half, &response).await;
}

async fn write_response(write_half: &russh::ChannelWriteHalf<Msg>, response: &AgentResponse) {
    if let Ok(bytes) = response.encode() {
        let _ = write_half.data_bytes(bytes).await;
    }
    let _ = write_half.exit_status(0).await;
    let _ = write_half.eof().await;
    let _ = write_half.close().await;
}

/// Legacy one-shot stats payload used by hubs older than 0.13.
async fn write_legacy_stats(
    agent: &Agent,
    write_half: &russh::ChannelWriteHalf<Msg>,
    hub_version: Option<(u64, u64, u64)>,
) {
    let data = agent.gather_legacy_data().await;
    let use_cbor = hub_version.map(|v| v >= MIN_VERSION_CBOR).unwrap_or(false);
    let bytes = if use_cbor {
        wire::encode_value(&data.to_value()).unwrap_or_default()
    } else {
        let mut bytes = serde_json::to_vec(&data.to_json()).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    };
    let _ = write_half.data_bytes(bytes).await;
    let _ = write_half.exit_status(0).await;
    let _ = write_half.eof().await;
    let _ = write_half.close().await;
}

// ---------------------------------------------------------------------------
// WebSocket client
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum WebSocketConfigError {
    NoHubUrl,
    InvalidUrl(String),
    Token(String),
    Tls(String),
    Headers(String),
}

impl fmt::Display for WebSocketConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHubUrl => write!(f, "HUB_URL environment variable not set"),
            Self::InvalidUrl(msg) => f.write_str(msg),
            Self::Token(msg) => f.write_str(msg),
            Self::Tls(msg) => f.write_str(msg),
            Self::Headers(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for WebSocketConfigError {}

/// Everything needed to dial the hub over WebSocket.
#[derive(Clone)]
pub struct WebSocketConfig {
    pub url: url::Url,
    pub token: String,
    pub headers: Vec<(String, String)>,
    pub tls: Arc<rustls::ClientConfig>,
}

/// Read and validate the WebSocket configuration from the environment.
pub fn build_websocket_config() -> Result<WebSocketConfig, WebSocketConfigError> {
    let Some(raw_url) = get_env("HUB_URL") else {
        return Err(WebSocketConfigError::NoHubUrl);
    };
    let url = websocket_url(&raw_url).map_err(WebSocketConfigError::InvalidUrl)?;
    let token = get_token().map_err(WebSocketConfigError::Token)?;
    let headers = get_hub_headers().map_err(WebSocketConfigError::Headers)?;
    let tls = build_tls_config().map_err(WebSocketConfigError::Tls)?;
    Ok(WebSocketConfig {
        url,
        token,
        headers,
        tls,
    })
}

fn build_tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    for err in native.errors {
        log::warn!("load system CA certificates: {err}");
    }

    if let Some(ca_cert_file) = get_env("CA_CERT_FILE").filter(|v| !v.is_empty()) {
        let pem = std::fs::read(&ca_cert_file)
            .map_err(|e| format!("read CA_CERT_FILE {ca_cert_file:?}: {e}"))?;
        let mut added = 0usize;
        // Go AppendCertsFromPEM skips garbage/bad blocks and succeeds
        // if at least one certificate was added.
        use rustls::pki_types::pem::PemObject;
        for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&pem).flatten() {
            if roots.add(cert).is_ok() {
                added += 1;
            }
        }
        if added == 0 {
            return Err(format!(
                "CA_CERT_FILE {ca_cert_file:?} does not contain any valid PEM certificates"
            ));
        }
    }

    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(crate::tls_provider()))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(config))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionEvent {
    WebSocketConnected,
    WebSocketDisconnected,
}

const AGENT_CONNECT_ROUTE: &str = "api/beszel/agent-connect";

fn explain_redirect(err: String, base: &url::Url, status: u16, location: Option<&str>) -> String {
    if !(300..=399).contains(&status) {
        return err;
    }
    let Some(location) = location.filter(|l| !l.is_empty()) else {
        return err;
    };
    let Ok(resolved) = base.join(location) else {
        return err;
    };
    let mut target = resolved.clone();
    let _ = target.set_username("");
    let _ = target.set_password(None);
    target.set_query(None);
    target.set_fragment(None);
    let target_string = target.to_string();
    if let Some(hub_url) = target_string.strip_suffix(&format!("/{AGENT_CONNECT_ROUTE}")) {
        if base.scheme() == "ws" && (target.scheme() == "https" || target.scheme() == "wss") {
            return format!("{err}: hub redirected to {target_string}; set HUB_URL to {hub_url}");
        }
    }
    format!(
        "{err}: hub redirected to {target_string}; check HUB_URL and that your proxy allows /{AGENT_CONNECT_ROUTE}"
    )
}

fn ws_stale(last_inbound_unix_secs: i64, now_unix_secs: i64) -> bool {
    now_unix_secs.saturating_sub(last_inbound_unix_secs) > WS_DEADLINE.as_secs() as i64
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SocksProxy {
    host: String,
    port: u16,
    username: String,
    password: String,
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_socks_proxy(raw: &str) -> Option<SocksProxy> {
    let url = url::Url::parse(raw).ok()?;
    if url.scheme() != "socks5" && url.scheme() != "socks5h" {
        return None;
    }
    let host = url.host_str()?.to_string();
    if host.is_empty() {
        return None;
    }
    Some(SocksProxy {
        host,
        port: url.port().unwrap_or(1080),
        username: percent_decode(url.username()),
        password: percent_decode(url.password().unwrap_or("")),
    })
}

fn all_proxy() -> Result<Option<SocksProxy>, String> {
    let Some(raw) = ["BESZEL_AGENT_ALL_PROXY", "ALL_PROXY", "all_proxy"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()))
    else {
        return Ok(None);
    };
    // Go x/net/proxy errors on non-socks5 schemes instead of dialing
    // directly.
    parse_socks_proxy(&raw)
        .map(Some)
        .ok_or_else(|| "proxy: unknown scheme or invalid ALL_PROXY".to_string())
}

fn no_proxy_bypass(host: &str, list: &str) -> bool {
    let host_ip: Option<std::net::IpAddr> = host.parse().ok();
    for entry in list.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if let Some((network, prefix)) = entry.split_once('/') {
            if let (Some(ip), Ok(network), Ok(prefix)) = (
                host_ip,
                network.parse::<std::net::IpAddr>(),
                prefix.parse::<u32>(),
            ) {
                let matches = match (ip, network) {
                    (std::net::IpAddr::V4(ip), std::net::IpAddr::V4(network)) => {
                        prefix <= 32
                            && (u32::from(ip) >> (32 - prefix.min(32)))
                                == (u32::from(network) >> (32 - prefix.min(32)))
                    }
                    (std::net::IpAddr::V6(ip), std::net::IpAddr::V6(network)) => {
                        prefix <= 128
                            && (u128::from(ip) >> (128 - prefix.min(128)))
                                == (u128::from(network) >> (128 - prefix.min(128)))
                    }
                    _ => false,
                };
                if matches {
                    return true;
                }
            }
            continue;
        }
        if let Ok(entry_ip) = entry.parse::<std::net::IpAddr>() {
            if host_ip == Some(entry_ip) {
                return true;
            }
            continue;
        }
        if let Some(zone) = entry.strip_prefix("*.") {
            let zone = format!(".{}", zone.trim_end_matches('.'));
            if host.ends_with(&zone) || host == &zone[1..] {
                return true;
            }
            continue;
        }
        if entry.trim_end_matches('.') == host {
            return true;
        }
    }
    false
}

fn proxy_bypassed(host: &str) -> bool {
    let list = ["NO_PROXY", "no_proxy"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()));
    match list {
        Some(list) => no_proxy_bypass(host, &list),
        None => false,
    }
}

async fn socks5_connect(
    proxy: &SocksProxy,
    host: &str,
    port: u16,
) -> Result<tokio::net::TcpStream, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect((proxy.host.as_str(), proxy.port))
        .await
        .map_err(|e| e.to_string())?;
    let has_auth = !proxy.username.is_empty() || !proxy.password.is_empty();
    if has_auth {
        stream
            .write_all(&[5, 2, 0, 2])
            .await
            .map_err(|e| e.to_string())?;
    } else {
        stream
            .write_all(&[5, 1, 0])
            .await
            .map_err(|e| e.to_string())?;
    }
    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .await
        .map_err(|e| e.to_string())?;
    if greeting[0] != 5 {
        return Err("socks connect: unexpected protocol version".to_string());
    }
    match greeting[1] {
        0 => {}
        2 => {
            let user = proxy.username.as_bytes();
            let pass = proxy.password.as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err("socks connect: username or password too long".to_string());
            }
            let mut auth = vec![1, user.len() as u8];
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            stream.write_all(&auth).await.map_err(|e| e.to_string())?;
            let mut reply = [0u8; 2];
            stream
                .read_exact(&mut reply)
                .await
                .map_err(|e| e.to_string())?;
            if reply[1] != 0 {
                return Err("socks connect: username/password authentication failed".to_string());
            }
        }
        0xff => return Err("socks connect: no acceptable authentication methods".to_string()),
        method => return Err(format!("socks connect: unknown auth method {method}")),
    }
    let mut request = vec![5, 1, 0];
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        request.push(1);
        request.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        request.push(4);
        request.extend_from_slice(&ip.octets());
    } else {
        if host.len() > 255 {
            return Err("socks connect: destination host too long".to_string());
        }
        request.push(3);
        request.push(host.len() as u8);
        request.extend_from_slice(host.as_bytes());
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&request)
        .await
        .map_err(|e| e.to_string())?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| e.to_string())?;
    if head[0] != 5 {
        return Err("socks connect: unexpected protocol version".to_string());
    }
    if head[1] != 0 {
        return Err(format!("socks connect: proxy returned error {}", head[1]));
    }
    let bound_len = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| e.to_string())?;
            len[0] as usize
        }
        atyp => return Err(format!("socks connect: unknown address type {atyp}")),
    };
    let mut bound = vec![0u8; bound_len + 2];
    stream
        .read_exact(&mut bound)
        .await
        .map_err(|e| e.to_string())?;
    Ok(stream)
}

async fn dial_hub(url: &url::Url) -> Result<tokio::net::TcpStream, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "hub URL has no host".to_string())?;
    let port = url.port().unwrap_or(match url.scheme() {
        "wss" | "https" => 443,
        _ => 80,
    });
    // NO_PROXY bypass wins before proxy scheme validation, like
    // Go x/net/proxy per-host dialer.
    if !proxy_bypassed(host) {
        if let Some(proxy) = all_proxy()? {
            return socks5_connect(&proxy, host, port).await;
        }
    }
    tokio::net::TcpStream::connect((host, port))
        .await
        .map_err(|e| e.to_string())
}

/// Run a WebSocket session until it closes or the shutdown signal fires.
///
/// A `WebSocketConnected` event is emitted once the hub has proven it holds
/// one of the configured private keys.
pub async fn run_websocket(
    agent: Arc<Agent>,
    config: WebSocketConfig,
    events: mpsc::Sender<ConnectionEvent>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let mut request = config
        .url
        .as_str()
        .into_client_request()
        .map_err(|e| e.to_string())?;

    {
        let headers = request.headers_mut();
        headers.insert(
            "User-Agent",
            HeaderValue::from_str(&user_agent()).map_err(|e| e.to_string())?,
        );
        headers.insert(
            "X-Token",
            HeaderValue::from_str(&config.token).map_err(|e| e.to_string())?,
        );
        headers.insert("X-Beszel", HeaderValue::from_static(VERSION));
        for (name, value) in &config.headers {
            if name.eq_ignore_ascii_case("X-Token") || name.eq_ignore_ascii_case("X-Beszel") {
                log::warn!("Ignoring reserved header in HUB_HEADERS header={name}");
                continue;
            }
            let name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| e.to_string())?;
            let value = HeaderValue::from_str(value).map_err(|e| e.to_string())?;
            headers.append(name, value);
        }
    }

    let connector = if config.url.scheme() == "wss" {
        tokio_tungstenite::Connector::Rustls(config.tls.clone())
    } else {
        tokio_tungstenite::Connector::Plain
    };

    let (mut ws, _response) = tokio::time::timeout(Duration::from_secs(30), async {
        let stream = dial_hub(&config.url).await.map_err(|message| {
            tokio_tungstenite::tungstenite::Error::Io(std::io::Error::other(message))
        })?;
        tokio_tungstenite::client_async_tls_with_config(request, stream, None, Some(connector))
            .await
    })
    .await
    .map_err(|_| "connection timed out".to_string())?
    .map_err(|e| {
        let message = match &e {
            tokio_tungstenite::tungstenite::Error::Http(response) => explain_redirect(
                e.to_string(),
                &config.url,
                response.status().as_u16(),
                response
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok()),
            ),
            _ => e.to_string(),
        };
        // EXIT_ON_DNS_ERROR: exit on DNS resolution failure so a
        // supervisor can restart us with fresh DNS (upstream #1924).
        if crate::config::get_env("EXIT_ON_DNS_ERROR")
            .map(|v| v == "true")
            .unwrap_or(false)
            && (message.contains("failed to lookup")
                || message.contains("Name or service not known")
                || message.contains("Temporary failure in name resolution")
                || message.contains("nodename nor servname"))
        {
            log::error!("DNS resolution failed and EXIT_ON_DNS_ERROR is set: {message}");
            std::process::exit(1);
        }
        message
    })?;

    // Small request/response frames: Nagle only adds latency here.
    match ws.get_mut() {
        tokio_tungstenite::MaybeTlsStream::Plain(stream) => {
            let _ = stream.set_nodelay(true);
        }
        tokio_tungstenite::MaybeTlsStream::Rustls(stream) => {
            let _ = stream.get_ref().0.set_nodelay(true);
        }
        _ => {}
    }

    let mut verified = false;
    let mut last_inbound = unix_now_secs();
    let deadline = tokio::time::sleep(WS_DEADLINE);
    tokio::pin!(deadline);
    let mut liveness = tokio::time::interval(WS_TICKER_INTERVAL);
    liveness.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    liveness.tick().await;
    loop {
        let message = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    let _ = ws.close(None).await;
                    break;
                }
                continue;
            }
            _ = &mut deadline => {
                log::warn!("WebSocket connection timed out");
                break;
            }
            _ = liveness.tick() => {
                if ws_stale(last_inbound, unix_now_secs()) {
                    log::warn!(
                        "No data from hub, closing WebSocket host={}",
                        config.url.host_str().unwrap_or_default()
                    );
                    break;
                }
                continue;
            }
            result = ws.next() => match result {
                Some(message) => message,
                None => break,
            }
        };
        last_inbound = unix_now_secs();
        deadline
            .as_mut()
            .reset(tokio::time::Instant::now() + WS_DEADLINE);

        match message {
            Ok(Message::Binary(data)) => {
                if let Err(err) = handle_ws_message(
                    &agent,
                    &config.token,
                    &mut ws,
                    &data,
                    &mut verified,
                    &events,
                )
                .await
                {
                    log::error!("Error handling message: {err}");
                }
            }
            Ok(Message::Ping(payload)) => {
                if ws.send(Message::Pong(payload)).await.is_err() {
                    break;
                }
            }
            Ok(Message::Close(_)) => break,
            Ok(_) => {}
            Err(err) => {
                log::warn!("Connection closed err={err}");
                break;
            }
        }
    }
    Ok(())
}

async fn handle_ws_message<S>(
    agent: &Arc<Agent>,
    token: &str,
    ws: &mut tokio_tungstenite::WebSocketStream<S>,
    data: &[u8],
    verified: &mut bool,
    events: &mpsc::Sender<ConnectionEvent>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let value = wire::decode_value(data)?;
    let request = HubRequest::from_value(&value).ok_or_else(|| "invalid request".to_string())?;

    match request.action {
        ACTION_CHECK_FINGERPRINT => {
            let challenge = FingerprintRequest::from_value(&request.data);
            if !verify_signature(&agent.keys, token, &challenge.signature) {
                return Err("invalid signature - check KEY value".to_string());
            }
            *verified = true;
            let _ = events.send(ConnectionEvent::WebSocketConnected).await;

            let mut response = FingerprintResponse {
                fingerprint: agent.fingerprint.clone(),
                ..Default::default()
            };
            if challenge.need_sys_info {
                response.name = get_env("SYSTEM_NAME").unwrap_or_default();
                response.hostname = agent.details_hostname().await;
                response.port = split_host_port(&agent.server_addr());
            }
            send_ws_payload(ws, ResponsePayload::Fingerprint(response), request.id).await
        }
        ACTION_GET_PROXMOX_GUEST_DETAILS => {
            dispatch_ws_action(
                agent,
                ws,
                request.action,
                &request.data,
                request.id,
                *verified,
            )
            .await
        }
        action => dispatch_ws_action(agent, ws, action, &request.data, request.id, *verified).await,
    }
}

async fn dispatch_ws_action<S>(
    agent: &Arc<Agent>,
    ws: &mut tokio_tungstenite::WebSocketStream<S>,
    action: u8,
    data: &Value,
    id: Option<u32>,
    verified: bool,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !verified {
        return Err("hub not verified".to_string());
    }
    match agent
        .handle_request(action, data, CONNECTION_TYPE_WEBSOCKET)
        .await
    {
        Ok(payload) => send_ws_payload(ws, payload, id).await,
        Err(err) => {
            if let Some(id) = id {
                let response = AgentResponse::from_error(err.clone(), Some(id));
                if let Ok(bytes) = response.encode() {
                    let _ = ws.send(Message::Binary(bytes.into())).await;
                }
            }
            Err(err)
        }
    }
}

async fn send_ws_payload<S>(
    ws: &mut tokio_tungstenite::WebSocketStream<S>,
    payload: ResponsePayload,
    id: Option<u32>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let bytes = match id {
        Some(id) => AgentResponse::from_payload(payload, Some(id)).encode()?,
        None => match payload {
            ResponsePayload::EncodedSystemData(bytes) => bytes,
            other => wire::encode_value(&direct_payload_value(other))?,
        },
    };
    ws.send(Message::Binary(bytes.into()))
        .await
        .map_err(|e| e.to_string())
}

/// Payload sent directly (no request ID) for legacy hubs.
fn direct_payload_value(payload: ResponsePayload) -> Value {
    match payload {
        ResponsePayload::SystemData(data) => data.to_value(),
        ResponsePayload::EncodedSystemData(bytes) => {
            wire::decode_value(&bytes).unwrap_or(Value::Null)
        }
        ResponsePayload::Fingerprint(fp) => fp.to_value(),
        ResponsePayload::Text(text) => Value::Text(text),
        ResponsePayload::SmartData { data, complete } => {
            let mut pairs = vec![(
                0,
                Value::Map(
                    data.iter()
                        .map(|(k, v)| (Value::Text(k.clone()), v.to_value()))
                        .collect(),
                ),
            )];
            if complete {
                pairs.push((1, Value::Bool(true)));
            }
            Value::Map(
                pairs
                    .into_iter()
                    .map(|(k, v)| (Value::Integer(k.into()), v))
                    .collect(),
            )
        }
        ResponsePayload::ServiceInfo(info) => info,
        ResponsePayload::Generic(value) => value,
    }
}

// ---------------------------------------------------------------------------
// Connection manager
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    WebSocketConnected,
    SshConnected,
}

/// Run the agent's connection manager until SIGINT/SIGTERM.
///
/// WebSocket is preferred; the SSH listener runs whenever the agent is
/// disconnected so the hub can dial back.
pub async fn run_connection_manager(
    agent: Arc<Agent>,
    options: ServerOptions,
) -> Result<(), String> {
    let disable_ssh = get_env("DISABLE_SSH").map(|v| v == "true").unwrap_or(false);

    let ws_config = match build_websocket_config() {
        Ok(config) => Some(config),
        Err(WebSocketConfigError::NoHubUrl) => {
            if disable_ssh {
                log::warn!("Error creating WebSocket client: HUB_URL environment variable not set");
            } else {
                log::debug!(
                    "WebSocket client not configured: HUB_URL environment variable not set"
                );
            }
            None
        }
        Err(
            err @ (WebSocketConfigError::InvalidUrl(_)
            | WebSocketConfigError::Tls(_)
            | WebSocketConfigError::Headers(_)),
        ) => {
            if matches!(
                err,
                WebSocketConfigError::Tls(_) | WebSocketConfigError::Headers(_)
            ) {
                return Err(err.to_string());
            }
            log::warn!("Error creating WebSocket client: {err}");
            None
        }
        Err(err) => {
            log::warn!("Error creating WebSocket client: {err}");
            None
        }
    };

    agent.set_server_addr(options.addr.clone());

    let (event_tx, mut event_rx) = mpsc::channel(16);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Health file: written immediately and refreshed every 90 seconds.
    let mut health_shutdown = shutdown_rx.clone();
    let health_task = tokio::spawn(async move {
        let _ = health::update();
        let mut interval = tokio::time::interval(Duration::from_secs(90));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = health_shutdown.changed() => break,
                _ = interval.tick() => { let _ = health::update(); }
            }
        }
    });

    // SIGINT / SIGTERM.
    let signal_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut term =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(signal) => signal,
                    Err(_) => {
                        let _ = tokio::signal::ctrl_c().await;
                        let _ = signal_tx.send(true);
                        return;
                    }
                };
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        log::info!("Shutting down");
        let _ = signal_tx.send(true);
    });

    let (ssh_notify, mut ssh_notify_rx) = watch::channel(0usize);
    let ssh_count = Arc::new(AtomicUsize::new(0));
    let mut ssh_server: Option<SshServerHandle> = None;
    let mut ssh_retry_at = std::time::Instant::now();
    let mut ws_task: Option<JoinHandle<()>> = None;
    let mut state = ConnectionState::Disconnected;
    let mut next_ws_attempt = std::time::Instant::now();

    let mut ticker = tokio::time::interval(WS_TICKER_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        // Try the WebSocket first when due and no SSH client is connected.
        let ssh_connected = *ssh_notify_rx.borrow() > 0;
        if ws_task.is_none()
            && ws_config.is_some()
            && !ssh_connected
            && std::time::Instant::now() >= next_ws_attempt
        {
            let config = ws_config.clone().expect("checked is_some");
            let agent = agent.clone();
            let events = event_tx.clone();
            let shutdown = shutdown_rx.clone();
            next_ws_attempt = std::time::Instant::now() + WS_TICKER_INTERVAL;
            ws_task = Some(tokio::spawn(async move {
                if let Err(err) = run_websocket(agent, config, events.clone(), shutdown).await {
                    log::warn!("WebSocket connection failed err={err}");
                }
                let _ = events.send(ConnectionEvent::WebSocketDisconnected).await;
            }));
        }

        // Keep the SSH listener available while disconnected.
        if ssh_server.is_none()
            && !disable_ssh
            && state != ConnectionState::WebSocketConnected
            && std::time::Instant::now() >= ssh_retry_at
        {
            match start_ssh_server_with_state(
                agent.clone(),
                options.clone(),
                ssh_count.clone(),
                ssh_notify.clone(),
            )
            .await
            {
                Ok(server) => {
                    log::info!("SSH server listening addr={}", server.addr());
                    ssh_server = Some(server);
                }
                Err(err) => {
                    log::warn!("SSH server failed to start err={err}");
                    ssh_retry_at = std::time::Instant::now() + WS_TICKER_INTERVAL;
                }
            }
        }

        tokio::select! {
            _ = shutdown_rx.changed() => {}
            event = event_rx.recv() => {
                match event {
                    Some(ConnectionEvent::WebSocketConnected) => {
                        log::info!("WebSocket connected host={:?}", ws_config.as_ref().and_then(|c| c.url.host_str()));
                        state = ConnectionState::WebSocketConnected;
                        if let Some(server) = ssh_server.take() {
                            server.stop().await;
                        }
                    }
                    Some(ConnectionEvent::WebSocketDisconnected) => {
                        if state == ConnectionState::WebSocketConnected {
                            log::warn!("Disconnected from hub");
                        }
                        state = ConnectionState::Disconnected;
                        ws_task = None;
                        next_ws_attempt = std::time::Instant::now() + WS_TICKER_INTERVAL;
                    }
                    None => {}
                }
            }
            changed = ssh_notify_rx.changed() => {
                if changed.is_ok() {
                    let count = *ssh_notify_rx.borrow();
                    if count > 0 {
                        log::info!("SSH connection established");
                        state = ConnectionState::SshConnected;
                    } else {
                        state = ConnectionState::Disconnected;
                        next_ws_attempt = std::time::Instant::now();
                    }
                }
            }
            _ = ticker.tick(), if ws_config.is_some() || ssh_server.is_none() => {}
        }
    }

    if let Some(server) = ssh_server.take() {
        server.stop().await;
    }
    if let Some(task) = ws_task.take() {
        task.abort();
    }
    let _ = shutdown_tx.send(true);
    let _ = health_task.await;
    agent.stop();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_version_parsing() {
        assert_eq!(
            extract_hub_version("SSH-2.0-beszel_0.21.2"),
            Some((0, 21, 2))
        );
        assert_eq!(extract_hub_version("beszel_0.12.0\n"), Some((0, 12, 0)));
        assert_eq!(extract_hub_version("SSH-2.0-OpenSSH_9.6"), None);
        assert_eq!(
            extract_hub_version("SSH-2.0-beszel_0.13.0-beta1"),
            Some((0, 13, 0))
        );
    }

    #[test]
    fn socks_proxy_parsing() {
        let proxy = parse_socks_proxy("socks5://user:p%40ss@proxy.example.com").unwrap();
        assert_eq!(proxy.host, "proxy.example.com");
        assert_eq!(proxy.port, 1080);
        assert_eq!(proxy.username, "user");
        assert_eq!(proxy.password, "p@ss");
        assert!(parse_socks_proxy("socks5h://127.0.0.1:9050").is_some());
        assert!(parse_socks_proxy("http://127.0.0.1:8080").is_none());
        assert!(parse_socks_proxy("not a url").is_none());
    }

    #[test]
    fn no_proxy_matching() {
        assert!(no_proxy_bypass("localhost", "localhost,example.com"));
        assert!(no_proxy_bypass("example.com", "*.example.com"));
        assert!(no_proxy_bypass("sub.example.com", "*.example.com"));
        assert!(!no_proxy_bypass("sub.example.com", "example.com"));
        assert!(no_proxy_bypass("127.0.0.1", "127.0.0.0/8"));
        assert!(no_proxy_bypass("10.1.2.3", "10.1.2.3"));
        assert!(!no_proxy_bypass("10.1.2.4", "10.1.2.3"));
        assert!(!no_proxy_bypass("hub.example.com", "localhost"));
    }

    #[test]
    fn version_ordering() {
        assert!((0, 12, 0) < MIN_VERSION_AGENT_RESPONSE);
        assert!((0, 13, 0) >= MIN_VERSION_AGENT_RESPONSE);
        assert!((0, 12, 0) >= MIN_VERSION_CBOR);
    }

    #[test]
    fn key_parsing_skips_comments() {
        let input = "# a key\n\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK2pr+Bfus1hvPof4Wb/plZCzSbqadHH0u+/f4ODtKnE test\n";
        let keys = parse_keys(input).unwrap();
        assert_eq!(keys.len(), 1);
        assert!(parse_keys("not a key").is_err());
    }

    #[test]
    fn websocket_url_rewrites_scheme_and_path() {
        let url = websocket_url("http://hub.example.com:8090/base/").unwrap();
        assert_eq!(url.scheme(), "ws");
        assert_eq!(
            url.as_str(),
            "ws://hub.example.com:8090/base/api/beszel/agent-connect"
        );
        let url = websocket_url("https://hub.example.com").unwrap();
        assert_eq!(url.scheme(), "wss");
        assert_eq!(url.path(), "/api/beszel/agent-connect");
        assert!(websocket_url("not a url").is_err());
    }

    #[test]
    fn websocket_url_keeps_wss_scheme() {
        let url = websocket_url("wss://hub.example.com").unwrap();
        assert_eq!(url.scheme(), "wss");
        assert_eq!(url.path(), "/api/beszel/agent-connect");
        let url = websocket_url("ws://hub.example.com").unwrap();
        assert_eq!(url.scheme(), "ws");
    }

    #[test]
    fn redirect_explanation() {
        let base = websocket_url("http://hub.example.com").unwrap();
        let msg = explain_redirect(
            "HTTP error: 301".into(),
            &base,
            301,
            Some("https://hub.example.com/api/beszel/agent-connect?token=secret"),
        );
        assert_eq!(
            msg,
            "HTTP error: 301: hub redirected to https://hub.example.com/api/beszel/agent-connect; set HUB_URL to https://hub.example.com"
        );
        let msg = explain_redirect(
            "HTTP error: 302".into(),
            &base,
            302,
            Some("https://hub.example.com/login"),
        );
        assert!(msg.contains("check HUB_URL"));
        assert!(!msg.contains("set HUB_URL to"));
        assert_eq!(
            explain_redirect("other".into(), &base, 401, Some("https://x.example.com")),
            "other"
        );
    }

    #[test]
    fn ws_stale_detection() {
        assert!(!ws_stale(1_000, 1_120));
        assert!(ws_stale(1_000, 1_121));
    }

    #[test]
    fn user_agent_contains_platform() {
        let ua = user_agent();
        assert!(ua.starts_with("Mozilla/5.0 ("));
        assert!(ua.contains("Chrome/124.0.0.0"));
    }

    #[test]
    fn port_parsing() {
        assert_eq!(split_host_port(":45876"), "45876");
        assert_eq!(split_host_port("127.0.0.1:1234"), "1234");
        assert_eq!(split_host_port("/tmp/beszel.sock"), "");
    }

    #[test]
    fn signature_verification_roundtrip() {
        use russh::keys::signature::Signer;
        use russh::keys::ssh_key::Algorithm;

        let private = random_private_key(Algorithm::Ed25519).unwrap();
        let token = "test-token";
        let signature = private.try_sign(token.as_bytes()).unwrap();
        let keys = vec![private.public_key().clone()];
        assert!(verify_signature(&keys, token, signature.as_bytes()));
        assert!(!verify_signature(
            &keys,
            "other-token",
            signature.as_bytes()
        ));
    }

    #[derive(Clone)]
    struct TestClient;

    impl russh::client::Handler for TestClient {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    async fn test_agent(keys: Vec<PublicKey>) -> (Arc<Agent>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let agent = Agent::new(Some(dir.path().to_string_lossy().to_string()), keys).await;
        (Arc::new(agent), dir)
    }

    fn test_client_config(client_id: &'static str) -> Arc<russh::client::Config> {
        Arc::new(russh::client::Config {
            client_id: russh::SshId::Standard(Cow::Borrowed(client_id)),
            ..Default::default()
        })
    }

    async fn read_channel_data(channel: &mut Channel<russh::client::Msg>) -> Vec<u8> {
        let mut buf = Vec::new();
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Data { data } => buf.extend_from_slice(&data),
                ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }
        buf
    }

    #[tokio::test]
    async fn ssh_session_request_roundtrip() {
        use russh::keys::key::PrivateKeyWithHashAlg;
        use russh::keys::ssh_key::Algorithm;

        let hub_key = random_private_key(Algorithm::Ed25519).unwrap();
        let keys = vec![hub_key.public_key().clone()];
        let (agent, _dir) = test_agent(keys.clone()).await;
        let options = ServerOptions {
            addr: "127.0.0.1:0".into(),
            network: "tcp".into(),
            keys,
        };
        let server = start_ssh_server(agent, options).await.unwrap();

        let mut handle = russh::client::connect(
            test_client_config("SSH-2.0-beszel_0.21.2"),
            server.addr().to_string(),
            TestClient,
        )
        .await
        .unwrap();
        let auth = handle
            .authenticate_publickey("hub", PrivateKeyWithHashAlg::new(Arc::new(hub_key), None))
            .await
            .unwrap();
        assert!(auth.success());

        // GetData: SSH responses always use the legacy AgentResponse fields and
        // ignore the request ID.
        let mut channel = handle.channel_open_session().await.unwrap();
        channel.request_shell(false).await.unwrap();
        let request = HubRequest {
            action: crate::wire::ACTION_GET_DATA,
            data: Value::Map(vec![(
                Value::Integer(0.into()),
                Value::Integer(crate::wire::CACHE_TIME_DEFAULT.into()),
            )]),
            id: Some(42),
        };
        channel
            .data_bytes(wire::encode_value(&request.encode()).unwrap())
            .await
            .unwrap();
        channel.eof().await.unwrap();
        let data = read_channel_data(&mut channel).await;
        let value = wire::decode_value(&data).unwrap();
        assert!(
            wire::map_get(&value, 1).is_some(),
            "legacy SystemData field"
        );
        assert!(wire::map_get(&value, 0).is_none(), "request ID is ignored");

        // CheckFingerprint is not supported over SSH.
        let mut channel = handle.channel_open_session().await.unwrap();
        channel.request_shell(false).await.unwrap();
        let request = HubRequest {
            action: ACTION_CHECK_FINGERPRINT,
            data: Value::Map(Vec::new()),
            id: None,
        };
        channel
            .data_bytes(wire::encode_value(&request.encode()).unwrap())
            .await
            .unwrap();
        channel.eof().await.unwrap();
        let data = read_channel_data(&mut channel).await;
        let value = wire::decode_value(&data).unwrap();
        assert_eq!(
            wire::get_text(&value, 3).as_deref(),
            Some("unsupported action")
        );

        let _ = handle
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await;
        server.stop().await;
    }

    #[tokio::test]
    async fn websocket_fingerprint_roundtrip() {
        use russh::keys::signature::Signer;
        use russh::keys::ssh_key::Algorithm;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub_key = random_private_key(Algorithm::Ed25519).unwrap();
        let token = "test-token".to_string();
        let keys = vec![hub_key.public_key().clone()];
        let (agent, _dir) = test_agent(keys).await;
        let fingerprint = agent.fingerprint.clone();

        let server_token = token.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let signature = hub_key.try_sign(server_token.as_bytes()).unwrap();
            let request = HubRequest {
                action: ACTION_CHECK_FINGERPRINT,
                data: Value::Map(vec![(
                    Value::Integer(0.into()),
                    Value::Bytes(signature.as_bytes().to_vec()),
                )]),
                id: None,
            };
            ws.send(Message::Binary(
                wire::encode_value(&request.encode()).unwrap().into(),
            ))
            .await
            .unwrap();
            let message = ws.next().await.unwrap().unwrap();
            let Message::Binary(data) = message else {
                panic!("expected binary response");
            };
            let value = wire::decode_value(&data).unwrap();
            assert_eq!(
                wire::map_get(&value, 0),
                Some(&Value::Text(fingerprint.clone()))
            );
            ws.close(None).await.unwrap();
        });

        let config = WebSocketConfig {
            url: url::Url::parse(&format!("ws://{addr}/api/beszel/agent-connect")).unwrap(),
            token,
            headers: Vec::new(),
            tls: build_tls_config().unwrap(),
        };
        let (event_tx, mut event_rx) = mpsc::channel(4);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let client =
            tokio::spawn(async move { run_websocket(agent, config, event_tx, shutdown_rx).await });

        let event = tokio::time::timeout(Duration::from_secs(15), event_rx.recv())
            .await
            .unwrap();
        assert_eq!(event, Some(ConnectionEvent::WebSocketConnected));
        let result = tokio::time::timeout(Duration::from_secs(15), client)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_ok());
        server.await.unwrap();
    }
}
