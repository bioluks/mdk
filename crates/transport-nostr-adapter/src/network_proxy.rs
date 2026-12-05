//! The relay WebSocket transport every MDK `nostr-sdk` client dials through.
//!
//! Routing comes from [`crate::network_policy`], evaluated on each dial, so a
//! policy change applies to the next connection without rebuilding any
//! client. [`nostr_builder`] is the one sanctioned SDK client constructor.

use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_wsocket::Message;
use cgka_traits::app_components::{
    is_loopback_host, is_loopback_ip, reject_non_public_ip, reject_non_public_socket_addr,
};
use futures::{Sink, SinkExt, StreamExt};
use nostr_sdk::prelude::{Client, ClientBuilder, Error, Url};
use nostr_sdk::transport::websocket::{WebSocketSink, WebSocketStream, WebSocketTransport};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_socks::tcp::Socks5Stream;
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest};

use crate::network_policy::{self as policy, Route, RouteState};
pub use crate::network_policy::{
    CONFIG_ERROR, Credentials, IsolationScope, NetworkPolicy, ProxyConfig, ProxyMode,
};

// Match nostr-sdk's private default transport header. The socket regression
// compares both transports so an SDK upgrade cannot silently diverge.
const SDK_USER_AGENT: &str = "nostr-sdk/0.45.6";

/// The proxy the current policy routes through, if any, or the policy error.
/// Kept for callers that only need to know whether traffic is proxied.
pub fn socks5_proxy() -> Result<Option<Arc<ProxyConfig>>, &'static str> {
    policy::current_policy().map(|policy| policy.active_proxy().cloned().map(Arc::new))
}

/// Build an SDK client whose relay connections follow the process network
/// policy, all in one isolation scope.
// The one sanctioned SDK client constructor; see this crate's `clippy.toml`.
#[allow(clippy::disallowed_methods)]
pub fn nostr_builder(scope: IsolationScope) -> ClientBuilder {
    nostr_builder_with(scope, None)
}

/// [`nostr_builder`] that routes under `fixed` instead of the live process
/// policy: tests, and a connection check of a policy not yet applied.
#[allow(clippy::disallowed_methods)]
pub fn nostr_builder_with(
    scope: IsolationScope,
    fixed: Option<Arc<NetworkPolicy>>,
) -> ClientBuilder {
    // The SDK's own limit is the largest budget any route can get: a live
    // client must still have it after a switch to a proxy. The transport
    // enforces each dial's actual budget for the route it takes.
    let connect = match &fixed {
        Some(fixed) => policy::scaled_wait_for(fixed, RELAY_CONNECT_BUDGET),
        None => RELAY_CONNECT_BUDGET.saturating_mul(policy::PROXY_WAIT_FACTOR),
    };
    // The SDK's own proxy option is never set: it would bypass the policy
    // checks below and resolve nothing differently.
    Client::builder()
        .connect_timeout(connect)
        .websocket_transport(NativeRelayTransport { scope, fixed })
}

/// A direct-route SDK builder that ignores the process policy, for test
/// fixtures that dial loopback relays whatever policy another test set.
#[cfg(any(test, feature = "test-support"))]
pub fn direct_nostr_builder_for_test() -> ClientBuilder {
    nostr_builder_with(
        IsolationScope::shared(),
        Some(Arc::new(NetworkPolicy::direct())),
    )
}

struct NativeRelayTransport {
    scope: IsolationScope,
    /// Route under this policy instead of the live process policy.
    fixed: Option<Arc<NetworkPolicy>>,
}

impl std::fmt::Debug for NativeRelayTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Neither the scope (it can name an account) nor credentials.
        f.debug_struct("NativeRelayTransport")
            .field("fixed_policy", &self.fixed.is_some())
            .finish_non_exhaustive()
    }
}

fn refused(reason: &'static str) -> Error {
    Error::transport(io::Error::new(io::ErrorKind::PermissionDenied, reason))
}

struct RelayTcp {
    tcp: TcpStream,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    quickack: bool,
    /// The route this socket was opened under. Every write to the socket is
    /// checked against it under a route hold, so no byte (an application
    /// frame, or a Pong/Close tungstenite flushes while reading) leaves on a
    /// route after the call that retired it has returned.
    fence: RouteFence,
}

impl RelayTcp {
    /// Run one write step while the route holds, under a hold.
    fn fenced<T>(
        &mut self,
        write: impl FnOnce(Pin<&mut TcpStream>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let _hold = self.fence.hold();
        if !self.fence.holds() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "network policy changed",
            )));
        }
        write(Pin::new(&mut self.tcp))
    }
}

impl AsyncRead for RelayTcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let before = buf.filled().len();
        let result = Pin::new(&mut this.tcp).poll_read(cx, buf);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if this.quickack && matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            // QUICKACK is transient. Rearm before TLS or WebSocket buffering hides the read.
            if let Err(error) = socket2::SockRef::from(&this.tcp).set_tcp_quickack(true) {
                this.quickack = false;
                tracing::debug!(
                    target: "transport_nostr_adapter::network_proxy",
                    method = "poll_read",
                    error_kind = ?error.kind(),
                    "disabling TCP_QUICKACK on relay socket"
                );
            }
        }
        result
    }
}

impl AsyncWrite for RelayTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.fenced(|tcp| tcp.poll_write(cx, buf))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.fenced(|tcp| tcp.poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.fenced(|tcp| tcp.poll_flush(cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A FIN carries no payload (`TcpStream` buffers nothing; tungstenite
        // writes a Close frame through `poll_write`), but nothing at all is
        // sent on a retired route.
        self.fenced(|tcp| tcp.poll_shutdown(cx))
    }
}

/// The host and port a relay URL names, IPv6 brackets removed.
fn relay_target(url: &Url) -> Result<(&str, u16), Error> {
    let host = url.host_str().ok_or_else(|| {
        Error::transport(io::Error::new(
            io::ErrorKind::InvalidInput,
            "relay host missing",
        ))
    })?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let port = url.port_or_known_default().ok_or_else(|| {
        Error::transport(io::Error::new(
            io::ErrorKind::InvalidInput,
            "relay port missing",
        ))
    })?;
    Ok((host, port))
}

/// Start a TCP connection to `addr` only while `fence` holds. The fence is
/// checked and the connect's first poll (which sends the SYN) runs under one
/// route hold, so the attempt starts wholly before or wholly after any
/// policy change or Preferred recovery, never on a route the call that
/// retired it has already left. Later polls only wait for the handshake.
/// A fixed-policy (test) fence takes no hold.
async fn fenced_tcp_connect(addr: SocketAddr, fence: RouteFence) -> io::Result<TcpStream> {
    let mut connect = std::pin::pin!(TcpStream::connect(addr));
    let mut first = true;
    std::future::poll_fn(move |cx| {
        if !first {
            return connect.as_mut().poll(cx);
        }
        first = false;
        let _hold = fence.hold();
        if !fence.holds() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "network policy changed",
            )));
        }
        connect.as_mut().poll(cx)
    })
    .await
}

/// How long the TCP connection to the proxy may take. A local or LAN proxy
/// answers in milliseconds; this stays well inside the relay connect budget.
const PROXY_TCP_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Open a SOCKS5 tunnel to `target`. The proxy resolves domain targets, so no
/// DNS query leaves this device. IP literals must be public (or the opted-in
/// loopback): a proxy on the LAN must not become a way into the LAN.
///
/// Only a failure to open the TCP connection to the proxy keeps its
/// connection kind (so [`policy::is_proxy_unreachable`] can allow a
/// Preferred fallback). Once the proxy has accepted the connection, every
/// failure, a reset during negotiation included, is reported as
/// [`io::ErrorKind::Other`]: the proxy is there, so going direct would only
/// show the destination our address.
pub async fn socks5_connect(
    proxy: SocketAddr,
    credentials: Option<&Credentials>,
    target: (&str, u16),
    allow_loopback: bool,
) -> io::Result<TcpStream> {
    socks5_connect_fenced(proxy, credentials, target, allow_loopback, None).await
}

/// [`socks5_connect`] for a live relay dial: the TCP connect to the proxy
/// and every SOCKS negotiation write are made under `fence`, so none is
/// sent to a proxy the policy has already retired.
async fn socks5_connect_fenced(
    proxy: SocketAddr,
    credentials: Option<&Credentials>,
    target: (&str, u16),
    allow_loopback: bool,
    fence: Option<RouteFence>,
) -> io::Result<TcpStream> {
    if let Ok(ip) = target.0.parse::<IpAddr>() {
        reject_non_public_ip(ip, allow_loopback)
            .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
    }
    let tcp = match fence {
        Some(fence) => {
            bounded_proxy_connect(fenced_tcp_connect(proxy, fence), PROXY_TCP_CONNECT_TIMEOUT)
                .await?
        }
        None => bounded_proxy_connect(TcpStream::connect(proxy), PROXY_TCP_CONNECT_TIMEOUT).await?,
    };
    let socket = FencedSocket { tcp, fence };
    let stream = match credentials {
        Some(credentials) => {
            Socks5Stream::connect_with_password_and_socket(
                socket,
                target,
                &credentials.username,
                &credentials.password,
            )
            .await
        }
        None => Socks5Stream::connect_with_socket(socket, target).await,
    };
    stream
        .map(|stream| stream.into_inner().tcp)
        .map_err(socks_io_error)
}

/// The proxy socket during SOCKS negotiation: each write checks the live
/// route fence under a hold, like [`RelayTcp`]'s writes.
struct FencedSocket {
    tcp: TcpStream,
    fence: Option<RouteFence>,
}

impl AsyncRead for FencedSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for FencedSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let fence = self.fence;
        let _hold = fence.and_then(|fence| fence.hold());
        if fence.is_some_and(|fence| !fence.holds()) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "network policy changed",
            )));
        }
        Pin::new(&mut self.tcp).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

/// The TCP phase of a proxy dial, bounded inside the caller's connect
/// budget. A firewall that drops the SYN must surface here as "the proxy is
/// not there" (`TimedOut`, so Preferred can fall back and mark it down),
/// not vanish when an outer timeout drops the future. The SOCKS negotiation
/// after it is not bounded here and fails closed.
async fn bounded_proxy_connect(
    connect: impl Future<Output = io::Result<TcpStream>>,
    limit: std::time::Duration,
) -> io::Result<TcpStream> {
    tokio::time::timeout(limit, connect)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 proxy connection failed"))?
        .map_err(|error| io::Error::new(error.kind(), "SOCKS5 proxy connection failed"))
}

/// Map a SOCKS5 negotiation failure to an I/O error. The proxy answered, so
/// no kind here may read as "the proxy is not there". Values (addresses,
/// credentials) never enter the message.
fn socks_io_error(error: tokio_socks::Error) -> io::Error {
    use tokio_socks::Error as Socks;
    let replied = !matches!(
        error,
        Socks::Io(_) | Socks::ProxyServerUnreachable | Socks::InvalidResponseVersion
    );
    let error = socks_io_error_kind(error);
    if replied {
        io::Error::new(error.kind(), SocksReply(error.to_string()))
    } else {
        error
    }
}

/// Marks an error the proxy itself answered with (a SOCKS reply), as opposed
/// to one where it could not be talked to.
#[derive(Debug)]
struct SocksReply(String);

impl std::fmt::Display for SocksReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SocksReply {}

/// Whether `error` carries a well-formed SOCKS reply, which proves the proxy
/// is answering.
fn is_socks_reply(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.downcast_ref::<SocksReply>().is_some())
}

fn socks_io_error_kind(error: tokio_socks::Error) -> io::Error {
    use tokio_socks::Error as Socks;
    match error {
        Socks::Io(_) | Socks::ProxyServerUnreachable => {
            io::Error::other("SOCKS5 proxy negotiation failed")
        }
        Socks::NoAcceptableAuthMethods
        | Socks::UnknownAuthMethod
        | Socks::PasswordAuthFailure(_)
        | Socks::AuthorizationRequired
        | Socks::InvalidAuthValues(_) => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 authentication failed",
        ),
        Socks::ConnectionNotAllowedByRuleset => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 proxy refused the destination",
        ),
        Socks::HostUnreachable | Socks::NetworkUnreachable | Socks::TtlExpired => {
            io::Error::other("SOCKS5 proxy could not reach the destination")
        }
        Socks::ConnectionRefused => io::Error::other("destination refused the proxied connection"),
        _ => io::Error::new(io::ErrorKind::InvalidData, "SOCKS5 proxy protocol error"),
    }
}

/// A direct relay connection's setup budget; proxied ones get
/// [`policy::PROXY_WAIT_FACTOR`] times it, chosen per dial.
const RELAY_CONNECT_BUDGET: std::time::Duration = std::time::Duration::from_secs(15);

/// One relay socket's claim to its route: the policy generation it was
/// opened under and, for a Preferred fallback, the recovery epoch. Once
/// either moves the socket may neither send nor receive.
#[derive(Clone, Copy)]
struct RouteFence {
    generation: u64,
    /// `Some` for a direct socket opened under Preferred's cooldown.
    recovery: Option<u64>,
    /// A fixed-policy socket (tests) owes nothing to the process policy.
    fixed: bool,
}

impl RouteFence {
    /// A [`policy::RouteHold`] for a live socket; none for a fixed one.
    fn hold(&self) -> Option<policy::RouteHold> {
        (!self.fixed).then(policy::hold_route)
    }

    fn holds(&self) -> bool {
        self.fixed
            || (policy::generation() == self.generation
                && self
                    .recovery
                    .is_none_or(|epoch| policy::recovery_epoch() == epoch))
    }
}

fn route_left() -> Error {
    Error::transport(io::Error::new(
        io::ErrorKind::Interrupted,
        "network policy changed while connecting",
    ))
}

/// Preferred's direct fallback after the proxy did not answer. It belongs to
/// `epoch_before`, the recovery epoch read before the proxy attempt: a
/// recovery any time after that (another dial reaching the proxy while this
/// one failed) means the proxy is back, so no direct connection starts; a
/// policy installed during the attempt (Required) refuses it too.
async fn dial_fallback(
    url: &Url,
    target: (&str, u16),
    fence: &mut RouteFence,
    epoch_before: u64,
) -> Result<TcpStream, Error> {
    fence.recovery = Some(epoch_before);
    dial_direct_fenced(url, target, fence).await
}

/// A direct relay dial that starts only while `fence` holds: it is checked
/// right before the DNS lookup and again after it, right before connecting,
/// so neither a policy change nor Preferred recovery during the lookup lets
/// a direct connection start.
async fn dial_direct_fenced(
    url: &Url,
    target: (&str, u16),
    fence: &RouteFence,
) -> Result<TcpStream, Error> {
    if !fence.holds() {
        return Err(route_left());
    }
    let addrs = resolve_direct_relay(url, target)
        .await
        .map_err(Error::transport)?;
    connect_direct_relay(addrs, *fence).await.map_err(|error| {
        if error.kind() == io::ErrorKind::Interrupted {
            route_left()
        } else {
            Error::transport(error)
        }
    })
}

impl NativeRelayTransport {
    /// Whether this transport routes under a Preferred policy.
    fn preferred(&self) -> bool {
        let policy = match &self.fixed {
            Some(fixed) => fixed.clone(),
            None => match policy::current_policy() {
                Ok(policy) => policy,
                Err(_) => return false,
            },
        };
        policy.mode == ProxyMode::Preferred
    }

    /// Dial `url`. A fallback publishes its fence to `fallback` before its
    /// direct connect starts, so the caller can cancel a connect still in
    /// progress when the proxy answers again.
    async fn dial(
        &self,
        url: &Url,
        fallback: &std::sync::OnceLock<RouteFence>,
    ) -> Result<(RelayTcp, RouteFence), Error> {
        let target = relay_target(url)?;
        let allow_loopback = url.host().is_some_and(is_loopback_host);
        // What this attempt learns about the proxy only describes the policy
        // it started under: a mark under a later one is dropped by the
        // policy itself. A pool with a fixed policy never marks it at all.
        let epoch = policy::recovery_epoch();
        let (route, generation) = match &self.fixed {
            Some(fixed) => (policy::route_with(fixed, target.0, &self.scope), 0),
            None => {
                let (live, generation) = policy::snapshot().map_err(refused)?;
                (policy::route_live(&live, target.0, &self.scope), generation)
            }
        };
        let mut fence = RouteFence {
            generation,
            recovery: None,
            fixed: self.fixed.is_some(),
        };
        let live = self.fixed.is_none();
        #[cfg_attr(
            not(any(target_os = "linux", target_os = "android")),
            allow(unused_variables)
        )]
        let (tcp, direct) = match route {
            Route::Refuse(reason) => return Err(refused(reason)),
            Route::Direct | Route::Fallback => {
                if matches!(route, Route::Fallback) {
                    fence.recovery = Some(epoch);
                    let _ = fallback.set(fence);
                    if live {
                        policy::record_route(generation, RouteState::Degraded);
                    }
                }
                (dial_direct_fenced(url, target, &fence).await?, true)
            }
            Route::Proxy {
                addr,
                credentials,
                fallback_direct,
            } => {
                let proxy_fence = live.then_some(fence);
                match socks5_connect_fenced(
                    addr,
                    credentials.as_ref(),
                    target,
                    allow_loopback,
                    proxy_fence,
                )
                .await
                {
                    Ok(tcp) => {
                        if live {
                            policy::mark_proxy_reachable(generation);
                            policy::record_route(generation, RouteState::Proxied);
                        }
                        (tcp, false)
                    }
                    // Only "the proxy is not there" may fall back, and only for
                    // a clearnet destination under Preferred mode.
                    Err(error) if policy::is_proxy_unreachable(&error) => {
                        if fallback_direct {
                            // A failure that lost a race to a recovery is
                            // not counted (no cooldown, no `Degraded`); the
                            // fallback below then refuses, since the epoch
                            // moved.
                            if live && policy::mark_proxy_unreachable(generation, epoch) {
                                policy::record_route(generation, RouteState::Degraded);
                            }
                            fence.recovery = Some(epoch);
                            let _ = fallback.set(fence);
                            (dial_fallback(url, target, &mut fence, epoch).await?, true)
                        } else {
                            // Blocked is Required's state; a Preferred onion
                            // dial that cannot reach the proxy just fails.
                            if live && !self.preferred() {
                                policy::record_route(generation, RouteState::Blocked);
                            }
                            return Err(Error::transport(error));
                        }
                    }
                    Err(error) => {
                        // A well-formed SOCKS reply (a destination or auth
                        // refusal) proves the proxy is answering: end any
                        // Preferred cooldown so fallback sockets retire.
                        if live && is_socks_reply(&error) {
                            policy::mark_proxy_reachable(generation);
                        }
                        return Err(Error::transport(error));
                    }
                }
            }
        };
        // A short Nostr CLOSE must not hold up the next REQ on this socket.
        tcp.set_nodelay(true).map_err(Error::transport)?;
        Ok((
            RelayTcp {
                tcp,
                // A SOCKS hop only controls ACKs to the proxy, not to the relay.
                #[cfg(any(target_os = "linux", target_os = "android"))]
                quickack: direct,
                fence,
            },
            fence,
        ))
    }
}

#[derive(Clone, Copy)]
enum RelayAddrScope {
    Public,
    Loopback,
}

fn check_relay_addr(addr: SocketAddr, scope: RelayAddrScope) -> io::Result<SocketAddr> {
    match scope {
        RelayAddrScope::Loopback if is_loopback_ip(addr.ip()) => Ok(addr),
        RelayAddrScope::Loopback => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "loopback relay resolved outside loopback",
        )),
        RelayAddrScope::Public => reject_non_public_socket_addr(addr, false)
            .map(|()| addr)
            .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error)),
    }
}

async fn resolve_direct_relay(url: &Url, target: (&str, u16)) -> io::Result<Vec<SocketAddr>> {
    // Relay admission has already authorized any configured loopback host.
    let scope = if url.host().is_some_and(is_loopback_host) {
        RelayAddrScope::Loopback
    } else {
        RelayAddrScope::Public
    };
    let mut resolved = tokio::net::lookup_host(target)
        .await?
        .map(|addr| check_relay_addr(addr, scope));
    let first = resolved.next().transpose()?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "relay resolved no addresses",
        )
    })?;
    let mut pinned = vec![first];
    for addr in resolved {
        pinned.push(addr?);
    }
    Ok(pinned)
}

/// Connect to vetted relay addresses, preferring the first and starting the
/// next one each [`HAPPY_EYEBALLS_DELAY`] while earlier attempts are still
/// pending (RFC 8305, as `tokio_happy_eyeballs` did for MDK before). Every
/// attempt is started through [`fenced_tcp_connect`], so none starts after
/// its route is retired. Do not hand the hostname back to the connector; TLS
/// still uses the URL.
async fn connect_direct_relay(addrs: Vec<SocketAddr>, fence: RouteFence) -> io::Result<TcpStream> {
    use futures::stream::{FuturesUnordered, StreamExt};
    let mut pending = addrs.into_iter();
    let mut attempts = FuturesUnordered::new();
    let mut last = None;
    if let Some(addr) = pending.next() {
        attempts.push(fenced_tcp_connect(addr, fence));
    }
    while !attempts.is_empty() {
        let more = pending.len() > 0;
        tokio::select! {
            Some(result) = attempts.next() => match result {
                Ok(stream) => return Ok(stream),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => return Err(error),
                // A failure starts the next address at once.
                Err(error) => {
                    last = Some(error);
                    if let Some(addr) = pending.next() {
                        attempts.push(fenced_tcp_connect(addr, fence));
                    }
                }
            },
            // Still pending after the delay: start the next one alongside.
            () = tokio::time::sleep(HAPPY_EYEBALLS_DELAY), if more => {
                if let Some(addr) = pending.next() {
                    attempts.push(fenced_tcp_connect(addr, fence));
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "relay resolved no addresses",
        )
    }))
}

/// RFC 8305's connection attempt delay.
const HAPPY_EYEBALLS_DELAY: std::time::Duration = std::time::Duration::from_millis(250);

impl WebSocketTransport for NativeRelayTransport {
    fn support_ping(&self) -> bool {
        true
    }

    fn connect<'a>(
        &'a self,
        url: &'a Url,
        // Never set: routing comes from the process policy.
        _proxy: Option<SocketAddr>,
    ) -> futures::future::BoxFuture<'a, Result<(WebSocketSink, WebSocketStream), Error>> {
        Box::pin(async move {
            // Opened under this generation. A policy change cancels the
            // setup still in flight (a held proxy dial, its Preferred
            // fallback, the TLS and WebSocket handshakes) and ends the stream
            // once open, so the SDK reconnects through the new route. A
            // Preferred fallback socket is retired the same way once the
            // proxy answers again.
            // A fixed-policy (test) transport owes nothing to the live policy:
            // only its setup deadline applies.
            let live = self.fixed.is_none();
            let mut route_changed = policy::subscribe();
            route_changed.mark_unchanged();
            let mut recovered = policy::subscribe_recovery();
            recovered.mark_unchanged();
            // This dial's budget follows the policy in force now, not the
            // one the client was built under.
            let budget = match &self.fixed {
                Some(fixed) => policy::scaled_wait_for(fixed, RELAY_CONNECT_BUDGET),
                None => policy::scaled_wait(RELAY_CONNECT_BUDGET),
            };
            let deadline = tokio::time::Instant::now() + budget;
            // Set once the dial knows its route; a fallback's handshake is
            // then also cancelled if the proxy answers again meanwhile.
            let dialed: std::sync::OnceLock<RouteFence> = std::sync::OnceLock::new();
            let setup = async {
                let (tcp, fence) = self.dial(url, &dialed).await?;
                let _ = dialed.set(fence);
                let mut request = url
                    .as_str()
                    .into_client_request()
                    .map_err(Error::transport)?;
                request.headers_mut().insert(
                    "user-agent",
                    tungstenite::http::HeaderValue::from_static(SDK_USER_AGENT),
                );
                // Use the explicit PQ-capable rustls ClientConfig
                // (`X25519MLKEM768` first, `webpki-roots`), keeping `ws://`
                // plaintext for admitted loopback endpoints.
                let connector = tokio_tungstenite::Connector::Rustls(Arc::new(
                    crate::tls::websocket_client_config(),
                ));
                let socket = Box::pin(tokio_tungstenite::client_async_tls_with_config(
                    request,
                    tcp,
                    None,
                    Some(connector),
                ))
                .await
                .map_err(Error::transport)?;
                Ok::<_, Error>((socket, fence))
            };
            let recovered_during_setup = async {
                loop {
                    if recovered.changed().await.is_err() {
                        return;
                    }
                    if dialed.get().is_some_and(|fence| !fence.holds()) {
                        return;
                    }
                }
            };
            let ((socket, _), fence) = tokio::select! {
                biased;
                _ = route_changed.changed(), if live => return Err(route_left()),
                () = recovered_during_setup => return Err(route_left()),
                () = tokio::time::sleep_until(deadline) => {
                    return Err(Error::transport(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "relay connection setup timed out",
                    )));
                }
                socket = setup => socket?,
            };
            // A fallback whose proxy answered during its handshake.
            if !fence.holds() {
                return Err(route_left());
            }
            let (tx, rx) = socket.split();
            let sink: WebSocketSink = Box::pin(TransportSink(tx, fence));
            let rx = rx.take_until(Box::pin(async move {
                // A dropped sender never happens (the senders are static);
                // treat it like a change rather than hold a stale socket.
                // A fixed-policy stream is never retired by the live policy.
                if !live {
                    return std::future::pending().await;
                }
                loop {
                    tokio::select! {
                        _ = route_changed.changed() => return,
                        changed = recovered.changed(), if fence.recovery.is_some() => {
                            if changed.is_err() || !fence.holds() {
                                return;
                            }
                        }
                    }
                }
            }));
            let stream: WebSocketStream = Box::pin(rx.map(|message| {
                let message = message.map_err(Error::transport)?;
                Ok(match message {
                    tungstenite::Message::Text(text) => Message::Text(owned_text(text)?),
                    tungstenite::Message::Binary(data) => Message::Binary(data.into()),
                    tungstenite::Message::Ping(data) => Message::Ping(data.into()),
                    tungstenite::Message::Pong(data) => Message::Pong(data.into()),
                    tungstenite::Message::Close(frame) => Message::Close(
                        frame
                            .map(|frame| {
                                Ok::<_, Error>(async_wsocket::message::CloseFrame {
                                    code: frame.code.into(),
                                    reason: owned_text(frame.reason)?,
                                })
                            })
                            .transpose()?,
                    ),
                    tungstenite::Message::Frame(_) => {
                        return Err(Error::transport(std::io::Error::other(
                            "unexpected raw WebSocket frame",
                        )));
                    }
                })
            }));
            Ok((sink, stream))
        })
    }
}

// Like the SDK's own transport, avoid sink_map_err (SDK issue #984).
/// The send half of a relay socket. It refuses to send once its route no
/// longer holds, so nothing written after a policy change (an in-flight
/// NIP-46 request, a queued publish) leaves on the old route before the
/// stream's own retirement reaches the SDK.
struct TransportSink<S>(S, RouteFence);

fn owned_text(text: tungstenite::Utf8Bytes) -> Result<String, Error> {
    // Utf8Bytes has no owned String conversion. Reclaim its Bytes allocation
    // where possible, and validate without introducing unsafe conversion code.
    String::from_utf8(tungstenite::Bytes::from(text).into())
        .map_err(|_| Error::transport(std::io::Error::other("invalid WebSocket text")))
}

impl<S> Sink<Message> for TransportSink<S>
where
    S: Sink<tungstenite::Message, Error = tungstenite::Error> + Unpin,
{
    type Error = Error;

    // These checks refuse work early. The guarantee is at the socket:
    // `RelayTcp` checks the fence under a route hold around every write, so
    // nothing is written on a route after the call that retired it has
    // returned. No hold here: the socket's would nest inside it, and a
    // writer queued between the two would deadlock both.
    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if !self.1.holds() {
            return Poll::Ready(Err(route_left()));
        }
        self.0.poll_ready_unpin(cx).map_err(Error::transport)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Error> {
        if !self.1.holds() {
            return Err(route_left());
        }
        self.0
            .start_send_unpin(item.into())
            .map_err(Error::transport)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if !self.1.holds() {
            return Poll::Ready(Err(route_left()));
        }
        self.0.poll_flush_unpin(cx).map_err(Error::transport)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        // Closing flushes what is buffered; a retired socket drops it instead.
        if !self.1.holds() {
            return Poll::Ready(Err(route_left()));
        }
        self.0.poll_close_unpin(cx).map_err(Error::transport)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zeroize::Zeroizing;

    /// A transport routed under an explicit policy, never the process one,
    /// so parallel tests cannot see each other's routing.
    /// A loopback listener the code under test must never connect to, read
    /// with [`accepted_anything`]. Nonblocking std, so the check asks the
    /// socket itself rather than an async runtime's readiness.
    fn probe_listener() -> std::net::TcpListener {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        listener
    }

    /// Whether a connection is waiting on `listener`. The dial under test has
    /// already returned, and a loopback connect completes before its connect
    /// call does, so a connection it made would already be queued here.
    async fn accepted_anything(listener: &std::net::TcpListener) -> bool {
        match listener.accept() {
            Ok(_) => true,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => false,
            Err(error) => panic!("accept failed: {error}"),
        }
    }

    impl NativeRelayTransport {
        /// A dial whose fallback fence nobody watches.
        async fn dial_once(&self, url: &Url) -> Result<(RelayTcp, RouteFence), Error> {
            self.dial(url, &std::sync::OnceLock::new()).await
        }
    }

    fn transport(policy: NetworkPolicy) -> NativeRelayTransport {
        NativeRelayTransport {
            scope: IsolationScope::shared(),
            fixed: Some(Arc::new(policy)),
        }
    }

    fn proxied(
        addr: SocketAddr,
        mode: ProxyMode,
        credentials: Option<Credentials>,
    ) -> NetworkPolicy {
        NetworkPolicy {
            mode,
            proxy: Some(ProxyConfig { addr, credentials }),
            isolate_circuits: false,
        }
    }

    /// Answer one SOCKS5 CONNECT on `listener` and return the request bytes
    /// after the greeting (and authentication, when `auth`).
    async fn accept_socks(
        listener: &TcpListener,
        auth: Option<(&str, &str)>,
    ) -> (TcpStream, Vec<u8>) {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut hello = [0; 2];
        client.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello[0], 5);
        let mut methods = vec![0; hello[1] as usize];
        client.read_exact(&mut methods).await.unwrap();
        match auth {
            Some((username, password)) => {
                assert!(methods.contains(&2), "offers username/password");
                client.write_all(&[5, 2]).await.unwrap();
                let mut head = [0; 2];
                client.read_exact(&mut head).await.unwrap();
                let mut user = vec![0; head[1] as usize];
                client.read_exact(&mut user).await.unwrap();
                let mut len = [0; 1];
                client.read_exact(&mut len).await.unwrap();
                let mut pass = vec![0; len[0] as usize];
                client.read_exact(&mut pass).await.unwrap();
                if !username.is_empty() {
                    assert_eq!(user, username.as_bytes());
                    assert_eq!(pass, password.as_bytes());
                }
                client.write_all(&[1, 0]).await.unwrap();
            }
            None => client.write_all(&[5, 0]).await.unwrap(),
        }
        let mut head = [0; 4];
        client.read_exact(&mut head).await.unwrap();
        let mut request = head.to_vec();
        match head[3] {
            1 => {
                let mut rest = [0; 6];
                client.read_exact(&mut rest).await.unwrap();
                request.extend_from_slice(&rest);
            }
            3 => {
                let mut len = [0; 1];
                client.read_exact(&mut len).await.unwrap();
                let mut rest = vec![0; len[0] as usize + 2];
                client.read_exact(&mut rest).await.unwrap();
                request.push(len[0]);
                request.extend_from_slice(&rest);
            }
            other => panic!("unexpected address type {other}"),
        }
        client
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        (client, request)
    }

    #[tokio::test]
    #[allow(clippy::result_large_err)]
    async fn native_upgrade_matches_sdk() {
        use nostr_sdk::transport::websocket::DefaultWebsocketTransport;
        use tungstenite::handshake::server::Request;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
        let capture = async {
            let mut headers = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                tokio_tungstenite::accept_hdr_async(stream, |request: &Request, response| {
                    let mut request = request.headers().clone();
                    request.remove("sec-websocket-key");
                    headers.push(request);
                    Ok(response)
                })
                .await
                .unwrap();
            }
            headers
        };
        let connect = async {
            let native = transport(NetworkPolicy::direct());
            for transport in [
                &DefaultWebsocketTransport as &dyn WebSocketTransport,
                &native,
            ] {
                drop(transport.connect(&url, None).await.unwrap());
            }
        };
        let (headers, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(capture, connect)
        })
        .await
        .unwrap();
        assert_eq!(headers[0], headers[1]);
    }

    #[tokio::test]
    async fn proxied_dials_send_hostnames_to_the_proxy_and_disable_nagle() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let local = Url::parse(&format!("ws://{address}")).unwrap();
        let stream = transport(NetworkPolicy::direct())
            .dial_once(&local)
            .await
            .unwrap();
        assert!(stream.0.tcp.nodelay().unwrap());
        drop(stream);
        drop(listener.accept().await.unwrap());

        // `.invalid` never resolves: only proxy-side resolution can reach it.
        let target = Url::parse("wss://relay.invalid").unwrap();
        for auth in [None, Some(("u", "p"))] {
            let credentials = auth.map(|(username, password)| Credentials {
                username: Zeroizing::new(username.into()),
                password: Zeroizing::new(password.into()),
            });
            let transport = transport(proxied(address, ProxyMode::Required, credentials));
            let ((stream, request), dialed) =
                tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    tokio::join!(accept_socks(&listener, auth), transport.dial_once(&target))
                })
                .await
                .unwrap();
            drop(stream);
            assert_eq!(request, b"\x05\x01\x00\x03\x0drelay.invalid\x01\xbb");
            let dialed = dialed.unwrap();
            assert_eq!(dialed.0.tcp.peer_addr().unwrap(), address);
            assert!(dialed.0.tcp.nodelay().unwrap());
        }
    }

    #[tokio::test]
    async fn onion_relays_need_a_proxy_and_never_fall_back() {
        let onion =
            Url::parse("ws://exampleonionaddressxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.onion").unwrap();
        let error = transport(NetworkPolicy::direct())
            .dial_once(&onion)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("onion"), "{error}");

        // A proxy port nothing listens on: Preferred must not dial an onion
        // directly (it would leak a DNS query for it), it fails.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = closed.local_addr().unwrap();
        drop(closed);
        let preferred = transport(proxied(dead, ProxyMode::Preferred, None));
        assert!(preferred.dial_once(&onion).await.is_err());
    }

    /// A sink that buffers what it is given and counts what reaches the wire,
    /// for checking what a retired [`TransportSink`] lets through.
    #[derive(Default)]
    struct BufferedWire {
        buffered: usize,
        written: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Sink<tungstenite::Message> for BufferedWire {
        type Error = tungstenite::Error;
        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
        fn start_send(
            mut self: Pin<&mut Self>,
            _: tungstenite::Message,
        ) -> Result<(), Self::Error> {
            self.buffered += 1;
            Ok(())
        }
        fn poll_flush(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            let buffered = std::mem::take(&mut self.buffered);
            self.written
                .fetch_add(buffered, std::sync::atomic::Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            self.poll_flush(cx)
        }
    }

    /// A message buffered under the old route is dropped, not flushed, when
    /// the SDK closes the socket after a policy change.
    #[tokio::test]
    async fn a_retired_socket_sends_nothing_buffered_on_close() {
        let wire = BufferedWire::default();
        let written = wire.written.clone();
        let mut sink = TransportSink(
            wire,
            RouteFence {
                generation: policy::generation(),
                recovery: None,
                fixed: false,
            },
        );
        sink.feed(Message::Text("buffered".into())).await.unwrap();
        // Another policy generation: the socket's route has left.
        sink.1.generation = sink.1.generation.wrapping_add(1);
        assert!(sink.close().await.is_err());
        assert!(sink.send(Message::Text("late".into())).await.is_err());
        assert_eq!(written.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A SOCKS reply proves the proxy answers; a failure to talk to it does
    /// not. Only the former may end Preferred's cooldown.
    #[test]
    fn only_a_socks_reply_counts_as_the_proxy_answering() {
        use tokio_socks::Error as Socks;
        for replied in [
            Socks::ConnectionNotAllowedByRuleset,
            Socks::HostUnreachable,
            Socks::ConnectionRefused,
            Socks::PasswordAuthFailure(1),
        ] {
            assert!(is_socks_reply(&socks_io_error(replied)));
        }
        for silent in [
            Socks::Io(io::Error::from(io::ErrorKind::ConnectionReset)),
            Socks::ProxyServerUnreachable,
        ] {
            assert!(!is_socks_reply(&socks_io_error(silent)));
        }
        // The reply marker keeps the kind Preferred's fallback reads.
        let refused = socks_io_error(Socks::ConnectionNotAllowedByRuleset);
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert!(!policy::is_proxy_unreachable(&refused));
    }

    /// Every byte a relay socket writes, including Pong/Close replies
    /// tungstenite flushes from its read path, goes through the socket's
    /// fence under a route hold: a write after a policy change is refused,
    /// and a change cannot land while a write holds the route.
    #[tokio::test]
    async fn a_relay_socket_writes_nothing_after_its_route_leaves() {
        const CHILD: &str = "MDK_RELAY_WRITE_FENCE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = tokio::task::spawn_blocking(|| {
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "network_proxy::tests::a_relay_socket_writes_nothing_after_its_route_leaves",
                        "--nocapture",
                    ])
                    .env(CHILD, "1")
                    .env_remove("WN_NETWORK_MODE")
                    .env_remove("WN_SOCKS5_PROXY")
                    .output()
                    .unwrap()
            })
            .await
            .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        policy::set_network_policy(NetworkPolicy::direct()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tcp, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut peer, _) = accepted.unwrap();
        let mut socket = RelayTcp {
            tcp: tcp.unwrap(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            quickack: true,
            fence: RouteFence {
                generation: policy::generation(),
                recovery: None,
                fixed: false,
            },
        };
        socket.write_all(b"before").await.unwrap();
        // A write in progress holds the route: a change cannot install.
        {
            let mut cx = Context::from_waker(futures::task::noop_waker_ref());
            let held = socket.fenced(|_| {
                assert!(!policy::route_change_could_install_now());
                Poll::Ready(Ok(()))
            });
            assert!(matches!(held, Poll::Ready(Ok(()))));
            let _ = &mut cx;
        }
        assert!(policy::route_change_could_install_now());
        policy::set_network_policy(NetworkPolicy::direct()).unwrap();
        // After the change: writes and flushes (what a read-path Pong or
        // Close reply goes through) are refused, and nothing reaches the peer.
        assert!(socket.write_all(b"after").await.is_err());
        assert!(socket.flush().await.is_err());
        assert!(socket.shutdown().await.is_err());
        drop(socket);
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"before");
    }

    /// Policy changes keep completing while a relay socket sends through the
    /// whole path (`TransportSink` over tungstenite over `RelayTcp`). A route
    /// hold taken twice on one thread, with a policy change queued between,
    /// would deadlock both; each send here races a setter on another thread.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sends_never_deadlock_with_a_concurrent_policy_change() {
        const CHILD: &str = "MDK_SINK_SETTER_DEADLOCK_CHILD";
        if std::env::var_os(CHILD).is_none() {
            // The deadline is enforced here, outside the child: a deadlocked
            // send never returns to the child's own runtime timeout.
            let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "network_proxy::tests::sends_never_deadlock_with_a_concurrent_policy_change",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env_remove("WN_NETWORK_MODE")
                .env_remove("WN_SOCKS5_PROXY")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let stdout = child.stdout.take().unwrap();
            let stderr = child.stderr.take().unwrap();
            let read = |mut pipe: Box<dyn tokio::io::AsyncRead + Unpin + Send>| async move {
                let mut out = Vec::new();
                let _ = pipe.read_to_end(&mut out).await;
                out
            };
            let collected = tokio::time::timeout(std::time::Duration::from_secs(120), async {
                let (out, err, status) =
                    tokio::join!(read(Box::new(stdout)), read(Box::new(stderr)), child.wait());
                (out, err, status)
            })
            .await;
            let Ok((stdout, stderr, status)) = collected else {
                let _ = child.kill().await;
                panic!("a send deadlocked against a policy change (the child never finished)");
            };
            let output = std::process::Output {
                status: status.unwrap(),
                stdout,
                stderr,
            };
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        policy::set_network_policy(NetworkPolicy::direct()).unwrap();
        for _ in 0..200 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
                while socket.next().await.is_some() {}
            });
            let fence = RouteFence {
                generation: policy::generation(),
                recovery: None,
                fixed: false,
            };
            let tcp = RelayTcp {
                tcp: TcpStream::connect(addr).await.unwrap(),
                #[cfg(any(target_os = "linux", target_os = "android"))]
                quickack: true,
                fence,
            };
            let (socket, _) = tokio_tungstenite::client_async(format!("ws://{addr}"), tcp)
                .await
                .unwrap();
            let (tx, _rx) = socket.split();
            let mut sink = TransportSink(tx, fence);
            let setter = std::thread::spawn(|| {
                policy::set_network_policy(NetworkPolicy::direct()).unwrap();
            });
            // Sends race the setter; either outcome is fine. Hanging is not.
            let sent = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                for _ in 0..8 {
                    if sink.send(Message::Text("x".into())).await.is_err() {
                        break;
                    }
                }
            })
            .await;
            assert!(sent.is_ok(), "a send deadlocked against a policy change");
            tokio::task::spawn_blocking(move || setter.join().unwrap())
                .await
                .unwrap();
            server.abort();
        }
    }

    /// A fallback whose proxy recovered after its attempt began (another
    /// dial reached it in between) starts no direct connection.
    #[tokio::test]
    async fn a_fallback_after_recovery_starts_no_direct_dial() {
        const CHILD: &str = "MDK_FALLBACK_AFTER_RECOVERY_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = tokio::task::spawn_blocking(|| {
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "network_proxy::tests::a_fallback_after_recovery_starts_no_direct_dial",
                        "--nocapture",
                    ])
                    .env(CHILD, "1")
                    .env_remove("WN_NETWORK_MODE")
                    .env_remove("WN_SOCKS5_PROXY")
                    .output()
                    .unwrap()
            })
            .await
            .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let relay = probe_listener();
        let relay_url = Url::parse(&format!("ws://{}", relay.local_addr().unwrap())).unwrap();
        policy::set_network_policy(proxied(
            "127.0.0.1:9".parse().unwrap(),
            ProxyMode::Preferred,
            None,
        ))
        .unwrap();
        let generation = policy::generation();
        // This dial's proxy attempt begins.
        let epoch_before = policy::recovery_epoch();
        // It fails and marks the proxy down; meanwhile another dial reaches
        // the proxy and ends the cooldown.
        assert!(policy::mark_proxy_unreachable(generation, epoch_before));
        policy::mark_proxy_reachable(generation);
        assert_ne!(policy::recovery_epoch(), epoch_before);
        let mut fence = RouteFence {
            generation,
            recovery: None,
            fixed: false,
        };
        let error = dial_fallback(
            &relay_url,
            relay_target(&relay_url).unwrap(),
            &mut fence,
            epoch_before,
        )
        .await
        .err()
        .unwrap();
        assert!(error.to_string().contains("policy changed"), "{error}");
        assert!(
            !accepted_anything(&relay).await,
            "a recovered proxy must not see a direct fallback start"
        );
    }

    #[tokio::test]
    async fn required_mode_fails_closed_when_the_proxy_is_down() {
        let relay = probe_listener();
        let relay_url = Url::parse(&format!("ws://{}", relay.local_addr().unwrap())).unwrap();
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = closed.local_addr().unwrap();
        drop(closed);
        let required = transport(proxied(dead, ProxyMode::Required, None));
        assert!(required.dial_once(&relay_url).await.is_err());
        // Nothing reached the relay directly.
        assert!(!accepted_anything(&relay).await);
    }

    /// A proxy that accepts the connection and then resets it during SOCKS
    /// negotiation is there: Preferred must not fall back to a direct dial.
    #[tokio::test]
    async fn preferred_does_not_fall_back_after_the_proxy_answers() {
        let relay = probe_listener();
        let relay_url = Url::parse(&format!("ws://{}", relay.local_addr().unwrap())).unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = proxy.local_addr().unwrap();
        let reset = tokio::spawn(async move {
            let (mut stream, _) = proxy.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            // Close with RST: the client sees a reset mid-negotiation.
            #[allow(deprecated)]
            stream.set_linger(Some(std::time::Duration::ZERO)).unwrap();
        });
        let error = transport(proxied(address, ProxyMode::Preferred, None))
            .dial_once(&relay_url)
            .await
            .err()
            .unwrap();
        reset.await.unwrap();
        assert!(error.to_string().contains("negotiation"), "{error}");
        assert!(
            !accepted_anything(&relay).await,
            "an answering proxy must not cause a direct dial"
        );
    }

    /// A proxy whose TCP connect never completes (a firewall dropping the
    /// SYN) times out as "the proxy is not there", which Preferred may fall
    /// back from, instead of hanging until an outer deadline drops the dial
    /// without ever marking the proxy down.
    #[tokio::test(start_paused = true)]
    async fn a_pending_proxy_connect_times_out_as_unreachable() {
        let error = bounded_proxy_connect(
            std::future::pending::<io::Result<TcpStream>>(),
            PROXY_TCP_CONNECT_TIMEOUT,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(policy::is_proxy_unreachable(&error));
    }

    #[tokio::test]
    async fn proxy_rejects_private_ip_literals_before_dialing() {
        let listener = probe_listener();
        let address = listener.local_addr().unwrap();
        let lan = Url::parse("wss://192.168.1.10").unwrap();
        let error = transport(proxied(address, ProxyMode::Required, None))
            .dial_once(&lan)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("public"), "{error}");
        assert!(
            !accepted_anything(&listener).await,
            "the proxy must not be asked to reach a private address"
        );
    }

    #[test]
    fn relay_addr_scopes_stay_split() {
        let public: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let localhost: SocketAddr = "[::1]:443".parse().unwrap();
        let private: SocketAddr = "192.168.1.1:443".parse().unwrap();
        assert_eq!(
            check_relay_addr(public, RelayAddrScope::Public).unwrap(),
            public
        );
        assert_eq!(
            check_relay_addr(localhost, RelayAddrScope::Loopback).unwrap(),
            localhost
        );
        for (addr, scope) in [
            (localhost, RelayAddrScope::Public),
            (private, RelayAddrScope::Public),
            (private, RelayAddrScope::Loopback),
            (public, RelayAddrScope::Loopback),
        ] {
            assert_eq!(
                check_relay_addr(addr, scope).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn direct_reads_rearm_quickack() {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = Url::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
            let (mut stream, _) = transport(NetworkPolicy::direct())
                .dial_once(&url)
                .await
                .unwrap();
            let (mut relay, _) = listener.accept().await.unwrap();
            for byte in [1, 2] {
                relay.write_all(&[byte]).await.unwrap();
                let mut pending = [0];
                assert_eq!(stream.tcp.peek(&mut pending).await.unwrap(), 1);
                assert_eq!(pending, [byte]);
                socket2::SockRef::from(&stream.tcp)
                    .set_tcp_quickack(false)
                    .unwrap();
                assert!(!socket2::SockRef::from(&stream.tcp).tcp_quickack().unwrap());
                assert_eq!(stream.read_u8().await.unwrap(), byte);
                assert!(socket2::SockRef::from(&stream.tcp).tcp_quickack().unwrap());
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn transport_debug_redacts_scope_and_credentials() {
        let transport = NativeRelayTransport {
            scope: IsolationScope::account("synthetic-account-sentinel"),
            fixed: Some(Arc::new(proxied(
                "127.0.0.1:9050".parse().unwrap(),
                ProxyMode::Required,
                Some(Credentials {
                    username: Zeroizing::new("synthetic-username-sentinel".into()),
                    password: Zeroizing::new("synthetic-password-sentinel".into()),
                }),
            ))),
        };
        let rendered = format!("{transport:?}");
        for sentinel in [
            "synthetic-account-sentinel",
            "synthetic-username-sentinel",
            "synthetic-password-sentinel",
        ] {
            assert!(!rendered.contains(sentinel), "{sentinel} leaked");
        }
    }

    #[tokio::test]
    async fn native_wss_client_hello_offers_x25519mlkem768_first() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = Url::parse(&format!("wss://127.0.0.1:{port}")).unwrap();
        let transport = NativeRelayTransport {
            scope: IsolationScope::shared(),
            fixed: Some(Arc::new(NetworkPolicy::direct())),
        };

        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let handshake =
                crate::tls::test_support::read_client_hello_handshake(&mut stream).await;
            drop(stream);
            handshake
        };

        let (handshake, result) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(accept, transport.connect(&url, None))
        })
        .await
        .unwrap();
        assert!(result.is_err());

        let (key_share_groups, supported_groups) =
            crate::tls::test_support::parse_client_hello_groups(&handshake);
        assert_eq!(key_share_groups, vec![0x11EC, 0x001D]);
        assert_eq!(supported_groups.first().copied(), Some(0x11EC));
    }

    /// An open relay stream ends when the process policy changes, so the SDK
    /// reconnects through the new route instead of keeping the old socket.
    /// Runs in a child process: it changes the process-wide policy.
    #[tokio::test]
    async fn policy_change_ends_open_relay_streams() {
        const CHILD: &str = "MDK_POLICY_CHANGE_ENDS_STREAMS_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = tokio::task::spawn_blocking(|| {
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "network_proxy::tests::policy_change_ends_open_relay_streams",
                        "--nocapture",
                    ])
                    .env(CHILD, "1")
                    .env_remove("WN_NETWORK_MODE")
                    .env_remove("WN_SOCKS5_PROXY")
                    .env_remove("WN_SOCKS5_USERNAME")
                    .env_remove("WN_SOCKS5_PASSWORD")
                    .env_remove("WN_SOCKS5_ISOLATE")
                    .output()
                    .unwrap()
            })
            .await
            .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        // The starting policy is explicit, never inherited from the environment.
        policy::set_network_policy(NetworkPolicy::direct()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            // Hold the connection open; the client side must be the one to end.
            while socket.next().await.is_some() {}
        });
        let live = NativeRelayTransport {
            scope: IsolationScope::shared(),
            fixed: None,
        };
        let (_sink, mut stream) = live.connect(&url, None).await.unwrap();
        policy::set_network_policy(NetworkPolicy::direct()).unwrap();
        let ended = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
            .await
            .expect("stream must end after a policy change");
        assert!(ended.is_none());
        server.abort();
    }

    /// A connection still being set up when the policy changes is cancelled:
    /// a Preferred dial held on a silent proxy must never go on to reach the
    /// relay (by its fallback or otherwise) after the user picked Required.
    /// Runs in a child process: it changes the process-wide policy.
    #[tokio::test]
    async fn policy_change_cancels_a_connection_being_set_up() {
        const CHILD: &str = "MDK_POLICY_CHANGE_CANCELS_SETUP_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = tokio::task::spawn_blocking(|| {
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "network_proxy::tests::policy_change_cancels_a_connection_being_set_up",
                        "--nocapture",
                    ])
                    .env(CHILD, "1")
                    .env_remove("WN_NETWORK_MODE")
                    .env_remove("WN_SOCKS5_PROXY")
                    .env_remove("WN_SOCKS5_USERNAME")
                    .env_remove("WN_SOCKS5_PASSWORD")
                    .env_remove("WN_SOCKS5_ISOLATE")
                    .output()
                    .unwrap()
            })
            .await
            .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let relay = probe_listener();
        let relay_url = Url::parse(&format!("ws://{}", relay.local_addr().unwrap())).unwrap();
        // A proxy that accepts and then says nothing: the dial is held.
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = proxy.local_addr().unwrap();
        let held = Arc::new(tokio::sync::Notify::new());
        let accepted = held.clone();
        let silent = tokio::spawn(async move {
            let (_held, _) = proxy.accept().await.unwrap();
            accepted.notify_one();
            std::future::pending::<()>().await;
        });
        policy::set_network_policy(proxied(address, ProxyMode::Preferred, None)).unwrap();
        let live = NativeRelayTransport {
            scope: IsolationScope::shared(),
            fixed: None,
        };
        let connecting = live.connect(&relay_url, None);
        // Change the policy once the dial is held on the silent proxy.
        let change = async {
            held.notified().await;
            policy::set_network_policy(proxied(address, ProxyMode::Required, None)).unwrap();
        };
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(connecting, change)
        })
        .await
        .expect("the held setup must end when the policy changes");
        let error = result.err().unwrap();
        assert!(error.to_string().contains("policy changed"), "{error}");
        assert!(
            !accepted_anything(&relay).await,
            "nothing may reach the relay directly"
        );
        silent.abort();
    }
}
