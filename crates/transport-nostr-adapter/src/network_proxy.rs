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
    // The SDK's own proxy option is never set: it would bypass the policy
    // checks below and resolve nothing differently.
    Client::builder()
        .connect_timeout(policy::scaled_wait(std::time::Duration::from_secs(15)))
        .websocket_transport(NativeRelayTransport { scope, fixed })
}

/// A direct-route SDK builder that ignores the process policy, for test
/// fixtures that dial loopback relays whatever policy another test set.
#[doc(hidden)]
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
        Pin::new(&mut self.tcp).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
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

/// Open a SOCKS5 tunnel to `target`. The proxy resolves domain targets, so no
/// DNS query leaves this device. IP literals must be public (or the opted-in
/// loopback): a proxy on the LAN must not become a way into the LAN.
pub async fn socks5_connect(
    proxy: SocketAddr,
    credentials: Option<&Credentials>,
    target: (&str, u16),
    allow_loopback: bool,
) -> io::Result<TcpStream> {
    if let Ok(ip) = target.0.parse::<IpAddr>() {
        reject_non_public_ip(ip, allow_loopback)
            .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
    }
    let stream = match credentials {
        Some(credentials) => {
            Socks5Stream::connect_with_password(
                proxy,
                target,
                &credentials.username,
                &credentials.password,
            )
            .await
        }
        None => Socks5Stream::connect(proxy, target).await,
    };
    stream.map(Socks5Stream::into_inner).map_err(socks_io_error)
}

/// Map a SOCKS5 failure to an I/O error whose kind tells "the proxy is not
/// there" apart from "the proxy could not reach the destination". Values
/// (addresses, credentials) never enter the message.
fn socks_io_error(error: tokio_socks::Error) -> io::Error {
    use tokio_socks::Error as Socks;
    match error {
        Socks::Io(error) => io::Error::new(error.kind(), "SOCKS5 proxy connection failed"),
        Socks::ProxyServerUnreachable => {
            io::Error::new(io::ErrorKind::ConnectionRefused, "SOCKS5 proxy unreachable")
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

impl NativeRelayTransport {
    async fn dial(&self, url: &Url) -> Result<RelayTcp, Error> {
        let target = relay_target(url)?;
        let allow_loopback = url.host().is_some_and(is_loopback_host);
        let route = match &self.fixed {
            Some(fixed) => policy::route_with(fixed, target.0, &self.scope),
            None => policy::route_for(target.0, &self.scope),
        };
        #[cfg_attr(
            not(any(target_os = "linux", target_os = "android")),
            allow(unused_variables)
        )]
        let (tcp, direct) = match route {
            Route::Refuse(reason) => return Err(refused(reason)),
            Route::Direct => (
                dial_direct_relay(url, target)
                    .await
                    .map_err(Error::transport)?,
                true,
            ),
            Route::Proxy {
                addr,
                credentials,
                fallback_direct,
            } => {
                match socks5_connect(addr, credentials.as_ref(), target, allow_loopback).await {
                    Ok(tcp) => {
                        policy::mark_proxy_reachable();
                        policy::record_route(RouteState::Proxied);
                        (tcp, false)
                    }
                    // Only "the proxy is not there" may fall back, and only for
                    // a clearnet destination under Preferred mode.
                    Err(error) if policy::is_proxy_unreachable(&error) => {
                        if fallback_direct {
                            policy::mark_proxy_unreachable();
                            policy::record_route(RouteState::Degraded);
                            (
                                dial_direct_relay(url, target)
                                    .await
                                    .map_err(Error::transport)?,
                                true,
                            )
                        } else {
                            policy::record_route(RouteState::Blocked);
                            return Err(Error::transport(error));
                        }
                    }
                    Err(error) => return Err(Error::transport(error)),
                }
            }
        };
        // A short Nostr CLOSE must not hold up the next REQ on this socket.
        tcp.set_nodelay(true).map_err(Error::transport)?;
        Ok(RelayTcp {
            tcp,
            // A SOCKS hop only controls ACKs to the proxy, not to the relay.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            quickack: direct,
        })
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

async fn dial_direct_relay(url: &Url, target: (&str, u16)) -> io::Result<TcpStream> {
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
    let Some(second) = resolved.next().transpose()? else {
        return TcpStream::connect(first).await;
    };
    let mut pinned = Vec::with_capacity(resolved.size_hint().0 + 2);
    pinned.extend([first, second]);
    for addr in resolved {
        pinned.push(addr?);
    }
    // Do not hand the hostname back to the connector. TLS still uses `url`.
    tokio_happy_eyeballs::connect(pinned.as_slice()).await
}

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
            // Opened under this generation; a policy change ends the stream
            // below so the SDK reconnects through the new route.
            let mut route_changed = policy::subscribe();
            route_changed.mark_unchanged();
            let tcp = self.dial(url).await?;
            let mut request = url
                .as_str()
                .into_client_request()
                .map_err(Error::transport)?;
            request.headers_mut().insert(
                "user-agent",
                tungstenite::http::HeaderValue::from_static(SDK_USER_AGENT),
            );
            // Reuse the SDK's underlying WebSocket/TLS implementation and trust
            // roots; its higher-level stream constructor is not public.
            let (socket, _) = Box::pin(tokio_tungstenite::client_async_tls(request, tcp))
                .await
                .map_err(Error::transport)?;
            let (tx, rx) = socket.split();
            let sink: WebSocketSink = Box::pin(TransportSink(tx));
            let rx = rx.take_until(Box::pin(async move {
                // A dropped sender never happens (the sender is static); treat
                // it like a change rather than hold a stale socket forever.
                let _ = route_changed.changed().await;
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
struct TransportSink<S>(S);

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

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.0.poll_ready_unpin(cx).map_err(Error::transport)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Error> {
        self.0
            .start_send_unpin(item.into())
            .map_err(Error::transport)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.0.poll_flush_unpin(cx).map_err(Error::transport)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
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
            .dial(&local)
            .await
            .unwrap();
        assert!(stream.tcp.nodelay().unwrap());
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
                    tokio::join!(accept_socks(&listener, auth), transport.dial(&target))
                })
                .await
                .unwrap();
            drop(stream);
            assert_eq!(request, b"\x05\x01\x00\x03\x0drelay.invalid\x01\xbb");
            let dialed = dialed.unwrap();
            assert_eq!(dialed.tcp.peer_addr().unwrap(), address);
            assert!(dialed.tcp.nodelay().unwrap());
        }
    }

    #[tokio::test]
    async fn onion_relays_need_a_proxy_and_never_fall_back() {
        let onion =
            Url::parse("ws://exampleonionaddressxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.onion").unwrap();
        let error = transport(NetworkPolicy::direct())
            .dial(&onion)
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
        assert!(preferred.dial(&onion).await.is_err());
    }

    #[tokio::test]
    async fn required_mode_fails_closed_when_the_proxy_is_down() {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_url = Url::parse(&format!("ws://{}", relay.local_addr().unwrap())).unwrap();
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = closed.local_addr().unwrap();
        drop(closed);
        let required = transport(proxied(dead, ProxyMode::Required, None));
        assert!(required.dial(&relay_url).await.is_err());
        // Nothing reached the relay directly.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), relay.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn proxy_rejects_private_ip_literals_before_dialing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let lan = Url::parse("wss://192.168.1.10").unwrap();
        let error = transport(proxied(address, ProxyMode::Required, None))
            .dial(&lan)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("public"), "{error}");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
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
            let mut stream = transport(NetworkPolicy::direct()).dial(&url).await.unwrap();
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
}
