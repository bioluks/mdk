//! The promise the hosts' first-run network screen relies on: a runtime with
//! no accounts makes no connection, and once it has one, every relay
//! connection goes to the configured proxy and nowhere else.
//!
//! Runs in a child process: it sets the process-wide network policy.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::net::TcpListener;
use transport_nostr_adapter::network_policy::{
    NetworkPolicy, ProxyConfig, ProxyMode, set_network_policy,
};

use crate::{AccountHome, MarmotApp, MarmotAppConfig, MarmotAppRuntime};

const CHILD: &str = "MDK_EMPTY_ROOT_NETWORK_SILENCE_CHILD";

/// Count every TCP connection the listener receives, then drop it.
fn counting_listener(listener: TcpListener) -> Arc<AtomicUsize> {
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(socket);
        }
    });
    count
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_root_starts_without_any_connection() {
    if std::env::var_os(CHILD).is_none() {
        let output = tokio::task::spawn_blocking(|| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "observability_tests::network_policy::an_empty_root_starts_without_any_connection",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env_remove("WN_NETWORK_MODE")
                .env_remove("WN_SOCKS5_PROXY")
                .env_remove("WN_SOCKS5_USERNAME")
                .env_remove("WN_SOCKS5_PASSWORD")
                .env_remove("WN_SOCKS5_ISOLATE")
                .env_remove("WN_SOCKS5_USERNAME")
                .env_remove("WN_SOCKS5_PASSWORD")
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

    // The only listener reachable on this route: the policy's proxy. A seed
    // relay that resolves nowhere (`.invalid`) can only be reached through it.
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let dials = counting_listener(proxy);
    set_network_policy(NetworkPolicy {
        mode: ProxyMode::Required,
        proxy: Some(ProxyConfig {
            addr: proxy_addr,
            credentials: None,
        }),
        isolate_circuits: true,
    })
    .unwrap();

    let root = tempfile::tempdir().unwrap();
    let app = MarmotApp::try_with_relays_and_account_home_and_config(
        root.path(),
        vec!["wss://seed.relay.invalid".to_owned()],
        AccountHome::open(root.path()),
        MarmotAppConfig::white_noise(),
    )
    .unwrap();
    let runtime = MarmotAppRuntime::new(app);
    runtime.start().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    // Startup work continues in the background after `start`; give it time
    // to dial if it were going to.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        dials.load(Ordering::SeqCst),
        0,
        "a runtime with no accounts must not open any connection"
    );
    runtime.shutdown().await;
}

/// Run the named test of this module alone in a child process: it changes
/// the process-wide policy. Returns `true` in the parent, which then stops.
async fn in_child(name: &'static str) -> bool {
    const CHILD: &str = "MDK_NETWORK_POLICY_MEDIA_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return false;
    }
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("observability_tests::network_policy::{name}"),
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env_remove("WN_NETWORK_MODE")
            .env_remove("WN_SOCKS5_PROXY")
            .env_remove("WN_SOCKS5_USERNAME")
            .env_remove("WN_SOCKS5_PASSWORD")
            .env_remove("WN_SOCKS5_ISOLATE")
            .env_remove("WN_SOCKS5_USERNAME")
            .env_remove("WN_SOCKS5_PASSWORD")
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
    true
}

fn required_through(proxy: std::net::SocketAddr) -> NetworkPolicy {
    NetworkPolicy {
        mode: ProxyMode::Required,
        proxy: Some(ProxyConfig {
            addr: proxy,
            credentials: None,
        }),
        isolate_circuits: false,
    }
}

/// A public media host whose name the test resolves (to a documentation
/// address nothing listens on: these tests never send to it).
fn public_media_resolver(
    host: String,
    port: u16,
) -> futures::future::BoxFuture<'static, Result<Vec<std::net::SocketAddr>, crate::AppError>> {
    assert_eq!(host, "media.example");
    Box::pin(async move { Ok(vec![std::net::SocketAddr::from(([1, 1, 1, 1], port))]) })
}

/// A media client that already sent a request (so its pool holds a
/// keep-alive socket) and was then held across an await, such as signer
/// authorization for an upload, sends nothing once the policy changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_media_client_sends_nothing_after_the_policy_changes() {
    if in_child("a_held_media_client_sends_nothing_after_the_policy_changes").await {
        return;
    }
    set_network_policy(NetworkPolicy::direct()).unwrap();
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://localhost:{}/blob",
        server.local_addr().unwrap().port()
    );
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = requests.clone();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut socket, _)) = server.accept().await {
            let counted = counted.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let mut pending = Vec::new();
                // Keep-alive: answer every request on this socket, counting
                // one per complete header block however the reads split it.
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    pending.extend_from_slice(&buf[..n]);
                    while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                        pending.drain(..end + 4);
                        counted.fetch_add(1, Ordering::SeqCst);
                        let _ = socket
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                }
            });
        }
    });
    let transport = crate::media::MediaTransportForTest::new(|_, port| {
        Box::pin(async move { Ok(vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))]) })
    });
    let client = transport.client(&url).await.unwrap();
    let warm = client.current().unwrap().get(&url).send().await.unwrap();
    assert!(warm.status().is_success());
    assert_eq!(requests.load(Ordering::SeqCst), 1);

    // A request built while the policy was current, then held across an
    // await (a permission check, a checkpoint read) while the user switches
    // to Required: `MediaClient::send` refuses it at its first poll.
    let built_before = client.current().unwrap().get(&url);
    set_network_policy(required_through("127.0.0.1:9".parse().unwrap())).unwrap();
    assert!(
        client.send(built_before).await.is_err(),
        "a request built under the previous policy must not start"
    );
    // Nor can a fresh request be built from the old client.
    assert!(
        client.current().is_err(),
        "a client from the previous policy must not send"
    );
    // Both refusals return before any I/O, so the count is already final.
    assert_eq!(
        requests.load(Ordering::SeqCst),
        1,
        "nothing reached the warm socket"
    );
}

/// A transfer already under way does not outlive the route it started on:
/// a body still streaming when the user switches to Required fails at its
/// next read instead of finishing on the direct socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_in_flight_media_body_stops_when_the_policy_changes() {
    if in_child("an_in_flight_media_body_stops_when_the_policy_changes").await {
        return;
    }
    set_network_policy(NetworkPolicy::direct()).unwrap();
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://localhost:{}/blob",
        server.local_addr().unwrap().port()
    );
    let first_part_sent = Arc::new(tokio::sync::Notify::new());
    let sent = first_part_sent.clone();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut socket, _) = server.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = socket.read(&mut buf).await.unwrap();
            assert!(n > 0, "the request ended early");
            request.extend_from_slice(&buf[..n]);
        }
        // Headers and the first part of a 4-byte body, then the rest only
        // after the client has given up: the read is held mid-body.
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nok")
            .await
            .unwrap();
        sent.notify_one();
        std::future::pending::<()>().await;
    });
    let transport = crate::media::MediaTransportForTest::new(|_, port| {
        Box::pin(async move { Ok(vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))]) })
    });
    let client = transport.client(&url).await.unwrap();
    let request = client.current().unwrap().get(&url);
    let mut response = client.send(request).await.unwrap().unwrap();
    first_part_sent.notified().await;
    assert_eq!(
        client.chunk(&mut response).await.unwrap().as_deref(),
        Some(&b"ok"[..])
    );
    // The rest of the body is held by the server. Switch routes mid-read.
    let read = client.chunk(&mut response);
    let switch = async {
        set_network_policy(required_through("127.0.0.1:9".parse().unwrap())).unwrap();
    };
    let (read, ()) =
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(read, switch) })
            .await
            .expect("a held body read must end when the policy changes");
    let error = read.unwrap_err();
    assert!(
        error.to_string().contains("network settings changed"),
        "{error}"
    );
}

/// A collector request whose connection setup is still pending when the user
/// switches to Required is cancelled, and its body never reaches the
/// collector over the direct route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::disallowed_methods)]
async fn a_held_collector_request_is_cancelled_when_the_policy_changes() {
    if in_child("a_held_collector_request_is_cancelled_when_the_policy_changes").await {
        return;
    }
    set_network_policy(NetworkPolicy::direct()).unwrap();
    marmot_observability::hand_in_http_route(crate::network_proxy::collector_route);
    // A collector that accepts the TCP connection and never answers TLS:
    // the request is held in connection setup.
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let received = Arc::new(AtomicUsize::new(0));
    let counted = received.clone();
    let accepted = Arc::new(tokio::sync::Notify::new());
    let held = accepted.clone();
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let (mut socket, _) = server.accept().await.unwrap();
        held.notify_one();
        let mut buf = [0u8; 4096];
        while let Ok(n) = socket.read(&mut buf).await {
            if n == 0 {
                break;
            }
            // Only a TLS ClientHello may arrive; no HTTP request bytes.
            if buf[..n].windows(4).any(|w| w == b"POST") {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    let url = url::Url::parse(&format!("https://localhost:{port}/v1/logs")).unwrap();
    let pin = marmot_observability::pin_with(url, true, Duration::from_secs(5), |_, _| async {
        Ok(vec![std::net::IpAddr::from([127, 0, 0, 1])])
    })
    .await
    .unwrap();
    let client = pin
        .build_client_with_timeouts(Duration::from_secs(30), Duration::from_secs(30))
        .unwrap();
    let request = client.post(pin.url().clone()).body("audit body");
    let switch = async {
        accepted.notified().await;
        set_network_policy(required_through("127.0.0.1:9".parse().unwrap())).unwrap();
    };
    let (sent, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(pin.send(request), switch)
    })
    .await
    .expect("a held collector request must end when the policy changes");
    assert!(sent.is_err());
    assert_eq!(
        received.load(Ordering::SeqCst),
        0,
        "no request bytes left directly"
    );
}

/// A direct route chosen before a DNS lookup is chosen again when the policy
/// changes during the lookup: the client handed out goes through the new
/// proxy, not directly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_change_during_dns_chooses_the_route_again() {
    if in_child("a_policy_change_during_dns_chooses_the_route_again").await {
        return;
    }
    set_network_policy(NetworkPolicy::direct()).unwrap();
    let (entered_tx, entered) = tokio::sync::oneshot::channel::<()>();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let gate = Arc::new(std::sync::Mutex::new(Some((entered_tx, released))));
    let transport = crate::media::MediaTransportForTest::new(move |host, port| {
        let held = gate.lock().unwrap().take();
        Box::pin(async move {
            if let Some((entered, released)) = held {
                let _ = entered.send(());
                let _ = released.await;
            }
            public_media_resolver(host, port).await
        })
    });
    let setup = tokio::spawn(async move {
        transport
            .client("https://media.example/blob")
            .await
            .unwrap()
    });
    entered.await.unwrap();
    set_network_policy(required_through("127.0.0.1:9".parse().unwrap())).unwrap();
    // Correct cancellation may already have dropped the lookup.
    let _ = release.send(());
    let client = setup.await.unwrap();
    assert!(client.is_proxied(), "the new policy's route was not chosen");
    assert!(client.current().is_ok());
}

/// Off, then Required, then Off again: media works again on the same
/// transport with a client of the latest policy, not the first one's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn returning_to_off_gives_media_a_client_of_the_new_policy() {
    if in_child("returning_to_off_gives_media_a_client_of_the_new_policy").await {
        return;
    }
    set_network_policy(NetworkPolicy::direct()).unwrap();
    let transport = crate::media::MediaTransportForTest::new(public_media_resolver);
    let url = "https://media.example/blob";
    let first = transport.client(url).await.unwrap();
    assert!(!first.is_proxied());
    set_network_policy(required_through("127.0.0.1:9".parse().unwrap())).unwrap();
    assert!(transport.client(url).await.unwrap().is_proxied());
    set_network_policy(NetworkPolicy::direct()).unwrap();
    let again = transport.client(url).await.unwrap();
    assert!(!again.is_proxied());
    assert!(
        again.current().is_ok(),
        "the direct client must be usable again"
    );
    assert!(first.current().is_err(), "the first client stays retired");
}
