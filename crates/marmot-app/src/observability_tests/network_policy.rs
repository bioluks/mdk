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
                .env_remove("WN_SOCKS5_PROXY")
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
