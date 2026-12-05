//! The process network policy: how every relay socket and HTTP request MDK
//! makes leaves the device.
//!
//! A host sets it with [`set_network_policy`] before it constructs a runtime,
//! and may change it later; each change advances a generation that relay
//! pools and HTTP clients compare before reusing a connection, so traffic
//! never keeps flowing on a route the user has turned off. Until a host sets
//! it, the policy comes once from the `WN_SOCKS5_*` environment, exactly as
//! before this API existed.
//!
//! Three modes, in SimpleX's terms:
//!
//! - [`ProxyMode::Off`]: direct connections, MDK's dial gate unchanged.
//! - [`ProxyMode::Preferred`]: through the proxy while it answers. When the
//!   proxy itself cannot be reached, clearnet destinations fall back to a
//!   direct connection and the route reports [`RouteState::Degraded`] until
//!   the proxy answers again. `.onion` destinations never fall back.
//! - [`ProxyMode::Required`]: through the proxy or not at all.
//!
//! Under a proxy, relay and HTTP hostnames are resolved by the proxy (SOCKS5
//! domain targets): MDK makes no DNS query of its own. IP-literal
//! destinations are still checked against the public-address gate here;
//! names the proxy resolves are the proxy's to vet, which for Tor means exit
//! policy.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use zeroize::Zeroizing;

/// Privacy-safe error for an invalid policy. Never names the values.
pub const CONFIG_ERROR: &str = "invalid SOCKS5 configuration: the proxy needs a numeric IP and nonzero port; a username and password must both be empty or both be 1..255 UTF-8 bytes without NUL";

/// How long a proxy that refused a connection is treated as down under
/// [`ProxyMode::Preferred`] before the next dial probes it again.
pub const PREFERRED_PROBE_INTERVAL: Duration = Duration::from_secs(30);

/// How strictly traffic is held to the proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProxyMode {
    /// Direct connections only.
    Off,
    /// Proxy while it answers; clearnet falls back to direct when it does not.
    Preferred,
    /// Proxy or nothing.
    Required,
}

/// RFC 1929 credentials, zeroized when released.
#[derive(Clone)]
pub struct Credentials {
    /// Username as 1..255 UTF-8 bytes without NUL.
    pub username: Zeroizing<String>,
    /// Password as 1..255 UTF-8 bytes without NUL.
    pub password: Zeroizing<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials(..)")
    }
}

/// One validated proxy endpoint.
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    /// Numeric proxy endpoint; never resolved through DNS.
    pub addr: SocketAddr,
    /// Fixed credentials. With [`NetworkPolicy::isolate_circuits`] set, these
    /// are ignored and every isolation scope gets its own random pair.
    pub credentials: Option<Credentials>,
}

/// The whole process policy, as a host sets it.
#[derive(Clone, Debug)]
pub struct NetworkPolicy {
    pub mode: ProxyMode,
    /// Required unless `mode` is [`ProxyMode::Off`].
    pub proxy: Option<ProxyConfig>,
    /// Give each isolation scope (an account, an anonymous one-off read, a
    /// media origin) its own random SOCKS5 username and password. Tor puts
    /// streams with different credentials on different circuits
    /// (`IsolateSOCKSAuth`, on by default), so two accounts never share a
    /// circuit. Separate circuits can still happen to pick the same exit;
    /// this prevents circuit sharing, not exit reuse.
    pub isolate_circuits: bool,
}

impl NetworkPolicy {
    /// Direct connections.
    pub const fn direct() -> Self {
        Self {
            mode: ProxyMode::Off,
            proxy: None,
            isolate_circuits: false,
        }
    }

    /// Check field combinations and lengths. Never echoes a value.
    pub fn validate(&self) -> Result<(), &'static str> {
        match (&self.mode, &self.proxy) {
            (ProxyMode::Off, _) => Ok(()),
            (_, None) => Err(CONFIG_ERROR),
            (_, Some(proxy)) => {
                if proxy.addr.port() == 0 || proxy.addr.ip().is_unspecified() {
                    return Err(CONFIG_ERROR);
                }
                match &proxy.credentials {
                    Some(credentials) => {
                        check_credential(&credentials.username)?;
                        check_credential(&credentials.password)
                    }
                    None => Ok(()),
                }
            }
        }
    }

    /// The proxy this policy routes through, if any.
    pub fn active_proxy(&self) -> Option<&ProxyConfig> {
        match self.mode {
            ProxyMode::Off => None,
            ProxyMode::Preferred | ProxyMode::Required => self.proxy.as_ref(),
        }
    }
}

fn check_credential(value: &str) -> Result<(), &'static str> {
    if (1..=255).contains(&value.len()) && !value.as_bytes().contains(&0) {
        Ok(())
    } else {
        Err(CONFIG_ERROR)
    }
}

/// Parse a host-entered numeric endpoint such as `192.168.1.20:9050` or
/// `[fd00::2]:9050`. Hostnames are refused: resolving one would itself be a
/// DNS query made before the proxy is in place.
pub fn parse_proxy_endpoint(endpoint: &str) -> Result<SocketAddr, &'static str> {
    endpoint
        .parse::<SocketAddr>()
        .ok()
        .filter(|addr| addr.port() != 0 && !addr.ip().is_unspecified())
        .ok_or(CONFIG_ERROR)
}

/// Build credentials from two strings: both empty means none.
pub fn credentials(
    username: Zeroizing<String>,
    password: Zeroizing<String>,
) -> Result<Option<Credentials>, &'static str> {
    if username.is_empty() && password.is_empty() {
        return Ok(None);
    }
    check_credential(&username)?;
    check_credential(&password)?;
    Ok(Some(Credentials { username, password }))
}

/// The route the last connections actually took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteState {
    /// Mode is off: direct connections.
    Direct,
    /// A proxy is configured and nothing has dialed through it yet.
    Pending,
    /// The last proxied dial reached the proxy.
    Proxied,
    /// Preferred mode fell back to direct connections because the proxy did
    /// not answer.
    Degraded,
    /// Required mode: the proxy did not answer, so nothing connects.
    Blocked,
}

/// A snapshot of the policy plus how it is behaving.
#[derive(Clone, Debug)]
pub struct NetworkStatus {
    pub mode: ProxyMode,
    pub proxy: Option<SocketAddr>,
    pub authenticated: bool,
    pub isolate_circuits: bool,
    pub route: RouteState,
    /// Increments with every policy change.
    pub generation: u64,
    /// Whether a host set this policy, rather than the environment.
    pub host_configured: bool,
}

struct Installed {
    policy: Arc<NetworkPolicy>,
    host_configured: bool,
}

struct State {
    installed: RwLock<Option<Result<Installed, &'static str>>>,
    route: AtomicU8,
    /// While `Some`, Preferred mode skips the proxy until this instant.
    proxy_down_until: RwLock<Option<Instant>>,
}

static STATE: State = State {
    installed: RwLock::new(None),
    route: AtomicU8::new(ROUTE_UNSET),
    proxy_down_until: RwLock::new(None),
};

/// The policy generation, and a wake-up for everything holding sockets opened
/// under an older one.
static GENERATION: LazyLock<watch::Sender<u64>> = LazyLock::new(|| watch::Sender::new(0));

/// The Preferred recovery epoch: see [`recovery_epoch`].
static RECOVERY: LazyLock<watch::Sender<u64>> = LazyLock::new(|| watch::Sender::new(0));

/// How many Preferred cooldowns have begun; part of [`route_token`].
static COOLDOWNS: LazyLock<watch::Sender<u64>> = LazyLock::new(|| watch::Sender::new(0));

const ROUTE_UNSET: u8 = u8::MAX;

fn route_code(route: RouteState) -> u8 {
    match route {
        RouteState::Direct => 0,
        RouteState::Pending => 1,
        RouteState::Proxied => 2,
        RouteState::Degraded => 3,
        RouteState::Blocked => 4,
    }
}

fn route_from_code(code: u8, policy: &NetworkPolicy) -> RouteState {
    match code {
        0 => RouteState::Direct,
        2 => RouteState::Proxied,
        3 => RouteState::Degraded,
        4 => RouteState::Blocked,
        _ if policy.active_proxy().is_none() => RouteState::Direct,
        _ => RouteState::Pending,
    }
}

fn read_env(name: &str) -> Result<Zeroizing<String>, &'static str> {
    match std::env::var(name) {
        Ok(value) => Ok(Zeroizing::new(value)),
        Err(std::env::VarError::NotPresent) => Ok(Zeroizing::new(String::new())),
        Err(std::env::VarError::NotUnicode(_)) => Err(CONFIG_ERROR),
    }
}

/// The policy `WN_SOCKS5_PROXY`, `WN_SOCKS5_USERNAME`, `WN_SOCKS5_PASSWORD`
/// and `WN_NETWORK_MODE` (`off`, `preferred`, `required`; default `required`
/// when a proxy is set, `off` otherwise) describe, read through `read_env`.
fn policy_from_env(
    read_env: impl Fn(&str) -> Result<Zeroizing<String>, &'static str>,
) -> Result<NetworkPolicy, &'static str> {
    // An explicit Off is honoured before any proxy setting is read: a stale
    // endpoint or credentials must not stop a deliberate direct policy.
    let mode = read_env("WN_NETWORK_MODE")?;
    if mode.as_str() == "off" {
        return Ok(NetworkPolicy::direct());
    }
    let endpoint = read_env("WN_SOCKS5_PROXY")?;
    let credentials = credentials(
        read_env("WN_SOCKS5_USERNAME")?,
        read_env("WN_SOCKS5_PASSWORD")?,
    )?;
    let isolate = matches!(
        read_env("WN_SOCKS5_ISOLATE")?.as_str(),
        "1" | "true" | "yes"
    );
    // The mode first: Required or Preferred without a proxy is a mistake to
    // refuse, never a reason to go direct.
    let mode = match mode.as_str() {
        "" if endpoint.is_empty() => ProxyMode::Off,
        "" | "required" => ProxyMode::Required,
        "preferred" => ProxyMode::Preferred,
        _ => return Err(CONFIG_ERROR),
    };
    if endpoint.is_empty() {
        return if mode == ProxyMode::Off && credentials.is_none() {
            Ok(NetworkPolicy::direct())
        } else {
            Err(CONFIG_ERROR)
        };
    }
    Ok(NetworkPolicy {
        mode,
        proxy: Some(ProxyConfig {
            addr: parse_proxy_endpoint(&endpoint)?,
            credentials,
        }),
        isolate_circuits: isolate,
    })
}

fn installed() -> Result<(Arc<NetworkPolicy>, bool), &'static str> {
    {
        let guard = STATE
            .installed
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(installed) = guard.as_ref() {
            return installed
                .as_ref()
                .map(|installed| (installed.policy.clone(), installed.host_configured))
                .map_err(|error| *error);
        }
    }
    let mut guard = STATE
        .installed
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let installed = guard.get_or_insert_with(|| {
        policy_from_env(read_env).map(|policy| Installed {
            policy: Arc::new(policy),
            host_configured: false,
        })
    });
    installed
        .as_ref()
        .map(|installed| (installed.policy.clone(), installed.host_configured))
        .map_err(|error| *error)
}

/// The current policy. An invalid environment stays an error until a host
/// sets a valid policy; it never silently becomes direct.
pub fn current_policy() -> Result<Arc<NetworkPolicy>, &'static str> {
    installed().map(|(policy, _)| policy)
}

/// The current generation. Clients built under an older generation must not
/// be reused.
pub fn generation() -> u64 {
    *GENERATION.borrow()
}

/// The policy and the generation it belongs to, read together, so a client
/// built from this policy and cached under this generation is never one
/// policy behind. [`set_network_policy`] bumps the generation while it still
/// holds the policy lock.
pub fn snapshot() -> Result<(Arc<NetworkPolicy>, u64), &'static str> {
    // Installs the environment policy on first use.
    installed()?;
    let guard = STATE
        .installed
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let generation = generation();
    let installed = guard
        .as_ref()
        .ok_or(CONFIG_ERROR)?
        .as_ref()
        .map_err(|error| *error)?;
    Ok((installed.policy.clone(), generation))
}

/// A receiver that changes with every policy change. Relay pools await it to
/// drop sockets opened under the old route.
pub fn subscribe() -> watch::Receiver<u64> {
    GENERATION.subscribe()
}

/// Replace the process policy. Every relay pool and HTTP client built under
/// the previous policy is retired: pools reconnect through the new route and
/// cached HTTP clients are rebuilt. Returns the new generation.
pub fn set_network_policy(policy: NetworkPolicy) -> Result<u64, &'static str> {
    policy.validate()?;
    {
        let mut guard = STATE
            .installed
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(Ok(Installed {
            policy: Arc::new(policy),
            host_configured: true,
        }));
        *STATE
            .proxy_down_until
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        STATE.route.store(ROUTE_UNSET, Ordering::Release);
        // Bump while the policy lock is held: a reader that sees the new
        // policy never pairs it with the old generation.
        let mut generation = 0;
        GENERATION.send_modify(|value| {
            *value += 1;
            generation = *value;
        });
        Ok(generation)
    }
}

/// Scale a network wait for the current route. A Tor circuit takes several
/// seconds to build, so budgets sized for direct connections would report a
/// healthy proxied relay as dead.
pub fn scaled_wait(direct: Duration) -> Duration {
    match current_policy() {
        Ok(policy) => scaled_wait_for(&policy, direct),
        Err(_) => direct,
    }
}

/// [`scaled_wait`] under `policy` rather than the live one.
pub fn scaled_wait_for(policy: &NetworkPolicy, direct: Duration) -> Duration {
    if policy.active_proxy().is_some() {
        direct.saturating_mul(PROXY_WAIT_FACTOR)
    } else {
        direct
    }
}

/// How much longer proxied waits are than direct ones.
pub const PROXY_WAIT_FACTOR: u32 = 3;

/// The policy and its observed route.
pub fn status() -> Result<NetworkStatus, &'static str> {
    // Installs the environment policy on first use.
    installed()?;
    // Every field from one installed policy: a change takes the write lock,
    // so none of them can come from the next one.
    let guard = STATE
        .installed
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let installed = guard
        .as_ref()
        .ok_or(CONFIG_ERROR)?
        .as_ref()
        .map_err(|error| *error)?;
    let policy = &installed.policy;
    let host_configured = installed.host_configured;
    let generation = generation();
    let proxy = policy.active_proxy();
    Ok(NetworkStatus {
        mode: policy.mode,
        proxy: proxy.map(|proxy| proxy.addr),
        authenticated: proxy.is_some_and(|proxy| proxy.credentials.is_some()),
        isolate_circuits: policy.isolate_circuits && proxy.is_some(),
        route: route_from_code(STATE.route.load(Ordering::Acquire), policy),
        generation,
        host_configured,
    })
}

/// Record how a dial under `generation` went, for [`status`]. An observation
/// from a policy that has since been replaced is dropped: it describes a
/// route the status no longer reports.
pub fn record_route(generation: u64, route: RouteState) {
    let _guard = STATE
        .installed
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if self::generation() == generation {
        STATE.route.store(route_code(route), Ordering::Release);
    }
}

/// Whether the host named is a Tor onion service (`.onion`, any case,
/// trailing root dot allowed).
pub fn is_onion_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host.len() > ".onion".len()
        && host
            .get(host.len() - ".onion".len()..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".onion"))
}

/// Where one connection should go.
#[derive(Clone, Debug)]
pub enum Route {
    /// Connect directly.
    Direct,
    /// Connect directly because Preferred's proxy is in cooldown. Only valid
    /// for the [`recovery_epoch`] it was chosen in: retire it when that moves.
    Fallback,
    /// Connect through this proxy, with these credentials (if any).
    Proxy {
        addr: SocketAddr,
        credentials: Option<Credentials>,
        /// Preferred mode may retry directly if the proxy does not answer.
        fallback_direct: bool,
    },
    /// Refuse: Required mode for a destination the proxy cannot carry, an
    /// onion host without a proxy, or an invalid policy.
    Refuse(&'static str),
}

/// Why a connection was refused, safe to show.
pub const ONION_NEEDS_PROXY: &str = "onion destinations need a Tor SOCKS5 proxy";

/// The isolation scope of a connection. With circuit isolation on, each scope
/// gets its own credentials and so its own Tor circuit.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IsolationScope(String);

impl IsolationScope {
    /// One account's relay traffic.
    pub fn account(account: &str) -> Self {
        Self(format!("account:{account}"))
    }

    /// Anonymous traffic that must not share a circuit with any account:
    /// directory reads, moderation reports, onboarding probes, collectors.
    pub fn anonymous(label: &str) -> Self {
        Self(format!("anon:{label}"))
    }

    /// One account's anonymous traffic (its unauthenticated group writes and
    /// read-backs): a circuit of its own, shared with neither the account's
    /// authenticated traffic nor any other account's anonymous traffic.
    pub fn account_anonymous(account: &str, label: &str) -> Self {
        Self(format!("account-anon:{account}:{label}"))
    }

    /// A one-off scope no other connection shares: a signed inspection, a
    /// connection check.
    pub fn ephemeral() -> Self {
        let mut bytes = [0u8; 12];
        getrandom::fill(&mut bytes).expect("OS randomness");
        Self(format!("once:{}", hex::encode(bytes)))
    }

    /// The process-wide default scope.
    pub fn shared() -> Self {
        Self("shared".to_owned())
    }
}

/// Scopes whose credentials are kept. Past this, the least recently minted
/// scope is forgotten; its next connection gets fresh credentials and so a
/// fresh circuit, which only ever isolates more.
const MAX_ISOLATION_SCOPES: usize = 512;

/// Stable per-process random credentials for `scope`. Values are random so
/// that the proxy learns nothing from them, and stay fixed for the scope's
/// lifetime in this process (and this policy generation) so its streams keep
/// one circuit.
fn isolation_credentials(scope: &IsolationScope) -> Credentials {
    // A one-off scope is never seen again: mint without remembering it.
    if scope.0.starts_with("once:") {
        return random_credentials();
    }
    use std::collections::{HashMap, VecDeque};
    use std::sync::Mutex;
    struct Minted {
        generation: u64,
        credentials: HashMap<IsolationScope, Credentials>,
        order: VecDeque<IsolationScope>,
    }
    static MINTED: LazyLock<Mutex<Minted>> = LazyLock::new(|| {
        Mutex::new(Minted {
            generation: 0,
            credentials: HashMap::new(),
            order: VecDeque::new(),
        })
    });
    let generation = generation();
    let mut minted = MINTED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if minted.generation != generation {
        minted.generation = generation;
        minted.credentials.clear();
        minted.order.clear();
    }
    if let Some(credentials) = minted.credentials.get(scope) {
        return credentials.clone();
    }
    if minted.order.len() >= MAX_ISOLATION_SCOPES
        && let Some(oldest) = minted.order.pop_front()
    {
        minted.credentials.remove(&oldest);
    }
    let credentials = random_credentials();
    minted.order.push_back(scope.clone());
    minted
        .credentials
        .insert(scope.clone(), credentials.clone());
    credentials
}

fn random_credentials() -> Credentials {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).expect("OS randomness");
    let token = hex::encode(bytes);
    Credentials {
        username: Zeroizing::new(format!("wn-{}", &token[..16])),
        password: Zeroizing::new(token[16..].to_owned()),
    }
}

fn proxy_marked_down() -> bool {
    STATE
        .proxy_down_until
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_some_and(|until| Instant::now() < until)
}

/// Under Preferred mode, skip the proxy of `generation` for
/// [`PREFERRED_PROBE_INTERVAL`]. The failure counts only if it was seen
/// under the current policy and the recovery epoch its attempt started in
/// (`epoch`): one that loses a race to a dial that reached the proxy says
/// nothing about the recovered proxy and is dropped. Returns whether the
/// cooldown is now in force. Entering a cooldown advances
/// [`route_token`], so HTTP clients chosen for the proxy are rebuilt.
pub fn mark_proxy_unreachable(generation: u64, epoch: u64) -> bool {
    let _guard = STATE
        .installed
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if self::generation() != generation || recovery_epoch() != epoch {
        return false;
    }
    let mut down = STATE
        .proxy_down_until
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let entering = down.is_none_or(|until| Instant::now() >= until);
    *down = Some(Instant::now() + PREFERRED_PROBE_INTERVAL);
    if entering {
        COOLDOWNS.send_modify(|count| *count += 1);
    }
    true
}

/// The proxy of `generation` answered: stop skipping it. Ending a cooldown
/// advances [`recovery_epoch`], which retires what fell back to direct. It
/// takes the policy lock for writing, like a policy change, so a socket write
/// made under [`RouteHold`] is wholly before or wholly after it.
pub fn mark_proxy_reachable(generation: u64) {
    let _guard = STATE
        .installed
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if self::generation() == generation
        && STATE
            .proxy_down_until
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .is_some()
    {
        RECOVERY.send_modify(|epoch| *epoch += 1);
        // No new dial falls back now: drop `Degraded` until a dial records
        // how it went (a refusal is not a successful connection).
        STATE.route.store(ROUTE_UNSET, Ordering::Release);
    }
}

/// Holds off policy changes and Preferred recovery while a socket checks its
/// route and writes: nothing written under a hold can land after the change
/// that retired its route has returned. Hold it only around non-blocking
/// work (a single poll), never across an await.
pub struct RouteHold {
    _guard: std::sync::RwLockReadGuard<'static, Option<Result<Installed, &'static str>>>,
}

/// Take a [`RouteHold`].
pub fn hold_route() -> RouteHold {
    RouteHold {
        _guard: STATE
            .installed
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    }
}

/// Whether a policy change could install right now, that is, no
/// [`RouteHold`] is held. For tests of the hold.
#[cfg(any(test, feature = "test-support"))]
pub fn route_change_could_install_now() -> bool {
    STATE.installed.try_write().is_ok()
}

/// Advances each time Preferred's proxy answers again after a cooldown.
/// Connections that went direct under that cooldown ([`Route::Fallback`])
/// belong to the epoch they started in and are retired when it moves.
pub fn recovery_epoch() -> u64 {
    *RECOVERY.borrow()
}

/// A receiver that changes with every [`recovery_epoch`] advance.
pub fn subscribe_recovery() -> watch::Receiver<u64> {
    RECOVERY.subscribe()
}

/// Identifies the route an HTTP client was chosen for: the policy
/// generation, plus a count of Preferred's route switches (each cooldown
/// entered and each recovery). A client chosen under one token is retired
/// once it moves: a fallback client when the proxy answers again, a proxied
/// one when Preferred stops asking the proxy.
pub fn route_token() -> (u64, u64) {
    (generation(), recovery_epoch() + *COOLDOWNS.borrow())
}

/// Resolves once [`route_token`] no longer equals `token`.
pub async fn route_moved(token: (u64, u64)) {
    let mut generations = subscribe();
    let mut recoveries = subscribe_recovery();
    let mut cooldowns = COOLDOWNS.subscribe();
    while route_token() == token {
        tokio::select! {
            changed = generations.changed() => if changed.is_err() { return },
            changed = recoveries.changed() => if changed.is_err() { return },
            changed = cooldowns.changed() => if changed.is_err() { return },
        }
    }
}

/// Decide the route for one connection to `host` under the live policy.
pub fn route_for(host: &str, scope: &IsolationScope) -> Route {
    match snapshot() {
        Ok((policy, _)) => route_live(&policy, host, scope),
        Err(error) => Route::Refuse(error),
    }
}

/// The route under `policy`, the live policy (from [`snapshot`]), applying
/// Preferred's cooldown: while its proxy is marked down, clearnet falls back
/// to direct without asking it. Records nothing: only relay dials update
/// [`status`].
pub fn route_live(policy: &NetworkPolicy, host: &str, scope: &IsolationScope) -> Route {
    match route_with(policy, host, scope) {
        Route::Proxy {
            fallback_direct: true,
            ..
        } if proxy_marked_down() => Route::Fallback,
        route => route,
    }
}

/// The route for `host` under `policy` alone: no process state (the live
/// cooldown belongs to the live policy, applied by [`route_for`]). A proxy
/// mode with no proxy is refused, never routed direct.
pub fn route_with(policy: &NetworkPolicy, host: &str, scope: &IsolationScope) -> Route {
    let onion = is_onion_host(host);
    let Some(proxy) = policy.active_proxy() else {
        return if policy.mode != ProxyMode::Off {
            Route::Refuse(CONFIG_ERROR)
        } else if onion {
            Route::Refuse(ONION_NEEDS_PROXY)
        } else {
            Route::Direct
        };
    };
    let credentials = if policy.isolate_circuits {
        Some(isolation_credentials(scope))
    } else {
        proxy.credentials.clone()
    };
    Route::Proxy {
        addr: proxy.addr,
        credentials,
        fallback_direct: policy.mode == ProxyMode::Preferred && !onion,
    }
}

/// Whether a SOCKS5 failure means the proxy itself is unreachable (so
/// Preferred mode may fall back), as opposed to the proxy refusing or failing
/// to reach the destination (which must not fall back: the destination
/// would learn our address exactly when the proxy judged it unreachable).
pub fn is_proxy_unreachable(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::TimedOut
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(mode: ProxyMode, isolate: bool) -> NetworkPolicy {
        NetworkPolicy {
            mode,
            proxy: Some(ProxyConfig {
                addr: "192.168.1.20:9050".parse().unwrap(),
                credentials: None,
            }),
            isolate_circuits: isolate,
        }
    }

    #[test]
    fn a_proxy_mode_without_a_proxy_is_refused_never_direct() {
        for mode in [ProxyMode::Preferred, ProxyMode::Required] {
            let policy = NetworkPolicy {
                mode,
                proxy: None,
                isolate_circuits: false,
            };
            for host in ["relay.example", "abc.onion"] {
                assert!(
                    matches!(
                        route_with(&policy, host, &IsolationScope::shared()),
                        Route::Refuse(CONFIG_ERROR)
                    ),
                    "{mode:?} {host}"
                );
            }
        }
    }

    #[test]
    fn endpoints_must_be_numeric_with_a_port() {
        for ok in ["127.0.0.1:9050", "192.168.1.20:9050", "[fd00::2]:9150"] {
            assert!(parse_proxy_endpoint(ok).is_ok(), "{ok}");
        }
        for bad in [
            "localhost:9050",
            "tor.lan:9050",
            "socks5://127.0.0.1:9050",
            "127.0.0.1:0",
            "0.0.0.0:9050",
            "127.0.0.1",
            " 127.0.0.1:9050",
        ] {
            assert!(parse_proxy_endpoint(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn onion_hosts_are_recognized_exactly() {
        for onion in ["abc.onion", "ABC.ONION", "sub.abc.onion", "abc.onion."] {
            assert!(is_onion_host(onion), "{onion}");
        }
        for not in [
            "onion",
            ".onion",
            "abc.onion.example",
            "abconion",
            "example.com",
        ] {
            assert!(!is_onion_host(not), "{not}");
        }
    }

    #[test]
    fn off_mode_dials_clearnet_and_refuses_onion() {
        let policy = NetworkPolicy::direct();
        let scope = IsolationScope::shared();
        assert!(matches!(
            route_with(&policy, "relay.example", &scope),
            Route::Direct
        ));
        assert!(matches!(
            route_with(&policy, "abc.onion", &scope),
            Route::Refuse(ONION_NEEDS_PROXY)
        ));
    }

    #[test]
    fn required_mode_never_falls_back() {
        let policy = proxy(ProxyMode::Required, false);
        let scope = IsolationScope::shared();
        for host in ["relay.example", "abc.onion", "1.1.1.1"] {
            match route_with(&policy, host, &scope) {
                Route::Proxy {
                    fallback_direct, ..
                } => assert!(!fallback_direct, "{host}"),
                other => panic!("{host}: {other:?}"),
            }
        }
    }

    #[test]
    fn preferred_mode_falls_back_for_clearnet_only() {
        let policy = proxy(ProxyMode::Preferred, false);
        let scope = IsolationScope::shared();
        assert!(matches!(
            route_with(&policy, "relay.example", &scope),
            Route::Proxy {
                fallback_direct: true,
                ..
            }
        ));
        assert!(matches!(
            route_with(&policy, "abc.onion", &scope),
            Route::Proxy {
                fallback_direct: false,
                ..
            }
        ));
    }

    #[test]
    fn isolation_gives_each_scope_its_own_stable_credentials() {
        let policy = proxy(ProxyMode::Required, true);
        let creds = |scope: &IsolationScope| match route_with(&policy, "relay.example", scope) {
            Route::Proxy {
                credentials: Some(credentials),
                ..
            } => (
                credentials.username.to_string(),
                credentials.password.to_string(),
            ),
            other => panic!("{other:?}"),
        };
        let alice = IsolationScope::account("alice");
        let bob = IsolationScope::account("bob");
        assert_eq!(creds(&alice), creds(&alice));
        assert_ne!(creds(&alice), creds(&bob));
        assert_ne!(
            creds(&alice),
            creds(&IsolationScope::anonymous("directory"))
        );
        // Each account's anonymous writes get a circuit of their own, apart
        // from its authenticated traffic and from another account's writes.
        let alice_publish = IsolationScope::account_anonymous("alice", "publish");
        let bob_publish = IsolationScope::account_anonymous("bob", "publish");
        assert_ne!(creds(&alice_publish), creds(&bob_publish));
        assert_ne!(creds(&alice_publish), creds(&alice));
        assert_ne!(
            creds(&alice_publish),
            creds(&IsolationScope::anonymous("publish"))
        );
        let (username, password) = creds(&alice);
        assert!(check_credential(&username).is_ok() && check_credential(&password).is_ok());
    }

    #[test]
    fn validation_rejects_incomplete_policies_without_echoing_values() {
        let mut policy = proxy(ProxyMode::Required, false);
        policy.proxy = None;
        assert_eq!(policy.validate(), Err(CONFIG_ERROR));
        let mut policy = proxy(ProxyMode::Preferred, false);
        policy.proxy.as_mut().unwrap().credentials = Some(Credentials {
            username: Zeroizing::new("u".into()),
            password: Zeroizing::new(String::new()),
        });
        assert_eq!(policy.validate(), Err(CONFIG_ERROR));
        assert!(NetworkPolicy::direct().validate().is_ok());
        let off_with_stale_proxy = NetworkPolicy {
            mode: ProxyMode::Off,
            ..proxy(ProxyMode::Required, false)
        };
        assert!(off_with_stale_proxy.validate().is_ok());
        assert!(off_with_stale_proxy.active_proxy().is_none());
    }

    #[test]
    fn credential_byte_limits_and_pairing() {
        let parse = |username: &str, password: &str| {
            credentials(
                Zeroizing::new(username.to_owned()),
                Zeroizing::new(password.to_owned()),
            )
        };
        assert!(parse("", "").unwrap().is_none());
        assert!(parse("u", "p").unwrap().is_some());
        assert!(parse(&"u".repeat(255), &"p".repeat(255)).is_ok());
        assert!(parse(&"é".repeat(127), "p").is_ok());
        for (username, password) in [("u", ""), ("", "p"), ("u\0", "p"), ("u", "p\0")] {
            assert!(parse(username, password).is_err());
        }
        assert!(parse(&"é".repeat(128), "p").is_err());
        assert!(parse("u", &"p".repeat(256)).is_err());
    }

    #[test]
    fn credentials_never_appear_in_debug_output() {
        let policy = NetworkPolicy {
            mode: ProxyMode::Required,
            proxy: Some(ProxyConfig {
                addr: "127.0.0.1:9050".parse().unwrap(),
                credentials: Some(Credentials {
                    username: Zeroizing::new("synthetic-username-sentinel".into()),
                    password: Zeroizing::new("synthetic-password-sentinel".into()),
                }),
            }),
            isolate_circuits: false,
        };
        let rendered = format!("{policy:?}");
        assert!(!rendered.contains("synthetic-username-sentinel"));
        assert!(!rendered.contains("synthetic-password-sentinel"));
    }

    /// The environment fallback never turns a requested proxy mode into a
    /// direct policy: Required or Preferred without an endpoint, or an
    /// unknown mode, is refused. An unconfigured environment stays direct.
    #[test]
    fn environment_proxy_modes_without_an_endpoint_are_refused() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| -> Result<Zeroizing<String>, &'static str> {
                Ok(Zeroizing::new(
                    pairs
                        .iter()
                        .find(|(key, _)| *key == name)
                        .map_or("", |(_, value)| value)
                        .to_owned(),
                ))
            }
        };
        let unset = policy_from_env(env(&[])).unwrap();
        assert_eq!(unset.mode, ProxyMode::Off);
        assert!(unset.active_proxy().is_none());
        assert!(policy_from_env(env(&[("WN_NETWORK_MODE", "off")])).is_ok());
        for mode in ["required", "preferred", "bogus"] {
            assert_eq!(
                policy_from_env(env(match mode {
                    "required" => &[("WN_NETWORK_MODE", "required")],
                    "preferred" => &[("WN_NETWORK_MODE", "preferred")],
                    _ => &[("WN_NETWORK_MODE", "bogus")],
                }))
                .err(),
                Some(CONFIG_ERROR),
                "{mode}"
            );
        }
        let required = policy_from_env(env(&[("WN_SOCKS5_PROXY", "127.0.0.1:9050")])).unwrap();
        assert_eq!(required.mode, ProxyMode::Required);
    }

    /// An explicit Off is direct whatever stale proxy settings remain.
    #[test]
    fn explicit_environment_off_ignores_stale_proxy_settings() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| -> Result<Zeroizing<String>, &'static str> {
                Ok(Zeroizing::new(
                    pairs
                        .iter()
                        .find(|(key, _)| *key == name)
                        .map_or("", |(_, value)| value)
                        .to_owned(),
                ))
            }
        };
        for stale in [
            &[
                ("WN_NETWORK_MODE", "off"),
                ("WN_SOCKS5_PROXY", "tor.lan:9050"),
            ][..],
            &[
                ("WN_NETWORK_MODE", "off"),
                ("WN_SOCKS5_USERNAME", "only-one"),
            ][..],
        ] {
            let policy = policy_from_env(env(stale)).unwrap();
            assert_eq!(policy.mode, ProxyMode::Off);
            assert!(policy.active_proxy().is_none());
        }
    }

    /// Preferred's cooldown bookkeeping, in a child process (it changes the
    /// process-wide policy): a failure that lost a race to a recovery is not
    /// counted, entering a cooldown moves the HTTP route token, and recovery
    /// clears `Degraded`.
    #[test]
    fn cooldown_follows_the_attempt_epoch_and_moves_the_route_token() {
        const CHILD: &str = "MDK_COOLDOWN_EPOCH_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "network_policy::tests::cooldown_follows_the_attempt_epoch_and_moves_the_route_token",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env_remove("WN_NETWORK_MODE")
                .env_remove("WN_SOCKS5_PROXY")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        set_network_policy(proxy(ProxyMode::Preferred, false)).unwrap();
        let generation = generation();
        let scope = IsolationScope::shared();
        // A dial starts probing, then another dial reaches the proxy first.
        let stale_epoch = recovery_epoch();
        assert!(mark_proxy_unreachable(generation, stale_epoch));
        let before_recovery = route_token();
        mark_proxy_reachable(generation);
        assert_ne!(route_token(), before_recovery, "recovery moves the token");
        // The late failure from before the recovery is not counted.
        assert!(!mark_proxy_unreachable(generation, stale_epoch));
        assert!(matches!(
            route_for("relay.example", &scope),
            Route::Proxy { .. }
        ));
        // A real failure in the current epoch starts the cooldown and moves
        // the token, so proxied HTTP clients are rebuilt for the fallback.
        let proxied = route_token();
        record_route(generation, RouteState::Degraded);
        assert!(mark_proxy_unreachable(generation, recovery_epoch()));
        assert_ne!(
            route_token(),
            proxied,
            "entering a cooldown moves the token"
        );
        assert!(matches!(
            route_for("relay.example", &scope),
            Route::Fallback
        ));
        assert_eq!(status().unwrap().route, RouteState::Degraded);
        // Recovery clears `Degraded`.
        mark_proxy_reachable(generation);
        assert_ne!(status().unwrap().route, RouteState::Degraded);
    }

    #[test]
    fn proxy_unreachable_classification() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::TimedOut,
            ErrorKind::HostUnreachable,
        ] {
            assert!(is_proxy_unreachable(&Error::from(kind)), "{kind:?}");
        }
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidData,
            ErrorKind::Other,
        ] {
            assert!(!is_proxy_unreachable(&Error::from(kind)), "{kind:?}");
        }
    }
}
