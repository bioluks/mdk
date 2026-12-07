//! Installation-wide network policy controls. Set the policy before opening
//! any client; changing an already installed policy requires process restart.

use marmot_app::{self, NetworkCheckOutcome, NetworkPolicy};
use transport_nostr_adapter::network_proxy::{Credentials, ProxyConfig};

use crate::MarmotKitError;

/// Whether outbound connections go direct or through a required SOCKS5 proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum NetworkModeFfi {
    Off,
    Required,
}

/// Host-supplied network policy. Credentials are write-only: both username
/// and password must be nonempty to enable authentication, or both empty for
/// an unauthenticated proxy. The endpoint must be a numeric IP and port.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct NetworkPolicyFfi {
    pub mode: NetworkModeFfi,
    pub proxy_endpoint: String,
    pub username: String,
    pub password: String,
    pub tor_egress: bool,
}

/// Installed policy without credentials. `authenticated` reports whether
/// credentials exist, never their values.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct NetworkStatusFfi {
    pub mode: NetworkModeFfi,
    pub proxy_endpoint: Option<String>,
    pub authenticated: bool,
    pub tor_egress: bool,
}

/// Candidate-only network check. A successful check does not attest the
/// proxy's broader egress policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum NetworkCheckOutcomeFfi {
    Off,
    InvalidCandidate,
    Tor,
    NotTor,
    ProxyUnreachable,
    Timeout,
    InvalidResponse,
}

impl From<NetworkCheckOutcome> for NetworkCheckOutcomeFfi {
    fn from(value: NetworkCheckOutcome) -> Self {
        match value {
            NetworkCheckOutcome::Off => Self::Off,
            NetworkCheckOutcome::InvalidCandidate => Self::InvalidCandidate,
            NetworkCheckOutcome::Tor => Self::Tor,
            NetworkCheckOutcome::NotTor => Self::NotTor,
            NetworkCheckOutcome::ProxyUnreachable => Self::ProxyUnreachable,
            NetworkCheckOutcome::Timeout => Self::Timeout,
            NetworkCheckOutcome::InvalidResponse => Self::InvalidResponse,
        }
    }
}

impl From<NetworkPolicy> for NetworkStatusFfi {
    fn from(value: NetworkPolicy) -> Self {
        match value {
            NetworkPolicy::Off => Self {
                mode: NetworkModeFfi::Off,
                proxy_endpoint: None,
                authenticated: false,
                tor_egress: false,
            },
            NetworkPolicy::Required { proxy, tor_egress } => Self {
                mode: NetworkModeFfi::Required,
                proxy_endpoint: Some(proxy.addr.to_string()),
                authenticated: proxy.credentials.is_some(),
                tor_egress,
            },
        }
    }
}

impl TryFrom<&NetworkPolicyFfi> for NetworkPolicy {
    type Error = MarmotKitError;

    fn try_from(value: &NetworkPolicyFfi) -> Result<Self, Self::Error> {
        let policy = match value.mode {
            NetworkModeFfi::Off => Self::Off,
            NetworkModeFfi::Required => {
                let addr = value.proxy_endpoint.parse().map_err(|_| {
                    invalid_policy("proxy endpoint must be a numeric IP address and nonzero port")
                })?;
                let credentials = match (value.username.is_empty(), value.password.is_empty()) {
                    (true, true) => None,
                    (false, false) => Some(Credentials {
                        username: value.username.clone().into(),
                        password: value.password.clone().into(),
                    }),
                    _ => {
                        return Err(invalid_policy(
                            "proxy username and password must both be empty or both be nonempty",
                        ));
                    }
                };
                Self::Required {
                    proxy: ProxyConfig {
                        addr,
                        credentials,
                        tor_egress: value.tor_egress,
                    },
                    tor_egress: value.tor_egress,
                }
            }
        };
        transport_nostr_adapter::network_proxy::validate_network_policy(&policy)
            .map_err(invalid_policy)?;
        Ok(policy)
    }
}

fn invalid_policy(details: &str) -> MarmotKitError {
    MarmotKitError::InvalidMessageDraft {
        details: format!("invalid network policy: {details}"),
    }
}

fn policy_error(error: marmot_app::AppError) -> MarmotKitError {
    match &error {
        marmot_app::AppError::Io(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
            invalid_policy(&error.to_string())
        }
        _ => MarmotKitError::KeystoreUnavailable {
            details: "network policy is unavailable".into(),
        },
    }
}

/// Validate and persist a policy, then install it in this process. Call before
/// constructing a client. Replacing a different installed policy requires a
/// restart; the saved policy is not changed when installation is refused.
#[uniffi::export]
pub fn set_network_policy(
    root_path: String,
    keychain_service: String,
    policy: NetworkPolicyFfi,
) -> Result<(), MarmotKitError> {
    let policy = NetworkPolicy::try_from(&policy)?;
    marmot_app::set_network_policy(&root_path, &keychain_service, &policy).map_err(policy_error)
}

/// Load the saved policy without installing it. `None` means no saved override
/// and the legacy environment fallback still applies. Credentials are never
/// returned; username and password are empty. Use `network_status` for the
/// `authenticated` credential-presence flag.
#[uniffi::export]
pub fn load_network_policy(
    root_path: String,
    keychain_service: String,
) -> Result<Option<NetworkPolicyFfi>, MarmotKitError> {
    marmot_app::load_network_policy(&root_path, &keychain_service)
        .map(|policy| policy.map(redacted_policy))
        .map_err(policy_error)
}

/// Report the installed/current process policy without exposing credentials.
/// This does not report whether any route is connected.
#[uniffi::export]
pub fn network_status() -> Result<NetworkStatusFfi, MarmotKitError> {
    transport_nostr_adapter::network_proxy::current_network_policy()
        .map(Into::into)
        .map_err(invalid_policy)
}

/// Probe a candidate without installing it or changing the current policy.
/// Off performs no I/O. A Required candidate uses only that proxy and never
/// falls back to a direct connection. This blocking network call must run off
/// the UI thread.
#[uniffi::export]
pub fn check_network_policy(policy: NetworkPolicyFfi) -> NetworkCheckOutcomeFfi {
    let Ok(policy) = NetworkPolicy::try_from(&policy) else {
        return NetworkCheckOutcomeFfi::InvalidCandidate;
    };
    if policy == NetworkPolicy::Off {
        return NetworkCheckOutcomeFfi::Off;
    }
    static RUNTIME: std::sync::LazyLock<tokio::runtime::Runtime> = std::sync::LazyLock::new(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("network check runtime")
    });
    let probe = marmot_app::check_network_policy(&policy);
    // block_in_place panics on a current-thread runtime, and this function's
    // own runtime is one. A caller already inside any runtime gets a worker.
    if tokio::runtime::Handle::try_current().is_ok() {
        return std::thread::scope(|scope| {
            scope
                .spawn(|| RUNTIME.block_on(probe))
                .join()
                .unwrap_or(marmot_app::NetworkCheckOutcome::InvalidResponse)
                .into()
        });
    }
    RUNTIME.block_on(probe).into()
}

fn redacted_policy(policy: NetworkPolicy) -> NetworkPolicyFfi {
    match policy {
        NetworkPolicy::Off => NetworkPolicyFfi {
            mode: NetworkModeFfi::Off,
            proxy_endpoint: String::new(),
            username: String::new(),
            password: String::new(),
            tor_egress: false,
        },
        NetworkPolicy::Required { proxy, tor_egress } => NetworkPolicyFfi {
            mode: NetworkModeFfi::Required,
            proxy_endpoint: proxy.addr.to_string(),
            username: String::new(),
            password: String::new(),
            tor_egress,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn required() -> NetworkPolicyFfi {
        NetworkPolicyFfi {
            mode: NetworkModeFfi::Required,
            proxy_endpoint: "127.0.0.1:1080".into(),
            username: String::new(),
            password: String::new(),
            tor_egress: false,
        }
    }

    #[test]
    fn required_policy_preserves_endpoint_and_tor_mode() {
        let mut input = required();
        input.tor_egress = true;
        let policy = NetworkPolicy::try_from(&input).unwrap();
        assert_eq!(
            policy,
            NetworkPolicy::Required {
                proxy: ProxyConfig {
                    addr: "127.0.0.1:1080".parse().unwrap(),
                    credentials: None,
                    tor_egress: true,
                },
                tor_egress: true,
            }
        );
    }

    #[test]
    fn credentials_convert_without_appearing_in_status() {
        let mut input = required();
        input.username = "user".into();
        input.password = "private-password".into();
        let policy = NetworkPolicy::try_from(&input).unwrap();
        let status = NetworkStatusFfi::from(policy);
        assert!(status.authenticated);
        assert_eq!(status.proxy_endpoint.as_deref(), Some("127.0.0.1:1080"));
        assert!(!format!("{status:?}").contains("private-password"));
        let loaded = redacted_policy(NetworkPolicy::try_from(&input).unwrap());
        assert_eq!(loaded.username, "");
        assert_eq!(loaded.password, "");
    }

    #[test]
    fn partial_credentials_are_rejected_without_echoing_secrets() {
        let mut input = required();
        input.username = "private-user".into();
        input.password = "private-password".into();
        input.password.clear();
        let error = NetworkPolicy::try_from(&input).unwrap_err();
        let MarmotKitError::InvalidMessageDraft { details } = error else {
            panic!("expected invalid network policy");
        };
        assert!(!details.contains("private-user"));
    }

    #[test]
    fn malformed_endpoints_and_zero_ports_are_invalid() {
        for endpoint in ["proxy.example:1080", "127.0.0.1:0", ""] {
            let mut input = required();
            input.proxy_endpoint = endpoint.into();
            assert!(matches!(
                NetworkPolicy::try_from(&input),
                Err(MarmotKitError::InvalidMessageDraft { .. })
            ));
        }
    }

    #[test]
    fn off_discards_unused_fields_and_has_no_route_state() {
        let input = NetworkPolicyFfi {
            mode: NetworkModeFfi::Off,
            proxy_endpoint: "invalid".into(),
            username: "unused".into(),
            password: "unused".into(),
            tor_egress: true,
        };
        assert_eq!(NetworkPolicy::try_from(&input).unwrap(), NetworkPolicy::Off);
        assert_eq!(
            NetworkStatusFfi::from(NetworkPolicy::Off),
            NetworkStatusFfi {
                mode: NetworkModeFfi::Off,
                proxy_endpoint: None,
                authenticated: false,
                tor_egress: false,
            }
        );
    }

    #[test]
    fn invalid_candidate_never_reaches_a_probe() {
        let mut input = required();
        input.proxy_endpoint = "invalid".into();
        assert_eq!(
            check_network_policy(input),
            NetworkCheckOutcomeFfi::InvalidCandidate
        );
        let mut input = NetworkPolicyFfi {
            mode: NetworkModeFfi::Off,
            ..required()
        };
        input.password = "unused".into();
        assert_eq!(check_network_policy(input), NetworkCheckOutcomeFfi::Off);
    }
}
