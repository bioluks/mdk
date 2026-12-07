//! Installation-wide network policy persistence. Non-secret settings live in
//! the shared root store; proxy credentials live in the platform keyring.

use std::path::Path;

use marmot_account::NetworkPolicySecrets;
use storage_sqlite::{SqliteSharedStorage, StoredNetworkPolicy};
use transport_nostr_adapter::network_proxy::{self as proxy, NetworkPolicy};

use crate::AppError;

const SHARED_DB_FILE: &str = "shared.sqlite3";

fn storage(root: &Path) -> Result<SqliteSharedStorage, AppError> {
    Ok(SqliteSharedStorage::open(root.join(SHARED_DB_FILE))?)
}

fn credential_id() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    hex::encode(bytes)
}

/// Read the saved policy without installing it. `None` means no override; the
/// legacy environment fallback still applies. Any unreadable row or missing
/// credential is an error, never direct mode.
pub fn load_network_policy(
    root: impl AsRef<Path>,
    keychain_service: &str,
) -> Result<Option<NetworkPolicy>, AppError> {
    let Some(stored) = storage(root.as_ref())?.network_policy()? else {
        return Ok(None);
    };
    policy_from_stored(&stored, keychain_service).map(Some)
}

fn policy_from_stored(
    stored: &StoredNetworkPolicy,
    keychain_service: &str,
) -> Result<NetworkPolicy, AppError> {
    let Some(endpoint) = &stored.proxy_endpoint else {
        return Ok(NetworkPolicy::Off);
    };
    let addr = endpoint.parse::<std::net::SocketAddr>().map_err(|_| {
        AppError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid saved proxy endpoint",
        ))
    })?;
    let credentials = match &stored.credential_id {
        Some(id) => {
            let (username, password) = NetworkPolicySecrets::new(keychain_service)?
                .read(id)?
                .ok_or_else(|| {
                    AppError::AccountHome(marmot_account::AccountHomeError::SecretStoreUnavailable(
                        "saved proxy credentials are unavailable".into(),
                    ))
                })?;
            Some(proxy::Credentials { username, password })
        }
        None => None,
    };
    let proxy = proxy::ProxyConfig {
        addr,
        credentials,
        tor_egress: stored.tor_egress,
    };
    let policy = NetworkPolicy::Required {
        proxy,
        tor_egress: stored.tor_egress,
    };
    proxy::validate_network_policy(&policy).map_err(config_error)?;
    Ok(policy)
}

/// Persist a policy before any runtime is opened, then install it in this
/// process. Replacing a policy requires a restart; a different installed
/// policy is rejected before the saved row changes.
pub fn set_network_policy(
    root: impl AsRef<Path>,
    keychain_service: &str,
    policy: &NetworkPolicy,
) -> Result<(), AppError> {
    let _guard = persist_lock();
    proxy::validate_network_policy(policy).map_err(config_error)?;
    if let Some(installed) = proxy::installed_network_policy()
        && installed.as_ref().map_err(|error| config_error(error))? != policy
    {
        return Err(config_error(
            "network policy already installed; restart to change it",
        ));
    }
    let root = root.as_ref();
    let storage = storage(root)?;
    let previous = storage.network_policy()?;
    let secrets = NetworkPolicySecrets::new(keychain_service)?;
    let (stored, new_id) = match policy {
        NetworkPolicy::Off => (
            StoredNetworkPolicy {
                proxy_endpoint: None,
                tor_egress: false,
                credential_id: None,
            },
            None,
        ),
        NetworkPolicy::Required { proxy, tor_egress } => {
            let id = proxy.credentials.as_ref().map(|_| credential_id());
            if let (Some(id), Some(credentials)) = (&id, &proxy.credentials) {
                secrets.write(id, &credentials.username, &credentials.password)?;
            }
            (
                StoredNetworkPolicy {
                    proxy_endpoint: Some(proxy.addr.to_string()),
                    tor_egress: *tor_egress,
                    credential_id: id.clone(),
                },
                id,
            )
        }
    };
    if let Err(error) = storage.set_network_policy(&stored) {
        if let Some(id) = new_id {
            let _ = secrets.clear(&id);
        }
        return Err(error.into());
    }
    if let Err(error) = proxy::set_network_policy(policy) {
        if let Some(id) = &new_id {
            let _ = secrets.clear(id);
        }
        if let Some(previous) = &previous {
            let _ = storage.set_network_policy(previous);
        }
        return Err(config_error(error));
    }
    if let Some(old) = previous.and_then(|stored| stored.credential_id)
        && new_id.as_ref() != Some(&old)
    {
        let _ = secrets.clear(&old);
    }
    Ok(())
}

/// Install the root's saved policy before constructing any client. No saved
/// override leaves the environment fallback intact.
pub fn install_network_policy(
    root: impl AsRef<Path>,
    keychain_service: &str,
) -> Result<(), AppError> {
    let _guard = persist_lock();
    if let Some(policy) = load_network_policy(root, keychain_service)? {
        proxy::set_network_policy(&policy).map_err(config_error)?;
    }
    Ok(())
}

pub(crate) fn config_error(detail: &'static str) -> AppError {
    AppError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        detail,
    ))
}

fn persist_lock() -> std::sync::MutexGuard<'static, ()> {
    static PERSIST: std::sync::Mutex<()> = std::sync::Mutex::new(());
    PERSIST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
