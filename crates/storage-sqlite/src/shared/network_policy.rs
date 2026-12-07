use super::SqliteSharedStorage;
use super::error::SharedSqliteResultExt;
use crate::base::connection::{CachedSql, retry_on_busy};
use crate::bool_i64;
use cgka_traits::storage::StorageResult;
use rusqlite::{OptionalExtension, params};

/// Installation-wide network policy override. This record contains no secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredNetworkPolicy {
    /// A validated, credential-free proxy endpoint. `None` means explicit Off.
    pub proxy_endpoint: Option<String>,
    /// Whether the required proxy provides Tor egress. Must be false for Off.
    pub tor_egress: bool,
    /// An opaque reference to credentials kept outside SQLite. Must be `None` for Off.
    pub credential_id: Option<String>,
}

impl SqliteSharedStorage {
    /// Reads the installation override. `None` means no override has been stored.
    pub fn network_policy(&self) -> StorageResult<Option<StoredNetworkPolicy>> {
        self.lock()?
            .query_row_cached(
                "SELECT proxy_endpoint, tor_egress, credential_id
                 FROM network_policy_settings WHERE id = 1",
                [],
                |row| {
                    Ok(StoredNetworkPolicy {
                        proxy_endpoint: row.get(0)?,
                        tor_egress: row.get(1)?,
                        credential_id: row.get(2)?,
                    })
                },
            )
            .optional()
            .storage()
    }

    /// Atomically replaces the installation's network policy override.
    ///
    /// The caller must validate the endpoint before passing it here and must never
    /// put credentials in it. Store only an opaque reference in `credential_id`.
    pub fn set_network_policy(&self, policy: &StoredNetworkPolicy) -> StorageResult<()> {
        retry_on_busy(|| {
            self.lock()?
                .execute_cached(
                    "INSERT INTO network_policy_settings (id, proxy_endpoint, tor_egress, credential_id)
                     VALUES (1, ?1, ?2, ?3)
                     ON CONFLICT(id) DO UPDATE SET
                        proxy_endpoint = excluded.proxy_endpoint,
                        tor_egress = excluded.tor_egress,
                        credential_id = excluded.credential_id",
                    params![
                        policy.proxy_endpoint.as_deref(),
                        bool_i64(policy.tor_egress),
                        policy.credential_id.as_deref(),
                    ],
                )
                .storage()?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::storage::StorageError;

    #[test]
    fn required_and_explicit_off_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.sqlite3");
        let storage = SqliteSharedStorage::open(&path).unwrap();
        assert_eq!(storage.network_policy().unwrap(), None);

        let required = StoredNetworkPolicy {
            proxy_endpoint: Some("socks5h://proxy.example:9050".into()),
            tor_egress: true,
            credential_id: Some("proxy-ref-1".into()),
        };
        storage.set_network_policy(&required).unwrap();
        storage.close().unwrap();
        let storage = SqliteSharedStorage::open(&path).unwrap();
        assert_eq!(storage.network_policy().unwrap(), Some(required));

        let off = StoredNetworkPolicy {
            proxy_endpoint: None,
            tor_egress: false,
            credential_id: None,
        };
        storage.set_network_policy(&off).unwrap();
        storage.close().unwrap();
        let storage = SqliteSharedStorage::open(&path).unwrap();
        assert_eq!(storage.network_policy().unwrap(), Some(off));
    }

    #[test]
    fn invalid_policy_shapes_leave_previous_policy_intact() {
        let storage = SqliteSharedStorage::in_memory().unwrap();
        let required = StoredNetworkPolicy {
            proxy_endpoint: Some("socks5h://proxy.example:1080".into()),
            tor_egress: false,
            credential_id: None,
        };
        storage.set_network_policy(&required).unwrap();
        for invalid in [
            StoredNetworkPolicy {
                proxy_endpoint: None,
                tor_egress: true,
                credential_id: None,
            },
            StoredNetworkPolicy {
                proxy_endpoint: None,
                tor_egress: false,
                credential_id: Some("proxy-ref-1".into()),
            },
            StoredNetworkPolicy {
                proxy_endpoint: Some(String::new()),
                tor_egress: false,
                credential_id: None,
            },
        ] {
            assert!(matches!(
                storage.set_network_policy(&invalid),
                Err(StorageError::Backend(message))
                    if message.contains(&rusqlite::ffi::SQLITE_CONSTRAINT_CHECK.to_string())
            ));
        }
        assert_eq!(storage.network_policy().unwrap(), Some(required));
    }

    #[test]
    fn network_policy_schema_rejects_non_singleton_id_and_non_boolean_egress() {
        let storage = SqliteSharedStorage::in_memory().unwrap();
        let conn = storage.lock().unwrap();
        for (id, tor_egress) in [(2, 0), (1, 2)] {
            let error = conn
                .execute(
                    "INSERT INTO network_policy_settings (id, proxy_endpoint, tor_egress)
                     VALUES (?1, 'socks5h://proxy.example:1080', ?2)",
                    params![id, tor_egress],
                )
                .unwrap_err();
            assert_eq!(
                error.sqlite_error().map(|error| error.extended_code),
                Some(rusqlite::ffi::SQLITE_CONSTRAINT_CHECK)
            );
        }
    }
}
