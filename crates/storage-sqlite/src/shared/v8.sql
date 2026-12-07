-- No row means no override; a NULL endpoint in the singleton means explicit Off.
CREATE TABLE network_policy_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    proxy_endpoint TEXT CHECK (proxy_endpoint IS NULL OR (typeof(proxy_endpoint) = 'text' AND length(proxy_endpoint) > 0)),
    tor_egress INTEGER NOT NULL CHECK (tor_egress IN (0, 1)),
    credential_id TEXT CHECK (credential_id IS NULL OR typeof(credential_id) = 'text'),
    CHECK (proxy_endpoint IS NOT NULL OR (tor_egress = 0 AND credential_id IS NULL))
);
