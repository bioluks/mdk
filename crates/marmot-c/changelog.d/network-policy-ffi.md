### Added

- Installation-wide network policy controls: `marmot_set_network_policy`, `marmot_load_network_policy`, `marmot_network_status`, and `marmot_check_network_policy`, with owned policy/status records and deep frees. Saved credentials are never returned; status reports only whether authentication is configured. Invalid policies return `MARMOT_STATUS_INVALID_ARGUMENT`; unreadable or uninstallable saved policies return `MARMOT_STATUS_NETWORK_POLICY_UNAVAILABLE`.

### Breaking changes

- The C ABI adds `MarmotNetworkMode`, `MarmotNetworkCheckOutcome`, `MarmotNetworkPolicy`, `MarmotNetworkPolicyInfo`, `MarmotNetworkStatus`, and `MARMOT_STATUS_NETWORK_POLICY_UNAVAILABLE`. Regenerate `marmot.h` and use the matching library.
