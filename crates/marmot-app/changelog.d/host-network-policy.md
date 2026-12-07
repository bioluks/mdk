### Breaking changes

- `transport_nostr_adapter::network_proxy::nostr_builder` now installs and follows the process network policy instead of accepting a proxy snapshot. Use `set_network_policy` before constructing clients. `ProxyConfig` gains `tor_egress`.

### Added

- Hosts can install an Off/Required network policy before opening a runtime. MDK persists the non-secret policy in the installation's shared store and credentials in the platform keyring, and every process loads it before constructing clients. Unreadable policy or missing credentials fail closed.
- Explicit Tor egress enables Tor RESOLVE for HTTP destinations; MDK validates and pins the returned address. Generic SOCKS5 retains local resolve/vet/pin behavior.
- A bounded, candidate-only Tor connectivity check with typed outcomes.

### Changed

- Relay and HTTP clients follow the installed policy without falling back to direct under Required. Policy changes take effect after restart.
