### Breaking changes

- `transport_nostr_adapter::network_proxy::nostr_builder` takes an `IsolationScope` (the circuit-isolation scope of the client's connections) instead of a `Result<Option<Arc<ProxyConfig>>, &str>` proxy snapshot: routing now comes from the process network policy on each dial. Pass `IsolationScope::shared()` where one scope for all connections is wanted; set a proxy with `network_policy::set_network_policy` rather than handing one to the builder.
- `nostr_directory::HttpClientBuilder` is now `fn(reqwest::ClientBuilder, &url::Url) -> Result<(reqwest::ClientBuilder, bool), &'static str>`: it receives the request URL, so it can choose that URL's route, and returns whether the client is proxied (a proxied client must not pin locally resolved addresses).

### Added

- A host-set, live-switchable process network policy replaces the environment-only SOCKS5 snapshot: Off, Preferred (proxy while it answers, direct fallback for clearnet only) or Required (proxy or nothing), a numeric proxy endpoint, optional credentials, and per-account Tor circuit isolation. Changes apply to the next connection without a restart; open relay sockets, in-flight media, search, collector and NIP-11 requests, and cached media clients from the old route are retired, and sockets that fell back to direct under Preferred are retired once the proxy answers again.
- While a proxy is in use, `.onion` relays (`ws://` or `wss://`) and `.onion` Blossom servers (`http://` or `https://`) are admitted and dialed through it; without one they stay refused and are never resolved.

### Changed

- Under a proxy, MDK starts no DNS query of its own: HTTP (media, Open Ranking, collectors, NIP-11) hands hostnames to the proxy instead of resolving and pinning locally.
- The relay client's connect timeout scales with the route (3x under a proxy), so cold Tor circuits are not reported as dead relays. Other relay waits, such as the 5-second publish connect wait, are unchanged.
- Network modes and circuit isolation can also come from `WN_NETWORK_MODE` and `WN_SOCKS5_ISOLATE` until a host sets a policy.
