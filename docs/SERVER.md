# In-router VPN server (VPN servers and clients)

Full documentation in Russian: [`SERVER.ru.md`](SERVER.ru.md).

## UCI schema

Prohod's VPN server uses `config server '<name>'` and `config server_client '<name>'` (child `option server '<name>'`) — never `config section`, which is already a traffic routing rule.

- `server`: `enabled` (`0` default, draft-safe), `protocol` (12 protocols: `vless`, `trojan`, `shadowsocks`, `hysteria2`, `tuic`, `vmess`, `anytls`, `mixed`, `http`, `socks`, `trusttunnel`, `mieru`), `listen` (`0.0.0.0`), `listen_port`, `open_firewall` (`1`), `listen_interfaces`, `public_address`, `security` (`none`/`tls`/`reality` where allowed per protocol), `tls_server_name`, custom `tls_certificate_path`/`tls_key_path` (else self-signed ECDSA P-256 under `/etc/prohod/certs/<section>/`), `reality_*`, VLESS `flow` and `vless_encryption` (`none`/`native`/`xorpub`/`random`), SS `method` allowlist, TT `network` (`tcp`/`udp`/`tcp_udp`), mieru `transport`/`mtu`/`traffic_pattern`, `allow_anonymous` (only `mixed`/`http`/`socks` without enabled clients), `routing_mode` (`rules`/`direct`/`section`) and `routing_section`.
- `server_client`: `server`, `name` (login/username for user-based protocols), `enabled` (`1`), `uuid` (auto UUIDv4), `password` (auto strong base64url), `flow`, `routing_mode` and `routing_section` overrides.

## Lifecycle, routing, firewall, links

- `model.EnsureServerSecrets` runs at the start of `supervisor.prepare` and writes only missing values through ONE `uci.Edit` batch. A second pass reports zero changes and does not call `uci.Edit` (no reload loop). Existing private keys/passwords are never rotated; Reality and VLESS Encryption public keys are always derived from their private keys. VLESS Encryption uses 32-byte X25519 keys with the exact engine spec (`mlkem768x25519plus.<mode>.600s.<priv>` server, `...0rtt.<pub>` client). Diagnostic masking covers the new secrets.
- Enabled servers produce inbounds tagged `prohod-srv-<section>` plus dedicated route rules (per-client overrides match `auth_user`; `rules` mode clones section `rule_set` rules with `inbound` restricted to the server tag, then a catch-all fallback). Loop prevention uses the existing `route.default_mark` (`OutboundMark`).
- Firewall ports are aggregated per protocol into `dataplane.Intent.ServerPorts` and emitted as accept rules in an `input_servers` base chain of `inet ProhodTable` (`hook input`, priority `filter - 10`), never touching `/etc/config/firewall` UCI. No enabled open server ports means no new chain. Note that nftables `accept` in a base chain does not prevent later base chains (such as fw4's input chain policy drop) from running; `open_firewall = 0` leaves custom firewall handling to the user.
- `server_links` is a `Class: Read`, `InProcess: true` command (`server_links [server] [public_address]`), callable through existing ubus `prohod.run` under the read ACL (no ACL or `WRITE_COMMANDS` changes). It returns share URLs plus sing-box outbound JSON per client; `tt://` and `mierus://` links match engine decoders.
- LuCI module `view/prohod/servers.js` exports `createServersContent(section)`, `createServerClientsContent(clientSection, serverFilter?)`, `serverAdded(name)`, `clientAdded(name, server?)` and `openLinksModal(...)`. Coordinator wiring and tests are in `docs/SERVER.ru.md` and `src/podkop/tests/serversView.test.ts`.
