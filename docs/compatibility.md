# Compatibility With mihomo

Concord reads the configuration mihomo reads and aims to behave as mihomo does. This file lists where it does not:
deliberate differences, what is left out, and what is supported only in part.

## How Unsupported Input Is Handled

| Handling | When |
|---|---|
| The profile is rejected, and the built-in empty config runs instead, routing everything direct | The profile is wrong: an unknown or malformed rule, an illegal field, a reference to something that does not exist |
| The node is set aside with a warning | The node uses something Concord does not support, or its options cannot be built into a working node (a certificate that cannot be read, a malformed fingerprint pin, REALITY over `ws`). A group left empty by this, or whose selected node was set aside, refuses connections instead of falling back to another member; `empty-fallback` applies when given |
| The key is ignored with a warning | It does not change where traffic goes |
| The key is accepted with no effect and no warning | It only picks how mihomo does something that Concord does its own way, such as `geodata-mode`, `geox-url.geoip`, `geodata-loader`, `geosite-matcher`, `etag-support`, `tun.stack` and the TUN's `gso-max-size`, `recvmsgx`, `sendmsgx` and `processors-per-channel` |

A key that a node's type does not have in mihomo, such as `reality-opts` on `hysteria2` or `alpn` on `socks5`, is
ignored with a warning, as is a `smux` that is not a map. A number mihomo keeps without checking its range, such as
`mixed-port: 70000`, `dns.fake-ip-ttl: -1` or a negative `heartbeat-interval` on a node, is ignored with a warning
(`out_of_range` for the general, `dns` and `ntp` settings): a port leaves its listener closed and any other number takes
its default. A number that picks a protocol version, such as `version` on `snell`, is still refused. Warnings carry a
stable `code` and are returned by
`config.warnings`. Settings whose loss would change routing or
widen exposure are never ignored silently, and keys that name a server's identity (`fingerprint`, `certificate`,
`reality-opts`) are never dropped while the node keeps working.

A top-level, `dns`, `tun`, `sniffer`, `ntp`, `geox-url` or `profile` key that mihomo does not have is ignored with an
`unknown_key` warning, where mihomo ignores it silently. A key whose value defines a YAML anchor, such as
`rule-anchor:` holding `domain: &domain {...}` for rule providers to merge, is a template and is ignored silently, as in
mihomo; a key that only uses one, such as `copy: *domain`, is still unknown.

## Deliberate Differences

| Behaviour | mihomo | Concord |
|---|---|---|
| A node of an unsupported type, or one whose options cannot be built | The whole profile fails, or, for options checked when connecting, the node's connections fail | The node is set aside with a warning |
| `listeners`, `tunnels`, `ss-config`, `vmess-config` and `tuic-server` | Opened when the profile loads | Opened when the host starts the listeners, as with the ports, and closed when it stops them; `concord run` starts them at once. See Partial Support for what they serve |
| `external-controller-tls`, `-unix`, `-pipe`, `external-ui` and `external-doh-server` | Opened | Never opened; the host opens listeners through the API |
| `external-controller`, `secret` and `external-controller-cors` | Read from the profile | Read from the profile when Concord runs on its own (`concord run`). An app that embeds Concord sets them itself, and the profile's values are ignored with a warning |
| Dashboard changes in an app that embeds Concord | mihomo's embedded builds refuse `PUT`/`PATCH /configs`, `PATCH /rules/disable` and the geo update | Allowed, except `PUT /configs` and `tun` in `PATCH /configs`, which belong to the app; the app is told of every change so it stays in step |
| Dial retries | Up to 10 per connection within 5 s | None: one dial per connection, as sing-box does; a failed dial fails the connection. A smart group is the exception: after a node-level failure it redials up to two more of its members within the same 5 s, unless a selection holds it on one member |
| Hysteria2 `open_bi` on a stale cached QUIC session | Returns the `OpenStream()` error without clearing the cached session or retrying (`metacubex/sing-quic` `hysteria2/client.go:581-594`, matching `sagernet/sing-quic` `hysteria2/client.go:627-643`) | Forgets only that closed session and retries once within the remaining dial deadline (matching mihomo's Hysteria v1 permanent-error retry); no request bytes were sent before `open_bi` failed, and if the retry fails or the deadline is already spent the underlying `open_bi` error is returned |
| UDP routing | The first packet from a source decides the route for all its destinations | Each destination is routed by the rules; flows that reach one outbound share its session, so the external mapping stays endpoint-independent. Single-destination protocols such as plain VMess are the exception |
| Streams a client holds open on a `tuic` or `hysteria2` listener | No limit | 1024 in each direction at once; only streams open at the same time count, so a client that closes its streams opens any number over time |
| The certificate a `tuic` or `hysteria2` listener with neither `certificate` nor `private-key` signs for itself | A new one each time the listener is built, so a reload changes it | Kept across reloads under the listener's name, so a client that pinned it still connects |
| A name under a `hysteria2` `masquerade` directory that passes through a symlink, or a directory outside the home directory | Served: Go's `http.Dir` follows symlinks and opens any directory | 404 for the name, as a provider path through a symlink is refused; a directory outside the home directory skips the listener |
| A name like `CON.txt` under a `hysteria2` `masquerade` directory on Windows | Served on Windows 11, where it names a file, and refused before it | 404 on every Windows, as a name without the extension is in both |
| A `hysteria2` `masquerade` directory asked for several byte ranges at once | A 206 `multipart/byteranges` answer | The whole file with 200, as when the ranges overlap the file; a single range is still answered with 206 |
| The `Content-Type` of a file under a `hysteria2` `masquerade` directory | From the extension, by Go's built-in table and the system's `mime.types`, else sniffed by `http.DetectContentType` | From the extension by Go 1.27.3's built-in table only, else sniffed for HTML, XML, PDF, PNG, JPEG, GIF, WebP, gzip and zip, then plain text or `application/octet-stream` |
| A client of a v2 or v3 `shadow-tls` listener that sends no ClientHello | Waited for | Closed 15 s after it connected, the bound every listener puts on a handshake. Once the hello is in, a client stays with the handshake server as long as it likes, as in mihomo |
| A `shadow-tls` handshake that comes back to the same server | Relayed on, one hop after another, since the handshake flow has no source for the loopback check | Refused at the second hop: the handshake flow carries the client's address, so `SRC-IP` rules match it too |
| `simple-obfs` server HTTP body, `Date`, and long TLS SNI | Buffers `req.Body` with `io.ReadAll` (accepting `Transfer-Encoding: chunked`), formats `Date` in the host's local timezone, and skips TLS SNI with a fixed 256-byte buffer (misaligning on SNI over 256 bytes) | Streams bytes past the HTTP head directly without allocating for `Content-Length`, rejects `Transfer-Encoding: chunked` (which `simple-obfs` clients do not send), formats `Date` in UTC `GMT` per RFC 9110 §5.6.7, and stream-skips TLS SNI values longer than 256 bytes |
| UDP carried over a TCP server connection (`vmess`, `vless`, `trojan`, `anytls`, and `shadowsocks` over UoT or mux) routed `DIRECT` | Checked against the `DIRECT` UDP loopback port table by the client's TCP source port, so a local client whose TCP port equals an active `DIRECT` UDP port is rejected | Checked against the TCP loopback table instead; only true TCP loops are rejected |
| An `anytls` server receiving a `SYN` whose stream ID is less than or equal to a stream ID already accepted on the same session | Ignores `SYN` only while that stream ID is still open in the stream map, allowing a non-monotonic client to reuse a closed stream ID | Ignores any `SYN` with `sid <= max_accepted_sid` on that session (dropping it silently with a debug log, matching upstream handling of duplicate live `SYN`), so stream IDs are strictly monotonic within a session; known clients (`anytls-go`, `sing-anytls`, `mihomo`, Concord) allocate stream IDs monotonically |
| A server name that is an IP literal under `wildcard-sni` | Dialed on port 443 | The default `handshake`, as for a name the wildcard does not take; RFC 6066 §3 keeps literals out of server names |
| A `hysteria2` `masquerade` reverse proxy's connections | Kept idle and reused, up to 100 for 90 s | A new connection for each request |
| Requests on a `hysteria2` connection that has not authenticated | Answered at the same time | Answered one at a time, so a client that has not authenticated holds one header block and one masquerade request at most |
| A `CONNECT` to a `hysteria2` `masquerade` reverse proxy | Forwarded upstream as `CONNECT /`, and the upstream's answer relayed | 502 without dialling: a request that has not authenticated opens nothing upstream, and a browser sends no `CONNECT` to the site |
| A `hysteria2` `masquerade` reverse proxy's protocol to the upstream | HTTP/2 where an `https://` upstream offers it (`ForceAttemptHTTP2`), else HTTP/1.1 | HTTP/1.1 only: a prober does not see the upstream's protocol, and an upstream that speaks only HTTP/2 answers 502 |
| `vless` `xhttp-config` pre-auth sessions and duplicate `GET` | Pre-auth sessions have no count or byte cap (unconnected orphans reaped after 30 s) and a second `GET` for a live `session_id` starts a competing reader on the same `UploadQueue` | Unauthenticated sessions share a 32 MiB per-listener budget. Each session is charged 2 KiB (so a listener holds fewer than 16,384) and accounts for its ID and buffered and in-flight uploads; the encoded response headers of a download or stream-up are not counted. Under budget pressure, admission evicts the oldest sessions first. VLESS authentication releases the session's quota. A budget rejection returns a short `500 Internal Server Error` on both carriers and then closes the HTTP/1.1 connection. Early 400, 404, and 413 responses omit configured padding. A second `GET` on a connected session returns `409 Conflict`. |
| `GEOIP` | Reads the mmdb or `GeoIP.dat` | Reads the mmdb only; `geodata-mode` and `geox-url.geoip` are ignored, and a code that only a custom `GeoIP.dat` held does not match. `GEOIP,!cn` negates against the mmdb |
| `IP-ASN` and `SRC-IP-ASN` in the profile's own rules without `ASN.mmdb` | The apply downloads the file and fails if the download does | The apply goes ahead; the rules match nothing until the file, fetched in the background and retried, loads, and a `NOT` around one does not turn that into a match |
| `dns.fake-ip-filter` left out | `dns.msftnsci.com`, `www.msftnsci.com` and `www.msftconnecttest.com`; the first two misspell the domain of Windows' connectivity check, so they never match it | `dns.msftncsi.com`, `www.msftncsi.com` and `www.msftconnecttest.com`, so the check gets a real address |
| `profile.store-fake-ip` | Persists each new mapping to `cache.db` (bbolt) immediately on allocation with no entry cap, and writes the cursor on shutdown | Keeps at most 65,536 entries per pool in memory and persists `fake-ip.cache` / `fake-ip6.cache` as a framed snapshot-plus-append log (`CFI2`, reading legacy `CFI1` files). New allocations are coalesced over a fixed 30 s window from the first dirty change, appended with `fdatasync`, and compacted once appended deltas exceed the snapshot size and on graceful shutdown or reload. If the process is killed abruptly (including an Android low-memory kill), up to the last 30 s of newly allocated mappings can be lost and hit-only LRU recency since the last compaction reverts to the last snapshot's order; after restart those domains receive new fake IPs, and applications holding cached old fake IPs recover once their DNS cache expires |
| `dns.fallback-filter` left out | `geoip: true`, `geoip-code: CN` | `geoip: false` and no code, so no region is singled out; `geoip: true` without a `geoip-code` skips the GeoIP filter with a warning |
| The process name of connections the core opens itself (provider updates, health checks, DNS through the tunnel) | `mihomo`, in the connections API, the routing log and `PROCESS-NAME` | `concord` |
| The hop a node's `dialer-proxy` dials | Listed as a connection of its own, so the bytes count once for it and once for the outer connection | Not listed; the outer connection is listed and its bytes count once |
| File providers | Reloaded on file-system events | Reloaded by polling the file every 2 s |
| A provider `path` outside the home directory, or one that passes through a symlink | Read when `SAFE_PATHS` lists the directory; a symlink is followed | Refused: the apply fails, naming the provider and the path |
| Default size limit for remote and cached providers, main configs, `.mrs` rule sets and Geo databases | No default cap unless `size-limit` is positive; over-limit bodies are truncated with `io.LimitReader` and `.mrs` zstd streams inflate without a cap | Bounded by default: 64 MiB for proxy/rule providers, MITM module resources (remote fetch and local cache reads), `compile_rule_set`, age decryption, non-armored main configs (`decrypt_config`) and local cache reads, and 128 MiB for Geo databases and `.mrs` zstd inflation (window capped at `min(128 MiB, budget)` so explicit large `size-limit` never raises the window above ruzstd's baseline 128 MiB); over-limit updates fail with an error naming the limit while keeping previous nodes, rules or Geo files intact (oversized `subscription-userinfo` headers over 4096 B are ignored with a warning while keeping the previous `.subscription-info` sidecar intact and letting the provider update succeed). Set a positive `size-limit` (in bytes) on an HTTP provider to raise or lower the cap for its stages |
| HTTP redirect headers on provider downloads, active probes and QuickJS script HTTP | Strips `Authorization`, `WWW-Authenticate`, `Cookie`, `Cookie2`, `Proxy-Authorization` and `Proxy-Authenticate` when leaving the initial domain and its subdomains (Go `net/http`), ignoring scheme and port, and keeps custom headers | Enforces strict same-origin (`scheme`, `host`, and effective `port` must all match, with no subdomain pass-through) and strips stickily across bounces across resource downloads, active probes and QuickJS script HTTP: once a redirect crosses origin, the six standard auth/cookie headers, `Host`, and all caller-supplied custom headers outside `{User-Agent, Accept, Accept-Encoding, Accept-Language}` are removed (active probes still allow explicit `Host` overrides on the initial request and same-origin redirects and strip `Host` on cross-origin hops; resource downloads always send the target authority); only `301`, `302`, `303`, `307` and `308` are followed (up to 10 total requests / 9 redirects on resource downloads matching Go `net/http/client.go:845-849`, up to 10 redirects on active probes, and up to 20 on script HTTP, where a `301` or `302` turns only a `POST` into a `GET` (Fetch Standard, "HTTP-redirect fetch"); empty `Location` stops following in Go `client.go:653-660` and active probes while resource downloads and QuickJS preserve baseline `Url::join("")` behavior) |
| A `hosts` entry that maps a name to itself, such as `a.example: a.example` | Loaded; an address lookup of the name never returns, nor does loading a later entry that points at the name | Loaded; the entry is skipped with a warning and the name is resolved by DNS. A cycle through two or more entries is refused, as in mihomo |
| A regular expression with .NET-only syntax, such as `\p{IsCJKUnifiedIdeographs}`, in a group `filter`, `DOMAIN-REGEX`, `PROCESS-NAME-REGEX` or `override.proxy-name` | Accepted | Refused when loading |
| An OpenVPN node without `ping` or `ping-restart` whose server pushes them | The pushed values are ignored, so a tunnel left idle past the server's timeout is not noticed and the next dial waits for its timeout | The pushed values apply where the node sets none, as in OpenVPN 2.6 |
| A number too wide for its field in a rule or group, such as `DST-PORT,70000`, `DSCP,300` or `tolerance: -1` | Cut to the field's width without a warning | Refused when loading |
| The replacement text of `override.proxy-name` | .NET rules: `$1x` is group 1 followed by `x` | Rust `regex` rules: `$1x` names a group called `1x`, so write `${1}x` |
| The TUN keys that choose what is captured: `route-address-set`, `route-exclude-address-set`, `include-uid-range`, `exclude-uid-range`, `exclude-src-port-range`, `exclude-dst-port-range`, `include-android-user`, `include-package`, `exclude-package`, `include-mac-address` and `exclude-mac-address` | Applied | Ignored with a warning that the TUN captures other traffic than the profile says; an app that embeds Concord picks the apps itself |
| `iptables` | Installs redirect rules on Linux | Ignored with a warning; Concord does not run as a Linux router |
| `dns.append-system` | Not a key | A Concord key: `true` puts `system://` last in `nameserver` unless the list already has it, after the MITM modules have edited the list, so a module that replaces the list keeps it. An app sets it for its user |
| `memory-watchdog`, `memory-limit`, `memory-safety-margin`, `memory-report-only` | Not keys | Concord extensions for the opt-in process memory watchdog (disabled by default; byte units for `memory-limit` and `memory-safety-margin`). Enabled while the engine is running whenever the resolved value has `memory-watchdog: true`, `memory-report-only: true`, `memory-limit > 0`, or `memory-safety-margin > 0`. Precedence is host explicit RPC `config.apply`/`config.patch` `options` > startup `concord run` CLI flags (`--memory-watchdog`, `--memory-limit`, `--memory-safety-margin`, `--memory-report-only`) > profile YAML. In RPC `options`, omitted fields keep the current host override, while `0` / `false` clears the host override and falls back to CLI/YAML; `SIGHUP` and controller `PUT /configs` reload YAML while preserving both host and CLI overrides. Mode selection: positive `memory-limit` uses fixed-limit mode (`MemoryLimit`); otherwise `Available` mode is used where the OS exposes available memory (Linux/Android cgroup or `/proc/meminfo`, Windows `GlobalMemoryStatusEx`, iOS `os_proc_available_memory`) and `None` on macOS desktop without a limit. `memory-report-only: true` still publishes pressure and runs lossless pool/allocator release, skipping only connection close and session/DNS resets |
| Picking a dead `fallback` member | Stores the pick, then tests the member; a connection during the test drops the pick (`adapter/outboundgroup/fallback.go:105-145`) | Stores the pick, then tests the member; a connection during the test uses another member, and the pick stays until the test decides |
| Hysteria2 port hopping | Changes only the destination port on the same local UDP socket (`metacubex/sing-quic` `hysteria2/client.go`) | Opens a new local UDP socket on each hop and keeps the previous socket readable until the next hop, matching the official Hysteria2 client and sing-box (and mihomo's Hysteria v1); if an idle connection stays silent across more than one hop before the 10 s keepalive fires, server packets sent to an already-closed port wait for the next client packet |
| Hysteria v1 port hopping over `dialer-proxy` | Opens a new UDP association through `dialer-proxy` on each hop (`adapter/outbound/hysteria.go:73-79`, `:261`, `transport/hysteria/conns/udp/hop.go:144-181`) | Keeps the existing `dialer-proxy` UDP session and hops only the destination port; direct connections rotate the local UDP socket as mihomo does |
| `type: smart` | Not a group type | Reads vernesong/mihomo's `smart` group without its model: a node's score is its probe delay plus the failures real flows met through it, decayed over the group's `interval`; `max-failed-times` failures in a row eject it for a while; each site (its registrable domain) keeps the node that served it for an hour and leaves it only when that node fails it. `policy-priority` (`pattern:factor` pairs separated by `;`, the first matching pair wins) divides a node's delay by its factor, so a factor above 1 prefers the node, the opposite direction to Surge's `policy-priority` |
| Inbound TLS `ech-key` `retry_configs` | Leaves `SendAsRetry` false (`component/ech/key.go:91-108`) and sends no `retry_configs` on ECH rejection | Sends all configured ECH keys as `retry_configs` per RFC 9849 so clients that consume `retry_configs` (such as Concord and sing-box; mihomo does not) recover automatically from a stale ECH config |
| Inbound TLS `ech-key` HPKE KEM | Accepts any HPKE KEM supported by `metacubex/hpke` (`GenECHConfig` generates X25519 `0x0020`) | Supports DHKEM(X25519, HKDF-SHA256) (`0x0020`) only; keys using other KEMs (such as P-256 `0x0010`) fail explicitly when loaded |
| Listener `ech-key` without `certificate` and `private-key` | Silently ignores `ech-key` when no certificate is configured | Skips the listener with a `listener_skipped` warning (`ech-key requires certificate`), matching `client-auth` |
| Inbound TLS `ech-key` session resumption | Issues TLS session tickets by default (Go `crypto/tls`) | Disables session tickets and session cache on BoringSSL ECH listeners so both ordinary and Vision handshakes hand off cleanly to Concord's native record engine; non-ECH rustls listeners keep session tickets |
| HTTP proxy authentication on keep-alive connections | Marks the TCP connection trusted after the first authenticated request, sends `Proxy-Authenticate: Basic` on `407`, returns `403` on wrong credentials, resets `IN-USER` to empty when a later request omits `Proxy-Authorization`, and forwards even wrong credentials on a trusted connection | Follows mihomo's accept-time credential snapshot, connection-level `trusted` model, bare `Proxy-Authenticate: Basic` on `407`, and `403 Forbidden` on wrong credentials, with three security/correctness refinements: (1) once a connection is authenticated (via user or loopback `Host` credentials on either auth-required or open/`skip-auth` listeners), omitting `Proxy-Authorization` preserves the authenticated user (or host identity) and idle upstream pool; (2) sending an explicit wrong, malformed, or non-`Basic` `Proxy-Authorization` header on an authenticated connection still returns `403 Forbidden` without downgrading identity, clearing the pool, or routing; (3) `407`/`403` rejections keep the connection open for retry only on HTTP/1.1 `Proxy-Connection: keep-alive` requests with no unread body (`Content-Length: 0` or absent) and no `Connection: close` / `Proxy-Connection: close` header, closing immediately on bodies, HTTP/1.0, framing errors, or close headers |
| SOCKS5 `UDP ASSOCIATE` relay socket, endpoint policy, and lifetime | Serves all SOCKS5 UDP datagrams on the listener's shared UDP port without checking control connections or credentials, and replies success to `UDP ASSOCIATE` even when `udp: false` | Binds a dedicated ephemeral UDP relay socket per `UDP ASSOCIATE` (fixed-port firewalls and single-port container mappings such as `-p 7890:7890/udp` must allow the ephemeral UDP port range) and replies with its `BND.ADDR:BND.PORT`, which clients must send UDP datagrams to rather than assuming the listener port; enforces a 300 s inbound association timeout refreshed on both accepted uplink datagrams and successful downlink replies (independent of the tunnel's 60 s default UDP idle sweep) and a concurrent association cap (`0x01`, though OS FD or ephemeral-port limits may bind earlier), rejects wire `ATYP_DOMAIN` (including numeric IP text), unknown `ATYP`, and incompatible cross-family declarations other than unspecified-address fallback to the TCP peer IP and cross-family loopback port-0 fallback to loopback upfront (`0x08`), rejects multicast and IPv4 limited broadcast (`0x02`), and on global-auth listeners enforces LAN allow/deny plus handshake-auth cross-IP rules (`Host` handshakes may declare another IP only if loopback; unverified open/`skip-auth` handshakes may declare another IP only if that IP does not require auth; verified-user handshakes may declare any admitted same-family unicast IP; violations receive `0x02`) while latching the first valid datagram on port 0 without additional UDP authentication, isolates each association's user identity and NAT flow, immediately revokes reply admission, tears down the association's bound tunnel UDP flows/sessions (on tunnel handlers implementing `open_udp_assoc`), and closes the relay socket when the TCP control connection closes or the idle timeout expires (already-established associations continue across named-listener reloads/removals until closed or timed out), and replies `0x07` when `udp: false` |
| Tailscale (`mesh.tailscale` vs `proxies: type: tailscale`) | Configured as a `proxies` entry (`type: tailscale`), routed by rules, with `ts://` DNS upstreams | Configured as a device-level joined network under `mesh.tailscale` (`enable: true` required; default `false`, matching `tun`, `dns`, `sniffer`, and `ntp`); `proxies` entries of `type: tailscale` are set aside with a warning pointing to `mesh.tailscale`, and `ts://`/`tailscale://` DNS upstreams are skipped with a warning. When `mesh.tailscale.enable` is `true`, Concord reserves the built-in `TAILSCALE` outbound (excluded from `include-all`, included in `GLOBAL`, rejected as a duplicate proxy or group name) and claims tailnet names, split-DNS suffixes, tailnet IPs and accepted subnet routes ahead of mode (`rule`, `global`, `direct`) and rules; a domain-only connection meets the subnet routes only through the lookup an IP rule or a final `DIRECT` makes |

TCP JLS does not resume sessions. Its native Hello matches the AES-capable Go jls-tls default
(the cipher order can differ from Go on CPUs without AES acceleration), including TLS 1.2 in the offer,
but this handshake engine only completes TLS 1.3 with X25519 or X25519MLKEM768. A peer selecting TLS 1.2,
a P-curve retry or HelloRetryRequest is rejected; Go can continue the ordinary TLS fallback after HRR.
Explicit fingerprints preserve their browser offers. Authentication failures still validate the real
certificate and hostname; only an explicit fingerprint sends an HTTP fallback request. Handshake and
fallback together have a five-second deadline, and caller cancellation can stop them earlier.

XHTTP over HTTP/3 waits for the QUIC handshake before sending requests and does not send 0-RTT data.
mihomo Alpha `3c0d10a5` can use early data through `DialEarly` (`adapter/outbound/vless.go:690-708`).
Concord's shared QUIC link does not expose early connections or cache resumable sessions for this transport;
connection reuse works after the handshake. QUIC DATAGRAM advertisement and HTTP/3 grease are disabled,
as in mihomo's default xhttp HTTP/3 transport (`transport/xhttp/client.go:167-176`). Keepalive is capped
at half the local 300-second idle timeout, but cannot follow a shorter peer idle timeout: Quinn exposes
neither the negotiated idle timeout nor a way to change keepalive after connecting. With a peer timeout
shorter than twice the keepalive period, an idle connection can close despite keepalive; configure a
shorter positive keepalive period for that peer. quic-go applies the cap to the negotiated timeout.

ShadowQUIC `zero-rtt` is ignored with a warning: mihomo keeps one TLS session per node and sends 0-RTT data on the
connections after the first (`adapter/outbound/shadowquic.go:111-115`), but Concord's JLS handshake does not resume
sessions. TUIC `reduce-rtt` is accepted with no effect, as in mihomo: it dials with `DialEarly`
(`transport/tuic/common/dial.go:45-46`) but keeps no TLS session to resume, so it never sends 0-RTT data either.
Hysteria2's initial and maximum receive windows both apply, but quinn keeps one window per stream and per connection
where quic-go starts at the initial window and grows it up to the maximum: Concord holds the larger of the two from
the start.

## Local storage

With `concord run`, `profile.store-selected` defaults to true. When storage is available, a change or clear is synced
to `selected.bin` before the controller replies. A storage error is logged and the routing choice still takes effect.
A forced exit can lose an in-flight change. On startup or reload the core restores picks by group name when the
selected node is still a member. For an external provider, it checks the first available list. A new manual choice or
clear takes precedence. Setting the option to false skips both reading and writing picks for that profile. Earlier
standalone versions carried the current selections through a reload. Standalone mode now ignores selections supplied
with an apply, so reloading with storage disabled restores the group defaults. Embedded cores use the selections
supplied by the host.

The MITM script store reads existing `mitm/store.json` files. Its first write atomically replaces the JSON with a
private framed snapshot at the same path. Later writes append changes and compact when the deltas would exceed
the snapshot's size. A forced exit can lose edits since the last completed flush (a 10 ms batching window plus
scheduling and disk time). If writes stall, all pending changes can be lost, up to the 8 MiB live store. Clean
shutdown flushes pending edits. An interrupted append recovers through the last complete frame. An older core that
only reads JSON starts with an empty script store and overwrites the migrated data on its first write.

## Routing

`rematch` outbounds support `target-rematch-name` and `target-sub-rule`, including empty strings that clear a
previous value. `REMATCH-NAME` matches case-sensitive names separated by `/`. Matching restarts after selecting a
rematch node, including through a group; unknown sub-rule names use the main rules, and cycles close the flow.

`URL-REGEX` and `USER-AGENT`, which mihomo does not have, match an HTTP request as Surge's do: the first finds its
regex, read as MITM patterns are, anywhere in the full URL, and the second matches the User-Agent header against a
case-sensitive `*` and `?` pattern. Either payload may be double-quoted to hold commas. Until a request is read
they are undecided: they do not match, a `NOT` around one does not turn that into a match, and matching goes on
to the rules after them.

`SCRIPT,<name>,<policy>`, Surge's, asks the `rule` script of that name, declared in `mitm.script` or a module's
`[Script]` as `<name> = type=rule,script-path=…`, whether it matches; the script reads Surge's `$request` and
answers `$done({matched})`, and runs at most once per connection, or per request the MITM engine routes, however
many rules name it. `requires-resolve` looks up the host first and passes every address found as `dnsResult`.
Rule and `dns` scripts run two at a time, as Surge's JSC engine does, and wait for a turn within their `timeout`,
five seconds unless the line sets one; a script that is missing, throws, runs out of time or answers no boolean does
not match and is logged. A rule naming no declared script loads with a warning and never matches, a module's is
left out with the reason, and a rule set leaves out its `SCRIPT` lines. Scripts run only while `mitm` is
enabled, and the core's own connections, a script's requests among them, are not asked about.

A `hosts` entry `script:<name>`, or a module's `[Host]` line `<domain> = script:<name>`, hands the name to the
`dns` script declared as `<name> = type=dns,script-path=…`, as Surge's `[Host]` does. The script reads `$domain`
and answers `$done({address})` or `$done({addresses})`, kept for `ttl` seconds when it gives one and asked again
otherwise, or `$done({server})` or `$done({servers})` to ask those servers over UDP, directly. Queries for one name
share a run. `$done({})`, a script that throws, runs out of time or is missing, and every run while `mitm` is off
leave the name to the rest of DNS, and a failure is logged. The lookups for the apps' connections and, with
`dns.use-hosts`, the queries the DNS listener answers go through the script. The core's own connections, a
script's requests among them, resolve without `dns` scripts, so a script that reaches a name it answers for does not
wait on itself. The default timeout equals the query deadline, five seconds, so with the defaults a `dns` script
that runs out of time fails the query; for it to fall back, set the script's `timeout` below that. An entry naming
no declared `dns` script is left out with a warning, and a module's with the reason.

Surge's and Loon's REJECT variants are built-in policies: `REJECT-NO-DROP`, `REJECT-TINYGIF`, `REJECT-IMG`,
`REJECT-DICT`, `REJECT-ARRAY`, `REJECT-200` and `REJECT-VIDEO` reject a connection as `REJECT` does, and keep
their names in the connection's chain. They are not listed among the proxies.

## External Controller

Concord serves the Clash REST and WebSocket API, in mihomo's shapes, for dashboards such as metacubexd, zashboard and yacd, with the same
paths, fields, status codes, `Authorization: Bearer` secret and CORS. The differences:

- Not served, answered with status 501: `/restart`, `/upgrade` (core, UI and geo), `/debug`, `/storage` and `/ui`
  (there is no `external-ui`).
- `PATCH /configs` changes what Concord changes live: `mode`, `log-level`, `ipv6`, `allow-lan`, `bind-address`,
  `lan-allowed-ips`, `lan-disallowed-ips`, `mixed-port`, `tcp-concurrent`, `find-process-mode` and, when Concord runs
  on its own, `tun`. A request that names any other setting (ports other than `mixed-port`, `interface-name`,
  `sniffing`, `skip-auth-prefixes` and the like) is refused with status 400 naming the settings, and nothing in it is
  applied; mihomo applies them.
- `PUT /configs` reads a `path` only inside the home directory; `SAFE_PATHS` is not read. The profile, given by
  `path` or `payload` or, with neither, the file `concord run` started with, replaces the working `config.yaml` once
  it is installed, and is not installed when that file cannot be written; mihomo leaves the file alone.
- Connection `id`s are decimal numbers, not UUIDs.
- `GET /` answers `{"hello":"concord"}`. metacubexd and zashboard check the backend with `/version` and do not read
  it.
- `/version` reports Concord's version with `meta: true`. Dashboards compare it with mihomo's releases, so they may
  offer a core update; the update itself answers 501.
- In `/rules`, `size` is always -1; `extra.hitAt` and `extra.missAt` are whole-second UTC timestamps (stored in 4 bytes per rule to keep counters within 24 bytes per rule) rather than local-timezone `RFC3339Nano`.
- `GET /configs` omits the inert switches that only choose mihomo internals (`etag-support`, `geodata-mode`,
  `geodata-loader`, `geosite-matcher`, `geox-url.geo-ip`, and `tun.stack`); a `PATCH /configs` ignores any
  `tun.stack`. The `tun` object carries `enable`, `device`, `dns-hijack`, `auto-route`, `auto-detect-interface`
  and `mtu` (omitting mihomo's default TUN addresses, `recvmsgx` and `processors-per-channel`). Other settings
  Concord does not have keep mihomo's zero values.
- An empty list is `[]` where mihomo writes `null` (`authentication`, `skip-auth-prefixes`, `lan-disallowed-ips`,
  `dns-hijack`, and `connections` with none open).
- `GET /group/:name/delay` runs at most 10 member probes at a time per request (as sing-box does) where mihomo tests
  every member at once, and applies `timeout` per probe rather than to the whole request (unlike both mihomo and
  sing-box). When a member is covered by a configured health check with the same `url`, Concord also uses that health
  check's configured `timeout` (taking the longest if several match) instead of the request's `timeout`, whereas mihomo
  uses only the request's `timeout`. Live members queued behind 10 timing-out members are therefore still tested
  instead of timing out in the queue, while large groups with many timing-out members take longer than `timeout` —
  roughly `timeouts / 10 × timeout` (for example, in a macOS loopback test with a 2 s timeout, 100 timing-out members
  in a 500-node group took about 24.5 s where unbounded Concord took 2.0 s and mihomo stops at the 2 s deadline).
  Bounding per-request concurrency keeps peak memory from scaling with group size (concurrent requests for several
  groups still add up); in a macOS loopback test with 6 concurrent 50-node groups, peak footprint delta fell from
  +25.19 MiB to +6.05 MiB and all 240 healthy probes succeeded with the cap versus 204 without it.

## Not Supported

- Outbound types, networks, TLS options and Shadowsocks plugins outside Concord's scope (among them easytier,
  zerotier, sudoku, kcp, restls and kcptun): the node is set aside with a warning,
  also when the TLS option is given in xhttp `download-settings`. The full lists are the `T2_*` constants in
  `crates/config/src/proxy/parse.rs`.
- A provider's `override.override-expr`: the provider gets no proxies and a warning, because its nodes must not run
  without the expressions.
- A rule provider's `path-in-bundle`: `BundleMRS.7z` is not read, so a provider whose local file is missing loads
  from its `url` or fails to load, as in mihomo when the home directory has no `BundleMRS.7z`. The key is ignored
  with a warning.
- `uselightgbm`, `collectdata`, `sample-rate` and `prefer-asn` on a `smart` group, the top-level `lgbm-auto-update`,
  `lgbm-update-interval` and `lgbm-url`, and `profile.smart-collector-size`: ignored, with a warning when one asks
  for something, because Concord trains no model, collects no data and does not key nodes by ASN.
- The `relay` group type, which mihomo also removed; use `dialer-proxy`.
- Shadowsocks ciphers that only `sing-shadowsocks2` has: `aes-192-gcm`, `aes-192-ccm`, `chacha8-ietf-poly1305`,
  `xchacha8-ietf-poly1305`, `rabbit128-poly1305`, `aegis-128l`, `aegis-256`, `aez-384`, `deoxys-ii-256-128`,
  `lea-{128,192,256}-gcm`, `ascon128`, `ascon128a` and `2022-blake3-aes-{128,256}-ccm`; the node is set aside with a
  warning.
- Hysteria `faketcp`; ShadowQUIC over QUIC v2.
- sing-mux brutal on the client's own socket, which needs a Linux kernel module. The sing-mux exchange is done, so
  the server still paces its sends.
- A node's `tfo` on Windows, where it does nothing. On macOS it works as in mihomo, which also means a SYN carrying
  Fast Open data that the path drops is sent again unchanged rather than as a plain SYN, so such a path fails the
  connection where Linux falls back to an ordinary handshake. With `tfo`, as in mihomo, a dial also counts as
  connected before its handshake (on macOS always, on Linux once the server's cookie is cached): of several server
  addresses the first is used, and one that does not answer holds the connection until the system's connect timeout
  instead of handing over to the next address.
- SSH RSA host keys. Modern servers offer ed25519; RSA client keys are supported.
- `global-client-fingerprint`, which mihomo also removed, and a node's `ws-path` and `ws-headers`, which it removed
  in favour of `ws-opts`; a node that writes them gets a warning.

## Partial Support

- **Inbound servers** (`listeners`, `tunnels`, `ss-config`, `vmess-config`, `tuic-server`): the `http`, `socks`,
  `mixed`, `redir`, `tproxy`, `tunnel`, `shadowsocks`, `snell`, `vmess`, `vless`, `trojan`, `tuic`, `hysteria2`,
  `hysteria2-realm`, `anytls`, `mieru` and `shadowquic` types are served, with `users`, `rule`, `proxy`,
  `routing-mark` and, on the stream protocols, TLS with `client-auth-type`, `ech-key`, `ws-path`, `grpc-service-name` and
  (on `vless`) `xhttp-config` (`auto`, `stream-one`, `stream-up` and `packet-up` over HTTP/1.1 and HTTP/2 on TCP,
  including `x-padding-*`, `session-*`/`seq-*`/`uplink-data-*` placements, `no-sse-header`, `sc-stream-up-server-secs`,
  `sc-max-buffered-posts` and `sc-max-each-post-bytes`; HTTP/3 is not served, matching mihomo).
  `IN-NAME`, `IN-TYPE`, `IN-USER` and `IN-PORT` match their flows as in mihomo. A listener of another type, or one
  that asks for something not served (`res-tls`, `tlsmirror-config`,
  `mkcp-config`, `mekya-config`, `kcp-tun`,
  TLS or `reality-config` on `http`, `socks` or `mixed`, or `ech-key` on QUIC listeners `tuic`, `hysteria2` and `tuic-server`), stays closed with a `listener_skipped` warning while
  the rest of the profile loads. `ech-key` on TCP TLS listeners (`vmess`, `vless` including `xtls-rprx-vision`, `trojan`,
  `anytls`, `hysteria2-realm`) accepts inline `ECH KEYS` PEM or a path inside the home directory (hot-reloaded on file
  change, supporting X25519 HPKE KEM `0x0020` and advertising configured keys as RFC 9849 `retry_configs`; `certificate`
  must cover the ECH config's `public_name` so clients that consume `retry_configs` (such as Concord and sing-box;
  mihomo does not) can verify the outer handshake and apply `retry_configs`); keys can
  be generated with `mihomo generate ech-keypair`. `shadow-tls` in front of `shadowsocks`, `snell`, `vmess`, `vless`, `trojan` and `anytls`
  is served in v1, v2 and v3 as in mihomo, with `handshake-for-server-name`, `strict-mode` and `wildcard-sni` (`all` lets anyone have the server relay them to port 443 of any host, as in mihomo, so `authed` is the one to use); on
  `shadowsocks` the v3 user names the flow unless the listener's own `users` name it, and the listener's UDP has no
  ShadowTLS in front. TCP `jls-config` in front of `vless`, `vmess`, `trojan`, `anytls`, `snell` and `shadowsocks` is
  served as mihomo `alpha 3c0d10a5` (`transport/jls` + `metacubex/jls-tls`) serves it, with per-listener random P-256
  certificates, zero-byte fallback to `dest` (dialed lazily via `proxy` or rules only on fallback) and `rate-limit`
  throttling; on `shadowsocks` and `snell`, the JLS username feeds `IN-USER` when the inner protocol does not name one,
  and initial ClientHello reading is bounded by the 15 s listener handshake timeout (fallback relay is unbounded).
  `shadowquic` listeners serve QUIC v1 over JLS with zero pre-authentication packet output and rate-limited UDP camouflage forwarding to `jls-upstream` (via `proxy` or rules); `quic-versions` accepts empty, `v1`, or `[v1, v2]` (serving v1 only and forwarding incoming v2 packets transparently to `jls-upstream` without emitting a local Version Negotiation), while `[v2]`-only is rejected at config load with an explicit v1-only error; `zero-rtt` is accepted and emits a matching post-handshake 1-RTT `NewSessionTicket` without the `early_data` extension so returning clients run clean 1-RTT handshakes; post-authentication QUIC ClientHello checks run in jls-tls order and close with the matching RFC 9001 §4.8 TLS alert instead of falling back: `handshake_failure` for a non-empty `renegotiation_info`, no shared cipher suite or group, or no ECDSA P-256 SHA-256 signature algorithm; `illegal_parameter` for `early_data` without `pre_shared_key` (RFC 8446 §4.2.10) or an invalid key share; `no_application_protocol` when ALPN is configured and none is negotiated (RFC 9001 §8.1; the h2/http/1.1 allowance is TCP-only); `protocol_version` for a `supported_versions` entry older than TLS 1.3 (RFC 9001 §4.2); `missing_extension` for missing `quic_transport_parameters` (RFC 9001 §8.2) or `signature_algorithms`. A selected group without a key share, which would need a HelloRetryRequest, still falls back. The order and alerts follow jls-tls's TLS layer; mihomo's QUIC listener instead forwards such an authenticated violation to `jls-upstream`.
  `reality-config` in front of `vmess`, `vless` and `trojan` is served as metacubex/utls
  `v1.9.0-alpha.1` serves it, `limit-fallback-upload` and `-download` included, and its `dest` is dialed through the
  rules, or the `proxy` it names; a value of 2^63 or more in a limit, which Go turns negative, skips the listener, as
  does a negative `max-time-difference`, under which mihomo lets no client in. Over v2, session tickets a TLS 1.3 handshake server sends that reach the client after its
  handshake are taken by the client as data, by mihomo's client as by Concord's: v2 has nothing to tell them apart
  by, so a v2 listener is best given a handshake server that speaks TLS 1.2 or sends no tickets. sing-mux (smux, yamux and h2mux, with `mux-option` padding and Brutal) and Mux.Cool,
  its TCP sessions and XUDP alike, are served as in mihomo. A sing-mux stream whose destination cannot be reached
  closes without the error status mihomo writes first. Brutal is set only on Linux and Android, where the tcp-brutal
  module must be loaded, and only for a session on the accepted TCP connection itself: elsewhere a listener that
  enables it is skipped, and a session inside TLS, a carrier, QUIC or another mux has its exchange refused, as in
  mihomo; one past `shadow-tls` runs it, as in mihomo. A VLESS listener accepts `decryption` (`mlkem768x25519plus` in `native`, `xorpub` and `random` modes, X25519 and ML-KEM-768 relay chains, 1-RTT and 0-RTT tickets, and padding) on its own or combined with TLS, `reality-config`, `shadow-tls`, `ws-path` or `grpc-service-name`; unlike mihomo's unbounded maps and open-ended reads, Concord caps live 0-RTT tickets and total recorded 0-RTT replay keys at 16,384 each (retiring oldest tickets FIFO without reopening replay; if a passive observer replays a captured 1-RTT first flight to flush the table, an evicted client fails its next 0-RTT attempt once before automatically recovering via 1-RTT, whereas mihomo grows memory without bound), rejects ticket lifetimes outside `0..=65535` seconds, and bounds the encryption handshake and VLESS request header to 15 s. A VLESS user with the `xtls-rprx-vision` flow is served over the listener's own TLS when nothing is carried
  over it, or over `decryption` on any carrier: as in mihomo, a request without a flow is still taken from that user, a Vision request without `decryption` needs TLS 1.3 and
  TCP or Mux.Cool, and past an inner TLS 1.3 handshake both directions go to the socket (or the `random` header mask under `decryption`), unless the inner suite is
  `TLS_AES_128_CCM_8_SHA256`. An `anytls` listener takes `users` and `padding-scheme` and needs TLS or
  `allow-insecure`; a password it does not know closes the connection, as in mihomo. VMess takes AEAD requests only,
  so a client with `alterId`
  above 0 cannot connect; mihomo also takes the legacy header. A Trojan request with an unknown key is closed, with no
  fallback, and one with the trojan-go mux command (`0x7f`) is closed too; `ss-option` counts as a security layer on
  its own and accepts both short and `AEAD_*` cipher names (the `go-shadowsocks2` ciphers absent from the crypto crate —
  `aes-192-gcm`, `aes-192-ccm`, `chacha8-ietf-poly1305` and `xchacha8-ietf-poly1305` — are not served). A Shadowsocks server takes the ciphers its
  node does (`aes-192-gcm`, which mihomo's server also takes, is not served) and serves TCP `simple-obfs` (`http` and
  `tls` modes). A `snell` listener serves v1 through v6 (including v6 `mode`: `default`, `unshaped`, `unsafe-raw`),
  TCP connection reuse, UDP when enabled, `obfs-opts` (`http` and `tls` on v1–v5), and `shadow-tls`. A `hysteria2` listener serves
  Salamander and Gecko obfuscation (`obfs-min-packet-size` / `obfs-max-packet-size`) as well as `realm-opts` NAT hole-punching
  (including `proxy` dialling for the control server); a standalone `hysteria2-realm` listener serves
  the HTTP/1.1 rendezvous API over plain TCP or TLS (`token`, `max-realms`, `max-realms-per-ip`,
  `trusted-proxy-header`, `realm-name-pattern`, TLS; `alpn` is parsed for parity and not advertised,
  matching mihomo). A `mieru` listener serves both `TCP` and `UDP` transports (including `port` ranges, multi-user
  `users`, `traffic-pattern` with low-entropy and TCP fragmentation, `user-hint-is-mandatory`, `tcp-idle-timeout`,
  multiplexed TCP/UDP-over-stream sessions, and replay protection across reloads). A request other than a client's authentication
  gets the `masquerade`, as in mihomo: a 404 without one, the files under the directory of a `file://` URL inside the
  home directory, or a reverse proxy to an `http://` or `https://` URL, dialled through the rules as mihomo's inner
  connections are; another scheme skips the listener. A certificate, key or client CA is the PEM text itself or a file
  inside the home directory. A listener that cannot bind is logged and retried on the next reload; unlike the ports,
  it is not reported to the host.
- **MASQUE:** Cloudflare WARP CONNECT-IP over H3 and H2 capsules, and TCP-only `h3-l4proxy`, with
  ECDSA client authentication and endpoint SPKI pinning. H3 IP advertises the 10 MiB header limit and both
  standard and legacy datagram settings; L4 advertises only the header limit. Grease and disabled extension
  settings are omitted. IP requests wait for peer SETTINGS and require both HTTP and QUIC datagram support.
  A peer advertising only the legacy datagram setting is accepted; mihomo requires the standard setting.
  Local loopback tests cover both IP families, TCP half-close, UDP, remote DNS, reconnect and rejection;
  a live WARP enrollment is not part of those tests. `remote-dns-resolve` currently accepts literal UDP/TCP
  nameservers (L4 requires `tcp://`); encrypted or hostname nameservers are rejected when building the node.
  The native IP stack implements Cubic, Reno and BBR (BBR v1 with pacing, as in the TUN); `bbr3` selects Cubic
  with a warning. `ip-stack.mode`, which picks one of mihomo's Go stacks, is ignored without a warning, whatever
  its value, as is WireGuard's `workers`, the goroutine count of wireguard-go; WireGuard runs on the same native
  stack. The IP stack keeps the configured MTU; each H3 packet is checked against the current
  QUIC datagram capacity and oversized packets are dropped without retiring the tunnel or returning PMTU ICMP.
  H2 drops received capsules larger than the configured MTU. The `masque-l4` benchmark uses a local H3
  CONNECT peer and covers TCP.
- **OpenVPN:** a client for OpenVPN 2.6 servers over UDP or TCP: key method 2 over TLS 1.2 or 1.3, `tls-auth`,
  `tls-crypt` or `tls-crypt-v2`, a client certificate and/or `username` and `password` (a pushed `auth-token`
  replaces the password), AEAD (`AES-128/192/256-GCM`, `CHACHA20-POLY1305`) and CBC (`AES-128/192/256-CBC` with
  `auth`) data channels, cipher negotiation over `data-ciphers`, rekeys the server starts, `ping`, `ping-restart` and
  `comp-lzo`, which takes LZO-compressed packets in and sends packets uncompressed. As in mihomo, the server
  certificate is checked against `ca` alone, with no host name and no SNI; the client starts no rekey of its own;
  pushed routes, `redirect-gateway` and DNS servers are not applied, since the rules decide what the tunnel
  carries and `dns` with `remote-dns-resolve` resolves through it; `ca`, `cert`, `key` and the static keys are
  inline PEM. The tunnel runs on the native IP stack with an MTU of 1500 unless `mtu` says otherwise, kept within
  1280–65495 as for WireGuard, and `ip-stack.mode` is ignored as it is there.
- **Tailscale:** configured under top-level `mesh.tailscale` (one joined tailnet per profile; `proxies` entries of
  `type: tailscale` are set aside with a warning pointing to `mesh.tailscale`). Joining a tailnet via `mesh.tailscale`
  requires `enable: true` (default `false`, matching `tun`, `dns`, `sniffer` and `ntp`): omitting `enable`, leaving
  `mesh.tailscale:` empty, or setting `enable: false` leaves the tailnet off without claiming tailnet names or routes
  or touching `state-dir`, so profiles that previously wrote `mesh.tailscale` without `enable` no longer join until
  `enable: true` is added. When `mesh.tailscale.enable` is `true`, Concord reserves the built-in `TAILSCALE` outbound
  (excluded from `include-all`, included in `GLOBAL`, and rejected as a user proxy or group name). The node is tsnet
  from the same metacubex/tailscale module mihomo uses, built as a separate library (`libconcord_tsnet.so`,
  `libconcord_tsnet.dylib` or `concord_tsnet.dll`) that Concord loads only when `mesh.tailscale` runs, so a profile
  without one never loads it; without the library, startup records the failure and dials through `TAILSCALE` fail and
  say why. Its connections run on Concord's own IP stack, as WireGuard's do, which answers a peer's ping of the node.
  MagicDNS names, split-DNS suffixes, tailnet IPs and accepted subnet routes (excluding routes that overlap the
  device's own local interface subnets; `accept-routes` defaults to `false`) are claimed ahead of routing mode
  (`rule`, `global`, `direct`) and rules. A connection with only a domain outside the tailnet is not resolved for the
  subnet routes ahead of the rules: the address an IP rule's lookup picks, or the answer a `DIRECT` attempt (including
  `direct` mode and a smart group falling back to `DIRECT`) is sent to, looked up once on that dial's servers and IP
  version, sends it to `TAILSCALE` when an address the dial may try (for a UDP datagram, the one address it is sent to)
  falls in an accepted route; a domain a rule sends to a remote proxy stays with that proxy (a UDP datagram to it is
  still resolved locally after routing, as in mihomo). A connection whose inbound names its `proxy:` is not taken to
  `TAILSCALE` by these routing checks; when the named proxy is `DIRECT` and the target is already an address the node
  holds, the `DIRECT` dial or datagram still goes through `TAILSCALE`, as the core's own connections do and a
  `dialer-proxy`'s streams do; an address `DIRECT` looked up for a name is not. A peer's own address picked by an IP
  rule's lookup or answered for a `DIRECT` name does not take the connection to the peer; the rules go on. A `direct`
  node with `smux` hands names to its mux and is not judged. A UDP datagram through `DIRECT` keeps the rules' address
  only when the rules asked the servers `DIRECT` asks, as in mihomo, and the connection record shows the address a
  `DIRECT` connection reached: for a name the node carries, the one the node chose for it, and none when a proxy
  beyond the device resolved the name.
  Tailnet DNS queries are answered from the node's effective DNS snapshot
  without falling back to the tailnet's default resolvers. A node without `hostname` uses the device's system hostname
  (matching the official Tailscale client) rather than the executable name. A node with no `auth-key` and no saved
  login fails its dials at once with the login URL and logs it at warning level; hosts observe node state, login URLs,
  peers and traffic counters through `mesh.status` and `mesh.watch` (reporting `stopped` when disabled; this replaces
  the removed `nodeLogin` event on `events.watch`, so hosts migrate from `events.watch`/`nodeLogin` to `mesh.watch`
  and `mesh.status`; traffic counters are sampled when status is read, a later read returns the sample, and a new
  sample alone does not publish a `mesh.watch` event), and steer the running node with `mesh.setExitNode`, `mesh.logout` and `mesh.ping`. Reloading a profile with unchanged
  `mesh.tailscale` settings keeps the running node without re-logging in; `ephemeral: true` keeps state in memory;
  `state-dir` is confined to a subdirectory of the home directory outside protected host state. When the device's
  network changes or the TUN comes up, the node keeps its login and address and opens its UDP sockets again on the
  network now in use. A `dialer-proxy` carries all of the node's own traffic — control, DERP and WireGuard's UDP,
  rebuilding a dropped UDP association with backoff — including through outbounds such as SOCKS5, Shadowsocks, Trojan,
  VMess, VLESS, Hysteria2 and TUIC, while barring `TAILSCALE` (including warmed shared carriers) so the node never loops
  through itself. A UDP packet over 4096 bytes on that path is dropped. A build that pins the library's SHA-256 refuses
  any other library, so a library swapped in beside a core started with privileges does not run in it. Known limits: a
  proxy whose `server` is a domain outside the tailnet that resolves into an accepted subnet route still dials from a
  local socket, for TCP and UDP alike, and UDP through `DIRECT` as another proxy's `dialer-proxy` is sent from the
  device; in both cases, route the target to `TAILSCALE` with a rule or set `dialer-proxy: TAILSCALE` on the node. A WireGuard outbound whose peers
  mix tailnet and non-tailnet endpoints is rejected when built. Outbound ICMP ping and non-TCP/UDP protocols into the
  tailnet, inbound tailnet connections, subnet or exit-node advertisement, ACL tags, SSH, Taildrop, `system_interface`,
  relay/DERP serving and certificates are not supported.
- **mieru:** both transports work against mihomo's mieru listener; the UDP transport with a `dialer-proxy` is
  rejected when the node is built, and padding statistics are approximated.
- **Hysteria2 `realm-opts`:** works against mihomo's `hysteria2-realm` listener, including through two NATs; it speaks
  HTTP/1.1 to the control server (the realm `alpn` is ignored and redirects are not followed), and a node that also
  sets `dialer-proxy` is rejected when built.
- **ECH (`ech-opts`):** works from a `config` or an HTTPS record lookup, on both TLS backends and over QUIC; a
  Shadowsocks `v2ray-plugin` node with `ech-opts` is rejected when built.
  A server that rejects the ECH offer and sends `retry_configs` gets one more TCP connection with that list (as in
  sing-box, unlike mihomo); QUIC nodes do not retry.
- **sing-mux `brutal-opts`:** performs the exchange so the server paces its sends; see above for the client side.
- **`bbr-profile`:** `standard` is quinn's BBR; `conservative` and `aggressive` apply the profile's gains, startup
  length and drain rule, without overshoot detection or overestimate avoidance.
- **WireGuard `amnezia-wg-option`:** runs against amneziawg-go as the server, legacy and version 3. Version 3's
  content-padding addition, the rekey, reject, keepalive and handshake-attempt timings, and the transport-message part
  of random trailers are not applied; the node works and `config.warnings` names the options it sets.
- **Snell `obfs-opts` `shadow-tls`:** works against mihomo's Snell listener with ShadowTLS v2 and v3, over TCP and
  UDP, including Snell v6. Version 6 supports `default`, `unshaped` and `unsafe-raw` modes and an optional
  `userkey` (up to 255 bytes); its PSK must contain 12–255 bytes. Simple-obfs `tls`/`http` is rejected for v6.
  Snell with `restls` is rejected when built. On versions 1–5, `mode` and `userkey` are
  ignored with a warning; mihomo rejects nonempty values for these versions.
- **Snell connection reuse:** `reuse` selects CONNECT_V2 and its zero-chunk end marker, but Concord does not pool
  Snell connections; each dial opens a new connection. This also applies to Snell v4/v5.
- **TUN:** ICMP echo is forwarded from an unprivileged ICMP socket on Unix and a raw ICMP socket on Windows; only echo
  replies come back, so `traceroute` through the TUN shows no hops. On Linux the TUN uses offload whenever
  the device supports it, whatever `tun.gso` says (mihomo uses it only with `gso: true`); `gso: false` gets a warning
  that offload stays on. Other platforms have no offload in either core. `tun.congestion-controller` takes `cubic`
  (the default), `reno` and `bbr`; `bbr` is BBR v1 with pacing, ported from sing-tun's Go stack as that ports Linux
  `tcp_bbr.c`. `bbr3` runs as CUBIC with a warning. `tun.stack` is ignored without a warning, whatever its
  value: Concord has one TUN stack, its own userspace stack. On Windows
  the interface's forwarding, router-discovery, DAD and DNS-registration options are not set. `tun.dns-mode` is not
  read: with `auto-route` the TUN becomes the system resolver on every desktop platform, macOS included, where mihomo
  leaves it off unless `dns-mode` asks; the macOS entry lives in the dynamic store and goes away with the process.
  The keys that narrow what the TUN captures by package, Android user, uid range, port range, MAC address or route
  set are ignored, so the TUN captures other traffic than they say; the warning says so. An app that embeds Concord
  picks the apps that go through its TUN itself.
- **DNS:** a `dhcp://<interface>` upstream runs as `system://` with a warning. An `et://`, `easytier://`, `ts://` or
  `tailscale://` server is skipped with a warning: `ts://` and `tailscale://` are unnecessary because `mesh.tailscale`
  resolves MagicDNS names and split-DNS suffixes automatically from the node's effective DNS snapshot, and Concord has
  no `et://` DNS client. A list, such as `nameserver` or one `nameserver-policy` entry, left with no other server
  answers REFUSED, and a `nameserver` left so drops `fallback` as well, so those names do not go to another resolver.
- **Accepted without effect:** `inbound-tfo` (a non-empty value gets a warning).
- **Deprecated fingerprint names:** `chrome_psk`, the other `chrome_*` variants and `randomized` are read as `chrome`
  and `random` with a warning.
- **TProxy UDP** does not carry DSCP.
- **MITM:** `cron` scripts are not exercised end to end; WebSocket over HTTP/2, reclaiming upstream connections after
  90 s idle, and a per-chunk limit against zip bombs are not implemented. Body rewrites run on the blocking pool and
  give up after 5 s (the Surge script default), leaving the body as it came; a jq filter that never ends, such as
  `until(false; .)`, keeps its blocking thread busy until the process exits, as jaq cannot be interrupted.

A `domain` rule provider takes `format: domain-set`, Concord's own name for Surge's DOMAIN-SET files. It reads as
`text` does, but for one difference: a leading dot, as in `.example.com`, covers `example.com` itself too, where
mihomo's `text` reads it as the names under `example.com` only (Clash writes the Surge meaning `+.example.com`).

MITM header and body rewrites take two conditions of Concord's own after the URL, beyond Surge's form:
`request-head <re>`, and on an `http-response` rule `response-head <re>`. Each is matched against a head as Quantumult
X's `url-and-header` reads it: the request or status line, then every header as `Name: value`, each line ending in CRLF.
The rules of a phase are picked as it begins, so a rewrite earlier in the phase does not change what a condition sees.
`header-text-replace <re> <replacement>` rewrites that whole head, as Quantumult X's `request-header` and
`response-header` do. It may change a request's method, path and headers and a response's status and headers, but not
the host a request goes to (a `Host` line naming another host is put back), `Content-Length` or `Transfer-Encoding`; a
result that is not a head leaves the head as it was. A body rewrite whose first regex is literally `request-head` or
`response-head` reads as a condition; write it another way, such as `request-hea[d]`.
On a connection opened by an HTTP proxy CONNECT, USER-AGENT reads the CONNECT request's User-Agent until a
request is read, as Surge does, so it decides such a connection without decryption.
Requests the MITM engine reads are routed one by one when the rules may tell them apart: when a URL-REGEX or
USER-AGENT rule ahead of the one that decided the connection was undecided, or when a rewrite sends a request to
another server while the rules read requests. Each such request is routed with its URL, as rewrites, Map Local and
the request script left it, and its User-Agent; it reuses only a connection that leaves through the same chain. A
host the rules reject only until its requests are read is still decrypted, and a request a REJECT variant decides
gets the variant's reply (`REJECT-TINYGIF` a GIF, `REJECT-DICT` `{}`, `REJECT-DROP` no answer). While the rules
read requests, plain HTTP on port 80 is read for any host.
A request goes through header rewrites, then a URL rewrite and Map Local, then `request-body-mock`, body rewrites and
the request script, in Surge's order, each matching the URL and head the step before left; a response goes through
header rewrites, body rewrites and the response script.
A `map-local` line takes `request-head <re>` after its URL as well. `request-body-mock`, a list of Concord's own for
Loon's `mock-request-body`, takes `map-local`'s parameters but `status-code`: the first line whose URL and condition
match sends its data upstream in place of the request's body, a request that had none included, with `header=`
set over the request's headers; the body rewrites and the script after it see the mocked body.
An `http-request` or `http-response` script takes the same conditions as parameters, `request-head=<re>` and on
an `http-response` script `response-head=<re>`. The first script whose URL and conditions match runs, so one whose
conditions fail leaves the turn to the next. A body read whole for a script or a body rewrite keeps the trailers that
followed it, as gRPC's `grpc-status`; an `http-response` script sees them as `$response.trailers`, absent when there
were none, and `$done({trailers})` replaces them. With `full-header-mode=true` a script's headers come as `{field, value}` entries, one
per value, grouped by name in the order each name's values came, and `$done` takes `headers` in either form.
A script reads a body up to `limits.max-body-size` unless its line sets `max-size`, which may reach up to
`limits.body-buffer`, the memory all bodies share; `max-size=-1` takes all of it, where Surge sets no limit. A body
over its script's limit passes on as it came, the script unrun. `$notification.post` goes out on `events.watch` as a
`scriptNotification` as soon as it is posted, with the URL its fourth argument names as `url`, `open-url`, `openUrl`
or a bare string; none is kept for an app that is not watching.
A `hostname` entry may be one of Surge's tokens instead of a glob, `-` before it to exclude: `<ip-address>`,
`<ipv4-address>` and `<ipv6-address>` stand for a server reached by its address with no name in its TLS hello, and
`<simple-hostname>` for a name without a dot. A token takes no port. `hostname-disabled`, in the profile's `mitm` and
in a module's `[MITM]`, takes out of the `hostname` list the modules and the profile make the entries written the same,
exclusion and port included; an entry that only covers one stays.
`client-source-address` takes Surge's comma-separated addresses and CIDRs, `-` before one left out, and decrypts
only for the clients it names, all of them while it is empty. Under a TUN the device's own apps reach Concord from the
TUN's address, so a list that names only other clients leaves them as they are, as Surge does on a Mac.
`skip-server-cert-verify-hostname`, a list of Concord's own in `hostname`'s syntax, leaves the certificates of the
servers it names unchecked while `skip-server-cert-verify` is off, so an app can grant a module that asks for it no
more than its own hostnames.
MITM lines split on spaces, and a double-quoted run stays one field. As modules written for Surge expect, a quoted
value after `=` ends only at a quote followed by a space or the end of the line, so `data="{"code":0}"` keeps the
JSON's own quotes, and a field that starts with a quote not closed that way is taken as written, so a body rewrite's
`"key":\{.+\}` matches the key with its quotes.

A host reads a module (a Surge `.sgmodule`, a Loon plugin, a Quantumult X snippet or a Stash override) with
`mitm.readModule`, which answers with each line by its line number: what goes into the MITM lists, the rules and rule sets with their policies for the host to map, the
DNS, hosts and route changes in mihomo's keys, the remote files it reads, and every line Concord does not take with the
reason. A module's `force-http-engine-hosts` comes back as a list of its own, `force-http-hostname`, for the host to
decide on. A rule's `extended-matching` is reported as `extendedMatching`. On a DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD or
DOMAIN-WILDCARD rule, here and in a profile's own rules, it matches the name the flow was dialed by, the name sniffed
from it, and the Host header of a request the MITM engine routes one by one, any of them; the SNI is known only with
sniffing on, which Surge does always. On a URL-REGEX, RULE-SET or DOMAIN-SET rule it is not applied. A `map-local` line's `data-type=json`, which Loon writes and Surge's manual does not list, reads as text
sent as `application/json`.
A Loon plugin's `[Rewrite]` and `[Script]` lines read in both of Loon's syntaxes. In the `if … then` form the
`[Argument]` values come in with their types: a test on arguments alone is decided as the module is read, a line
whose test fails is left out as `disabled`, and a header test's `^` and `$` stand for the start and end of that
header's value. A value known only per request, such as a header written into an action's text or a capture outside
a URL rewrite, leaves its line out as `runtimeValue`; a condition the MITM lists cannot hold, such as `||` across
the URL and the method, as `condition`. A batch of JSON edits becomes one jq filter and a batch of body replacements
one rewrite; a batch of header edits is one rewrite per header. `reject_video` answers with an empty `video/mp4`
body, `response.json.jq_file` names a jq file fetched as a script is, and a mock whose file is base64 is decoded when
the rules are built. In Loon's old syntax a script's URL regex ignores case, as Loon's does, and
`argument=[{a},{b}]` hands the script its arguments as a JSON object. A JSON key path that starts with `$.`, which
authors write though Loon does not document it, starts at the body's root.
A Quantumult X snippet reads with or without its `[rewrite_local]`, `[filter_local]`, `[task_local]` and `[mitm]`
headers. Every rewrite type of its sample.conf is read; `request-header` and `response-header` rewrite the whole head
and `echo-response` sends a file the host fetches, with the type and headers written before it. A filter's
`force-cellular`, `multi-interface` and `via-interface` are dropped, as Concord does not pick interfaces. A task has
no time limit in Quantumult X and gets Concord's longest, 60 s; one with `require-devices` is left out as
`requirement`. `skip_src_ip` leaves those clients out of decryption; `skip_dst_ip`, which needs the address a host
resolves to, is left out as `setting`. `[rewrite_remote]` and `[filter_remote]` name files the host fetches itself.
A Stash override (`.stoverride`) reads its `http` lists, `cron` scripts, `rules`, `rule-providers`,
`script-providers`, `dns` and `hosts`, with `${args.name}` filled in as Stash's override arguments are, a lone
reference keeping the argument's type. An `http.mitm` host without a port covers 443 only, as Stash's does, and
`host:*` every port; `force-http-engine` comes back as `force-http-hostname`. Its JSON edits keep Stash's reading:
`replace` and `del` touch a value that is neither null nor false, and `add` writes one that is missing or null. A
rule provider becomes a rule provider of the profile with its own `behavior` (`domain`, `ipcidr` or `classical`) and
`format` (`yaml`, which Stash takes when none is given, `text` or `mrs`), read as mihomo reads them; an inline one's
classical rules are read as a `[Ruleset]` section's and its CIDRs are checked. A `file` provider, which names a
file on the device, a format the behavior does not take, such as `mrs` for `classical`, and a CIDR that does not
read leave the provider out as `ruleType`; a script provider with only `payload` is left out as `noAttachment`. A
module's `DOMAIN-SET` becomes a `domain` provider of format `domain-set`, so `.example.com` covers
`example.com` too, as in Surge.

A profile puts modules in force under `mitm.modules`: each has a `name` and either `text` or a `path` inside the
MITM directory (`mitm/` under the home directory), with `arguments` and `attachments` as `mitm.readModule` takes
them. `mitm.module-policy` maps a module's policy names to the profile's outbounds; a name it does not map is taken
as an outbound of that name, and a rule whose policy names none is left out, not sent to `MATCH`'s. The modules'
rules go ahead of the profile's in module order, their rule sets become rule providers, their DNS and hosts entries
edit the profile's, and their MITM lines follow the profile's; their `%INSERT%` hostnames come before the rest. A
module that cannot be read or repeats a name takes no effect and the profile still loads. Routes and the proxy bypass
list are the host's to apply. The remote files a module reads are fetched through the core, in the background after
an apply, and stored in `mitm/resources/` under names their content gives, with `mitm/module-resources.json`
mapping each URL to its file; a line whose file is not stored yet takes effect once it is, and a failed fetch keeps
the file an earlier one stored. So does a fetch whose content brings a compile error the profile in force does not
have, such as a script with a syntax error; its `resourceUpdate` fails with that error. At most four modules fetch at
once, and none while MITM is off. `adopt-resources` hands over, by URL, files the host stored itself. A module with
`enabled: false` is read but takes no effect and its files are not fetched; a host lists it so that they are kept.
With MITM on and a `modules` list, which then names every module the host has, each apply removes the files Concord
stored, fetched, adopted or written from a module's text, that no listed module reads any longer. Attached files are
the host's and stay, and nothing is removed while a listed module cannot be read.
`mitm.moduleStatus` answers whether each module is on, how it and each of its files stand, with why a fetch failed (`http` with its
status, `dns`, `tls`, `timeout`, `connection` or `other`), and `mitm.fetchModule` fetches one module's files
again, or every module's; each module's fetch is a `resourceUpdate` of kind `mitmModule`. Nothing fetches them
again on a timer.

Shadowsocks supports `gost-plugin` in WebSocket mode, including TLS and its default per-connection smux v1 stream.
Gost relay supports TCP, destination-bound UDP, forward mode, TLS and per-connection smux v1.
As with mihomo, its relay server needs `nodelay: true` so CONNECT is answered before application data,
and `mux.version: 1` when multiplexing is enabled.

## Outbounds mihomo Does Not Have

### NaiveProxy (`type: naive`)

The options are sing-box's `naive` outbound under kebab-case keys: `username`, `password`, `quic`,
`insecure-concurrency`, `headers` (sing-box `extra_headers`), `udp-over-tcp` and `udp-over-tcp-version`,
`stream-receive-window`, `quic-session-receive-window`, `quic-congestion-control` (`bbr`, `cubic` or `reno`), `sni`,
`skip-cert-verify`, `fingerprint` and `ech-opts`. Share links are DuckSoft's `naive+https://` and `naive+quic://`.
The wire follows naiveproxy, the protocol's owner; where sing-box's client, cronet-go, differs, Concord does what
naiveproxy does:

| Behaviour | sing-box (cronet-go) | Concord |
|---|---|---|
| Padding | Always Variant1; the request carries `Padding` of 30 to 61 characters and no `padding-type-request` | Negotiated as naiveproxy does: `padding` of 16 to 32 characters and `padding-type-request: 1, 0`, then the server's `padding-type-reply` (or, without one, its `padding` header) decides, so a server without padding gets plain bytes |
| The first connection to a node | Writes before the server answers | Waits for the answer, one round trip, while the node's padding is unknown; afterwards writes go out with the request, as cronet-go's do |
| Padding of the first eight writes | 0 to 255 bytes | naiveproxy's shape: a write under 100 bytes pads to at least 255 - its length, and a frame of 201 to 1023 bytes goes out in pieces of 100 to 200 bytes |
| `stream-receive-window` left out on iOS | 4 MiB | 128 MiB, as on every other platform |
| A server that offers only HTTP/1.1 | Chromium falls back to it | The dial fails; every naive server offers h2 |
| `tls.certificate` (a custom root) | Accepted | Not supported; pin the server with `fingerprint` or use `skip-cert-verify` |
| `skip-cert-verify` | Refused | Accepted |
| The QUIC handshake | Chromium's BoringSSL QUIC hello | quinn and rustls, as for Concord's other QUIC outbounds |

UDP needs `udp-over-tcp`, as in sing-box; without it the node does not offer UDP. naiveproxy's preamble (a few
requests on a new connection before the tunnels) and its tunnel rotation are not done; cronet-go does neither. When
the network changes, the node drops its HTTP/2 connections without a GOAWAY frame, where Chromium sends one first;
HTTP/3 connections are closed with a CONNECTION_CLOSE.

## Self-Compiled `linux-musl` Builds

Concord does not publish official `linux-musl` release binaries, and default builds keep the platform libc allocator.
On `linux-musl`, `musl`'s `mallocng` provides no `malloc_trim` equivalent, so after config reloads and rule or geo
updates Concord cannot ask the allocator to return freed pages to the OS unless an alternative allocator is selected.

Users compiling `concord-desktop` themselves for `linux-musl` environments (such as OpenWrt or Alpine) can opt in to
jemalloc with the default-off `jemalloc` Cargo feature. Prerequisites: add the Rust musl target
(`rustup target add aarch64-unknown-linux-musl`, since the repository toolchain does not include musl targets) and
provide a musl cross C/C++ toolchain and `make` so jemalloc can be compiled from C source:

```sh
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl -p concord-desktop --features jemalloc
```

On non-musl targets, `--features jemalloc` is a no-op and does not change the allocator.

- **Default tuning and runtime override**: On `linux-musl` with `--features jemalloc`, `concord` uses jemalloc with
  low-RSS compile-time defaults (`narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false`) and returns freed memory
  to the OS after config reloads and rule or geo updates. Any jemalloc option can be overridden at runtime through
  `_RJEM_MALLOC_CONF` (note the `_RJEM_` prefix).
- **4 KiB-page ARM64 Linux builds**: jemalloc builds for `aarch64-unknown-linux-*` default to a 64 KiB page size
  (`LG_PAGE=16`) so one binary can boot on 4 KiB, 16 KiB, and 64 KiB ARM64 kernels; Concord does not hardcode
  `LG_PAGE=12` because allocator initialization fails and the first allocation aborts if the runtime kernel page size
  exceeds the compiled page size. When building exclusively for 4 KiB-page ARM64 Linux or OpenWrt routers, set
  `JEMALLOC_SYS_WITH_LG_PAGE=12` at build time to avoid 64 KiB extent rounding overhead.
