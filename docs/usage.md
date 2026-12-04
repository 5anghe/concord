# Using Concord

## Building

Concord is built from source. The Rust toolchain is pinned in `rust-toolchain.toml` and installed by `rustup` on
first use. Run cargo from the repository root:

```sh
cargo build --release -p concord-desktop
```

The executable is written to `target/release/concord` (`concord.exe` on Windows). A release build uses link-time
optimisation and takes several minutes.

On Windows the build compiles BoringSSL from source and also needs:

- CMake, the MSVC build tools and LLVM (for `libclang`);
- NASM on x86_64;
- `clang-cl` and Ninja on ARM64.

Android's `libconcord.so` is built by the embedding application with the Android NDK.

## Running

```sh
concord run -c config.yaml
```

Concord loads the profile, opens the listeners it declares (`mixed-port`, `port`, `socks-port`, `redir-port`,
`tproxy-port`, `tun`, `listeners`, `tunnels`, `ss-config`, `vmess-config`) and logs to standard error at the profile's
`log-level`. Ctrl-C or SIGTERM stops it. `-f` is accepted for `-c`, as mihomo spells it.

TUN needs the privileges the platform requires to create a device and change routes.

### Running As A Server

A profile whose `listeners` declare protocol servers runs as a server with the same command; there is no separate
mode. A minimal Shadowsocks and VMess server:

```yaml
log-level: info
listeners:
  - name: ss-in
    type: shadowsocks
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: <base64 key of 16 bytes>
  - name: vmess-in
    type: vmess
    port: 10086
    certificate: certs/server.crt
    private-key: certs/server.key
    users:
      - username: alice
        uuid: <uuid>
rules:
  - MATCH,DIRECT
```

`listen` defaults to every address, as in mihomo, and `allow-lan` does not narrow a named listener. `certificate`,
`private-key` and `ech-key` take inline PEM or a path inside the home directory (watched and reloaded automatically
when the file changes); a path that leaves it or goes through a
symbolic link is refused, as provider paths are. Compatible `ECH KEYS` PEM keypairs for `ech-key` can be generated
with `mihomo generate ech-keypair <public_name>`. For automatic ECH retry (`retry_configs`) to work on clients that
consume `retry_configs` (such as Concord and sing-box; mihomo does not consume `retry_configs`) when holding a stale
ECH config, the listener's `certificate` must also cover that `public_name` (for example as a Subject Alternative
Name), because the client verifies the outer handshake certificate against `public_name` before accepting the
server's `retry_configs`. Rules see each connection's listener as `IN-NAME` and its user as
`IN-USER`; a listener's `proxy` or `rule` sends its connections to that node or sub-rule. A port that cannot be bound
is logged and tried again on the next reload while the other ports serve. [compatibility.md](compatibility.md)
lists the types and options served.

The server is the `concord` executable built as in [Building](#building); no separate server package is released.
`-d` sets the home directory the certificate paths and provider files are read from, and SIGHUP reloads the profile
as below. Ports below 1024 need the privilege the platform asks for, `CAP_NET_BIND_SERVICE` on Linux.

### Checking A Profile

```sh
concord -t -c config.yaml
```

Loads the profile without running it and prints what applying it would warn about as JSON,
`{"warnings": [{"level", "code", "path", "message"}]}`, or `{"error": "..."}` with exit status 1 when it does not
load. `--android` checks it as the Android build loads it. While `mitm` is enabled, each of its lines that cannot be
read is skipped and reported (`mitm_line`, with the line of the profile); jq and cron expressions, scripts and the
files a line names are checked when the section is applied.

### Reloading

On macOS and Linux, SIGHUP reads the profile again. A profile that fails validation leaves the running configuration
in place, and the error is logged.

## The Home Directory

The home directory (`-d`, default `~/.config/concord`) holds:

- `config.yaml`, the working copy of the profile, which Concord replaces with the `-c` file on every start and
  reload. Edit the `-c` file, not this copy;
- provider caches;
- geodata.

### Geodata

`GEOIP` reads `Country.mmdb` (or `geoip.metadb`), `IP-ASN` reads `ASN.mmdb` and `GEOSITE` reads `GeoSite.dat` from
the home directory. A file that a rule needs and the directory lacks is downloaded from the profile's `geox-url`,
which defaults to the `MetaCubeX/meta-rules-dat` releases. Files placed there beforehand are used as they are.

## Dashboards

The profile's `external-controller` and `secret` serve the Clash REST API, so dashboards such as metacubexd, zashboard
and yacd connect as they do to other Clash cores. [compatibility.md](compatibility.md) lists the endpoints that differ.

## Embedding

An application can run Concord as a child process on desktop or load `libconcord.so` on Android, and drive it through
the JSON-RPC 2.0 API described in [`schema/api.json`](../schema/api.json): configuration, connections, traffic, logs
and DNS queries, with cancellation and live streams.

## MITM Resource Limits

When `mitm.enable` is true, Concord selects platform defaults internally (`LimitsProfile::Desktop` vs
`LimitsProfile::Android`) from a single total memory budget and Surge's concurrency/body defaults. Any field set to a
positive value under `mitm.limits` overrides the default; omitting `memory-budget` uses the platform default (or accepts
a legacy explicit `capture-bytes` without a budget), whereas an explicit `memory-budget <= 0` or a budget smaller than
fixed allocations (plus any explicit `capture-bytes`) is rejected. Omitting `capture-bytes` derives it as the residual
of the effective budget after fixed allocations.

| Setting | Desktop default | Android default | Notes |
| --- | --- | --- | --- |
| `memory-budget` | `486 MiB` (`509,607,936 B`) | `97,021,184 B` (~92.53 MiB) | Total MITM memory budget; Android budget is sized so residual `capture-bytes` stays `16 MiB` |
| `script-concurrency` | `2` | `2` | Engine-wide script concurrency shared by HTTP, task, and hook scripts (Surge JSC limit) |
| `max-body-size` (`B`) | `10 MiB` | `1 MiB` | Surge macOS / iOS `max-size` defaults; responses over `max-size` pass through untouched (original encoding and bytes) unless a module sets `max-size`. A request body rewrite follows Surge instead: it reads up to 32 MiB and the exchange fails past that, and a chunked or `Expect: 100-continue` request is not rewritten |
| `body-buffer` | `40 MiB` (`2 * C * B`) | `4 MiB` (`2 * C * B`) | Shared request/response body permit pool |
| `script-memory` | `240 MiB` (`12 * C * B`) | `24 MiB` (`12 * C * B`) | Total live QuickJS heap pool; per-slot runtime limit is `script-memory / script-concurrency` (`12 * B` multiplier: `120 MiB` desktop, `12 MiB` Android). Config-time syntax checks run outside this pool under a dedicated compile mutex (at most one transient runtime capped at the candidate single-slot size, from trusted user-installed modules) |
| `capture-entries` | `2000` | `500` | Maximum retained HTTP capture records |
| `capture-bytes` | `43,928,576 B` (~41.89 MiB) | `16 MiB` (`16,777,216 B`) | Residual capture body byte cap after fixed allocations |
| `certificate-cache` | `1024` | `256` | Forged leaf certificate LRU capacity (Android sizes 1:1 with `max-sessions`) |
| `max-sessions` | `0` (unbounded) | `256` | Maximum concurrent decrypted TLS sessions |

Fixed MITM script and UI product limits across both platforms:

- Persistent script store total cap (`$persistentStore`): `8 MiB` on disk and in memory.
- Persistent script store per-value cap (`$persistentStore.write`): `4 MiB` on both desktop and Android (Surge documents `4 MB` on iOS and `32 MB` on Mac).
- Maximum per-request/response script timeout: `60 s` (default `5 s`).
- Maximum cron/event/generic task script timeout: `3600 s`.
- Maximum `console.log` lines retained for manual script run output: `200`.

Budget accounting reserves used to derive residual `capture-bytes` from `memory-budget`:

- Body buffering/rewrite budget reserve (`3 * body-buffer`): the budget formula reserves `3x` `body-buffer` across raw wire frames (`<= 1x`, a lone frame as it came and several copied into one buffer), decoded text (`<= 1x`), and bounded replacement output (`<= 1x`). At runtime, an engine-wide FIFO `BodyPool` shared across MITM reloads enforces `body-buffer` (`2 * C * B`) dynamically without per-generation overlap; each admitted body reserves `Content-Length` (when known and unencoded) or `max-body-size` at admission and tops up incrementally via `BodyLease::ensure` to the largest sum of the buffers alive at once (wire frames, decoded text, rewrite input and output). A body that already holds budget never queues for more; when the pool cannot give it at once, the body passes on as it came. The body of an uncompressed message is one copy that the rewrite, the script and the wire share. A script that takes a body pays for the input written for it until the script engine has it; when the pool has no room the script is skipped, and, as after any script failure, a body already decoded for it is sent decoded, framed for its decoded length. The buffers a TLS ClientHello is read into are charged to the same pool; when it has no room, the connection is relayed undecrypted, so a very small or full `body-buffer` decrypts no TLS (a browser's ClientHello takes a few KiB of free room; the two buffers MITM grows for the largest accepted take 128 KiB). Request-phase permits release once the outbound request finishes sending instead of lingering across a streaming response, a prefix collected from a body that turns out not to fit keeps its permits until it has been handed on or dropped, and rewrite `Overflow`/`Timeout` fallbacks retain raw-frame permits until both the worker and wire transmission complete (discarding partial rewrites, bypassing downstream body processing in that direction, and forwarding the original wire bytes, `Content-Encoding`, length or chunked framing, and trailers untouched, though DATA frames already collected may be joined). The optional gzip header fields are held outside the pool, each below 64 KiB: the extra field is allocated at its declared length as soon as that length is read, before its bytes arrive. This `3x` factor remains a budget-formula planning reserve rather than a strict worst-case upper bound; post-`poll_frame` transport `Bytes` retention, backing-capacity headroom and enlarged script-output budgets remain outside this closure.
- jq evaluation note (outside the `3 * body-buffer` reserve):
  - Remote JSON nesting depth is pre-scanned in `O(n)` time and `O(1)` stack on every JSON parse entry point (outer body input and native `fromjson`), matching `serde_json`'s default depth boundary (`128`: up to `127` nested containers accepted, `128` rejected). Native `fromjson` streams lazily and stops on the first parse error.
  - jq runs on a dedicated `"mitm-jq"` thread with an explicit `8 MiB` stack (analogue to the Linux/macOS default main-thread stack) so Tokio worker stack configuration cannot cause recursion overflow. Concurrent jq threads (including timed-out evaluations still unwinding) are bounded engine-wide to `script-concurrency` (`C`); requests unable to acquire a slot within the body wait window bypass untouched.
  - Untrusted remote JSON input is bounded by `max-body-size` (`B`, matching Surge's `body-json-jq` over full `max-size`), with no separate jq input cap; the process memory watchdog provides the backstop. Single-input AST expansion (`jaq-json 2.0.3` with `Val = 16 B`, `Map = 64 B` on 64-bit / `40 B` on 32-bit), lazy serialization (currently pre-pushing `Vec<FmtItem>` on accepted values, and formatting a `BigInt` that passes the digit-count precheck into a temporary string before its output is charged), and allocator-size-class / full-concurrency whole-process bounds are tracked alongside the follow-up body-accounting hardening pass.
  - Filter-constructed intermediates come from trusted user-installed module configurations (`jaq-core 3.1.2` provides no memory hook). The rewrite timeout (`5 s`) only abandons waiting and forwards the original body immediately; the evaluation thread runs to completion and holds both its `BodyLease` permits and its `jq` concurrency slot until it exits.
- Active decrypted TLS/HTTP session reserve: `96 KiB` per session (product planning reserve, not a worst-case mechanism bound; `rustls` lazily allocates up to `16 KiB` plaintext + `64 KiB` send buffers per side and `hyper` H1/H2 lazily allocates read/window buffers under backpressure).
- Per-entry capture container/index reserve: `2 KiB` per `capture-entries` record (product planning reserve for typical ~20-header exchanges covering `BTreeMap`/`Vec` containers, store indices, and allocator rounding beyond `Exchange::footprint()`).
- Forged leaf certificate cache reserve: `2253 B` (~2.2 KiB) per `certificate-cache` entry (product planning reserve for typical 1–2 SAN P-256 leaves covering two DER copies plus `Leaf`/`CertifiedKey`/`HashMap` metadata, sharing one P-256 keypair).

Fixed MITM certificate and connection limits:

- Forged leaf certificates are valid for `365` days from issue, or until the CA expires if that is sooner, backdated `1 h` so a client whose clock runs up to an hour slow still accepts them, and are reissued once `30` days old or when the device clock is set back before their issue. A generated CA is valid for `10` years.
- A connection MITM covers is relayed as is, undecrypted, when its first byte takes over `5 s` to arrive, or the rest of its TLS ClientHello (or the start of its HTTP request) another `10 s`.
- Connecting to the upstream and completing its TLS handshake is given `15 s`, past which the connection is relayed as is; the client's TLS handshake that follows, including signing its leaf, is given another `15 s`, past which the connection is closed.
- A decrypted HTTP/1.1 or HTTP/2 client connection is closed after `30 s` with no request under way; a request head still arriving counts as idle, so a client sending one slowly is closed too. HTTP/2 connections used to stay open up to `5 min` idle; a client opens a new one when it next sends a request.
- A decrypted connection with a request under way is not closed for lack of progress, since a silent long poll or event stream looks the same as a stalled one. It holds its `max-sessions` slot until either side or MITM ends it; connections past the limit are relayed undecrypted.
- `$httpClient` follows up to `20` redirects, as browsers do, turning only a `POST` into a `GET` on `301` and `302`; its `timeout` (default `5 s`) bounds the whole request, the upstream TLS handshake included. A `timeout` below `300` is in seconds, as in Surge; `300` or more is in milliseconds, as in Loon.
