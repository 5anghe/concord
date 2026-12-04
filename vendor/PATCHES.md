# Vendored crates

Each crate here is the crates.io release named below with the listed changes, wired in through `[patch.crates-io]` in
the workspace `Cargo.toml`. Every source change carries a `Concord:` comment. To upgrade, unpack the new release, replay
the changes below, and compare against the registry copy:

```sh
diff -r ~/.cargo/registry/src/index.crates.io-*/shadowsocks-1.25.0 vendor/shadowsocks
```

A change to a vendored crate adds its entry here in the same commit. Each bullet that opens with backticked paths
lists files that differ from the release, a path relative to the crate, a trailing part of the bullet's first path, or
a directory ending in `/`. `vendor/UPSTREAM.sha256` holds the SHA-256 of every file in each pinned package as cargo
unpacks it, and xtask's `vendor_patches` test (part of `cargo test --workspace`) fails when a file differs without a
bullet or a bullet names a file that does not differ. An upgrade regenerates the manifest from the new release:

```sh
cd ~/.cargo/registry/src/index.crates.io-*/shadowsocks-1.25.0 &&
  find . -type f ! -name .cargo-ok | LC_ALL=C sort | xargs shasum -a 256 | sed 's#  \./#  shadowsocks/#'
```

### Upstream route

Each change below should reach its upstream, so the vendored copy can go, unless its row says otherwise. A row's
status is what this file records; check the tracker before acting on it. When upstream releases the change: drop the
crate's directory, its `[patch.crates-io]` entry and its lines in `UPSTREAM.sha256`, and the section below.

| Crate | Change | Upstream | Route |
|---|---|---|---|
| boring | Read-only `SslRef` record-layer accessors | None | None planned: the change stays in the vendored copy |
| h3 | Bound frame and DATA read-ahead | hyperium/h3#344, `c916ed5a` (frame headers); #328 and #386 are related | Backport #344; propose the DATA-body extension to hyperium/h3 |
| h3 | Opt-in draft-00 datagram SETTINGS for WARP | None | Propose the default-off client builder switch to hyperium/h3 |
| h3 | Discard unknown frames as they arrive; bound HEADERS and SETTINGS before buffering | None; quic-go bounds both (`http3/frames.go:134`, `:182`) | Propose to hyperium/h3 with the decoder tests |
| h3 | Fix 0.0.8 rustc warnings under current toolchains | hyperium/h3#318, `18df8ceb` (on master, unreleased) | Backport #318; drop once upgrading past a release that includes it |
| h3 | QPACK Huffman-codes a string only when that is shorter | None as of 0.0.8 | PR to hyperium/h3 citing Chromium's QPACK encoder and quic-go's, which both choose so |
| h3 | `client::Builder::open_qpack_streams`, `grease_control_only`, `priority_update` | None | None planned: only the NaiveProxy outbound's fingerprint uses them |
| h3 | `quic::SendStream::poll_acked` and `RequestStream::poll_acked` | None | Propose with the quinn change, as a way to reset a request without losing its last writes |
| h3-quinn | Public `SendStream::new` and `RecvStream::new` | None | Propose to hyperium/h3 |
| h3-quinn | `SendStream::poll_acked` over quinn's | None | With the h3 change |
| h3-quinn | `RecvStream` keeps its quinn stream while a read waits, so `stop_sending` and `recv_id` do not panic | None | Issue and PR to hyperium/h3 with the NaiveProxy stop-while-reading test |
| gotatun | Deliver already-ready encrypted IP packets to the bounded UDP queue together | None yet | Propose the batch handoff to mullvad/gotatun |
| h2 | Ignore DATA and HEADERS on forgotten client streams | None as of 0.4.20 | Issue and PR to hyperium/h2 with the delayed-DATA-after-reset transport test |
| h2 | Opt-in split-I/O client direct DATA writes | None as of 0.4.20 | Propose internal `CodecRead`/`CodecWrite` split and a flush-coupled backpressure hook to hyperium/h2; full split-transport direct-write API: none planned unless upstream asks |
| h2 | `SendStream::poll_drained` before a reset | None as of 0.4.20 | Propose to hyperium/h2 with the NaiveProxy tunnel-close transport test |
| h2 | Request priority through `ext::StreamPriority` | None | None planned: only the NaiveProxy outbound's fingerprint uses it |
| h2 | Huffman-code a string only when that is shorter | None as of 0.4.20 | PR to hyperium/h2 citing Go's hpack, Chromium's encoder and nghttp2, which all choose so |
| h2 | `client::Builder::index_pseudo_headers` | None | None planned: only the NaiveProxy outbound's fingerprint uses it |
| h2 | `SendStream::send_reset_padded` | None | None planned: only the NaiveProxy outbound's fingerprint uses it |
| h2 | `SendStream::reset_handle` | None as of 0.4.20 | Propose to hyperium/h2 with the h2mux open-deadline tests: a request's owner cancels it while the body writer holds the `SendStream` |
| mio | High-resolution timed waits on Windows | None | PR to tokio-rs/mio, citing Go's default poller path |
| mio | Overlapped `ConnectEx` over `mio`'s IOCP on Windows | None | PR to tokio-rs/mio, citing Go 1.27.3 `net/fd_windows.go:122-139,167-180` |
| mio | Avoid double `Arc::forget` on immediate `NamedPipe` continuation writes | None as of 1.2.4 | Bug-fix PR to tokio-rs/mio |
| mio | Pass `&mut [MaybeUninit<u8>]` spare capacity to `NamedPipe` `read_overlapped` | None as of 1.2.4 | Bug-fix PR to tokio-rs/mio |
| mio | Nanosecond timed waits through `epoll_pwait2` on Linux | None | PR to tokio-rs/mio |
| quinn | `MAX_TRANSMIT_DATAGRAMS` 80 (`MAX_TRANSMIT_SEGMENTS` stays at upstream's 10) | n0-computer/noq#636 (noq) | Propose raising the driver pass limit to quinn-rs/quinn with the bulk-upload yield and context-switch measurement |
| quinn | Stamp each received batch with its own read time | None; quinn `main` `8fe66c3` passes one `now` | PR with `crates/proxy/tests/quinn_recv_time.rs` as the regression |
| quinn | Lease receive scratch for a socket poll instead of an endpoint lifetime | None | Propose to quinn-rs/quinn with the endpoint sharing regression and receive-buffer lease contracts |
| quinn | A connection whose driver has ended lets go of its socket | None | Propose to quinn-rs/quinn with the release contract of `crates/quic/src/release.rs` |
| quinn | Hold one UDP_GRO socket for the process so per-connection sockets do not flip the kernel's encapsulation static keys | None | Propose to quinn-rs/quinn, or to quinn-udp where `UdpSocketState::new` sets UDP_GRO |
| quinn | `SendStream::poll_acked` | None | Propose to quinn-rs/quinn with the quinn-proto change and the `quinn_pto.rs` contracts |
| quinn | Public `RecvStream::poll_read_chunk` | None | Propose with the h3-quinn change; quinn's `read_chunk` future already wraps it |
| quinn | Read-only `Incoming::initial_src_cid` | None as of 0.11.12 (`quinn/src/incoming.rs:98-100` exposes only `orig_dst_cid`) | Propose with the `quinn-proto` `Incoming::initial_src_cid` accessor |
| quinn-proto | `send_quantum`, `on_packet_lost`, `min_pacing_delay` and explicit-rate pacing | quinn-rs/quinn#2481; merged as noq#611 | Follow #2481. `min_pacing_delay` is Concord's own addition and needs its own proposal; the pacer changes cannot move into `quic/src/congestion.rs` while the controller API lacks these hooks |
| quinn-proto | Requeue unacknowledged STREAM data on a PTO; withdraw acknowledged copies | None; quinn `main` `765abecf` requeues only control frames | PR with the recovery contracts of `crates/proxy/tests/quinn_pto.rs` |
| quinn-proto | `SendStream::wait_acked` and `StreamEvent::Acked` | None | With the quinn change |
| quinn-proto | A DATAGRAM-only packet does not bundle a pending ACK | None | PR citing quic-go's default path and the `quinn_pto.rs` ACK contracts |
| quinn-proto | `ControllerFactory::build_migrated` and `PathData::migrated` | None | Propose to quinn-rs/quinn alongside the controller hooks so migration can carry state without changing `PathData::reset` |
| quinn-proto | Reject a STREAM FIN below already-received offsets and unify final-size checks | quinn-rs/quinn `abd6dc645d` (on main, unreleased) | Backport `abd6dc645d`; drop once upgrading past a release that includes it |
| quinn-proto | Accept wide-encoded numeric transport parameters; reject duplicate `grease_quic_bit`, `min_ack_delay`, and ignored/unknown IDs | quinn-rs/quinn `48854d4863`, `fbc8fa252a` (on main, unreleased); unknown IDs not yet upstream | Backport `48854d4863` and `fbc8fa252a`; propose duplicate unknown-ID rejection citing RFC 9000 §7.4 |
| quinn-proto | Enforce the full RFC 9000 §12.4/§12.5 0-RTT frame permission table | quinn-rs/quinn `e7779a461b` (on main, unreleased) | Backport `e7779a461b`; drop once upgrading past a release that includes it |
| quinn-proto | Accept matching `PATH_RESPONSE` on any network path (RFC 9000 §8.2.3) | None as of `7f612970` | Propose to quinn-rs/quinn with the cross-path validation contract in `crates/quic/tests/quinn_rfc.rs` |
| quinn-proto | Reject `RETIRE_CONNECTION_ID` for unissued sequence `>= issued` or carrying packet `dst_cid` (RFC 9000 §19.16) | None as of `7f612970` | Propose to quinn-rs/quinn with the retirement contracts in `crates/quic/tests/quinn_rfc.rs` |
| quinn-proto | Reset `pto_count` and `loss_probes` when discarding a packet number space (RFC 9002 §6.2.2, Appendix A.11) | None as of `7f612970` | Propose to quinn-rs/quinn with the key-discard PTO contract in `crates/quic/tests/quinn_rfc.rs` |
| quinn-proto | Check 62-bit packet payload length, Initial token length, and ACK range count in `u64` before narrowing to `usize` | None as of `7f612970` | Propose to quinn-rs/quinn for 32-bit target safety |
| quinn-proto | Initialize stock BBR `min_rtt` on the first positive ACK sample, expire it independently of `app_limited`, and detect quiescence exit from per-packet path flight and the protocol-specific application-limited rule | None as of `7f612970` | Propose to quinn-rs/quinn citing Google quiche `bbr_sender.cc`, mihomo `bbr_sender.go:425-426,841`, sing-quic `bandwidth_sampler.go:634-635`, and RFC 9002 §6.3 |
| quinn-proto | Decouple `TransportConfig::max_datagram_frame_size` from `datagram_receive_buffer_size` (clamped to window), enforce exact wire frame length with `PROTOCOL_VIOLATION`, and reject sending when peer `max_datagram_frame_size < 2` (RFC 9221 §3) | None as of `7f612970` | Propose to quinn-rs/quinn with the DATAGRAM frame-limit and send-bound contracts in `crates/quic/tests/quinn_rfc.rs` |
| quinn-proto | Read-only `Incoming::initial_src_cid` | None as of 0.11.19 (`quinn-proto/src/endpoint.rs:1224-1228` exposes only `orig_dst_cid`) | Propose to quinn-rs/quinn alongside `quinn::Incoming::initial_src_cid` |
| rustls | Check that a buffered client can be exported to the record engine | None | PR adding the eligibility check next to rustls's kernel-TLS export |
| shadowsocks | Zero the AEAD-2022 request padding | None | Small bug-fix PR first: the padding was uninitialized memory |
| shadowsocks | Send the first write over as many chunks as it needs | None | Bug-fix PR |
| shadowsocks | AEAD-2022 padding of 1 to 900 bytes under 900-byte payloads | None | PR citing sing-shadowsocks |
| shadowsocks | `set_clock`; split halves; owned in-place writes | None | Last, as one design discussion: the largest and most Concord-specific |
| shadowsocks | Cache a UDP cipher by key bytes, and only after its packet opens | None | Bug-fix PR: unauthenticated datagrams fill the cache |
| tailscale | `Manager.SetConfigHook`, `Manager.QueryTailnet`, and `Resolver.QueryTailnet` / `SplitRouteFor` | None | Propose an effective-DNS observer hook and a no-default tailnet query path to metacubex/tailscale |
| tokio | Notify peer workers only after `transition_from_parked` removes self from `idle.sleepers` | None | Bug-fix PR |
| tokio | Check pending queues in `transition_worker_from_searching` before waking a parked worker | None | Bug-fix PR |
| tokio | Notify peer workers on `yield_now` only when `should_notify_others()` is true | None | Bug-fix PR |
| tokio | Fire traditional wheel timers at their nanosecond deadline instead of rounding up to the next millisecond | None | Propose to tokio-rs/tokio |
| tokio | Use `mio`'s overlapped `ConnectEx` for Windows TCP connects | None | Propose to tokio-rs/tokio alongside the `mio` `ConnectEx` hook, citing Go 1.27.3 `net/fd_windows.go:122-139,167-180` |
| tun-rs | `AsyncDevice::into_sync` keeps the owned device | None | PR to tun-rs |

## boring 5.4.0

The package archive checksum is `7227623e47342428b893b9401d85cae09c4656aecaae524206652e8f6a6246c4`.

- `src/ssl/mod.rs`: `SslRef` gains `has_pending`, `read_sequence`, `write_sequence`, `shutdown_state` and
  `key_block`, read-only wrappers over `SSL_has_pending`, `SSL_get_read_sequence`, `SSL_get_write_sequence`,
  `SSL_get_shutdown`, and `SSL_get_key_block_len` with `SSL_generate_key_block`. `concord-tls` reads them once per
  connection, when a finished BoringSSL handshake hands its keys and sequence numbers to the directional record layer
  (`crates/tls/src/boring_backend.rs` `record_state`). The release wraps none of them on `SslRef` (`get_shutdown` is
  on `SslStream` and takes `&mut self`), so tls otherwise needs `boring-sys` and `unsafe`. No upstream PR is planned.

## gotatun 0.10.2

The package archive checksum is `5e37c2134d46523ed5b3c4bbdb578225e2e7379d03aea65baef41584725b1991`.

- `src/device/mod.rs`, `src/udp/buffer.rs`: the outgoing task encrypts the group its IP device already returned and
  publishes each contiguous group of same-family packets to the existing UDP queue. Each group stops at the smaller of
  the transport batch limit and the channel capacity. Reserving one channel slot per packet keeps backpressure in packet
  units. The producer fills these slots without awaiting between sends. The UDP task can still drain concurrently.
  An isolated IP packet, a transport that sends one packet at a time, and packets from timers or the receive task use
  the usual single enqueue. This follows wireguard-go's batch handoff between the device reader, encryption and sender
  (`device/send.go` in metacubex/wireguard-go `a6cecdd7`). Upstream gotatun queues each packet as it encrypts it.
- `Cargo.toml`, `benches/`, `tests/`: the `[[test]]` and `[[bench]]` targets are removed with their sources.
- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

## h2 0.4.20

The package archive checksum is `7d29020232d6aa3fb1daca64c1127cf662cf97f254ae16c18c05b8ab635fc118`.

- `src/proto/streams/streams.rs`: a client ignores HEADERS, and refunds and ignores DATA, on forgotten streams it
  initiated, matching the pinned Go HTTP/2 client's cancellation handling. The bounded reset history can discard a
  canceled stream before its in-flight response DATA arrives; turning that DATA into new protocol-error resets
  otherwise exhausts the connection's local-error budget. Future stream IDs and the server path retain their
  errors. Ignored non-final DATA retains the existing framing guard and releases its accounting immediately, since
  no payload is buffered. Reset limits, flow-control limits and empty non-final DATA limits are unchanged.
  Workspace transport tests cover delayed DATA after cancellation beyond the reset-history bound, connection
  flow-control refunds, connection reuse, unsolicited DATA and the empty-frame guard. Upstream h2 has no
  equivalent as of 0.4.20.
- `src/share.rs`, `src/proto/streams/streams.rs`, `src/proto/streams/prioritize.rs`: `SendStream::poll_drained` is
  ready once none of the stream's queued DATA waits for the connection (`buffered_send_data` is 0) or the stream is
  closed; `Prioritize::pop_frame` wakes the stream's send task when it takes the last queued bytes. Upstream's
  `send_reset` and the reset a dropped stream schedules both discard queued DATA, so a caller that ends a stream
  with RST_STREAM instead of END_STREAM has no way to send its last writes first. `h2io::H2Body::without_half_close`
  waits on it before its reset; on a split-I/O connection, which the NaiveProxy outbound now uses, direct writes
  queue no DATA and it is ready at once, so it only matters for such a tunnel on a plain connection, which no
  outbound opens today. `crates/transport` tests check that every byte written before the shutdown reaches the
  server ahead of the reset on both connections, and that a peer granting no window gets the reset after the drain
  limit. A direct write the peer grants no window waits in `poll_write_direct`, as a queued write waits for
  capacity: nothing bounds it short of the connection closing or failing `h2io`'s liveness check, which runs only
  ahead of a new stream and passes while the peer keeps sending. Go's HTTP/2 client (`metacubex/http v0.1.8`
  `h2_bundle.go:9315-9350` `awaitFlowControl`) and Chromium's `SpdyStream` likewise leave a write waiting for peer
  window unbounded while the connection stays alive.
- `src/client.rs`, `src/share.rs`, `src/codec/mod.rs`, `src/codec/framed_write.rs`, `src/proto/mod.rs`, `src/proto/direct_writer.rs`, `src/proto/connection.rs`, `src/proto/go_away.rs`, `src/proto/ping_pong.rs`, `src/proto/settings.rs`, `src/proto/streams/mod.rs`, `src/proto/streams/streams.rs`, `src/proto/streams/send.rs`, `src/proto/streams/prioritize.rs`, `src/proto/streams/recv.rs`:

  opt-in client split-I/O handshake (`client::Builder::handshake_split(read, write)`), `SplitConnection` accessors behind the `unstable` feature, for the upstream suites (`set_target_window_size`, `set_initial_window_size`, `max_concurrent_send_streams`), and synchronous direct DATA write (`SendStream::poll_write_direct` / `poll_flush_direct`; the 15 files listed here differ from `h2 0.4.20` by +2,274/-311 lines in total, other patches to them included). Existing `client::handshake`, `server`, and `SendStream::send_data` paths behave as before. `proto::Connection` and `SplitConnection` share `ConnectionInner` for what does not depend on I/O (its construction, the window and settings accessors, the closing error, the dispatch of a received frame, the pending PING, PONG, SETTINGS and refusal frames, and the two GOAWAY decisions, whose order is upstream's, unlike the shared writer, its queues and its wakeups, which are Concord's; both deref to it), and `client::Builder` builds the `proto::Config` and applies the receive limits for both handshakes, so the two connections differ only in `poll` and their write paths. `SplitConnection` keeps `FramedRead<R>` exclusively on the connection task (so queued DATA does not stall incoming frames; a pending control frame is still written before more is read, as upstream does), while `FramedWrite<W>` is shared through `DirectWriter` under a short mutex guarding only non-blocking polls. Each direct write checks RFC 9113 stream-open/HEADERS order (HPACK encoding runs inside the writer lock), peer stream+connection flow control, and an empty encoder, sends at most one DATA frame bounded by `min(len, peer_max_frame_size, peer_window)` tagged with `Prioritized::is_direct` (so `Prioritize::reclaim_frame_inner` drops direct DATA frames directly without a sideband flag), prioritizes connection control frames, and flushes inline when non-blocking. Any in-flight frame buffered in `sink` is owned by `sink` itself (tracked by `flush_pending` and monotonic `flush_seq`), and the shared flush and control-frame polls of `sink` use a connection-scoped `IoFanout` waker (the handshake and the `Closing` shutdown use the caller's own) so multiple tasks never steal each other's single `AsyncWrite` readiness waker; `SplitConnection` (for control frames, stream queues, and `Closing`, which flushes already-buffered frames such as EOS in `poll_shutdown` before shutting the streams out and calling `sink.shutdown`) and any sibling stream can therefore finish flushing it without waiting on a caller that abandoned a `Pending` write while keeping `SendStream` alive. Completing a flush wakes satisfied `poll_flush_direct` waiters and, once `sink` becomes idle, wakes any parked `SplitConnection` along with queued `poll_write_direct` waiters so neither an abandoned write future ahead in the queue nor an idle early-return on the connection task can strand following sibling streams. `poll_write_direct` returns `Ready(0)` on empty non-EOS writes even while a frame is mid-flush, flushes any residual frame before invoking `make_buf` (so `Pending` consumes zero caller bytes and callers can safely cancel or replace their buffer), and returns `Ready(n)` once the new frame is accepted into `sink` (waking `SplitConnection` to finish any partial flush on `WouldBlock`; a write error in that same call still returns `Ready(n)` and reaches the next flush or write); `poll_flush_direct` waits until `flush_seq` reaches the stream's target. In `src/proto/direct_writer.rs` the sink is held with its phase (`Open`, `Closing`, `ConnOnly`) and the state of its in-flight flush (all gone once dead), only `Open` taking direct writes, `poll_write_direct` and `poll_flush_direct` callers wait in separate queues, and `release` alone decides who an idle sink wakes. There the connection task flushes through `poll_flush_sink_for_conn`, which records the `IoFanout` epoch it is watching, and streams through `poll_flush_sink`; both share one flush that reclaims the frame and advances `flush_seq` only on success, and `src/proto/connection.rs` maps its result in `flush_split` and hands the writer on in `finish_split`. Fatal write I/O errors record `conn_error` under `writer -> streams` lock order before `drop_sink` takes the `FrameSink` and drops it outside the mutex (closing the write half immediately even while `SendRequest` or `SendStream` handles remain alive, matching non-split `Connection::drop` and Go `ClientConn.closeConn`), and wakes the connection, flush/queued waiters, and flow-control waiters (`recv_eof`); the first `DirectWriter::lock` to find the mutex poisoned drops the writer and wakes whoever waits on it, so a panic under the lock can neither spread to other callers nor defeat write-half close, and the connection task fails the streams when it next needs the writer; a terminal read error likewise closes the write half as `SplitConnection::poll` returns; non-I/O protocol errors in `poll_control_frames` (such as `FLOW_CONTROL_ERROR` from `apply_remote_settings` or `ENHANCE_YOUR_CALM` from `count_pending_refusal`) likewise record `conn_error` before `shut_out_streams` moves to `ConnOnly` and wakes waiters while keeping `FrameSink` intact so already-buffered control frames, `GOAWAY`, and `shutdown` still flush before closing. Upstream `hyperium/h2` 0.4.20 couples `FramedRead` and `FramedWrite` over a single `T: AsyncRead + AsyncWrite` driven only by `Connection::poll` through an in-memory `pending_send` buffer (`DEFAULT_MAX_SEND_BUFFER_SIZE = 400 KiB`), with no split-I/O or caller-driven direct write API (unlike Go's `x/net/http2` / `metacubex/http` `ClientConn.wmu`). Workspace `h2io` tests verify partial-write/WouldBlock framing, interleaved control frames, HPACK/HEADERS ordering, mid-frame drop/cancel, abandoned `Pending` writes without stalling control/siblings/`Closing`, contract-correct `AsyncWrite` buffer replacement and empty writes mid-flush, poisoned-mutex close recovery, read-half `ConnectionReset` teardown, periodic PING timeout, I/O error and protocol-error `SETTINGS ACK` + `GOAWAY` ordering under single- and multi-thread runtimes, remote error `GOAWAY` with lower `last_stream_id`, 200 concurrent stream closes, immediate write-half close and active-flush/window-waiter wakeups on connection drop, multi-stream fairness, and WINDOW_UPDATE parity with the plain client on download.
- `src/client.rs`, `src/codec/mod.rs`, `src/codec/framed_write.rs`, `src/proto/streams/streams.rs`, `src/proto/streams/recv.rs`:
  the split-I/O handshake buffers the client preface, SETTINGS and the connection WINDOW_UPDATE and sends them in
  one write, as Go's HTTP/2 client does (`net/http/internal/http2/transport.go` in Go 1.27.3,
  one `Flush` after the three) and as naiveproxy `v154.0.8037.49-5` and sing-box `v1.15.0-alpha.13`'s cronet client
  were seen to (one TLS record, the first HEADERS in the next). Before, the preface went out on its own, SETTINGS in a second write and the
  WINDOW_UPDATE with the first request; `client::handshake` still works that way, as upstream does.
  `h2io::tests::split_handshake_writes_preface_settings_and_window_update_at_once` checks the one write.
- `src/ext.rs`, `src/client.rs`, `src/proto/streams/streams.rs`, `src/frame/headers.rs`, `src/frame/priority.rs`:
  a client request may carry an `ext::StreamPriority { dependency, weight, exclusive }` extension; its HEADERS frame
  then sets PRIORITY and carries the five priority octets (RFC 9113 §6.2), as Chromium's requests do. Upstream sends
  no priority on requests and `Streams::send_request` clears every extension, so the priority is taken out before the
  clear. A request without the extension is encoded as before. `h2io::tests::a_request_carries_its_priority_and_raw_values_where_huffman_is_longer`
  checks the octets; the NaiveProxy outbound chains the dependency as Chromium's `Http2PriorityDependencies` does.
- `src/hpack/encoder.rs`: a string literal is Huffman-coded only when that is shorter than the raw octets, as Go's
  hpack and Chromium's HPACK encoder decide; upstream always Huffman-codes. This changes every h2 outbound and the
  server's responses, but only the bytes of values whose Huffman form is not shorter (such as `CONNECT`, or values of
  characters the code spends 8 bits or more on), which now go out raw; a decoder reads both. `h2io` tests check a
  raw value; the transport's gun, xhttp and h2mux interop tests run against it.
- `src/hpack/encoder.rs`, `src/hpack/table.rs`, `src/codec/mod.rs`, `src/codec/framed_write.rs`, `src/client.rs`:
  `client::Builder::index_pseudo_headers(false)` keeps pseudo-headers other than `:authority` out of the HPACK
  dynamic table (sent from the static table or as literals without indexing), as Chromium's encoder does (quiche
  `HpackEncoder::DefaultPolicy`). The default, `true`, indexes them as upstream does.
  `h2io::tests::pseudo_headers_other_than_authority_can_stay_out_of_the_dynamic_table` checks both.
- `src/share.rs`, `src/proto/streams/streams.rs`, `src/proto/streams/send.rs`, `src/proto/streams/prioritize.rs`, `src/proto/streams/stream.rs`, `src/frame/reset.rs`:
  `SendStream::send_reset_padded(reason, padding)` resets a stream as `send_reset` does, first writing an empty DATA
  frame with END_STREAM and PADDED whose payload is `padding` octets (the pad-length octet included), when both
  flow-control windows hold it and the connection window holds at least 72 octets; the padding counts against both
  windows. This is how Chromium cancels a stream (`SpdySession::EnqueueResetStreamFrame`, naiveproxy
  `v154.0.8037.49-5`), except that Chromium checks and charges only the connection window; padding counts against
  the stream's window too (RFC 9113 §6.9.1), so a stream without room for it gets only the reset. The DATA rides in
  the queued `Reset` frame so the two go out together. `send_reset` is unchanged. `h2io` tests check the frame, the 72-octet floor and the reset that follows.
- `src/share.rs`, `src/lib.rs`: `SendStream::reset_handle` returns a `ResetHandle` that resets the stream as
  `send_reset` does, held apart from the `SendStream`; it holds a reference to the stream, as the `SendStream` and
  the `ResponseFuture` do. sing-mux's h2mux cancels a CONNECT whose response misses its deadline through the
  request's context (sagernet/sing-mux `caf09fe3` `h2mux.go:203-235`) while the caller keeps writing on its pipe;
  upstream h2 resets a stream only through the `SendStream`, which Concord's body writer holds, or by dropping every
  reference to it. `singmux::h2mux` gives the handle to the task that owns the open, which resets the stream when the
  open fails, also after the writer has sent END_STREAM. `singmux::h2mux` tests check that the peer sees the CANCEL
  on a stream nobody polls, with and without its write half shut down.
- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

Upstream tests run through `cargo xtask test-h2` (passing `--target-dir` explicitly so `vendor/h2/target`
is never created): `vendor/h2` unit and doc tests run `--locked` using `vendor/h2-tests/h2-unit.Cargo.lock`
patched onto Concord's vendored `tokio` and `mio`, and the `hyperium/h2` `v0.4.20` integration suite in
`vendor/h2-tests/` runs `--locked` in both stock and `--features split-client` modes (all 11 client targets
plus Concord's `concord_split_order` wire-order test). 11 of the 12 upstream test files under
`vendor/h2-tests/h2-tests/tests/` are kept verbatim; `h2-tests/tests/hammer.rs` connects over an
in-memory `tokio::io::duplex` stream instead of 5,000 loopback TCP dials per mode so concurrent
runs do not fill macOS's 16,384 ephemeral ports with `TIME_WAIT` sockets (`EADDRNOTAVAIL`), while
keeping `N = 5000` and all assertions unchanged. Harness changes under `vendor/h2-tests/` to replay
on a 0.4.x upgrade are `Cargo.toml`, `Cargo.lock`, `h2-unit.Cargo.lock`, `h2-support/Cargo.toml`,
`h2-support/src/lib.rs`, `h2-support/src/prelude.rs`, `h2-support/src/split_client.rs`, `h2-tests/Cargo.toml`,
`h2-tests/tests/hammer.rs`, and Concord's `h2-tests/tests/concord_split_order.rs` (which pins `SplitConnection`'s `SETTINGS ACK`-before-`HEADERS`
wire order byte-for-byte). `test-h2` skips only known intentional divergences and missing registry fixtures:
- 382 unit tests (`hpack::test::fixture::*`): crates.io omits the 58 MB `fixtures/hpack/` directory.
- 6 unit tests (`test_encode_method_patch`, `test_encode_indexed_name_literal_value`,
  `test_encoding_headers_with_same_name`, `test_evicting_headers_when_multiple_of_same_name_are_in_table`,
  `test_max_size_zero`, `test_nameless_header_at_resume`) and `codec_write::server_settings_header_table_size`:
  assert always-Huffman encoding on literals whose Huffman form is not shorter, which the Huffman-only-when-shorter
  patch intentionally encodes raw.
- 5 integration tests (`client_request::rogue_server_reused_headers`,
  `flow_control::padded_data_on_forgotten_stream_releases_connection_capacity`,
  `stream_states::skipped_stream_ids_are_implicitly_closed`, `stream_states::rst_stream_expires`,
  `stream_states::rst_stream_max`): expect `RST_STREAM(STREAM_CLOSED)` on forgotten client streams, which
  the forgotten-stream patch intentionally ignores (after refunding connection flow control).
- 9 `tokio_test::io::Mock` tests in `--features split-client` mode only (`client_settings_header_table_size`,
  `recv_invalid_server_stream_id`, `send_data_without_requesting_capacity`,
  `single_stream_send_extra_large_body_multi_frames_multi_buffer`, `send_recv_headers_only`, `send_recv_data`,
  `send_headers_recv_data_single_frame`, `recv_trailers_only`, `send_trailers_immediately`): assert stock
  `Connection`'s write order (`HEADERS` before `SETTINGS ACK`), whereas `SplitConnection` flushes control
  frames first; for `client_settings_header_table_size`, applying remote `SETTINGS_HEADER_TABLE_SIZE = 0`
  when sending `SETTINGS ACK` ahead of stream 1 also changes stream 1's `HEADERS` bytes (emitting the `0x20`
  size update and unindexed `:authority` on the first request). `concord_split_order.rs` pins both the
  ACK-first wire order and the table-size-zero non-indexing behavior byte-for-byte.

## mio 1.2.4

- `src/sys/unix/selector/epoll.rs`: on Linux (excluding Android), a timed `select` invokes `epoll_pwait2` with a
  nanosecond `__kernel_timespec` (`{ i64, i64 }`), falling back permanently to `epoll_wait` after `ENOSYS` or `EPERM`.
  Android keeps `epoll_wait` because app seccomp policies can kill a process with `SIGSYS` on syscalls bionic does not
  expose; Linux environments whose seccomp filter kills with `SIGSYS` instead of returning `EPERM` (such as OHOS) are
  outside the supported scope. Regression contract: `crates/platform/tests/timer_deadline.rs`.
- `Cargo.lock`: registry lockfile omitted; the workspace uses its root lockfile.
- `src/sys/windows/hires_timer.rs`, `selector.rs`, `mod.rs`, `overlapped.rs`, `Cargo.toml`: a timed `select` arms a
  high-resolution waitable timer and associates it with the completion port through `NtAssociateWaitCompletionPacket`,
  so the wait ends at its deadline instead of on the system tick that `GetQueuedCompletionStatusEx`'s own timeout
  follows. This is the default path of Go 1.27.3's poller (`reference-choices.md`, Reference by area): `netpoll`
  queues the timer for any positive delay (`runtime/netpoll_windows.go:167-174`) and keeps its millisecond timeout
  on the call as the bound (`:182-197`); `netpollQueueTimer` cancels, sets and associates (`:251`, `:259`, `:264`);
  each M gets the timer and packet whenever `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION` and
  `NtCreateWaitCompletionPacket` exist (`runtime/os_windows.go:871-878`), and `timeBeginPeriod` is only the
  fallback without them (`osRelax`, `:380-386`). One timer per selector suffices because one thread polls at a time.
  The packet carries an odd key and an `Overlapped` whose callback adds no event, so it only ends the wait and never
  reaches the caller as a token. Re-arming first cancels the previous association with
  `NtCancelWaitCompletionPacket(.., TRUE)`, which also drops a packet already queued for it; only when that cancel
  returns `STATUS_PENDING` (the packet is being delivered) can a late packet end a later wait early, with no event,
  and the caller then sees an early timeout and waits again for its own deadline. An untimed wait cancels the
  association, so an idle poller is not woken; Go leaves it armed. Go also re-arms on every timed wait
  (`netpoll_windows.go:174`); here a wait whose deadline lies less than 1 ms after the armed one keeps the armed
  timer, since tokio rounds deadlines to whole milliseconds and a request-response loop waits on the same timer
  again and again. Re-arming every time cost 15-22% more client CPU per `udp-rr` transaction on the Windows VM
  (`clw_hrt_c2b` direct and ss-aes128, `clw_hrt_c1` hysteria2-brutal). Without the high-resolution flag (before Windows
  10 1803) the selector waits as the release does. `windows-link` declares the three ntdll calls, which
  `windows-sys` does not; `Overlapped::new` is built without `os-ext`.
- `src/sys/windows/connect_ex.rs`, `selector.rs`, `named_pipe.rs`, `afd.rs`, `hires_timer.rs`, `mod.rs`, `src/poll.rs`, `src/lib.rs`:
  on Windows (`#[cfg(windows)]` only; non-Windows targets are unchanged), `Registry::concord_connect_ex`
  takes ownership of an `OwnedSocket`, queries `LPFN_CONNECTEX` per socket via `WSAIoctl(WSAID_CONNECTEX)`, verifies
  provider IFS capability via `getsockopt(SO_PROTOCOL_INFOA)`, associates the socket with the selector's existing IOCP
  under key `CONNECT_EX_KEY = 0`. Null-overlapped user events are classified before the key, every AFD helper uses
  key 2 (upstream counts up by 2 per helper, which wraps to 0 on 32-bit), and timer and named-pipe packets use odd
  keys. `NamedPipe` retains upstream's embedded
  `Overlapped` and odd-key encoding for self-posted readiness, so the IOCP key loses the user's top token bit on
  that path. Each self-posted packet holds one `Arc<Inner>` reclaimed by `event_done` during live dispatch or
  terminal drain, or by the sender if posting fails. `NamedPipe` records the port and `Weak<SelectorInner>` together
  after successful handle association, keeping the selector alive across the post and dropping that strong reference
  outside the pipe lock. On IFS handles, the synchronous return skips the packet only if setting
  `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` succeeds. After irreversible IOCP association it otherwise waits for
  the completion packet. Wakers are cloned and dropped without `ConnectOp::state` locked. If `ConnectEx`
  is unavailable, `SO_PROTOCOL_INFOA` fails, or `CreateIoCompletionPort` fails with `ERROR_INVALID_PARAMETER` (external
  IOCP or non-overlapped handle), a single `fallback` exit runs the same `Open`/`Closed` admission check before
  returning `ConnectExStart::Fallback(OwnedSocket)`.
  Non-blocking `ws2_32!connect()` routes through `mswsock!WSPConnect` and `mswsock!SockAsyncThread`, which stalled
  concurrent short-lived TCP connects when combined with `IOCTL_AFD_POLL` across >=2 CPUs in the Windows VM
  micro-reproducer and proxy deciding benchmark. Upstream `mio` 1.2.4 has no `ConnectEx` path; this follows Go 1.27.3's
  default Windows dialer (`net/fd_windows.go:122-139,167-180`), binding unbound sockets (`getsockname` returning
  `WSAEINVAL`, preserving other errors and explicit local bindings/socket options) to `0.0.0.0:0` / `[::]:0`, issuing
  `ConnectEx` outside locks, and calling shared `SO_UPDATE_CONNECT_CONTEXT` on completion (`Sync` skips
  `WSAGetOverlappedResult`; `ReadyAsync` maps completion errors solely from `WSAGetOverlappedResult` +
  `WSAGetLastError`, matching Go `internal/poll/fd_windows.go:303-338`). `ConnectExTable` holds `TableState::Open`
  (`HashMap<usize, Arc<ConnectOp>>` keyed by `overlapped.get() as usize`) vs `Closed` without holding locks across any
  syscall or nesting `table.inner` with `op.state`; `cancel_reservation` solely arbitrates no-packet returns against
  `Poll::drop`, and foreign/post-close packets on `CONNECT_EX_KEY` return `IocpPacket::Ignored` without dereferencing.
  `Poll::poll` is the sole active IOCP consumer; `Poll::drop` exclusively transitions `ConnectExTable` to `Closed` and,
  when non-empty, immediately seals the old map with `ManuallyDrop` (intentional shutdown leak of those in-flight
  `ConnectOp` allocations—a few hundred bytes each—trading a rare shutdown-with-in-flight-connect leak for removing any
  reaper thread or late-packet protocol), cancels and closes taken sockets outside locks, and wakes waiting futures
  outside locks. Any panic inside a user `Waker::wake`/`drop` unwinds normally without `catch_unwind` (matching
  upstream tokio/mio; sibling waiters in the same batch may not be notified, while `OVERLAPPED` memory safety is
  already guaranteed by sealing the map before waking). `SelectorInner::drop` runs only after `Poll` has exited and
  acts as the sole terminal zero-timeout drain phase for AFD/`NamedPipe`/`HiResTimer` packets.
  For loopback targets (`127.0.0.0/8` and native `::1`), `configure_loopback_rto` checks Windows version once via
  `ntdll!RtlGetVersion` (Windows 10 build 16299+, matching Go 1.27.3 `net/fd_windows.go:141-165` and
  `internal/syscall/windows/version_windows.go:109-115`) to select `TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS as u8`
  (`0xFE`) or `1`, then issues a single `WSAIoctl(SIO_TCP_INITIAL_RTO)` with `Rtt = u16::MAX` and ignores failure.
  Observable behavior change: when supported and the ioctl succeeds, shortens `ConnectEx`'s default SYN retransmission
  wait on closed loopback ports; non-loopback targets keep the system default SYN retransmission schedule. Contracts:
  `mio::sys::windows::connect_ex::concord_tests` and `crates/platform/tests/windows_connect_ex.rs`.
- `src/sys/windows/named_pipe.rs`: `Inner::schedule_write` no longer calls a second `mem::forget(me.clone())` when
  `Inner::maybe_schedule_write` returns `Ok(Some(_))` (immediate completion of a continuation write after a partial
  overlapped write). `maybe_schedule_write` already forgot the single `Arc<Inner>` reclaimed by `write_done` for that
  IOCP completion packet; upstream `mio` 1.2.4 forgot a second `Arc<Inner>` in `schedule_write`, permanently leaking
  `Inner` (its pipe handle, buffer pool, and IOCP association) on every immediate continuation write. Contract:
  `mio::sys::windows::named_pipe::concord_tests::schedule_write_immediate_completion_does_not_leak_inner_arc`.
- `src/sys/windows/named_pipe.rs`: `Inner::read_overlapped` accepts `&mut [MaybeUninit<u8>]` instead of `&mut [u8]`,
  and `Inner::schedule_read` passes `buf.spare_capacity_mut()` (asserting `buf.is_empty()` in debug builds) instead of
  fabricating an uninitialized `&mut [u8]` via `slice::from_raw_parts_mut(buf.as_mut_ptr(), buf.capacity())` (undefined
  behavior in upstream `mio` 1.2.4). `read_done` asserts `transferred <= buf.capacity()` before calling
  `buf.set_len(transferred)` on completion (`Ok` and `ERROR_MORE_DATA`). Contract:
  `mio::sys::windows::named_pipe::concord_tests::read_overlapped_fills_maybe_uninit_spare_capacity_and_sets_len_on_completion`.

## quinn 0.11.12

- `src/endpoint.rs`, `src/endpoint/recv_buffer.rs`: receive scratch is leased from a thread-local cache only
  during `poll_socket`. Packets are already copied into owned `BytesMut`s before dispatch, so no scratch must
  survive the poll. Keeping the full batch/GRO scratch on each endpoint multiplies it by all live and closing
  endpoints, and the allocator can retain the freed pages after connection churn. One cached allocation per
  polling thread keeps the original payload, GRO and batch capacities without tying storage to endpoint count.
  The lease holds no cache borrow while a custom socket is called, supports reentrant polls, and frees normally
  if thread-local destruction has started. Contracts: `quic::receive_scratch_tests` and
  `crates/proxy/tests/quinn_recv_buffer.rs`.
- `src/connection.rs`: `MAX_TRANSMIT_DATAGRAMS` 20 → 80, the value proposed in n0-computer/noq#636. During bulk
  uploads, `ConnectionDriver::poll` calls `forward_app_events` (waking the relay writer into Tokio's LIFO slot)
  right before yielding on the datagram limit, so Tokio's `should_notify_others()` still sees two local runnable
  tasks and wakes a peer worker even after lone-yield suppression (`vendor/tokio`). Restoring 20 doubles
  `ctx_per_mb` (20 → 38 on `hysteria2`, 19 → 39 on `tuic`; by construction the 4× smaller pass cap implies ~4×
  as many yields per MB), raised core CPU per GB by 15–17%, and cut upload throughput by 6–7% on Linux arm64
  loopback. `MAX_TRANSMIT_SEGMENTS` stays at upstream's 10: a 40-datagram GSO packet cost the receiving Go
  server 30% more CPU per GB on a WAN upload than ten; quic-go never coalesces more than its ten-packet pacer
  burst.
- `src/endpoint.rs`: `RecvState::poll_socket` stamps each received batch with the time it was read, instead of the
  one `now` that `EndpointDriver::poll` took when the driver woke. A receive cycle runs until the socket is drained
  or the work limiter stops it, while connection tasks keep sending on other threads; an ACK for such a packet,
  read later in the same cycle, carried a time before the packet was sent, so the RTT sample saturated to zero,
  `min_rtt` stayed zero and BBR's delivery-rate samples grew without bound (Windows: every bulk connection of
  `clw_stats_1`). Upstream `main` (`8fe66c3`) still passes one `now` through `drive_recv` and `poll_socket`.
  quic-go stamps every packet as it reads it (sing-box quic-go `v0.61.0-sing-box-mod.12` `sys_conn.go:154`,
  `:194`, `sys_conn_oob.go:406`); a batch here comes from one `recvmmsg` or `WSARecvMsg` call, so stamping per
  batch is the same up to the call's own duration. Contract: `crates/proxy/tests/quinn_recv_time.rs`.
- `src/runtime/tokio.rs`: on Linux and Android, the first `wrap_udp_socket` opens one loopback UDP socket, connected
  to itself so nothing else reaches it, runs `UdpSocketState::new` on it and keeps it for the process. quinn-udp turns
  on UDP_GRO for every socket, and the kernel counts each such socket in the UDP encapsulation static keys
  (`udp_tunnel_encap_enable`; `udpv6_destroy_sock` releases them); a count moving between zero and one patches kernel
  text (`jump_label_update`) and synchronises every CPU. A client that opens a socket per QUIC connection, as XHTTP
  over HTTP/3 and the QUIC proxies do, paid that on open and close of every connection when no other GRO socket was
  open: 11.4% of the core's CPU samples in stream-one CRR on Linux arm64 (`clqrb_crr_profile_1`), with the IPIs
  landing on the peer's and origin's CPUs too. quic-go never sets UDP_GRO (metacubex quic-go
  `v0.61.1-0.20260727080200-2548683b76f4` `sys_conn_oob.go:80-143`), so its clients never touch the keys. While one
  GRO socket is open the count stays above zero and the per-connection change is an atomic increment. The keys gate
  a per-packet encapsulation check that any open QUIC socket already enables. Contract:
  `crates/proxy/tests/quinn_gro_key.rs`.
- `src/connection.rs`: when a connection's driver ends, however it ends, its state puts a socket that never
  sends or receives in place of the endpoint's. Upstream keeps the socket and its poller in the connection state
  until the last `Connection`, stream or datagram handle goes, and a server hands such handles to work that outlives
  the connection: a UDP session's reply sits in the tunnel's NAT for its idle time, and a TCP relay the client half
  closed runs until the destination closes. Until then a listener stopped by a reload could not free its port for
  the listener built in its place. The endpoint itself is released by `crates/quic/src/release.rs`; its contract
  `a_drained_connection_kept_by_a_handle_frees_the_port` holds a server handle past the drain.
- `src/send_stream.rs`, `src/connection.rs`: `SendStream::poll_acked` completes once every byte written is
  acknowledged, with the peer's code if it stopped the stream first; a reset or forgotten stream has nothing to wait
  for, while a finished one waits for its FIN to be acknowledged too. It registers a waker in `State::acked`, woken
  by `StreamEvent::Acked`, by the stream's `Stopped` event, by a rejected 0-RTT and by the connection's end, and
  removed when the stream drops. The other quinn users (Hysteria 2, TUIC, MASQUE, xhttp over HTTP/3, the QUIC
  listeners) never call it, so their streams take the old path: no event, no waker, no allocation. `naive::h3_tests`
  checks the stop and close wake-ups. The NaiveProxy outbound uses it to cancel a tunnel as Chromium does, with
  RESET_STREAM, without abandoning bytes in flight. Withdraw with the h3, h3-quinn and quinn-proto changes.
- `src/recv_stream.rs`: `RecvStream::poll_read_chunk` is public, unchanged otherwise; the vendored h3-quinn reads
  through it so its `RecvStream` never gives up the stream while a read waits.
- `src/incoming.rs`: read-only `Incoming::initial_src_cid` accessor.

The `src/incoming.rs` accessor forwards `proto::Incoming::initial_src_cid` next to upstream `Incoming::orig_dst_cid`
(`quinn/src/incoming.rs:98-100`). ShadowQUIC uses it to claim only the authenticating capture the client's own Initial
started, without altering QUIC endpoint behavior.
- `Cargo.toml`, `benches/`, `examples/`, `tests/`: the `[[example]]`, `[[test]]` and `[[bench]]` targets are removed
  with their sources.
- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

`quinn-udp` is not vendored; an upgrade moves all three crates together.

## quinn-proto 0.11.19

The package archive checksum is the original Cargo.lock checksum
`0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`.

- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

- `src/congestion.rs`: optional `send_quantum` and `on_packet_lost` follow the API proposed in
  [quinn#2481](https://github.com/quinn-rs/quinn/pull/2481) (head `01b8848d`) and merged in
  [noq#611](https://github.com/n0-computer/noq/pull/611) (`0ac6b462`). An additional optional
  `min_pacing_delay` preserves fixed-rate controllers' timer granularity. `pacing_rate` keeps Quinn's bits/s
  units; supplying a send quantum opts in, so existing diagnostic rates do not activate pacing.
- `src/connection/pacing.rs`, `src/connection/mod.rs`, `src/connection/packet_builder.rs`: an opted-in controller
  supplies the rate and burst separately from its window. Other controllers retain the original pacer. The
  rate budget charges actual packet lengths, including ACK-only packets, while the native budget still charges
  congestion-controlled bytes. Pacing inputs are sampled once per outgoing batch before ACK-only sends can
  bypass admission; the per-datagram congestion window remains current. Loss callbacks count ack-eliciting packets,
  excluding ECN and MTU probes.
- `src/connection/pacing.rs`, `src/connection/mod.rs`: on an explicit-rate deficit, schedule a refill using Quinn's
  existing 2ms burst interval, leaving the controller's minimum-delay worth of headroom for timer overshoot and
  reserving exact pending packet bytes. Existing credit still admits immediately; native pacing is unchanged.
- `src/congestion/cubic.rs`, `src/congestion/new_reno.rs`, `src/congestion/bbr/mod.rs`: default the optional pacing
  inputs to unset.
- Pacer unit tests run through `crates/proxy/tests/quinn_pacing.rs`, which includes the vendored source so the
  workspace gate executes the tests without a separate target or dependency graph. Late-wake tests check H2/SQ's
  rate headroom and H1's unchanged reference minimum-wait deadline, including its packet-remainder clipping.
- Admission and refill subtract the exact buffered packet reservation before applying the quantum bound;
  a one-MTU quantum test checks that the buffered packet cannot lend that credit to the next packet.
- A repeated budget-query regression test checks that unsent fractional credit is not lost between polls.
  Explicit pacing caches its current rate and computes budget from the last actual send, as the reference
  pacer's `Budget`/`SentPacket` pair does; polling cannot consume fractional elapsed credit. Native accounting
  and refill arithmetic remain unchanged.
  Explicit credit and its minimum-delay floor share one last-send timestamp, avoiding duplicate connection state.
  The H1 deadline comparison maintains an independent reference budget and last-send time.
- A buffered-packet regression test covers the minimum-delay anchor at cold start and on an early H1 poll.
  A reserved packet is finalized at the current transmit time before the connection returns, so it also
  anchors the next scheduled minimum delay. No timer value, capacity or native arithmetic changes.

- `src/connection/mod.rs`, `src/connection/spaces.rs`, `src/connection/streams/state.rs`: when a PTO has no new
  STREAM data, queue the oldest packet's still-unacknowledged STREAM ranges through the existing stream retransmit
  scheduler. Original STREAM/FIN metadata remains available for ACKs; PTO does not report congestion loss. New
  stream data and the existing control-only recovery path retain priority and behaviour.
- `src/connection/send_buffer.rs`, `src/connection/streams/send.rs`: an ACK withdraws queued copies of its bytes/FIN;
  later retransmit requests clip the discarded prefix and exclude selectively ACKed ranges. Empty/reset/closed
  scheduler entries cannot resurrect data or FIN after an original or probe copy was acknowledged.
- Recovery contracts in `crates/proxy/tests/quinn_pto.rs` run real QUIC endpoints on a virtual link, including
  delivery before any new ACK, both ACK orders, pending-probe cancellation, repeated probes, FIN/reset, exhausted
  flow credit, new-data priority and control-only probes.
- `src/connection/streams/mod.rs`, `src/connection/streams/send.rs`, `src/connection/streams/state.rs`:
  `SendStream::wait_acked` reports whether every byte written so far, retransmissions included, is acknowledged
  (`SendBuffer::is_fully_acked`), or the stream is reset, stopped or forgotten; otherwise it marks the stream, and
  the acknowledgement that leaves none of its bytes unacknowledged raises `StreamEvent::Acked` once and clears the
  mark. A stream never marked keeps the old path: one `bool` per stream and no event.
  Contracts in `crates/proxy/tests/quinn_pto.rs`: not acknowledged before the ACK, acknowledged after it, after a
  lost packet's retransmission, no event for a stream nobody waits on, nothing to wait for after a reset. Withdraw
  with the quinn change.
- `src/connection/mod.rs`: a 1-RTT packet that carries DATAGRAM frames and nothing else no longer bundles a pending
  ACK at the end of `populate_packet`; it carries one only when an ACK is already due (`PendingAcks::can_send`, the
  ACK branch at the top of the packet), and otherwise the `MaxAckDelay` timer sends it alone. A datagram exchange
  then acknowledges every second ack-eliciting packet instead of every one. This is the default path of sing-box's
  quic-go `v0.61.0-sing-box-mod.12` (`reference-choices.md`, Reference by area): `packet_packer.go:724-729` asks
  for an ACK only if queued unless the packet has stream data, control frames or retransmissions; `framer.go:62-71`
  counts stream data, control frames and PATH_RESPONSE, not DATAGRAM; `received_packet_tracker.go:79`, `:187` and
  `:209-213` queue an ACK every second ack-eliciting packet or when the ACK alarm fires. Quinn's own immediate
  threshold is the same two packets (`spaces.rs` `ack_eliciting_threshold` 1). Only a packet whose payload is
  wholly DATAGRAM frames changes: PING, IMMEDIATE_ACK, PATH_CHALLENGE, PATH_RESPONSE, NEW_TOKEN, STREAM and every
  retransmitted frame keep the bundling, as quic-go's control frames and path responses do. Quinn bundled an ACK
  into the next packet after every ack-eliciting one, so a request-response over datagrams gave the peer one ACK
  per small packet; on the Windows VM mihomo's BBR server then sampled about 75 KB/s and paced `udp-rr` replies at
  1.5 ms after a bulk transfer (`clw_rrack_2`, Go 0.21 ms). Contracts in `crates/proxy/tests/quinn_pto.rs`: every
  second datagram reply carries the ACK, a lone one waits for the ACK delay, and a STREAM reply still carries it.
- `src/congestion.rs`, `src/connection/paths.rs`, `src/connection/mod.rs`: `ControllerFactory` gains a default method
  `build_migrated` (defaulting to `build`) and `Connection::migrate` constructs non-NAT-rebind paths through
  `PathData::migrated` instead of `PathData::new`, while `PathData::reset` (`Connection::path_changed`) continues to
  call `build`. Stock controllers keep RFC 9000 §9.4 reset. `concord_quic::SwitchFactory` uses its configured
  initial controller for `build` and carries live Brutal/BBR state across `build_migrated`, resetting Brutal's
  cached RTT to 100 ms. Concord does not call `Connection::path_changed`. Migration contracts in
  `crates/quic/src/congestion.rs` and
  `crates/proxy/src/server/hysteria2/tests.rs`.
- `src/connection/streams/recv.rs`: backports quinn-rs/quinn `abd6dc645d` and unifies STREAM FIN and RESET_STREAM
  final-size validation in `Recv::validate_final_offset` (RFC 9000 §4.5, §20.1), rejecting an initial FIN shorter than
  already-received bytes with `FINAL_SIZE_ERROR` instead of wedging reads in `Blocked`. Contract in
  `crates/quic/tests/quinn_rfc.rs`.
- `src/transport_parameters.rs`: backports quinn-rs/quinn `48854d4863` (accepting non-minimal varint encodings of
  numeric transport parameters while `remaining_before - r.remaining() != len` still checks exact consumption,
  RFC 9000 §16) and `fbc8fa252a` (rejecting duplicate `grease_quic_bit` and `min_ack_delay`), and additionally tracks
  ignored/unknown transport parameter IDs to reject duplicates (RFC 9000 §7.4). Contract in
  `crates/quic/tests/quinn_rfc.rs`.
- `src/frame.rs`, `src/connection/mod.rs`: backports quinn-rs/quinn `e7779a461b` (`Frame::allow_in_0rtt`) so 0-RTT
  packets allow application `CONNECTION_CLOSE` (0x1d) and reject frames forbidden in 0-RTT: frames disallowed by
  RFC 9000 §12.4 Table 3 (`ACK`/`ACK_ECN`, `CRYPTO`, `NEW_TOKEN`, `PATH_RESPONSE`, `HANDSHAKE_DONE`),
  `RETIRE_CONNECTION_ID` disallowed by RFC 9000 §12.5, and `ACK_FREQUENCY`/`IMMEDIATE_ACK` (whose `min_ack_delay`
  cannot be remembered across connections). Contract in `crates/quic/tests/quinn_rfc.rs`.
- `src/connection/mod.rs`, `src/connection/paths.rs`: `Frame::PathResponse` validates `self.path` whenever the token
  matches `self.path.challenge`, without requiring `remote == self.path.remote`, and `PathData::cancel_challenge`
  unifies clearing `challenge` and `challenge_pending` across timeout, current-path validation, and superseded
  `prev_path` challenges (RFC 9000 §8.2.3). Contract in `crates/quic/tests/quinn_rfc.rs`.
- `src/connection/cid_state.rs`, `src/connection/mod.rs`: `CidState` stores active local `(sequence -> ConnectionId)`
  entries; `on_cid_retirement` rejects unissued sequences `sequence >= self.issued` (fixing the off-by-one `>` check)
  and rejects retiring the carrying packet's destination CID (RFC 9000 §19.16), while remaining idempotent on legal
  duplicate retirements. Contract in `crates/quic/tests/quinn_rfc.rs`.
- `src/connection/mod.rs`: `discard_space` clears `space.loss_probes` and resets `self.pto_count = 0` before re-arming
  the loss detection timer (RFC 9002 §6.2.2, Appendix A.11), so discarding Initial keys does not carry Initial PTO
  backoff into Handshake. Contract in `crates/quic/tests/quinn_rfc.rs`.
- `src/endpoint.rs`: read-only `Incoming::initial_src_cid` accessor.

The `src/endpoint.rs` accessor returns `&self.packet.header.src_cid` next to upstream `Incoming::orig_dst_cid`
(`quinn-proto/src/endpoint.rs:1224-1228`), exposing the client Initial SCID Quinn already records with zero endpoint
behavior change. ShadowQUIC uses it when claiming an authenticating capture.
- `src/packet.rs`, `src/frame.rs`: `PartialDecode::new` and `ProtectedHeader::decode` check 62-bit long-header payload
  length and Initial token length in `u64` before narrowing to `usize` (RFC 9000 §16, §17.2.2–17.2.4), and
  `scan_ack_blocks` takes `n: u64` instead of narrowing `extra_blocks` to `usize` (RFC 9000 §16, §19.3), avoiding
  32-bit truncation of 62-bit wire values. Contracts in `crates/quic/tests/quinn_rfc.rs`.
- `src/congestion.rs`, `src/connection/mod.rs`, `src/connection/packet_builder.rs`, `src/connection/paths.rs`, `src/congestion/bbr/mod.rs`, `src/congestion/bbr/rtt.rs`, `src/congestion/cubic.rs`, `src/congestion/new_reno.rs`, `src/packet.rs`:
  sample ACK-eliciting flight for ordinary tracked packets and deliver the two quiescence conditions for
  each nonempty ordinary batch, including a short GSO segment that ends the batch early. The shared BBR
  batch handler dispatches existing byte accounting only when supplied. Ordinary batches and standalone
  packets use separate entry points over the same packet bookkeeping. MTU/off-path probes retain their
  existing accounting. Hysteria2 checks empty flight before accounting and the
  application-limited stage (sing-quic `congestion_meta2/bbr_sender.go:443-449,811-812`). The idle
  threshold is the pacing quantum plus timer granularity (sing-box quic-go
  `internal/ackhandler/sent_packet_handler.go:142,362-376,1343-1356`). TUIC and ShadowQUIC check empty flight
  after packet accounting (mihomo `transport/tuic/congestion_v2/bbr_sender.go:425-426` and both metacubex
  quic-go and JLS-QUIC `internal/ackhandler/sent_packet_handler.go:299-309`).
  Both BBR controllers share a positive per-batch min RTT sampler, the quiescence latch and the
  Hysteria2 phase, which is cloned or reset with the model. Phase queries are read-only, and updates mark
  an explicit boundary or acknowledge a packet in a typed packet number space. The path retains the idle timestamp, and
  existing in-flight removal identifies the sending path whose phase consumes a real ACK. The minimum
  expires after 10 s independently of application limitation (mihomo
  `transport/tuic/congestion_v2/bbr_sender.go:51`). ProbeRTT shares one phase-marking and timer decision,
  using each model's flight threshold and mode transitions. Its 200 ms minimum matches mihomo
  `transport/tuic/congestion_v2/bbr_sender.go:53` (basis B). Its exit refreshes the minimum's timestamp.
  The ACK entry distinguishes peer ACKs from Retry, whose implied confirmation supplies no BBR delivery
  or RTT sample. Cubic and Reno still receive
  the inferred packet's send time. Contracts are in `crates/quic/tests/{quinn_bbr,bbr_startup}.rs` and
  the profiled BBR state-machine tests.
- `src/config/mod.rs`, `src/config/transport.rs`, `src/transport_parameters.rs`, `src/frame.rs`, `src/connection/mod.rs`, `src/connection/datagrams.rs`, `src/connection/stats.rs`: `TransportConfig` gains
  `max_datagram_frame_size(VarInt)` (defaulting to upstream's `datagram_receive_buffer_size.min(u16::MAX)` derivation
  when unset) and exposes a single `datagram_receive_config() -> Option<DatagramReceiveConfig>` pairing the receive
  window with the advertised/enforced frame limit clamped to what the window can hold
  (`window - size_of::<Datagram>() + 1`, or `0` when `window < size_of::<Datagram>()`), so no frame legal under the
  handshake advertisement can trigger receive-buffer `PROTOCOL_VIOLATION` (RFC 9221 §3, §5.3).
  `TransportParameters::new` advertises that limit, `frame::Iter::try_next` records exact wire frame length (type +
  optional varint length + payload), and `DatagramState::received` rejects frames exceeding it with
  `TransportError::PROTOCOL_VIOLATION` before receive-buffer accounting or eviction (including rejecting any DATAGRAM
  frame when `max_datagram_frame_size` is `0`). On the send path (`Datagrams::max_size`), because Quinn always writes
  length-prefixed `0x31` frames (at least 2 bytes), peer `max_datagram_frame_size < 2` returns `None`
  (`SendDatagramError::UnsupportedByPeer`) instead of `Some(0)` emitting an illegal 2-byte empty frame. Replaces
  Concord's TLS transport-parameter rewriter `CappedFrame`. Contracts in `crates/quic/tests/quinn_rfc.rs`.

Upstream comparison: [quinn main `765abecf`](https://github.com/quinn-rs/quinn/blob/765abecf7b5e18e5eeb8aa46e30e2174c54547d7/quinn-proto/src/connection/spaces.rs)
still queues only control retransmits in `maybe_queue_probe`, with no equivalent STREAM requeue or ACK-copy
bookkeeping. The independent upstream DATAGRAM-ready guard is outside this patch.

Upgrade `quinn`, `quinn-proto` and `quinn-udp` together; replay these changes and the quinn changes above.

Known failures of the crate's own tests, which the workspace does not run: `tests::ack_bundled_with_datagrams`
expects an ACK in every datagram-only packet, the bundling the DATAGRAM ACK change above (`5694ec6e`) removes on
purpose; `tests::blackhole_after_mtu_change_repairs_itself` expects at least three lost packets, and most likely the
PTO requeue above (`b8b24977`), which does not report probes as congestion loss, lowers the count (inferred, not
checked by withdrawing that change alone).

## rustls 0.23.46

- `src/conn.rs`, `src/client/client_conn.rs`, `src/common_state.rs`: a checked buffered-client handoff to the
  existing kernel connection export. It refuses retained ciphertext/plaintext, partial handshake messages, pending
  output, a queued KeyUpdate answer or a pending key refresh, errors and close state; successful export keeps
  traffic sequences and the KeyUpdate schedule. The caller can check eligibility without consuming the connection
  and retain upstream I/O when it is not quiescent.
- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

## shadowsocks 1.25.0

- `src/relay/tcprelay/crypto_io.rs`, `proxy_stream/client.rs`, `proxy_stream/mod.rs`: split cipher and client
  streams over independently owned transport halves. The reader preserves response authentication and the sent
  request nonce; the writer retains its handshake and cipher state. Mutable transport access lets ciphertext
  already accepted from a caller-owned buffer drain before a subsequent encrypted write after splitting.
- `src/relay/tcprelay/aead.rs`, `aead_2022.rs`, `crypto_io.rs`, `proxy_stream/client.rs`: an opt-in owned write.
  Once a writer's startup bytes have drained (the classic AEAD salt and address; the AEAD-2022 authenticated header
  and EIH), `EncryptedWriter::encrypt_in_place` seals one normal record in caller-owned length/payload/tag space.
  `crypto_io::seal_owned_record` frames the record for both families; each writer passes its own payload limit
  (`0x3FFF`, `0xFFFF`) and its cipher, which advances the record nonces. `CryptoStream` dispatches the hook to the
  active writer. Pending ciphertext remains the caller's responsibility; stream ciphers, request construction,
  padding and all readers keep their original paths.
- `src/relay/mod.rs`: an AEAD-2022 request header whose payload is under 900 bytes gets 1 to 900 bytes of padding, as
  sing-shadowsocks sends; upstream padded only an empty payload, by 0 to 900 (`f53191e`).
- `src/relay/tcprelay/proxy_stream/client.rs`:
  - the padding is zeroed instead of left as uninitialized memory (`f53191e`);
  - the first write, which carries the address, goes out over as many `poll_write_encrypted` calls as it needs, since
    each seals at most one chunk (`8f40a78`).
- `src/relay/tcprelay/aead_2022.rs`, `src/relay/tcprelay/mod.rs`: `set_clock` replaces the system clock for AEAD-2022
  timestamps; `concord-proxy` points it at the engine's NTP-corrected clock (`f53191e`).
- `src/relay/udprelay/aead_2022.rs`: the session ID is read with `u64::from_be_bytes` instead of through a `&[u64]`
  made from a byte pointer, which is undefined behaviour when the datagram does not start 8-byte aligned; a
  server's datagram, which follows its listener's headroom, does not.
- `src/relay/udprelay/aead_2022.rs`, `src/relay/udprelay/crypto_io.rs`: the per-thread UDP cipher cache is keyed by a
  hash of the key's bytes instead of its address, and a decrypted packet's cipher is cached only once the packet
  opens, so datagrams that do not authenticate leave nothing behind (sing-shadowsocks drops the session of a first
  packet that fails, `shadowaead_2022/service.go:429-445`). Upstream cached one cipher per random session id: 100,000
  random packets grew a thread's heap by 15.5 MiB, of which 2.3 MiB is the cache's index allocated up front.
  `crypto_io::cipher_cache_len` reads the cache's size for tests.
- `src/relay/udprelay/aead_2022.rs`, `src/relay/tcprelay/aead_2022.rs`, `src/relay/tcprelay/mod.rs`: UDP timestamps
  read the clock `set_clock` installs, as the TCP relay's do. The clock sits in an `ArcSwapOption`, which UDP reads
  for every packet without a lock; `Cargo.toml` makes `arc-swap` a plain dependency for it instead of one
  `hickory-dns` turns on.
- `Cargo.toml`, `tests/`: the `[[test]]` targets, their sources and the `env_logger` dev-dependency are removed.
- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

## tokio 1.54.1

The package archive checksum is `b52fd3255258d26fac7264ab5a76b53c13367136dc011d3d6ad4f8ed070396a3`.

- `src/runtime/scheduler/multi_thread/worker.rs`, `src/runtime/scheduler/multi_thread/idle.rs`:
  - Fix self-notification on driver wake: move `should_notify_others` -> `notify_parked_local` out of `park_internal`
    into `Context::park` after `transition_from_parked` (and into `Context::park_yield`). Previously, a worker waking
    from the I/O or timer driver with >=2 tasks was still in `idle.sleepers`, so `worker_to_notify` could pop and
    unpark the waking worker itself, leaving its parker `NOTIFIED` (forcing a noop park on the next turn) and causing
    `unpark_worker_by_id` to fail and mis-set `is_searching = true`.
  - Fix spurious wakeup on empty queues: `Handle::transition_worker_from_searching` now calls `notify_if_work_pending`
    (returning `bool`, reusing the same `SeqCst` RMW Dekker ordering as `transition_to_parked`) instead of
    unconditionally calling `notify_parked_local` when no stealable or injected tasks exist. `TimerFlavor::Alternative`
    retains the unconditional notify because `notify_if_work_pending` does not inspect `inject_timers`.
  - Fix spurious wakeup on single-task `yield_now`: `Handle::schedule_local` splits `is_yield` from
    `!core.lifo_enabled` and checks `core.should_notify_others()` (`!is_searching && lifo_slot.is_some() +
    run_queue.len() > 1`) instead of unconditionally waking a parked worker when the yielded task is the only
    runnable task on the worker. `Schedule::yield_now` is only called from `Harness::poll` after `poll_future`
    has already returned `Pending`, so the current worker immediately returns to `Context::run` to poll the
    task; waking a `PARKED_DRIVER` peer for a lone yielded task produced ~24 `eventfd` writes/MB on Linux TUN
    UDP. Unlike earlier reverted TUN workarounds—arming the queue `AsyncFd` wait at park (`6997a798`, which
    added `epoll_ctl` churn and park waits) and suppressing local driver wakes in `TxPool` (`6f4210f8`, which
    regressed Shadowsocks download and multi-flow throughput)—this fixes the scheduler wakeup directly with no
    extra `epoll_ctl` and still wakes a peer worker whenever >=2 local tasks are runnable.
  - Unit tests (`concord_tests` in `worker.rs`, with `Idle::is_searching_any` test helper in `idle.rs`, plus workspace
    stable-API regressions in `crates/platform/tests/tokio_scheduler.rs`) reproduce all three bugs before the fixes
    and assert zero self-notify noop parks, zero mis-set `is_searching`, single-worker wakeup on single remote task
    spawns and single-task self-yields, two-task LIFO+yield peer wakeups, and bounded I/O latency on a parked
    driver worker while a peer self-yields.
    Tokio's upstream `rt_metrics`, `rt_threaded`, `rt_unstable_metrics`, and `rt_unstable_eager_driver_handoff` suites
    were also verified against the full upstream package before trimming `tests/`.
- `src/runtime/driver.rs`, `src/runtime/mod.rs`, `src/runtime/time/entry.rs`, `src/runtime/time/mod.rs`, `src/runtime/time/source.rs`, `src/runtime/time/tests/mod.rs`, `src/runtime/time/wheel/level.rs`, `src/runtime/time/wheel/mod.rs`, `src/time/sleep.rs`, `src/util/linked_list.rs`:
  - Fire traditional wheel timers at their nanosecond deadline instead of rounding each deadline up to the next
    millisecond (`TimeSource::deadline_to_tick` added 999,999 ns and parked for whole milliseconds, adding ~1 ms of
    overshoot to every sleep). `TimerShared.state` now stores the deadline in nanoseconds while `registered_when`
    keeps the 1 ms wheel slot (`floor(deadline)`). Entries whose millisecond slot has been processed while their
    nanosecond deadline lies later in that millisecond wait on a per-wheel `held` list (marked by `REGISTERED_HELD`
    in `registered_when` for cancellation), because 1.54's `next_occupied_slot` skips the slot holding `elapsed`.
    `Wheel::next_wake_nanos` scans the `held` list and the next level-0 slot for the earliest nanosecond deadline
    so `Driver::park_internal` parks for the exact remaining duration. `Timer::new`/`init`/`reset` take `Instant`
    directly (`TimerFlavor::Alternative` keeps millisecond ticks). A timer fires only when `deadline <= clock.now()`,
    verified by `runtime::time::tests::concord_tests`, the upstream tokio 1.54.1 `time_*` and `rt_time_start_paused`
    suites, and `crates/platform/tests/timer_deadline.rs`.
- `src/runtime/io/driver.rs`, `src/runtime/io/scheduled_io.rs`, `src/net/tcp/socket.rs`, `src/net/tcp/stream.rs`: on
  Windows (`#[cfg(windows)]` only; non-Windows targets are unchanged), `TcpSocket::connect` (whose public docs state
  the permanent IOCP association and sticky `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` / fallback boundaries for imported
  handles) and `TcpStream::connect` (`connect_addr` delegates to `TcpSocket::connect`) transfer `OwnedSocket` into
  `runtime::io::Handle::connect_ex` -> `mio::Registry::concord_connect_ex` instead of calling non-blocking
  `ws2_32!connect()`. `ConnectExStart::Started(op)` is driven by `ConnectExFuture { op }`, while
  `ConnectExStart::Fallback(owned)` falls back to `connect()` + `connect_mio` via `connect_fallback_windows`; both
  branches share safe `owned_socket_to_mio` and pass `mio`'s unified `Open`/`Closed` admission gate before issuing
  `ConnectEx` or `socket.connect`. On Windows (`feature = "net"`), `Driver` wraps `mio::Poll` in `Option<mio::Poll>`
  and compiles only `ScheduledIo::prepare_shutdown` (non-Windows keeps `ScheduledIo::shutdown`); `Driver::shutdown`
  first acquires each `ScheduledIo`'s `waiters` lock, then publishes `SHUTDOWN`, unlinks/marks ready all linked
  waiters, and extracts their wakers (releasing all `waiters` locks before any callback runs), then drops
  `self.poll.take()` (triggering `mio::Poll::drop` to close `ConnectExTable`, seal any non-empty table, cancel/close
  taken sockets, and wake ConnectEx futures even if a cloned `Handle` outlives `Driver::shutdown`), and finally wakes
  ordinary `ScheduledIo` wakers (panicking wakers unwind normally without `catch_unwind`, matching upstream tokio).
  `Handle::connect_ex` and `ConnectExFuture` map `mio`'s shutdown error to `RUNTIME_SHUTTING_DOWN_ERROR`. Once
  `ConnectEx` succeeds, `TcpStream::new_connected` registers the socket and calls `assume_ready(Ready::WRITABLE)`,
  matching `connect_mio`'s post-condition without an extra `AFD_POLL` round-trip. Upstream `tokio` 1.54.1 uses
  non-blocking `connect()` on Windows; this matches Go 1.27.3 `net/fd_windows.go:122-139,167-180`. Contracts:
  `crates/platform/tests/windows_connect_ex.rs`.
- `Cargo.toml`, `tests/`: the `[[test]]` targets are removed with their sources.
- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

## tun-rs 2.8.16

- `Cargo.lock`: registry lockfile omitted; the workspace uses its root lockfile.

- `src/async_device/unix/mod.rs`: `AsyncDevice::into_sync` returns the existing owned device after reactor deregistration, preserving its FD, queued packets and VNET/offload state. TUN queue owners use it with `AsyncDevice::new` to register on their runtime; raw-fd adoption rejects VNET descriptors. It is compiled only on Linux and Android, where `crates/tun` has queue owners; macOS exports its own `AsyncDevice` wrapper instead.


## h3 0.0.8

The package archive checksum is `10872b55cfb02a821b69dc7cf8dc6a71d6af25eb9a79662bec4a9d016056b3be`.

- `src/frame.rs`: backport the decode-before-read ordering from upstream
  [PR #344](https://github.com/hyperium/h3/pull/344), commit
  [`c916ed5af1c6818c74fb86cc05a18e51ecc1fcb1`](https://github.com/hyperium/h3/commit/c916ed5af1c6818c74fb86cc05a18e51ecc1fcb1).
  Extend the same backpressure to DATA bodies: drain buffered bytes before polling QUIC again, preventing
  accumulating read-ahead and quadratic cursor walks. Upstream's changelog still ends at 0.0.8; master contains
  #344 but still polls QUIC first in `poll_data`. The broader [PR #328](https://github.com/hyperium/h3/pull/328)
  reworks buffering; [issue #386](https://github.com/hyperium/h3/issues/386) tracks truncated DATA. Propose the
  DATA-body extension upstream; it has not been submitted. Drop the frame-header backport when upgrading past
  #344, and recheck the DATA extension separately. Truncated finite DATA returns `H3_FRAME_ERROR` rather than
  clean EOF (RFC 9114 section 7.1); an explicit unframed marker preserves WebTransport EOF. Public-API regressions
  are in `crates/proxy/tests/h3_read_ahead.rs`; xhttp's lifecycle test checks error propagation without a panic.

- `src/config.rs`, `src/client/builder.rs`: a default-off legacy HTTP datagram switch advertises `0x276: 1`
  for MASQUE peers, alongside the standard setting. The default encoding is unchanged. The byte-level QUIC
  contracts are in `crates/proxy/tests/h3_settings.rs`; the off-switch golden was captured from unpatched 0.0.8.
- `src/ext.rs`: the fixed `CF_CONNECT_IP` protocol token sends and decodes Cloudflare WARP extended CONNECT
  requests. Existing protocol values and defaults are unchanged; there is no dynamic protocol API.
- `src/proto/headers.rs`: ordinary CONNECT omits `:scheme`/`:path` as RFC 9114 section 4.4 requires;
  extended CONNECT and other methods keep their original bytes. Consider reporting this fix upstream.
- `src/config.rs`, `src/client/builder.rs`: default-off omission of disabled extension settings, used only by
  MASQUE to match quic-go's IP and L4 SETTINGS profiles. Other H3 clients retain their original bytes.
- `src/config.rs`, `src/proto/frame.rs`: peer datagram support also recognizes and retains WARP's draft-00
  setting as a receive-side alias.
- `src/shared_state.rs`, `src/client/connection.rs`: a read-only poll for received peer datagram SETTINGS lets
  CONNECT-IP wait for and validate peer support without enabling h3's internal API feature.
- `src/proto/frame.rs`, `src/frame.rs`, `src/error/internal_error.rs`: the frame decoder discards an unknown
  frame's payload as it arrives instead of waiting to buffer it whole, and decides on the others from the frame
  header: a SETTINGS frame over 8 KiB is `Settings(Exceeded)`, a CANCEL_PUSH, GOAWAY or MAX_PUSH_ID longer than one
  varint is malformed, and a HEADERS or PUSH_PROMISE frame over the stream's limit is refused before its payload
  is read, as `H3_EXCESSIVE_LOAD` unless it is a request's first HEADERS frame. A stream that ends inside a
  discarded frame is an unexpected end, as one that ends inside any other frame is. quic-go does the same
  (`http3/frames.go:134`, `:182`, `server_conn.go:123-129`). Before this an unauthenticated peer could make a
  Hysteria 2 listener buffer a frame as long as a varint allows. The limit defaults to `u64::MAX`, so a client
  that sets no `max_field_section_size` decodes as before apart from the streamed discard and the SETTINGS cap.
  The decoder tests are `unknown_frame_is_discarded_as_it_arrives`,
  `a_long_headers_or_settings_frame_is_refused_from_its_header`, `a_long_push_promise_is_refused_by_its_type` and
  `poll_next_unknown_frame_cut_by_the_end`; `crates/proxy/src/server/hysteria2/tests.rs` holds the listener's.
- `src/server/connection.rs`, `src/connection.rs`: request streams and the peer's control stream take the
  connection's `max_field_section_size` as their HEADERS limit.
- `src/server/request.rs`, `src/tests/request.rs`: a request whose first HEADERS frame is refused that way gets
  upstream's 431 and `HeaderTooBig`, with its receive side stopped with `H3_EXCESSIVE_LOAD`, and the connection
  stays, as with quic-go. `header_too_big_response_from_server` now reports the encoded length the decoder saw,
  not the decoded size, so it no longer pins `actual_size`.
- `src/stream.rs`, `src/buf.rs`, `src/shared_state.rs`, `src/qpack/dynamic.rs`, `src/qpack/prefix_string/decode.rs`:
  backport upstream [PR #318](https://github.com/hyperium/h3/pull/318), commit
  [`18df8ceb`](https://github.com/hyperium/h3/commit/18df8ceb) (on master, unreleased; crates.io is still 0.0.8),
  fixing the 0.0.8 rustc warnings (unused `Decode` import, unused `err` without `tracing`, unread `StreamEnd::Reset`
  payload via `#[allow(dead_code)]`, and elided lifetime syntax) so `Cargo.toml` no longer needs
  `[lints.rust] warnings = "allow"`. Drop once upgrading past a release that includes #318.

- `src/qpack/prefix_string/mod.rs`: a QPACK string literal is Huffman-coded only when that is shorter than the raw
  octets, as Chromium's QPACK encoder and quic-go's choose; upstream always Huffman-codes. This changes every HTTP/3
  user, xhttp over HTTP/3, MASQUE, the NaiveProxy outbound and the HTTP/3 server's responses, but only the bytes of
  values whose Huffman form is not shorter (such as NaiveProxy's `padding` value, or the empty string, now `0x00`),
  which go out raw; a decoder reads both. `codec_8_empty` now expects the raw empty string;
  `a_value_huffman_does_not_shorten_goes_raw` checks a raw value. Withdraw by restoring the unconditional Huffman
  branch.
- `src/config.rs`, `src/client/builder.rs`, `src/connection.rs`: `client::Builder::open_qpack_streams(false)` opens
  no QPACK encoder or decoder stream, which RFC 9204 §4.2 lets an endpoint that uses no dynamic table skip; h3 never
  uses one. Chromium's client opens only its control stream (naiveproxy `v154.0.8037.49-5`). The default, `true`,
  opens both as upstream does. Withdraw by dropping the option.
- `src/config.rs`, `src/client/builder.rs`, `src/connection.rs`, `src/proto/frame.rs`, `src/stream.rs`:
  `client::Builder::grease_control_only(true)` greases as Chromium does (quiche `QuicSendControlStream::
  MaybeSendSettingsFrame`, `HttpEncoder::SerializeGreasingFrame`): one reserved setting `0x1f * N + 0x21` for a
  random 32-bit `N`, with a random 32-bit value, last in SETTINGS; then, in the same write
  (`UniStreamHeader::GreasedControl`), one reserved frame whose type takes another such `N` and whose payload is
  `N % 4` random octets; no grease stream and no grease frame on request streams. Chromium sorts SETTINGS by id,
  so its grease setting goes before `0x33` when `N` is 0; Concord's always goes last. Upstream, with
  `send_grease`, puts a zero-valued reserved setting first and greases with a stream and a request-stream frame;
  that stays the default. Withdraw by dropping the option, `SettingId::chromium_grease`,
  `encode_chromium_grease` and `UniStreamHeader::GreasedControl`.
- `src/client/builder.rs`, `src/client/connection.rs`, `src/connection.rs`, `src/proto/frame.rs`:
  `client::Builder::priority_update(Some(value))` writes an RFC 9218 PRIORITY_UPDATE for each request stream on the
  control stream before the request's HEADERS, as Chromium does before every request. The control stream is shared
  with `SendRequest` behind a `tokio::sync::Mutex` for this (`connection::write_shared`), for every user: a writer
  holds it to the end of its write, since quinn keeps one waker per stream and writers taking turns between polls
  could strand one, and flushes first what a writer dropped midway left queued, so the driver's SETTINGS and GOAWAY
  go out as before. `naive::h3_tests` opens two tunnels at once on a connection out of flow credit. `client::new`
  and `Builder::build` spell out `OpenStreams::SendStream = Connection::SendStream`, which `quic::Connection`
  already implies. The default, `None`, sends none. Received PRIORITY_UPDATE frames stay unknown frames and are
  ignored as before. Withdraw by dropping the option, the frame and the mutex.
- `src/quic.rs`, `src/frame.rs`, `src/stream.rs`, `src/connection.rs`, `src/client/stream.rs`:
  `quic::SendStream::poll_acked`, a provided method that does not wait, and `client::RequestStream::poll_acked`,
  which forwards to it, so a client can reset a request once every byte it sent is acknowledged. Only the
  NaiveProxy outbound calls it. Withdraw with the h3-quinn, quinn and quinn-proto changes below.
- Contracts for the client options: `naive::h3_tests::quic_tunnels_open_and_end_as_naiveproxy_does`.
- Known failure of the crate's own tests, which the workspace does not run: `frame::tests::poll_data_unexpected_end`
  expects `UnexpectedEnd` while a truncated stream still holds a byte of DATA; with the `src/frame.rs` drain above
  (`16e5722e`) `poll_data` hands that byte out first and reports the end on the next poll.

## h3-quinn 0.0.10

- `src/lib.rs`: `SendStream::new` and `RecvStream::new` are public. The hysteria2 server reads the frame type a
  bidirectional stream opens with before h3 sees it, since sing-quic routes TCP requests (`0x401`) away from
  HTTP/3 that way (`hysteria2/service.go:337-355`), and hands h3 the other streams with those bytes in front.
  The clients build their streams as before.
- `src/lib.rs`: `RecvStream` holds its `quinn::RecvStream` and reads through `poll_read_chunk` instead of moving
  the stream into a boxed `read_chunk` future. Upstream leaves `stream` empty while a read waits, so
  `stop_sending` or `recv_id` on a stream whose read is pending unwraps `None` and panics; a NaiveProxy tunnel
  that ends while its reader waits stops its stream that way. `read_chunk` is cancel-safe and the poll keeps no
  state between calls, so a dropped read loses nothing; dropping `RecvStream` drops the quinn stream as before.
  Contract: `naive::h3_tests::a_quic_tunnel_ended_while_its_reader_waits_stops_the_stream_cancelled`.
- `src/lib.rs`: `SendStream` and `BidiStream` implement `poll_acked` through `quinn::SendStream::poll_acked`, a
  peer's STOP_SENDING becoming `StreamTerminated` and a lost connection its connection error. Withdraw with the h3
  change.

## tailscale v0.0.0-20260821153257-ff0ecd818181

Go module `github.com/metacubex/tailscale@v0.0.0-20260821153257-ff0ecd818181`, wired into `crates/tsnet/go/go.mod` via
`replace` and audited by `xtask`'s `vendor_patches` test against `vendor/UPSTREAM.sha256` (regenerated from
`$(go env GOMODCACHE)/github.com/metacubex/tailscale@v0.0.0-20260821153257-ff0ecd818181`).

- `*_test.go`: Go test sources, omitted.
- `tsnet/tsnet.go`: `Server.Logout` logs out on the node's private `LocalBackend` as `ipnauth.Self`, so
  `crates/tsnet/go` does not go through the LocalAPI, which turns a dial timeout into an untyped HTTP 500 text.
- `control/controlhttp/client.go`: the error for both ports failing wraps both causes (`%w`, upstream `%v`), so a
  timeout stays recognisable.
- `control/controlclient/direct.go`: the control key fetch and the register response decode wrap their cause
  (`%w`, upstream `%v`), for the same reason.
- `net/dns/manager.go`: `Manager.SetConfigHook` observes the latest `*dns.Config` successfully installed into
  `m.resolver` (coalescing concurrent updates; tracked via `installedCfg`, never pending retry configs stored in
  `m.config` when `compileConfig` fails; cloned and serialized outside `m.mu` under `hookMu`, with a non-reentrant
  callback contract) so `crates/tsnet/go` builds its digest from the installed DNS config instead of re-deriving
  `dnsConfigForNetmap` from `tailcfg.DNSConfig` (eventual consistency holds between Go resolver activation and FFI
  digest arrival in Rust). `Manager.QueryTailnet` mirrors `Manager.Query` while delegating to `Resolver.QueryTailnet`.
- `net/dns/resolver/tsdns.go`: `Resolver.SetConfig` publishes a single atomic `tailnetSnapshot` containing local
  hosts, authoritative suffixes, subdomain hosts, and explicit split-DNS routes (excluding `"."` and
  `cloudHostFallback`); `SetMagicDNSHosts` publishes `magicBox` atomically. `Resolver.QueryTailnet` reads one
  snapshot per query, handles reverse and non-reverse `PTR` locally or via explicit split routes (guarding empty
  `PTR` answers in `marshalResponse`), forwards split matches by passing explicit resolvers to
  `forwarder.forwardWithDestChan` so default resolvers and `cloudHostFallback` are never consulted, and returns
  `NXDOMAIN` locally for unheld names. `Resolver.SplitRouteFor` exposes the matched explicit split suffix, and
  `Resolver.TestOnlySetCloudFallback` injects observable cloud fallback resolvers for tests.
