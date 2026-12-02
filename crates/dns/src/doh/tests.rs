use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::mpsc;
use std::task::{Context, Poll};

use concord_common::Initiator;
use futures_util::poll;
use hickory_proto::rr::RecordType;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader, DuplexStream, ReadBuf};
use tokio::sync::oneshot;

use super::*;
use crate::client::EXCHANGE_TIMEOUT;
use crate::dialer::{Shared, Via};
use crate::msg::{answer_ips, build_query};
use crate::tests::support::{Sink, answer_with, deps};

struct PauseAfterResponse<R> {
    inner: R,
    remaining: usize,
    saw_idle_read: bool,
    gate: Option<(oneshot::Sender<()>, mpsc::Receiver<()>)>,
}

impl<R: AsyncRead + Unpin> AsyncRead for PauseAfterResponse<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.remaining == 0 {
            // Hyper checks for more input before forwarding the final frame and again
            // before polling the request queue. Pause on the second read.
            if self.saw_idle_read
                && let Some((paused, resume)) = self.gate.take()
            {
                let _ = paused.send(());
                let _ = resume.recv_timeout(EXCHANGE_TIMEOUT);
            }
            self.saw_idle_read = true;
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        self.remaining = self.remaining.saturating_sub(buf.filled().len() - before);
        result
    }
}

fn response(query: &Message, ip: Ipv4Addr) -> Vec<u8> {
    let mut reply = answer_with(ip)(query).unwrap();
    reply.metadata.id = 0;
    let body = encode(&reply).unwrap();
    let mut wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend(body);
    wire
}

async fn answer_request(stream: &mut BufReader<DuplexStream>, response: &[u8]) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        if stream.read_until(b'\n', &mut line).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if line == b"\r\n" {
            return stream.write_all(response).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn immediate_http1_reuse_waits_for_the_same_connection() {
    let first = build_query("first.test", RecordType::A).unwrap();
    let second = build_query("second.test", RecordType::A).unwrap();
    let ip = Ipv4Addr::new(10, 0, 2, 1);
    let wire = response(&first, ip);
    let (local, peer) = tokio::io::duplex(1024);
    let (read, write) = tokio::io::split(local);
    let (paused, at_idle_read) = oneshot::channel();
    let (release, resume) = mpsc::channel();
    let read = PauseAfterResponse {
        inner: read,
        remaining: wire.len(),
        saw_idle_read: false,
        gate: Some((paused, resume)),
    };
    let (sender, connection) = http1::handshake(TokioIo::new(tokio::io::join(read, write)))
        .await
        .unwrap();
    let (spare_socket, _spare_peer) = tokio::io::duplex(64);
    let (spare, _spare_connection) = http1::handshake(TokioIo::new(spare_socket)).await.unwrap();
    tokio::spawn(connection);
    let deps = deps(&Arc::new(Sink::default()));
    let connector = Arc::new(Connector::new(
        Arc::new(Shared::of(&deps)),
        Via::Named("unavailable".to_string()),
        None,
    ));
    let client = DohClient {
        target: DohTarget {
            secure: false,
            host: "localhost".to_string(),
            port: 80,
            path: "/dns-query".to_string(),
        },
        connector,
        tls: None,
        h2: Mutex::new(H2Slot::default()),
        h1: Mutex::new(vec![spare, sender]),
        resets: crate::resets::Resets::new(),
    };

    let cx = Cx {
        initiator: Initiator::App,
    };
    let mut peer = BufReader::new(peer);
    let (first, ()) = tokio::try_join!(
        client.exchange(&first, cx),
        answer_request(&mut peer, &wire)
    )
    .unwrap();
    assert_eq!(answer_ips(&first), [IpAddr::V4(ip)]);

    tokio::time::timeout(EXCHANGE_TIMEOUT, at_idle_read)
        .await
        .unwrap()
        .unwrap();
    assert!(!lock(&client.h1).last().unwrap().is_ready());
    let next = client.exchange(&second, cx);
    tokio::pin!(next);
    let waiting = poll!(&mut next);
    assert!(
        waiting.is_pending(),
        "reuse attempted a fresh dial: {waiting:?}"
    );
    release.send(()).unwrap();
    let wire = response(&second, ip);
    let (reply, ()) = tokio::try_join!(next, answer_request(&mut peer, &wire)).unwrap();
    assert_eq!(answer_ips(&reply), [IpAddr::V4(ip)]);
    assert_eq!(lock(&client.h1).len(), 2);
}

#[tokio::test]
async fn doh_h1_failure_and_late_h2_failure_do_not_evict_unrelated_or_new_senders() {
    let (bad_h1_sock, mut bad_h1_peer) = tokio::io::duplex(1024);
    let (bad_h1, bad_h1_conn) = http1::handshake(TokioIo::new(bad_h1_sock)).await.unwrap();
    tokio::spawn(bad_h1_conn);

    let (spare_h1_sock, spare_h1_peer) = tokio::io::duplex(1024);
    let (spare_h1, spare_h1_conn) = http1::handshake(TokioIo::new(spare_h1_sock)).await.unwrap();
    tokio::spawn(spare_h1_conn);

    let (h2_sock_a, h2_peer_a) = tokio::io::duplex(4096);
    let (h2_sock_b, h2_peer_b) = tokio::io::duplex(4096);

    let (h2_a_seen_tx, h2_a_seen_rx) = tokio::sync::oneshot::channel();
    let (h2_a_fail_tx, h2_a_fail_rx) = tokio::sync::oneshot::channel();
    let h2_a_seen = Arc::new(Mutex::new(Some(h2_a_seen_tx)));
    let h2_a_fail = Arc::new(tokio::sync::Mutex::new(Some(h2_a_fail_rx)));
    tokio::spawn(async move {
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(
                TokioIo::new(h2_peer_a),
                hyper::service::service_fn(move |_req| {
                    let seen = Arc::clone(&h2_a_seen);
                    let fail = Arc::clone(&h2_a_fail);
                    async move {
                        if let Some(tx) = lock(&seen).take() {
                            let _ = tx.send(());
                        }
                        let rx = fail.lock().await.take();
                        if let Some(rx) = rx {
                            let _ = rx.await;
                        }
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    }
                }),
            )
            .await;
    });

    let req_h2 = build_query("h2-late.test", RecordType::A).unwrap();
    let h2_ok_ip = Ipv4Addr::new(10, 0, 55, 2);
    let mut h2_reply_msg = answer_with(h2_ok_ip)(&req_h2).unwrap();
    h2_reply_msg.metadata.id = 0;
    let h2_wire = Bytes::from(encode(&h2_reply_msg).unwrap());
    tokio::spawn(async move {
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(
                TokioIo::new(h2_peer_b),
                hyper::service::service_fn(move |_req| {
                    let wire = h2_wire.clone();
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(wire))
                                .unwrap(),
                        )
                    }
                }),
            )
            .await;
    });

    let (h2_a, h2_conn_a) = http2::Builder::new(hyper_util::rt::TokioExecutor::new())
        .handshake::<_, Body>(TokioIo::new(h2_sock_a))
        .await
        .unwrap();
    tokio::spawn(h2_conn_a);
    let (h2_b, h2_conn_b) = http2::Builder::new(hyper_util::rt::TokioExecutor::new())
        .handshake::<_, Body>(TokioIo::new(h2_sock_b))
        .await
        .unwrap();
    tokio::spawn(h2_conn_b);

    let deps = deps(&Arc::new(Sink::default()));
    let connector = Arc::new(Connector::new(
        Arc::new(Shared::of(&deps)),
        Via::Named("unavailable".to_string()),
        None,
    ));
    let client = Arc::new(DohClient {
        target: DohTarget {
            secure: false,
            host: "localhost".to_string(),
            port: 80,
            path: "/dns-query".to_string(),
        },
        connector,
        tls: None,
        h2: Mutex::new(H2Slot {
            next_id: 1,
            current: Some((1, h2_a)),
        }),
        h1: Mutex::new(vec![spare_h1, bad_h1]),
        resets: crate::resets::Resets::new(),
    });

    // 1. Read the actual HTTP/1 request on bad_h1_peer before dropping it so bad_h1 fails in-flight
    // (not in idle_h1().ready()); retry must reuse spare_h1 and leave cached H2 #1 untouched.
    let bad_h1_failer = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 256];
        let n = bad_h1_peer.read(&mut buf).await.unwrap();
        assert!(n > 0, "bad_h1 must actually send request before peer fails");
        drop(bad_h1_peer);
    });
    let req = build_query("h1-fail.test", RecordType::A).unwrap();
    let ok_ip = Ipv4Addr::new(10, 0, 55, 1);
    let mut h1_wire_req = req.clone();
    h1_wire_req.metadata.id = 0;
    let wire = response(&h1_wire_req, ok_ip);
    let mut spare_peer = BufReader::new(spare_h1_peer);
    let cx = Cx {
        initiator: Initiator::App,
    };
    let (reply, ()) = tokio::try_join!(
        client.exchange(&req, cx),
        answer_request(&mut spare_peer, &wire)
    )
    .expect("H1 failure must not wipe healthy spare H1 sender");
    bad_h1_failer.await.unwrap();
    assert_eq!(answer_ips(&reply), [IpAddr::V4(ok_ip)]);
    assert_eq!(
        lock(&client.h1).len(),
        1,
        "healthy spare H1 sender must return to the pool"
    );
    assert_eq!(
        lock(&client.h2).current.as_ref().map(|(id, _)| *id),
        Some(1),
        "cached H2 sender must not be evicted by an H1 failure"
    );

    // 2. Drain idle H1 so the next exchange runs over H2 #1, wait until H2 #1's server receives
    // the request, replace the cached slot with H2 #2, then fail H2 #1 via HTTP 500.
    // The real exchange failure path calls evict_h2(1), must leave H2 #2 intact, and retries on H2 #2.
    lock(&client.h1).clear();
    let late_h2_task = tokio::spawn({
        let client = Arc::clone(&client);
        let req_h2 = req_h2.clone();
        async move { client.exchange(&req_h2, cx).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), h2_a_seen_rx)
        .await
        .expect("H2 #1 server must receive request before replacement")
        .unwrap();
    {
        let mut slot = lock(&client.h2);
        slot.next_id = 2;
        slot.current = Some((2, h2_b));
    }
    let _ = h2_a_fail_tx.send(());
    let h2_reply = tokio::time::timeout(std::time::Duration::from_secs(2), late_h2_task)
        .await
        .expect("late H2 #1 failure must retry on surviving H2 #2")
        .unwrap()
        .expect("retry on replacement H2 #2 must succeed");
    assert_eq!(answer_ips(&h2_reply), [IpAddr::V4(h2_ok_ip)]);
    assert_eq!(
        lock(&client.h2).current.as_ref().map(|(id, _)| *id),
        Some(2),
        "late H2 #1 exchange failure must not evict replacement H2 #2"
    );
}
