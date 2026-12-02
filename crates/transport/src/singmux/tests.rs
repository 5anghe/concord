use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{Address, BoxStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, duplex};

use super::h2mux::client_builder;
use super::padding::{encode_request, padding_conn, protocol_conn};
use super::wire::{Kind, client_stream, encode_stream_request, put_address};
use super::{MuxDialFn, MuxProtocol, SingMuxClient, SingMuxOptions};
use crate::http1::invalid;

async fn read_address<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Address> {
    let family = reader.read_u8().await?;
    let host = match family {
        0x01 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        0x04 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        0x03 => None,
        other => return Err(invalid(format!("unknown address family: {other}"))),
    };
    let name = if host.is_none() {
        let len = reader.read_u8().await?;
        let mut name = vec![0u8; usize::from(len)];
        reader.read_exact(&mut name).await?;
        Some(String::from_utf8(name).map_err(|_| invalid("domain name is not utf-8"))?)
    } else {
        None
    };
    let port = reader.read_u16().await?;
    Ok(match (host, name) {
        (Some(ip), _) => Address::Socket(SocketAddr::new(ip, port)),
        (None, Some(name)) => Address::new(&name, port),
        (None, None) => return Err(invalid("empty address")),
    })
}

#[tokio::test]
async fn addresses_round_trip_in_all_three_families() {
    for address in [
        Address::new("1.2.3.4", 80),
        Address::new("2001:db8::1", 443),
        Address::new("example.com", 65535),
    ] {
        let mut wire = Vec::new();
        put_address(&mut wire, &address).unwrap();
        let mut reader = wire.as_slice();
        assert_eq!(read_address(&mut reader).await.unwrap(), address);
        assert!(reader.is_empty());
    }
    let mut out = Vec::new();
    put_address(&mut out, &Address::new("example.com", 1)).unwrap();
    assert_eq!(&out[..2], [3, 11]);
}

#[test]
fn session_request_layout() {
    assert_eq!(encode_request(0, 2, false), [0, 2]);
    let padded = encode_request(1, 1, true);
    assert_eq!(&padded[..3], [1, 1, 1]);
    let len = usize::from(u16::from_be_bytes([padded[3], padded[4]]));
    assert!((256..768).contains(&len));
    assert_eq!(padded.len(), 5 + len);
    assert_eq!(encode_request(1, 0, false), [1, 0, 0]);
}

#[tokio::test]
async fn padding_applies_to_the_first_sixteen_frames_each_way() {
    let (a, b) = duplex(1 << 20);
    let mut near = padding_conn(Box::new(a));
    let mut far = padding_conn(Box::new(b));
    for i in 0..40u8 {
        let payload = vec![i; 100 + usize::from(i)];
        near.write_all(&payload).await.unwrap();
        near.flush().await.unwrap();
        let mut got = vec![0u8; payload.len()];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
        far.write_all(&payload).await.unwrap();
        far.flush().await.unwrap();
        let mut back = vec![0u8; payload.len()];
        near.read_exact(&mut back).await.unwrap();
        assert_eq!(back, payload);
    }
}

#[tokio::test]
async fn padded_frames_grow_the_wire_only_at_the_start() {
    let (a, mut raw) = duplex(1 << 20);
    let mut near = padding_conn(Box::new(a));
    for _ in 0..17 {
        near.write_all(b"x").await.unwrap();
    }
    near.flush().await.unwrap();
    drop(near);
    let mut wire = Vec::new();
    raw.read_to_end(&mut wire).await.unwrap();
    let mut at = 0;
    for _ in 0..16 {
        assert_eq!(&wire[at..at + 2], [0, 1]);
        let pad = usize::from(u16::from_be_bytes([wire[at + 2], wire[at + 3]]));
        assert!((256..768).contains(&pad));
        at += 4 + 1 + pad;
    }
    assert_eq!(&wire[at..], b"x");
}

#[tokio::test]
async fn the_request_leads_the_first_write() {
    let (a, mut raw) = duplex(1 << 16);
    let mut conn = protocol_conn(Box::new(a), vec![9, 9]);
    conn.write_all(b"first").await.unwrap();
    conn.write_all(b"second").await.unwrap();
    drop(conn);
    let mut wire = Vec::new();
    raw.read_to_end(&mut wire).await.unwrap();
    assert_eq!(wire, b"\x09\x09firstsecond");
}

#[tokio::test]
async fn split_padding_halves_move_data_both_ways_at_once() {
    let (a, b) = duplex(1 << 20);
    let (mut near_read, near_write) = padding_conn(Box::new(a)).into_split();
    let (mut far_read, far_write) = padding_conn(Box::new(b)).into_split();
    let payload = vec![7u8; 3000];
    let send = |mut write: concord_common::BoxWrite| {
        let payload = payload.clone();
        tokio::spawn(async move {
            for chunk in payload.chunks(100) {
                write.write_all(chunk).await.unwrap();
            }
            write.shutdown().await.unwrap();
        })
    };
    let (s1, s2) = (send(near_write), send(far_write));
    let (mut got_far, mut got_near) = (Vec::new(), Vec::new());
    let (r1, r2) = tokio::join!(
        far_read.read_to_end(&mut got_far),
        near_read.read_to_end(&mut got_near)
    );
    r1.unwrap();
    r2.unwrap();
    s1.await.unwrap();
    s2.await.unwrap();
    assert_eq!(got_far, payload);
    assert_eq!(got_near, payload);
}

#[tokio::test]
async fn split_protocol_conn_still_leads_with_the_request() {
    let (a, b) = duplex(1 << 16);
    let (mut read, mut write) = protocol_conn(Box::new(a), vec![9, 9]).into_split();
    let (mut far_read, mut far_write) = tokio::io::split(b);
    let writer = tokio::spawn(async move {
        write.write_all(b"hi").await.unwrap();
        write.shutdown().await.unwrap();
    });
    far_write.write_all(b"yo").await.unwrap();
    far_write.shutdown().await.unwrap();
    let mut got = Vec::new();
    read.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"yo");
    let mut wire = Vec::new();
    far_read.read_to_end(&mut wire).await.unwrap();
    assert_eq!(wire, b"\x09\x09hi");
    writer.await.unwrap();
}

#[tokio::test]
async fn split_client_stream_reads_after_its_write_half_shuts() {
    let (a, b) = duplex(1 << 16);
    let stream = client_stream(Box::new(a), Kind::Tcp, &Address::new("1.2.3.4", 80)).unwrap();
    let (mut read, mut write) = (Box::new(stream) as BoxStream).into_split();
    let (mut far_read, mut far_write) = tokio::io::split(b);
    let writer = tokio::spawn(async move {
        write.write_all(b"ping").await.unwrap();
        write.shutdown().await.unwrap();
    });
    let mut wire = Vec::new();
    far_read.read_to_end(&mut wire).await.unwrap();
    assert!(wire.ends_with(b"ping"));
    writer.await.unwrap();
    far_write.write_all(&[0]).await.unwrap();
    far_write.write_all(b"pong").await.unwrap();
    far_write.shutdown().await.unwrap();
    let mut got = Vec::new();
    read.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"pong");
}

#[tokio::test]
async fn a_read_before_any_write_gets_the_request_out_with_a_zero_length_write() {
    let (a, mut far) = duplex(1 << 16);
    let destination = Address::new("1.2.3.4", 25);
    let mut stream = client_stream(Box::new(a), Kind::Tcp, &destination).unwrap();
    assert_eq!(stream.write(&[]).await.unwrap(), 0);
    let request = encode_stream_request(Kind::Tcp, &destination).unwrap();
    let mut wire = vec![0u8; request.len()];
    tokio::time::timeout(Duration::from_secs(5), far.read_exact(&mut wire))
        .await
        .expect("the request did not leave on a zero-length write")
        .unwrap();
    assert_eq!(wire, request);
    far.write_all(b"\x00220 ready").await.unwrap();
    let mut banner = [0u8; 9];
    stream.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"220 ready");
    assert_eq!(stream.write(&[]).await.unwrap(), 0);
    stream.write_all(b"EHLO").await.unwrap();
    drop(stream);
    let mut rest = Vec::new();
    far.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"EHLO");
}

#[tokio::test]
async fn the_first_write_carries_all_its_data_and_later_writes_pass_through() {
    let (a, mut far) = duplex(1 << 20);
    let destination = Address::new("1.2.3.4", 80);
    let mut stream = client_stream(Box::new(a), Kind::Tcp, &destination).unwrap();
    let first: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(stream.write(&first).await.unwrap(), first.len());
    let second = vec![5u8; 100_000];
    assert_eq!(stream.write(&second).await.unwrap(), second.len());
    let request = encode_stream_request(Kind::Tcp, &destination).unwrap();
    let mut wire = vec![0u8; request.len() + first.len() + second.len()];
    far.read_exact(&mut wire).await.unwrap();
    let (head, rest) = wire.split_at(request.len());
    assert_eq!(head, request);
    assert_eq!(&rest[..first.len()], &first[..]);
    assert_eq!(&rest[first.len()..], &second[..]);
}

#[tokio::test]
async fn h2mux_advertises_the_sing_mux_frame_size_and_go_connection_window() {
    let (near, mut far) = duplex(1 << 16);
    let observed = tokio::spawn(async move { crate::h2io::tests::client_settings(&mut far).await });
    let io = Box::new(near) as BoxStream;
    let (sender, conn) = client_builder()
        .handshake::<_, bytes::Bytes>(io)
        .await
        .unwrap();
    let driver = tokio::spawn(conn);
    let (settings, update) = observed.await.unwrap();
    assert_eq!(settings.get(&2), Some(&0));
    assert_eq!(settings.get(&4), Some(&(4 << 20)));
    assert_eq!(settings.get(&5), Some(&(32 << 10)));
    assert_eq!(update, 1 << 30);
    drop(sender);
    driver.abort();
}

#[tokio::test]
async fn a_closed_client_dials_a_new_session_for_the_next_stream() {
    let peers = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let dial: MuxDialFn = {
        let peers = peers.clone();
        std::sync::Arc::new(move |_| {
            let (near, far) = duplex(1 << 16);
            lock(&peers).push(far);
            Box::pin(async move { Ok(Box::new(near) as BoxStream) })
        })
    };
    let options = SingMuxOptions {
        protocol: MuxProtocol::Smux,
        ..SingMuxOptions::default()
    };
    let client = SingMuxClient::new(
        options,
        dial,
        concord_common::Tasks::current(Default::default(), Default::default()),
    );
    let target = Address::new("1.2.3.4", 80);
    client.connect_tcp(&target).await.unwrap();
    client.reset();
    client.connect_tcp(&target).await.unwrap();
    assert_eq!(lock(&peers).len(), 2);
}

#[tokio::test]
async fn h2mux_opens_another_session_at_peer_stream_limit() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let connections = Arc::new(AtomicUsize::new(0));
    let dial: MuxDialFn = {
        let connections = connections.clone();
        Arc::new(move |_| {
            let connections = connections.clone();
            Box::pin(async move {
                let (near, mut far) = duplex(1 << 20);
                connections.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut req = [0u8; 2];
                    if far.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let Ok(mut conn) = h2::server::Builder::new()
                        .max_concurrent_streams(2)
                        .handshake::<_, bytes::Bytes>(far)
                        .await
                    else {
                        return;
                    };
                    while let Some(Ok((request, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let mut body = request.into_body();
                            let Ok(mut send) = respond.send_response(
                                http::Response::builder().status(200).body(()).unwrap(),
                                false,
                            ) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from_static(&[0]), false);
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                if send.send_data(chunk, false).is_err() {
                                    break;
                                }
                            }
                        });
                    }
                });
                Ok(Box::new(near) as BoxStream)
            })
        })
    };
    let options = SingMuxOptions {
        protocol: MuxProtocol::H2Mux,
        max_streams: 10,
        ..SingMuxOptions::default()
    };
    let client = SingMuxClient::new(
        options,
        dial,
        concord_common::Tasks::current(Default::default(), Default::default()),
    );
    let target = Address::new("1.2.3.4", 80);
    let mut streams = Vec::new();
    for idx in 0..3u8 {
        let stream = tokio::time::timeout(Duration::from_secs(2), async {
            let mut s = client.connect_tcp(&target).await.unwrap();
            s.write_all(&[idx]).await.unwrap();
            s.flush().await.unwrap();
            let mut header = [0u8; 10];
            s.read_exact(&mut header).await.unwrap();
            s
        })
        .await
        .expect("h2mux stream stalled past peer concurrent-stream limit");
        streams.push(stream);
    }
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    drop(streams);
}

#[tokio::test]
async fn h2mux_evicts_a_session_whose_h2_streams_lock_is_poisoned() {
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Context;
    use tokio::io::ReadBuf;

    let connections = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Notify::new());
    let dial: MuxDialFn = {
        let connections = connections.clone();
        let release = release.clone();
        Arc::new(move |_| {
            let connections = connections.clone();
            let release = release.clone();
            Box::pin(async move {
                let (near, mut far) = duplex(1 << 20);
                let idx = connections.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut req = [0u8; 2];
                    if far.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let Ok(mut conn) = h2::server::Builder::new()
                        .handshake::<_, bytes::Bytes>(far)
                        .await
                    else {
                        return;
                    };
                    if idx == 0 {
                        if let Some(Ok((_req, mut respond))) = conn.accept().await {
                            let Ok(mut send) = respond.send_response(
                                http::Response::builder().status(200).body(()).unwrap(),
                                false,
                            ) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from_static(&[0, 7]), false);
                            let mut released = std::pin::pin!(release.notified());
                            loop {
                                tokio::select! {
                                    () = &mut released => break,
                                    next = conn.accept() => if next.is_none() {
                                        return;
                                    },
                                }
                            }
                            let _ = send.send_data(bytes::Bytes::from_static(&[1]), false);
                            while conn.accept().await.is_some() {}
                        }
                        return;
                    }
                    while let Some(Ok((request, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let mut body = request.into_body();
                            let Ok(mut send) = respond.send_response(
                                http::Response::builder().status(200).body(()).unwrap(),
                                false,
                            ) else {
                                return;
                            };
                            let _ = send.send_data(bytes::Bytes::from_static(&[0]), false);
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                if send.send_data(chunk, false).is_err() {
                                    break;
                                }
                            }
                        });
                    }
                });
                Ok(Box::new(near) as BoxStream)
            })
        })
    };
    let options = SingMuxOptions {
        protocol: MuxProtocol::H2Mux,
        max_streams: 10,
        ..SingMuxOptions::default()
    };
    let client = SingMuxClient::new(
        options,
        dial,
        concord_common::Tasks::current(Default::default(), Default::default()),
    );
    let target = Address::new("1.2.3.4", 80);
    let mut first = client.connect_tcp(&target).await.unwrap();
    first.read_exact(&mut [0u8; 1]).await.unwrap();
    let waker = crate::h2io::tests::panic_waker();
    let mut cx = Context::from_waker(&waker);
    let mut byte = [0u8; 1];
    let mut buf = ReadBuf::new(&mut byte);
    assert!(
        Pin::new(&mut first)
            .poll_read(&mut cx, &mut buf)
            .is_pending()
    );
    release.notify_one();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut second = client.connect_tcp(&target).await.unwrap();
    second.write_all(b"z").await.unwrap();
    second.flush().await.unwrap();
    let mut reply = [0u8; 10];
    second.read_exact(&mut reply).await.unwrap();
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(first)));
}

#[tokio::test]
async fn reset_evicts_synchronously_rejects_stale_inflight_dial_and_keeps_post_reset_session() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let connections = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let entered = Arc::new(Mutex::new(Some(entered_tx)));
    let release = Arc::new(Mutex::new(Some(release_rx)));
    let closed_peers = Arc::new(AtomicUsize::new(0));
    let dial: MuxDialFn = {
        let connections = connections.clone();
        let entered = entered.clone();
        let release = release.clone();
        let closed_peers = closed_peers.clone();
        Arc::new(move |_| {
            let connections = connections.clone();
            let entered = entered.clone();
            let release = release.clone();
            let closed_peers = closed_peers.clone();
            Box::pin(async move {
                let idx = connections.fetch_add(1, Ordering::SeqCst);
                if idx == 1 {
                    let tx = lock(&entered).take();
                    if let Some(tx) = tx {
                        let _ = tx.send(());
                    }
                    let rx = lock(&release).take();
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    }
                }
                let (near, far) = duplex(64 * 1024);
                tokio::spawn(async move {
                    let _ = super::serve_session(
                        Box::new(far),
                        false,
                        &concord_common::Tasks::current(Default::default(), Default::default()),
                        &|mut stream| {
                            tokio::spawn(async move {
                                let _ = stream.read_u16().await;
                                let _ = read_address(&mut stream).await;
                                let mut buf = [0u8; 64];
                                while let Ok(n) = stream.read(&mut buf).await {
                                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            });
                        },
                    )
                    .await;
                    closed_peers.fetch_add(1, Ordering::SeqCst);
                });
                Ok(Box::new(near) as BoxStream)
            })
        })
    };

    let options = SingMuxOptions {
        protocol: MuxProtocol::Smux,
        max_streams: 1,
        ..SingMuxOptions::default()
    };
    let client = SingMuxClient::new(
        options,
        dial,
        concord_common::Tasks::current(Default::default(), Default::default()),
    );
    let target = Address::new("1.2.3.4", 80);

    let mut first = client.connect_tcp(&target).await.unwrap();
    first.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    first.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping");
    assert_eq!(lock(&client.pool).sessions.len(), 1);

    // Second connect forces a new dial and pauses holding dial_gate.
    let c2 = client.clone();
    let t2 = target.clone();
    let second_task = tokio::spawn(async move { c2.connect_tcp(&t2).await });
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("second dial entered")
        .unwrap();

    // Synchronous reset must NOT block on dial_gate and must evict session #0 immediately.
    client.reset();
    assert_eq!(lock(&client.pool).sessions.len(), 0);
    let mut probe = [0u8; 1];
    let end = tokio::time::timeout(Duration::from_secs(2), first.read(&mut probe))
        .await
        .expect("evicted session stream ends immediately");
    assert!(
        matches!(end, Ok(0) | Err(_)),
        "evicted session stream must close immediately: {end:?}"
    );
    assert!(lock(&client.pool).sessions.is_empty());

    // Release the pre-reset dial: stale session #1 is closed and retried with post-reset session #2.
    let _ = release_tx.send(());
    let mut second = tokio::time::timeout(Duration::from_secs(5), second_task)
        .await
        .expect("second connect completed")
        .unwrap()
        .unwrap();
    assert_eq!(connections.load(Ordering::SeqCst), 3);
    assert_eq!(lock(&client.pool).sessions.len(), 1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while closed_peers.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("both pre-reset session #0 and stale in-flight session #1 must close");
    assert_eq!(closed_peers.load(Ordering::SeqCst), 2);
    second.write_all(b"post").await.unwrap();
    second.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"post");

    // Reusing after dropping `second` stays on session #2 (not closed by the prior reset).
    drop(second);
    let mut third = client.connect_tcp(&target).await.unwrap();
    assert_eq!(connections.load(Ordering::SeqCst), 3);
    third.write_all(b"keep").await.unwrap();
    third.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"keep");
    drop((first, third));
}

#[tokio::test]
async fn reusable_session_offer_uses_single_pool_lock_without_dial_gate() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let connections = Arc::new(AtomicUsize::new(0));
    let (dial2_entered_tx, dial2_entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (dial2_release_tx, dial2_release_rx) = tokio::sync::oneshot::channel::<()>();
    let dial2_entered = Arc::new(std::sync::Mutex::new(Some(dial2_entered_tx)));
    let dial2_release = Arc::new(std::sync::Mutex::new(Some(dial2_release_rx)));
    let dial: MuxDialFn = {
        let connections = connections.clone();
        let dial2_entered = dial2_entered.clone();
        let dial2_release = dial2_release.clone();
        Arc::new(move |_| {
            let idx = connections.fetch_add(1, Ordering::SeqCst);
            let dial2_entered = dial2_entered.clone();
            let dial2_release = dial2_release.clone();
            Box::pin(async move {
                if idx == 1 {
                    let tx = lock(&dial2_entered).take();
                    if let Some(tx) = tx {
                        let _ = tx.send(());
                    }
                    let rx = lock(&dial2_release).take();
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    }
                }
                let (near, far) = duplex(1 << 16);
                tokio::spawn(async move {
                    let _ = super::serve_session(
                        Box::new(far),
                        false,
                        &concord_common::Tasks::current(Default::default(), Default::default()),
                        &|mut stream| {
                            tokio::spawn(async move {
                                let _ = stream.read_u16().await;
                                let _ = read_address(&mut stream).await;
                                let mut buf = [0u8; 64];
                                while let Ok(n) = stream.read(&mut buf).await {
                                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            });
                        },
                    )
                    .await;
                });
                Ok(Box::new(near) as BoxStream)
            })
        })
    };

    let options = SingMuxOptions {
        protocol: MuxProtocol::Smux,
        max_connections: 2,
        min_streams: 1,
        ..SingMuxOptions::default()
    };
    let client = SingMuxClient::new(
        options,
        dial,
        concord_common::Tasks::current(Default::default(), Default::default()),
    );
    let target = Address::new("1.2.3.4", 80);

    // First stream dials session #0.
    let first = client.connect_tcp(&target).await.unwrap();
    drop(first);
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    // Reusable opens must hit the pool in exactly 1 lock acquisition and 0 dial_gate locks.
    client.pool_locks.store(0, Ordering::Relaxed);
    client.dial_gate_locks.store(0, Ordering::Relaxed);
    for _ in 0..64 {
        let s = client.connect_tcp(&target).await.unwrap();
        drop(s);
    }
    assert_eq!(client.pool_locks.load(Ordering::Relaxed), 64);
    assert_eq!(client.dial_gate_locks.load(Ordering::Relaxed), 0);

    // While a second stream holds `dial_gate` dialing session #1, dropping the active stream on
    // session #0 allows a reusable open to succeed immediately without waiting on `dial_gate`.
    let held = client.connect_tcp(&target).await.unwrap();
    let slow_dial = tokio::spawn({
        let c = client.clone();
        let t = target.clone();
        async move { c.connect_tcp(&t).await }
    });
    tokio::time::timeout(Duration::from_secs(5), dial2_entered_rx)
        .await
        .expect("second dial acquired dial_gate and paused")
        .unwrap();
    drop(held);
    let gate_before = client.dial_gate_locks.load(Ordering::Relaxed);
    let pool_before = client.pool_locks.load(Ordering::Relaxed);
    let fast_reuse = tokio::time::timeout(Duration::from_secs(2), client.connect_tcp(&target))
        .await
        .expect("reusable open bypassed in-flight dial_gate")
        .unwrap();
    assert_eq!(client.dial_gate_locks.load(Ordering::Relaxed), gate_before);
    assert_eq!(client.pool_locks.load(Ordering::Relaxed), pool_before + 1);
    drop(fast_reuse);
    let _ = dial2_release_tx.send(());
    let second = tokio::time::timeout(Duration::from_secs(5), slow_dial)
        .await
        .expect("second dial completed")
        .unwrap()
        .unwrap();
    drop(second);
}

#[tokio::test]
async fn evicted_closed_session_closes_outside_pool_lock() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    use futures_util::future::BoxFuture;

    struct BlockingCloseSession {
        closed: bool,
        entered: Mutex<Option<mpsc::Sender<()>>>,
        resume: Mutex<Option<mpsc::Receiver<()>>>,
        close_calls: AtomicUsize,
        close_finished: AtomicBool,
    }

    impl super::MuxSession for BlockingCloseSession {
        fn open(&self) -> BoxFuture<'_, io::Result<BoxStream>> {
            Box::pin(async { Err(io::Error::other("stub session")) })
        }

        fn streams(&self) -> usize {
            0
        }

        fn is_closed(&self) -> bool {
            self.closed
        }

        fn close(&self) {
            self.close_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(tx) = lock(&self.entered).take() {
                let _ = tx.send(());
            }
            if let Some(rx) = lock(&self.resume).take() {
                let _ = rx.recv();
            }
            self.close_finished.store(true, Ordering::SeqCst);
        }
    }

    let dial: MuxDialFn = Arc::new(|_| Box::pin(async { Err(io::Error::other("unused")) }));
    let client = SingMuxClient::new(
        SingMuxOptions::default(),
        dial,
        concord_common::Tasks::current(Default::default(), Default::default()),
    );

    let (entered_tx, entered_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let dead = Arc::new(BlockingCloseSession {
        closed: true,
        entered: Mutex::new(Some(entered_tx)),
        resume: Mutex::new(Some(resume_rx)),
        close_calls: AtomicUsize::new(0),
        close_finished: AtomicBool::new(false),
    });
    lock(&client.pool).sessions.push(dead.clone());
    assert_eq!(client.pooled_sessions(), 1);

    let picker = std::thread::spawn({
        let client = client.clone();
        move || {
            let _ = client.try_pick_reusable();
        }
    });
    assert!(
        entered_rx.recv_timeout(Duration::from_secs(2)).is_ok(),
        "try_pick_reusable entered session.close()"
    );

    let (reset_done_tx, reset_done_rx) = mpsc::channel();
    let resetter = std::thread::spawn({
        let client = client.clone();
        move || {
            assert_eq!(client.pooled_sessions(), 0);
            client.reset();
            let _ = reset_done_tx.send(());
        }
    });
    assert!(
        reset_done_rx.recv_timeout(Duration::from_secs(2)).is_ok(),
        "pool lock and reset() must remain unblocked while try_pick_reusable closes evicted session"
    );
    assert!(
        !dead.close_finished.load(Ordering::SeqCst),
        "close() must still be blocked when reset() completed"
    );
    let _ = resume_tx.send(());
    picker.join().unwrap();
    resetter.join().unwrap();
    assert_eq!(dead.close_calls.load(Ordering::SeqCst), 1);

    let (reset_entered_tx, reset_entered_rx) = mpsc::channel();
    let (reset_resume_tx, reset_resume_rx) = mpsc::channel();
    let live = Arc::new(BlockingCloseSession {
        closed: false,
        entered: Mutex::new(Some(reset_entered_tx)),
        resume: Mutex::new(Some(reset_resume_rx)),
        close_calls: AtomicUsize::new(0),
        close_finished: AtomicBool::new(false),
    });
    lock(&client.pool).sessions.push(live.clone());

    let reset_worker = std::thread::spawn({
        let client = client.clone();
        move || client.reset()
    });
    assert!(
        reset_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .is_ok(),
        "reset() entered session.close()"
    );
    let (pick_done_tx, pick_done_rx) = mpsc::channel();
    let probe = std::thread::spawn({
        let client = client.clone();
        move || {
            assert_eq!(client.pooled_sessions(), 0);
            let _ = client.try_pick_reusable();
            let _ = pick_done_tx.send(());
        }
    });
    assert!(
        pick_done_rx.recv_timeout(Duration::from_secs(2)).is_ok(),
        "pool lock and try_pick_reusable() must remain unblocked while reset() closes evicted session"
    );
    assert!(
        !live.close_finished.load(Ordering::SeqCst),
        "close() must still be blocked when try_pick_reusable() completed"
    );
    let _ = reset_resume_tx.send(());
    reset_worker.join().unwrap();
    probe.join().unwrap();
    assert_eq!(live.close_calls.load(Ordering::SeqCst), 1);
}

struct OneStream(std::sync::Mutex<Option<BoxStream>>);

impl super::MuxSession for OneStream {
    fn open(&self) -> futures_util::future::BoxFuture<'_, io::Result<BoxStream>> {
        let stream = lock(&self.0)
            .take()
            .ok_or_else(|| io::Error::other("opened twice"));
        Box::pin(async move { stream })
    }

    fn streams(&self) -> usize {
        0
    }

    fn is_closed(&self) -> bool {
        false
    }

    fn close(&self) {}
}

fn uvarint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

/// What the peer sends, then the end of what it sends.
async fn peer_sends(wire: Vec<u8>) -> (BoxStream, tokio::io::DuplexStream) {
    let (near, mut far) = duplex(1 << 20);
    far.write_all(&wire).await.unwrap();
    far.shutdown().await.unwrap();
    (Box::new(near), far)
}

async fn stream_error(wire: Vec<u8>) -> io::Error {
    let (near, _far) = peer_sends([vec![1], wire].concat()).await;
    let mut stream = client_stream(near, Kind::Tcp, &Address::new("1.2.3.4", 80)).unwrap();
    stream.read(&mut [0u8; 8]).await.unwrap_err()
}

async fn brutal_error(wire: Vec<u8>) -> io::Error {
    let (near, _far) = peer_sends([vec![0, 0], wire].concat()).await;
    let session = OneStream(std::sync::Mutex::new(Some(near)));
    super::brutal_exchange(&session, 1).await.unwrap_err()
}

#[tokio::test]
async fn both_error_messages_take_their_length_as_go_reads_a_uvarint() {
    let overflow = [vec![0xFF; 9], vec![0x02]].concat();
    let unterminated = [vec![0x80; 10], vec![0x00]].concat();
    for wire in [overflow, unterminated] {
        assert_eq!(
            stream_error(wire.clone()).await.kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(brutal_error(wire).await.kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test]
async fn both_error_messages_must_arrive_whole() {
    let short = vec![5, b'a', b'b', b'c'];
    assert_eq!(
        stream_error(short.clone()).await.kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(
        brutal_error(short).await.kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[tokio::test]
async fn both_error_messages_keep_at_most_one_sing_buffer_of_text() {
    let long = 40 * 1024;
    let wire = [uvarint(long as u64), vec![b'x'; long]].concat();
    let limit = "remote error: ".len() + super::SING_BUFFER as usize;
    for err in [stream_error(wire.clone()).await, brutal_error(wire).await] {
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert_eq!(err.to_string().len(), limit);
    }
}

struct Admitting(bool);

impl super::MuxSession for Admitting {
    fn open(&self) -> futures_util::future::BoxFuture<'_, io::Result<BoxStream>> {
        Box::pin(async { Err(io::Error::other("stub session")) })
    }

    fn streams(&self) -> usize {
        0
    }

    fn is_closed(&self) -> bool {
        false
    }

    fn close(&self) {}

    fn can_take_new_request(&self) -> bool {
        self.0
    }
}

#[tokio::test]
async fn brutal_passes_over_a_session_that_takes_no_more_streams() {
    use std::sync::Arc;

    use super::PoolPick;

    let dial: MuxDialFn = Arc::new(|_| Box::pin(async { Err(io::Error::other("unused")) }));
    let options = SingMuxOptions {
        brutal: Some(super::Brutal {
            send_bps: 1,
            receive_bps: 1,
        }),
        ..SingMuxOptions::default()
    };
    let client = SingMuxClient::new(
        options,
        dial,
        concord_common::Tasks::current(Default::default(), Default::default()),
    );
    let draining: Arc<dyn super::MuxSession> = Arc::new(Admitting(false));
    lock(&client.pool).sessions.push(draining.clone());
    assert!(matches!(client.try_pick_reusable(), PoolPick::NeedDial(_)));
    let open: Arc<dyn super::MuxSession> = Arc::new(Admitting(true));
    lock(&client.pool).sessions.push(open.clone());
    match client.try_pick_reusable() {
        PoolPick::Reuse(picked, _) => assert!(Arc::ptr_eq(&picked, &open)),
        PoolPick::NeedDial(_) => panic!("dialed past a session that takes streams"),
    }
}

#[tokio::test]
async fn a_failed_error_message_read_again_gives_the_same_error() {
    let overflow = [vec![1, 0xFF], vec![0xFF; 8], vec![0x02], vec![0x80; 4]].concat();
    let (near, _far) = peer_sends(overflow).await;
    let mut stream = client_stream(near, Kind::Tcp, &Address::new("1.2.3.4", 80)).unwrap();
    let first = stream.read(&mut [0u8; 8]).await.unwrap_err();
    let again = stream.read(&mut [0u8; 8]).await.unwrap_err();
    assert_eq!(first.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        (again.kind(), again.to_string()),
        (first.kind(), first.to_string())
    );
}

/// Reads `wire` with a fresh decoder twice, then what follows it on the stream.
async fn decode_then_tail(wire: &[u8]) -> (io::Error, io::Error, Vec<u8>) {
    use super::wire::ErrorMessage;

    let (mut near, mut far) = duplex(1 << 20);
    far.write_all(wire).await.unwrap();
    far.write_all(b"tail").await.unwrap();
    let mut message = ErrorMessage::default();
    let first = std::future::poll_fn(|cx| message.poll_read(&mut near, cx)).await;
    let again = std::future::poll_fn(|cx| message.poll_read(&mut near, cx)).await;
    let mut tail = [0u8; 4];
    let read = tokio::time::timeout(Duration::from_secs(1), near.read_exact(&mut tail)).await;
    assert!(matches!(read, Ok(Ok(_))), "{read:?}");
    (first, again, tail.to_vec())
}

#[tokio::test]
async fn an_error_message_reads_exactly_its_own_bytes() {
    let long = 40 * 1024;
    let whole = [uvarint(long as u64), vec![b'x'; long]].concat();
    let overflow = [vec![0xFF; 9], vec![0x02]].concat();
    for wire in [whole, overflow] {
        let (first, again, tail) = decode_then_tail(&wire).await;
        assert_eq!(
            (again.kind(), again.to_string()),
            (first.kind(), first.to_string())
        );
        assert_eq!(tail, b"tail");
    }
}

#[tokio::test]
async fn both_error_messages_keep_at_most_one_sing_buffer_of_text_that_is_not_utf8() {
    let long = 40 * 1024;
    let wire = [uvarint(long as u64), vec![0xFF; long]].concat();
    let limit = "remote error: ".len() + super::SING_BUFFER as usize;
    for err in [stream_error(wire.clone()).await, brutal_error(wire).await] {
        let text = err.to_string();
        assert!(text.len() <= limit, "{}", text.len());
        assert!(text.ends_with('\u{FFFD}'));
    }
}

#[tokio::test(start_paused = true)]
async fn both_error_messages_are_read_to_their_end() {
    let long = 40 * 1024;
    let message = [uvarint(long as u64), vec![b'x'; long]].concat();
    for brutal in [false, true] {
        let head = if brutal { vec![0, 0] } else { vec![1] };
        let wire = [head, message.clone()].concat();
        let (near, mut far) = duplex(1024);
        let writer = tokio::spawn(async move { far.write_all(&wire).await });
        let near: BoxStream = Box::new(near);
        let err = if brutal {
            let session = OneStream(std::sync::Mutex::new(Some(near)));
            super::brutal_exchange(&session, 1).await.unwrap_err()
        } else {
            let mut stream = client_stream(near, Kind::Tcp, &Address::new("1.2.3.4", 80)).unwrap();
            stream.read(&mut [0u8; 8]).await.unwrap_err()
        };
        assert_eq!(err.kind(), io::ErrorKind::Other);
        let written = tokio::time::timeout(Duration::from_secs(1), writer).await;
        assert!(
            matches!(written, Ok(Ok(Ok(())))),
            "brutal {brutal}: {written:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_error_message_holds_no_more_than_its_text_while_it_is_read() {
    use super::wire::ErrorMessage;

    let long = 40 * 1024;
    let (mut near, mut far) = duplex(1 << 20);
    far.write_all(&uvarint(long as u64)).await.unwrap();
    far.write_all(&vec![b'x'; long - 1024]).await.unwrap();
    let mut message = ErrorMessage::default();
    let read = std::future::poll_fn(|cx| message.poll_read(&mut near, cx));
    assert!(
        tokio::time::timeout(Duration::from_secs(1), read)
            .await
            .is_err()
    );
    let ErrorMessage::Body { left, text } = &message else {
        panic!("not reading the body");
    };
    assert_eq!((*left, text.len()), (1024, super::SING_BUFFER as usize));
}

/// Admits no stream the first time it is asked, and every time after.
struct AdmitsLater(std::sync::atomic::AtomicBool);

impl super::MuxSession for AdmitsLater {
    fn open(&self) -> futures_util::future::BoxFuture<'_, io::Result<BoxStream>> {
        Box::pin(async { Err(io::Error::other("stub session")) })
    }

    fn streams(&self) -> usize {
        0
    }

    fn is_closed(&self) -> bool {
        false
    }

    fn close(&self) {}

    fn can_take_new_request(&self) -> bool {
        self.0.swap(true, std::sync::atomic::Ordering::SeqCst)
    }
}

#[tokio::test]
async fn brutal_asks_each_session_once_per_pick() {
    use std::sync::Arc;

    use super::PoolPick;

    let dial: MuxDialFn = Arc::new(|_| Box::pin(async { Err(io::Error::other("unused")) }));
    let options = SingMuxOptions {
        brutal: Some(super::Brutal {
            send_bps: 1,
            receive_bps: 1,
        }),
        ..SingMuxOptions::default()
    };
    let client = SingMuxClient::new(
        options,
        dial,
        concord_common::Tasks::current(Default::default(), Default::default()),
    );
    let session: Arc<dyn super::MuxSession> =
        Arc::new(AdmitsLater(std::sync::atomic::AtomicBool::new(false)));
    lock(&client.pool).sessions.push(session);
    assert!(matches!(client.try_pick_reusable(), PoolPick::NeedDial(_)));
}
