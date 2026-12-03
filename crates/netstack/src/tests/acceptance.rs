use futures_util::FutureExt;

use super::zero_window::{from_peer, segment};
use super::*;
use crate::wire::FLAG_ACK;

const MSS: usize = 1460;

/// An established connection this side opened; returns its first unsent sequence and the peer's.
fn established(stack: &mut TcpStack, out: &mut Wire) -> (NetStream, u32, u32) {
    let (local, remote) = addrs();
    let stream = stack.connect(local, remote, Congestion::Cubic).unwrap();
    stack.poll(out);
    let start = segment(&out.packets.pop().unwrap()).seq.wrapping_add(1);
    let peer = 1000;
    let header = TcpHeader {
        src: remote,
        dst: local,
        seq: peer - 1,
        ack: start,
        flags: FLAG_SYN | FLAG_ACK,
        window: 65_535,
    };
    let options = TcpOptions {
        mss: Some(MSS as u16),
        ..TcpOptions::default()
    };
    let mut packet = vec![0; 128];
    let len = emit_tcp(&mut packet, &header, &options, 0, L4Checksum::Full, |_| {
        Some(())
    })
    .unwrap();
    let Ok(Parsed::Packet(view)) = parse_packet(&packet[..len]) else {
        panic!("invalid SYN-ACK");
    };
    stack.input(view.src, view.dst, view.l4, out, |_, _| Admit::Reject);
    stack.poll(out);
    out.packets.clear();
    (stream, start, peer)
}

/// Sends `len` bytes from the peer at `seq` in segments of at most one MSS, the last with `flags`.
fn send_from_peer(
    stack: &mut TcpStack,
    out: &mut Wire,
    start: u32,
    seq: u32,
    len: usize,
    flags: u8,
) {
    let (local, remote) = addrs();
    let data = pattern(len, 4);
    let mut at = 0;
    while at < len {
        let end = (at + MSS).min(len);
        let last = end == len;
        from_peer(
            stack,
            out,
            TcpHeader {
                src: remote,
                dst: local,
                seq: seq.wrapping_add(at as u32),
                ack: start,
                flags: FLAG_ACK | if last { flags } else { 0 },
                window: 65_535,
            },
            &data[at..end],
        );
        at = end;
    }
}

/// The ACK number and window of the last segment sent, if any was.
fn last_ack(stack: &mut TcpStack, out: &mut Wire) -> Option<(u32, u16)> {
    stack.poll(out);
    let packet = out.packets.pop()?;
    out.packets.clear();
    let ack = segment(&packet);
    Some((ack.ack, ack.window))
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_closed_receive_window_takes_no_more_payload() {
    let mut stack = TcpStack::new(StackConfig::default());
    let mut out = Wire::default();
    let (_unread, start, peer) = established(&mut stack, &mut out);
    let (local, remote) = addrs();
    let mut next = peer;
    let mut window = u16::MAX;
    // A peer that ignores the window sends at RCV.NXT, which every ACK repeats.
    for _ in 0..200 {
        from_peer(
            &mut stack,
            &mut out,
            TcpHeader {
                src: remote,
                dst: local,
                seq: next,
                ack: start,
                flags: FLAG_ACK,
                window: 65_535,
            },
            &pattern(MSS, 1),
        );
        if let Some(ack) = last_ack(&mut stack, &mut out) {
            (next, window) = ack;
        }
    }
    let taken = next.wrapping_sub(peer) as usize;
    assert!(
        taken <= StackConfig::default().tcp.recv_buffer,
        "took {taken} bytes past a closed window"
    );
    assert_eq!(window, 0, "the unread buffer closed the window");

    from_peer(
        &mut stack,
        &mut out,
        TcpHeader {
            src: remote,
            dst: local,
            seq: next,
            ack: start,
            flags: FLAG_ACK,
            window: 65_535,
        },
        &[1],
    );
    assert_eq!(
        last_ack(&mut stack, &mut out),
        Some((next, 0)),
        "a zero-window probe is answered, not taken"
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn consuming_a_full_window_publishes_room_without_transmit_space() {
    let mut config = StackConfig::default();
    config.tcp.recv_buffer = 4 * MSS;
    let mut stack = TcpStack::new(config);
    let mut out = Wire::default();
    let (mut stream, start, peer) = established(&mut stack, &mut out);
    let next = peer + 4 * MSS as u32;
    send_from_peer(&mut stack, &mut out, start, peer, 4 * MSS, 0);
    assert_eq!(last_ack(&mut stack, &mut out), Some((next, 0)));

    let mut consumed = vec![0; MSS];
    stream.read_exact(&mut consumed).await.unwrap();
    out.limit = Some(0);
    stack.poll(&mut out);
    assert!(out.packets.is_empty());
    send_from_peer(&mut stack, &mut out, start, next, MSS, 0);

    out.limit = None;
    assert_eq!(last_ack(&mut stack, &mut out), Some((next + MSS as u32, 0)));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn data_output_uses_the_published_window_when_a_read_is_below_the_update_threshold() {
    let mut config = StackConfig::default();
    config.tcp.recv_buffer = 4 * MSS;
    let mut stack = TcpStack::new(config);
    let mut out = Wire::default();
    let (mut stream, start, peer) = established(&mut stack, &mut out);
    send_from_peer(&mut stack, &mut out, start, peer, MSS, 0);
    assert_eq!(
        last_ack(&mut stack, &mut out),
        Some((peer + MSS as u32, (3 * MSS) as u16))
    );

    stream.read_exact(&mut vec![0; MSS]).await.unwrap();
    stream.write_all(b"reply").await.unwrap();
    stack.poll(&mut out);
    let packet = out.packets.pop().unwrap();
    let reply = segment(&packet);
    assert_eq!(reply.payload, b"reply");
    assert_eq!(reply.window, (3 * MSS) as u16);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn consuming_a_full_window_after_fin_still_schedules_a_window_update() {
    let mut config = StackConfig::default();
    config.tcp.recv_buffer = 4 * MSS;
    let mut stack = TcpStack::new(config);
    let mut out = Wire::default();
    let (mut stream, start, peer) = established(&mut stack, &mut out);
    let ack = peer + (4 * MSS) as u32 + 1;
    send_from_peer(&mut stack, &mut out, start, peer, 4 * MSS, FLAG_FIN);
    assert_eq!(last_ack(&mut stack, &mut out), Some((ack, 0)));
    stream.read_exact(&mut vec![0; MSS]).await.unwrap();
    assert_eq!(last_ack(&mut stack, &mut out), Some((ack, MSS as u16 - 1)));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn passive_scaled_window_publishes_its_capacity_before_the_first_data() {
    let mut stack = TcpStack::new(StackConfig::default());
    let mut out = Wire::default();
    let (local, remote) = addrs();
    let peer = 1000;
    let syn = TcpHeader {
        src: remote,
        dst: local,
        seq: peer - 1,
        ack: 0,
        flags: FLAG_SYN,
        window: 65_535,
    };
    let options = TcpOptions {
        window_scale: Some(0),
        mss: Some(MSS as u16),
        ..TcpOptions::default()
    };
    let mut packet = [0; 128];
    let len = emit_tcp(&mut packet, &syn, &options, 0, L4Checksum::Full, |_| {
        Some(())
    })
    .unwrap();
    let Ok(Parsed::Packet(view)) = parse_packet(&packet[..len]) else {
        panic!("invalid SYN");
    };
    stack.input(view.src, view.dst, view.l4, &mut out, |_, _| {
        Admit::Accept(0)
    });
    stack.poll(&mut out);
    let handshake = out.packets.pop().unwrap();
    let syn_ack = segment(&handshake);
    assert_eq!(syn_ack.window, 65_535);

    send_from_peer(
        &mut stack,
        &mut out,
        syn_ack.seq.wrapping_add(1),
        peer,
        65_536,
        0,
    );
    assert_eq!(last_ack(&mut stack, &mut out), Some((peer + 65_536, 0)));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_ack_for_unsent_data_in_fin_wait_1_drops_the_whole_segment() {
    let mut stack = TcpStack::new(StackConfig::default());
    let mut out = Wire::default();
    let (mut stream, start, peer) = established(&mut stack, &mut out);
    let (local, remote) = addrs();
    stream.shutdown().await.unwrap();
    stack.poll(&mut out);
    let fin = out.packets.pop().unwrap();
    assert!(segment(&fin).has(FLAG_FIN));
    out.packets.clear();
    let snd_nxt = start.wrapping_add(1);

    from_peer(
        &mut stack,
        &mut out,
        TcpHeader {
            src: remote,
            dst: local,
            seq: peer,
            ack: snd_nxt.wrapping_add(100),
            flags: FLAG_ACK | FLAG_FIN,
            window: 65_535,
        },
        &pattern(10, 2),
    );
    assert_eq!(
        last_ack(&mut stack, &mut out).map(|(ack, _)| ack),
        Some(peer),
        "RCV.NXT moves past neither the payload nor the FIN"
    );
    let mut buf = [0; 16];
    assert!(
        stream.read(&mut buf).now_or_never().is_none(),
        "no data or EOF reaches the application"
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_ack_for_unsent_data_in_established_drops_the_payload_too() {
    let mut stack = TcpStack::new(StackConfig::default());
    let mut out = Wire::default();
    let (mut stream, start, peer) = established(&mut stack, &mut out);
    let (local, remote) = addrs();
    from_peer(
        &mut stack,
        &mut out,
        TcpHeader {
            src: remote,
            dst: local,
            seq: peer,
            ack: start.wrapping_add(100),
            flags: FLAG_ACK,
            window: 65_535,
        },
        &pattern(10, 3),
    );
    assert_eq!(
        last_ack(&mut stack, &mut out).map(|(ack, _)| ack),
        Some(peer)
    );
    let mut buf = [0; 16];
    assert!(stream.read(&mut buf).now_or_never().is_none());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_fin_past_the_window_is_not_kept_for_later() {
    let mut stack = TcpStack::new(StackConfig::default());
    let mut out = Wire::default();
    let (mut stream, start, peer) = established(&mut stack, &mut out);
    send_from_peer(&mut stack, &mut out, start, peer, 65_435, 0);
    // 100 bytes of window left; 110 bytes and a FIN arrive.
    send_from_peer(
        &mut stack,
        &mut out,
        start,
        peer.wrapping_add(65_435),
        110,
        FLAG_FIN,
    );
    let (edge, _) = last_ack(&mut stack, &mut out).unwrap();
    assert_eq!(edge, peer.wrapping_add(65_535));

    let mut read = vec![0; 65_535];
    stream.read_exact(&mut read).await.unwrap();
    stack.poll(&mut out);
    out.packets.clear();
    send_from_peer(&mut stack, &mut out, start, edge, 10, 0);
    let mut rest = [0; 10];
    stream.read_exact(&mut rest).await.unwrap();
    let mut more = [0; 1];
    assert!(
        stream.read(&mut more).now_or_never().is_none(),
        "the FIN was outside the window and has not been sent again"
    );
}

/// Fills the window exactly with the last 100 bytes carrying a FIN, so the FIN sits on the right
/// edge. sing-tun keeps it with its payload whether that payload is in order or behind a hole
/// (`stack_go_tcp_input.go:619-624`, `:645`).
async fn a_fin_on_the_right_edge(out_of_order: bool) {
    let mut stack = TcpStack::new(StackConfig::default());
    let mut out = Wire::default();
    let (mut stream, start, peer) = established(&mut stack, &mut out);
    let edge = peer.wrapping_add(65_535);
    let (before, hole) = if out_of_order {
        (65_335, 100)
    } else {
        (65_435, 0)
    };
    send_from_peer(&mut stack, &mut out, start, peer, before, 0);
    send_from_peer(
        &mut stack,
        &mut out,
        start,
        peer.wrapping_add(65_435),
        100,
        FLAG_FIN,
    );
    if hole > 0 {
        assert_eq!(
            last_ack(&mut stack, &mut out).map(|(ack, _)| ack),
            Some(peer.wrapping_add(before as u32))
        );
        send_from_peer(
            &mut stack,
            &mut out,
            start,
            peer.wrapping_add(before as u32),
            hole,
            0,
        );
    }
    assert_eq!(
        last_ack(&mut stack, &mut out).map(|(ack, _)| ack),
        Some(edge.wrapping_add(1))
    );
    let mut read = vec![0; 65_535];
    stream.read_exact(&mut read).await.unwrap();
    let mut more = [0; 1];
    assert_eq!(stream.read(&mut more).await.unwrap(), 0);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_fin_on_the_right_edge_in_order_is_taken() {
    a_fin_on_the_right_edge(false).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_fin_on_the_right_edge_behind_a_hole_is_kept_with_its_payload() {
    a_fin_on_the_right_edge(true).await;
}

/// A FIN with no payload is kept out of order only strictly inside the window
/// (`stack_go_tcp_input.go:609`).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_bare_fin_on_the_right_edge_behind_a_hole_is_not_kept() {
    let mut stack = TcpStack::new(StackConfig::default());
    let mut out = Wire::default();
    let (mut stream, start, peer) = established(&mut stack, &mut out);
    let edge = peer.wrapping_add(65_535);
    send_from_peer(&mut stack, &mut out, start, peer, 65_335, 0);
    let (local, remote) = addrs();
    from_peer(
        &mut stack,
        &mut out,
        TcpHeader {
            src: remote,
            dst: local,
            seq: edge,
            ack: start,
            flags: FLAG_ACK | FLAG_FIN,
            window: 65_535,
        },
        &[],
    );
    send_from_peer(
        &mut stack,
        &mut out,
        start,
        peer.wrapping_add(65_335),
        200,
        0,
    );
    assert_eq!(
        last_ack(&mut stack, &mut out).map(|(ack, _)| ack),
        Some(edge)
    );
    let mut read = vec![0; 65_535];
    stream.read_exact(&mut read).await.unwrap();
    let mut more = [0; 1];
    assert!(stream.read(&mut more).now_or_never().is_none());
}

/// An in-order FIN is taken as soon as the payload before it is, before segments held out of
/// order are joined (`stack_go_tcp_input.go:619-625`), even when one of those runs past it.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_in_order_fin_is_taken_before_held_segments_join() {
    let mut stack = TcpStack::new(StackConfig::default());
    let mut out = Wire::default();
    let (mut stream, start, peer) = established(&mut stack, &mut out);
    send_from_peer(&mut stack, &mut out, start, peer.wrapping_add(50), 100, 0);
    send_from_peer(&mut stack, &mut out, start, peer, 100, FLAG_FIN);
    assert_eq!(
        last_ack(&mut stack, &mut out).map(|(ack, _)| ack),
        Some(peer.wrapping_add(101))
    );
    let mut read = [0; 100];
    stream.read_exact(&mut read).await.unwrap();
    let mut more = [0; 1];
    assert_eq!(stream.read(&mut more).await.unwrap(), 0);
}
