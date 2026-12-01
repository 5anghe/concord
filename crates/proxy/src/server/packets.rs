use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use concord_common::serve::InboundCx;
use concord_common::{
    Address, BoxStream, InboundInfo, PacketBuf, PacketSession, UdpFlow, UdpPayload, UdpReply,
};
use concord_quic::Inbox;
use tokio::time::Sleep;

use crate::dgram::{Decoded, Decoder, Encoder, StreamSession};
use crate::quic::InboxSlot;
use crate::util::lock;

/// How long a QUIC UDP session lasts without a datagram either way: sing-quic's `udpTimeout`
/// (`hysteria2/service_packet.go:52`, `tuic/service_packet.go:70`) as mihomo sets it
/// (`listener/sing/sing.go:32`).
pub(super) const UDP_IDLE: Duration = Duration::from_secs(300);

/// Sends replies for one server-side QUIC UDP session (Hysteria2 or TUIC).
pub(super) trait UdpSender: Send + Sync {
    fn send(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()>;

    fn headroom(&self) -> usize {
        0
    }

    fn close(&self) {}
}

/// A server-side QUIC UDP session backed by [`Inbox`] that expires after [`UDP_IDLE`].
pub(super) struct IdleSession<S> {
    sender: S,
    inbox: InboxSlot,
    idle: Mutex<Pin<Box<Sleep>>>,
}

impl<S: UdpSender> IdleSession<S> {
    pub(super) fn new(sender: S, inbox: Inbox) -> Self {
        IdleSession {
            sender,
            inbox: InboxSlot::new(inbox),
            idle: Mutex::new(Box::pin(tokio::time::sleep(UDP_IDLE))),
        }
    }

    fn touch(&self) {
        lock(&self.idle)
            .as_mut()
            .reset(tokio::time::Instant::now() + UDP_IDLE);
    }
}

impl<S: UdpSender> PacketSession for IdleSession<S> {
    fn poll_send(
        &self,
        _cx: &mut Context<'_>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.inbox.is_closed() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.touch();
        Poll::Ready(self.sender.send(pkt, dst))
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        match self.inbox.poll_recv(cx, buf) {
            Poll::Ready(Ok(from)) => {
                self.touch();
                return Poll::Ready(Ok(from));
            }
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => {}
        }
        ready!(lock(&self.idle).as_mut().poll(cx));
        self.close();
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }

    fn headroom(&self) -> usize {
        self.sender.headroom()
    }

    fn close(&self) {
        if self.inbox.close() {
            self.sender.close();
        }
    }
}

/// The datagrams a client sends over one stream, each handed on as a UDP flow whose
/// replies go back over the same stream. Ends when the stream does.
pub(super) async fn serve<E: Encoder, D: Decoder>(
    stream: BoxStream,
    encoder: E,
    decoder: D,
    remote: Address,
    inbound: InboundInfo,
    src: SocketAddr,
    cx: Arc<InboundCx>,
) {
    let session = Arc::new(StreamSession::new(
        stream, encoder, decoder, remote, &cx.tasks,
    ));
    serve_session(session, inbound.over_tcp(), src, cx).await;
}

/// The same for a protocol whose stream is already a packet session.
pub(super) async fn serve_session(
    session: Arc<dyn PacketSession>,
    inbound: InboundInfo,
    src: SocketAddr,
    cx: Arc<InboundCx>,
) {
    let reply: Arc<dyn UdpReply> = Arc::new(SessionReply {
        session: session.clone(),
    });
    let conn = concord_common::next_conn();
    loop {
        let mut packet = PacketBuf::take();
        let dst = match poll_fn(|poll| session.poll_recv(poll, &mut packet)).await {
            Ok(dst) => dst,
            Err(_) => break,
        };
        let flow = UdpFlow {
            inbound: &inbound,
            src,
            conn,
            dst,
            dscp: 0,
        };
        cx.handler
            .handle_udp(flow, UdpPayload::Owned(packet), &reply);
    }
    session.close();
}

struct SessionReply {
    session: Arc<dyn PacketSession>,
}

impl UdpReply for SessionReply {
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        let mut packet = PacketBuf::with_headroom(self.session.headroom());
        packet.extend_from_slice(payload);
        self.session.poll_send(cx, &mut packet, from)
    }
}

/// `[2-byte length][payload]` to the destination the request named, as a VLESS UDP
/// request without packet addresses frames its datagrams.
pub(super) struct LengthFrames;

impl Encoder for LengthFrames {
    fn headroom(&self) -> usize {
        2
    }

    fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
        let len = u16::try_from(pkt.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "datagram too long"))?;
        pkt.prepend(2).copy_from_slice(&len.to_be_bytes());
        Ok(())
    }
}

impl Decoder for LengthFrames {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
        let Some(&[hi, lo]) = input.get(..2) else {
            return Ok(Decoded::NeedMore);
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        if input.len() < 2 + len {
            return Ok(Decoded::NeedMore);
        }
        Ok(Decoded::Packet {
            addr: None,
            payload: 2..2 + len,
            consumed: 2 + len,
        })
    }
}
