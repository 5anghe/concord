mod cfb;
pub(crate) mod crypto;
pub(crate) mod header;
mod one_shot;
pub(crate) mod stream;

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketBuf, PacketSession,
};
use concord_config::proxy::{ProxyDef, VmessOpts};

use self::crypto::{CHUNK, Security};
use self::header::{RequestOptions, RequestTarget, VmessCfg};
use self::stream::{BoxedVmess, VmessStream};
use crate::addr_codec::{MAX_ADDR_LEN, PACKET_ADDR};
use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::StreamSession;
use crate::lazy::Kick;
use crate::link::{Flavor, LinkSpec, build_link};
use crate::node::{Link, info_for};
use crate::util::{invalid_data, lock};
use crate::v2ray::{
    PACKET_ADDR_MAGIC, PacketEncoding, XudpReceiver, XudpSender, parse_packet_encoding,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VmessUdpMode {
    Plain,
    PacketAddr,
    Xudp,
}

fn udp_mode(opts: &VmessOpts) -> VmessUdpMode {
    let parsed = parse_packet_encoding(&opts.packet_encoding);
    if opts.xudp || parsed == Some(PacketEncoding::Xudp) {
        VmessUdpMode::Xudp
    } else if opts.packet_addr || parsed == Some(PacketEncoding::PacketAddr) {
        VmessUdpMode::PacketAddr
    } else {
        VmessUdpMode::Plain
    }
}

struct Vmess {
    info: OutboundInfo,
    link: Link,
    cfg: Arc<VmessCfg>,
    mode: VmessUdpMode,
}

impl Vmess {
    fn stream(&self, io: BoxStream, target: RequestTarget) -> io::Result<BoxedVmess> {
        VmessStream::new(io, self.cfg.clone(), target)
    }
}

#[async_trait]
impl Outbound for Vmess {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let io = self.link.open(cx).await?;
        Ok(Box::new(Kick::new(
            self.stream(io, RequestTarget::Tcp(dst.clone()))?,
        )))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let io = self.link.open(cx).await?;
        match self.mode {
            VmessUdpMode::Xudp => {
                let stream = self.stream(io, RequestTarget::Mux)?;
                Ok(Arc::new(StreamSession::new(
                    Box::new(stream),
                    XudpSender::new(cx.source()),
                    XudpReceiver::new(),
                    hint.clone(),
                    self.link.tasks(),
                )))
            }
            VmessUdpMode::PacketAddr => {
                let magic = Address::new(PACKET_ADDR_MAGIC, 443);
                Ok(Arc::new(VmessPackets::new(
                    self.stream(io, RequestTarget::Udp(magic))?,
                    VmessPacketMode::PacketAddr,
                )))
            }
            VmessUdpMode::Plain => Ok(Arc::new(VmessPackets::new(
                self.stream(io, RequestTarget::Udp(hint.clone()))?,
                VmessPacketMode::Fixed(hint.clone()),
            ))),
        }
    }

    fn multi_destination_udp(&self) -> bool {
        self.mode != VmessUdpMode::Plain
    }
}

/// Addressing mode for one-chunk-per-datagram VMess UDP sessions.
pub(crate) enum VmessPacketMode {
    Fixed(Address),
    PacketAddr,
}

/// Datagrams that are one VMess chunk each.
pub(crate) struct VmessPackets {
    stream: Mutex<BoxedVmess>,
    mode: VmessPacketMode,
    inflight: AtomicUsize,
    closed: AtomicBool,
}

impl VmessPackets {
    pub(crate) fn new(stream: BoxedVmess, mode: VmessPacketMode) -> Self {
        VmessPackets {
            stream: Mutex::new(stream),
            mode,
            inflight: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        }
    }
}

impl PacketSession for VmessPackets {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let queued = self.inflight.load(Ordering::Relaxed);
        if queued == 0 || queued != pkt.len() {
            match &self.mode {
                VmessPacketMode::PacketAddr => {
                    let len = PACKET_ADDR.len(dst);
                    PACKET_ADDR.write_into(dst, pkt.prepend(len))?;
                }
                VmessPacketMode::Fixed(remote) if dst != remote => {
                    return Poll::Ready(Err(io::Error::other(
                        "udp packet dropped due to mismatched remote address",
                    )));
                }
                VmessPacketMode::Fixed(_) => {}
            }
        }
        if pkt.len() > CHUNK {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram larger than a vmess chunk",
            )));
        }
        let result = lock(&self.stream).poll_send(cx, pkt.as_slice());
        match result {
            Poll::Pending => {
                self.inflight.store(pkt.len(), Ordering::Relaxed);
                Poll::Pending
            }
            Poll::Ready(outcome) => {
                self.inflight.store(0, Ordering::Relaxed);
                match outcome {
                    Ok(n) if n == pkt.len() => Poll::Ready(Ok(())),
                    Ok(_) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Err(err) => Poll::Ready(Err(err)),
                }
            }
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>, out: &mut PacketBuf) -> Poll<io::Result<Address>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let mut stream = lock(&self.stream);
        let range = match stream.poll_recv_chunk(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(None)) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
            Poll::Ready(Ok(Some(range))) => range,
        };
        let data = stream.chunk(range);
        match &self.mode {
            VmessPacketMode::Fixed(remote) => {
                out.extend_from_slice(data);
                Poll::Ready(Ok(remote.clone()))
            }
            VmessPacketMode::PacketAddr => {
                let Some((addr, used)) = PACKET_ADDR.parse(data)? else {
                    return Poll::Ready(Err(invalid_data("short packet-addr packet")));
                };
                out.extend_from_slice(data.get(used..).unwrap_or_default());
                Poll::Ready(Ok(addr))
            }
        }
    }

    fn headroom(&self) -> usize {
        MAX_ADDR_LEN
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &VmessOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let security = Security::parse(&opts.cipher.to_lowercase()).ok_or_else(|| {
        BuildError::invalid(format!("vmess: unsupported security type {}", opts.cipher))
    })?;
    let link = build_link(
        LinkSpec {
            def,
            server: &opts.server,
            port: opts.port,
            tls: &opts.tls,
            transport: &opts.transport,
            flavor: Flavor::Vmess,
        },
        ctx,
    )?;
    let cfg = VmessCfg::new(
        &opts.uuid,
        opts.alter_id,
        security,
        RequestOptions {
            global_padding: opts.global_padding,
            authenticated_length: opts.authenticated_length,
        },
        ctx.clock.clone(),
    );
    Ok(Arc::new(Vmess {
        info: info_for(
            def,
            OutboundKind::Vmess,
            &opts.server,
            opts.port,
            def.common.udp,
        ),
        link,
        cfg: Arc::new(cfg),
        mode: udp_mode(opts),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xudp_wins_over_packet_addr() {
        let mode_for = |packet_addr, xudp, packet_encoding: &str| {
            udp_mode(&VmessOpts {
                packet_addr,
                xudp,
                packet_encoding: packet_encoding.into(),
                ..VmessOpts::default()
            })
        };
        for encoding in ["", "unknown"] {
            assert_eq!(mode_for(false, false, encoding), VmessUdpMode::Plain);
            assert_eq!(mode_for(true, false, encoding), VmessUdpMode::PacketAddr);
            assert_eq!(mode_for(false, true, encoding), VmessUdpMode::Xudp);
            assert_eq!(mode_for(true, true, encoding), VmessUdpMode::Xudp);
        }
        for encoding in ["packetaddr", "packet"] {
            assert_eq!(mode_for(false, false, encoding), VmessUdpMode::PacketAddr);
            assert_eq!(mode_for(true, false, encoding), VmessUdpMode::PacketAddr);
            assert_eq!(mode_for(false, true, encoding), VmessUdpMode::Xudp);
            assert_eq!(mode_for(true, true, encoding), VmessUdpMode::Xudp);
        }
        for packet_addr in [false, true] {
            for xudp in [false, true] {
                assert_eq!(mode_for(packet_addr, xudp, "xudp"), VmessUdpMode::Xudp);
            }
        }
    }
}
