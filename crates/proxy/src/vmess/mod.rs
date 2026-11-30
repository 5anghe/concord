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

use self::crypto::{CHUNK, CMD_MUX, CMD_TCP, CMD_UDP, Security};
use self::stream::{BoxedVmess, VmessCfg, VmessStream};
use crate::addr_codec::{MAX_ADDR_LEN, PACKET_ADDR};
use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::StreamSession;
use crate::lazy::Kick;
use crate::link::{Flavor, LinkSpec, build_link};
use crate::node::{Link, info_for};
use crate::util::{invalid_data, lock};
use crate::v2ray::{PACKET_ADDR_MAGIC, UdpMode, XudpFrames};

fn udp_mode(packet_addr: bool, xudp: bool, encoding: &str) -> UdpMode {
    let (mut packet_addr, mut xudp) = (packet_addr, xudp);
    match encoding {
        "packetaddr" | "packet" => packet_addr = true,
        "xudp" => xudp = true,
        _ => {}
    }
    match (xudp, packet_addr) {
        (true, _) => UdpMode::Xudp,
        (_, true) => UdpMode::PacketAddr,
        _ => UdpMode::Plain,
    }
}

struct Vmess {
    info: OutboundInfo,
    link: Link,
    cfg: Arc<VmessCfg>,
    mode: UdpMode,
}

impl Vmess {
    fn stream(&self, io: BoxStream, command: u8, dst: Address) -> io::Result<BoxedVmess> {
        let request = self.cfg.request_with_rng(command, &mut rand::rng());
        VmessStream::new(io, self.cfg.clone(), request, dst)
    }
}

#[async_trait]
impl Outbound for Vmess {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let io = self.link.open(cx).await?;
        Ok(Box::new(Kick::new(self.stream(
            io,
            CMD_TCP,
            dst.clone(),
        )?)))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let io = self.link.open(cx).await?;
        match self.mode {
            UdpMode::Xudp => {
                let stream = self.stream(io, CMD_MUX, hint.clone())?;
                Ok(Arc::new(StreamSession::new(
                    Box::new(stream),
                    XudpFrames::new(cx.source()),
                    XudpFrames::new(None),
                    hint.clone(),
                    self.link.tasks(),
                )))
            }
            UdpMode::PacketAddr => {
                let magic = Address::new(PACKET_ADDR_MAGIC, 443);
                Ok(Arc::new(VmessPackets::new(
                    self.stream(io, CMD_UDP, magic)?,
                    hint.clone(),
                    true,
                )))
            }
            UdpMode::Plain => Ok(Arc::new(VmessPackets::new(
                self.stream(io, CMD_UDP, hint.clone())?,
                hint.clone(),
                false,
            ))),
        }
    }

    fn multi_destination_udp(&self) -> bool {
        self.mode != UdpMode::Plain
    }
}

/// Datagrams that are one VMess chunk each.
pub(crate) struct VmessPackets {
    stream: Mutex<BoxedVmess>,
    remote: Address,
    packet_addr: bool,
    inflight: AtomicUsize,
    closed: AtomicBool,
}

impl VmessPackets {
    pub(crate) fn new(stream: BoxedVmess, remote: Address, packet_addr: bool) -> Self {
        VmessPackets {
            stream: Mutex::new(stream),
            remote,
            packet_addr,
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
            if self.packet_addr {
                let len = PACKET_ADDR.len(dst);
                PACKET_ADDR.write_into(dst, pkt.prepend(len))?;
            } else if dst != &self.remote {
                return Poll::Ready(Err(io::Error::other(
                    "udp packet dropped due to mismatched remote address",
                )));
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
        if !self.packet_addr {
            out.extend_from_slice(data);
            return Poll::Ready(Ok(self.remote.clone()));
        }
        let Some((addr, used)) = PACKET_ADDR.parse(data)? else {
            return Poll::Ready(Err(invalid_data("short packet-addr packet")));
        };
        out.extend_from_slice(data.get(used..).unwrap_or_default());
        Poll::Ready(Ok(addr))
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
        opts.global_padding,
        opts.authenticated_length,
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
        mode: udp_mode(opts.packet_addr, opts.xudp, &opts.packet_encoding),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xudp_wins_over_packet_addr() {
        assert!(udp_mode(true, true, "") == UdpMode::Xudp);
        assert!(udp_mode(true, false, "") == UdpMode::PacketAddr);
        assert!(udp_mode(false, false, "packetaddr") == UdpMode::PacketAddr);
        assert!(udp_mode(true, false, "xudp") == UdpMode::Xudp);
        assert!(udp_mode(false, false, "") == UdpMode::Plain);
    }
}
