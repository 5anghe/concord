use std::net::SocketAddr;

use crate::attach::Gather;
use crate::seq::Seq;
use crate::tcp::{Egress, Tcb};
use crate::wire::{FLAG_ACK, FLAG_RST, TcpHeader, TcpOptions, TcpSegment, emit_tcp};

use super::{Admit, TcpInput, TcpStack};

/// A parsed segment and its local connection lookup. The stack borrow prevents slot reuse
/// before the caller delivers the segment or hands it to another queue.
pub struct TcpArrival<'s, 'a> {
    pub(super) stack: &'s mut TcpStack,
    pub(super) seg: TcpSegment<'a>,
    pub(super) local: SocketAddr,
    pub(super) remote: SocketAddr,
    pub(super) index: Option<u32>,
}

impl<'a> TcpArrival<'_, 'a> {
    /// A host routes only local table misses. This keeps a replacement SYN for a local
    /// TIME_WAIT connection on the stack that owns it.
    pub fn unbound(&self) -> Option<(SocketAddr, SocketAddr, bool)> {
        self.index
            .is_none()
            .then_some((self.local, self.remote, self.seg.is_syn()))
    }

    pub fn deliver(
        self,
        egress: &mut dyn Egress,
        admit: impl FnOnce(SocketAddr, SocketAddr) -> Admit,
        gather: &mut Gather<'a>,
    ) -> TcpInput {
        let Self {
            stack,
            seg,
            local,
            remote,
            mut index,
        } = self;
        if stack.flush_inline_with_gather(gather, egress) {
            index = stack.by_addr.get(&(local, remote)).copied();
        }
        let now = stack.batch_now.unwrap_or_else(|| stack.now());
        if let Some(index) = index {
            let id = stack.id_of(index);
            let Some(mut conn) = stack.take(id) else {
                return TcpInput::Handled;
            };
            if !gather.owned_by(&conn.shared) {
                stack.flush(gather);
                gather.bind(&conn.shared);
            }
            if !(seg.is_syn() && conn.tcb.accepts_new_syn(&seg)) {
                stack.segment(&mut conn, &seg, now, gather);
                stack.settle(id, conn, egress);
                return TcpInput::Handled;
            }
            stack.flush(gather);
            stack.remove(id, conn);
        }
        if seg.has(FLAG_RST) {
            return TcpInput::Handled;
        }
        if !seg.is_syn() {
            send_reset(egress, local, remote, &seg);
            return TcpInput::Reset;
        }
        if stack.live >= stack.config.max_connections && !stack.evict_flow() {
            return TcpInput::Refused;
        }
        match admit(remote, local) {
            Admit::Accept(tag) => {
                let iss = stack.iss(local, remote, now);
                let tcb = Tcb::passive(local, remote, &seg, stack.config.tcp, iss, now);
                if stack.insert(tcb, tag, true).is_some() {
                    TcpInput::Opened
                } else {
                    TcpInput::Refused
                }
            }
            Admit::Reject => {
                send_reset(egress, local, remote, &seg);
                TcpInput::Reset
            }
            Admit::Drop => TcpInput::Handled,
        }
    }
}

fn send_reset(
    egress: &mut dyn Egress,
    local: SocketAddr,
    remote: SocketAddr,
    seg: &TcpSegment<'_>,
) {
    if seg.has(FLAG_ACK) {
        send_rst_raw(egress, local, remote, Seq(seg.ack), None);
    } else {
        let ack = Seq(seg.seq) + seg.seq_len();
        send_rst_raw(egress, local, remote, Seq(0), Some(ack));
    }
}

pub(super) fn send_rst_raw(
    egress: &mut dyn Egress,
    local: SocketAddr,
    remote: SocketAddr,
    seq: Seq,
    ack: Option<Seq>,
) {
    let header = TcpHeader {
        src: local,
        dst: remote,
        seq: seq.0,
        ack: ack.map_or(0, |a| a.0),
        flags: FLAG_RST | if ack.is_some() { FLAG_ACK } else { 0 },
        window: 0,
    };
    let checksum = egress.checksum();
    egress.send(&mut |buf| {
        emit_tcp(buf, &header, &TcpOptions::default(), 0, checksum, |_| {
            Some(())
        })
    });
}
