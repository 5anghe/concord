use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};

use concord_common::Tasks;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::packet::{SessionTable, data_datagram, send_datagram, session_datagram};
use super::session_io::ServerOut;
use crate::mieru::MTU;
use crate::mieru::cipher::PacketCipher;
use crate::mieru::meta;
use crate::mieru::packet::{Inbound, PACKET_OVERHEAD};
use crate::mieru::padding;
use crate::mieru::pattern::Pattern;
use crate::mieru::session::{OutAction, Session, SessionKinds, SessionRole};
use crate::mieru::underlay::Event;
use crate::util::lock;

pub(super) struct UdpSessionInit {
    pub(super) socket: Weak<UdpSocket>,
    pub(super) bound_v6: bool,
    pub(super) peer: SocketAddr,
    pub(super) id: u32,
    pub(super) cipher: Arc<PacketCipher>,
    pub(super) user: Arc<str>,
    pub(super) pattern: Arc<Pattern>,
    pub(super) table: Arc<Mutex<SessionTable>>,
    pub(super) die: CancellationToken,
    pub(super) events: mpsc::Sender<Event>,
    pub(super) out: mpsc::Receiver<ServerOut>,
    pub(super) inbound: mpsc::Receiver<Inbound>,
    pub(super) tasks: Tasks,
}

pub(super) struct ServerUdpRole {
    socket: Weak<UdpSocket>,
    bound_v6: bool,
    peer: SocketAddr,
    cipher: Arc<PacketCipher>,
    user: Arc<str>,
    pattern: Arc<Pattern>,
    table: Arc<Mutex<SessionTable>>,
    die: CancellationToken,
    client_low_entropy: bool,
    tasks: Tasks,
}

pub(super) fn spawn(init: UdpSessionInit) -> Session<ServerUdpRole> {
    let role = ServerUdpRole {
        socket: init.socket,
        bound_v6: init.bound_v6,
        peer: init.peer,
        cipher: init.cipher,
        user: init.user,
        pattern: init.pattern,
        table: init.table,
        die: init.die,
        client_low_entropy: false,
        tasks: init.tasks,
    };
    Session::new(role, init.id, init.events, init.out, init.inbound)
}

impl SessionRole for ServerUdpRole {
    type Out = ServerOut;

    const DEFER_DATA: bool = false;
    const REPLY_OPEN_ON_IN: bool = true;

    fn kinds(&self) -> SessionKinds {
        SessionKinds {
            open_out: meta::OPEN_RESPONSE,
            open_in: meta::OPEN_REQUEST,
            data_out: meta::DATA_S2C,
            ack_out: meta::ACK_S2C,
            ack_in: meta::ACK_C2S,
        }
    }

    fn die(&self) -> &CancellationToken {
        &self.die
    }

    fn fragment_size(&self) -> usize {
        let room = MTU.saturating_sub(PACKET_OVERHEAD);
        match self.pattern.low_entropy.filter(|_| self.client_low_entropy) {
            Some(low) => padding::params(low.mode)
                .map_or(room, |params| room / padding::CHUNK * params.source_bytes),
            None => room,
        }
    }

    fn classify_out(&self, out: ServerOut) -> Option<OutAction> {
        match out {
            ServerOut::Data { data, .. } => Some(OutAction::Data(data)),
            ServerOut::Close { .. } => Some(OutAction::Close),
            ServerOut::OpenResp { .. } | ServerOut::CloseAck { .. } => None,
        }
    }

    fn session_datagram(
        &self,
        kind: u8,
        id: u32,
        seq: u32,
        _payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        session_datagram(&self.cipher, &self.user, &self.pattern, kind, id, seq)
    }

    fn data_datagram(
        &self,
        kind: u8,
        id: u32,
        seq: u32,
        ack: (u32, u16),
        fragment: u8,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        data_datagram(
            &self.cipher,
            &self.pattern,
            kind,
            id,
            seq,
            ack,
            fragment,
            payload,
            self.client_low_entropy,
        )
    }

    async fn transmit(&self, datagram: &[u8]) -> io::Result<()> {
        let Some(socket) = self.socket.upgrade() else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        send_datagram(&socket, self.bound_v6, datagram, self.peer).await
    }

    fn reply_detached(&self, datagram: Vec<u8>) {
        let Some(socket) = self.socket.upgrade() else {
            return;
        };
        let bound_v6 = self.bound_v6;
        let peer = self.peer;
        self.tasks.spawn_detached(async move {
            let _ = send_datagram(&socket, bound_v6, &datagram, peer).await;
        });
    }

    fn on_data_in(&mut self, kind: u8) {
        if kind == meta::DATA_C2S_LOW {
            self.client_low_entropy = true;
        }
    }

    fn on_remove(&self, id: u32) {
        lock(&self.table).remove(self.peer, id);
    }
}
