mod h2mux;
mod inbox;
mod padding;
mod server;
mod single;
mod smux;
pub use server::{OnMuxStream, serve_session};
pub(crate) use single::smux_stream;
pub use wire::{MuxStreamKind, MuxStreamRequest, SING_MUX_HOST, SING_MUX_PORT};
pub use yamux::MAX_INCOMING_STREAMS;
#[cfg(test)]
mod tests;
mod wire;
mod yamux;

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{Address, BoxStream, Tasks};
use futures_util::future::BoxFuture;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use self::h2mux::H2MuxSession;
use self::padding::{encode_request, padding_conn, protocol_conn};
use self::smux::SmuxSession;
use self::wire::{ErrorMessage, client_stream, client_stream_with_guard, mux_destination};
use self::yamux::YamuxSession;
use crate::h2io::StreamGuard;
use crate::http1::invalid;

trait MuxSession: Send + Sync {
    fn open(&self) -> BoxFuture<'_, io::Result<BoxStream>>;
    fn open_reserved(&self, _guard: Option<StreamGuard>) -> BoxFuture<'_, io::Result<BoxStream>> {
        self.open()
    }
    fn reserve(&self) -> Option<StreamGuard> {
        None
    }
    fn streams(&self) -> usize;
    fn is_closed(&self) -> bool;
    fn close(&self);
    fn can_take_new_request(&self) -> bool {
        true
    }
}

/// Dials the node for one mux session; the address is always the fixed
/// `sp.mux.sing-box.arpa:444` that sing-box servers recognise.
pub type MuxDialFn =
    Arc<dyn Fn(Address) -> BoxFuture<'static, io::Result<BoxStream>> + Send + Sync>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MuxProtocol {
    #[default]
    H2Mux,
    Smux,
    Yamux,
}

impl MuxProtocol {
    /// An empty name is `h2mux`, as in sing-mux.
    pub fn parse(name: &str) -> io::Result<Self> {
        match name {
            "" | "h2mux" => Ok(MuxProtocol::H2Mux),
            "smux" => Ok(MuxProtocol::Smux),
            "yamux" => Ok(MuxProtocol::Yamux),
            other => Err(invalid(format!("unknown protocol: {other}"))),
        }
    }

    fn id(self) -> u8 {
        match self {
            MuxProtocol::Smux => 0,
            MuxProtocol::Yamux => 1,
            MuxProtocol::H2Mux => 2,
        }
    }

    fn from_id(id: u8) -> Option<Self> {
        [MuxProtocol::Smux, MuxProtocol::Yamux, MuxProtocol::H2Mux]
            .into_iter()
            .find(|protocol| protocol.id() == id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Brutal {
    pub send_bps: u64,
    pub receive_bps: u64,
}

#[derive(Clone, Debug)]
pub struct SingMuxOptions {
    pub protocol: MuxProtocol,
    pub max_connections: usize,
    pub min_streams: usize,
    pub max_streams: usize,
    pub padding: bool,
    pub tcp_timeout: Duration,
    pub brutal: Option<Brutal>,
}

const DEFAULT_MIN_STREAMS: usize = 8;
/// sing's `buf.BufferSize` (`common/buf/buffer_standard.go:6`), which sing-mux gives h2mux as
/// its largest frame to read.
const SING_BUFFER: u32 = 32 * 1024;
const DEFAULT_TCP_TIMEOUT: Duration = Duration::from_secs(5);

impl Default for SingMuxOptions {
    fn default() -> Self {
        SingMuxOptions {
            protocol: MuxProtocol::default(),
            max_connections: 0,
            min_streams: 0,
            max_streams: 0,
            padding: false,
            tcp_timeout: DEFAULT_TCP_TIMEOUT,
            brutal: None,
        }
    }
}

struct CloseSession(Arc<dyn MuxSession>);

impl Drop for CloseSession {
    fn drop(&mut self) {
        self.0.close();
    }
}

#[derive(Default)]
struct SessionPool {
    epoch: u64,
    sessions: Vec<Arc<dyn MuxSession>>,
}

enum PoolPick {
    Reuse(Arc<dyn MuxSession>, Option<StreamGuard>),
    NeedDial(u64),
}

/// The client's socket keeps the system congestion control after the Brutal
/// exchange: `tcp-brutal` is a Linux module sing-mux ignores when missing.
pub struct SingMuxClient {
    opts: SingMuxOptions,
    dial: MuxDialFn,
    dial_gate: tokio::sync::Mutex<()>,
    pool: Mutex<SessionPool>,
    tasks: Tasks,
    #[cfg(test)]
    pool_locks: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    dial_gate_locks: std::sync::atomic::AtomicUsize,
}

impl SingMuxClient {
    pub fn new(mut opts: SingMuxOptions, dial: MuxDialFn, tasks: Tasks) -> Arc<Self> {
        if opts.max_streams == 0 && opts.max_connections == 0 {
            opts.min_streams = DEFAULT_MIN_STREAMS;
        }
        if opts.tcp_timeout.is_zero() {
            opts.tcp_timeout = DEFAULT_TCP_TIMEOUT;
        }
        Arc::new(SingMuxClient {
            opts,
            dial,
            dial_gate: tokio::sync::Mutex::new(()),
            pool: Mutex::new(SessionPool::default()),
            tasks,
            #[cfg(test)]
            pool_locks: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            dial_gate_locks: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    pub async fn connect_tcp(&self, destination: &Address) -> io::Result<BoxStream> {
        self.connect_tcp_with(destination, &crate::DialScope::default())
            .await
    }

    pub async fn connect_tcp_with(
        &self,
        destination: &Address,
        scope: &crate::DialScope,
    ) -> io::Result<BoxStream> {
        let (stream, keep) = self.open_stream(scope).await?;
        Ok(Box::new(client_stream_with_guard(
            stream,
            MuxStreamKind::Tcp,
            destination,
            keep,
        )?))
    }

    /// A UDP flow to one fixed destination: each packet is a 2-byte length and its payload.
    pub async fn connect_udp(&self, destination: &Address) -> io::Result<BoxStream> {
        let (stream, keep) = self.open_stream(&crate::DialScope::default()).await?;
        Ok(Box::new(client_stream_with_guard(
            stream,
            MuxStreamKind::Udp,
            destination,
            keep,
        )?))
    }

    /// A UDP socket whose every packet is a SOCKS address, a 2-byte length and its payload.
    pub async fn listen_packet(&self, first: Option<&Address>) -> io::Result<BoxStream> {
        self.listen_packet_with(first, &crate::DialScope::default())
            .await
    }

    pub async fn listen_packet_with(
        &self,
        first: Option<&Address>,
        scope: &crate::DialScope,
    ) -> io::Result<BoxStream> {
        let (stream, keep) = self.open_stream(scope).await?;
        let destination = first.cloned().unwrap_or_else(mux_destination);
        Ok(Box::new(client_stream_with_guard(
            stream,
            MuxStreamKind::UdpAddr,
            &destination,
            keep,
        )?))
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn pooled_sessions(&self) -> usize {
        lock(&self.pool).sessions.len()
    }

    /// Synchronously advances the pool generation and closes every currently pooled session
    /// without waiting on any in-flight dial. Any dial that began under an earlier generation
    /// closes its session instead of installing it, leaving post-reset sessions untouched.
    pub fn reset(&self) {
        let evicted = {
            let mut pool = lock(&self.pool);
            pool.epoch = pool.epoch.wrapping_add(1);
            std::mem::take(&mut pool.sessions)
        };
        for session in evicted {
            session.close();
        }
    }

    async fn open_stream(
        &self,
        scope: &crate::DialScope,
    ) -> io::Result<(BoxStream, Option<Arc<dyn Send + Sync>>)> {
        if scope.is_barred() {
            let session = tokio::time::timeout(self.opts.tcp_timeout, self.new_session(scope))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
            let keep: Arc<dyn Send + Sync> = Arc::new(CloseSession(session.clone()));
            let stream = match tokio::time::timeout(self.opts.tcp_timeout, session.open()).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => return Err(err),
                Err(_) => return Err(io::ErrorKind::TimedOut.into()),
            };
            return Ok((stream, Some(keep)));
        }
        let mut last = io::Error::other("no attempt was made");
        for _ in 0..2 {
            let (session, guard) = match self.offer(scope).await {
                Ok(picked) => picked,
                Err(err) => {
                    if matches!(
                        concord_common::CoreError::of(&err),
                        Some(concord_common::CoreError::BarredNode(_))
                    ) {
                        return Err(err);
                    }
                    last = err;
                    continue;
                }
            };
            match tokio::time::timeout(self.opts.tcp_timeout, session.open_reserved(guard)).await {
                Ok(Ok(stream)) => return Ok((stream, None)),
                Ok(Err(err)) => last = err,
                Err(_) => last = io::ErrorKind::TimedOut.into(),
            }
        }
        Err(last)
    }

    fn pick_reusable_locked(
        &self,
        sessions: &[Arc<dyn MuxSession>],
    ) -> Option<Arc<dyn MuxSession>> {
        let session = sessions
            .iter()
            .filter(|session| session.can_take_new_request())
            .min_by_key(|session| session.streams())?
            .clone();
        let streams = session.streams();
        let reuse = streams == 0
            || if self.opts.max_connections > 0 {
                sessions.len() >= self.opts.max_connections || streams < self.opts.min_streams
            } else {
                self.opts.max_streams > 0 && streams < self.opts.max_streams
            };
        reuse.then_some(session)
    }

    fn try_pick_reusable(&self) -> PoolPick {
        #[cfg(test)]
        self.pool_locks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (pick, closed) = {
            let mut pool = lock(&self.pool);
            let mut closed = Vec::new();
            pool.sessions.retain(|session| {
                if session.is_closed() {
                    closed.push(session.clone());
                    false
                } else {
                    true
                }
            });
            let chosen = if self.opts.brutal.is_some() {
                pool.sessions
                    .iter()
                    .find(|session| session.can_take_new_request())
                    .cloned()
            } else {
                self.pick_reusable_locked(&pool.sessions)
            };
            let pick = match chosen {
                Some(session) => {
                    let guard = session.reserve();
                    PoolPick::Reuse(session, guard)
                }
                None => PoolPick::NeedDial(pool.epoch),
            };
            (pick, closed)
        };
        for session in closed {
            session.close();
        }
        pick
    }

    async fn offer(
        &self,
        scope: &crate::DialScope,
    ) -> io::Result<(Arc<dyn MuxSession>, Option<StreamGuard>)> {
        if let PoolPick::Reuse(session, guard) = self.try_pick_reusable() {
            return Ok((session, guard));
        }
        #[cfg(test)]
        self.dial_gate_locks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _dial = self.dial_gate.lock().await;
        let dial_epoch = match self.try_pick_reusable() {
            PoolPick::Reuse(session, guard) => return Ok((session, guard)),
            PoolPick::NeedDial(epoch) => epoch,
        };
        let session = tokio::time::timeout(self.opts.tcp_timeout, self.new_session(scope))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        #[cfg(test)]
        self.pool_locks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut pool = lock(&self.pool);
        if pool.epoch != dial_epoch {
            drop(pool);
            session.close();
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "mux session reset during dial",
            ));
        }
        let guard = session.reserve();
        pool.sessions.push(session.clone());
        Ok((session, guard))
    }

    async fn new_session(&self, scope: &crate::DialScope) -> io::Result<Arc<dyn MuxSession>> {
        let conn = scope.scoped((self.dial)(mux_destination())).await?;
        let version = u8::from(self.opts.padding);
        let request = encode_request(version, self.opts.protocol.id(), self.opts.padding);
        let mut conn: BoxStream = protocol_conn(conn, request);
        if self.opts.padding {
            conn = padding_conn(conn);
        }
        let session: Arc<dyn MuxSession> = match self.opts.protocol {
            MuxProtocol::Smux => Arc::new(SmuxSession::new(conn, &self.tasks)),
            MuxProtocol::Yamux => Arc::new(YamuxSession::new(conn, &self.tasks)),
            MuxProtocol::H2Mux => {
                Arc::new(H2MuxSession::new(conn, &self.tasks, self.opts.tcp_timeout).await?)
            }
        };
        if let Some(brutal) = self.opts.brutal
            && let Err(err) = brutal_exchange(session.as_ref(), brutal.receive_bps).await
        {
            session.close();
            return Err(io::Error::new(
                err.kind(),
                format!("brutal exchange: {err}"),
            ));
        }
        Ok(session)
    }
}

const BRUTAL_EXCHANGE_DOMAIN: &str = "_BrutalBwExchange";

async fn brutal_exchange(session: &dyn MuxSession, receive_bps: u64) -> io::Result<u64> {
    let stream = session.open().await?;
    let destination = Address::Domain(BRUTAL_EXCHANGE_DOMAIN.into(), 0);
    let mut stream = client_stream(stream, MuxStreamKind::Tcp, &destination)?;
    stream.write_all(&receive_bps.to_be_bytes()).await?;
    stream.flush().await?;
    let granted = if stream.read_u8().await? == 0 {
        let mut message = ErrorMessage::default();
        return Err(std::future::poll_fn(|cx| message.poll_read(&mut stream, cx)).await);
    } else {
        stream.read_u64().await?
    };
    let _ = stream.shutdown().await;
    Ok(granted)
}
