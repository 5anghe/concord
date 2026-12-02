use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use concord_common::BoxStream;
use concord_common::sync::lock;
use concord_tls::TlsConnector;
use hickory_proto::op::Message;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioIo, TokioTimer};

use crate::client::{
    Client, Params, checked_with_id, decode, encode, with_random_id, with_timeout,
};
use crate::dialer::{Connector, Cx};
use crate::dot::tls_connector;
use crate::resets::{Resets, Ticket, overtaken};

const MAX_BODY: usize = 65_535;
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const PING_INTERVAL: Duration = Duration::from_secs(30);
const PING_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_IDLE: usize = 2;

pub(crate) struct DohTarget {
    pub secure: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl DohTarget {
    pub(crate) fn host_port(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn authority(&self) -> String {
        let default = if self.secure { 443 } else { 80 };
        match (self.port == default, self.host.contains(':')) {
            (true, true) => format!("[{}]", self.host),
            (true, false) => self.host.clone(),
            (false, _) => self.host_port(),
        }
    }

    pub(crate) fn path(&self) -> &str {
        let path = self.path.split('?').next().unwrap_or_default();
        if path.is_empty() { "/" } else { path }
    }

    pub(crate) fn request(&self, query: &[u8], absolute: bool) -> io::Result<Request<Body>> {
        let path = format!("{}?dns={}", self.path(), URL_SAFE_NO_PAD.encode(query));
        let builder = Request::builder()
            .method(http::Method::GET)
            .header(header::ACCEPT, "application/dns-message");
        let builder = if absolute {
            builder.uri(format!("{}://{}{path}", self.scheme(), self.authority()))
        } else {
            builder.uri(path).header(header::HOST, self.authority())
        };
        builder
            .body(Full::new(Bytes::new()))
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
    }

    fn scheme(&self) -> &'static str {
        if self.secure { "https" } else { "http" }
    }
}

pub(crate) type Body = Full<Bytes>;

#[derive(Default)]
struct H2Slot {
    next_id: u64,
    current: Option<(u64, http2::SendRequest<Body>)>,
}

/// `https://` and `http://` upstreams over HTTP/2, or HTTP/1.1 when the server
/// does not negotiate h2. The connection is dialed through the `Connector`, so
/// it is protected and can go through a proxy.
pub(crate) struct DohClient {
    target: DohTarget,
    connector: Arc<Connector>,
    tls: Option<TlsConnector>,
    h2: Mutex<H2Slot>,
    h1: Mutex<Vec<http1::SendRequest<Body>>>,
    resets: Resets,
}

enum Dialed {
    H2(http2::SendRequest<Body>),
    H1(http1::SendRequest<Body>),
}

enum Sender {
    H2 {
        id: u64,
        sender: http2::SendRequest<Body>,
    },
    H1(http1::SendRequest<Body>),
}

impl DohClient {
    pub(crate) fn new(
        target: DohTarget,
        connector: Arc<Connector>,
        params: &Params<'_>,
    ) -> io::Result<Self> {
        let tls = if target.secure {
            Some(tls_connector(&connector, params, &["h2", "http/1.1"])?)
        } else {
            None
        };
        Ok(DohClient {
            target,
            connector,
            tls,
            h2: Mutex::new(H2Slot::default()),
            h1: Mutex::new(Vec::new()),
            resets: Resets::new(),
        })
    }

    async fn sender(&self, cx: Cx, ticket: Ticket) -> io::Result<(Sender, bool)> {
        if let Some(idle) = self.idle_h1().await {
            return Ok((idle, true));
        }
        {
            let mut cached = lock(&self.h2);
            cached.current.take_if(|(_, sender)| sender.is_closed());
            if let Some((id, sender)) = &cached.current {
                return Ok((
                    Sender::H2 {
                        id: *id,
                        sender: sender.clone(),
                    },
                    true,
                ));
            }
        }
        let sender = match self.resets.dial(ticket, self.dial(cx)).await? {
            Dialed::H2(mut sender) => {
                let mut cached = lock(&self.h2);
                if !self.resets.none_since(ticket) {
                    return Err(overtaken());
                }
                let id = match cached.current.as_ref().filter(|(_, s)| !s.is_closed()) {
                    Some((cur_id, current)) => {
                        sender = current.clone();
                        *cur_id
                    }
                    None => {
                        cached.next_id = cached.next_id.wrapping_add(1);
                        let id = cached.next_id;
                        cached.current = Some((id, sender.clone()));
                        id
                    }
                };
                Sender::H2 { id, sender }
            }
            Dialed::H1(sender) => Sender::H1(sender),
        };
        Ok((sender, false))
    }

    async fn idle_h1(&self) -> Option<Sender> {
        loop {
            let mut sender = lock(&self.h1).pop()?;
            if sender.ready().await.is_ok() {
                return Some(Sender::H1(sender));
            }
        }
    }

    async fn dial(&self, cx: Cx) -> io::Result<Dialed> {
        let dial = async {
            let tcp = self
                .connector
                .tcp(&self.target.host, self.target.port, cx)
                .await?;
            let Some(tls) = &self.tls else {
                return Ok((tcp, false));
            };
            let stream = tls.connect_unaligned(tcp, &self.target.host).await?;
            let h2 = stream.negotiated_alpn() == Some(b"h2".as_slice());
            Ok::<_, io::Error>((Box::new(stream) as BoxStream, h2))
        };
        let (io, h2) = tokio::time::timeout(DIAL_TIMEOUT, dial)
            .await
            .map_err(|_| crate::client::timed_out())??;
        if h2 {
            let (sender, conn) = http2::Builder::new(self.connector.tasks().clone())
                .timer(TokioTimer::new())
                .keep_alive_interval(PING_INTERVAL)
                .keep_alive_timeout(PING_TIMEOUT)
                .handshake(TokioIo::new(io))
                .await
                .map_err(io::Error::other)?;
            self.connector.tasks().spawn(async move {
                let _ = conn.await;
            });
            Ok(Dialed::H2(sender))
        } else {
            let (sender, conn) = http1::handshake(TokioIo::new(io))
                .await
                .map_err(io::Error::other)?;
            self.connector.tasks().spawn(async move {
                let _ = conn.await;
            });
            Ok(Dialed::H1(sender))
        }
    }

    fn drop_connections(&self) {
        lock(&self.h2).current.take();
        {
            let mut idle = lock(&self.h1);
            idle.clear();
        }
    }

    fn evict_h2(&self, id: u64) {
        lock(&self.h2).current.take_if(|(cur_id, _)| *cur_id == id);
    }

    fn request(&self, query: &[u8], h2: bool) -> io::Result<Request<Body>> {
        self.target.request(query, h2)
    }

    async fn round_trip(
        &self,
        sender: Sender,
        query: &[u8],
        ticket: Ticket,
    ) -> io::Result<Message> {
        let (response, keep) = match sender {
            Sender::H2 { mut sender, .. } => {
                let response = sender
                    .send_request(self.request(query, true)?)
                    .await
                    .map_err(io::Error::other)?;
                (response, None)
            }
            Sender::H1(mut sender) => {
                let response = sender
                    .send_request(self.request(query, false)?)
                    .await
                    .map_err(io::Error::other)?;
                (response, Some(sender))
            }
        };
        let message = self.read(response).await?;
        if let Some(sender) = keep {
            let mut idle = lock(&self.h1);
            if !sender.is_closed() && idle.len() < MAX_IDLE && self.resets.none_since(ticket) {
                idle.push(sender);
            }
        }
        Ok(message)
    }

    async fn read(&self, response: http::Response<Incoming>) -> io::Result<Message> {
        let status = response.status();
        let body = Limited::new(response.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|err| io::Error::other(err.to_string()))?
            .to_bytes();
        if status != StatusCode::OK {
            return Err(io::Error::other(format!(
                "expected status 200, got {} from {}://{}{}",
                status.as_u16(),
                self.target.scheme(),
                self.target.host_port(),
                self.target.path()
            )));
        }
        decode(&body)
    }
}

#[async_trait]
impl Client for DohClient {
    async fn exchange(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        let original = req.metadata.id;
        let mut query = with_random_id(req);
        query.metadata.id = 0;
        let bytes = encode(&query)?;
        with_timeout(async {
            let mut reused = true;
            loop {
                let ticket = self.resets.ticket();
                let (sender, from_pool) = self.sender(cx, ticket).await?;
                reused &= from_pool;
                let h2_id = match &sender {
                    Sender::H2 { id, .. } => Some(*id),
                    Sender::H1(_) => None,
                };
                let answer = self
                    .round_trip(sender, &bytes, ticket)
                    .await
                    .and_then(|resp| checked_with_id(&query, resp));
                match answer {
                    Ok(mut resp) => {
                        resp.metadata.id = original;
                        return Ok(resp);
                    }
                    Err(err) => {
                        if let Some(id) = h2_id {
                            self.evict_h2(id);
                        }
                        if !reused {
                            return Err(err);
                        }
                        reused = false;
                        tracing::debug!("re-creating the DoH connection after {err}");
                    }
                }
            }
        })
        .await
    }

    fn address(&self) -> String {
        format!(
            "{}://{}{}",
            self.target.scheme(),
            self.target.host_port(),
            self.target.path()
        )
    }

    fn reset(&self) {
        self.resets.bump();
        self.drop_connections();
    }
}

#[cfg(test)]
mod tests;
