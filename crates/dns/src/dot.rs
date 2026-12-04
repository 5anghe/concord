use std::io;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use concord_common::BoxStream;
use concord_common::sync::lock;
use concord_tls::{TlsConnector, TlsOptions};
use hickory_proto::op::Message;

use crate::client::{Client, Params, by_deadline, exchange_framed, with_random_id};
use crate::dialer::{Connector, Cx};
use crate::resets::{Resets, Ticket};

const MAX_IDLE: usize = 8;

pub(crate) fn tls_connector(
    connector: &Connector,
    params: &Params<'_>,
    alpn: &[&str],
) -> io::Result<TlsConnector> {
    let options = TlsOptions {
        skip_cert_verify: params.is_true("skip-cert-verify"),
        name_cert_verify: params.get("name-cert-verify").map(str::to_string),
        alpn: alpn.iter().map(|proto| (*proto).to_string()).collect(),
        ..TlsOptions::default()
    };
    TlsConnector::new(options, Arc::clone(&connector.shared().trust)).map_err(io::Error::other)
}

/// `tls://`: connections stay open between queries, newest first.
pub(crate) struct DotClient {
    host: String,
    port: u16,
    connector: Arc<Connector>,
    tls: TlsConnector,
    reuse: bool,
    idle: Mutex<Vec<BoxStream>>,
    resets: Resets,
}

impl DotClient {
    pub(crate) fn new(
        host: String,
        port: u16,
        connector: Arc<Connector>,
        params: &Params<'_>,
    ) -> io::Result<Self> {
        let tls = tls_connector(&connector, params, &[])?;
        Ok(DotClient {
            host,
            port,
            connector,
            tls,
            reuse: !params.is_true("disable-reuse"),
            idle: Mutex::new(Vec::new()),
            resets: Resets::new(),
        })
    }

    fn take_idle(&self) -> Option<BoxStream> {
        if !self.reuse {
            return None;
        }
        lock(&self.idle).pop()
    }

    fn put_idle(&self, conn: BoxStream, ticket: Ticket) {
        if !self.reuse {
            return;
        }
        {
            let mut idle = lock(&self.idle);
            if !self.resets.none_since(ticket) {
                return;
            }
            if idle.len() >= MAX_IDLE {
                idle.remove(0);
            }
            idle.push(conn);
        }
    }

    async fn dial(&self, cx: Cx) -> io::Result<BoxStream> {
        let tcp = self.connector.tcp(&self.host, self.port, cx).await?;
        let tls = self.tls.connect_unaligned(tcp, &self.host).await?;
        Ok(Box::new(tls))
    }
}

#[async_trait]
impl Client for DotClient {
    async fn exchange(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        let original = req.metadata.id;
        let req = with_random_id(req);
        by_deadline(cx, async {
            loop {
                let ticket = self.resets.ticket();
                let (mut conn, reused) = match self.take_idle() {
                    Some(conn) => (conn, true),
                    None => (self.resets.dial(ticket, self.dial(cx)).await?, false),
                };
                match exchange_framed(&mut conn, &req).await {
                    Ok(mut resp) => {
                        resp.metadata.id = original;
                        self.put_idle(conn, ticket);
                        return Ok(resp);
                    }
                    Err(err) if !reused => return Err(err),
                    Err(_) => {}
                }
            }
        })
        .await
    }

    fn address(&self) -> String {
        format!("tls://{}:{}", self.host, self.port)
    }

    fn reset(&self) {
        self.resets.bump();
        {
            let mut idle = lock(&self.idle);
            idle.clear();
        }
    }
}
