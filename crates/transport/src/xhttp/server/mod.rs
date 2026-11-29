pub(crate) mod dispatch;
pub(crate) mod h1;
pub(crate) mod h2;
pub(crate) mod parse;
mod session;
mod stream;
pub(crate) mod upload_queue;

#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use concord_common::Tasks;

use super::config::{
    PLACEMENT_BODY, PLACEMENT_PATH, nonzero, normalize_key, normalize_path, parse_range,
};
use crate::http1::invalid;
use crate::server::AuthHandle;
use parse::{Mode, ResolvedConfig};
pub(crate) use session::{
    ChargeOutcome, ConnectError, HttpSession, PacketPushError, PreAuthLease, SessionBytesGuard,
    SessionStore,
};
pub(crate) use stream::XhttpServerStream;

pub(crate) const ORPHAN_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MAX_PRE_AUTH_BYTES: usize = 32 << 20;
pub(crate) const PRE_AUTH_SESSION_OVERHEAD: usize = 2048;
pub(crate) const MAX_PRE_AUTH_SESSIONS: usize = MAX_PRE_AUTH_BYTES / PRE_AUTH_SESSION_OVERHEAD;

/// Configuration for one xhttp server listener (`listener/inbound/vless.go` `XHTTPConfig`).
#[derive(Clone, Debug, Default)]
pub struct XhttpServerOptions {
    pub path: String,
    pub host: String,
    pub mode: String,
    pub x_padding_bytes: String,
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: String,
    pub x_padding_method: String,
    pub uplink_http_method: String,
    pub session_placement: String,
    pub session_key: String,
    pub seq_placement: String,
    pub seq_key: String,
    pub uplink_data_placement: String,
    pub uplink_data_key: String,
    pub uplink_chunk_size: String,
    pub no_sse_header: bool,
    pub sc_stream_up_server_secs: String,
    pub sc_max_buffered_posts: String,
    pub sc_max_each_post_bytes: String,
}

/// Shared xhttp server state for one listener: resolved options and active/pre-auth sessions.
pub struct XhttpServer {
    pub(crate) config: ResolvedConfig,
    store: Arc<SessionStore>,
}

impl XhttpServer {
    pub fn new(opts: XhttpServerOptions) -> io::Result<Arc<Self>> {
        Self::with_pre_auth_limits(opts, MAX_PRE_AUTH_BYTES, MAX_PRE_AUTH_SESSIONS)
    }

    pub(crate) fn with_pre_auth_limits(
        opts: XhttpServerOptions,
        max_pre_auth_bytes: usize,
        max_pre_auth_sessions: usize,
    ) -> io::Result<Arc<Self>> {
        let mode = match opts.mode.as_str() {
            "" | "auto" => Mode::Auto,
            "stream-up" => Mode::StreamUp,
            "stream-one" => Mode::StreamOne,
            "packet-up" => Mode::PacketUp,
            _ => return Err(invalid("unsupported xhttp mode")),
        };
        let x_padding_bytes = parse_range(&opts.x_padding_bytes, "100-1000")
            .map_err(|e| invalid(format!("invalid x-padding-bytes: {e}")))?;
        let sc_max_each_post_bytes = nonzero(
            parse_range(&opts.sc_max_each_post_bytes, "1000000")
                .map_err(|e| invalid(format!("invalid sc-max-each-post-bytes: {e}")))?,
            "sc-max-each-post-bytes",
        )?;
        let sc_stream_up_server_secs = parse_range(&opts.sc_stream_up_server_secs, "20-80")
            .map_err(|e| invalid(format!("invalid sc-stream-up-server-secs: {e}")))?;
        let sc_max_buffered_posts = nonzero(
            parse_range(&opts.sc_max_buffered_posts, "30")
                .map_err(|e| invalid(format!("invalid sc-max-buffered-posts: {e}")))?,
            "sc-max-buffered-posts",
        )?;
        let or = |v: &str, fallback: &str| if v.is_empty() { fallback } else { v }.to_string();
        let session_placement = or(&opts.session_placement, PLACEMENT_PATH);
        let seq_placement = or(&opts.seq_placement, PLACEMENT_PATH);
        let uplink_data_placement = or(&opts.uplink_data_placement, PLACEMENT_BODY);
        let session_key = normalize_key(&opts.session_key, &session_placement, "X-Session");
        let seq_key = normalize_key(&opts.seq_key, &seq_placement, "X-Seq");
        let path = normalize_path(&opts.path, &session_placement, &seq_placement);
        let store = SessionStore::new(
            sc_max_buffered_posts.max,
            max_pre_auth_bytes,
            max_pre_auth_sessions,
        );
        Ok(Arc::new(XhttpServer {
            config: ResolvedConfig {
                host: opts.host,
                path,
                mode,
                x_padding_bytes,
                x_padding_obfs_mode: opts.x_padding_obfs_mode,
                x_padding_key: opts.x_padding_key,
                x_padding_header: opts.x_padding_header,
                x_padding_placement: opts.x_padding_placement,
                x_padding_method: opts.x_padding_method,
                session_placement,
                session_key,
                seq_placement,
                seq_key,
                uplink_data_placement,
                uplink_data_key: opts.uplink_data_key,
                no_sse_header: opts.no_sse_header,
                sc_stream_up_server_secs,
                sc_max_each_post_bytes,
            },
            store,
        }))
    }

    pub(crate) fn matches_path(&self, decoded_path: &str) -> bool {
        decoded_path.starts_with(&self.config.path)
    }

    pub(crate) fn upsert_for_upload(
        &self,
        session_id: Arc<str>,
        tasks: &Tasks,
    ) -> Option<Arc<HttpSession>> {
        self.store.upsert_for_upload(session_id, tasks)
    }

    pub(crate) fn connect_session(
        &self,
        session_id: Arc<str>,
    ) -> Result<Arc<HttpSession>, ConnectError> {
        self.store.connect(session_id)
    }

    pub(crate) fn auth_handle(&self, session: &Arc<HttpSession>) -> AuthHandle {
        let store = Arc::downgrade(&self.store);
        let weak_session = Arc::downgrade(session);
        AuthHandle::from_fn(move || {
            if let (Some(store), Some(session)) = (store.upgrade(), weak_session.upgrade()) {
                store.mark_authenticated(&session);
            }
        })
    }

    pub(crate) fn begin_packet_up(
        &self,
        session_id: Arc<str>,
        initial_bytes: usize,
    ) -> Option<PreAuthLease> {
        self.store.begin_packet_up(session_id, initial_bytes)
    }

    pub(crate) fn charge_session_temp(
        &self,
        session: &Arc<HttpSession>,
        amount: usize,
    ) -> Option<SessionBytesGuard> {
        self.store.charge_session_temp(session, amount)
    }

    pub(crate) async fn commit_packet_up(
        &self,
        session_id: Arc<str>,
        seq: u64,
        payload: Bytes,
        lease: PreAuthLease,
        tasks: &Tasks,
    ) -> Result<(), PacketPushError> {
        self.store
            .commit_packet_up(session_id, seq, payload, lease, tasks)
            .await
    }

    pub(crate) fn delete_session_if_same(&self, session_id: &str, session: &Arc<HttpSession>) {
        self.store.delete_if_same(session_id, session);
    }

    #[cfg(test)]
    pub(crate) fn pre_auth_snapshot(&self) -> (usize, usize, usize) {
        self.store.pre_auth_snapshot()
    }

    #[cfg(test)]
    pub(crate) fn session_count(&self) -> usize {
        self.store.session_count()
    }
}
