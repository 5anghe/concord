use super::masquerade::masquerade;
use super::{R, asks_for, client_auth, mux_option, skip};
use crate::error::Result;
use crate::lenient::Fields;
use crate::listener::{Hysteria2Server, MuxServer, ServerTls, TuicServer};

/// A QUIC listener always serves TLS; with neither part named it signs its own
/// (`component/ca/keypair.go:25-33`).
pub(super) fn quic_tls(f: &mut Fields<'_>) -> Result<ServerTls> {
    let certificate = f.string("certificate")?;
    let private_key = f.string("private-key")?;
    let (client_auth, client_auth_cert) = client_auth(f)?;
    Ok(ServerTls {
        certificate,
        private_key,
        client_auth,
        client_auth_cert,
    })
}

pub(super) fn tuic_server(
    f: &mut Fields<'_>,
    tls: ServerTls,
    bbr_profile: String,
    mux: MuxServer,
) -> Result<TuicServer> {
    Ok(TuicServer {
        tokens: f.strings("token")?,
        users: f.string_map("users")?,
        tls,
        alpn: f.strings("alpn")?,
        congestion: f.string("congestion-controller")?,
        cwnd: f.loose("cwnd", 0)?,
        bbr_profile,
        max_idle_ms: f.loose("max-idle-time", 0)?,
        auth_timeout_ms: f.loose("authentication-timeout", 0)?,
        max_udp_relay_packet: f.loose("max-udp-relay-packet-size", 0)?,
        mux,
    })
}

/// `realm-opts` and the Gecko obfuscation wait for a later batch, and `max-idle-time`, which
/// mihomo reads but never applies, is not read.
pub(super) fn hysteria2_server(f: &mut Fields<'_>) -> R<Hysteria2Server> {
    if asks_for(f, "realm-opts") {
        return skip("option 'realm-opts' is not served yet");
    }
    let salamander = match f.string("obfs")?.as_str() {
        "" => None,
        "salamander" => {
            let password = f.string("obfs-password")?;
            if password.is_empty() {
                return skip("missing obfs password");
            }
            Some(password)
        }
        "gecko" => return skip("obfs 'gecko' is not served yet"),
        other => return skip(format!("unknown obfs type: {other}")),
    };
    let masquerade = masquerade(&f.string("masquerade")?)?;
    let tls = quic_tls(f)?;
    let mux = mux_option(f)?;
    Ok(Hysteria2Server {
        users: f.string_map("users")?,
        salamander,
        up: f.string("up")?,
        down: f.string("down")?,
        ignore_client_bandwidth: f.boolean("ignore-client-bandwidth")?,
        tls,
        alpn: f.strings("alpn")?,
        udp_mtu: f.loose("udp-mtu", 0)?,
        cwnd: f.loose("cwnd", 0)?,
        bbr_profile: f.string("bbr-profile")?,
        initial_stream_window: f.u64("initial-stream-receive-window")?,
        max_stream_window: f.u64("max-stream-receive-window")?,
        initial_conn_window: f.u64("initial-connection-receive-window")?,
        max_conn_window: f.u64("max-connection-receive-window")?,
        masquerade,
        mux,
    })
}
