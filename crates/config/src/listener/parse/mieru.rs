use super::{R, skip};
use crate::lenient::Fields;
use crate::listener::{Binds, MieruServer, MieruTransport};

/// `enfein/mieru/v3` `apis/constant/user.go:19` and `appctlcommon/server.go:73-78`.
const MAX_CREDENTIAL: usize = 64;

/// `listener/inbound/mieru.go:27-34,114-200`.
pub(super) fn mieru_server(f: &mut Fields<'_>, binds: &Binds) -> R<MieruServer> {
    f.require("transport");
    f.require("users");
    f.unset()?;
    let transport = match f.string("transport")?.as_str() {
        "TCP" => MieruTransport::Tcp,
        "UDP" => MieruTransport::Udp,
        _ => return skip("transport must be TCP or UDP"),
    };
    let users = f.string_map("users")?;
    let traffic_pattern = f.string("traffic-pattern")?;
    let user_hint_is_mandatory = f.boolean("user-hint-is-mandatory")?;
    let tcp_idle_timeout: i64 = f.loose("tcp-idle-timeout", 0)?;
    if matches!(binds, Binds::Ports { ports, .. } if ports.is_empty()) {
        return skip("port is not set");
    }
    if users.is_empty() {
        return skip("users is empty");
    }
    for (username, password) in &users {
        if username.is_empty() {
            return skip("username is empty");
        }
        if password.is_empty() {
            return skip("password is empty");
        }
        if username.len() > MAX_CREDENTIAL {
            return skip("user name exceeds 64 bytes");
        }
        if password.len() > MAX_CREDENTIAL {
            return skip("user password exceeds 64 bytes");
        }
    }
    if tcp_idle_timeout != 0 && tcp_idle_timeout < 60 {
        return skip("invalid TCP idle timeout: minimum supported value is 60");
    }
    Ok(MieruServer {
        transport,
        users,
        traffic_pattern,
        user_hint_is_mandatory,
        tcp_idle_timeout_secs: u64::try_from(tcp_idle_timeout).unwrap_or(0),
    })
}
