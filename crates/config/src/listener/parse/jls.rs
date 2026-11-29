use super::super::{JlsServer, JlsUser};
use super::{R, skip, user_list};
use crate::error::Result;
use crate::lenient::Fields;

const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];

/// `jls-config` (`listener/inbound/jls.go`, `transport/jls/jls.go:121-148`).
pub(super) fn jls(f: &mut Fields<'_>) -> Result<Option<R<JlsServer>>> {
    let Some(mut block) = f.sub("jls-config")? else {
        return Ok(None);
    };
    let enable = block.boolean("enable")?;
    let users = user_list(&mut block, "users", &["username", "password"])?;
    let sni = block.string("sni")?;
    let dest = block.string("dest")?;
    let alpn = block.strings("alpn")?;
    let proxy = block.string("proxy")?;
    let rate_limit = block.u64("rate-limit")?;
    block.finish()?;
    if !enable {
        return Ok(None);
    }
    Ok(Some(checked(
        dest,
        sni,
        users,
        if alpn.is_empty() {
            DEFAULT_ALPN.into_iter().map(str::to_owned).collect()
        } else {
            alpn
        },
        proxy,
        rate_limit,
    )))
}

fn checked(
    dest: String,
    mut sni: String,
    raw_users: Vec<Vec<String>>,
    alpn: Vec<String>,
    proxy: String,
    rate_limit: u64,
) -> R<JlsServer> {
    if dest.is_empty() {
        return skip("jls: dest is required");
    }
    let Some(dest_host) = split_host_port(&dest) else {
        return skip(format!("jls: invalid dest address {dest:?}"));
    };
    if sni.is_empty() {
        sni = dest_host.to_owned();
    }
    if raw_users.is_empty() {
        return skip("jls: at least one user is required");
    }
    let mut users = Vec::with_capacity(raw_users.len());
    for mut entry in raw_users {
        let username = entry.remove(0);
        let password = entry.remove(0);
        if username.is_empty() {
            return skip("jls: username is required");
        }
        if password.is_empty() {
            return skip("jls: password is required");
        }
        users.push(JlsUser { username, password });
    }
    Ok(JlsServer {
        users,
        sni,
        dest,
        alpn,
        proxy,
        rate_limit,
    })
}

/// Splits `host:port` (including bracketed IPv6 `[::1]:443`) as Go's `net.SplitHostPort` does.
pub(super) fn split_host_port(addr: &str) -> Option<&str> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        if host.is_empty() || port.parse::<u16>().is_err() {
            return None;
        }
        return Some(host);
    }
    let (host, port) = addr.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') || port.parse::<u16>().is_err() {
        return None;
    }
    Some(host)
}
