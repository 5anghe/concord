use std::io;
use std::net::Ipv6Addr;

use crate::http1::HeadLineCheck;

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn valid_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn valid_header_value_byte(byte: u8) -> bool {
    byte == b'\t' || (0x20..=0x7e).contains(&byte) || byte >= 0x80
}

/// Go 1.27 `net/url/encoding_table.go` (`encodeHost` / `encodeZone` allowed ASCII set).
fn valid_host_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'"'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b'-'
                | b'.'
                | b':'
                | b';'
                | b'<'
                | b'='
                | b'>'
                | b'['
                | b']'
                | b'_'
                | b'~'
        )
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn valid_percent_escapes(bytes: &[u8]) -> bool {
    let mut idx = 0;
    while let Some(&byte) = bytes.get(idx) {
        if byte == b'%' {
            let hi = bytes.get(idx + 1).is_some_and(u8::is_ascii_hexdigit);
            let lo = bytes.get(idx + 2).is_some_and(u8::is_ascii_hexdigit);
            if !hi || !lo {
                return false;
            }
            idx += 3;
        } else {
            idx += 1;
        }
    }
    true
}

/// Go 1.27 `net/url/url.go` `unescape` for `encodeHost` (`is_zone == false`) and
/// `encodeZone` (`is_zone == true`).
fn unescape_host(bytes: &[u8], is_zone: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while let Some(&byte) = bytes.get(idx) {
        if byte == b'%' {
            let hi = bytes.get(idx + 1).copied().and_then(hex_nibble)?;
            let lo = bytes.get(idx + 2).copied().and_then(hex_nibble)?;
            let val = (hi << 4) | lo;
            let raw = bytes.get(idx..idx + 3)?;
            if !is_zone {
                if hi < 8 && raw != b"%25" {
                    return None;
                }
            } else if raw != b"%25" && val != b' ' && !valid_host_byte(val) {
                return None;
            }
            out.push(val);
            idx += 3;
        } else {
            if byte < 0x80 && !valid_host_byte(byte) {
                return None;
            }
            out.push(byte);
            idx += 1;
        }
    }
    Some(out)
}

fn valid_optional_port(port: &[u8]) -> bool {
    port.is_empty()
        || (port.starts_with(b":")
            && port
                .get(1..)
                .unwrap_or_default()
                .iter()
                .all(u8::is_ascii_digit))
}

fn valid_userinfo(userinfo: &[u8]) -> bool {
    valid_percent_escapes(userinfo)
        && userinfo.iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'.'
                        | b'_'
                        | b':'
                        | b'~'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b'%'
                        | b'@'
                )
        })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn valid_ipv6_literal(bytes: &[u8]) -> bool {
    let ip_bytes = match bytes.iter().position(|&b| b == b'%') {
        Some(pct) => {
            if bytes.get(pct + 1..).is_none_or(<[u8]>::is_empty) {
                return false;
            }
            bytes.get(..pct).unwrap_or_default()
        }
        None => bytes,
    };
    let Ok(ip_str) = std::str::from_utf8(ip_bytes) else {
        return false;
    };
    ip_str.parse::<Ipv6Addr>().is_ok()
}

/// Go `net/url/url.go` `parseHost` under mihomo's `go.mod` (`go 1.20`, so Go 1.26+'s
/// `urlstrictcolons` godebug defaults to `"0"` and port validation uses the last `:`).
fn valid_host(host: &[u8]) -> bool {
    match host.iter().rposition(|&b| b == b'[') {
        Some(open) if open > 0 => return false,
        Some(0) => {
            let Some(close) = host.iter().rposition(|&b| b == b']') else {
                return false;
            };
            let colon_port = host.get(close + 1..).unwrap_or_default();
            if !valid_optional_port(colon_port) || unescape_host(colon_port, false).is_none() {
                return false;
            }
            let hostname = host.get(1..close).unwrap_or_default();
            let unescaped = match find_subslice(hostname, b"%25") {
                Some(zone_idx) => {
                    let Some(mut head) =
                        unescape_host(hostname.get(..zone_idx).unwrap_or_default(), false)
                    else {
                        return false;
                    };
                    let Some(zone) =
                        unescape_host(hostname.get(zone_idx..).unwrap_or_default(), true)
                    else {
                        return false;
                    };
                    head.extend_from_slice(&zone);
                    head
                }
                None => {
                    let Some(unescaped) = unescape_host(hostname, false) else {
                        return false;
                    };
                    unescaped
                }
            };
            return valid_ipv6_literal(&unescaped);
        }
        _ => {}
    }
    if let Some(last_colon) = host.iter().rposition(|&b| b == b':')
        && !valid_optional_port(host.get(last_colon..).unwrap_or_default())
    {
        return false;
    }
    unescape_host(host, false).is_some()
}

fn valid_authority(authority: &[u8]) -> bool {
    let host = match authority.iter().rposition(|&b| b == b'@') {
        Some(at) => {
            if !valid_userinfo(authority.get(..at).unwrap_or_default()) {
                return false;
            }
            authority.get(at + 1..).unwrap_or_default()
        }
        None => authority,
    };
    valid_host(host)
}

fn get_scheme(raw: &[u8]) -> Result<(&[u8], &[u8]), ()> {
    for (idx, &byte) in raw.iter().enumerate() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' => {
                if idx == 0 {
                    return Ok((b"", raw));
                }
            }
            b':' => {
                if idx == 0 {
                    return Err(());
                }
                return Ok((
                    raw.get(..idx).unwrap_or_default(),
                    raw.get(idx + 1..).unwrap_or_default(),
                ));
            }
            _ => return Ok((b"", raw)),
        }
    }
    Ok((b"", raw))
}

fn valid_http_version(proto: &[u8]) -> bool {
    proto.len() == 8
        && proto.starts_with(b"HTTP/")
        && proto.get(5).is_some_and(u8::is_ascii_digit)
        && proto.get(6) == Some(&b'.')
        && proto.get(7).is_some_and(u8::is_ascii_digit)
}

fn valid_request_uri(method: &[u8], target: &[u8]) -> bool {
    if target.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if method == b"CONNECT" && !target.starts_with(b"/") {
        let rest = target.split(|&b| b == b'?').next().unwrap_or_default();
        let (authority, path) = match rest.iter().position(|&b| b == b'/') {
            Some(slash) => (
                rest.get(..slash).unwrap_or_default(),
                rest.get(slash..).unwrap_or_default(),
            ),
            None => (rest, &b""[..]),
        };
        return valid_authority(authority) && valid_percent_escapes(path);
    }
    if target.is_empty() {
        return false;
    }
    if target == b"*" {
        return true;
    }
    let Ok((scheme, rest)) = get_scheme(target) else {
        return false;
    };
    let rest = rest.split(|&b| b == b'?').next().unwrap_or_default();
    if !rest.starts_with(b"/") {
        return !scheme.is_empty();
    }
    if !scheme.is_empty()
        && let Some(after) = rest.strip_prefix(b"//")
    {
        let (authority, path) = match after.iter().position(|&b| b == b'/') {
            Some(slash) => (
                after.get(..slash).unwrap_or_default(),
                after.get(slash..).unwrap_or_default(),
            ),
            None => (after, &b""[..]),
        };
        return valid_authority(authority) && valid_percent_escapes(path);
    }
    valid_percent_escapes(rest)
}

fn parse_request_line(line: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let sp1 = line.iter().position(|&b| b == b' ')?;
    let method = line.get(..sp1)?;
    let rest = line.get(sp1 + 1..)?;
    let sp2 = rest.iter().position(|&b| b == b' ')?;
    let target = rest.get(..sp2)?;
    let proto = rest.get(sp2 + 1..)?;
    Some((method, target, proto))
}

fn validate_request_line(request_line: &[u8]) -> io::Result<&[u8]> {
    let Some((method, target, proto)) = parse_request_line(request_line) else {
        return Err(invalid("malformed HTTP request line"));
    };
    if method.is_empty() || !method.iter().copied().all(valid_token_byte) {
        return Err(invalid("invalid HTTP method"));
    }
    if !valid_http_version(proto) {
        return Err(invalid("malformed HTTP version"));
    }
    if !valid_request_uri(method, target) {
        return Err(invalid("invalid HTTP request URI"));
    }
    Ok(method)
}

fn trim_ows(mut bytes: &[u8], trim_end: bool) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = bytes.get(1..).unwrap_or_default();
        } else {
            break;
        }
    }
    if trim_end {
        while let Some(&last) = bytes.last() {
            if last == b' ' || last == b'\t' {
                bytes = bytes
                    .get(..bytes.len().saturating_sub(1))
                    .unwrap_or_default();
            } else {
                break;
            }
        }
    }
    bytes
}

fn validate_header_kv(name: &[u8], value: &[u8]) -> Result<(), &'static str> {
    if name.is_empty() || !name.iter().all(|&b| valid_token_byte(b) || b == b' ') {
        return Err("malformed MIME header key");
    }
    if !value.iter().copied().all(valid_header_value_byte) {
        return Err("malformed MIME header value");
    }
    Ok(())
}

/// Incremental Go `http.ReadRequest` + `textproto.ReadMIMEHeader` checker.
///
/// Mirrors Go's exact failure timing:
/// - request-line syntax errors fail immediately on the first `\n`;
/// - a leading space/tab on header line 1 or a missing `:` fails immediately on that `\n`;
/// - invalid header key or value bytes fail as soon as the first non-continuation byte of
///   the next line (or the terminating blank line) arrives.
#[derive(Default)]
pub(crate) struct GoRequestCheck {
    pending_err: Option<&'static str>,
}

impl HeadLineCheck for GoRequestCheck {
    fn on_line(&mut self, line_index: usize, line: &[u8]) -> io::Result<()> {
        if line_index == 0 {
            validate_request_line(line)?;
            return Ok(());
        }
        let starts_with_ws = matches!(line.first(), Some(b' ' | b'\t'));
        if starts_with_ws {
            if line_index == 1 {
                return Err(invalid("malformed MIME header initial line"));
            }
            if !line.iter().copied().all(valid_header_value_byte) {
                self.pending_err
                    .get_or_insert("malformed MIME header value");
            }
            return Ok(());
        }
        if let Some(msg) = self.pending_err.take() {
            return Err(invalid(msg));
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err(invalid("malformed MIME header: missing colon"));
        };
        let (name, rest) = line.split_at(colon);
        let value = rest.get(1..).unwrap_or_default();
        if let Err(msg) = validate_header_kv(name, value) {
            self.pending_err = Some(msg);
        }
        Ok(())
    }

    fn on_next_byte(&mut self, byte: u8) -> io::Result<()> {
        if byte != b' '
            && byte != b'\t'
            && let Some(msg) = self.pending_err.take()
        {
            return Err(invalid(msg));
        }
        Ok(())
    }

    fn reset(&mut self) {
        self.pending_err = None;
    }
}

pub(crate) struct ParsedRequestHead {
    pub(crate) method: Vec<u8>,
    pub(crate) first_connection: Option<Vec<u8>>,
    pub(crate) chunked_te: bool,
}

fn check_folded_header(
    kv: &[u8],
    host_headers: &mut usize,
    first_connection: &mut Option<Vec<u8>>,
    chunked_te: &mut bool,
) -> io::Result<()> {
    let Some(colon) = kv.iter().position(|&b| b == b':') else {
        return Err(invalid("malformed MIME header line"));
    };
    let (name, rest) = kv.split_at(colon);
    let raw_value = rest.get(1..).unwrap_or_default();
    validate_header_kv(name, raw_value).map_err(invalid)?;
    let value = trim_ows(raw_value, false);
    if name.eq_ignore_ascii_case(b"host") {
        *host_headers += 1;
    }
    if name.eq_ignore_ascii_case(b"connection") && first_connection.is_none() {
        *first_connection = Some(value.to_vec());
    }
    if name.eq_ignore_ascii_case(b"transfer-encoding") && contains_ascii_ci(value, b"chunked") {
        *chunked_te = true;
    }
    Ok(())
}

/// Validates a complete HTTP/1.x request head matching Go `http.ReadRequest`, folding
/// obs-fold continuation lines per `textproto.Reader.readContinuedLineSlice`.
pub(crate) fn parse_request_head(head: &[u8]) -> io::Result<ParsedRequestHead> {
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let request_line = lines.next().ok_or_else(|| invalid("empty HTTP request"))?;
    let method = validate_request_line(request_line)?.to_vec();

    let mut host_headers = 0usize;
    let mut first_connection: Option<Vec<u8>> = None;
    let mut chunked_te = false;
    let mut current: Option<Vec<u8>> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            let Some(buf) = current.as_mut() else {
                return Err(invalid("malformed MIME header initial line"));
            };
            buf.push(b' ');
            buf.extend_from_slice(trim_ows(line, true));
            continue;
        }
        if let Some(prev) = current.take() {
            check_folded_header(
                &prev,
                &mut host_headers,
                &mut first_connection,
                &mut chunked_te,
            )?;
        }
        if !line.contains(&b':') {
            return Err(invalid("malformed MIME header: missing colon"));
        }
        current = Some(trim_ows(line, true).to_vec());
    }
    if let Some(prev) = current.take() {
        check_folded_header(
            &prev,
            &mut host_headers,
            &mut first_connection,
            &mut chunked_te,
        )?;
    }
    if host_headers > 1 {
        return Err(invalid("too many Host headers"));
    }
    Ok(ParsedRequestHead {
        method,
        first_connection,
        chunked_te,
    })
}
