use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::super::config::{
    PLACEMENT_AUTO, PLACEMENT_BODY, PLACEMENT_COOKIE, PLACEMENT_HEADER, PLACEMENT_PATH,
    PLACEMENT_QUERY, PLACEMENT_QUERY_IN_HEADER, Range,
};
use super::super::h1::RequestFraming;
use super::super::padding;
use crate::http1::{percent_decode, query_unescape};

#[derive(Clone, Debug)]
pub(crate) struct ResolvedConfig {
    pub host: String,
    pub path: String,
    pub mode: Mode,
    pub x_padding_bytes: Range,
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: String,
    pub x_padding_method: String,
    pub session_placement: String,
    pub session_key: String,
    pub seq_placement: String,
    pub seq_key: String,
    pub uplink_data_placement: String,
    pub uplink_data_key: String,
    pub no_sse_header: bool,
    pub sc_stream_up_server_secs: Range,
    pub sc_max_each_post_bytes: Range,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Auto,
    StreamUp,
    StreamOne,
    PacketUp,
}

impl Mode {
    pub(crate) fn allow_stream_one(self) -> bool {
        matches!(self, Mode::Auto | Mode::StreamOne | Mode::StreamUp)
    }

    pub(crate) fn allow_session_download(self) -> bool {
        matches!(self, Mode::Auto | Mode::StreamUp | Mode::PacketUp)
    }

    pub(crate) fn allow_stream_up_upload(self) -> bool {
        matches!(self, Mode::Auto | Mode::StreamUp)
    }

    pub(crate) fn allow_packet_up_upload(self) -> bool {
        matches!(self, Mode::Auto | Mode::PacketUp)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedHead {
    pub method: String,
    pub decoded_path: String,
    pub raw_query: String,
    pub host: String,
    pub headers: Vec<(String, String)>,
    pub framing: RequestFraming,
    pub expect_continue: bool,
    pub keep_alive: bool,
}

impl ParsedHead {
    pub(crate) fn view(&self) -> RequestView<'_> {
        RequestView {
            method: &self.method,
            decoded_path: &self.decoded_path,
            raw_query: &self.raw_query,
            host: &self.host,
            headers: &self.headers,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct RequestView<'a> {
    pub method: &'a str,
    pub decoded_path: &'a str,
    pub raw_query: &'a str,
    pub host: &'a str,
    pub headers: &'a [(String, String)],
}

impl<'a> RequestView<'a> {
    pub(crate) fn header(&self, name: &str) -> Option<&'a str> {
        header_first(self.headers, name)
    }

    pub(crate) fn cookie(&self, name: &str) -> Option<&'a str> {
        cookie_value(self.headers, name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeadError {
    BadRequest,
    NotImplemented,
}

struct HeaderSummary {
    headers: Vec<(String, String)>,
    host: Option<String>,
    framing: RequestFraming,
    expect_continue: bool,
    keep_alive: bool,
}

fn parse_header_lines<'a>(
    lines: impl Iterator<Item = &'a str>,
    http10: bool,
) -> Result<HeaderSummary, HeadError> {
    let mut headers = Vec::new();
    let mut host: Option<String> = None;
    let mut host_count = 0usize;
    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    let mut has_te = false;
    let mut expect_continue = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;

    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            return Err(HeadError::BadRequest);
        }
        let (name, value) = line.split_once(':').ok_or(HeadError::BadRequest)?;
        if !is_token(name) {
            return Err(HeadError::BadRequest);
        }
        let value = value.trim_matches([' ', '\t']);
        if has_invalid_header_chars(value) {
            return Err(HeadError::BadRequest);
        }
        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 && !http10 {
                return Err(HeadError::BadRequest);
            }
            host = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length = parse_content_length(content_length, value)?;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = parse_transfer_encoding(has_te, value)?;
            has_te = true;
        } else if name.eq_ignore_ascii_case("connection") {
            for token in value.split(',').map(str::trim) {
                if token.eq_ignore_ascii_case("close") {
                    conn_close = true;
                } else if token.eq_ignore_ascii_case("keep-alive") {
                    conn_keep_alive = true;
                }
            }
        } else if name.eq_ignore_ascii_case("expect") && value.eq_ignore_ascii_case("100-continue")
        {
            expect_continue = true;
        }
        headers.push((name.to_string(), value.to_string()));
    }

    if has_te && content_length.is_some() {
        return Err(HeadError::BadRequest);
    }
    let framing = if chunked {
        RequestFraming::Chunked
    } else if let Some(len) = content_length {
        RequestFraming::Length(len)
    } else {
        RequestFraming::Empty
    };
    let keep_alive = if http10 {
        conn_keep_alive && !conn_close
    } else {
        !conn_close
    };
    Ok(HeaderSummary {
        headers,
        host,
        framing,
        expect_continue,
        keep_alive,
    })
}

fn parse_content_length(current: Option<u64>, value: &str) -> Result<Option<u64>, HeadError> {
    let item = value.trim();
    if item.is_empty() || !item.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HeadError::BadRequest);
    }
    let parsed = item.parse::<u64>().map_err(|_| HeadError::BadRequest)?;
    if let Some(prev) = current
        && prev != parsed
    {
        return Err(HeadError::BadRequest);
    }
    Ok(Some(parsed))
}

fn parse_transfer_encoding(has_prev: bool, value: &str) -> Result<bool, HeadError> {
    if has_prev {
        return Err(HeadError::NotImplemented);
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(HeadError::BadRequest);
    }
    if trimmed.eq_ignore_ascii_case("chunked") {
        Ok(true)
    } else {
        Err(HeadError::NotImplemented)
    }
}

pub(crate) fn parse_h1_head(raw: &[u8]) -> Result<ParsedHead, HeadError> {
    let text = std::str::from_utf8(raw).map_err(|_| HeadError::BadRequest)?;
    let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let request_line = lines.next().ok_or(HeadError::BadRequest)?;
    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .filter(|m| is_token(m))
        .ok_or(HeadError::BadRequest)?;
    let target = parts
        .next()
        .filter(|t| !t.is_empty())
        .ok_or(HeadError::BadRequest)?;
    let version = parts.next().ok_or(HeadError::BadRequest)?;
    if parts.next().is_some() {
        return Err(HeadError::BadRequest);
    }
    let http10 = match version {
        "HTTP/1.1" => false,
        "HTTP/1.0" => true,
        _ => return Err(HeadError::BadRequest),
    };
    let (target_host, raw_path, raw_query) = split_request_target(target)?;
    let decoded_bytes = percent_decode(raw_path).map_err(|_| HeadError::BadRequest)?;
    let decoded_path = String::from_utf8_lossy(&decoded_bytes).into_owned();
    let summary = parse_header_lines(lines, http10)?;
    if !http10 && summary.host.is_none() {
        return Err(HeadError::BadRequest);
    }
    let host = target_host.or(summary.host).unwrap_or_default();
    Ok(ParsedHead {
        method: method.to_string(),
        decoded_path,
        raw_query: raw_query.to_string(),
        host,
        headers: summary.headers,
        framing: summary.framing,
        expect_continue: summary.expect_continue,
        keep_alive: summary.keep_alive,
    })
}

fn strip_http_scheme(target: &str) -> Option<&str> {
    if target
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        return target.get(7..);
    }
    if target
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        return target.get(8..);
    }
    None
}

fn split_request_target(target: &str) -> Result<(Option<String>, &str, &str), HeadError> {
    if has_ctl(target) {
        return Err(HeadError::BadRequest);
    }
    let target = target.split('#').next().unwrap_or(target);
    if target == "*" {
        return Ok((None, "*", ""));
    }
    let (host, rest) = if let Some(after) = strip_http_scheme(target) {
        match after.find('/') {
            Some(pos) => {
                let (h, p) = after.split_at_checked(pos).ok_or(HeadError::BadRequest)?;
                if h.is_empty() {
                    return Err(HeadError::BadRequest);
                }
                (Some(h.to_string()), p)
            }
            None => match after.find('?') {
                Some(pos) => {
                    let (h, q) = after.split_at_checked(pos).ok_or(HeadError::BadRequest)?;
                    if h.is_empty() {
                        return Err(HeadError::BadRequest);
                    }
                    return Ok((Some(h.to_string()), "/", q.strip_prefix('?').unwrap_or("")));
                }
                None => {
                    if after.is_empty() {
                        return Err(HeadError::BadRequest);
                    }
                    return Ok((Some(after.to_string()), "/", ""));
                }
            },
        }
    } else {
        if !target.starts_with('/') {
            return Err(HeadError::BadRequest);
        }
        (None, target)
    };
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    Ok((host, path, query))
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
            )
        })
}

fn has_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn has_invalid_header_chars(s: &str) -> bool {
    s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

pub(crate) fn header_first<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(crate) fn cookie_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    if name.is_empty() {
        return None;
    }
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for part in v.split(';') {
            let part = part.trim();
            if let Some((ck, cv)) = part.split_once('=')
                && ck.trim() == name
            {
                let mut val = cv.trim();
                if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                    val = val.get(1..val.len() - 1).unwrap_or(val);
                }
                return Some(val);
            }
        }
    }
    None
}

pub(crate) fn query_get(raw_query: &str, key: &str) -> Option<String> {
    if raw_query.is_empty() || key.is_empty() {
        return None;
    }
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let Ok(k_bytes) = query_unescape(raw_k) else {
            continue;
        };
        if k_bytes != key.as_bytes() {
            continue;
        }
        let Ok(v_bytes) = query_unescape(raw_v) else {
            continue;
        };
        return Some(String::from_utf8_lossy(&v_bytes).into_owned());
    }
    None
}

/// Returns `None` if `raw_url` is malformed (contains ASCII control chars), `Some(val)`
/// with the query parameter when the URL parses cleanly.
fn url_query_get(raw_url: &str, key: &str) -> Option<String> {
    if has_ctl(raw_url) {
        return None;
    }
    let without_frag = raw_url.split('#').next().unwrap_or(raw_url);
    let (_, query) = without_frag.split_once('?').unwrap_or((without_frag, ""));
    Some(query_get(query, key).unwrap_or_default())
}

pub(crate) fn equal_host(a: &str, b: &str) -> bool {
    let a = a.to_ascii_lowercase();
    let b = b.to_ascii_lowercase();
    let ah = strip_host_port(&a);
    let bh = strip_host_port(&b);
    ah == bh
}

/// Matches Go's `net.SplitHostPort` fallback in `equalHost`: strips `:port` only when valid.
fn strip_host_port(hostport: &str) -> &str {
    if let Some(rest) = hostport.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once("]:")
            && !after.contains(':')
        {
            return host;
        }
        return hostport;
    }
    if let Some((host, port)) = hostport.rsplit_once(':')
        && !host.contains(':')
        && !port.contains(['[', ']'])
    {
        return host;
    }
    hostport
}

pub(crate) fn extract_x_padding(req: &RequestView<'_>, cfg: &ResolvedConfig) -> String {
    if !cfg.x_padding_obfs_mode {
        if let Some(referer) = req.header("Referer").filter(|r| !r.is_empty()) {
            if let Some(val) = url_query_get(referer, "x_padding") {
                return val;
            }
        } else {
            return query_get(req.raw_query, "x_padding").unwrap_or_default();
        }
    }
    let key = &cfg.x_padding_key;
    let header = &cfg.x_padding_header;
    if let Some(val) = req.cookie(key).filter(|v| !v.is_empty()) {
        return val.to_string();
    }
    if let Some(hv) = req.header(header).filter(|v| !v.is_empty()) {
        if cfg.x_padding_placement == PLACEMENT_HEADER {
            return hv.to_string();
        }
        if let Some(val) = url_query_get(hv, key) {
            return val;
        }
    }
    query_get(req.raw_query, key).unwrap_or_default()
}

pub(crate) fn extract_meta(req: &RequestView<'_>, cfg: &ResolvedConfig) -> (String, String) {
    let rest = req.decoded_path.strip_prefix(&cfg.path).unwrap_or_default();
    let subpath: Vec<&str> =
        if cfg.session_placement == PLACEMENT_PATH || cfg.seq_placement == PLACEMENT_PATH {
            rest.split('/').collect()
        } else {
            Vec::new()
        };
    let mut part = 0usize;
    let session_id = match cfg.session_placement.as_str() {
        PLACEMENT_PATH => {
            let v = subpath.get(part).copied().unwrap_or_default().to_string();
            if subpath.len() > part {
                part += 1;
            }
            v
        }
        PLACEMENT_QUERY => query_get(req.raw_query, &cfg.session_key).unwrap_or_default(),
        PLACEMENT_HEADER => req.header(&cfg.session_key).unwrap_or_default().to_string(),
        PLACEMENT_COOKIE => req.cookie(&cfg.session_key).unwrap_or_default().to_string(),
        _ => String::new(),
    };
    let seq_str = match cfg.seq_placement.as_str() {
        PLACEMENT_PATH => subpath.get(part).copied().unwrap_or_default().to_string(),
        PLACEMENT_QUERY => query_get(req.raw_query, &cfg.seq_key).unwrap_or_default(),
        PLACEMENT_HEADER => req.header(&cfg.seq_key).unwrap_or_default().to_string(),
        PLACEMENT_COOKIE => req.cookie(&cfg.seq_key).unwrap_or_default().to_string(),
        _ => String::new(),
    };
    (session_id, seq_str)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PayloadError {
    BadHeaderBase64,
    BadCookieBase64,
    TooLarge,
}

fn parse_canonical_index(suffix: &str) -> Option<usize> {
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if suffix.len() > 1 && suffix.starts_with('0') {
        return None;
    }
    suffix.parse::<usize>().ok()
}

fn decode_indexed_chunks(
    chunks: &HashMap<usize, &str>,
    max_b64: usize,
    stop_on_empty: bool,
    bad_err: PayloadError,
) -> Result<Vec<u8>, PayloadError> {
    let mut encoded = String::new();
    for idx in 0usize.. {
        let Some(&chunk) = chunks.get(&idx) else {
            break;
        };
        if stop_on_empty && chunk.is_empty() {
            break;
        }
        if encoded.len().saturating_add(chunk.len()) > max_b64 {
            return Err(PayloadError::TooLarge);
        }
        encoded.push_str(chunk);
    }
    URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| bad_err)
}

fn extract_indexed_header_payload(
    headers: &[(String, String)],
    key: &str,
    max_b64: usize,
) -> Result<Vec<u8>, PayloadError> {
    let prefix_len = key.len();
    let mut chunks: HashMap<usize, &str> = HashMap::new();
    for (name, val) in headers {
        let Some(head) = name.get(..prefix_len) else {
            continue;
        };
        if !head.eq_ignore_ascii_case(key) {
            continue;
        }
        let Some(rest) = name.get(prefix_len..) else {
            continue;
        };
        let Some(suffix) = rest.strip_prefix('-') else {
            continue;
        };
        if let Some(idx) = parse_canonical_index(suffix) {
            chunks.entry(idx).or_insert(val.as_str());
        }
    }
    decode_indexed_chunks(&chunks, max_b64, true, PayloadError::BadHeaderBase64)
}

fn extract_indexed_cookie_payload(
    headers: &[(String, String)],
    key: &str,
    max_b64: usize,
) -> Result<Vec<u8>, PayloadError> {
    let mut chunks: HashMap<usize, &str> = HashMap::new();
    for (name, val) in headers {
        if !name.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for pair in val.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            let k = k.trim();
            let Some(rest) = k.strip_prefix(key) else {
                continue;
            };
            let Some(suffix) = rest.strip_prefix('_') else {
                continue;
            };
            if let Some(idx) = parse_canonical_index(suffix) {
                chunks.entry(idx).or_insert(v.trim());
            }
        }
    }
    decode_indexed_chunks(&chunks, max_b64, false, PayloadError::BadCookieBase64)
}

pub(crate) fn extract_header_cookie_payload(
    req: &RequestView<'_>,
    cfg: &ResolvedConfig,
) -> Result<(Vec<u8>, Vec<u8>), PayloadError> {
    let max_bytes = cfg.sc_max_each_post_bytes.max;
    let max_b64 = max_bytes.saturating_mul(4) / 3 + 4;
    let placement = cfg.uplink_data_placement.as_str();
    let key = &cfg.uplink_data_key;

    let header_payload = if placement == PLACEMENT_AUTO || placement == PLACEMENT_HEADER {
        extract_indexed_header_payload(req.headers, key, max_b64)?
    } else {
        Vec::new()
    };

    let cookie_payload = if placement == PLACEMENT_AUTO || placement == PLACEMENT_COOKIE {
        extract_indexed_cookie_payload(req.headers, key, max_b64)?
    } else {
        Vec::new()
    };

    if header_payload.len().saturating_add(cookie_payload.len()) > max_bytes {
        return Err(PayloadError::TooLarge);
    }
    Ok((header_payload, cookie_payload))
}

pub(crate) const MAX_CORS_ECHO: usize = 512;

pub(crate) fn base_response_headers(
    req: &RequestView<'_>,
    cfg: &ResolvedConfig,
) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(6);
    let origin = req
        .header("Origin")
        .filter(|v| !v.is_empty() && v.len() <= MAX_CORS_ECHO)
        .unwrap_or("*");
    out.push((
        "Access-Control-Allow-Origin".to_string(),
        origin.to_string(),
    ));
    if cfg.session_placement == PLACEMENT_COOKIE
        || cfg.seq_placement == PLACEMENT_COOKIE
        || cfg.x_padding_placement == PLACEMENT_COOKIE
        || cfg.uplink_data_placement == PLACEMENT_COOKIE
    {
        out.push((
            "Access-Control-Allow-Credentials".to_string(),
            "true".to_string(),
        ));
    }
    if req.method == "OPTIONS" {
        let allow_methods = req
            .header("Access-Control-Request-Method")
            .filter(|v| !v.is_empty() && v.len() <= MAX_CORS_ECHO)
            .unwrap_or("*");
        out.push((
            "Access-Control-Allow-Methods".to_string(),
            allow_methods.to_string(),
        ));
        let allow_headers = req
            .header("Access-Control-Request-Headers")
            .filter(|v| !v.is_empty() && v.len() <= MAX_CORS_ECHO)
            .unwrap_or("*");
        out.push((
            "Access-Control-Allow-Headers".to_string(),
            allow_headers.to_string(),
        ));
    }
    out
}

pub(crate) fn append_response_padding(out: &mut Vec<(String, String)>, cfg: &ResolvedConfig) {
    let length = cfg.x_padding_bytes.rand();
    if cfg.x_padding_obfs_mode {
        let val = padding::generate(&cfg.x_padding_method, length);
        match cfg.x_padding_placement.as_str() {
            PLACEMENT_HEADER if !cfg.x_padding_header.is_empty() => {
                out.push((cfg.x_padding_header.clone(), val));
            }
            PLACEMENT_QUERY_IN_HEADER if !cfg.x_padding_header.is_empty() => {
                out.push((
                    cfg.x_padding_header.clone(),
                    format!("?{}={val}", cfg.x_padding_key),
                ));
            }
            PLACEMENT_COOKIE if !cfg.x_padding_key.is_empty() && !val.is_empty() => {
                out.push((
                    "Set-Cookie".to_string(),
                    format!("{}={val}; Path=/", cfg.x_padding_key),
                ));
            }
            _ => {}
        }
    } else {
        let val = padding::generate("", length);
        out.push(("X-Padding".to_string(), val));
    }
}

pub(crate) fn needs_body_payload(cfg: &ResolvedConfig) -> bool {
    matches!(
        cfg.uplink_data_placement.as_str(),
        PLACEMENT_AUTO | PLACEMENT_BODY
    )
}

#[cfg(feature = "fuzzing")]
pub fn fuzz_parse(data: &[u8]) {
    let Some((&flags, raw)) = data.split_first() else {
        return;
    };
    let placements = [
        PLACEMENT_PATH,
        PLACEMENT_QUERY,
        PLACEMENT_HEADER,
        PLACEMENT_COOKIE,
    ];
    let data_placements = [
        PLACEMENT_BODY,
        PLACEMENT_HEADER,
        PLACEMENT_COOKIE,
        PLACEMENT_AUTO,
    ];
    let pad_placements = [
        PLACEMENT_HEADER,
        PLACEMENT_QUERY_IN_HEADER,
        PLACEMENT_COOKIE,
        PLACEMENT_QUERY,
    ];
    let cfg = ResolvedConfig {
        host: if flags & 1 != 0 {
            "example.com".to_string()
        } else {
            String::new()
        },
        path: "/xh/".to_string(),
        mode: Mode::Auto,
        x_padding_bytes: Range { min: 10, max: 100 },
        x_padding_obfs_mode: flags & 2 != 0,
        x_padding_key: "pad".to_string(),
        x_padding_header: "X-Pad".to_string(),
        x_padding_placement: pad_placements
            .get(usize::from((flags >> 2) & 3))
            .copied()
            .unwrap_or(PLACEMENT_HEADER)
            .to_string(),
        x_padding_method: if flags & 16 != 0 {
            "tokenish".to_string()
        } else {
            "repeat-x".to_string()
        },
        session_placement: placements
            .get(usize::from((flags >> 5) & 3))
            .copied()
            .unwrap_or(PLACEMENT_PATH)
            .to_string(),
        session_key: "x_session".to_string(),
        seq_placement: placements
            .get(usize::from((flags >> 6) & 3))
            .copied()
            .unwrap_or(PLACEMENT_PATH)
            .to_string(),
        seq_key: "x_seq".to_string(),
        uplink_data_placement: data_placements
            .get(usize::from(flags & 3))
            .copied()
            .unwrap_or(PLACEMENT_BODY)
            .to_string(),
        uplink_data_key: "X-Data".to_string(),
        no_sse_header: flags & 128 != 0,
        sc_stream_up_server_secs: Range { min: 20, max: 80 },
        sc_max_each_post_bytes: Range {
            min: 65_536,
            max: 65_536,
        },
    };
    if let Ok(head) = parse_h1_head(raw) {
        let view = head.view();
        let _ = equal_host(view.host, &cfg.host);
        let pad = extract_x_padding(&view, &cfg);
        let _ = padding::is_valid(
            &pad,
            cfg.x_padding_bytes.min,
            cfg.x_padding_bytes.max,
            &cfg.x_padding_method,
        );
        let _ = extract_meta(&view, &cfg);
        let _ = extract_header_cookie_payload(&view, &cfg);
        append_response_padding(&mut base_response_headers(&view, &cfg), &cfg);
    }
}
