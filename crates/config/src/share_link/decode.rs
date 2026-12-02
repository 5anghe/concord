use std::collections::HashMap;

use serde_json::{Value, json};

use super::plain_url;
use super::shadowsocks::{decode_ss, decode_ssr};
use super::urlx::{Link, decode_base64_std, decode_base64_url, unique_name};
use super::v2ray::{decode_trojan, decode_vless, decode_vmess};
use crate::Map;
use crate::error::{ConfigError, Result};

pub fn decode_subscription_text(text: &str) -> Result<Vec<Map>> {
    let trimmed = text.trim_matches(['\r', '\n', ' ']);
    let data = match decode_base64_std(trimmed).or_else(|| decode_base64_url(trimmed)) {
        Some(bytes) if !text.contains("://") => {
            String::from_utf8(bytes).unwrap_or_else(|_| text.to_string())
        }
        _ => text.to_string(),
    };
    let mut proxies = Vec::new();
    let mut names: HashMap<String, u32> = HashMap::new();
    for raw in data.split('\n') {
        let line = raw.trim_end_matches([' ', '\r']);
        if line.is_empty() {
            continue;
        }
        let Some((scheme, body)) = line.split_once("://") else {
            continue;
        };
        decode_line(
            &scheme.to_ascii_lowercase(),
            body,
            line,
            &mut names,
            &mut proxies,
        );
    }
    if proxies.is_empty() {
        return Err(ConfigError::new(
            "convert v2ray subscribe error: format invalid",
        ));
    }
    Ok(proxies)
}

pub fn decode_link_line(line: &str) -> Result<Vec<Map>> {
    decode_subscription_text(line)
}

pub(super) fn text(value: &str) -> Value {
    Value::String(value.to_string())
}

pub(super) fn parse_go_bool(value: &str) -> Option<bool> {
    match value {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

pub(super) fn truthy(value: &str) -> bool {
    parse_go_bool(value) == Some(true)
}

pub(super) fn split_alpn(value: &str) -> Value {
    Value::Array(value.split(',').map(text).collect())
}

pub(super) fn into_map(value: Value) -> Map {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn decode_line(
    scheme: &str,
    body: &str,
    line: &str,
    names: &mut HashMap<String, u32>,
    out: &mut Vec<Map>,
) {
    match scheme {
        "hysteria" => decode_hysteria(scheme, line, names, out),
        "hysteria2" | "hy2" | "hysteria2+realm" | "hy2+realm" => {
            decode_hysteria2(scheme, line, names, out);
        }
        "tuic" => decode_tuic(scheme, line, names, out),
        "trojan" => decode_trojan(scheme, line, names, out),
        "vless" => decode_vless(scheme, line, names, out),
        "vmess" => decode_vmess(scheme, body, line, names, out),
        "ss" => decode_ss(scheme, line, names, out),
        "ssr" => decode_ssr(scheme, body, names, out),
        "socks" | "socks5" | "socks5h" | "http" | "https" => {
            decode_socks_http(scheme, line, names, out);
        }
        "anytls" => plain_url::anytls(line, names, out),
        "naive+https" | "naive+quic" => plain_url::naive(scheme, line, names, out),
        "mierus" => decode_mieru(line, names, out),
        _ => {}
    }
}

fn decode_hysteria(scheme: &str, line: &str, names: &mut HashMap<String, u32>, out: &mut Vec<Map>) {
    let Some(link) = Link::parse(line) else {
        return;
    };
    let up = if link.get("up").is_empty() {
        link.get("upmbps")
    } else {
        link.get("up")
    };
    let down = if link.get("down").is_empty() {
        link.get("downmbps")
    } else {
        link.get("down")
    };
    let mut map = into_map(json!({
        "name": unique_name(names, &link.fragment),
        "type": scheme,
        "server": link.host,
        "port": link.port,
        "sni": link.get("peer"),
        "obfs": link.get("obfs"),
    }));
    if !link.get("alpn").is_empty() {
        map.insert("alpn".into(), split_alpn(link.get("alpn")));
    }
    map.insert("auth_str".into(), text(link.get("auth")));
    map.insert("protocol".into(), text(link.get("protocol")));
    map.insert("down".into(), text(down));
    map.insert("up".into(), text(up));
    map.insert(
        "skip-cert-verify".into(),
        Value::Bool(truthy(link.get("insecure"))),
    );
    out.push(map);
}

fn decode_hysteria2(
    scheme: &str,
    line: &str,
    names: &mut HashMap<String, u32>,
    out: &mut Vec<Map>,
) {
    let realm = scheme.ends_with("+realm");
    let (hop_line, ports) = split_hysteria2_ports(line);
    let Some(link) = Link::parse(&hop_line) else {
        return;
    };
    let mut map = into_map(json!({
        "name": unique_name(names, &link.fragment),
        "type": "hysteria2",
        "server": link.host,
        "port": if link.port.is_empty() { "443".to_string() } else { link.port.clone() },
    }));
    if !ports.is_empty() {
        map.insert("ports".into(), text(&ports));
    }
    map.insert("obfs".into(), text(link.get("obfs")));
    map.insert("obfs-password".into(), text(link.get("obfs-password")));
    map.insert("sni".into(), text(link.get("sni")));
    map.insert(
        "skip-cert-verify".into(),
        Value::Bool(truthy(link.get("insecure"))),
    );
    if !link.get("alpn").is_empty() {
        map.insert("alpn".into(), split_alpn(link.get("alpn")));
    }
    map.insert("fingerprint".into(), text(link.get("pinSHA256")));
    map.insert("down".into(), text(link.get("down")));
    map.insert("up".into(), text(link.get("up")));
    if realm {
        let token = link.user.clone().unwrap_or_default();
        let realm_id = super::urlx::unescape(link.path.trim_start_matches('/'));
        let host = if link.port.is_empty() {
            link.host.clone()
        } else {
            format!("{}:{}", link.host, link.port)
        };
        let stun: Vec<Value> = link.all("stun").into_iter().map(text).collect();
        let mut opts = into_map(json!({"enable": true, "server-url": format!("https://{host}")}));
        if !token.is_empty() {
            opts.insert("token".into(), text(&token));
        }
        if !realm_id.is_empty() {
            opts.insert("realm-id".into(), text(&realm_id));
        }
        if !stun.is_empty() {
            opts.insert("stun-servers".into(), Value::Array(stun));
        }
        map.insert("realm-opts".into(), Value::Object(opts));
        if !link.get("auth").is_empty() {
            map.insert("password".into(), text(link.get("auth")));
        }
    } else if let Some(auth) = link.user.as_deref().filter(|a| !a.is_empty()) {
        let auth = match &link.password {
            Some(password) => format!("{auth}:{password}"),
            None => auth.to_string(),
        };
        map.insert("password".into(), text(&auth));
    }
    out.push(map);
}

fn decode_tuic(scheme: &str, line: &str, names: &mut HashMap<String, u32>, out: &mut Vec<Map>) {
    let Some(link) = Link::parse(line) else {
        return;
    };
    let mut map = into_map(json!({
        "name": unique_name(names, &link.fragment),
        "type": scheme,
        "server": link.host,
        "port": link.port,
        "udp": true,
    }));
    match &link.password {
        Some(password) => {
            map.insert("uuid".into(), text(link.username()));
            map.insert("password".into(), text(password));
        }
        None => {
            map.insert("token".into(), text(link.username()));
        }
    }
    if !link.get("congestion_control").is_empty() {
        map.insert(
            "congestion-controller".into(),
            text(link.get("congestion_control")),
        );
    }
    if !link.get("alpn").is_empty() {
        map.insert("alpn".into(), split_alpn(link.get("alpn")));
    }
    if !link.get("sni").is_empty() {
        map.insert("sni".into(), text(link.get("sni")));
    }
    if link.get("disable_sni") == "1" {
        map.insert("disable-sni".into(), Value::Bool(true));
    }
    if !link.get("udp_relay_mode").is_empty() {
        map.insert("udp-relay-mode".into(), text(link.get("udp_relay_mode")));
    }
    out.push(map);
}

fn decode_socks_http(
    scheme: &str,
    line: &str,
    names: &mut HashMap<String, u32>,
    out: &mut Vec<Map>,
) {
    let Some(link) = Link::parse(line) else {
        return;
    };
    if link.host.is_empty() || link.port.is_empty() {
        return;
    }
    let remarks = if link.fragment.is_empty() {
        format!("{}:{}", link.host, link.port)
    } else {
        link.fragment.clone()
    };
    let (mut username, mut password) = (String::new(), String::new());
    if let Some(user) = &link.user {
        let encoded = match &link.password {
            Some(pass) => format!("{user}:{pass}"),
            None => user.clone(),
        };
        let decoded = decode_base64_std(&encoded)
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or(encoded);
        let parts: Vec<&str> = decoded.split(':').collect();
        username = parts.first().copied().unwrap_or_default().to_string();
        if parts.len() == 2 {
            password = parts.get(1).copied().unwrap_or_default().to_string();
        }
    }
    let kind = if matches!(scheme, "http" | "https") {
        "http"
    } else {
        "socks5"
    };
    let mut map = into_map(json!({
        "name": unique_name(names, &remarks),
        "type": kind,
        "server": link.host,
        "port": link.port,
        "username": username,
        "password": password,
        "skip-cert-verify": true,
    }));
    if scheme == "https" {
        map.insert("tls".into(), Value::Bool(true));
    }
    out.push(map);
}

fn split_hysteria2_ports(line: &str) -> (String, String) {
    let Some(at) = line.find("://") else {
        return (line.to_string(), String::new());
    };
    let (head, rest) = line.split_at(at + 3);
    let (auth, tail) = match rest.find(['/', '?', '#']) {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let (userinfo, auth) = match auth.rfind('@') {
        Some(i) => auth.split_at(i + 1),
        None => ("", auth),
    };
    if auth.contains(']') {
        return (line.to_string(), String::new());
    }
    let Some(colon) = auth.rfind(':') else {
        return (line.to_string(), String::new());
    };
    let (host, ports) = auth.split_at(colon);
    let ports = ports.trim_start_matches(':');
    if !ports.contains([',', '-']) {
        return (line.to_string(), String::new());
    }
    let first = ports.split([',', '-']).next().unwrap_or_default();
    if first.is_empty() {
        return (line.to_string(), String::new());
    }
    (
        format!("{head}{userinfo}{host}:{first}{tail}"),
        ports.to_string(),
    )
}

fn decode_mieru(line: &str, names: &mut HashMap<String, u32>, out: &mut Vec<Map>) {
    let Some(link) = Link::parse(line) else {
        return;
    };
    if link.host.is_empty() {
        return;
    }
    let mut base = link.fragment.clone();
    if base.is_empty() {
        base = link.get("profile").to_string();
    }
    if base.is_empty() {
        base = link.host.clone();
    }
    let ports = link.all("port");
    let protocols = link.all("protocol");
    if ports.is_empty() || ports.len() != protocols.len() {
        return;
    }
    for (port, protocol) in ports.iter().zip(&protocols) {
        let mut map = into_map(json!({
            "name": unique_name(names, &format!("{base}:{port}/{protocol}")),
            "type": "mieru",
            "server": link.host,
            "transport": protocol,
            "udp": true,
            "username": link.username(),
            "password": link.password.clone().unwrap_or_default(),
        }));
        if port.contains('-') {
            map.insert("port-range".into(), text(port));
        } else {
            match port.parse::<i64>() {
                Ok(number) => {
                    map.insert("port".into(), json!(number));
                }
                Err(_) => continue,
            }
        }
        for (key, query) in [
            ("multiplexing", "multiplexing"),
            ("handshake-mode", "handshake-mode"),
            ("traffic-pattern", "traffic-pattern"),
        ] {
            if !link.get(query).is_empty() {
                map.insert(key.into(), text(link.get(query)));
            }
        }
        out.push(map);
    }
}
