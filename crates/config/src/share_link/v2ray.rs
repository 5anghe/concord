use std::collections::HashMap;

use serde_json::{Value, json};

use super::decode::{into_map, parse_go_bool, split_alpn, text, truthy};
use super::urlx::{Link, parse_query, try_decode_base64, unique_name};
use crate::Map;
use crate::error::{ConfigError, Result};

const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/65.0.3325.162 Safari/537.36";

fn http_opts(path: &str, host: &str, method: &str) -> Value {
    let mut headers = Map::new();
    if !host.is_empty() {
        headers.insert("Host".into(), json!([host]));
    }
    let mut opts = Map::new();
    opts.insert(
        "path".into(),
        json!([if path.is_empty() { "/" } else { path }]),
    );
    if !method.is_empty() {
        opts.insert("method".into(), text(method));
    }
    opts.insert("headers".into(), Value::Object(headers));
    Value::Object(opts)
}

fn h2_opts(path: &str, host: &str) -> Value {
    let mut opts = into_map(json!({
        "path": if path.is_empty() { "/" } else { path },
    }));
    if !host.is_empty() {
        opts.insert("host".into(), json!([host]));
    }
    Value::Object(opts)
}

fn apply_ws_early_data(opts: &mut Map, network: &str, early: i64) {
    if network == "ws" {
        opts.insert("max-early-data".into(), json!(early));
        opts.insert(
            "early-data-header-name".into(),
            text("Sec-WebSocket-Protocol"),
        );
    } else {
        opts.insert("v2ray-http-upgrade-fast-open".into(), Value::Bool(true));
    }
}

pub(super) fn decode_trojan(
    scheme: &str,
    line: &str,
    names: &mut HashMap<String, u32>,
    out: &mut Vec<Map>,
) {
    let Some(link) = Link::parse(line) else {
        return;
    };
    let mut map = into_map(json!({
        "name": unique_name(names, &link.fragment),
        "type": scheme,
        "server": link.host,
        "port": link.port,
        "password": link.username(),
        "udp": true,
        "skip-cert-verify": truthy(link.get("allowInsecure")),
    }));
    if !link.get("sni").is_empty() {
        map.insert("sni".into(), text(link.get("sni")));
    }
    if !link.get("alpn").is_empty() {
        map.insert("alpn".into(), split_alpn(link.get("alpn")));
    }
    let network = link.get("type").to_lowercase();
    if !network.is_empty() {
        map.insert("network".into(), text(&network));
    }
    match network.as_str() {
        "ws" | "httpupgrade" => {
            map.insert(
                "ws-opts".into(),
                json!({"path": link.get("path"), "headers": {"User-Agent": USER_AGENT}}),
            );
        }
        "grpc" => {
            map.insert(
                "grpc-opts".into(),
                json!({"grpc-service-name": link.get("serviceName")}),
            );
        }
        _ => {}
    }
    let fingerprint = if link.get("fp").is_empty() {
        "chrome"
    } else {
        link.get("fp")
    };
    map.insert("client-fingerprint".into(), text(fingerprint));
    if !link.get("pcs").is_empty() {
        map.insert("fingerprint".into(), text(link.get("pcs")));
    }
    out.push(map);
}

pub(super) fn decode_vless(
    scheme: &str,
    line: &str,
    names: &mut HashMap<String, u32>,
    out: &mut Vec<Map>,
) {
    let Some(mut link) = Link::parse(line) else {
        return;
    };
    if let Some(decoded) = try_decode_base64(&link.host).and_then(|b| String::from_utf8(b).ok()) {
        link.host = decoded;
    }
    let mut map = Map::new();
    if v_share_link(names, &link, scheme, &mut map).is_err() {
        return;
    }
    if !link.get("flow").is_empty() {
        map.insert("flow".into(), text(&link.get("flow").to_lowercase()));
    }
    if !link.get("encryption").is_empty() {
        map.insert("encryption".into(), text(link.get("encryption")));
    }
    out.push(map);
}

fn v_share_link(
    names: &mut HashMap<String, u32>,
    link: &Link,
    scheme: &str,
    proxy: &mut Map,
) -> Result<()> {
    proxy.insert("name".into(), text(&unique_name(names, &link.fragment)));
    if link.host.is_empty() {
        return Err(ConfigError::new("url.Hostname() is empty"));
    }
    if link.port.is_empty() {
        return Err(ConfigError::new("url.Port() is empty"));
    }
    proxy.insert("type".into(), text(scheme));
    proxy.insert("server".into(), text(&link.host));
    proxy.insert("port".into(), text(&link.port));
    proxy.insert("uuid".into(), text(link.username()));
    proxy.insert("udp".into(), Value::Bool(true));
    let security = link.get("security").to_lowercase();
    if security.ends_with("tls") || security == "reality" {
        proxy.insert("tls".into(), Value::Bool(true));
        let fingerprint = if link.get("fp").is_empty() {
            "chrome"
        } else {
            link.get("fp")
        };
        proxy.insert("client-fingerprint".into(), text(fingerprint));
        if !link.get("alpn").is_empty() {
            proxy.insert("alpn".into(), split_alpn(link.get("alpn")));
        }
        if !link.get("pcs").is_empty() {
            proxy.insert("fingerprint".into(), text(link.get("pcs")));
        }
    }
    if !link.get("sni").is_empty() {
        proxy.insert("servername".into(), text(link.get("sni")));
    }
    if !link.get("pbk").is_empty() {
        let mut reality =
            into_map(json!({"public-key": link.get("pbk"), "short-id": link.get("sid")}));
        if let Some(enabled) = parse_go_bool(link.get("support-x25519mlkem768")) {
            reality.insert("support-x25519mlkem768".into(), Value::Bool(enabled));
        }
        proxy.insert("reality-opts".into(), Value::Object(reality));
    }
    match link.get("packetEncoding") {
        "none" => {}
        "packet" => {
            proxy.insert("packet-addr".into(), Value::Bool(true));
        }
        _ => {
            proxy.insert("xudp".into(), Value::Bool(true));
        }
    }
    let mut network = link.get("type").to_lowercase();
    if network.is_empty() {
        network = "tcp".into();
    }
    if network == "tcp" && link.get("headerType").to_lowercase() == "http" {
        network = "http".into();
    } else if network == "http" {
        network = "h2".into();
    }
    proxy.insert("network".into(), text(&network));
    apply_v_transport(proxy, link, &network)
}

fn apply_v_transport(proxy: &mut Map, link: &Link, network: &str) -> Result<()> {
    match network {
        "http" => {
            proxy.insert(
                "http-opts".into(),
                http_opts(link.get("path"), link.get("host"), link.get("method")),
            );
        }
        "h2" => {
            proxy.insert(
                "h2-opts".into(),
                h2_opts(link.get("path"), link.get("host")),
            );
        }
        "ws" | "httpupgrade" => {
            let mut opts = into_map(json!({
                "path": link.get("path"),
                "headers": {"User-Agent": USER_AGENT, "Host": link.get("host")},
            }));
            if !link.get("ed").is_empty() {
                let early: i64 = link
                    .get("ed")
                    .parse()
                    .map_err(|_| ConfigError::new("bad WebSocket max early data size"))?;
                apply_ws_early_data(&mut opts, network, early);
            }
            if !link.get("eh").is_empty() {
                opts.insert("early-data-header-name".into(), text(link.get("eh")));
            }
            proxy.insert("ws-opts".into(), Value::Object(opts));
        }
        "grpc" => {
            proxy.insert(
                "grpc-opts".into(),
                json!({"grpc-service-name": link.get("serviceName")}),
            );
        }
        "xhttp" => {
            let mut opts = Map::new();
            for (key, query) in [("path", "path"), ("host", "host"), ("mode", "mode")] {
                if !link.get(query).is_empty() {
                    opts.insert(key.into(), text(link.get(query)));
                }
            }
            if let Ok(Value::Object(extra)) = serde_json::from_str::<Value>(link.get("extra")) {
                super::xhttp::apply_extra(&extra, &mut opts);
            }
            proxy.insert("xhttp-opts".into(), Value::Object(opts));
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn decode_vmess(
    scheme: &str,
    body: &str,
    line: &str,
    names: &mut HashMap<String, u32>,
    out: &mut Vec<Map>,
) {
    let Some(decoded) = try_decode_base64(body) else {
        decode_vmess_url(scheme, line, names, out);
        return;
    };
    let Ok(Value::Object(values)) = serde_json::from_slice::<Value>(&decoded) else {
        return;
    };
    let Some(Value::String(ps)) = values.get("ps") else {
        return;
    };
    let mut vmess = Map::new();
    vmess.insert("name".into(), text(&unique_name(names, ps)));
    vmess.insert("type".into(), text(scheme));
    vmess.insert(
        "server".into(),
        values.get("add").cloned().unwrap_or(Value::Null),
    );
    vmess.insert(
        "port".into(),
        values.get("port").cloned().unwrap_or(Value::Null),
    );
    vmess.insert(
        "uuid".into(),
        values.get("id").cloned().unwrap_or(Value::Null),
    );
    vmess.insert(
        "alterId".into(),
        values.get("aid").cloned().unwrap_or(json!(0)),
    );
    vmess.insert("udp".into(), Value::Bool(true));
    vmess.insert("xudp".into(), Value::Bool(true));
    vmess.insert("tls".into(), Value::Bool(false));
    vmess.insert("skip-cert-verify".into(), Value::Bool(false));
    let str_of = |key: &str| {
        values
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let cipher = str_of("scy");
    vmess.insert(
        "cipher".into(),
        text(if cipher.is_empty() { "auto" } else { &cipher }),
    );
    let sni = str_of("sni");
    if !sni.is_empty() {
        vmess.insert("servername".into(), text(&sni));
    }
    let mut network = String::new();
    if let Some(Value::String(net)) = values.get("net") {
        network = net.to_lowercase();
        if values.get("type").and_then(Value::as_str) == Some("http") {
            network = "http".into();
        } else if network == "http" {
            network = "h2".into();
        }
        vmess.insert("network".into(), text(&network));
    }
    if let Some(Value::String(tls)) = values.get("tls") {
        if tls.to_lowercase().ends_with("tls") {
            vmess.insert("tls".into(), Value::Bool(true));
        }
        if let Some(Value::String(alpn)) = values.get("alpn") {
            vmess.insert("alpn".into(), split_alpn(alpn));
        }
    }
    apply_vmess_transport(
        &mut vmess,
        &values,
        &network,
        &str_of("host"),
        &str_of("path"),
    );
    out.push(vmess);
}

fn decode_vmess_url(
    scheme: &str,
    line: &str,
    names: &mut HashMap<String, u32>,
    out: &mut Vec<Map>,
) {
    let Some(link) = Link::parse(line) else {
        return;
    };
    let mut map = Map::new();
    if v_share_link(names, &link, scheme, &mut map).is_err() {
        return;
    }
    map.insert("alterId".into(), json!(0));
    let cipher = if link.get("encryption").is_empty() {
        "auto"
    } else {
        link.get("encryption")
    };
    map.insert("cipher".into(), text(cipher));
    out.push(map);
}

fn apply_vmess_transport(vmess: &mut Map, values: &Map, network: &str, host: &str, path: &str) {
    match network {
        "http" => {
            vmess.insert("http-opts".into(), http_opts(path, host, ""));
        }
        "h2" => {
            vmess.insert("h2-opts".into(), h2_opts(path, host));
        }
        "ws" | "httpupgrade" => {
            let mut headers = Map::new();
            let mut opts = into_map(json!({"path": "/"}));
            if !host.is_empty() {
                headers.insert("Host".into(), text(host));
            }
            if !path.is_empty() {
                apply_vmess_ws_path(&mut opts, network, path);
            }
            opts.insert("headers".into(), Value::Object(headers));
            vmess.insert("ws-opts".into(), Value::Object(opts));
        }
        "grpc" => {
            vmess.insert(
                "grpc-opts".into(),
                json!({"grpc-service-name": values.get("path").cloned().unwrap_or(Value::Null)}),
            );
        }
        _ => {}
    }
}

fn apply_vmess_ws_path(opts: &mut Map, network: &str, path: &str) {
    let mut final_path = path.to_string();
    if let Some((base, query)) = path.split_once('?')
        && let Some(pairs) = parse_query(query)
    {
        let early = pairs
            .iter()
            .find(|(k, _)| k == "ed")
            .map(|(_, v)| v.clone());
        if let Some(early) = early.filter(|e| !e.is_empty())
            && let Ok(size) = early.parse::<i64>()
        {
            apply_ws_early_data(opts, network, size);
            let rest: Vec<String> = pairs
                .iter()
                .filter(|(k, _)| k != "ed")
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            final_path = if rest.is_empty() {
                base.to_string()
            } else {
                format!("{base}?{}", rest.join("&"))
            };
        }
        if let Some((_, header)) = pairs.iter().find(|(k, v)| k == "eh" && !v.is_empty()) {
            opts.insert("early-data-header-name".into(), text(header));
        }
    }
    opts.insert("path".into(), text(&final_path));
}
