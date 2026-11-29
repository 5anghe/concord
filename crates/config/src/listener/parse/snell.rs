use super::{ANYTLS_SECURITY_KEYS, R, security_among, skip};
use crate::error::ConfigError;
use crate::lenient::Fields;
use crate::listener::{SimpleObfsMode, SnellServer};

pub(super) fn snell_server(f: &mut Fields<'_>) -> R<SnellServer> {
    f.require("psk");
    let psk = f.string("psk")?;
    if psk.is_empty() {
        return Err(ConfigError::new("snell inbound requires psk").into());
    }
    let version = match f.loose("version", 0)? {
        0 => 4u8,
        v @ 1..=6 => v as u8,
        other => return skip(format!("snell inbound version {other} is not supported")),
    };
    let mode = f.string("mode")?;
    if version != 6 && !mode.is_empty() {
        return skip("snell inbound mode is only supported on version 6");
    }
    let udp = f.opt_bool("udp")?.unwrap_or(true);
    let simple_obfs = match f.sub("obfs-opts")? {
        Some(mut opts) => {
            let obfs_mode = opts.string("mode")?;
            let _host = opts.string("host")?;
            opts.finish()?;
            match obfs_mode.as_str() {
                "" => None,
                "http" => Some(SimpleObfsMode::Http),
                "tls" => Some(SimpleObfsMode::Tls),
                other => return skip(format!("snell inbound obfs mode error: {other}")),
            }
        }
        None => None,
    };
    if version == 6 {
        if !(12..=255).contains(&psk.len()) {
            return skip("snell v6 psk length must be between 12 and 255 bytes");
        }
        if let Some(obfs_mode) = simple_obfs {
            let label = match obfs_mode {
                SimpleObfsMode::Http => "http",
                SimpleObfsMode::Tls => "tls",
            };
            return skip(format!(
                "snell inbound version 6 does not support obfs mode {label}"
            ));
        }
        if !matches!(mode.as_str(), "" | "default" | "unshaped" | "unsafe-raw") {
            return skip(format!("snell v6 unknown mode: {mode}"));
        }
    }
    let shadow_tls = security_among(f, &None, ANYTLS_SECURITY_KEYS)?;
    Ok(SnellServer {
        psk,
        version,
        mode,
        udp,
        simple_obfs,
        shadow_tls,
    })
}
