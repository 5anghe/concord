use super::super::XhttpServer;
use super::{R, skip};
use crate::lenient::Fields;

pub(super) fn xhttp(f: &mut Fields<'_>) -> R<Option<XhttpServer>> {
    let Some(mut o) = f.sub("xhttp-config")? else {
        return Ok(None);
    };
    let server = XhttpServer {
        path: o.string("path")?,
        host: o.string("host")?,
        mode: o.string("mode")?,
        x_padding_bytes: o.string("x-padding-bytes")?,
        x_padding_obfs_mode: o.boolean("x-padding-obfs-mode")?,
        x_padding_key: o.string("x-padding-key")?,
        x_padding_header: o.string("x-padding-header")?,
        x_padding_placement: o.string("x-padding-placement")?,
        x_padding_method: o.string("x-padding-method")?,
        uplink_http_method: o.string("uplink-http-method")?,
        session_placement: o.string("session-placement")?,
        session_key: o.string("session-key")?,
        seq_placement: o.string("seq-placement")?,
        seq_key: o.string("seq-key")?,
        uplink_data_placement: o.string("uplink-data-placement")?,
        uplink_data_key: o.string("uplink-data-key")?,
        uplink_chunk_size: o.string("uplink-chunk-size")?,
        no_sse_header: o.boolean("no-sse-header")?,
        sc_stream_up_server_secs: o.string("sc-stream-up-server-secs")?,
        sc_max_buffered_posts: o.string("sc-max-buffered-posts")?,
        sc_max_each_post_bytes: o.string("sc-max-each-post-bytes")?,
    };
    o.finish()?;
    if !server.mode.is_empty()
        && !matches!(
            server.mode.as_str(),
            "auto" | "stream-up" | "stream-one" | "packet-up"
        )
    {
        return skip("unsupported xhttp mode");
    }
    if server.path.is_empty() && server.host.is_empty() && server.mode.is_empty() {
        return Ok(None);
    }
    check_range(
        &server.x_padding_bytes,
        "100-1000",
        "x-padding-bytes",
        false,
    )?;
    check_range(
        &server.sc_max_each_post_bytes,
        "1000000",
        "sc-max-each-post-bytes",
        true,
    )?;
    check_range(
        &server.sc_stream_up_server_secs,
        "20-80",
        "sc-stream-up-server-secs",
        false,
    )?;
    check_range(
        &server.sc_max_buffered_posts,
        "30",
        "sc-max-buffered-posts",
        true,
    )?;
    Ok(Some(server))
}

fn check_range(raw: &str, fallback: &str, name: &str, nonzero: bool) -> R<()> {
    let text = if raw.trim().is_empty() { fallback } else { raw };
    let parts: Vec<&str> = text.trim().split('-').collect();
    let (_, max) = match parts.as_slice() {
        [one] => {
            let Ok(v) = one.trim().parse::<usize>() else {
                return skip(format!("invalid {name}: invalid range: {text}"));
            };
            (v, v)
        }
        [lo, hi] => {
            let (Ok(min), Ok(max)) = (lo.trim().parse::<usize>(), hi.trim().parse::<usize>())
            else {
                return skip(format!("invalid {name}: invalid range: {text}"));
            };
            if max < min {
                return skip(format!("invalid {name}: invalid range: {text}"));
            }
            (min, max)
        }
        _ => return skip(format!("invalid {name}: invalid range: {text}")),
    };
    if nonzero && max == 0 {
        return skip(format!("invalid {name}: must be greater than zero"));
    }
    Ok(())
}
