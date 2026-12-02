use std::io;
use std::ops::Range;

use concord_common::tls_wire::{
    ClientHelloView, EXT_SERVER_NAME, HANDSHAKE_HEADER_LEN as MESSAGE_HEADER,
    HANDSHAKE_TYPE_CLIENT_HELLO as CLIENT_HELLO, HandshakeHeader,
    MAX_HANDSHAKE_MESSAGE as MAX_HANDSHAKE, MAX_SESSION_ID_LEN, MAX_TLS_PLAINTEXT as MAX_PLAINTEXT,
    RECORD_HEADER_LEN as HEADER, RECORD_TYPE_ALERT as CT_ALERT,
    RECORD_TYPE_HANDSHAKE as CT_HANDSHAKE, RecordHeader, SNI_HOST_NAME as HOST_NAME,
    ServerNameEntries, parse_key_share_entries,
};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::tls13::wire::{
    CLOSE_NOTIFY, Cursor, SeenExtensions, parse_alpn_list, parse_psk_offer, u16_list_chunks,
};

/// `jls-tls` `common.go:68` `maxUselessRecords = 16`.
pub(super) const MAX_USELESS: usize = 16;
const MAX_CIPHERTEXT: usize = 16_384 + 2048;
const FIRST_IMPOSSIBLE_VERSION: u16 = 0x1000;
const WARNING: u8 = 1;
const READ_CHUNK: usize = 16_384;

const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_PRE_SHARED_KEY: u16 = 41;
const EXT_EARLY_DATA: u16 = 42;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 45;
const EXT_KEY_SHARE: u16 = 51;
const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 57;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;
const PSK_MODE_DHE: u8 = 1;
/// RFC 8446 §4.2.11 `opaque PskBinderEntry<32..255>`.
const MIN_PSK_BINDER: usize = 32;
pub(super) const TLS13: u16 = 0x0304;

pub(super) enum ReadHello {
    /// A complete TLS ClientHello handshake message, plus every raw byte read from the
    /// client (`recorded`) and any bytes arriving after the records that carried it (`rest`).
    ClientHello {
        message: Vec<u8>,
        recorded: Vec<u8>,
        rest: Vec<u8>,
    },
    /// The client's bytes cannot form a TLS ClientHello (non-TLS, bad record header,
    /// truncated EOF, etc.); zero bytes were written to the client so `recorded` can be
    /// replayed directly to `dest`.
    NotHello { recorded: Vec<u8> },
}

/// Reads the client's first TLS ClientHello while recording every raw byte received and
/// writing nothing to the client (`jls-tls` `canFallbackJLS` + `handshakeRecorderConn`).
pub(super) async fn read_client_hello<R: AsyncRead + Unpin + ?Sized>(
    client: &mut R,
) -> io::Result<ReadHello> {
    let mut recorded = Vec::new();
    let mut pos = 0usize;
    let mut message = Vec::new();
    let mut useless = 0usize;

    loop {
        let Some(header) = read_record_header(client, &mut recorded, pos).await? else {
            return Ok(ReadHello::NotHello { recorded });
        };
        if header.version() >= FIRST_IMPOSSIBLE_VERSION || header.length > MAX_CIPHERTEXT {
            return Ok(ReadHello::NotHello { recorded });
        }
        let record_end = pos + HEADER + header.length;
        while recorded.len() < record_end {
            if !read_more(client, &mut recorded).await? {
                return Ok(ReadHello::NotHello { recorded });
            }
        }
        let body = recorded.get(pos + HEADER..record_end).unwrap_or_default();
        pos = record_end;
        if body.len() > MAX_PLAINTEXT {
            return Ok(ReadHello::NotHello { recorded });
        }
        match header.content_type {
            CT_HANDSHAKE if !body.is_empty() => {
                message.extend_from_slice(body);
            }
            CT_ALERT
                if message.is_empty()
                    && matches!(body, [WARNING, alert] if *alert != CLOSE_NOTIFY) =>
            {
                useless += 1;
                if useless > MAX_USELESS {
                    return Ok(ReadHello::NotHello { recorded });
                }
                continue;
            }
            _ => return Ok(ReadHello::NotHello { recorded }),
        }
        let Ok((hs, _)) = HandshakeHeader::parse(&message) else {
            continue;
        };
        let total = hs.total_len();
        if hs.handshake_type != CLIENT_HELLO || total > MESSAGE_HEADER + MAX_HANDSHAKE {
            return Ok(ReadHello::NotHello { recorded });
        }
        if message.len() < total {
            continue;
        }
        if message.len() != total {
            return Ok(ReadHello::NotHello { recorded });
        }
        let rest = recorded.get(pos..).unwrap_or_default().to_vec();
        return Ok(ReadHello::ClientHello {
            message,
            recorded,
            rest,
        });
    }
}

async fn read_record_header<R: AsyncRead + Unpin + ?Sized>(
    client: &mut R,
    recorded: &mut Vec<u8>,
    pos: usize,
) -> io::Result<Option<RecordHeader>> {
    loop {
        let rest = recorded.get(pos..).unwrap_or_default();
        // `jls-tls` `conn.go:673-680` refuses a record that is neither Handshake nor Alert
        // before awaiting its payload; Concord decides on byte 0 alone, before the header is
        // complete.
        if rest
            .first()
            .is_some_and(|&byte0| !matches!(byte0, CT_HANDSHAKE | CT_ALERT))
        {
            return Ok(None);
        }
        if let Ok((header, _)) = RecordHeader::parse(rest) {
            return Ok(Some(header));
        }
        if !read_more(client, recorded).await? {
            return Ok(None);
        }
    }
}

async fn read_more<R: AsyncRead + Unpin + ?Sized>(
    client: &mut R,
    recorded: &mut Vec<u8>,
) -> io::Result<bool> {
    let mut buf = [0u8; READ_CHUNK];
    let n = client.read(&mut buf).await?;
    if n == 0 {
        return Ok(false);
    }
    recorded.extend_from_slice(buf.get(..n).unwrap_or_default());
    Ok(true)
}

pub(super) struct ParsedClientHello<'a> {
    pub(super) random: [u8; 32],
    pub(super) session_id: &'a [u8],
    pub(super) cipher_suites: Vec<u16>,
    pub(super) compression_methods: &'a [u8],
    pub(super) server_name: Option<String>,
    pub(super) supported_groups: Vec<u16>,
    pub(super) signature_algorithms: Vec<u16>,
    pub(super) alpn: Vec<&'a [u8]>,
    pub(super) supported_versions: Vec<u16>,
    pub(super) psk_dhe_ke: bool,
    pub(super) key_shares: Vec<(u16, &'a [u8])>,
    pub(super) early_data: bool,
    pub(super) quic_transport_parameters: Option<&'a [u8]>,
    pub(super) renegotiation_info_non_empty: bool,
    pub(super) psk_binder_ranges: Vec<Range<usize>>,
}

impl<'a> ParsedClientHello<'a> {
    pub(super) fn parse(message: &'a [u8]) -> Option<Self> {
        let view = ClientHelloView::parse_handshake_exact(message).ok()?;
        if view.session_id.len() > MAX_SESSION_ID_LEN
            || view.cipher_suites.is_empty()
            || !view.cipher_suites.len().is_multiple_of(2)
            || view.compression_methods.is_empty()
        {
            return None;
        }
        let cipher_suites = view
            .cipher_suites
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[hi, lo]| u16::from_be_bytes([hi, lo]))
            .collect();

        let mut parsed = ParsedClientHello {
            random: *view.random,
            session_id: view.session_id,
            cipher_suites,
            compression_methods: view.compression_methods,
            server_name: None,
            supported_groups: Vec::new(),
            signature_algorithms: Vec::new(),
            alpn: Vec::new(),
            supported_versions: Vec::new(),
            psk_dhe_ke: false,
            key_shares: Vec::new(),
            early_data: false,
            quic_transport_parameters: None,
            renegotiation_info_non_empty: false,
            psk_binder_ranges: Vec::new(),
        };

        let base_ptr = message.as_ptr() as usize;
        let mut exts = view.extensions();
        let mut seen = SeenExtensions::default();
        while let Some(ext) = exts.next() {
            let (kind, data) = ext.ok()?;
            if !seen.insert(kind) {
                return None;
            }
            parsed.parse_extension(kind, data, exts.is_empty(), base_ptr, message.len())?;
        }
        Some(parsed)
    }

    fn parse_extension(
        &mut self,
        kind: u16,
        data: &'a [u8],
        is_last: bool,
        base_ptr: usize,
        message_len: usize,
    ) -> Option<()> {
        match kind {
            EXT_SERVER_NAME => {
                let list = ServerNameEntries::parse_exact(data).ok()?;
                if list.is_empty() {
                    return None;
                }
                for entry in list {
                    let (name_type, name_bytes) = entry.ok()?;
                    if name_bytes.is_empty() {
                        return None;
                    }
                    if name_type == HOST_NAME {
                        if self.server_name.is_some() {
                            return None;
                        }
                        let name = std::str::from_utf8(name_bytes).ok()?;
                        // `jls-tls` `handshake_messages.go:498-501`: reject trailing dot.
                        if name.ends_with('.') {
                            return None;
                        }
                        self.server_name = Some(name.to_owned());
                    }
                }
            }
            EXT_SUPPORTED_GROUPS => parse_u16_list(data, &mut self.supported_groups)?,
            EXT_SIGNATURE_ALGORITHMS => parse_u16_list(data, &mut self.signature_algorithms)?,
            EXT_ALPN => {
                for proto in parse_alpn_list(data)? {
                    self.alpn.push(proto?);
                }
            }
            EXT_SUPPORTED_VERSIONS => {
                let mut ext = Cursor::new(data);
                let list = ext.try_vec8()?;
                if !ext.is_empty() || list.is_empty() || !list.len().is_multiple_of(2) {
                    return None;
                }
                for &[hi, lo] in list.as_chunks::<2>().0 {
                    self.supported_versions.push(u16::from_be_bytes([hi, lo]));
                }
            }
            EXT_PSK_KEY_EXCHANGE_MODES => {
                let mut ext = Cursor::new(data);
                let modes = ext.try_vec8()?;
                if !ext.is_empty() {
                    return None;
                }
                self.psk_dhe_ke = modes.contains(&PSK_MODE_DHE);
            }
            EXT_KEY_SHARE => {
                for entry in parse_key_share_entries(data).ok()? {
                    let (group, key) = entry.ok()?;
                    if key.is_empty() {
                        return None;
                    }
                    self.key_shares.push((group, key));
                }
            }
            EXT_EARLY_DATA => {
                if !data.is_empty() {
                    return None;
                }
                self.early_data = true;
            }
            EXT_QUIC_TRANSPORT_PARAMETERS => {
                self.quic_transport_parameters = Some(data);
            }
            EXT_RENEGOTIATION_INFO => {
                let mut ext = Cursor::new(data);
                let info = ext.try_vec8()?;
                if !ext.is_empty() {
                    return None;
                }
                if !info.is_empty() {
                    self.renegotiation_info_non_empty = true;
                }
            }
            EXT_PRE_SHARED_KEY => {
                if !is_last {
                    return None;
                }
                self.parse_psk_binders(data, base_ptr, message_len)?;
            }
            _ => {}
        }
        Some(())
    }

    fn parse_psk_binders(
        &mut self,
        data: &'a [u8],
        base_ptr: usize,
        message_len: usize,
    ) -> Option<()> {
        let (identities, binders) = parse_psk_offer(data)?;
        let mut identity_count = 0usize;
        for id in identities {
            id?;
            identity_count += 1;
        }
        for binder in binders {
            let binder = binder.filter(|b| b.len() >= MIN_PSK_BINDER)?;
            let start = (binder.as_ptr() as usize).checked_sub(base_ptr)?;
            let end = start.checked_add(binder.len())?;
            if end > message_len {
                return None;
            }
            self.psk_binder_ranges.push(start..end);
        }
        if self.psk_binder_ranges.len() != identity_count {
            return None;
        }
        Some(())
    }

    pub(super) fn offers_tls13(&self) -> bool {
        self.supported_versions.contains(&TLS13)
    }

    pub(super) fn key_share(&self, group: u16) -> Option<&'a [u8]> {
        self.key_shares
            .iter()
            .find_map(|(g, key)| (*g == group).then_some(*key))
    }
}

fn parse_u16_list(data: &[u8], out: &mut Vec<u16>) -> Option<()> {
    for &[hi, lo] in u16_list_chunks(data)? {
        out.push(u16::from_be_bytes([hi, lo]));
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncWriteExt, duplex};

    use super::*;

    fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(payload.len()).unwrap();
        let mut out = vec![kind, 3, 3];
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut out = kind.to_be_bytes().to_vec();
        out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn minimal_client_hello(exts: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
        if !exts.is_empty() {
            body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
            body.extend_from_slice(exts);
        }
        let mut msg = vec![
            CLIENT_HELLO,
            (body.len() >> 16) as u8,
            (body.len() >> 8) as u8,
            body.len() as u8,
        ];
        msg.extend_from_slice(&body);
        msg
    }

    async fn feed(bytes: &[u8]) -> ReadHello {
        let (mut writer, mut reader) = duplex(bytes.len().max(1024) + 1024);
        let data = bytes.to_vec();
        let write = tokio::spawn(async move {
            writer.write_all(&data).await.unwrap();
            writer.shutdown().await.unwrap();
        });
        let result = read_client_hello(&mut reader).await.unwrap();
        write.await.unwrap();
        result
    }

    #[tokio::test]
    async fn non_tls_first_byte_falls_back_preserving_recorded() {
        let (mut writer, mut reader) = duplex(64);
        // Only 3 bytes (< 5-byte record header), non-TLS byte 0 -> falls back immediately without EOF.
        writer.write_all(b"GET").await.unwrap();
        writer.flush().await.unwrap();
        let result = read_client_hello(&mut reader).await.unwrap();
        match result {
            ReadHello::NotHello { recorded } => assert_eq!(recorded, b"GET"),
            ReadHello::ClientHello { .. } => panic!("expected NotHello"),
        }
    }

    /// Writes `bytes` while keeping the write half open so `read_client_hello` can only return
    /// by hitting a cap (never via EOF); removing any cap causes the outer timeout to fail.
    async fn feed_open(bytes: &[u8]) -> ReadHello {
        let (mut writer, mut reader) = duplex(bytes.len().max(1024) + 1024);
        writer.write_all(bytes).await.unwrap();
        writer.flush().await.unwrap();
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            read_client_hello(&mut reader),
        )
        .await
        .expect("cap must trigger immediately without waiting for EOF")
        .unwrap();
        drop(writer);
        res
    }

    /// Like [`feed_open`], but lets the reader consume each chunk before the next one arrives.
    async fn feed_open_split(chunks: &[&[u8]]) -> ReadHello {
        let (mut writer, mut reader) = duplex(64 * 1024);
        let read = tokio::spawn(async move {
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                read_client_hello(&mut reader),
            )
            .await
        });
        for chunk in chunks {
            let _ = writer.write_all(chunk).await;
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let res = read
            .await
            .unwrap()
            .expect("cap must trigger immediately without waiting for EOF")
            .unwrap();
        drop(writer);
        res
    }

    /// `jls-tls` `conn.go:673-680` checks each record header while `haveVers` is false
    /// (`handshake_server.go:194` sets it after the ClientHello), so the outcome does not depend
    /// on how the header is split across reads.
    #[tokio::test(start_paused = true)]
    async fn record_headers_fall_back_before_payload_split_or_not() {
        let partial = record(CT_HANDSHAKE, &minimal_client_hello(&[])[..10]);
        let bad_headers: [[u8; HEADER]; 4] = [
            [23, 3, 3, 0, 100],
            [20, 3, 3, 0, 1],
            [24, 3, 3, 0, 100],
            [CT_HANDSHAKE, 0x16, 3, 0, 10],
        ];
        for bad in bad_headers {
            for prefix in [&[][..], &partial[..]] {
                let wire = [prefix, &bad[..]].concat();
                let one_shot = feed_open(&wire).await;
                let split = feed_open_split(&[prefix, &bad[..1], &bad[1..]]).await;
                for result in [one_shot, split] {
                    match result {
                        ReadHello::NotHello { recorded } => {
                            assert!(recorded.len() > prefix.len(), "{bad:?}");
                            assert!(wire.starts_with(&recorded), "{bad:?}");
                        }
                        ReadHello::ClientHello { .. } => panic!("{bad:?} must fall back"),
                    }
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn plausible_record_headers_wait_for_their_payload() {
        for header in [[CT_HANDSHAKE, 3, 1, 0, 100], [CT_ALERT, 3, 3, 0, 2]] {
            let (mut writer, mut reader) = duplex(1024);
            writer.write_all(&header).await.unwrap();
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                read_client_hello(&mut reader),
            )
            .await;
            assert!(read.is_err(), "{header:?} must wait for its payload");
            drop(writer);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn message_and_record_size_caps_fall_back_preserving_recorded() {
        let over_ct = [CT_HANDSHAKE, 3, 1, 0x48, 0x01];
        match feed_open(&over_ct).await {
            ReadHello::NotHello { recorded } => assert_eq!(recorded, over_ct),
            ReadHello::ClientHello { .. } => panic!("record over MAX_CIPHERTEXT must fall back"),
        }

        let over_pt = record(CT_HANDSHAKE, &vec![0u8; MAX_PLAINTEXT + 1]);
        match feed_open(&over_pt).await {
            ReadHello::NotHello { recorded } => assert_eq!(recorded, over_pt),
            ReadHello::ClientHello { .. } => panic!("record over MAX_PLAINTEXT must fall back"),
        }

        let over_msg_len = MAX_HANDSHAKE + 1;
        let header_msg = [
            CLIENT_HELLO,
            (over_msg_len >> 16) as u8,
            (over_msg_len >> 8) as u8,
            over_msg_len as u8,
            3,
            3,
        ];
        let over_msg = record(CT_HANDSHAKE, &header_msg);
        match feed_open(&over_msg).await {
            ReadHello::NotHello { recorded } => assert_eq!(recorded, over_msg),
            ReadHello::ClientHello { .. } => panic!("message over MAX_HANDSHAKE must fall back"),
        }

        let mut with_trailing = minimal_client_hello(&[]);
        with_trailing.push(0x99);
        let trailing_rec = record(CT_HANDSHAKE, &with_trailing);
        match feed_open(&trailing_rec).await {
            ReadHello::NotHello { recorded } => assert_eq!(recorded, trailing_rec),
            ReadHello::ClientHello { .. } => panic!("trailing handshake bytes must fall back"),
        }
    }

    #[tokio::test]
    async fn warning_alerts_allowed_up_to_go_limit_and_rejected_above() {
        let hello = minimal_client_hello(&[]);
        let warn_alert = record(CT_ALERT, &[WARNING, 90]);

        let mut ok_wire = Vec::new();
        for _ in 0..MAX_USELESS {
            ok_wire.extend_from_slice(&warn_alert);
        }
        ok_wire.extend_from_slice(&record(CT_HANDSHAKE, &hello));
        match feed(&ok_wire).await {
            ReadHello::ClientHello {
                message, recorded, ..
            } => {
                assert_eq!(message, hello);
                assert_eq!(recorded, ok_wire);
            }
            ReadHello::NotHello { .. } => panic!("MAX_USELESS warning alerts should be allowed"),
        }

        let mut bad_wire = Vec::new();
        for _ in 0..=MAX_USELESS {
            bad_wire.extend_from_slice(&warn_alert);
        }
        bad_wire.extend_from_slice(&record(CT_HANDSHAKE, &hello));
        match feed(&bad_wire).await {
            ReadHello::NotHello { recorded } => {
                assert!(!recorded.is_empty());
                assert!(bad_wire.starts_with(&recorded));
            }
            ReadHello::ClientHello { .. } => {
                panic!("MAX_USELESS + 1 warning alerts must fall back")
            }
        }
    }

    #[test]
    fn client_hello_parse_rejects_go_malformed_extensions() {
        let mut sni_dot = vec![0, 12, 0, 0, 9];
        sni_dot.extend_from_slice(b"jls.test.");
        assert!(
            ParsedClientHello::parse(&minimal_client_hello(&ext(EXT_SERVER_NAME, &sni_dot)))
                .is_none()
        );

        let mut sni_ok = vec![0, 11, 0, 0, 8];
        sni_ok.extend_from_slice(b"jls.test");
        let ok_hello = minimal_client_hello(&ext(EXT_SERVER_NAME, &sni_ok));
        let parsed = ParsedClientHello::parse(&ok_hello).unwrap();
        assert_eq!(parsed.server_name.as_deref(), Some("jls.test"));

        // Empty PSK identities.
        assert!(
            ParsedClientHello::parse(&minimal_client_hello(&ext(
                EXT_PRE_SHARED_KEY,
                &[0, 0, 0, 2, 1, 0xaa]
            )))
            .is_none()
        );
        // Empty PSK identity label.
        assert!(
            ParsedClientHello::parse(&minimal_client_hello(&ext(
                EXT_PRE_SHARED_KEY,
                &[0, 6, 0, 0, 0, 0, 0, 1, 0, 2, 1, 0xaa]
            )))
            .is_none()
        );
        // Empty PSK binders list.
        assert!(
            ParsedClientHello::parse(&minimal_client_hello(&ext(
                EXT_PRE_SHARED_KEY,
                &[0, 7, 0, 1, 0x41, 0, 0, 0, 1, 0, 0]
            )))
            .is_none()
        );
        // Empty PSK binder entry.
        assert!(
            ParsedClientHello::parse(&minimal_client_hello(&ext(
                EXT_PRE_SHARED_KEY,
                &[0, 7, 0, 1, 0x41, 0, 0, 0, 1, 0, 1, 0]
            )))
            .is_none()
        );
        let psk = |identities: &[&[u8]], binders: &[&[u8]]| {
            let mut ids = Vec::new();
            for id in identities {
                ids.extend_from_slice(&u16::try_from(id.len()).unwrap().to_be_bytes());
                ids.extend_from_slice(id);
                ids.extend_from_slice(&[0, 0, 0, 1]);
            }
            let mut list = Vec::new();
            for binder in binders {
                list.push(u8::try_from(binder.len()).unwrap());
                list.extend_from_slice(binder);
            }
            let mut data = u16::try_from(ids.len()).unwrap().to_be_bytes().to_vec();
            data.extend_from_slice(&ids);
            data.extend_from_slice(&u16::try_from(list.len()).unwrap().to_be_bytes());
            data.extend_from_slice(&list);
            minimal_client_hello(&ext(EXT_PRE_SHARED_KEY, &data))
        };
        let binder = [0xaa; MIN_PSK_BINDER];
        // Mismatched PSK identity/binder count (2 identities, 1 binder) rejected.
        assert!(
            ParsedClientHello::parse(&psk(
                &[b"A".as_slice(), b"B".as_slice()],
                &[binder.as_slice()]
            ))
            .is_none()
        );
        // RFC 8446 §4.2.11 `PskBinderEntry<32..255>`: a 31-byte binder is rejected.
        assert!(ParsedClientHello::parse(&psk(&[b"A".as_slice()], &[&binder[1..]])).is_none());
        // Valid PSK identity + binder succeeds.
        let valid_psk = psk(&[b"A".as_slice()], &[binder.as_slice()]);
        let parsed = ParsedClientHello::parse(&valid_psk).unwrap();
        assert_eq!(parsed.psk_binder_ranges.len(), 1);
        assert_eq!(&valid_psk[parsed.psk_binder_ranges[0].clone()], &binder[..]);

        // Empty supported_groups, signature_algorithms, or key_share data rejected.
        assert!(
            ParsedClientHello::parse(&minimal_client_hello(&ext(EXT_SUPPORTED_GROUPS, &[0, 0])))
                .is_none()
        );
        assert!(
            ParsedClientHello::parse(&minimal_client_hello(&ext(
                EXT_SIGNATURE_ALGORITHMS,
                &[0, 0]
            )))
            .is_none()
        );
        assert!(
            ParsedClientHello::parse(&minimal_client_hello(&ext(
                EXT_KEY_SHARE,
                &[0, 4, 0, 0x1d, 0, 0]
            )))
            .is_none()
        );
    }

    #[tokio::test]
    async fn many_tiny_records_assemble_without_losing_recorded_or_rest() {
        let mut exts = Vec::new();
        let pad = vec![0u8; 4096];
        exts.extend_from_slice(&ext(0x0015, &pad));
        let hello = minimal_client_hello(&exts);
        let mut wire = Vec::with_capacity(hello.len() * 6 + 4);
        for &byte in &hello {
            wire.extend_from_slice(&record(CT_HANDSHAKE, &[byte]));
        }
        wire.extend_from_slice(b"tail");
        match feed(&wire).await {
            ReadHello::ClientHello {
                message,
                recorded,
                rest,
            } => {
                assert_eq!(message, hello);
                assert_eq!(recorded, wire);
                assert_eq!(rest, b"tail");
            }
            ReadHello::NotHello { .. } => panic!("expected ClientHello across tiny records"),
        }
    }

    #[test]
    fn client_hello_parse_locks_framing_limits_and_extension_policies() {
        let build_raw =
            |sid: &[u8], suites: &[u8], comp: &[u8], exts: Option<&[u8]>, tail: &[u8]| {
                let mut body = vec![3, 3];
                body.extend_from_slice(&[0x22; 32]);
                body.push(u8::try_from(sid.len()).unwrap());
                body.extend_from_slice(sid);
                body.extend_from_slice(&u16::try_from(suites.len()).unwrap().to_be_bytes());
                body.extend_from_slice(suites);
                body.push(u8::try_from(comp.len()).unwrap());
                body.extend_from_slice(comp);
                if let Some(exts) = exts {
                    body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
                    body.extend_from_slice(exts);
                }
                body.extend_from_slice(tail);
                let mut msg = vec![
                    CLIENT_HELLO,
                    (body.len() >> 16) as u8,
                    (body.len() >> 8) as u8,
                    body.len() as u8,
                ];
                msg.extend_from_slice(&body);
                msg
            };

        // session_id > 32, empty/odd suites, empty compression, trailing after extensions rejected.
        assert!(
            ParsedClientHello::parse(&build_raw(&[1; 33], &[0x13, 0x01], &[0], None, &[]))
                .is_none()
        );
        assert!(ParsedClientHello::parse(&build_raw(&[], &[], &[0], None, &[])).is_none());
        assert!(ParsedClientHello::parse(&build_raw(&[], &[0x13], &[0], None, &[])).is_none());
        assert!(ParsedClientHello::parse(&build_raw(&[], &[0x13, 0x01], &[], None, &[])).is_none());
        assert!(
            ParsedClientHello::parse(&build_raw(&[], &[0x13, 0x01], &[0], Some(&[]), &[0xff]))
                .is_none()
        );

        // Both absent extensions and explicit empty extensions succeed.
        assert!(
            ParsedClientHello::parse(&build_raw(&[], &[0x13, 0x01], &[0], None, &[])).is_some()
        );
        assert!(
            ParsedClientHello::parse(&build_raw(&[], &[0x13, 0x01], &[0], Some(&[]), &[]))
                .is_some()
        );

        // Duplicate extension rejected; PSK not last rejected.
        let dup = [ext(EXT_EARLY_DATA, &[]), ext(EXT_EARLY_DATA, &[])].concat();
        assert!(ParsedClientHello::parse(&minimal_client_hello(&dup)).is_none());
        let psk_not_last = [
            ext(
                EXT_PRE_SHARED_KEY,
                &[0, 7, 0, 1, 0x41, 0, 0, 0, 1, 0, 3, 2, 0xaa, 0xbb],
            ),
            ext(EXT_EARLY_DATA, &[]),
        ]
        .concat();
        assert!(ParsedClientHello::parse(&minimal_client_hello(&psk_not_last)).is_none());

        // SNI empty name is rejected for any name_type before skipping unknown types
        // (`jls-tls` `handshake_messages.go:485-491`), while non-empty unknown types are skipped.
        let non_host_empty_sni = ext(EXT_SERVER_NAME, &[0, 3, 1, 0, 0]);
        assert!(ParsedClientHello::parse(&minimal_client_hello(&non_host_empty_sni)).is_none());
        let empty_then_host = ext(
            EXT_SERVER_NAME,
            &[0, 12, 1, 0, 0, 0, 0, 6, b'a', b'.', b't', b'e', b's', b't'],
        );
        assert!(ParsedClientHello::parse(&minimal_client_hello(&empty_then_host)).is_none());
        let non_host_nonempty_sni = ext(EXT_SERVER_NAME, &[0, 4, 1, 0, 1, b'x']);
        let non_host_msg = minimal_client_hello(&non_host_nonempty_sni);
        let parsed = ParsedClientHello::parse(&non_host_msg).unwrap();
        assert_eq!(parsed.server_name, None);
        let bad_utf8_sni = ext(EXT_SERVER_NAME, &[0, 4, 0, 0, 1, 0xff]);
        assert!(ParsedClientHello::parse(&minimal_client_hello(&bad_utf8_sni)).is_none());

        // ALPN, supported_versions, PSK modes, early_data, QUIC params, renegotiation_info.
        let full_exts = [
            ext(EXT_ALPN, &[0, 5, 2, b'h', b'2', 1, b'a']),
            ext(EXT_SUPPORTED_VERSIONS, &[2, 0x03, 0x04]),
            ext(EXT_PSK_KEY_EXCHANGE_MODES, &[1, PSK_MODE_DHE]),
            ext(EXT_EARLY_DATA, &[]),
            ext(EXT_QUIC_TRANSPORT_PARAMETERS, &[9, 8]),
            ext(EXT_RENEGOTIATION_INFO, &[1, 0x42]),
        ]
        .concat();
        let full_msg = minimal_client_hello(&full_exts);
        let full = ParsedClientHello::parse(&full_msg).unwrap();
        assert_eq!(full.alpn, [b"h2".as_slice(), b"a".as_slice()]);
        assert!(full.offers_tls13());
        assert!(full.psk_dhe_ke);
        assert!(full.early_data);
        assert_eq!(full.quic_transport_parameters, Some(&[9, 8][..]));
        assert!(full.renegotiation_info_non_empty);

        // ALPN empty list or empty protocol is rejected; opaque non-UTF-8 protocols are preserved
        // (RFC 7301 §3.1, `jls-tls` `handshake_messages.go:574-586`).
        assert!(ParsedClientHello::parse(&minimal_client_hello(&ext(EXT_ALPN, &[0, 0]))).is_none());
        assert!(
            ParsedClientHello::parse(&minimal_client_hello(&ext(EXT_ALPN, &[0, 1, 0]))).is_none()
        );
        let binary_alpn_msg = minimal_client_hello(&ext(EXT_ALPN, &[0, 5, 1, 0xff, 2, b'h', b'2']));
        let binary_alpn = ParsedClientHello::parse(&binary_alpn_msg).unwrap();
        assert_eq!(binary_alpn.alpn, [&[0xff][..], b"h2".as_slice()]);
        assert_eq!(
            super::super::server::negotiate_alpn(
                &["h2".to_owned()],
                &binary_alpn.alpn,
                super::super::server::JlsTransport::Tcp,
            ),
            Some(Some("h2".to_owned()))
        );
    }

    #[test]
    fn truncated_vec8_extensions_reject_without_error_allocation() {
        let base = minimal_client_hello(&[]);
        let cases: [(u16, &[u8]); 3] = [
            (EXT_SUPPORTED_VERSIONS, &[4, 0x03, 0x04]),
            (EXT_PSK_KEY_EXCHANGE_MODES, &[2, PSK_MODE_DHE]),
            (EXT_RENEGOTIATION_INFO, &[2, 0x42]),
        ];
        for (kind, data) in cases {
            assert!(ParsedClientHello::parse(&minimal_client_hello(&ext(kind, data))).is_none());
            let mut parsed = ParsedClientHello::parse(&base).unwrap();
            let (res, stats) =
                crate::tests::alloc::measure(|| parsed.parse_extension(kind, data, true, 0, 0));
            assert!(res.is_none(), "extension {kind:#x} must reject");
            assert_eq!(
                stats.count, 0,
                "extension {kind:#x} parse failure must not allocate: {stats:?}"
            );
        }
    }
}
