use std::collections::HashSet;
use std::io;

use super::super::handshake::HS_SERVER_HELLO;
use super::super::hello::put_len16;
use super::hello::{KEY_SHARE, SERVER_NAME, SUPPORTED_VERSIONS};
use crate::error::invalid_data;
use crate::tls13::wire::{Cursor, Extensions, KeyShareEntry, ServerHelloView, put_u24};

const STATUS_REQUEST: u16 = 5;
const SUPPORTED_POINTS: u16 = 11;
const ALPN: u16 = 16;
const SCT: u16 = 18;
const EXTENDED_MASTER_SECRET: u16 = 23;
const SESSION_TICKET: u16 = 35;
const PRE_SHARED_KEY: u16 = 41;
const COOKIE: u16 = 44;
const ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
const RENEGOTIATION_INFO: u16 = 0xff01;

/// Go's `serverHelloMsg` in metacubex/utls `v1.9.0-alpha.1`: the fields `unmarshal` reads
/// (`handshake_messages.go:905-1037`), which `marshal` writes back in its own order
/// (`:780-903`), dropping the extensions it does not know.
#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct ServerHelloMsg<'a> {
    pub(super) vers: u16,
    random: &'a [u8],
    session_id: &'a [u8],
    pub(super) cipher_suite: u16,
    compression_method: u8,
    ocsp_stapling: bool,
    ticket_supported: bool,
    secure_renegotiation: Option<&'a [u8]>,
    extended_master_secret: bool,
    alpn_protocol: &'a [u8],
    scts: Vec<&'a [u8]>,
    pub(super) supported_version: u16,
    pub(super) share_group: u16,
    pub(super) share: &'a [u8],
    selected_identity: Option<u16>,
    cookie: &'a [u8],
    selected_group: u16,
    supported_points: &'a [u8],
    encrypted_client_hello: &'a [u8],
    server_name_ack: bool,
}

impl<'a> ServerHelloMsg<'a> {
    /// Like Go, skips the message's type and length without reading them.
    pub(super) fn unmarshal(data: &'a [u8]) -> Option<Self> {
        let view = ServerHelloView::parse_go_unmarshal(data)?;
        let mut hello = ServerHelloMsg {
            vers: view.legacy_version,
            random: view.random,
            session_id: view.session_id,
            cipher_suite: view.cipher_suite,
            compression_method: view.compression_method,
            ..ServerHelloMsg::default()
        };
        // Initialize the deduplication set lazily on the first parsed extension so absent
        // or empty extension blocks return without touching `HashSet::new()` (which would
        // initialize thread-local `RandomState` and can read OS entropy on first use).
        let mut seen = None;
        hello.apply_extensions(view.extensions(), &mut seen)?;
        Some(hello)
    }

    fn apply_extensions(
        &mut self,
        extensions: Extensions<'a>,
        seen: &mut Option<HashSet<u16>>,
    ) -> Option<()> {
        for ext in extensions {
            let (kind, data) = ext.ok()?;
            if !seen.get_or_insert_with(HashSet::new).insert(kind) {
                return None;
            }
            self.extension(kind, data)?;
        }
        Some(())
    }

    fn extension(&mut self, kind: u16, data: &'a [u8]) -> Option<()> {
        let mut ext = Cursor::new(data);
        match kind {
            STATUS_REQUEST => self.ocsp_stapling = true,
            SESSION_TICKET => self.ticket_supported = true,
            RENEGOTIATION_INFO => self.secure_renegotiation = Some(ext.vec8().ok()?),
            EXTENDED_MASTER_SECRET => self.extended_master_secret = true,
            ALPN => {
                let mut list = Cursor::new(ext.vec16().ok()?);
                let protocol = list.vec8().ok()?;
                if protocol.is_empty() || !list.is_empty() {
                    return None;
                }
                self.alpn_protocol = protocol;
            }
            SCT => {
                let mut list = Cursor::new(ext.vec16().ok()?);
                if list.is_empty() {
                    return None;
                }
                while !list.is_empty() {
                    let sct = list.vec16().ok()?;
                    if sct.is_empty() {
                        return None;
                    }
                    self.scts.push(sct);
                }
            }
            SUPPORTED_VERSIONS => self.supported_version = ext.u16().ok()?,
            COOKIE => {
                self.cookie = ext.vec16().ok()?;
                if self.cookie.is_empty() {
                    return None;
                }
            }
            KEY_SHARE => {
                if let &[hi, lo] = data {
                    self.selected_group = u16::from_be_bytes([hi, lo]);
                } else {
                    let entry = KeyShareEntry::parse_exact(data)?;
                    self.share_group = entry.group;
                    self.share = entry.key_exchange;
                }
                return Some(());
            }
            PRE_SHARED_KEY => self.selected_identity = Some(ext.u16().ok()?),
            SUPPORTED_POINTS => {
                self.supported_points = ext.vec8().ok()?;
                if self.supported_points.is_empty() {
                    return None;
                }
            }
            ENCRYPTED_CLIENT_HELLO => self.encrypted_client_hello = ext.take(data.len()).ok()?,
            SERVER_NAME if data.is_empty() => self.server_name_ack = true,
            SERVER_NAME => return None,
            _ => return Some(()),
        }
        ext.is_empty().then_some(())
    }

    pub(super) fn marshal(&self) -> io::Result<Vec<u8>> {
        let mut exts = Vec::new();
        if self.ocsp_stapling {
            add(&mut exts, STATUS_REQUEST, &[])?;
        }
        if self.ticket_supported {
            add(&mut exts, SESSION_TICKET, &[])?;
        }
        if let Some(renegotiation) = self.secure_renegotiation {
            add(&mut exts, RENEGOTIATION_INFO, &vec8(renegotiation)?)?;
        }
        if self.extended_master_secret {
            add(&mut exts, EXTENDED_MASTER_SECRET, &[])?;
        }
        if !self.alpn_protocol.is_empty() {
            add(&mut exts, ALPN, &vec16(&vec8(self.alpn_protocol)?)?)?;
        }
        if !self.scts.is_empty() {
            let mut list = Vec::new();
            for sct in &self.scts {
                list.extend_from_slice(&vec16(sct)?);
            }
            add(&mut exts, SCT, &vec16(&list)?)?;
        }
        if self.supported_version != 0 {
            add(
                &mut exts,
                SUPPORTED_VERSIONS,
                &self.supported_version.to_be_bytes(),
            )?;
        }
        if self.share_group != 0 {
            let mut share = self.share_group.to_be_bytes().to_vec();
            share.extend_from_slice(&vec16(self.share)?);
            add(&mut exts, KEY_SHARE, &share)?;
        }
        if let Some(identity) = self.selected_identity {
            add(&mut exts, PRE_SHARED_KEY, &identity.to_be_bytes())?;
        }
        if !self.cookie.is_empty() {
            add(&mut exts, COOKIE, &vec16(self.cookie)?)?;
        }
        if self.selected_group != 0 {
            add(&mut exts, KEY_SHARE, &self.selected_group.to_be_bytes())?;
        }
        if !self.supported_points.is_empty() {
            add(&mut exts, SUPPORTED_POINTS, &vec8(self.supported_points)?)?;
        }
        if !self.encrypted_client_hello.is_empty() {
            add(
                &mut exts,
                ENCRYPTED_CLIENT_HELLO,
                self.encrypted_client_hello,
            )?;
        }
        if self.server_name_ack {
            add(&mut exts, SERVER_NAME, &[])?;
        }
        if self.random.len() != 32 {
            return Err(invalid_data("REALITY: ServerHello random"));
        }
        let mut body = self.vers.to_be_bytes().to_vec();
        body.extend_from_slice(self.random);
        body.extend_from_slice(&vec8(self.session_id)?);
        body.extend_from_slice(&self.cipher_suite.to_be_bytes());
        body.push(self.compression_method);
        if !exts.is_empty() {
            body.extend_from_slice(&vec16(&exts)?);
        }
        let mut message = vec![HS_SERVER_HELLO];
        put_u24(&mut message, body.len());
        message.extend_from_slice(&body);
        Ok(message)
    }
}

fn add(exts: &mut Vec<u8>, kind: u16, data: &[u8]) -> io::Result<()> {
    exts.extend_from_slice(&kind.to_be_bytes());
    put_len16(exts, data.len())?;
    exts.extend_from_slice(data);
    Ok(())
}

fn vec8(data: &[u8]) -> io::Result<Vec<u8>> {
    let len = u8::try_from(data.len()).map_err(|_| invalid_data("REALITY: field too long"))?;
    let mut out = vec![len];
    out.extend_from_slice(data);
    Ok(out)
}

fn vec16(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() + 2);
    put_len16(&mut out, data.len())?;
    out.extend_from_slice(data);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::testing::{extension, server_hello_with};
    use super::*;

    fn with(extensions: &[Vec<u8>]) -> Vec<u8> {
        server_hello_with(0x1301, Some(&extensions.concat()))
    }

    fn every_extension_in_gos_order() -> Vec<Vec<u8>> {
        vec![
            extension(STATUS_REQUEST, &[]),
            extension(SESSION_TICKET, &[]),
            extension(RENEGOTIATION_INFO, &[2, 7, 7]),
            extension(EXTENDED_MASTER_SECRET, &[]),
            extension(ALPN, &[0, 3, 2, b'h', b'2']),
            extension(SCT, &[0, 7, 0, 2, 1, 2, 0, 1, 3]),
            extension(SUPPORTED_VERSIONS, &[3, 4]),
            extension(KEY_SHARE, &[0, 29, 0, 2, 8, 8]),
            extension(PRE_SHARED_KEY, &[0, 1]),
            extension(COOKIE, &[0, 1, 6]),
            extension(SUPPORTED_POINTS, &[1, 0]),
            extension(ENCRYPTED_CLIENT_HELLO, &[4, 4]),
            extension(SERVER_NAME, &[]),
        ]
    }

    #[test]
    fn a_hello_in_gos_order_is_written_back_byte_for_byte() {
        for message in [
            with(&every_extension_in_gos_order()),
            with(&[extension(KEY_SHARE, &[0, 29])]),
            server_hello_with(0x1301, None),
        ] {
            let hello = ServerHelloMsg::unmarshal(&message).unwrap();
            assert_eq!(hello.marshal().unwrap(), message);
        }
        let every = with(&every_extension_in_gos_order());
        let hello = ServerHelloMsg::unmarshal(&every).unwrap();
        assert_eq!((hello.share_group, hello.share), (29, &[8, 8][..]));
        assert_eq!(hello.supported_version, 0x0304);
    }

    #[test]
    fn dests_order_gives_way_to_gos_and_unknown_extensions_are_dropped() {
        let message = with(&[
            extension(KEY_SHARE, &[0, 29, 0, 2, 8, 8]),
            extension(0x1234, &[1, 2, 3]),
            extension(SUPPORTED_VERSIONS, &[3, 4]),
        ]);
        let written = ServerHelloMsg::unmarshal(&message)
            .unwrap()
            .marshal()
            .unwrap();
        let wanted = with(&[
            extension(SUPPORTED_VERSIONS, &[3, 4]),
            extension(KEY_SHARE, &[0, 29, 0, 2, 8, 8]),
        ]);
        assert_eq!(written, wanted);
    }

    #[test]
    fn a_hello_go_would_not_unmarshal_is_refused() {
        let refused = [
            with(&[
                extension(SESSION_TICKET, &[]),
                extension(SESSION_TICKET, &[]),
            ]),
            with(&[extension(SUPPORTED_VERSIONS, &[3, 4, 0])]),
            with(&[extension(ALPN, &[0, 0])]),
            with(&[extension(ALPN, &[0, 1, 0])]),
            with(&[extension(ALPN, &[0, 4, 1, b'a', 1, b'b'])]),
            with(&[extension(SCT, &[0, 0])]),
            with(&[extension(SCT, &[0, 2, 0, 0])]),
            with(&[extension(COOKIE, &[0, 0])]),
            with(&[extension(SUPPORTED_POINTS, &[0])]),
            with(&[extension(SERVER_NAME, &[0])]),
            with(&[extension(KEY_SHARE, &[0, 29, 0, 2, 8])]),
            with(&[extension(KEY_SHARE, &[0, 29, 0, 2, 8, 9, 0xff])]),
            with(&[extension(0x1234, &[1]), extension(0x1234, &[2])]),
            with(&[extension(STATUS_REQUEST, &[0])]),
            with(&[extension(SESSION_TICKET, &[0])]),
            with(&[extension(EXTENDED_MASTER_SECRET, &[0])]),
            with(&[extension(RENEGOTIATION_INFO, &[1, 7, 0])]),
            with(&[extension(PRE_SHARED_KEY, &[0, 1, 0])]),
            server_hello_with(0x1301, Some(&[0])),
            [server_hello_with(0x1301, Some(&[])), vec![0]].concat(),
            server_hello_with(0x1301, None)[..40].to_vec(),
        ];
        for message in refused {
            assert_eq!(ServerHelloMsg::unmarshal(&message), None, "{message:?}");
        }
        let unknown_with_trailing = with(&[extension(0x1234, &[0, 9, 9])]);
        assert!(ServerHelloMsg::unmarshal(&unknown_with_trailing).is_some());
    }

    #[test]
    fn empty_extension_paths_skip_dedup_set_initialization() {
        for message in [
            server_hello_with(0x1301, None),
            server_hello_with(0x1301, Some(&[])),
        ] {
            let view = ServerHelloView::parse_go_unmarshal(&message).unwrap();
            let mut hello = ServerHelloMsg::default();
            let mut seen = None;
            assert_eq!(
                hello.apply_extensions(view.extensions(), &mut seen),
                Some(())
            );
            assert!(seen.is_none());
            assert!(ServerHelloMsg::unmarshal(&message).is_some());
        }

        let truncated_first = server_hello_with(0x1301, Some(&[0]));
        let view = ServerHelloView::parse_go_unmarshal(&truncated_first).unwrap();
        let mut hello = ServerHelloMsg::default();
        let mut seen = None;
        assert_eq!(hello.apply_extensions(view.extensions(), &mut seen), None);
        assert!(seen.is_none());

        let with_ext = with(&[extension(KEY_SHARE, &[0, 29])]);
        let view = ServerHelloView::parse_go_unmarshal(&with_ext).unwrap();
        let mut hello = ServerHelloMsg::default();
        let mut seen = None;
        assert_eq!(
            hello.apply_extensions(view.extensions(), &mut seen),
            Some(())
        );
        assert_eq!(seen.as_ref().map(HashSet::len), Some(1));
    }
}
