use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::super::handshake::MAX_HANDSHAKE;
use super::super::schedule::{CT_ALERT, CT_HANDSHAKE, MAX_PLAINTEXT};
use super::super::wire::Cursor;
use super::dest::REALITY_SIZE;
use super::hello::CLIENT_HELLO;
use crate::record_io::RECORD_HEADER_LEN as HEADER;

const MESSAGE_HEADER: usize = 4;
/// Go's `maxCiphertext` (`common.go:66`), the longest record read before its body is judged.
const MAX_CIPHERTEXT: usize = 16384 + 2048;
const FIRST_IMPOSSIBLE_VERSION: u16 = 0x1000;
/// Go's `maxUselessRecords` (`common.go:71`).
pub(super) const MAX_USELESS: usize = 32;
const WARNING: u8 = 1;
const CLOSE_NOTIFY: u8 = 0;

pub(crate) struct MirroredHello {
    pub(crate) message: Vec<u8>,
    /// What came after the records that carried `message`.
    pub(crate) rest: Vec<u8>,
}

/// Every byte read goes on to `dest`, as in `realityMirrorConn.Read` (`reality.go:38-50`);
/// `None` when what came is not a ClientHello, all of which `dest` has had. Joined with the
/// read of `dest`, never cancelled: a read not yet written on would be lost.
pub(crate) async fn mirror_client_hello<C, D>(
    client: &mut C,
    dest: &mut D,
) -> io::Result<Option<MirroredHello>>
where
    C: AsyncRead + Unpin + ?Sized,
    D: AsyncWrite + Unpin + ?Sized,
{
    let mut raw = Vec::new();
    let mut message = Vec::new();
    let mut useless = 0;
    let mut buf = vec![0; REALITY_SIZE];
    loop {
        loop {
            match next_record(&raw) {
                Record::Refused => return Ok(None),
                Record::Short => break,
                Record::Dropped(len) => {
                    raw.drain(..HEADER + len);
                    useless += 1;
                    if useless > MAX_USELESS {
                        return Ok(None);
                    }
                    continue;
                }
                Record::Handshake(len) => {
                    message.extend(raw.drain(..HEADER + len).skip(HEADER));
                    useless = 0;
                }
            }
            match message_len(&message) {
                None => return Ok(None),
                Some(Some(len)) if message.len() >= len => {
                    if message.first() != Some(&CLIENT_HELLO) || message.len() > len {
                        return Ok(None);
                    }
                    return Ok(Some(MirroredHello { message, rest: raw }));
                }
                Some(_) => {}
            }
        }
        let read = client.read(&mut buf).await?;
        let Some(chunk) = buf.get(..read).filter(|chunk| !chunk.is_empty()) else {
            return Ok(None);
        };
        let _ = dest.write_all(chunk).await;
        raw.extend_from_slice(chunk);
    }
}

enum Record {
    Short,
    Refused,
    Dropped(usize),
    Handshake(usize),
}

/// `conn.go:714-789` before the version is known.
fn next_record(raw: &[u8]) -> Record {
    let mut header = Cursor::new(raw);
    let (Ok(kind), Ok(version), Ok(len)) = (header.u8(), header.u16(), header.u16()) else {
        return Record::Short;
    };
    let len = usize::from(len);
    if (kind != CT_HANDSHAKE && kind != CT_ALERT)
        || version >= FIRST_IMPOSSIBLE_VERSION
        || len > MAX_CIPHERTEXT
    {
        return Record::Refused;
    }
    let Some(body) = raw.get(HEADER..HEADER + len) else {
        return Record::Short;
    };
    match (kind, body) {
        _ if len > MAX_PLAINTEXT => Record::Refused,
        (CT_HANDSHAKE, [_, ..]) => Record::Handshake(len),
        (CT_ALERT, [WARNING, alert]) if *alert != CLOSE_NOTIFY => Record::Dropped(len),
        _ => Record::Refused,
    }
}

/// `conn.go:1165-1186`: the length is judged from the header, the type once all of it is in.
fn message_len(message: &[u8]) -> Option<Option<usize>> {
    let mut header = Cursor::new(message);
    let (Ok(_), Ok(len)) = (header.u8(), header.u24()) else {
        return Some(None);
    };
    (len <= MAX_HANDSHAKE).then_some(Some(MESSAGE_HEADER + len))
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::super::testing::{hello, record};
    use super::*;
    use crate::reality::schedule::CT_CHANGE_CIPHER_SPEC;

    async fn mirrored(wire: &[u8], close: bool) -> (Option<MirroredHello>, Vec<u8>) {
        let (mut sender, mut client) = duplex(1 << 18);
        let (mut dest, mut dest_far) = duplex(1 << 18);
        sender.write_all(wire).await.unwrap();
        let _open = (!close).then_some(sender);
        let read = mirror_client_hello(&mut client, &mut dest);
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), read)
            .await
            .expect("still reading")
            .unwrap();
        drop(dest);
        let mut forwarded = Vec::new();
        dest_far.read_to_end(&mut forwarded).await.unwrap();
        (got, forwarded)
    }

    #[tokio::test]
    async fn the_hello_reaches_dest_as_the_client_sent_it_and_what_follows_is_kept() {
        let message = hello([7; 32], None);
        let (head, tail) = message.split_at(50);
        let after = record(CT_CHANGE_CIPHER_SPEC, &[1]);
        let wire = [
            record(CT_HANDSHAKE, head),
            record(CT_HANDSHAKE, tail),
            after.clone(),
        ]
        .concat();
        let (got, forwarded) = mirrored(&wire, false).await;
        let got = got.unwrap();
        assert_eq!(got.message, message);
        assert_eq!(got.rest, after);
        assert_eq!(forwarded, wire);
    }

    #[tokio::test]
    async fn what_is_not_a_client_hello_goes_to_dest_and_no_further() {
        let message = hello([7; 32], None);
        let mut server_hello = message.clone();
        server_hello[0] = 2;
        let refused = [
            (b"GET / HTTP/1.1\r\n\r\n".to_vec(), false),
            (record(CT_HANDSHAKE, &server_hello), false),
            (record(23, &message), false),
            (record(23, &message)[..10].to_vec(), false),
            (record(CT_HANDSHAKE, &[]), false),
            (vec![CT_HANDSHAKE, 3, 3, 0x48, 0x01], false),
            (record(CT_HANDSHAKE, &message[..30]), true),
        ];
        for (wire, close) in refused {
            let (got, forwarded) = mirrored(&wire, close).await;
            assert!(got.is_none(), "{wire:?}");
            assert_eq!(forwarded, wire);
        }
    }

    #[tokio::test]
    async fn a_first_record_go_would_not_read_goes_to_dest_and_no_further() {
        let message = hello([7; 32], None);
        let mut wire = record(CT_HANDSHAKE, &message);
        wire[1] = 0x10;
        wire[2] = 0;
        let (got, forwarded) = mirrored(&wire, false).await;
        assert!(got.is_none());
        assert_eq!(forwarded, wire);
        wire[1..3].copy_from_slice(&[0x0f, 0xff]);
        assert_eq!(mirrored(&wire, false).await.0.unwrap().message, message);
    }

    async fn mirrored_once_whole(wire: &[u8], at: usize) -> (Option<MirroredHello>, Vec<u8>) {
        let (mut sender, mut client) = duplex(1 << 18);
        let (mut dest, mut dest_far) = duplex(1 << 18);
        sender.write_all(&wire[..at]).await.unwrap();
        let mut read = Box::pin(mirror_client_hello(&mut client, &mut dest));
        let early = tokio::time::timeout(std::time::Duration::from_secs(5), &mut read).await;
        assert!(early.is_err(), "stopped after {at} bytes");
        sender.write_all(&wire[at..]).await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), read)
            .await
            .expect("still reading")
            .unwrap();
        drop(dest);
        let mut forwarded = Vec::new();
        dest_far.read_to_end(&mut forwarded).await.unwrap();
        (got, forwarded)
    }

    #[tokio::test(start_paused = true)]
    async fn what_go_judges_by_its_body_is_read_whole_first() {
        let whole_hello = [&[CLIENT_HELLO, 0, 0x3f, 0xfd][..], &[0; 16381]].concat();
        let mut server_hello = hello([7; 32], None);
        server_hello[0] = 2;
        let header_first = record(CT_HANDSHAKE, &server_hello[..MESSAGE_HEADER]);
        let refused = [
            (record(CT_HANDSHAKE, &whole_hello), HEADER + 1),
            (record(CT_HANDSHAKE, &vec![0; MAX_CIPHERTEXT]), HEADER + 1),
            (record(CT_ALERT, &[WARNING, 90, 0]), HEADER + 1),
            (
                [
                    header_first.clone(),
                    record(CT_HANDSHAKE, &server_hello[MESSAGE_HEADER..]),
                ]
                .concat(),
                header_first.len(),
            ),
        ];
        for (wire, at) in refused {
            let (got, forwarded) = mirrored_once_whole(&wire, at).await;
            assert!(got.is_none(), "{:?}", &wire[..HEADER]);
            assert_eq!(forwarded, wire);
        }
    }

    #[tokio::test]
    async fn a_hello_claiming_more_than_gos_largest_handshake_is_refused_at_once() {
        let wire = record(CT_HANDSHAKE, &[CLIENT_HELLO, 0x01, 0x00, 0x01, 0xaa]);
        let (got, forwarded) = mirrored(&wire, false).await;
        assert!(got.is_none());
        assert_eq!(forwarded, wire);
    }

    #[tokio::test]
    async fn bytes_after_the_hello_in_its_record_send_the_client_to_dest() {
        let message = hello([7; 32], None);
        let wire = record(CT_HANDSHAKE, &[message, vec![0]].concat());
        let (got, forwarded) = mirrored(&wire, false).await;
        assert!(got.is_none());
        assert_eq!(forwarded, wire);
    }

    #[tokio::test]
    async fn warning_alerts_are_dropped_up_to_gos_limit() {
        let message = hello([7; 32], None);
        let (head, tail) = message.split_at(50);
        let alerts = |count: usize| record(CT_ALERT, &[WARNING, 90]).repeat(count);
        let taken = [
            [alerts(1), record(CT_HANDSHAKE, &message)].concat(),
            [
                record(CT_HANDSHAKE, head),
                alerts(1),
                record(CT_HANDSHAKE, tail),
            ]
            .concat(),
            [alerts(MAX_USELESS), record(CT_HANDSHAKE, &message)].concat(),
            [
                alerts(MAX_USELESS),
                record(CT_HANDSHAKE, head),
                alerts(MAX_USELESS),
                record(CT_HANDSHAKE, tail),
            ]
            .concat(),
        ];
        for wire in taken {
            assert_eq!(mirrored(&wire, false).await.0.unwrap().message, message);
        }
        let wire = [alerts(MAX_USELESS + 1), record(CT_HANDSHAKE, &message)].concat();
        let (got, forwarded) = mirrored(&wire, false).await;
        assert!(got.is_none());
        assert_eq!(forwarded, wire);
    }

    #[tokio::test]
    async fn other_alerts_send_the_client_to_dest() {
        let message = hello([7; 32], None);
        let refused = [
            (record(CT_ALERT, &[WARNING, CLOSE_NOTIFY]), false),
            (record(CT_ALERT, &[2, 40]), false),
            (record(CT_ALERT, &[3, 90]), false),
            (record(CT_ALERT, &[WARNING]), false),
            (
                [
                    record(CT_ALERT, &[WARNING, 90]),
                    record(CT_HANDSHAKE, &message[..30]),
                ]
                .concat(),
                true,
            ),
        ];
        for (wire, close) in refused {
            let (got, forwarded) = mirrored(&wire, close).await;
            assert!(got.is_none(), "{wire:?}");
            assert_eq!(forwarded, wire);
        }
    }

    #[tokio::test]
    async fn a_dest_that_is_gone_does_not_stop_the_hello_being_read() {
        let message = hello([7; 32], None);
        let (mut sender, mut client) = duplex(1 << 18);
        let (mut dest, dest_far) = duplex(1 << 18);
        drop(dest_far);
        sender
            .write_all(&record(CT_HANDSHAKE, &message))
            .await
            .unwrap();
        let got = mirror_client_hello(&mut client, &mut dest).await.unwrap();
        assert_eq!(got.unwrap().message, message);
    }
}
