use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::super::handshake::{
    HS_CERTIFICATE, HS_FINISHED, MAX_CERTIFICATE_MESSAGE, MAX_HANDSHAKE,
};
use super::super::schedule::{
    CT_ALERT, CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, MAX_PLAINTEXT, RecordKey,
    TAG_LEN,
};
use super::dest::REALITY_SIZE;
use super::flight::{AwaitingFinished, TrafficSecrets};
use super::mirror::{CLOSE_NOTIFY, MAX_USELESS};
use crate::error::invalid_data;
use crate::record_io::RECORD_HEADER_LEN as HEADER;

/// DECISIONS 6甲: how long the client has for its Finished once the server's flight is out.
pub(crate) const FINISHED_TIMEOUT: Duration = Duration::from_secs(15);
/// Go's `maxCiphertextTLS13` (`common.go:67`).
const MAX_CIPHERTEXT: usize = 16384 + 256;
const SSL2: u8 = 0x80;
const FATAL: u8 = 2;
const UNEXPECTED_MESSAGE: u8 = 10;
const BAD_RECORD_MAC: u8 = 20;
const RECORD_OVERFLOW: u8 = 22;
const DECODE_ERROR: u8 = 50;
const DECRYPT_ERROR: u8 = 51;
const PROTOCOL_VERSION: u8 = 70;
const INTERNAL_ERROR: u8 = 80;
const USER_CANCELED: u8 = 90;
/// The types besides Finished Go reads in TLS 1.3 (`conn.go:1195-1243`, `u_conn.go:822-827`).
const GO_MESSAGES: [u8; 15] = [0, 1, 2, 4, 5, 8, 11, 12, 13, 14, 15, 16, 22, 24, 25];

/// What the client's Finished is read with, and the server's application key for its next record.
pub(crate) struct FinishedDue {
    pub(super) client_key: RecordKey,
    pub(super) awaiting: AwaitingFinished,
    pub(super) server_key: RecordKey,
}

pub(crate) struct Finished {
    pub(crate) secrets: TrafficSecrets,
    /// What the client sent after the record that carried its Finished.
    pub(crate) leftover: Vec<u8>,
    pub(crate) server_key: RecordKey,
}

/// Go's `readClientFinished` (`reality.go:552`), bounded by [`FINISHED_TIMEOUT`], from `early`
/// on, while `dest` is read as `reality.go:539-551` reads it; a `dest` that fails or closes
/// first ends the handshake. On `Err` the client has had Go's alerts, if any, and a shut side.
pub(crate) async fn client_finished<C, D>(
    client: &mut C,
    early: Vec<u8>,
    dest: &mut D,
    owed: usize,
    due: FinishedDue,
) -> io::Result<Finished>
where
    C: AsyncRead + AsyncWrite + Unpin + ?Sized,
    D: AsyncRead + Unpin + ?Sized,
{
    let FinishedDue {
        client_key,
        awaiting,
        mut server_key,
    } = due;
    let read = tokio::time::timeout(
        FINISHED_TIMEOUT,
        read_finished(client, early, client_key, awaiting),
    );
    let read = tokio::select! {
        done = read => done.unwrap_or_else(|_| {
            Err(Refusal::quiet(io::Error::new(
                io::ErrorKind::TimedOut,
                "REALITY: no client Finished",
            )))
        }),
        gone = dest_gone(dest, owed) => Err(Refusal::quiet(gone)),
    };
    let refusal = match read {
        Ok((secrets, leftover)) => {
            return Ok(Finished {
                secrets,
                leftover,
                server_key,
            });
        }
        Err(refusal) => refusal,
    };
    for alert in &refusal.alerts {
        let Ok(record) = server_key.seal(CT_ALERT, &[FATAL, *alert]) else {
            break;
        };
        let _ = client.write_all(&record).await;
    }
    let _ = client.shutdown().await;
    Err(refusal.error)
}

/// Why the client's Finished was not taken, with the alerts Go sends for it (`conn.go:893-921`).
struct Refusal {
    alerts: Vec<u8>,
    error: io::Error,
}

impl Refusal {
    fn quiet(error: io::Error) -> Self {
        Self {
            alerts: Vec::new(),
            error,
        }
    }
}

fn refused(alert: u8, why: &'static str) -> Refusal {
    Refusal {
        alerts: vec![alert],
        error: invalid_data(why),
    }
}

fn unexpected() -> Refusal {
    refused(UNEXPECTED_MESSAGE, "REALITY: unexpected client record")
}

async fn dest_gone<D: AsyncRead + Unpin + ?Sized>(dest: &mut D, owed: usize) -> io::Error {
    let mut buf = vec![0; REALITY_SIZE];
    if let Some(rest) = buf.get_mut(..owed) {
        let _ = dest.read_exact(rest).await;
    }
    match dest.read(&mut buf).await {
        Ok(read) if read > 0 => std::future::pending().await,
        Ok(_) => io::ErrorKind::UnexpectedEof.into(),
        Err(err) => err,
    }
}

/// `conn.go:660-849` as it reads records before the handshake is complete, then
/// `readClientFinished` (`handshake_server_tls13.go:1154-1175`).
async fn read_finished<C: AsyncRead + Unpin + ?Sized>(
    client: &mut C,
    mut raw: Vec<u8>,
    mut key: RecordKey,
    awaiting: AwaitingFinished,
) -> Result<(TrafficSecrets, Vec<u8>), Refusal> {
    let mut handshake = Vec::new();
    let mut useless = 0;
    loop {
        let (header, len) = loop {
            if let Some(header) = record_header(&raw)? {
                break header;
            }
            fill(client, &mut raw).await?;
        };
        while raw.len() < HEADER + len {
            fill(client, &mut raw).await?;
        }
        let mut body: Vec<u8> = raw.drain(..HEADER + len).skip(HEADER).collect();
        let (kind, data) = if header[0] == CT_CHANGE_CIPHER_SPEC {
            (CT_CHANGE_CIPHER_SPEC, body)
        } else {
            let opened = key
                .open_padded(&header, &mut body)
                .map_err(|_| refused(BAD_RECORD_MAC, "REALITY: client record decrypt"))?;
            if header[0] != CT_APPLICATION_DATA {
                return Err(unexpected());
            }
            if body.len() > TAG_LEN + MAX_PLAINTEXT + 1 {
                return Err(refused(RECORD_OVERFLOW, "REALITY: client record overflow"));
            }
            let (kind, len) = opened.ok_or_else(unexpected)?;
            body.truncate(len);
            (kind, body)
        };
        if data.len() > MAX_PLAINTEXT {
            return Err(refused(RECORD_OVERFLOW, "REALITY: client record overflow"));
        }
        if kind != CT_HANDSHAKE && !handshake.is_empty() {
            return Err(unexpected());
        }
        match (kind, data.as_slice()) {
            (CT_ALERT, [_, CLOSE_NOTIFY]) => {
                return Err(Refusal::quiet(io::ErrorKind::UnexpectedEof.into()));
            }
            (CT_ALERT, [_, USER_CANCELED]) | (CT_CHANGE_CIPHER_SPEC, [1]) => {
                useless += 1;
                if useless > MAX_USELESS {
                    return Err(unexpected());
                }
                continue;
            }
            (CT_ALERT, [_, alert]) => {
                let alert = format!("REALITY: client alert {alert}");
                return Err(Refusal::quiet(io::Error::other(alert)));
            }
            (CT_CHANGE_CIPHER_SPEC, _) => {
                return Err(refused(DECODE_ERROR, "REALITY: client change_cipher_spec"));
            }
            (CT_HANDSHAKE, [_, ..]) => handshake.extend_from_slice(&data),
            _ => return Err(unexpected()),
        }
        let Some(message) = whole_message(&handshake)? else {
            continue;
        };
        match message.first() {
            Some(&HS_FINISHED) => {}
            Some(kind) if GO_MESSAGES.contains(kind) => return Err(unexpected()),
            // `u_conn.go:829-830`, then `conn.go:1247-1252`: Go sends this alert twice.
            _ => {
                return Err(Refusal {
                    alerts: vec![UNEXPECTED_MESSAGE; 2],
                    error: invalid_data("REALITY: unknown client handshake message"),
                });
            }
        }
        let secrets = awaiting
            .client_finished(message)
            .map_err(|_| refused(DECRYPT_ERROR, "REALITY: client Finished"))?;
        // `setReadTrafficSecret` (`conn.go:1787-1790`).
        if message.len() != handshake.len() {
            return Err(unexpected());
        }
        return Ok((secrets, raw));
    }
}

fn record_header(raw: &[u8]) -> Result<Option<([u8; HEADER], usize)>, Refusal> {
    let Some(header) = raw
        .get(..HEADER)
        .and_then(|h| <[u8; HEADER]>::try_from(h).ok())
    else {
        return Ok(None);
    };
    let [kind, major, minor, hi, lo] = header;
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    if kind == SSL2 || [major, minor] != [3, 3] {
        return Err(refused(PROTOCOL_VERSION, "REALITY: client record version"));
    }
    if len > MAX_CIPHERTEXT {
        return Err(refused(RECORD_OVERFLOW, "REALITY: client record overflow"));
    }
    Ok(Some((header, len)))
}

/// `conn.go:1164-1185`.
fn whole_message(handshake: &[u8]) -> Result<Option<&[u8]>, Refusal> {
    let Some([kind, a, b, c]) = handshake.get(..4) else {
        return Ok(None);
    };
    let len = (usize::from(*a) << 16) | (usize::from(*b) << 8) | usize::from(*c);
    let max = match *kind {
        HS_CERTIFICATE => MAX_CERTIFICATE_MESSAGE,
        _ => MAX_HANDSHAKE,
    };
    if len > max {
        return Err(refused(
            INTERNAL_ERROR,
            "REALITY: client handshake message too large",
        ));
    }
    Ok(handshake.get(..4 + len))
}

async fn fill<C: AsyncRead + Unpin + ?Sized>(
    client: &mut C,
    raw: &mut Vec<u8>,
) -> Result<(), Refusal> {
    let mut buf = [0; 4096];
    let read = client.read(&mut buf).await.map_err(Refusal::quiet)?;
    let Some(chunk) = buf.get(..read).filter(|chunk| !chunk.is_empty()) else {
        return Err(Refusal::quiet(io::ErrorKind::UnexpectedEof.into()));
    };
    raw.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncWriteExt, duplex};
    use tokio::time::Instant;

    use super::super::flight::ServerFlight;
    use super::super::testing::{reality_cert, record};
    use super::*;
    use crate::reality::Suite;

    type Sends = Box<dyn FnOnce(&mut RecordKey) -> Vec<u8>>;

    fn plain(bytes: &[u8]) -> Sends {
        let bytes = bytes.to_vec();
        Box::new(move |_| bytes)
    }

    fn sealed(records: &[(u8, &[u8])]) -> Sends {
        let records: Vec<(u8, Vec<u8>)> = records.iter().map(|(k, d)| (*k, d.to_vec())).collect();
        Box::new(move |key| {
            records
                .iter()
                .flat_map(|(kind, data)| key.seal(*kind, data).unwrap())
                .collect()
        })
    }

    async fn refusal_with(
        early: Vec<u8>,
        owed: usize,
        client_sends: Sends,
        dest_sends: &[u8],
        dest_closes: bool,
    ) -> (io::ErrorKind, Vec<u8>) {
        let flight = ServerFlight::new(Suite::Aes128Gcm, &[5; 32], b"hello", b"server");
        let client_key = flight.client_key().unwrap();
        let client_sends = client_sends(&mut flight.client_key().unwrap());
        let cert = reality_cert();
        let (_, awaiting) = flight
            .messages(&[], &cert.for_client(&[3; 32]), &cert)
            .unwrap();
        let mut alert_key = awaiting.server_application_key().unwrap();
        let due = FinishedDue {
            client_key,
            server_key: awaiting.server_application_key().unwrap(),
            awaiting,
        };
        let (mut client, mut far_client) = duplex(1 << 16);
        let (mut dest, mut far_dest) = duplex(1 << 16);
        far_client.write_all(&client_sends).await.unwrap();
        far_dest.write_all(dest_sends).await.unwrap();
        let _dest_open = (!dest_closes).then_some(far_dest);
        let err = client_finished(&mut client, early, &mut dest, owed, due)
            .await
            .err()
            .unwrap();
        let mut heard = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), far_client.read_to_end(&mut heard))
            .await
            .expect("client left open")
            .unwrap();
        (err.kind(), alerts(&mut alert_key, &heard))
    }

    async fn refusal(client_sends: Sends) -> (io::ErrorKind, Vec<u8>) {
        refusal_with(Vec::new(), 0, client_sends, b"", false).await
    }

    fn alerts(key: &mut RecordKey, heard: &[u8]) -> Vec<u8> {
        assert_eq!(heard.len() % 24, 0, "{heard:?}");
        heard
            .chunks(24)
            .map(|record| {
                let header: [u8; HEADER] = record[..HEADER].try_into().unwrap();
                assert_eq!(header, [CT_APPLICATION_DATA, 3, 3, 0, 19], "{heard:?}");
                let mut body = record[HEADER..].to_vec();
                let (kind, len) = key.open_in_place(&header, &mut body).unwrap();
                assert_eq!((kind, len, body[0]), (CT_ALERT, 2, FATAL));
                body[1]
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_has_fifteen_seconds_for_its_finished() {
        let start = Instant::now();
        let ended = refusal_with(Vec::new(), 0, plain(&[]), b"more from dest", false).await;
        assert_eq!(ended, (io::ErrorKind::TimedOut, vec![]));
        assert_eq!(start.elapsed(), Duration::from_secs(15));
    }

    #[tokio::test(start_paused = true)]
    async fn a_dest_that_closes_first_ends_the_handshake() {
        let start = Instant::now();
        let ended = refusal_with(Vec::new(), 0, plain(&[]), b"", true).await;
        assert_eq!(ended, (io::ErrorKind::UnexpectedEof, vec![]));
        assert!(start.elapsed() < FINISHED_TIMEOUT);
    }

    /// `reality.go:539-551`: what `dest` still owed of a record is not its answer to the client.
    #[tokio::test(start_paused = true)]
    async fn what_dest_still_owed_is_read_before_dest_is_judged() {
        let ended = refusal_with(Vec::new(), 5, plain(&[]), b"owed!", true).await;
        assert_eq!(ended, (io::ErrorKind::UnexpectedEof, vec![]));
    }

    #[tokio::test(start_paused = true)]
    async fn what_came_with_the_hello_is_read_first() {
        let early = record(CT_CHANGE_CIPHER_SPEC, &[2]);
        let ended = refusal_with(early, 0, plain(&[]), b"", false).await;
        assert_eq!(ended, (io::ErrorKind::InvalidData, vec![DECODE_ERROR]));
    }

    #[tokio::test(start_paused = true)]
    async fn change_cipher_specs_are_let_by_up_to_go_s_limit() {
        let ccs = record(CT_CHANGE_CIPHER_SPEC, &[1]);
        let ended = refusal(plain(&ccs.repeat(MAX_USELESS))).await;
        assert_eq!(ended, (io::ErrorKind::TimedOut, vec![]));
        let ended = refusal(plain(&ccs.repeat(MAX_USELESS + 1))).await;
        assert_eq!(
            ended,
            (io::ErrorKind::InvalidData, vec![UNEXPECTED_MESSAGE])
        );
    }

    /// `conn.go:696-726`, `:737-743`, `:797-798`.
    #[tokio::test(start_paused = true)]
    async fn a_record_go_would_not_take_is_answered_with_its_alert() {
        let refused = [
            (record(CT_HANDSHAKE, &[20, 0, 0, 0]), BAD_RECORD_MAC),
            (record(CT_CHANGE_CIPHER_SPEC, &[2]), DECODE_ERROR),
            (record(CT_APPLICATION_DATA, &[0; 40]), BAD_RECORD_MAC),
            (
                record(CT_APPLICATION_DATA, &[0; TAG_LEN + MAX_PLAINTEXT + 2]),
                BAD_RECORD_MAC,
            ),
            (vec![CT_CHANGE_CIPHER_SPEC, 3, 1, 0, 1, 1], PROTOCOL_VERSION),
            (vec![23, 3, 3, 0x41, 0x01], RECORD_OVERFLOW),
            (vec![SSL2, 3, 3, 0, 1], PROTOCOL_VERSION),
            (
                record(CT_CHANGE_CIPHER_SPEC, &[1; MAX_PLAINTEXT]),
                DECODE_ERROR,
            ),
            (
                record(CT_CHANGE_CIPHER_SPEC, &[1; MAX_PLAINTEXT + 1]),
                RECORD_OVERFLOW,
            ),
        ];
        for (wire, alert) in refused {
            let ended = refusal(plain(&wire)).await;
            assert_eq!(ended, (io::ErrorKind::InvalidData, vec![alert]), "{wire:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_record_as_long_as_gos_ciphertext_limit_is_waited_for() {
        let ended = refusal(plain(&[23, 3, 3, 0x41, 0x00])).await;
        assert_eq!(ended, (io::ErrorKind::TimedOut, vec![]));
    }

    /// `conn.go:426-439`, `:756-835`, `:1195-1252`, `handshake_server_tls13.go:1163-1175`.
    #[tokio::test(start_paused = true)]
    async fn what_opens_to_something_go_would_not_take_is_answered_with_its_alert() {
        const UNEXPECTED: &[u8] = &[UNEXPECTED_MESSAGE];
        let hello_request: &[u8] = &[0, 0, 0, 0];
        let not_gos: &[u8] = &[77, 0, 0, 0];
        let wrong_finished = [&[HS_FINISHED, 0, 0, 32][..], &[0; 32]].concat();
        let trailing = [&wrong_finished[..], &[0]].concat();
        let refused: [(u8, &[u8], &[u8]); 9] = [
            (0, &[], UNEXPECTED),
            (77, b"x", UNEXPECTED),
            (CT_APPLICATION_DATA, b"early", UNEXPECTED),
            (CT_ALERT, &[2], UNEXPECTED),
            (CT_HANDSHAKE, &[], UNEXPECTED),
            (CT_HANDSHAKE, hello_request, UNEXPECTED),
            (CT_HANDSHAKE, not_gos, &[UNEXPECTED_MESSAGE; 2]),
            (CT_HANDSHAKE, &wrong_finished, &[DECRYPT_ERROR]),
            (CT_HANDSHAKE, &trailing, &[DECRYPT_ERROR]),
        ];
        for (kind, data, alerts) in refused {
            let ended = refusal(sealed(&[(kind, data)])).await;
            assert_eq!(
                ended,
                (io::ErrorKind::InvalidData, alerts.to_vec()),
                "{kind} {data:?}"
            );
        }
    }

    /// `conn.go:430-432`: the limit is on what opens, padding and all.
    #[tokio::test(start_paused = true)]
    async fn a_record_padded_past_gos_plaintext_limit_is_refused() {
        for (inner, ended) in [
            (MAX_PLAINTEXT + 1, (io::ErrorKind::TimedOut, vec![])),
            (
                MAX_PLAINTEXT + 2,
                (io::ErrorKind::InvalidData, vec![RECORD_OVERFLOW]),
            ),
        ] {
            let seal: Sends = Box::new(move |key| {
                key.seal_to(CT_HANDSHAKE, &[HS_FINISHED], HEADER + inner + TAG_LEN)
                    .unwrap()
            });
            assert_eq!(refusal(seal).await, ended, "{inner}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn alerts_before_the_finished_are_read_as_go_reads_them() {
        let cases = [
            (&[1, CLOSE_NOTIFY], io::ErrorKind::UnexpectedEof),
            (&[1, USER_CANCELED], io::ErrorKind::TimedOut),
            (&[2, 40], io::ErrorKind::Other),
        ];
        for (data, kind) in cases {
            let ended = refusal(sealed(&[(CT_ALERT, data)])).await;
            assert_eq!(ended, (kind, vec![]), "{data:?}");
        }
    }

    /// `conn.go:755-758`.
    #[tokio::test(start_paused = true)]
    async fn nothing_comes_between_the_pieces_of_a_handshake_message() {
        let split = [
            (CT_HANDSHAKE, &[HS_FINISHED, 0][..]),
            (CT_CHANGE_CIPHER_SPEC, &[1][..]),
        ];
        let ended = refusal(sealed(&split)).await;
        assert_eq!(
            ended,
            (io::ErrorKind::InvalidData, vec![UNEXPECTED_MESSAGE])
        );
    }

    /// `conn.go:1170-1185`: a Certificate may be longer than other messages.
    #[tokio::test(start_paused = true)]
    async fn a_message_claiming_more_than_go_takes_is_refused_at_once() {
        let cases = [
            (
                HS_FINISHED,
                [0x01, 0x00, 0x01],
                (io::ErrorKind::InvalidData, vec![INTERNAL_ERROR]),
            ),
            (
                HS_CERTIFICATE,
                [0x01, 0x00, 0x01],
                (io::ErrorKind::TimedOut, vec![]),
            ),
            (
                HS_CERTIFICATE,
                [0x04, 0x00, 0x01],
                (io::ErrorKind::InvalidData, vec![INTERNAL_ERROR]),
            ),
        ];
        for (kind, len, ended) in cases {
            let header = [kind, len[0], len[1], len[2]];
            assert_eq!(
                refusal(sealed(&[(CT_HANDSHAKE, &header)])).await,
                ended,
                "{header:?}"
            );
        }
    }
}
