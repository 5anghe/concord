//! The `.mrs` container: a zstd stream holding a header and a domain or IP-CIDR set.

use std::io::Read;

use concord_common::budget::{
    BoundedReader, BudgetExceeded, DEFAULT_MRS_INFLATE_LIMIT, max_slice_bytes,
};
use concord_common::cidr::IpCidrSet;
use ruzstd::decoding::errors::FrameDecoderError;
use ruzstd::decoding::{FrameDecoder, StreamingDecoder};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

use crate::cidr_set;
use crate::domain_set::DomainSet;
use crate::error::FormatError;

pub const MAGIC: [u8; 4] = [b'M', b'R', b'S', 1];
/// RFC 8878 §3.1.1.2.3 zstd maximum block size (128 KiB), also `ruzstd 0.9.1`'s `MAX_BLOCK_SIZE`
/// (`SLACK = 2 * MAX_BLOCK_SIZE` in `src/decoding/ringbuffer.rs:85`).
const ZSTD_MAX_BLOCK_SIZE: u64 = 128 * 1024;
/// RFC 8878 §3.1.1.3.1.1 maximum 20-bit RLE literals `Regenerated_Size` (`2^20 - 1` = 1,048,575 B).
/// In `ruzstd 0.9.1` (`blocks/literals_section.rs:148-153`, `literals_section_decoder.rs:23-25`,
/// `block_decoder.rs:188-206`, `sequence_execution.rs:13-54`), a malformed compressed block can
/// push up to `ZSTD_MAX_BLOCK_SIZE + ZSTD_MAX_RLE_LITERALS` bytes into the `RingBuffer` before
/// the outer `BoundedReader` observes the block.
const ZSTD_MAX_RLE_LITERALS: u64 = (1 << 20) - 1;

/// The two behaviors an `.mrs` file can carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MrsBehavior {
    Domain,
    IpCidr,
}

impl MrsBehavior {
    fn byte(self) -> u8 {
        match self {
            MrsBehavior::Domain => 0,
            MrsBehavior::IpCidr => 1,
        }
    }
}

#[derive(Debug)]
pub enum MrsPayload {
    Domain(DomainSet),
    IpCidr(IpCidrSet),
}

#[derive(Debug)]
pub struct Mrs {
    pub count: u64,
    pub payload: MrsPayload,
}

pub(crate) struct Cursor<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Cursor { buf, at: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len() - self.at
    }

    pub(crate) fn position(&self) -> usize {
        self.at
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Result<&'a [u8], FormatError> {
        let end = self
            .at
            .checked_add(len)
            .ok_or_else(|| FormatError::new("unexpected EOF"))?;
        let out = self
            .buf
            .get(self.at..end)
            .ok_or_else(|| FormatError::new("unexpected EOF"))?;
        self.at = end;
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, FormatError> {
        Ok(self.bytes(1)?.first().copied().unwrap_or(0))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, FormatError> {
        let raw: [u8; 8] = self
            .bytes(8)?
            .try_into()
            .map_err(|_| FormatError::new("unexpected EOF"))?;
        Ok(u64::from_be_bytes(raw))
    }

    pub(crate) fn i64(&mut self) -> Result<i64, FormatError> {
        Ok(self.u64()? as i64)
    }

    pub(crate) fn array16(&mut self) -> Result<[u8; 16], FormatError> {
        self.bytes(16)?
            .try_into()
            .map_err(|_| FormatError::new("unexpected EOF"))
    }
}

pub fn is_zstd(buf: &[u8]) -> bool {
    buf.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
}

fn read_err(err: std::io::Error) -> FormatError {
    if let Some(exceeded) = BudgetExceeded::from_io(&err) {
        return FormatError::Budget(exceeded);
    }
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        return FormatError::new("unexpected EOF");
    }
    FormatError::new(err.to_string())
}

/// Compile-time proof that `ruzstd 0.9.1`'s `RingBuffer` capacity stays strictly below 32-bit
/// `isize::MAX` (`i32::MAX`) under the 128 MiB window cap and worst-case malformed single block
/// (`src/decoding/ringbuffer.rs:47-53,64-102,243-250`: `SLACK = 2 * ZSTD_MAX_BLOCK_SIZE`,
/// `required = len + amount + 1`, `new_cap = (required - SLACK).next_power_of_two() + SLACK + 1`).
const _: () = {
    let slack = 2 * ZSTD_MAX_BLOCK_SIZE;
    let max_block_output = ZSTD_MAX_BLOCK_SIZE + ZSTD_MAX_RLE_LITERALS;
    let required = DEFAULT_MRS_INFLATE_LIMIT + max_block_output + 1;
    let max_ringbuffer_cap = (required - slack).next_power_of_two() + slack + 1;
    assert!(max_ringbuffer_cap < i32::MAX as u64);
};

/// Reads an `.mrs` file whose header must declare `expected`, enforcing the default inflate cap.
pub fn decode(buf: &[u8], expected: MrsBehavior) -> Result<Mrs, FormatError> {
    decode_bounded(buf, expected, DEFAULT_MRS_INFLATE_LIMIT)
}

/// Reads an `.mrs` file whose header must declare `expected`, capping ruzstd's internal
/// window at `min(128 MiB, max_uncompressed)` and capping declared frame size and actual
/// uncompressed output at `min(max_uncompressed, isize::MAX)`.
pub fn decode_bounded(
    buf: &[u8],
    expected: MrsBehavior,
    max_uncompressed: u64,
) -> Result<Mrs, FormatError> {
    let output_limit = max_uncompressed.min(max_slice_bytes());
    let window_limit = FrameDecoder::new()
        .max_window_size()
        .min(DEFAULT_MRS_INFLATE_LIMIT)
        .min(output_limit);
    let decoder =
        StreamingDecoder::new_with_max_window_size(buf, window_limit).map_err(|err| match err {
            FrameDecoderError::WindowSizeTooBig { requested, .. } => {
                FormatError::Budget(BudgetExceeded {
                    limit: window_limit,
                    attempted: requested,
                })
            }
            other => FormatError::new(other.to_string()),
        })?;
    let declared = decoder.decoder.content_size();
    if declared > output_limit {
        return Err(FormatError::Budget(BudgetExceeded {
            limit: output_limit,
            attempted: declared,
        }));
    }
    let mut reader = BoundedReader::new(decoder, output_limit);
    let mut header = [0u8; 4 + 1 + 8 + 8];
    reader.read_exact(&mut header).map_err(read_err)?;
    let mut cur = Cursor::new(&header);
    if cur.bytes(4)? != MAGIC {
        return Err(FormatError::new("invalid MrsMagic bytes"));
    }
    if cur.u8()? != expected.byte() {
        return Err(FormatError::new("invalid behavior"));
    }
    let count = cur.i64()?;
    let extra = cur.i64()?;
    if extra < 0 {
        return Err(FormatError::new("length is invalid"));
    }
    let extra = extra as u64;
    if extra > reader.budget().remaining() {
        return Err(FormatError::Budget(reader.budget().exceeded(extra)));
    }
    if extra > 0 {
        let skipped = std::io::copy(&mut (&mut reader).take(extra), &mut std::io::sink())
            .map_err(read_err)?;
        if skipped < extra {
            return Err(FormatError::new("unexpected EOF"));
        }
    }
    let body = reader.read_to_vec().map_err(read_err)?;
    let payload = match expected {
        MrsBehavior::Domain => MrsPayload::Domain(DomainSet::read_bin(&body)?.0),
        MrsBehavior::IpCidr => MrsPayload::IpCidr(cidr_set::read_bin(&body)?.0),
    };
    Ok(Mrs {
        count: u64::try_from(count).unwrap_or(0),
        payload,
    })
}

pub fn encode(count: u64, payload: &MrsPayload) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(&MAGIC);
    let behavior = match payload {
        MrsPayload::Domain(_) => MrsBehavior::Domain,
        MrsPayload::IpCidr(_) => MrsBehavior::IpCidr,
    };
    raw.push(behavior.byte());
    raw.extend_from_slice(&(count as i64).to_be_bytes());
    raw.extend_from_slice(&0i64.to_be_bytes());
    match payload {
        MrsPayload::Domain(set) => set.write_bin(&mut raw),
        MrsPayload::IpCidr(set) => cidr_set::write_bin(set, &mut raw),
    }
    compress_to_vec(raw.as_slice(), CompressionLevel::Fastest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain_set::DomainSetBuilder;

    #[test]
    fn domain_file_round_trips() {
        let mut builder = DomainSetBuilder::new();
        builder.insert("+.example.com").unwrap();
        builder.insert("exact.org").unwrap();
        let set = builder.build().unwrap();
        let bytes = encode(2, &MrsPayload::Domain(set));
        assert!(is_zstd(&bytes));
        let read = decode(&bytes, MrsBehavior::Domain).unwrap();
        assert_eq!(read.count, 2);
        let MrsPayload::Domain(set) = read.payload else {
            panic!("not a domain set");
        };
        assert!(set.has("www.example.com") && set.has("exact.org"));
        assert!(!set.has("www.exact.org"));
    }

    #[test]
    fn ip_file_round_trips() {
        let mut set = IpCidrSet::new();
        assert!(set.add_str("10.0.0.0/8"));
        assert!(set.add_str("2001:db8::/32"));
        set.merge();
        let bytes = encode(2, &MrsPayload::IpCidr(set));
        let read = decode(&bytes, MrsBehavior::IpCidr).unwrap();
        let MrsPayload::IpCidr(set) = read.payload else {
            panic!("not an ip set");
        };
        assert!(set.contains("10.1.2.3".parse().unwrap()));
        assert!(set.contains("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn behavior_mismatch_and_garbage_are_errors() {
        let mut set = IpCidrSet::new();
        set.add_str("10.0.0.0/8");
        set.merge();
        let bytes = encode(1, &MrsPayload::IpCidr(set));
        assert_eq!(
            decode(&bytes, MrsBehavior::Domain).unwrap_err().to_string(),
            "invalid behavior"
        );
        assert!(decode(b"(\xb5/\xfdgarbage", MrsBehavior::Domain).is_err());
        assert!(decode(b"", MrsBehavior::Domain).is_err());
    }

    #[test]
    fn decode_bounded_rejects_oversized_window_and_streaming_body_and_bad_magic() {
        // 1. Tiny valid MRS payload (well under 4 KiB uncompressed) whose zstd frame declares a
        //    128 KiB window (> 4 KiB) is rejected specifically by the frame window cap.
        let mut builder = DomainSetBuilder::new();
        builder.insert("one.example.com").unwrap();
        let encoded = encode(1, &MrsPayload::Domain(builder.build().unwrap()));
        let win_err = decode_bounded(&encoded, MrsBehavior::Domain, 4096).unwrap_err();
        assert!(
            win_err.to_string().contains("length limit exceeded")
                && win_err.to_string().contains("4096"),
            "{win_err}"
        );

        // 2. Streaming frame without frame_content_size whose window (128 KiB) fits within budget
        //    (160 KiB) but whose actual valid MRS output exceeds 160 KiB is rejected on output.
        let mut large_raw = Vec::new();
        large_raw.extend_from_slice(&MAGIC);
        large_raw.push(MrsBehavior::Domain.byte());
        large_raw.extend_from_slice(&0i64.to_be_bytes());
        large_raw.extend_from_slice(&0i64.to_be_bytes());
        large_raw.resize(220 * 1024, 0);
        let large_zstd = compress_to_vec(large_raw.as_slice(), CompressionLevel::Fastest);
        let out_err = decode_bounded(&large_zstd, MrsBehavior::Domain, 160 * 1024).unwrap_err();
        assert!(
            out_err.to_string().contains("length limit exceeded")
                && out_err.to_string().contains(&(160 * 1024).to_string()),
            "{out_err}"
        );

        // 3. Streaming frame without frame_content_size: bad magic fails at 21-byte header.
        let mut bad_raw = vec![0u8; 256 * 1024];
        bad_raw[..4].copy_from_slice(b"NOPE");
        let compressed = compress_to_vec(bad_raw.as_slice(), CompressionLevel::Fastest);
        let magic_err = decode_bounded(&compressed, MrsBehavior::Domain, 512 * 1024).unwrap_err();
        assert!(
            magic_err.to_string().contains("invalid MrsMagic bytes"),
            "{magic_err}"
        );

        // 4. Window fits within cap (1 KiB <= 160 KiB) but declared frame_content_size (220 KiB)
        //    exceeds budget (160 KiB): rejected at header with typed BudgetExceeded source.
        let mut declared_too_large = vec![0x28, 0xB5, 0x2F, 0xFD, 0x80, 0x00];
        declared_too_large.extend_from_slice(&(220u32 * 1024).to_le_bytes());
        let decl_err =
            decode_bounded(&declared_too_large, MrsBehavior::Domain, 160 * 1024).unwrap_err();
        assert!(
            matches!(
                decl_err,
                FormatError::Budget(BudgetExceeded {
                    limit: 163_840,
                    attempted: 225_280,
                })
            ),
            "{decl_err}"
        );
        assert!(std::error::Error::source(&decl_err).is_some());

        // 5. Explicit large size-limit (512 MiB) never raises window above baseline 128 MiB.
        let mut huge_window = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 18 << 3]; // window = 256 MiB
        huge_window.extend_from_slice(&[0u8; 4]);
        let cap_err =
            decode_bounded(&huge_window, MrsBehavior::Domain, 512 * 1024 * 1024).unwrap_err();
        let baseline_window = FrameDecoder::new().max_window_size();
        assert!(
            matches!(
                cap_err,
                FormatError::Budget(BudgetExceeded {
                    limit,
                    attempted: 268_435_456,
                }) if limit == baseline_window
            ),
            "{cap_err}"
        );
    }
}
