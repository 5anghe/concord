//! `GeoSite.dat`: a v2ray protobuf list, streamed one category and one domain at a time.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};

use aho_corasick::AhoCorasick;
use concord_common::budget::{BudgetExceeded, ByteBudget, check_slice_len};
use prost::encoding::WireType;
use regex::Regex;

use crate::domain_set::{DomainSet, DomainSetBuilder};
use crate::error::InvalidDomain;

#[derive(Debug, thiserror::Error)]
pub enum DatError {
    #[error("failed to read bytes")]
    Read(#[source] io::Error),
    #[error("failed to read expected length of bytes")]
    ShortRead(#[source] io::Error),
    #[error("invalid geodata file")]
    Invalid,
    #[error("invalid geodata varint length")]
    InvalidVarint,
    #[error("invalid UTF-8 in geodata file: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
    #[error("code not found")]
    CodeNotFound,
    #[error("unsupported domain type {0}")]
    UnsupportedDomainType(i32),
    #[error("{0}")]
    Budget(
        #[source]
        #[from]
        BudgetExceeded,
    ),
    #[error("failed to create domain matcher, base error: {0}")]
    Regex(#[from] regex::Error),
    #[error("{0}")]
    Domain(
        #[source]
        #[from]
        InvalidDomain,
    ),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MatchPolarity {
    Positive,
    Negated,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct DomainRecord {
    kind: i32,
    value: String,
    attributes: Vec<String>,
}

const KIND_PLAIN: i32 = 0;
const KIND_REGEX: i32 = 1;
const KIND_DOMAIN: i32 = 2;
const KIND_FULL: i32 = 3;
const READ_BUFFER: usize = 16 * 1024;
const GROUP_DEPTH_LIMIT: u32 = 100;

/// Streams a single GeoSite category directly into a [`SiteMatcher`] without buffering the
/// whole entry or decoding an intermediate `Vec<Domain>`.
pub(crate) fn load_site_file(
    file: File,
    code: &str,
    attrs: &[String],
    polarity: MatchPolarity,
    limit: u64,
) -> Result<SiteMatcher, DatError> {
    load_site_in(
        BufReader::with_capacity(READ_BUFFER, file),
        code,
        attrs,
        polarity,
        limit,
    )
}

pub(crate) fn load_site_in<R: Read + Seek>(
    reader: R,
    code: &str,
    attrs: &[String],
    polarity: MatchPolarity,
    limit: u64,
) -> Result<SiteMatcher, DatError> {
    let mut acc = SiteAccumulator::new(attrs, polarity);
    scan_entry_domains(reader, code, limit, |domain| acc.push(domain))?;
    Ok(acc.finish())
}

/// Validates that `code` exists and its domain records decode within `limit`, streaming directly
/// from `reader` without mapping or loading the entire database onto the heap.
pub(crate) fn validate_site_reader<R: Read + Seek>(
    reader: R,
    code: &str,
    limit: u64,
) -> Result<(), DatError> {
    validate_site_in(BufReader::with_capacity(READ_BUFFER, reader), code, limit)
}

pub(crate) fn validate_site_in<R: Read + Seek>(
    reader: R,
    code: &str,
    limit: u64,
) -> Result<(), DatError> {
    scan_entry_domains(reader, code, limit, |domain| match domain.kind {
        KIND_PLAIN | KIND_REGEX | KIND_DOMAIN | KIND_FULL => Ok(()),
        other => Err(DatError::UnsupportedDomainType(other)),
    })
}

fn scan_entry_domains<R: Read + Seek>(
    mut reader: R,
    code: &str,
    limit: u64,
    mut on_domain: impl FnMut(DomainRecord) -> Result<(), DatError>,
) -> Result<(), DatError> {
    let start = reader.stream_position().map_err(DatError::Read)?;
    let end = reader.seek(SeekFrom::End(0)).map_err(DatError::Read)?;
    let total = end.saturating_sub(start);
    if total > limit {
        return Err(DatError::Budget(BudgetExceeded {
            limit,
            attempted: total,
        }));
    }
    reader
        .seek(SeekFrom::Start(start))
        .map_err(DatError::Read)?;
    let wanted_code = code.to_lowercase();
    loop {
        let mut tag = [0u8; 1];
        match reader.read(&mut tag) {
            Ok(0) => return Err(DatError::CodeNotFound),
            Ok(_) => {}
            Err(err) => return Err(DatError::Read(err)),
        }
        if tag[0] != 10 {
            return Err(DatError::Invalid);
        }
        let (length, _) = read_varint(&mut reader)?;
        let entry_pos = reader.stream_position().map_err(DatError::Read)?;
        if length > end.saturating_sub(entry_pos) {
            return Err(DatError::Invalid);
        }
        let mut inner_tag = [0u8; 1];
        reader
            .read_exact(&mut inner_tag)
            .map_err(DatError::ShortRead)?;
        if inner_tag[0] != 10 {
            return Err(DatError::Invalid);
        }
        let (code_len, code_len_bytes) = read_varint(&mut reader)?;
        let prefix = 1u64
            .checked_add(code_len_bytes as u64)
            .and_then(|n| n.checked_add(code_len))
            .ok_or(DatError::Invalid)?;
        let rest = length.checked_sub(prefix).ok_or(DatError::Invalid)?;
        let code_len_usize = check_slice_len(code_len, limit)?;
        let mut name = vec![0u8; code_len_usize];
        reader.read_exact(&mut name).map_err(DatError::ShortRead)?;
        if String::from_utf8_lossy(&name).to_lowercase() == wanted_code {
            // Match prost's strict UTF-8 validation on the matched target category.
            let _ = String::from_utf8(name)?;
            return decode_entry_domains(&mut reader, prefix, rest, limit, &mut on_domain);
        }
        reader
            .seek_relative(i64::try_from(rest).map_err(|_| DatError::Invalid)?)
            .map_err(DatError::Read)?;
    }
}

fn decode_entry_domains<R: Read + Seek>(
    reader: &mut R,
    prefix: u64,
    rest: u64,
    limit: u64,
    on_domain: &mut impl FnMut(DomainRecord) -> Result<(), DatError>,
) -> Result<(), DatError> {
    let mut budget = ByteBudget::new(limit);
    budget.charge(prefix)?;
    let mut remaining = rest;
    let recursion = GROUP_DEPTH_LIMIT;
    while remaining > 0 {
        let (field, wire) = read_key(reader, &mut budget, &mut remaining)?;
        match field {
            1 => {
                if wire != WireType::LengthDelimited {
                    return Err(DatError::Invalid);
                }
                let _ = read_string(reader, &mut budget, &mut remaining)?;
            }
            2 => {
                if wire != WireType::LengthDelimited {
                    return Err(DatError::Invalid);
                }
                let (dom_len, len_bytes) = read_varint(reader)?;
                consume_budget(&mut budget, &mut remaining, len_bytes as u64)?;
                if dom_len > remaining {
                    return Err(DatError::Invalid);
                }
                let domain = decode_domain(reader, &mut budget, dom_len, recursion - 1)?;
                remaining -= dom_len;
                on_domain(domain)?;
            }
            _ => skip_field(reader, wire, field, &mut budget, &mut remaining, recursion)?,
        }
    }
    Ok(())
}

fn decode_domain<R: Read + Seek>(
    reader: &mut R,
    budget: &mut ByteBudget,
    len: u64,
    recursion: u32,
) -> Result<DomainRecord, DatError> {
    let mut remaining = len;
    let mut record = DomainRecord::default();
    while remaining > 0 {
        let (field, wire) = read_key(reader, budget, &mut remaining)?;
        match field {
            1 => {
                if wire != WireType::Varint {
                    return Err(DatError::Invalid);
                }
                let (val, n) = read_varint(reader)?;
                consume_budget(budget, &mut remaining, n as u64)?;
                record.kind = val as i32;
            }
            2 => {
                if wire != WireType::LengthDelimited {
                    return Err(DatError::Invalid);
                }
                record.value = read_string(reader, budget, &mut remaining)?;
            }
            3 => {
                if wire != WireType::LengthDelimited || recursion == 0 {
                    return Err(DatError::Invalid);
                }
                let (attr_len, n) = read_varint(reader)?;
                consume_budget(budget, &mut remaining, n as u64)?;
                if attr_len > remaining {
                    return Err(DatError::Invalid);
                }
                let key = decode_attribute(reader, budget, attr_len, recursion - 1)?;
                remaining -= attr_len;
                record.attributes.push(key);
            }
            _ => skip_field(reader, wire, field, budget, &mut remaining, recursion)?,
        }
    }
    Ok(record)
}

fn decode_attribute<R: Read + Seek>(
    reader: &mut R,
    budget: &mut ByteBudget,
    len: u64,
    recursion: u32,
) -> Result<String, DatError> {
    let mut remaining = len;
    let mut key = String::new();
    while remaining > 0 {
        let (field, wire) = read_key(reader, budget, &mut remaining)?;
        match field {
            1 => {
                if wire != WireType::LengthDelimited {
                    return Err(DatError::Invalid);
                }
                key = read_string(reader, budget, &mut remaining)?;
            }
            _ => skip_field(reader, wire, field, budget, &mut remaining, recursion)?,
        }
    }
    Ok(key)
}

fn read_varint_bytes<R: Read>(reader: &mut R) -> Result<([u8; 10], usize), DatError> {
    let mut buf = [0u8; 10];
    for (idx, slot) in buf.iter_mut().enumerate() {
        reader
            .read_exact(std::slice::from_mut(slot))
            .map_err(DatError::ShortRead)?;
        if *slot < 0x80 {
            return Ok((buf, idx + 1));
        }
    }
    Err(DatError::InvalidVarint)
}

fn read_key<R: Read>(
    reader: &mut R,
    budget: &mut ByteBudget,
    remaining: &mut u64,
) -> Result<(u32, WireType), DatError> {
    let (buf, n) = read_varint_bytes(reader)?;
    consume_budget(budget, remaining, n as u64)?;
    let mut slice = buf.get(..n).unwrap_or_default();
    prost::encoding::decode_key(&mut slice).map_err(|_| DatError::Invalid)
}

fn read_string<R: Read>(
    reader: &mut R,
    budget: &mut ByteBudget,
    remaining: &mut u64,
) -> Result<String, DatError> {
    let (len, n) = read_varint(reader)?;
    consume_budget(budget, remaining, n as u64)?;
    let size = check_slice_len(len, budget.remaining())?;
    consume_budget(budget, remaining, len)?;
    let mut bytes = vec![0u8; size];
    reader.read_exact(&mut bytes).map_err(DatError::ShortRead)?;
    Ok(String::from_utf8(bytes)?)
}

fn consume_budget(
    budget: &mut ByteBudget,
    remaining: &mut u64,
    bytes: u64,
) -> Result<(), DatError> {
    *remaining = remaining.checked_sub(bytes).ok_or(DatError::Invalid)?;
    budget.charge(bytes)?;
    Ok(())
}

/// Streams past an unknown field without buffering it into memory (`prost::encoding::skip_field`
/// requires `&mut impl Buf` and `DecodeContext::enter_recursion` is `pub(crate)`), sharing the
/// exact recursion allowance across `GeoSiteEntry -> Domain -> Attribute` and nested groups.
fn skip_field<R: Read + Seek>(
    reader: &mut R,
    wire: WireType,
    tag: u32,
    budget: &mut ByteBudget,
    remaining: &mut u64,
    recursion: u32,
) -> Result<(), DatError> {
    if recursion == 0 {
        return Err(DatError::Invalid);
    }
    match wire {
        WireType::Varint => {
            let (_, n) = read_varint(reader)?;
            consume_budget(budget, remaining, n as u64)
        }
        WireType::SixtyFourBit => {
            consume_budget(budget, remaining, 8)?;
            let mut fixed = [0u8; 8];
            reader.read_exact(&mut fixed).map_err(DatError::ShortRead)
        }
        WireType::ThirtyTwoBit => {
            consume_budget(budget, remaining, 4)?;
            let mut fixed = [0u8; 4];
            reader.read_exact(&mut fixed).map_err(DatError::ShortRead)
        }
        WireType::LengthDelimited => {
            let (len, n) = read_varint(reader)?;
            consume_budget(budget, remaining, n as u64)?;
            consume_budget(budget, remaining, len)?;
            reader
                .seek_relative(i64::try_from(len).map_err(|_| DatError::Invalid)?)
                .map_err(DatError::Read)
        }
        WireType::StartGroup => loop {
            if *remaining == 0 {
                return Err(DatError::Invalid);
            }
            let (inner_tag, inner_wire) = read_key(reader, budget, remaining)?;
            if inner_wire == WireType::EndGroup {
                if inner_tag != tag {
                    return Err(DatError::Invalid);
                }
                return Ok(());
            }
            skip_field(
                reader,
                inner_wire,
                inner_tag,
                budget,
                remaining,
                recursion - 1,
            )?;
        },
        WireType::EndGroup => Err(DatError::Invalid),
    }
}

fn read_varint<R: Read>(reader: &mut R) -> Result<(u64, usize), DatError> {
    let (buf, n) = read_varint_bytes(reader)?;
    let mut slice = buf.get(..n).unwrap_or_default();
    let value = prost::encoding::decode_varint(&mut slice).map_err(|_| DatError::InvalidVarint)?;
    Ok((value, n))
}

#[cfg(test)]
fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 128 {
        out.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

struct SiteAccumulator<'a> {
    attrs: &'a [String],
    polarity: MatchPolarity,
    builder: DomainSetBuilder,
    plain: Vec<Box<str>>,
    regexes: Vec<Regex>,
    count: usize,
}

impl<'a> SiteAccumulator<'a> {
    fn new(attrs: &'a [String], polarity: MatchPolarity) -> Self {
        SiteAccumulator {
            attrs,
            polarity,
            builder: DomainSetBuilder::new(),
            plain: Vec::new(),
            regexes: Vec::new(),
            count: 0,
        }
    }

    fn push(&mut self, domain: DomainRecord) -> Result<(), DatError> {
        if !self.attrs.iter().all(|want| {
            domain
                .attributes
                .iter()
                .any(|have| have.to_lowercase() == *want)
        }) {
            return Ok(());
        }
        self.count += 1;
        match domain.kind {
            KIND_PLAIN => self.plain.push(domain.value.into_boxed_str()),
            KIND_REGEX => self
                .regexes
                .push(Regex::new(&domain.value).map_err(DatError::Regex)?),
            KIND_DOMAIN => self
                .builder
                .insert(&format!("+.{}", domain.value))
                .map_err(DatError::Domain)?,
            KIND_FULL => self
                .builder
                .insert(&domain.value)
                .map_err(DatError::Domain)?,
            other => return Err(DatError::UnsupportedDomainType(other)),
        }
        Ok(())
    }

    fn finish(self) -> SiteMatcher {
        let plain_index = (self.plain.len() > 8)
            .then(|| AhoCorasick::new(self.plain.iter().map(|p| p.as_bytes())).ok())
            .flatten();
        SiteMatcher {
            set: self.builder.build(),
            plain: self.plain,
            plain_index,
            regexes: self.regexes,
            count: self.count,
            polarity: self.polarity,
        }
    }
}

/// One category of `GeoSite.dat`, ready to match host names.
#[derive(Debug)]
pub struct SiteMatcher {
    set: Option<DomainSet>,
    plain: Vec<Box<str>>,
    plain_index: Option<AhoCorasick>,
    regexes: Vec<Regex>,
    count: usize,
    polarity: MatchPolarity,
}

impl SiteMatcher {
    pub fn matches(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        match self.polarity {
            MatchPolarity::Positive => self.raw_match(host),
            MatchPolarity::Negated => !self.raw_match(host),
        }
    }

    fn raw_match(&self, host: &str) -> bool {
        if self.set.as_ref().is_some_and(|set| set.has(host)) {
            return true;
        }
        let plain = match &self.plain_index {
            Some(index) => index.is_match(host),
            None => self.plain.iter().any(|p| host.contains(&**p)),
        };
        plain || self.regexes.iter().any(|re| re.is_match(host))
    }

    pub fn count(&self) -> usize {
        self.count
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use prost::Message as _;

    use super::*;

    #[derive(Clone, PartialEq, prost::Message)]
    struct Attribute {
        #[prost(string, tag = "1")]
        key: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct Domain {
        #[prost(int32, tag = "1")]
        kind: i32,
        #[prost(string, tag = "2")]
        value: String,
        #[prost(message, repeated, tag = "3")]
        attribute: Vec<Attribute>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub(super) struct GeoSiteEntry {
        #[prost(string, tag = "1")]
        country_code: String,
        #[prost(message, repeated, tag = "2")]
        domain: Vec<Domain>,
    }

    pub(crate) fn site(code: &str, domains: &[(i32, &str, &[&str])]) -> Vec<u8> {
        let entry = GeoSiteEntry {
            country_code: code.to_uppercase(),
            domain: domains
                .iter()
                .map(|(kind, value, attrs)| Domain {
                    kind: *kind,
                    value: (*value).to_string(),
                    attribute: attrs
                        .iter()
                        .map(|key| Attribute {
                            key: (*key).to_string(),
                        })
                        .collect(),
                })
                .collect(),
        };
        let body = entry.encode_to_vec();
        let mut out = vec![10];
        write_varint(&mut out, body.len() as u64);
        out.extend_from_slice(&body);
        out
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::testing::site;
    use super::*;

    fn wrap_entry(body: &[u8]) -> Vec<u8> {
        let mut out = vec![10];
        write_varint(&mut out, body.len() as u64);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn load_site_streams_past_other_categories_and_enforces_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("GeoSite.dat");
        let mut data = site("cn", &[(KIND_DOMAIN, "baidu.com", &[])]);
        data.extend(site("google", &[(KIND_FULL, "www.google.com", &[])]));
        data.extend(site("ads", &[(KIND_PLAIN, "adservice", &["ads"])]));
        std::fs::write(&path, &data).unwrap();
        let matcher = load_site_file(
            File::open(&path).unwrap(),
            "GOOGLE",
            &[],
            MatchPolarity::Positive,
            4096,
        )
        .unwrap();
        assert_eq!(matcher.count(), 1);
        assert!(matcher.matches("www.google.com") && !matcher.matches("a.www.google.com"));
        assert!(matches!(
            load_site_file(
                File::open(&path).unwrap(),
                "nope",
                &[],
                MatchPolarity::Positive,
                4096,
            ),
            Err(DatError::CodeNotFound)
        ));
        let load_err = load_site_file(
            File::open(&path).unwrap(),
            "cn",
            &[],
            MatchPolarity::Positive,
            8,
        )
        .unwrap_err();
        assert!(
            matches!(load_err, DatError::Budget(BudgetExceeded { limit: 8, .. })),
            "{load_err}"
        );
        let err = validate_site_reader(File::open(&path).unwrap(), "cn", 8).unwrap_err();
        assert!(
            matches!(err, DatError::Budget(BudgetExceeded { limit: 8, .. })),
            "{err}"
        );
        validate_site_reader(File::open(&path).unwrap(), "cn", 4096).unwrap();
    }

    #[test]
    fn site_matcher_group_semantics_via_streaming_loader() {
        let bytes = site(
            "x",
            &[
                (KIND_DOMAIN, "baidu.com", &[]),
                (KIND_FULL, "exact.example", &[]),
                (KIND_PLAIN, "adservice", &[]),
                (KIND_REGEX, r"^ad[0-9]+\.net$", &[]),
            ],
        );
        let matcher =
            load_site_in(Cursor::new(&bytes), "x", &[], MatchPolarity::Positive, 4096).unwrap();
        assert!(matcher.matches("baidu.com") && matcher.matches("www.baidu.com"));
        assert!(matcher.matches("exact.example") && !matcher.matches("a.exact.example"));
        assert!(matcher.matches("my-adservice-1.org"));
        assert!(matcher.matches("ad42.net") && !matcher.matches("bad42.net"));
        assert!(!matcher.matches("") && !matcher.matches("google.com"));
        let negated =
            load_site_in(Cursor::new(&bytes), "x", &[], MatchPolarity::Negated, 4096).unwrap();
        assert!(negated.matches("google.com") && !negated.matches("baidu.com"));
        assert!(!negated.matches(""));
    }

    #[test]
    fn attributes_filter_the_category_via_streaming_loader() {
        let bytes = site(
            "x",
            &[
                (KIND_DOMAIN, "a.com", &["ads"]),
                (KIND_DOMAIN, "b.com", &["cn"]),
                (KIND_DOMAIN, "c.com", &["ads", "cn"]),
            ],
        );
        let matcher = load_site_in(
            Cursor::new(&bytes),
            "x",
            &["ads".to_string(), "cn".to_string()],
            MatchPolarity::Positive,
            4096,
        )
        .unwrap();
        assert!(matcher.matches("c.com") && !matcher.matches("a.com") && !matcher.matches("b.com"));
        assert_eq!(matcher.count(), 1);
    }

    #[test]
    fn target_category_matches_prost_acceptance_and_rejection_semantics() {
        use prost::Message as _;

        let domain_bytes = [8, 3, 18, 7, b'o', b'k', b'.', b't', b'e', b's', b't'];
        let make_nested_groups = |depth: usize, with_leaf: bool| -> Vec<u8> {
            let mut out = Vec::new();
            for _ in 0..depth {
                out.push((9 << 3) | 3); // StartGroup field 9
            }
            if with_leaf {
                out.extend_from_slice(&[(1 << 3), 42]);
            }
            for _ in 0..depth {
                out.push((9 << 3) | 4); // EndGroup field 9
            }
            out
        };
        let assert_matches_prost = |label: &str, body: &[u8], expect_ok: bool| {
            let prost_ok = testing::GeoSiteEntry::decode(body).is_ok();
            let wrapped = wrap_entry(body);
            let load_ok = load_site_in(
                Cursor::new(&wrapped),
                "cn",
                &[],
                MatchPolarity::Positive,
                1024 * 1024,
            )
            .is_ok();
            let val_ok = validate_site_in(Cursor::new(&wrapped), "cn", 1024 * 1024).is_ok();
            assert_eq!(prost_ok, expect_ok, "{label}: prost expectation");
            assert_eq!(
                load_ok, prost_ok,
                "{label}: load_site_in diverged from prost"
            );
            assert_eq!(
                val_ok, prost_ok,
                "{label}: validate_site_in diverged from prost"
            );
        };

        // 1. Unknown nested StartGroup/EndGroup accepted like prost.
        let mut with_group = vec![10, 2, b'c', b'n'];
        with_group.extend_from_slice(&make_nested_groups(1, true));
        with_group.push(18);
        with_group.push(domain_bytes.len() as u8);
        with_group.extend_from_slice(&domain_bytes);
        assert_matches_prost("shallow unknown group", &with_group, true);

        // 2. Duplicate country_code (bad UTF-8 / wrong wire), bad Domain wire, bad Domain.value UTF-8.
        let mut bad_dup_utf8 = vec![10, 2, b'c', b'n', 10, 2, 0xff, 0xfe];
        bad_dup_utf8.push(18);
        bad_dup_utf8.push(domain_bytes.len() as u8);
        bad_dup_utf8.extend_from_slice(&domain_bytes);
        assert_matches_prost("duplicate country_code bad UTF-8", &bad_dup_utf8, false);
        assert_matches_prost(
            "duplicate country_code wrong wire",
            &[10, 2, b'c', b'n', (1 << 3), 1],
            false,
        );
        assert_matches_prost(
            "domain wrong wire",
            &[10, 2, b'c', b'n', (2 << 3), 1],
            false,
        );
        assert_matches_prost(
            "domain value bad UTF-8",
            &[10, 2, b'c', b'n', 18, 6, 8, 3, 18, 2, 0xff, 0xfe],
            false,
        );

        // 3. Full-width key (> u32::MAX, i.e., tag = 1 << 29) rejected like prost.
        let mut wide_key = vec![10, 2, b'c', b'n'];
        write_varint(&mut wide_key, 1u64 << 32);
        wide_key.push(1);
        assert_matches_prost("key > u32::MAX", &wide_key, false);

        // 4. 10th-byte varint overflow (0x02 rejected; 0x01 = u64::MAX accepted on unknown field).
        let mut varint_overflow = vec![10, 2, b'c', b'n', (9 << 3)];
        varint_overflow.extend_from_slice(&[0x80; 9]);
        varint_overflow.push(0x02);
        assert_matches_prost("10th-byte varint overflow 0x02", &varint_overflow, false);

        let mut varint_u64_max = vec![10, 2, b'c', b'n', (9 << 3)];
        varint_u64_max.extend_from_slice(&[0xff; 9]);
        varint_u64_max.push(0x01);
        assert_matches_prost("10th-byte varint 0x01 (u64::MAX)", &varint_u64_max, true);

        // 5. Exact shared recursion boundary across GeoSiteEntry -> Domain -> Attribute.
        for (depth, with_leaf, expect_ok) in [
            (100, false, true),
            (101, false, false),
            (99, true, true),
            (100, true, false),
        ] {
            let mut body = vec![10, 2, b'c', b'n'];
            body.extend_from_slice(&make_nested_groups(depth, with_leaf));
            assert_matches_prost(
                &format!("entry group depth={depth} leaf={with_leaf}"),
                &body,
                expect_ok,
            );
        }
        for (depth, with_leaf, expect_ok) in [
            (99, false, true),
            (100, false, false),
            (98, true, true),
            (99, true, false),
        ] {
            let mut dom = domain_bytes.to_vec();
            dom.extend_from_slice(&make_nested_groups(depth, with_leaf));
            let mut body = vec![10, 2, b'c', b'n', 18];
            write_varint(&mut body, dom.len() as u64);
            body.extend_from_slice(&dom);
            assert_matches_prost(
                &format!("domain group depth={depth} leaf={with_leaf}"),
                &body,
                expect_ok,
            );
        }
        for (depth, with_leaf, expect_ok) in [
            (98, false, true),
            (99, false, false),
            (97, true, true),
            (98, true, false),
        ] {
            let mut attr = vec![10, 1, b'a'];
            attr.extend_from_slice(&make_nested_groups(depth, with_leaf));
            let mut dom = domain_bytes.to_vec();
            dom.push(26); // Domain field 3 (Attribute)
            write_varint(&mut dom, attr.len() as u64);
            dom.extend_from_slice(&attr);
            let mut body = vec![10, 2, b'c', b'n', 18];
            write_varint(&mut body, dom.len() as u64);
            body.extend_from_slice(&dom);
            assert_matches_prost(
                &format!("attribute group depth={depth} leaf={with_leaf}"),
                &body,
                expect_ok,
            );
        }

        // 6. DatError::Budget preserves BudgetExceeded as Error::source().
        let err = DatError::Budget(BudgetExceeded {
            limit: 8,
            attempted: 9,
        });
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn find_entry_rejects_lengths_past_stream_end() {
        let mut oversized_entry = vec![10];
        write_varint(&mut oversized_entry, 1 << 40);
        oversized_entry.extend_from_slice(&[10, 2, b'c', b'n']);
        assert!(matches!(
            validate_site_in(Cursor::new(oversized_entry), "cn", 4096),
            Err(DatError::Invalid)
        ));

        let mut oversized_code = vec![10, 4, 10];
        write_varint(&mut oversized_code, 999);
        oversized_code.extend_from_slice(b"cn");
        assert!(matches!(
            validate_site_in(Cursor::new(oversized_code), "cn", 4096),
            Err(DatError::Invalid)
        ));
    }
}
