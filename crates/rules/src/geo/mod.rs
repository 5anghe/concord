//! A missing file is [`GeoError::Missing`] from `ensure` and `site_slot`
//! (where mihomo downloads it); until loaded, rules that need it do not match.

pub(crate) mod dat;
mod mmdb;

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, ArcSwapOption};
use concord_common::budget::DEFAULT_GEO_LIMIT;
use concord_common::sync::lock;

pub use dat::{DatError, SiteMatcher};
pub use mmdb::AsnRecord;

use dat::MatchPolarity;
use mmdb::{AsnDb, IpDb, Source};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GeoFile {
    Mmdb,
    Asn,
    GeoSite,
}

impl GeoFile {
    fn candidates(self) -> &'static [&'static str] {
        match self {
            GeoFile::Mmdb => &["Country.mmdb", "geoip.db", "geoip.metadb", "GEOIP.metadb"],
            GeoFile::Asn => &["ASN.mmdb"],
            GeoFile::GeoSite => &["GeoSite.dat", "GEOSITE.dat"],
        }
    }

    fn default_name(self) -> &'static str {
        match self {
            GeoFile::Mmdb => "geoip.metadb",
            GeoFile::Asn => "ASN.mmdb",
            GeoFile::GeoSite => "GeoSite.dat",
        }
    }
}

impl fmt::Display for GeoFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            GeoFile::Mmdb => "MMDB",
            GeoFile::Asn => "ASN.mmdb",
            GeoFile::GeoSite => "GeoSite.dat",
        })
    }
}

#[derive(Clone, Debug)]
pub enum GeoError {
    Missing {
        file: GeoFile,
        path: PathBuf,
    },
    InvalidMmdb {
        file: GeoFile,
        source: Arc<dyn std::error::Error + Send + Sync>,
    },
    InvalidSite {
        source: Arc<DatError>,
    },
    Load(String),
    DecodeSite {
        file: String,
        source: Arc<DatError>,
    },
}

impl GeoError {
    /// Returns the corrupted geo file to replace when an error signals an invalid database.
    pub fn invalid_file(&self) -> Option<GeoFile> {
        match self {
            GeoError::InvalidMmdb { file, .. } => Some(*file),
            GeoError::InvalidSite { .. } => Some(GeoFile::GeoSite),
            GeoError::Missing { .. } | GeoError::Load(_) | GeoError::DecodeSite { .. } => None,
        }
    }
}

impl fmt::Display for GeoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GeoError::Missing { file, path } => write!(f, "can't find {file}: {}", path.display()),
            GeoError::InvalidMmdb { file, source } => write!(f, "{file} invalid: {source}"),
            GeoError::InvalidSite { source } => write!(f, "GeoSite.dat invalid: {source}"),
            GeoError::Load(message) => f.write_str(message),
            GeoError::DecodeSite { file, source } => {
                write!(
                    f,
                    "failed to decode geodata file: {file}, base error: {source}"
                )
            }
        }
    }
}

impl std::error::Error for GeoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            GeoError::InvalidMmdb { source, .. } => Some(source.as_ref()),
            GeoError::InvalidSite { source } | GeoError::DecodeSite { source, .. } => {
                Some(source.as_ref())
            }
            GeoError::Missing { .. } | GeoError::Load(_) => None,
        }
    }
}

impl PartialEq for GeoError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (GeoError::Missing { file: a, path: pa }, GeoError::Missing { file: b, path: pb }) => {
                a == b && pa == pb
            }
            (
                GeoError::InvalidMmdb {
                    file: a,
                    source: sa,
                },
                GeoError::InvalidMmdb {
                    file: b,
                    source: sb,
                },
            ) => a == b && sa.to_string() == sb.to_string(),
            (GeoError::InvalidSite { source: sa }, GeoError::InvalidSite { source: sb }) => {
                sa.to_string() == sb.to_string()
            }
            (GeoError::Load(a), GeoError::Load(b)) => a == b,
            (
                GeoError::DecodeSite {
                    file: a,
                    source: sa,
                },
                GeoError::DecodeSite {
                    file: b,
                    source: sb,
                },
            ) => a == b && sa.to_string() == sb.to_string(),
            _ => false,
        }
    }
}

impl Eq for GeoError {}

pub struct SiteSlot {
    matcher: ArcSwap<SiteMatcher>,
}

impl SiteSlot {
    pub fn matches(&self, host: &str) -> bool {
        self.matcher.load().matches(host)
    }

    pub fn count(&self) -> usize {
        self.matcher.load().count()
    }
}

/// Single file-opening strategy for [`GeoStore`], covering both streaming file handles
/// (`GeoSite.dat`) and bounded byte/mapping opens (`MMDB`/`ASN`).
pub trait GeoOpener: Send + Sync {
    fn open_file(&self, path: &Path) -> std::io::Result<std::fs::File> {
        std::fs::File::open(path)
    }

    fn open_bytes(&self, path: &Path) -> std::io::Result<Box<dyn AsRef<[u8]> + Send + Sync>> {
        let mut file = self.open_file(path)?;
        concord_common::budget::read_to_vec_bounded(&mut file, DEFAULT_GEO_LIMIT)
            .map(|bytes| Box::new(bytes) as Box<dyn AsRef<[u8]> + Send + Sync>)
    }
}

struct DefaultGeoOpener;

impl GeoOpener for DefaultGeoOpener {}

pub struct GeoStore {
    opener: ArcSwap<Arc<dyn GeoOpener>>,
    dir: ArcSwap<PathBuf>,
    mmdb: ArcSwapOption<IpDb>,
    asn: ArcSwapOption<AsnDb>,
    sites: Mutex<HashMap<String, Arc<SiteSlot>>>,
}

impl GeoStore {
    pub fn new(dir: impl Into<PathBuf>) -> GeoStore {
        let default: Arc<dyn GeoOpener> = Arc::new(DefaultGeoOpener);
        GeoStore {
            opener: ArcSwap::from_pointee(default),
            dir: ArcSwap::from_pointee(dir.into()),
            mmdb: ArcSwapOption::empty(),
            asn: ArcSwapOption::empty(),
            sites: Mutex::default(),
        }
    }

    /// How database files are opened; the default opens via `std::fs::File` and reads boundedly.
    pub fn with_opener(self, opener: impl GeoOpener + 'static) -> GeoStore {
        self.set_opener(opener);
        self
    }

    pub fn set_opener(&self, opener: impl GeoOpener + 'static) {
        let opener: Arc<dyn GeoOpener> = Arc::new(opener);
        self.opener.store(Arc::new(opener));
    }

    pub fn dir(&self) -> PathBuf {
        (**self.dir.load()).clone()
    }

    /// The store outlives configs, and the home directory arrives after it exists.
    pub fn set_dir(&self, dir: impl Into<PathBuf>) {
        self.dir.store(Arc::new(dir.into()));
    }

    pub fn path(&self, file: GeoFile) -> PathBuf {
        let dir = self.dir.load_full();
        let mut names: Vec<String> = std::fs::read_dir(dir.as_path())
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| !kind.is_dir()))
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        names.sort();
        let found = names.into_iter().find(|name| {
            file.candidates()
                .iter()
                .any(|known| known.eq_ignore_ascii_case(name))
        });
        dir.join(found.as_deref().unwrap_or(file.default_name()))
    }

    fn existing(&self, file: GeoFile) -> Result<PathBuf, GeoError> {
        let path = self.path(file);
        if path.is_file() {
            Ok(path)
        } else {
            Err(GeoError::Missing { file, path })
        }
    }

    pub fn exists(&self, file: GeoFile) -> bool {
        self.path(file).is_file()
    }

    /// Validates a downloaded MMDB or ASN database before it replaces a file in use.
    pub fn validate_mmdb(file: GeoFile, bytes: &[u8]) -> Result<(), GeoError> {
        IpDb::validate(bytes).map_err(|message| mmdb::invalid(file, message))
    }

    /// Streams `GeoSite` validation straight from a read-only seekable reader without mapping or
    /// loading the whole file onto the heap.
    pub fn validate_site_reader<R: std::io::Read + std::io::Seek>(
        reader: R,
        limit: u64,
    ) -> Result<(), GeoError> {
        dat::validate_site_reader(reader, "cn", limit).map_err(|err| GeoError::InvalidSite {
            source: Arc::new(err),
        })
    }

    /// Whether anything has asked for this resource, so it is worth keeping fresh.
    pub fn in_use(&self, file: GeoFile) -> bool {
        match file {
            GeoFile::Mmdb => self.mmdb.load().is_some(),
            GeoFile::Asn => self.asn.load().is_some(),
            GeoFile::GeoSite => !self.lock().is_empty(),
        }
    }

    pub fn reload(&self, file: GeoFile) -> Result<(), GeoError> {
        match file {
            GeoFile::Mmdb => {
                let path = self.existing(file)?;
                let source = self.open_source(&path, file)?;
                let db = IpDb::from_source(source).map_err(|m| mmdb::invalid(file, m))?;
                self.mmdb.store(Some(Arc::new(db)));
                Ok(())
            }
            GeoFile::Asn => {
                let path = self.existing(file)?;
                let source = self.open_source(&path, file)?;
                let db = AsnDb::from_source(source).map_err(|m| mmdb::invalid(file, m))?;
                self.asn.store(Some(Arc::new(db)));
                Ok(())
            }
            GeoFile::GeoSite => self.reload_sites(),
        }
    }

    fn open_source(&self, path: &Path, file: GeoFile) -> Result<Source, GeoError> {
        (**self.opener.load())
            .open_bytes(path)
            .map(Source::new)
            .map_err(|err| mmdb::invalid_io(file, err))
    }

    pub fn ensure(&self, file: GeoFile) -> Result<(), GeoError> {
        let loaded = match file {
            GeoFile::Mmdb => self.mmdb.load().is_some(),
            GeoFile::Asn => self.asn.load().is_some(),
            GeoFile::GeoSite => {
                self.existing(file)?;
                return Ok(());
            }
        };
        if loaded { Ok(()) } else { self.reload(file) }
    }

    fn reload_sites(&self) -> Result<(), GeoError> {
        self.existing(GeoFile::GeoSite)?;
        let sites: Vec<_> = self
            .lock()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut first_error = None;
        for (spec, slot) in sites {
            match self.load_site(&spec) {
                Ok(matcher) => slot.matcher.store(Arc::new(matcher)),
                Err(err) => first_error = first_error.or(Some(err)),
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    pub fn has_country(&self, ip: IpAddr, country: &str) -> bool {
        self.mmdb
            .load()
            .as_ref()
            .is_some_and(|db| db.any_code(ip, |code| code == country))
    }

    pub fn country_codes(&self, ip: IpAddr) -> Vec<String> {
        let ip = unmap(ip);
        let mut codes = Vec::new();
        if let Some(db) = self.mmdb.load().as_ref() {
            db.any_code(ip, |code| {
                codes.push(code.to_string());
                false
            });
        }
        codes
    }

    pub fn asn_is(&self, ip: IpAddr, asn: &str) -> bool {
        let ip = unmap(ip);
        self.asn
            .load()
            .as_ref()
            .is_some_and(|db| db.asn_is(ip, asn))
    }

    pub fn has_asn(&self) -> bool {
        self.asn.load().is_some()
    }

    pub fn asn(&self, ip: IpAddr) -> Option<AsnRecord> {
        let ip = unmap(ip);
        self.asn.load().as_ref().and_then(|db| db.lookup(ip))
    }

    pub fn site_slot(&self, code: &str) -> Result<Arc<SiteSlot>, GeoError> {
        let key = code.to_lowercase();
        if let Some(slot) = self.lock().get(&key) {
            return Ok(slot.clone());
        }
        let matcher = self.load_site(&key)?;
        let slot = Arc::new(SiteSlot {
            matcher: ArcSwap::from_pointee(matcher),
        });
        Ok(self.lock().entry(key).or_insert(slot).clone())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<SiteSlot>>> {
        lock(&self.sites)
    }

    fn load_site(&self, spec: &str) -> Result<SiteMatcher, GeoError> {
        let (polarity, spec) = match spec.strip_prefix('!') {
            Some(rest) => (MatchPolarity::Negated, rest),
            None => (MatchPolarity::Positive, spec),
        };
        if spec.is_empty() {
            return Err(GeoError::Load(
                "country code could not be empty".to_string(),
            ));
        }
        let mut parts = spec.split('@');
        let list = parts.next().unwrap_or_default().trim();
        let attrs: Vec<String> = parts
            .map(|attr| attr.trim().to_lowercase())
            .filter(|attr| !attr.is_empty())
            .collect();
        if list.is_empty() {
            return Err(GeoError::Load(format!("empty listname in rule: {spec}")));
        }
        let path = self.existing(GeoFile::GeoSite)?;
        let file = (**self.opener.load())
            .open_file(&path)
            .map_err(|err| decode_error(&path, &format!("failed to open file: {err}")))?;
        dat::load_site_file(file, list, &attrs, polarity, DEFAULT_GEO_LIMIT).map_err(|source| {
            GeoError::DecodeSite {
                file: path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_string(),
                source: Arc::new(source),
            }
        })
    }
}

fn decode_error(path: &Path, base: &str) -> GeoError {
    GeoError::Load(format!(
        "failed to decode geodata file: {}, base error: {base}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
    ))
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// An IPv4-mapped address is judged as its IPv4 form, except that it is never "unspecified".
pub fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_link_local()
        }
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => {
                v4.is_private() || v4.is_loopback() || v4.is_multicast() || v4.is_link_local()
            }
            None => {
                let first = ip.segments().first().copied().unwrap_or(0);
                first & 0xfe00 == 0xfc00
                    || ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || first & 0xffc0 == 0xfe80
            }
        },
    }
}

#[cfg(test)]
pub(crate) mod test_mmdb;
#[cfg(test)]
mod tests;
