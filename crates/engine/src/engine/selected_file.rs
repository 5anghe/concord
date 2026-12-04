use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use concord_group::Outbounds;
use concord_platform::{HomeDir, StringMapFile};

#[derive(Clone)]
pub(super) struct OpenFile {
    root: PathBuf,
    file: Arc<StringMapFile>,
}

struct CachedFile {
    open: OpenFile,
    active: bool,
}

#[derive(Default)]
pub(super) struct SelectedFile(Mutex<Option<CachedFile>>);

impl SelectedFile {
    pub(super) async fn open(&self, home: &Arc<HomeDir>) -> Option<OpenFile> {
        if let Some(cached) = &*lock(&self.0)
            && cached.open.root == home.root()
        {
            return Some(cached.open.clone());
        }
        let home = home.clone();
        let opened = tokio::task::spawn_blocking(move || OpenFile::read(home))
            .await
            .map_err(io::Error::other)
            .and_then(|result| result);
        match opened {
            Ok(open) => Some(open),
            Err(err) => {
                tracing::warn!("opening the selection store: {err}");
                None
            }
        }
    }

    pub(super) fn install(&self, open: Option<OpenFile>, outbounds: &Outbounds) {
        if let Some(open) = open {
            outbounds.restore_selections(open.file.entries());
            *lock(&self.0) = Some(CachedFile { open, active: true });
        } else if let Some(cached) = &mut *lock(&self.0) {
            cached.active = false;
        }
    }

    pub(super) async fn close(&self) {
        let cached = lock(&self.0).take();
        flush(cached.map(|cached| cached.open.file)).await;
    }

    pub(super) fn record(&self, group: &str, proxy: &str) -> Option<Arc<StringMapFile>> {
        let file = lock(&self.0)
            .as_ref()
            .filter(|cached| cached.active)?
            .open
            .file
            .clone();
        file.update(group, (!proxy.is_empty()).then_some(proxy));
        Some(file)
    }
}

impl OpenFile {
    fn read(home: Arc<HomeDir>) -> io::Result<Self> {
        let root = home.root().to_owned();
        let file = StringMapFile::open(home, "selected.bin", *b"CSL1", usize::MAX)?;
        Ok(Self {
            root,
            file: Arc::new(file),
        })
    }
}

pub(super) async fn flush(file: Option<Arc<StringMapFile>>) {
    let Some(file) = file else { return };
    let result = tokio::task::spawn_blocking(move || file.flush())
        .await
        .map_err(io::Error::other)
        .and_then(|result| result);
    if let Err(err) = result {
        tracing::warn!("saving group selections: {err}");
    }
}
