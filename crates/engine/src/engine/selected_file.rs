use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use concord_group::Outbounds;
use concord_platform::{HomeDir, StringMapFile};

#[derive(Default)]
pub(super) struct SelectedFile {
    cached: Mutex<Option<(PathBuf, Arc<StringMapFile>)>>,
    active: arc_swap::ArcSwapOption<StringMapFile>,
}

impl SelectedFile {
    pub(super) async fn open(&self, home: &Arc<HomeDir>) -> Option<Arc<StringMapFile>> {
        if let Some((root, file)) = &*lock(&self.cached)
            && root == home.root()
        {
            return Some(file.clone());
        }
        let root = home.root().to_owned();
        let home = home.clone();
        let opened = tokio::task::spawn_blocking(move || {
            StringMapFile::open(home, "selected.bin", *b"CSL1", usize::MAX)
        })
        .await
        .map_err(io::Error::other)
        .and_then(|result| result);
        let file = match opened {
            Ok(file) => Arc::new(file),
            Err(err) => {
                tracing::warn!("opening the selection store: {err}");
                return None;
            }
        };
        *lock(&self.cached) = Some((root, file.clone()));
        Some(file)
    }

    pub(super) fn install(&self, file: Option<Arc<StringMapFile>>, outbounds: &Outbounds) {
        if let Some(file) = &file {
            outbounds.restore_selections(file.entries());
        }
        self.active.store(file);
    }

    pub(super) async fn close(&self) {
        self.active.store(None);
        let cached = lock(&self.cached).take();
        flush(cached.map(|(_, file)| file)).await;
    }

    pub(super) fn record(&self, group: &str, proxy: &str) -> Option<Arc<StringMapFile>> {
        let file = self.active.load_full()?;
        file.update(group, (!proxy.is_empty()).then_some(proxy));
        Some(file)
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
