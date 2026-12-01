use std::sync::Weak;

use concord_common::backoff::{Attempt, provider_backoff as backoff, retry_until_loaded};
use concord_common::{Fetch, ResourcePhase};
use tokio_util::sync::CancellationToken;

use super::{ProxyProvider, Vehicle};

/// Loads the provider, then keeps it fresh on its interval. The loader
/// slot is held for the load only. Every step of the first load waits for
/// `answered`, so a host hears of the provider only once the apply that made it
/// has finished.
pub(crate) async fn run(
    provider: Weak<ProxyProvider>,
    stop: CancellationToken,
    answered: CancellationToken,
) {
    let (initial, interval) = {
        let Some(strong) = provider.upgrade() else {
            return;
        };
        let watch = match &strong.vehicle {
            Vehicle::File { path } => Some(concord_platform::FileWatch::new(path.clone())),
            _ => None,
        };
        let loaded = {
            let report = |phase| strong.report(phase);
            let load = strong.initial();
            tokio::pin!(load);
            let (fetch, loaded) = tokio::select! {
                _ = stop.cancelled() => return,
                loaded = &mut load => (None, loaded),
                () = answered.cancelled() => {
                    let fetch = Fetch::start(report);
                    tokio::select! {
                        _ = stop.cancelled() => return,
                        loaded = &mut load => (Some(fetch), loaded),
                    }
                }
            };
            let fetch = match fetch {
                Some(fetch) => fetch,
                None => {
                    tokio::select! {
                        _ = stop.cancelled() => return,
                        () = answered.cancelled() => {}
                    }
                    Fetch::start(report)
                }
            };
            match &loaded {
                Ok(_) => fetch.finish(ResourcePhase::Updated),
                Err(err) => {
                    tracing::warn!("initial proxy provider {} error: {err}", strong.name);
                    fetch.finish(ResourcePhase::Failed(err.to_string()));
                }
            }
            loaded
        };
        if let Some(watch) = watch {
            drop(strong);
            watch_file(provider, watch, stop).await;
            return;
        }
        if !matches!(strong.vehicle, Vehicle::Http { .. }) {
            return;
        }
        (loaded, strong.interval())
    };
    if initial.is_err() {
        let loaded = retry_until_loaded(interval, &stop, || async {
            let Some(strong) = provider.upgrade() else {
                return Attempt::Gone;
            };
            match strong.reported(strong.pull()).await {
                Ok(_) => Attempt::Loaded,
                Err(err) => {
                    tracing::warn!("[Provider] {} pull error: {err}", strong.name);
                    Attempt::Retry
                }
            }
        })
        .await;
        if !loaded {
            return;
        }
    }
    if interval.is_zero() {
        return;
    }
    let force = initial.unwrap_or_default();
    let mut delay = {
        let Some(strong) = provider.upgrade() else {
            return;
        };
        let remaining = interval.saturating_sub(strong.since_update()).min(interval);
        if force {
            strong.update_with_log().await;
        }
        if strong.state().failures > 0 {
            remaining.min(backoff(strong.state().failures, interval))
        } else {
            remaining
        }
    };
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(delay) => {}
        }
        let Some(strong) = provider.upgrade() else {
            return;
        };
        strong.update_with_log().await;
        delay = strong.pull_delay(interval);
    }
}

/// A file provider has no interval; mihomo reloads it when the file changes.
async fn watch_file(
    provider: Weak<ProxyProvider>,
    mut watch: concord_platform::FileWatch,
    stop: CancellationToken,
) {
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = watch.changed() => {}
        }
        let Some(strong) = provider.upgrade() else {
            return;
        };
        strong.update_with_log().await;
    }
}
