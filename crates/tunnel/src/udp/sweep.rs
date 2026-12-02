use super::*;

const TICK: Duration = Duration::from_secs(1);

pub(super) fn start_scanner(inner: &Arc<Inner>) {
    if inner.nat.scanning.swap(true, Ordering::AcqRel) {
        return;
    }
    if !inner.tasks.spawn_to_end(scan(inner.clone())) {
        inner.nat.scanning.store(false, Ordering::Release);
    }
}

/// Coarse on purpose: nothing per packet beyond storing a counter, and no task at
/// all while there is no UDP traffic.
pub(super) async fn scan(inner: Arc<Inner>) {
    let nat = &inner.nat;
    let mut tick = tokio::time::interval(TICK);
    loop {
        tick.tick().await;
        let now = nat.clock.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let limit = u32::try_from(inner.live().udp_timeout.as_secs()).unwrap_or(u32::MAX);
        let idle = |since: u32| now.wrapping_sub(since) >= limit;

        let mut expired_flows = Vec::new();
        nat.flows.retain(|_, flow| {
            let keep = !idle(flow.last_active.load(Ordering::Relaxed));
            if !keep {
                expired_flows.push((flow.clone(), flow.take_for_retire()));
            }
            keep
        });
        let expired_sessions: Vec<_> = nat
            .slots
            .iter()
            .filter_map(|slot| {
                let session = slot.value().ready()?;
                idle(session.last_active.load(Ordering::Relaxed)).then(|| session.clone())
            })
            .collect();
        finish_expired(expired_flows, expired_sessions);
        nat.forget_departed();

        let mut live = Vec::new();
        lock(&nat.assocs).retain(|w| w.upgrade().inspect(|a| live.push(a.clone())).is_some());
        for assoc in live {
            assoc.sweep_idle(idle);
        }

        let empty = || {
            nat.flows.is_empty()
                && nat.slots.is_empty()
                && nat.assoc_flows.load(Ordering::Acquire) == 0
                && nat.assoc_slots.load(Ordering::Acquire) == 0
        };
        if empty() {
            nat.scanning.store(false, Ordering::Release);
            if empty() || nat.scanning.swap(true, Ordering::AcqRel) {
                return;
            }
        }
    }
}

pub(super) fn finish_expired(
    flows: Vec<(Arc<Flow>, Option<FlowBinding>)>,
    sessions: Vec<Arc<Session>>,
) {
    for (flow, binding) in flows {
        flow.finish_retire(binding);
    }
    for session in sessions {
        session.end(ConnEnd::new(EndReason::Timeout));
        session.close();
    }
}
