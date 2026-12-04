#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use concord_common::sync::lock;
use concord_tun::{
    Congestion, DeviceSource, Finished, SelfExclusion, StartError, Starting, TunOptions, TunRunner,
};

use super::Engine;
use crate::apply::Applied;
#[cfg(unix)]
use crate::error::Failure;
use crate::faults::{Service, ServiceFault};
#[cfg(unix)]
use crate::tun::{InheritedTun, TunStartError, vpn_options};
use crate::tun::{KeepOffDevice, announce, congestion_of, options_of, start_runner};

/// Every start registers its receipt before awaiting anything, and every close waits for it.
#[derive(Default)]
pub(crate) struct TunSlot {
    runner: Option<TunRunner>,
    last: Option<Finished>,
}

impl TunSlot {
    fn running(&self) -> bool {
        self.runner
            .as_ref()
            .is_some_and(|runner| !runner.is_finished())
    }

    pub(crate) async fn close(&mut self) {
        if let Some(runner) = self.runner.take() {
            runner.stop().await;
        }
        if let Some(last) = &self.last {
            last.wait().await;
        }
    }

    pub(crate) async fn admit(&mut self, starting: Starting) -> Result<(), StartError> {
        self.last = Some(starting.finished());
        let runner = starting.wait().await?;
        announce(&runner);
        self.runner = Some(runner);
        Ok(())
    }
}

impl Engine {
    fn begin_tun(
        &self,
        options: &TunOptions,
        source: DeviceSource,
        congestion: Congestion,
        exclusion: Option<Arc<dyn SelfExclusion>>,
    ) -> Starting {
        start_runner(
            &self.shared.tunnel,
            &self.shared.sockets,
            options,
            source,
            congestion,
            exclusion,
            self.shared.proxy_tasks.tasks(),
        )
    }

    /// `listener.ReCreateTun`: a running device with the same settings is left alone,
    /// and a start that failed is tried again by the next call.
    pub(super) async fn reconcile_tun(&self, applied: &Applied) {
        let desired = (applied.tun.clone(), applied.tun_inet4, applied.general.ipv6);
        let mut slot = self.tun.lock().await;
        let same = lock(&self.tun_config).as_ref() == Some(&desired);
        if same && slot.running() {
            return;
        }
        slot.close().await;
        self.faults.set_tun(None);
        {
            let mut held = lock(&self.tun_config);
            *held = Some(desired);
        }
        if !applied.tun.enable {
            return;
        }
        let options = options_of(&applied.tun, applied.tun_inet4, applied.general.ipv6);
        let congestion = congestion_of(&applied.tun.congestion_controller);
        let exclusion = Arc::new(KeepOffDevice {
            platform: self.shared.platform.clone(),
            sockets: self.shared.sockets.clone(),
            tunnel: self.shared.tunnel.clone(),
            auto_detect: applied.tun.auto_detect_interface,
        });
        let starting = self.begin_tun(&options, DeviceSource::Create, congestion, Some(exclusion));
        if let Err(err) = slot.admit(starting).await {
            let message = format!("Start TUN listening error: {err}");
            tracing::error!("{message}");
            self.faults.set_tun(Some(ServiceFault {
                service: Service::Tun,
                address: applied.tun.device.clone(),
                kind: err.kind,
                message,
            }));
        }
    }

    /// `handleStartTun`: runs TUN on a descriptor the host opened. Takes the
    /// descriptor: it is closed on every failing path. `state` is held throughout, so a
    /// shutdown or stop comes wholly before or wholly after the device and its listeners.
    /// A request from a lifetime that has ended, or before init, is refused.
    #[cfg(unix)]
    pub async fn start_inherited_tun(
        self: &Arc<Self>,
        fd: OwnedFd,
        tun: InheritedTun,
    ) -> Result<(), TunStartError> {
        let refused = |failure: Failure| TunStartError::Unavailable(failure.to_string());
        let ticket = self.life_ticket().map_err(refused)?;
        self.shared.sockets.protect_held().await;
        let state = self.admitted(ticket).await.map_err(refused)?;
        {
            let mut slot = self.tun.lock().await;
            slot.close().await;
            let (options, congestion) = vpn_options(&tun)?;
            let starting = self.begin_tun(&options, DeviceSource::Adopt(fd), congestion, None);
            slot.admit(starting).await?;
        }
        if self.running.load(Ordering::SeqCst) {
            self.reset_resolver_connections();
            self.route.reset(self.is_running());
        } else {
            self.start_admitted(&state).await;
        }
        Ok(())
    }

    pub async fn stop_vpn_tun(self: &Arc<Self>) {
        let _state = self.state.lock().await;
        self.tun.lock().await.close().await;
        if self.running.load(Ordering::SeqCst) {
            self.stop_admitted().await;
        }
    }
}
