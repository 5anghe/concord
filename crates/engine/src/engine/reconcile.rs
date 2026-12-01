use std::sync::Arc;
use std::sync::atomic::Ordering;

use concord_common::sync::lock;
use concord_inbound::ListenSpec;

use super::Engine;
use crate::apply::{Applied, listen_spec};
use crate::dns_server::DnsServer;
use crate::faults::{Service, ServiceFault};

impl Engine {
    /// `dns.listen` serves only while the core runs, like the listeners.
    pub(super) async fn sync_dns_server(&self, applied: &Applied) {
        let mut server = self.dns_server.lock().await;
        let config = self
            .runtime()
            .filter(|_| self.running.load(Ordering::SeqCst));
        let Some(config) = config else {
            if let Some(stopped) = server.take() {
                stopped.stop().await;
            }
            self.faults.set_dns(None);
            return;
        };
        let (address, mark) = (applied.dns_listen.as_str(), applied.dns_listen_mark);
        if let Some(running) = server.as_ref() {
            if running.address() == address && running.mark() == mark {
                running.set_config(config);
                return;
            }
            if let Some(stopped) = server.take() {
                stopped.stop().await;
            }
        }
        self.faults.set_dns(None);
        if address.is_empty() {
            return;
        }
        match DnsServer::start(address, mark, config, &self.own) {
            Ok(started) => {
                tracing::info!("DNS server listening at: {address}");
                *server = Some(started);
            }
            Err(err) => {
                let message = format!("Start DNS server error: {err}");
                tracing::error!("{message}");
                self.faults.set_dns(Some(ServiceFault {
                    service: Service::Dns,
                    address: address.to_string(),
                    kind: err.kind(),
                    message,
                }));
            }
        }
    }

    /// `updateListeners`: nothing happens until the host has asked the core to run.
    pub(super) async fn reconcile_listeners(&self, applied: &Applied) {
        if !self.running.load(Ordering::SeqCst) {
            return;
        }
        let spec = ListenSpec {
            host_credential: lock(&self.host_credential).clone(),
            ..listen_spec(&applied.general)
        };
        let handler = Arc::new(self.shared.tunnel.clone());
        let errors = self
            .listeners
            .reconcile_with(
                &spec,
                applied.inbounds.clone(),
                handler,
                self.shared.proxy_tasks.tasks(),
            )
            .await;
        for error in &errors {
            tracing::error!("{error}");
        }
        #[cfg(feature = "server")]
        self.shared.carried.retain(|keep| {
            applied
                .inbounds
                .iter()
                .any(|listener| crate::inbounds::keep_of(&listener.id).as_ref() == Some(keep))
        });
        self.faults
            .set_listeners(errors.iter().filter_map(ServiceFault::listener).collect());
        if !self.shared.android {
            self.reconcile_tun(applied).await;
        }
    }

    pub async fn start_listeners(&self) {
        let state = self.state.lock().await;
        self.set_running(true);
        if let Some(applied) = state.as_ref() {
            self.reconcile_listeners(applied).await;
            self.sync_dns_server(applied).await;
            self.sync_watchdog(applied);
        }
        self.reset_resolver_connections();
        self.route.reset(self.is_running());
    }

    pub async fn stop_listeners(&self) {
        let _state = self.state.lock().await;
        self.watchdog.stop_for_listeners();
        self.set_running(false);
        self.listeners.stop_all().await;
        self.faults.set_listeners(Vec::new());
        if let Some(stopped) = self.dns_server.lock().await.take() {
            stopped.stop().await;
        }
        self.faults.set_dns(None);
        if !self.shared.android {
            let mut slot = self.tun.lock().await;
            self.close_tun(&mut slot).await;
            self.faults.set_tun(None);
        }
        self.reset_resolver_connections();
        self.route.reset(self.is_running());
    }
}
