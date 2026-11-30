use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, ConnStep, DialCx, Initiator, IpVersion, Outbound, OutboundInfo,
    OutboundKind, PacketSession, SockOpts, Tasks,
};
use concord_net::{DirectPacketSession, LoopbackGuard, dial_tcp};

use crate::node::Egress;

pub(crate) struct Direct {
    info: OutboundInfo,
    version: IpVersion,
    egress: Option<Egress>,
    loopback: Option<Arc<LoopbackGuard>>,
    tasks: Tasks,
}

impl Direct {
    pub(crate) fn new(
        info: OutboundInfo,
        egress: Option<Egress>,
        loopback: Option<Arc<LoopbackGuard>>,
        tasks: Tasks,
    ) -> Self {
        Direct {
            version: egress.as_ref().map_or(IpVersion::Dual, Egress::version),
            info,
            egress,
            loopback,
            tasks,
        }
    }

    fn opts(&self, cx: &DialCx<'_>) -> SockOpts {
        match &self.egress {
            Some(egress) => egress.sock_opts(cx.env),
            None => cx.env.sock_opts.clone(),
        }
    }
}

#[async_trait]
impl Outbound for Direct {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        if let Some(policy) = cx.env.mesh_policy(dst) {
            let inner = cx.enter(&self.info.name)?;
            return cx.env.nodes.dial_via(policy, &inner, dst).await;
        }
        let direct = DialCx::new(cx.env, Initiator::Direct, cx.deadline).with_trace(cx.trace());
        let stream = dial_tcp(&direct, dst, self.version, &self.opts(cx)).await?;
        cx.mark(ConnStep::Connected);
        Ok(match &self.loopback {
            Some(guard) => Box::new(guard.track_tcp(stream)),
            None => Box::new(stream),
        })
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let direct = DialCx::new(cx.env, Initiator::Direct, cx.deadline).with_trace(cx.trace());
        let session = DirectPacketSession::associate(
            &direct,
            hint,
            self.version,
            &self.opts(cx),
            self.loopback.as_ref(),
            &self.tasks,
        )
        .await?;
        Ok(Arc::new(session))
    }
}

/// A `direct` node of the profile, which dials the addresses its `ip-version` names.
pub(crate) fn info_of(def: &concord_config::proxy::ProxyDef) -> OutboundInfo {
    OutboundInfo {
        ip_version: crate::node::ip_version(def.common.ip_version),
        ..info(&def.name, OutboundKind::Direct)
    }
}

pub(crate) fn info(name: &str, kind: OutboundKind) -> OutboundInfo {
    OutboundInfo {
        name: Arc::from(name),
        kind,
        addr: Arc::from(""),
        udp: true,
        provider: None,
        ip_version: concord_common::IpVersion::Dual,
    }
}
