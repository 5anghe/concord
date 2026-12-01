use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use concord_common::dns_relay::DnsHijack;
use concord_common::mesh::MeshClaims;
use concord_common::{
    CoreError, DnsMode, EventSink, Host, HostResolver, Initiator, IpVersion, LookupIps, SockOpts,
    SocketFactory,
};
use concord_platform::Platform;
use concord_tls::TrustStore;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;

use crate::RuleEnv;
use crate::client::ClientRef;
use crate::dialer::UpstreamTunnel;
use crate::enhance::Enhancer;
use crate::fakeip::FakeIpPool;
use crate::hosts::Hosts;
use crate::msg;
use crate::resolver::Group;
use crate::system::SystemServers;

const SAFE_UDP_PACKET_SIZE: usize = 2048;

pub struct ResolverDeps {
    pub sockets: Arc<dyn SocketFactory>,
    pub trust: Arc<TrustStore>,
    pub events: Arc<dyn EventSink>,
    pub platform: Arc<dyn Platform>,
    pub rules: Arc<dyn RuleEnv>,
    pub dialer: Weak<dyn UpstreamTunnel>,
    pub sock_opts: SockOpts,
    pub ipv6: bool,
    pub store_fake_ip: bool,
    /// Where the resolver's queries, connection drivers and QUIC endpoints run.
    pub tasks: concord_common::Tasks,
    pub scripts: Arc<dyn concord_common::scripts::ScriptHooks>,
    pub mesh: Option<Arc<dyn MeshClaims>>,
    /// Reaches an upstream for the network's own lookups: no flow it opens is the network's.
    /// Nothing dials through it without `mesh`.
    pub own_dialer: Weak<dyn UpstreamTunnel>,
}

impl ResolverDeps {
    /// What the resolver for the joined network's own lookups is built from: no network, and
    /// the dialer that keeps its flows out of it.
    pub(crate) fn for_own_lookups(&self) -> ResolverDeps {
        ResolverDeps {
            sockets: self.sockets.clone(),
            trust: self.trust.clone(),
            events: self.events.clone(),
            platform: self.platform.clone(),
            rules: self.rules.clone(),
            dialer: self.own_dialer.clone(),
            sock_opts: self.sock_opts.clone(),
            ipv6: self.ipv6,
            store_fake_ip: false,
            tasks: self.tasks.clone(),
            scripts: self.scripts.clone(),
            mesh: None,
            own_dialer: self.own_dialer.clone(),
        }
    }
}

pub struct Resolver {
    pub(crate) main: Arc<Group>,
    pub(crate) proxy: Option<Arc<Group>>,
    pub(crate) direct: Option<Arc<Group>>,
    pub(crate) default: Arc<Group>,
    pub(crate) hosts: Hosts,
    pub(crate) enhancer: Enhancer,
    pub(crate) ipv6: AtomicBool,
    pub(crate) clients: Vec<ClientRef>,
    pub(crate) system: Arc<SystemServers>,
    pub(crate) scripts: crate::scripted::ScriptAnswers,
    pub(crate) dial: Arc<crate::dialer::Shared>,
    pub(crate) mesh: Option<Arc<dyn MeshClaims>>,
    /// The resolver for the joined network's own lookups, built when there is a network. It
    /// has its own upstream connections and answers, so nothing the network carries serves
    /// what the network needs to come up.
    pub(crate) own: Option<Arc<Resolver>>,
}

impl Resolver {
    pub fn set_ipv6(&self, enabled: bool) {
        self.ipv6.store(enabled, Ordering::Relaxed);
        if let Some(own) = &self.own {
            own.set_ipv6(enabled);
        }
    }

    pub fn mode(&self) -> DnsMode {
        self.enhancer.mode
    }

    pub fn hosts(&self) -> &Hosts {
        &self.hosts
    }

    pub fn fake_ip_enabled(&self) -> bool {
        self.enhancer.fake_ip_enabled()
    }

    pub fn mapping_enabled(&self) -> bool {
        self.enhancer.mode != DnsMode::Normal
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.enhancer.fake_ip_enabled() && self.enhancer.pools().any(|pool| pool.is_fake(ip))
    }

    pub fn is_exist_fake_ip(&self, ip: IpAddr) -> bool {
        self.enhancer.fake_ip_enabled() && self.enhancer.pools().any(|pool| pool.exists(ip))
    }

    pub fn is_fake_broadcast_ip(&self, ip: IpAddr) -> bool {
        self.enhancer.fake_ip_enabled() && self.enhancer.pools().any(|pool| pool.is_broadcast(ip))
    }

    pub fn fake_ip_reverse(&self, ip: IpAddr) -> Option<Host> {
        self.fake_ip_host(ip)
    }

    pub fn find_host_by_ip(&self, ip: IpAddr) -> Option<Host> {
        self.host_for(ip).map(|(host, _)| host)
    }

    pub fn find_answer_by_ip(&self, ip: IpAddr) -> Option<(Host, Option<u64>)> {
        self.host_for(ip)
    }

    pub fn insert_host_by_ip(&self, ip: IpAddr, host: &str) {
        self.enhancer.insert_mapping(ip, host, None);
    }

    pub fn flush_fake_ip(&self) {
        self.enhancer.pools().for_each(|pool| pool.flush());
    }

    pub fn has_fake_ip_mappings(&self) -> bool {
        self.enhancer.pools().any(|pool| !pool.is_empty())
    }

    /// `store-fake-ip`: each pool under its file name.
    pub fn fake_ip_pools(&self) -> impl Iterator<Item = (&'static str, &FakeIpPool)> {
        let v4 = self
            .enhancer
            .pool4
            .as_ref()
            .map(|pool| ("fake-ip.cache", pool));
        let v6 = self
            .enhancer
            .pool6
            .as_ref()
            .map(|pool| ("fake-ip6.cache", pool));
        v4.into_iter().chain(v6)
    }

    pub async fn fake_ip_changed(&self) {
        tokio::select! {
            () = pool_changed(self.enhancer.pool4.as_ref()) => {}
            () = pool_changed(self.enhancer.pool6.as_ref()) => {}
        }
    }

    pub fn fake_ip_version(&self) -> u64 {
        self.enhancer
            .pools()
            .fold(0u64, |acc, pool| acc.wrapping_add(pool.version()))
    }

    pub fn has_pending_fake_ip(&self) -> bool {
        self.enhancer.pools().any(FakeIpPool::has_pending)
    }

    pub fn patch_from(&self, old: &Resolver) {
        self.enhancer.patch_from(&old.enhancer);
    }

    /// An answer to a raw DNS message, going through hosts, fake-ip and the
    /// mapping the way the DNS server of mihomo does, for TUN `dns-hijack` over
    /// TCP. `None` only when the bytes are not a DNS message.
    pub async fn handle_query(&self, query: &[u8], initiator: Initiator) -> Option<Vec<u8>> {
        let req = Message::from_vec(query).ok()?;
        let resp = self.answer(&req, initiator).await;
        msg::encode(&resp)
    }

    /// As `handle_query`, cut to what a UDP reply may carry: the size the client
    /// advertised, at most `SAFE_UDP_PACKET_SIZE` bytes.
    pub async fn handle_query_udp(&self, query: &[u8], initiator: Initiator) -> Option<Vec<u8>> {
        let req = Message::from_vec(query).ok()?;
        let resp = self.answer(&req, initiator).await;
        msg::fit_udp(resp, msg::request_udp_size(&req).min(SAFE_UDP_PACKET_SIZE))
    }

    pub async fn exchange(&self, req: &Message, initiator: Initiator) -> io::Result<Message> {
        if let Some(answer) = self.mesh_answer(req).await {
            return answer;
        }
        self.main.exchange(req, initiator).await
    }

    pub fn clear_cache(&self) {
        for group in self.groups() {
            group.clear_cache();
        }
        self.system.flush();
        if let Some(own) = &self.own {
            own.clear_cache();
        }
    }

    pub fn reset_connections(&self) {
        for client in &self.clients {
            client.reset();
        }
        self.system.flush();
        if let Some(own) = &self.own {
            own.reset_connections();
        }
    }

    pub fn reset_connections_and_clear_cache(&self) {
        for client in &self.clients {
            client.reset();
        }
        for group in self.groups() {
            group.clear_cache();
        }
        self.system.flush();
        if let Some(own) = &self.own {
            own.reset_connections_and_clear_cache();
        }
    }

    pub fn set_system_servers(&self, servers: Vec<SocketAddr>) {
        if let Some(own) = &self.own {
            own.set_system_servers(servers.clone());
        }
        self.system.set(servers);
        self.reset_connections_and_clear_cache();
    }

    pub fn set_system_blacklist(&self, ips: Vec<IpAddr>) {
        if let Some(own) = &self.own {
            own.set_system_blacklist(ips.clone());
        }
        self.system.set_blacklist(ips);
    }

    fn groups(&self) -> impl Iterator<Item = &Arc<Group>> {
        [&self.main, &self.default]
            .into_iter()
            .chain(self.proxy.iter())
            .chain(self.direct.iter())
    }

    /// Whether a lookup for `one` and a lookup for `other` ask the same servers. Which records
    /// each asks for, and how long it waits, is not part of this.
    pub fn asks_alike(&self, one: Initiator, other: Initiator) -> bool {
        Arc::ptr_eq(self.group_for(one), self.group_for(other))
    }

    fn group_for(&self, initiator: Initiator) -> &Arc<Group> {
        match initiator {
            Initiator::Proxy => self.proxy.as_ref().unwrap_or(&self.main),
            Initiator::Direct => self.direct.as_ref().unwrap_or(&self.main),
            _ => &self.main,
        }
    }
}

fn split(ips: Vec<IpAddr>) -> LookupIps {
    let (v4, v6) = ips.into_iter().partition(IpAddr::is_ipv4);
    LookupIps { v4, v6 }
}

fn version_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "ip version error")
}

impl Resolver {
    /// A view that never asks a `dns` script, for the core's own connections: a script's
    /// requests among them would otherwise wait on a run of the script itself.
    pub fn unscripted(self: &Arc<Self>) -> Arc<dyn HostResolver> {
        Arc::new(Inner {
            resolver: Arc::clone(self),
            view: View { scripted: false },
        })
    }

    /// The resolver for the joined network's own lookups, its control and relay servers:
    /// asking the network for them, or reaching a server through it, would wait on what they
    /// are needed to bring up.
    pub fn outside_mesh(self: &Arc<Self>) -> Arc<dyn HostResolver> {
        Arc::new(Inner {
            resolver: Arc::clone(self.own.as_ref().unwrap_or(self)),
            view: View { scripted: false },
        })
    }

    async fn lookup_with(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
        view: View,
    ) -> io::Result<LookupIps> {
        if version == IpVersion::Ipv6 && !self.ipv6.load(Ordering::Relaxed) {
            return Err(CoreError::Ipv6Disabled.into());
        }
        if let Some(script) = self.hosts.script_for(host).filter(|_| view.scripted)
            && let Some(found) = self
                .scripted_lookup(&script, host, version, initiator)
                .await?
        {
            return Ok(found);
        }
        if let Some(ips) = self.hosts.lookup_ips(host) {
            let found = split(ips);
            match version {
                IpVersion::Ipv4 if !found.v4.is_empty() => {
                    return Ok(LookupIps {
                        v4: found.v4,
                        v6: Vec::new(),
                    });
                }
                IpVersion::Ipv6 if !found.v6.is_empty() => {
                    return Ok(LookupIps {
                        v4: Vec::new(),
                        v6: found.v6,
                    });
                }
                IpVersion::Ipv4 | IpVersion::Ipv6 => {}
                _ => return Ok(found),
            }
        }
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            let ip = concord_common::addr::unmap(ip);
            return match (version, ip.is_ipv4()) {
                (IpVersion::Ipv4, false) | (IpVersion::Ipv6, true) => Err(version_error()),
                _ => Ok(split(vec![ip])),
            };
        }
        if self.mesh.is_some()
            && let ipv6 = self.ipv6.load(Ordering::Relaxed)
            && let Some(found) = self.mesh_lookup(host, version, ipv6).await
        {
            return found;
        }
        let group = self.group_for(initiator);
        match version {
            IpVersion::Ipv4 => group.lookup_v4(host, initiator).await,
            IpVersion::Ipv6 => group.lookup_v6(host, initiator).await,
            _ if self.ipv6.load(Ordering::Relaxed) => group.lookup_dual(host, initiator).await,
            _ => group.lookup_v4(host, initiator).await,
        }
    }
}

#[derive(Clone, Copy)]
struct View {
    scripted: bool,
}

const FULL: View = View { scripted: true };

struct Inner {
    resolver: Arc<Resolver>,
    view: View,
}

#[async_trait]
impl HostResolver for Inner {
    async fn lookup(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
    ) -> io::Result<LookupIps> {
        self.resolver
            .lookup_with(host, version, initiator, self.view)
            .await
    }

    async fn resolve_ech(&self, host: &str, initiator: Initiator) -> io::Result<Vec<u8>> {
        self.resolver.resolve_ech(host, initiator).await
    }

    fn dns_server(&self) -> Option<&dyn DnsHijack> {
        self.resolver.dns_server()
    }
}

#[async_trait]
impl HostResolver for Resolver {
    async fn lookup(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
    ) -> io::Result<LookupIps> {
        self.lookup_with(host, version, initiator, FULL).await
    }

    async fn resolve_ech(&self, host: &str, initiator: Initiator) -> io::Result<Vec<u8>> {
        let query = msg::build_query(host, RecordType::HTTPS)
            .ok_or_else(|| io::Error::from(CoreError::IpNotFound(host.to_string())))?;
        let resp = match self.mesh_answer(&query).await {
            Some(answer) => answer?,
            None => {
                self.group_for(initiator)
                    .exchange(&query, initiator)
                    .await?
            }
        };
        msg::ech_config_list(&resp)
            .ok_or_else(|| io::Error::other("no ECH config found in DNS records"))
    }

    fn dns_server(&self) -> Option<&dyn DnsHijack> {
        Some(self)
    }
}

#[async_trait]
impl DnsHijack for Resolver {
    async fn answer(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.handle_query_udp(query, Initiator::App).await
    }

    async fn answer_stream(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.handle_query(query, Initiator::App).await
    }
}

pub(crate) fn rcode_of(code: concord_config::dns::Rcode) -> ResponseCode {
    use concord_config::dns::Rcode;
    match code {
        Rcode::Success => ResponseCode::NoError,
        Rcode::FormatError => ResponseCode::FormErr,
        Rcode::ServerFailure => ResponseCode::ServFail,
        Rcode::NameError => ResponseCode::NXDomain,
        Rcode::NotImplemented => ResponseCode::NotImp,
        Rcode::Refused => ResponseCode::Refused,
    }
}

async fn pool_changed(pool: Option<&FakeIpPool>) {
    match pool {
        Some(pool) => pool.changed().await,
        None => std::future::pending().await,
    }
}
