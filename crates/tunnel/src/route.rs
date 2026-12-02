use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use concord_common::mesh::{MeshClaims, NameClaim, TAILSCALE};
use concord_common::query_trail::traced;
use concord_common::scripts::RuleScriptRequest;
use concord_common::{
    ConnStep, CoreError, FindProcessMode, Initiator, IpVersion, LookupIps, Network, Outbound,
    RouteState, TunnelMode,
};
use concord_group::{Outbounds, Resolved, Touch};
use concord_rules::{MatchCtx, RouteProgram, RuleRef, Step};
use rand::seq::IndexedRandom;
use tokio::time::timeout;

use crate::flow::{FlowState, LookedUp, MeshUse};
use crate::runtime::{LiveOptions, Runtime};

const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// A script's own requests go out as the core's, which are not asked, so no rule script
/// waits on a run of itself.
async fn ask_script(flow: &FlowState, state: &RouteState, runtime: &Runtime, name: &str) -> bool {
    if flow.is_inner() {
        return false;
    }
    runtime.scripts.rule(name, &rule_request(flow, state)).await
}

fn rule_request(flow: &FlowState, state: &RouteState) -> RuleScriptRequest {
    let meta = &flow.meta;
    let http = state.http.as_deref();
    let protocol = match (http, meta.network) {
        (Some(http), _) if http.url.starts_with("https:") => "HTTPS",
        (Some(_), _) => "HTTP",
        (None, Network::Udp) => "UDP",
        (None, Network::Tcp) => "TCP",
    };
    let user_agent = http
        .and_then(|http| http.user_agent.as_deref())
        .or(meta.inbound.user_agent.as_deref());
    RuleScriptRequest {
        hostname: state
            .host
            .as_ref()
            .map(ToString::to_string)
            .or_else(|| state.ip.map(|ip| ip.to_string())),
        dest_port: meta.dst.port(),
        protocol,
        source_ip: Some(meta.src.ip()),
        source_port: Some(meta.src.port()),
        listen_port: meta.inbound.addr.map(|addr| addr.port()),
        process_path: state.process.as_ref().map(|process| process.path.clone()),
        user_agent: user_agent.map(str::to_string),
        url: http.map(|http| http.url.to_string()),
        dns_result: state.ip_resolved.then(|| match flow.resolved.is_empty() {
            true => state.ip.into_iter().collect(),
            false => flow.resolved.clone(),
        }),
    }
}

pub(crate) struct MatchedRule {
    pub type_name: Arc<str>,
    pub payload: Arc<str>,
    pub index: Option<u32>,
}

pub(crate) struct Decision {
    pub target: String,
    pub leaf: Arc<dyn Outbound>,
    pub chain: Box<[Arc<str>]>,
    pub provider_chain: Box<[Arc<str>]>,
    pub exit_group: Option<Arc<str>>,
    pub rule: Option<MatchedRule>,
    /// A rule ahead of the deciding one waited for an HTTP request the flow does not carry.
    pub http_pending: bool,
    /// Whether the chain passes through a smart group, worked out once when the flow is routed.
    pub smart: bool,
}

impl Decision {
    fn of(
        outbounds: &Outbounds,
        target: &str,
        resolved: Resolved,
        rule: Option<MatchedRule>,
    ) -> io::Result<Self> {
        match resolved {
            Resolved::Route {
                leaf,
                chain,
                provider_chain,
                exit_group,
                ..
            } => Ok(Decision {
                target: target.to_string(),
                smart: outbounds.has_smart(&chain),
                leaf,
                chain,
                provider_chain,
                exit_group,
                rule,
                http_pending: false,
            }),
            Resolved::Rematch(leaf) => {
                let info = leaf.info();
                let provider = info.provider.clone().unwrap_or_else(|| Arc::from(""));
                let chain: Box<[Arc<str>]> = Box::new([info.name.clone()]);
                Ok(Decision {
                    target: target.to_string(),
                    provider_chain: Box::new([provider]),
                    leaf,
                    chain,
                    exit_group: None,
                    rule,
                    http_pending: false,
                    smart: false,
                })
            }
            Resolved::Rejected(reason) => Err(CoreError::Rejected(reason.to_string()).into()),
            Resolved::Pass | Resolved::PassRule | Resolved::Unknown => {
                Err(CoreError::UnknownNode(target.to_string()).into())
            }
        }
    }

    fn pending(mut self, http_pending: bool) -> Self {
        self.http_pending = http_pending;
        self
    }

    /// `exitName`: a load balancer is the exit, since it spreads connections without
    /// the route moving.
    pub fn exit_name(&self) -> String {
        match &self.exit_group {
            Some(group) => concord_group::load_balancer_exit(group),
            None => concord_group::node_exit(self.leaf.info()),
        }
    }

    /// Mihomo's `Chains.String`: the outermost name with the exit in brackets.
    pub fn chain_text(&self) -> String {
        match (self.chain.first(), self.chain.last()) {
            (None, _) | (_, None) => String::new(),
            (Some(exit), Some(_)) if self.chain.len() == 1 => exit.to_string(),
            (Some(exit), Some(outer)) => format!("{outer}[{exit}]"),
        }
    }

    pub fn dial_label(&self) -> String {
        match &self.rule {
            Some(rule) => format!(
                "{} (match {}/{})",
                self.target, rule.type_name, rule.payload
            ),
            None => self.target.clone(),
        }
    }

    pub fn match_text(&self, flow: &FlowState, live: &LiveOptions) -> String {
        let source = flow.source_detail();
        let remote = flow.remote_text();
        let network = flow.network_name();
        let chain = self.chain_text();
        if flow.special_proxy.is_some() {
            return format!("[{network}] {source} --> {remote} using {chain}");
        }
        match (&self.rule, live.mode) {
            (Some(rule), _) if rule.payload.is_empty() => {
                format!(
                    "[{network}] {source} --> {remote} match {} using {chain}",
                    rule.type_name
                )
            }
            (Some(rule), _) => format!(
                "[{network}] {source} --> {remote} match {}({}) using {chain}",
                rule.type_name, rule.payload
            ),
            (None, TunnelMode::Global) => {
                format!("[{network}] {source} --> {remote} using GLOBAL")
            }
            (None, TunnelMode::Direct) => {
                format!("[{network}] {source} --> {remote} using DIRECT")
            }
            (None, TunnelMode::Rule) => {
                format!("[{network}] {source} --> {remote} doesn't match any rule using {chain}")
            }
        }
    }
}

pub(crate) async fn lookup_process(flow: &mut FlowState, runtime: &Runtime) {
    if flow.process_looked_up {
        return;
    }
    flow.process_looked_up = true;
    let key = flow.owner_key();
    if let Some(known) = runtime.owner_cache.get(&key, Instant::now()) {
        flow.process = known;
        return;
    }
    flow.process = runtime.platform.find_owner(&key).await.map(Arc::new);
    runtime
        .owner_cache
        .put(key, flow.process.clone(), Instant::now());
}

pub(crate) async fn route(
    flow: &mut FlowState,
    runtime: &Runtime,
    live: &LiveOptions,
    touch: Touch,
) -> io::Result<Decision> {
    let decided = decide(flow, runtime, live, touch).await;
    if decided.is_ok() {
        flow.timing.mark(ConnStep::Routed);
    }
    decided
}

/// `resolveMetadata` and `match`, with the walk through groups and rules made an
/// explicit loop.
async fn decide(
    flow: &mut FlowState,
    runtime: &Runtime,
    live: &LiveOptions,
    touch: Touch,
) -> io::Result<Decision> {
    let host_key = flow.host.clone();
    let host_key = host_key.as_deref();
    if let Some(name) = flow.special_proxy.clone() {
        return resolve_named(runtime, flow, host_key, touch, &name);
    }

    if let Some(host) = host_key
        && let (Some(node), true) = runtime.dns.hosts().search(host, false)
    {
        flow.dst_ip = node.rand_ip();
        flow.ip_resolved = true;
    }

    match live.find_process_mode {
        FindProcessMode::Always => lookup_process(flow, runtime).await,
        FindProcessMode::Strict => {}
        FindProcessMode::Off => flow.process_looked_up = true,
    }

    if let Some(mesh) = runtime
        .mesh
        .clone()
        .filter(|_| flow.mesh_use == MeshUse::Allowed)
        && let Some(owner) = mesh_owner(flow, runtime, mesh.as_ref()).await?
    {
        return mesh_decision(flow, runtime, host_key, touch, owner);
    }

    match live.mode {
        TunnelMode::Direct => return resolve_named(runtime, flow, host_key, touch, "DIRECT"),
        TunnelMode::Global => return resolve_named(runtime, flow, host_key, touch, "GLOBAL"),
        TunnelMode::Rule => {}
    }

    match_rules(flow, runtime, touch, host_key).await
}

/// What in the joined network the flow is for: the name it asked for, or the peer or route
/// that carries its address. A name outside the network is resolved first only when the
/// network routes subnets it could resolve into. The flow keeps its name; the address the
/// network took it for is the one dialed, and the lookup, failed or not, serves the rules if
/// it took none.
#[derive(Debug, PartialEq, Eq)]
enum MeshNameMatch {
    NotMine,
    Claimed(Arc<str>),
    Withdrawn,
}

async fn claim_mesh_name(host: &str, mesh: &dyn MeshClaims) -> MeshNameMatch {
    let deadline = tokio::time::Instant::now() + DNS_TIMEOUT;
    let mut claim = mesh.name(host);
    let mut waited_guarded = false;
    while matches!(claim, NameClaim::Unsettled | NameClaim::Guarded) {
        waited_guarded |= claim == NameClaim::Guarded;
        let timed_out = tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => true,
            () = mesh.settled() => tokio::time::Instant::now() >= deadline,
        };
        if timed_out {
            break;
        }
        claim = mesh.name(host);
    }
    // T4 (§13.7 ⑨): a tailnet name that stays Unsettled/Guarded past DNS_TIMEOUT is still treated
    // as claimed so it routes to TAILSCALE (fail-closed) rather than leaking to DIRECT/MATCH.
    // §13.7 ⑤.2: a request that waited on an inherited Guarded claim which was withdrawn on confirm
    // must fail instead of falling through to profile rules/MATCH.
    match claim {
        NameClaim::Yes | NameClaim::Unsettled | NameClaim::Guarded => {
            MeshNameMatch::Claimed(Arc::from(host))
        }
        NameClaim::No if waited_guarded => MeshNameMatch::Withdrawn,
        NameClaim::No => MeshNameMatch::NotMine,
    }
}

async fn mesh_owner(
    flow: &mut FlowState,
    runtime: &Runtime,
    mesh: &dyn MeshClaims,
) -> io::Result<Option<Arc<str>>> {
    let host = flow.rule_host();
    if let Some(host) = host {
        match claim_mesh_name(host, mesh).await {
            MeshNameMatch::Claimed(owner) => return Ok(Some(owner)),
            MeshNameMatch::Withdrawn => {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "tailnet claim was withdrawn during handover",
                ));
            }
            MeshNameMatch::NotMine => {}
        }
    }
    if let Some(ip) = flow.dst_ip {
        let Some(owner) = mesh.addr(ip) else {
            return Ok(None);
        };
        flow.mesh_ip = Some(ip);
        return Ok(Some(owner));
    }
    if !mesh.has_subnets() {
        return Ok(None);
    }
    let looked_up = lookup_host(flow, runtime).await;
    let found = flow.looked_up.insert(looked_up).ips();
    let held = found
        .into_iter()
        .flat_map(every)
        .find_map(|ip| Some((ip, mesh.addr(ip)?)));
    let Some((ip, owner)) = held else {
        return Ok(None);
    };
    flow.mesh_ip = Some(ip);
    Ok(Some(owner))
}

fn mesh_decision(
    flow: &FlowState,
    runtime: &Runtime,
    host_key: Option<&str>,
    touch: Touch,
    owner: Arc<str>,
) -> io::Result<Decision> {
    let resolved = runtime
        .outbounds
        .resolve(TAILSCALE, &flow.meta, host_key, touch);
    let rule = MatchedRule {
        type_name: Arc::from("Tailscale"),
        payload: owner,
        index: None,
    };
    Decision::of(&runtime.outbounds, TAILSCALE, resolved, Some(rule))
}

fn resolve_named(
    runtime: &Runtime,
    flow: &FlowState,
    host_key: Option<&str>,
    touch: Touch,
    name: &str,
) -> io::Result<Decision> {
    let resolved = runtime.outbounds.resolve(name, &flow.meta, host_key, touch);
    Decision::of(&runtime.outbounds, name, resolved, None)
}

async fn match_rules(
    flow: &mut FlowState,
    runtime: &Runtime,
    touch: Touch,
    host_key: Option<&str>,
) -> io::Result<Decision> {
    let ctx = MatchCtx {
        geo: &runtime.geo,
        dscp: flow.dscp,
    };
    let mut state = flow.route_state();
    let mut run = if touch == Touch::Yes {
        runtime.program.start()
    } else {
        runtime.program.start_uncounted()
    };
    if state.special_rules.is_some() {
        run.restart(state.special_rules.as_deref());
    }
    let mut rematch_chain = Vec::new();
    loop {
        match run.step(&flow.meta, &state, &ctx) {
            Step::Done => {
                flow.observed = run.take_observed();
                return resolve_named(runtime, flow, host_key, touch, "DIRECT")
                    .map(|decision| decision.pending(run.http_pending()));
            }
            Step::NeedIp => {
                resolve_rule_ip(flow, runtime).await;
                state.ip = flow.dst_ip;
                state.ip_resolved = true;
            }
            Step::NeedProcess => {
                lookup_process(flow, runtime).await;
                state.process = flow.process.clone();
                state.process_looked_up = true;
            }
            Step::NeedScript { id, name } => {
                let matched = ask_script(flow, &state, runtime, name).await;
                state.scripts.push((id, matched));
            }
            Step::Candidate { target, rule } => {
                let candidate = runtime
                    .outbounds
                    .resolve(target, &flow.meta, host_key, Touch::No);
                let (target, candidate) = match candidate {
                    Resolved::Rematch(leaf) => {
                        if rematch(flow, &mut state, leaf.as_ref(), &mut rematch_chain) {
                            run.restart(state.special_rules.as_deref());
                            continue;
                        }
                        flow.observed = run.take_observed();
                        let name = leaf.info().name.clone();
                        let matched = matched_rule(&runtime.program, rule);
                        return Decision::of(
                            &runtime.outbounds,
                            &name,
                            Resolved::Rematch(leaf),
                            Some(matched),
                        )
                        .map(|decision| decision.pending(run.http_pending()));
                    }
                    Resolved::Unknown | Resolved::Pass => {
                        run.skip();
                        continue;
                    }
                    Resolved::PassRule if run.in_sub_rule() => {
                        run.skip_pass_rule();
                        continue;
                    }
                    Resolved::PassRule => (
                        "REJECT",
                        runtime
                            .outbounds
                            .resolve("REJECT", &flow.meta, host_key, Touch::No),
                    ),
                    Resolved::Route { udp: false, .. } if flow.meta.network == Network::Udp => {
                        run.skip();
                        continue;
                    }
                    candidate => (target, candidate),
                };
                let resolved = if touch == Touch::Yes && matches!(candidate, Resolved::Route { .. })
                {
                    runtime
                        .outbounds
                        .resolve(target, &flow.meta, host_key, touch)
                } else {
                    candidate
                };
                flow.observed = run.take_observed();
                let matched = matched_rule(&runtime.program, rule);
                return Decision::of(&runtime.outbounds, target, resolved, Some(matched))
                    .map(|decision| decision.pending(run.http_pending()));
            }
        }
    }
}

fn matched_rule(program: &RouteProgram, rule: RuleRef) -> MatchedRule {
    let info = program.rule_at(rule);
    MatchedRule {
        type_name: Arc::from(info.type_name),
        payload: Arc::from(info.payload),
        index: rule.main_index(),
    }
}

fn rematch(
    flow: &mut FlowState,
    state: &mut concord_common::RouteState,
    leaf: &dyn Outbound,
    chain: &mut Vec<Arc<str>>,
) -> bool {
    let Some(update) = leaf.rematch() else {
        return false;
    };
    let cycle = chain.contains(&leaf.info().name);
    if let Some(name) = &update.name {
        state.rematch_name = Some(name.clone());
        flow.rematch_name = Some(name.clone());
    }
    if let Some(sub_rule) = &update.sub_rule {
        state.special_rules = Some(sub_rule.clone());
        flow.special_rules = Some(sub_rule.clone());
    }
    if cycle {
        tracing::warn!("[Rule] rematch cycle detected on {}", leaf.info().name);
        false
    } else {
        chain.push(leaf.info().name.clone());
        true
    }
}

fn pick_ip(ips: &LookupIps) -> Option<IpAddr> {
    let pool = if ips.v4.is_empty() { &ips.v6 } else { &ips.v4 };
    pool.choose(&mut rand::rng()).copied()
}

fn every(ips: &LookupIps) -> impl Iterator<Item = IpAddr> + '_ {
    ips.v4.iter().chain(&ips.v6).copied()
}

impl LookedUp {
    fn ips(&self) -> Option<&LookupIps> {
        match self {
            LookedUp::Found(ips) => Some(ips),
            LookedUp::Failed(_) | LookedUp::GaveUp => None,
        }
    }
}

async fn lookup_host(flow: &mut FlowState, runtime: &Runtime) -> LookedUp {
    let Some(host) = flow.host.clone() else {
        return LookedUp::Found(LookupIps::default());
    };
    flow.timing.mark(ConnStep::DnsStart);
    let lookup = runtime.dns_lookup(flow, &host, IpVersion::Dual, Initiator::Rule);
    let (looked_up, queries) = traced(timeout(DNS_TIMEOUT, lookup)).await;
    flow.timing.mark(ConnStep::DnsEnd);
    flow.note_queries(queries);
    match looked_up {
        Ok(Ok(ips)) => LookedUp::Found(ips),
        Ok(Err(err)) => {
            tracing::debug!("[DNS] resolve {host} error: {err}");
            LookedUp::Failed(Arc::new(err))
        }
        Err(_) => {
            tracing::debug!("[DNS] resolve {host} error: timeout");
            LookedUp::GaveUp
        }
    }
}

/// Fails a lookup for `initiator` with what the lookup made before routing failed with, when
/// it would be the same lookup over: the same servers asked, by [`Resolver::asks_alike`], for
/// records that one asked for too. An IPv6-only lookup is not, since that one stops waiting
/// for an AAAA answer soon after its A answer came.
pub(crate) fn not_again(
    flow: &FlowState,
    runtime: &Runtime,
    initiator: Initiator,
    version: IpVersion,
) -> io::Result<()> {
    match &flow.looked_up {
        Some(LookedUp::Failed(err))
            if version != IpVersion::Ipv6 && runtime.dns.asks_alike(Initiator::Rule, initiator) =>
        {
            Err(match CoreError::of(err) {
                Some(known) => known.clone().into(),
                None => io::Error::new(err.kind(), err.to_string()),
            })
        }
        _ => Ok(()),
    }
}

async fn resolve_rule_ip(flow: &mut FlowState, runtime: &Runtime) {
    flow.ip_resolved = true;
    let asked = match flow.looked_up {
        Some(_) => None,
        None => Some(lookup_host(flow, runtime).await),
    };
    let looked_up = flow.looked_up.as_ref().or(asked.as_ref());
    let Some(ips) = looked_up.and_then(LookedUp::ips) else {
        return;
    };
    flow.dst_ip = pick_ip(ips);
    flow.resolved = every(ips).collect();
    if let (Some(host), Some(ip)) = (&flow.host, flow.dst_ip) {
        tracing::debug!("[DNS] {host} --> {ip}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_script_reads_every_address_the_rules_resolved() {
        let meta = concord_common::FlowMeta {
            dscp: 0,
            network: Network::Tcp,
            inbound: concord_common::InboundInfo::new(concord_common::InboundKind::Socks5),
            src: "10.0.0.1:1000".parse().unwrap(),
            dst: concord_common::Address::new("a.example", 443),
        };
        let mut flow = FlowState::new(meta);
        flow.ip_resolved = true;
        flow.dst_ip = Some("1.1.1.1".parse().unwrap());
        let only = rule_request(&flow, &flow.route_state());
        assert_eq!(only.dns_result, Some(vec!["1.1.1.1".parse().unwrap()]));
        flow.resolved = ["2.2.2.2", "1.1.1.1", "2001:db8::1"]
            .map(|ip| ip.parse().unwrap())
            .to_vec();
        let every = rule_request(&flow, &flow.route_state());
        assert_eq!(every.dns_result.as_deref(), Some(&flow.resolved[..]));
    }

    #[test]
    fn a_v4_answer_wins_over_v6_and_v6_is_the_fallback() {
        let v4: Vec<IpAddr> = ["1.1.1.1", "2.2.2.2"]
            .map(|ip| ip.parse().unwrap())
            .to_vec();
        let v6: Vec<IpAddr> = vec!["2001:db8::1".parse().unwrap()];
        let both = LookupIps {
            v4: v4.clone(),
            v6: v6.clone(),
        };
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            let ip = pick_ip(&both).unwrap();
            assert!(v4.contains(&ip));
            seen.insert(ip);
        }
        assert_eq!(seen.len(), 2);
        let only_v6 = LookupIps { v4: Vec::new(), v6 };
        assert_eq!(pick_ip(&only_v6), Some("2001:db8::1".parse().unwrap()));
        assert_eq!(pick_ip(&LookupIps::default()), None);
    }

    struct StuckUnsettledMesh;

    #[async_trait::async_trait]
    impl MeshClaims for StuckUnsettledMesh {
        fn name(&self, host: &str) -> NameClaim {
            if host.ends_with(".corp.example") {
                NameClaim::Unsettled
            } else {
                NameClaim::No
            }
        }

        fn addr(&self, _ip: IpAddr) -> Option<Arc<str>> {
            None
        }

        fn has_subnets(&self) -> bool {
            false
        }

        async fn settled(&self) {
            std::future::pending::<()>().await;
        }

        async fn answer(&self, _host: &str, _query: &[u8]) -> io::Result<Vec<u8>> {
            Err(io::Error::from(io::ErrorKind::NotConnected))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unsettled_name_past_dns_timeout_remains_claimed_t4() {
        let mesh = StuckUnsettledMesh;
        assert_eq!(
            claim_mesh_name("db.corp.example", &mesh).await,
            MeshNameMatch::Claimed(Arc::from("db.corp.example")),
            "T4: name still Unsettled after DNS_TIMEOUT must remain claimed for TAILSCALE"
        );
        assert_eq!(
            claim_mesh_name("public.example", &mesh).await,
            MeshNameMatch::NotMine
        );
    }
}
