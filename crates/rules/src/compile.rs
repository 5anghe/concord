use std::borrow::Borrow;
use std::collections::HashMap;
use std::sync::Arc;

use concord_common::{InboundKind, Network};
use concord_config::filter::{Matcher, compile_pattern};
use concord_config::mitm::{delegatable_within_nfa_limit, regex_source};
use concord_config::rule::{Cond, NetworkKind, RuleDef, RuleLines, parse_rule};
use indexmap::IndexMap;

use crate::Behavior;
use crate::eval::{GeoIpSource, Node, PortKind, ProcessMode, inbound_bit};
use crate::geo::{GeoError, GeoFile};
use crate::program::{CompileEnv, CompileError, Demands, RouteProgram};
use crate::ruleset::RuleSetHandle;
use crate::runs::{CompiledUrl, UrlNode, UrlSet, UrlSlots};
use crate::text::go_lower;

mod classical;
mod list;

pub(crate) use classical::compile_classical;
use list::compile_list;

struct Loc<'a> {
    section: &'a str,
    index: usize,
    line: &'a str,
}

impl Loc<'_> {
    fn invalid(&self, message: impl Into<String>) -> CompileError {
        CompileError::Invalid {
            section: self.section.to_string(),
            index: self.index,
            line: self.line.to_string(),
            message: message.into(),
        }
    }

    fn geo(&self, source: GeoError) -> CompileError {
        CompileError::Geo {
            section: self.section.to_string(),
            index: self.index,
            line: self.line.to_string(),
            source,
        }
    }
}

struct Cx<'e> {
    env: &'e CompileEnv,
    targets: Vec<Box<str>>,
    target_ids: HashMap<String, u16>,
    sub_ids: HashMap<&'e str, u32>,
    empty_sub: u32,
    demands: Demands,
    rule_sets: Vec<(Arc<RuleSetHandle>, bool, bool)>,
    check_targets: bool,
    deferred_geo: Vec<GeoFile>,
    scripts: Vec<Box<str>>,
    url_slots: Option<UrlSlots>,
}

impl<'e> Cx<'e> {
    fn for_program(env: &'e CompileEnv) -> Self {
        Self::with_mode(env, true, Some(UrlSlots::default()))
    }

    fn for_classical(env: &'e CompileEnv) -> Self {
        Self::with_mode(env, false, None)
    }

    fn with_mode(env: &'e CompileEnv, check_targets: bool, url_slots: Option<UrlSlots>) -> Self {
        Cx {
            env,
            targets: Vec::new(),
            target_ids: HashMap::new(),
            sub_ids: HashMap::new(),
            empty_sub: 0,
            demands: Demands::default(),
            rule_sets: Vec::new(),
            check_targets,
            deferred_geo: Vec::new(),
            scripts: Vec::new(),
            url_slots,
        }
    }

    fn add_url_leaf(&mut self, url: CompiledUrl, loc: &Loc<'_>) -> Result<UrlNode, CompileError> {
        match &mut self.url_slots {
            Some(slots) => Ok(slots.alloc(url, loc.section, loc.index, loc.line)),
            None => match url {
                CompiledUrl::Fancy(regex) => Ok(UrlNode::Fancy(Box::new(regex))),
                CompiledUrl::Delegated { source, .. } => fancy_regex::Regex::new(&source)
                    .map(|regex| UrlNode::Fancy(Box::new(regex)))
                    .map_err(|err| loc.invalid(err.to_string())),
            },
        }
    }

    fn intern(&mut self, target: &str) -> Result<u16, CompileError> {
        if let Some(id) = self.target_ids.get(target) {
            return Ok(*id);
        }
        let id = u16::try_from(self.targets.len()).map_err(|_| CompileError::TooManyTargets)?;
        self.targets.push(target.into());
        self.target_ids.insert(target.to_string(), id);
        Ok(id)
    }
}

pub(crate) fn compile(
    rules: &[RuleDef],
    sub_rules: &IndexMap<String, Vec<RuleDef>>,
    env: &CompileEnv,
) -> Result<RouteProgram, CompileError> {
    compile_from(rules.iter().map(Ok), sub_rules, env)
}

pub(crate) fn compile_lines(
    rules: &RuleLines,
    sub_rules: &IndexMap<String, Vec<RuleDef>>,
    env: &CompileEnv,
) -> Result<RouteProgram, CompileError> {
    let defs = rules.iter().enumerate().map(|(index, line)| {
        parse_rule(line).map_err(|err| CompileError::Invalid {
            section: "rules".to_string(),
            index,
            line: line.to_string(),
            message: err.to_string(),
        })
    });
    compile_from(defs, sub_rules, env)
}

fn compile_from<D: Borrow<RuleDef>>(
    rules: impl Iterator<Item = Result<D, CompileError>>,
    sub_rules: &IndexMap<String, Vec<RuleDef>>,
    env: &CompileEnv,
) -> Result<RouteProgram, CompileError> {
    if sub_rules.keys().any(String::is_empty) {
        return Err(CompileError::EmptySubRuleName);
    }
    verify_sub_rules(sub_rules)?;
    let mut cx = Cx::for_program(env);
    for (id, name) in sub_rules.keys().enumerate() {
        cx.sub_ids.insert(name, id as u32);
    }
    cx.empty_sub = sub_rules.len() as u32;
    let mut progs = Vec::with_capacity(sub_rules.len() + 2);
    progs.push(compile_list(&mut cx, rules, "rules")?);
    for (name, list) in sub_rules {
        let section = format!("sub-rules[{name}]");
        progs.push(compile_list(&mut cx, list.iter().map(Ok), &section)?);
    }
    progs.push(Default::default());
    let mut classical: Vec<Arc<RuleSetHandle>> = Vec::new();
    for (handle, _, _) in &cx.rule_sets {
        if handle.behavior() == Behavior::Classical
            && !classical.iter().any(|known| Arc::ptr_eq(known, handle))
        {
            classical.push(handle.clone());
        }
    }
    let url_set = match cx.url_slots {
        Some(slots) => slots.build().map_err(|err| CompileError::Invalid {
            section: err.section,
            index: err.index,
            line: err.line,
            message: err.message,
        })?,
        None => UrlSet::empty(),
    };
    let pass_target = cx
        .targets
        .iter()
        .position(|name| &**name == "PASS")
        .map(|i| i as u16);
    Ok(RouteProgram {
        progs: progs.into_boxed_slice(),
        sub_rule_names: sub_rules.keys().map(|name| name.as_str().into()).collect(),
        targets: cx.targets.into_boxed_slice(),
        rule_sets: cx.rule_sets.into_boxed_slice(),
        classical: classical.into_boxed_slice(),
        demands: cx.demands,
        deferred_geo: cx.deferred_geo.into_boxed_slice(),
        scripts: cx.scripts.into_boxed_slice(),
        url_set,
        pass_target,
        stats_active: std::sync::atomic::AtomicBool::new(false),
        stats: arc_swap::ArcSwapOption::empty(),
        stats_toggle: std::sync::Mutex::new(()),
    })
}

fn verify_sub_rules(sub_rules: &IndexMap<String, Vec<RuleDef>>) -> Result<(), CompileError> {
    for name in sub_rules.keys() {
        let mut path = Vec::new();
        verify_from(name, sub_rules, &mut path)?;
    }
    Ok(())
}

fn verify_from<'a>(
    name: &'a str,
    sub_rules: &'a IndexMap<String, Vec<RuleDef>>,
    path: &mut Vec<&'a str>,
) -> Result<(), CompileError> {
    path.push(name);
    for rule in sub_rules.get(name).into_iter().flatten() {
        if !matches!(rule.cond, Cond::SubRule(_)) || !sub_rules.contains_key(&rule.target) {
            continue;
        }
        if path.contains(&rule.target.as_str()) {
            path.push(&rule.target);
            return Err(CompileError::SubRuleCycle(path.join("->")));
        }
        verify_from(&rule.target, sub_rules, path)?;
    }
    path.pop();
    Ok(())
}

/// mihomo runs a top-level `SUB-RULE` aimed at a proxy as a rule that never matches.
fn dead_sub_rule(cx: &Cx<'_>, def: &RuleDef, loc: &Loc<'_>) -> bool {
    loc.section == "rules"
        && !cx.sub_ids.contains_key(def.target.as_str())
        && cx
            .env
            .known_target
            .as_ref()
            .is_none_or(|known| known(&def.target))
}

fn check_target(cx: &Cx<'_>, def: &RuleDef, loc: &Loc<'_>) -> Result<(), CompileError> {
    if matches!(def.cond, Cond::SubRule(_)) {
        if cx.sub_ids.contains_key(def.target.as_str()) || dead_sub_rule(cx, def, loc) {
            return Ok(());
        }
        return Err(CompileError::UnknownSubRule {
            section: loc.section.to_string(),
            index: loc.index,
            line: loc.line.to_string(),
            name: def.target.clone(),
        });
    }
    match &cx.env.known_target {
        Some(known) if !known(&def.target) => Err(CompileError::UnknownTarget {
            section: loc.section.to_string(),
            index: loc.index,
            line: loc.line.to_string(),
            target: def.target.clone(),
        }),
        _ => Ok(()),
    }
}

fn url_regex(pattern: &str, loc: &Loc<'_>) -> Result<CompiledUrl, CompileError> {
    let source = regex_source(pattern);
    if let Some(cooked) = delegatable_within_nfa_limit(&source) {
        return Ok(CompiledUrl::Delegated {
            cooked,
            source: source.into_owned(),
        });
    }
    fancy_regex::Regex::new(&source)
        .map(CompiledUrl::Fancy)
        .map_err(|err| loc.invalid(err.to_string()))
}

fn regex(pattern: &str, loc: &Loc<'_>) -> Result<Matcher, CompileError> {
    compile_pattern(pattern, true).map_err(|err| loc.invalid(err.to_string()))
}

fn node_for_def(cx: &mut Cx<'_>, def: &RuleDef, loc: &Loc<'_>) -> Result<Node, CompileError> {
    match &def.cond {
        Cond::SubRule(inner) => {
            let sub = match cx.sub_ids.get(def.target.as_str()) {
                Some(&sub) => sub,
                None if dead_sub_rule(cx, def, loc) => cx.empty_sub,
                None => {
                    return Err(CompileError::UnknownSubRule {
                        section: loc.section.to_string(),
                        index: loc.index,
                        line: loc.line.to_string(),
                        name: def.target.clone(),
                    });
                }
            };
            let cond = node_for_cond(cx, inner, false, true, loc)?;
            Ok(Node::SubRule {
                cond: Box::new(cond),
                sub,
            })
        }
        cond => {
            let src = def.src;
            node_for_cond(cx, cond, src, !def.no_resolve && !src, loc)
        }
    }
}

fn ip_view(cx: &mut Cx<'_>, src: bool, resolves: bool) {
    if !src {
        cx.demands.ip = true;
        cx.demands.resolve_ip |= resolves;
    }
}

fn wildcard(pattern: &str) -> ProcessMode {
    ProcessMode::Wildcard(go_lower(pattern).into_bytes().into())
}

/// A rule set holds no `SCRIPT`; each script gets one index however many rules name it.
fn script(
    cx: &mut Cx<'_>,
    name: &str,
    resolves: bool,
    loc: &Loc<'_>,
) -> Result<Node, CompileError> {
    if !cx.check_targets {
        return Err(loc.invalid("unsupported rule type on classical rule-set: SCRIPT"));
    }
    let id = match cx.scripts.iter().position(|known| **known == *name) {
        Some(id) => id,
        None => {
            cx.scripts.push(name.into());
            cx.scripts.len() - 1
        }
    };
    Ok(Node::Script {
        id: id as u32,
        resolves,
    })
}

fn node_for_cond(
    cx: &mut Cx<'_>,
    cond: &Cond,
    src: bool,
    resolves: bool,
    loc: &Loc<'_>,
) -> Result<Node, CompileError> {
    Ok(match cond {
        Cond::Match => Node::Match,
        Cond::Domain(p) => {
            cx.demands.domain = true;
            Node::Domain(p.to_lowercase().into())
        }
        Cond::DomainSuffix(p) => {
            cx.demands.domain = true;
            Node::Suffix(p.to_lowercase().into())
        }
        Cond::DomainKeyword(p) => {
            cx.demands.domain = true;
            Node::Keyword(p.to_lowercase().into())
        }
        Cond::DomainWildcard(p) => {
            cx.demands.domain = true;
            Node::Wildcard(p.to_lowercase().into_bytes().into())
        }
        Cond::DomainRegex(p) => {
            cx.demands.domain = true;
            Node::Regex(Box::new(regex(p, loc)?))
        }
        Cond::GeoSite(code) => {
            cx.demands.domain = true;
            let slot = cx.env.geo.site_slot(code).map_err(|err| loc.geo(err))?;
            Node::GeoSite(slot)
        }
        Cond::GeoIp(country) | Cond::SrcGeoIp(country) => {
            let src = src || matches!(cond, Cond::SrcGeoIp(_));
            ip_view(cx, src, resolves && !src);
            let country = country.to_lowercase();
            let (negate, country) = match country.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, country.as_str()),
            };
            let source = if country == "lan" {
                GeoIpSource::Lan
            } else {
                cx.env
                    .geo
                    .ensure(GeoFile::Mmdb)
                    .map_err(|err| loc.geo(err))?;
                GeoIpSource::Mmdb
            };
            Node::GeoIp {
                country: country.into(),
                negate,
                source,
                src,
                resolves: resolves && !src,
            }
        }
        Cond::IpAsn(asn) | Cond::SrcIpAsn(asn) => {
            let src = src || matches!(cond, Cond::SrcIpAsn(_));
            ip_view(cx, src, resolves && !src);
            match cx.env.geo.ensure(GeoFile::Asn) {
                Err(GeoError::Missing { .. }) => {
                    if !cx.deferred_geo.contains(&GeoFile::Asn) {
                        cx.deferred_geo.push(GeoFile::Asn);
                    }
                }
                loaded => loaded.map_err(|err| loc.geo(err))?,
            }
            Node::Asn {
                asn: asn.as_str().into(),
                src,
                resolves: resolves && !src,
            }
        }
        Cond::IpCidr(net) | Cond::IpCidr6(net) | Cond::SrcIpCidr(net) => {
            let src = src || matches!(cond, Cond::SrcIpCidr(_));
            ip_view(cx, src, resolves && !src);
            Node::Cidr {
                net: *net,
                src,
                resolves: resolves && !src,
            }
        }
        Cond::IpSuffix(net) | Cond::SrcIpSuffix(net) => {
            let src = src || matches!(cond, Cond::SrcIpSuffix(_));
            ip_view(cx, src, resolves && !src);
            Node::IpSuffix {
                ip: net.addr,
                bits: net.prefix,
                src,
                resolves: resolves && !src,
            }
        }
        Cond::SrcPort(ranges) => port(PortKind::Src, ranges),
        Cond::DstPort(ranges) => port(PortKind::Dst, ranges),
        Cond::InPort(ranges) => port(PortKind::In, ranges),
        Cond::Dscp(ranges) => Node::Dscp(ranges.ranges.as_slice().into()),
        Cond::ProcessName(p) => process(cx, true, ProcessMode::Equal(p.as_str().into())),
        Cond::ProcessPath(p) => process(cx, false, ProcessMode::Equal(p.as_str().into())),
        Cond::ProcessNameRegex(p) => {
            process(cx, true, ProcessMode::Regex(Box::new(regex(p, loc)?)))
        }
        Cond::ProcessPathRegex(p) => {
            process(cx, false, ProcessMode::Regex(Box::new(regex(p, loc)?)))
        }
        Cond::ProcessNameWildcard(p) => process(cx, true, wildcard(p)),
        Cond::ProcessPathWildcard(p) => process(cx, false, wildcard(p)),
        Cond::Network(NetworkKind::Tcp) => Node::Network(Network::Tcp),
        Cond::Network(NetworkKind::Udp) => Node::Network(Network::Udp),
        Cond::Uid(ranges) => {
            cx.demands.process = true;
            Node::Uid(ranges.as_slice().into())
        }
        Cond::InType(items) => Node::InType(in_type_mask(items)),
        Cond::InUser(items) => Node::InUser(items.iter().map(|i| i.as_str().into()).collect()),
        Cond::InName(items) => Node::InName(items.iter().map(|i| i.as_str().into()).collect()),
        Cond::RematchName(items) => {
            Node::RematchName(items.iter().map(|i| i.as_str().into()).collect())
        }
        Cond::UrlRegex(pattern) => {
            cx.demands.http = true;
            Node::Url(cx.add_url_leaf(url_regex(pattern, loc)?, loc)?)
        }
        Cond::UserAgent(pattern) => {
            cx.demands.http = true;
            Node::UserAgent(pattern.as_bytes().into())
        }
        Cond::And(children) => Node::And(children_of(cx, children, loc)?),
        Cond::Or(children) => Node::Or(children_of(cx, children, loc)?),
        Cond::Not(child) => Node::Not(Box::new(node_for_cond(cx, child, false, true, loc)?)),
        Cond::RuleSet(name) => {
            cx.demands.domain = true;
            ip_view(cx, src, resolves && !src);
            let handle =
                cx.env
                    .rule_sets
                    .get(name)
                    .ok_or_else(|| CompileError::UnknownRuleSet {
                        section: loc.section.to_string(),
                        index: loc.index,
                        line: loc.line.to_string(),
                        name: name.clone(),
                    })?;
            cx.rule_sets.push((handle.clone(), src, resolves && !src));
            Node::RuleSet {
                handle,
                src,
                resolves: resolves && !src,
            }
        }
        Cond::Flagged {
            cond,
            src: flagged,
            no_resolve,
        } => {
            let src = src || *flagged;
            node_for_cond(cx, cond, src, resolves && !*no_resolve && !src, loc)?
        }
        Cond::SubRule(_) => {
            return Err(loc.invalid("unsupported rule type [SUB-RULE] on logic rule"));
        }
        Cond::Script {
            name,
            requires_resolve: wants,
        } => script(cx, name, *wants, loc)?,
    })
}

fn children_of(
    cx: &mut Cx<'_>,
    children: &[Cond],
    loc: &Loc<'_>,
) -> Result<Box<[Node]>, CompileError> {
    children
        .iter()
        .map(|child| node_for_cond(cx, child, false, true, loc))
        .collect()
}

fn port(kind: PortKind, ranges: &[concord_config::net::PortRange]) -> Node {
    Node::Port {
        kind,
        ranges: ranges.into(),
    }
}

fn process(cx: &mut Cx<'_>, by_name: bool, mode: ProcessMode) -> Node {
    cx.demands.process = true;
    Node::Process { by_name, mode }
}

fn in_type_mask(items: &[String]) -> u32 {
    let mut mask = 0;
    for item in items {
        let upper = item.to_uppercase();
        for kind in InboundKind::ALL {
            let wanted = if upper == "SOCKS" {
                matches!(kind, InboundKind::Socks4 | InboundKind::Socks5)
            } else {
                kind.rule_name() == upper
            };
            if wanted {
                mask |= inbound_bit(kind);
            }
        }
    }
    mask
}
