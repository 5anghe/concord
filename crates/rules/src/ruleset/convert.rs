//! `rule_set.compile` and `rule_set.dump`: text or YAML to `.mrs`, and `.mrs` back to text.

use concord_common::budget::{BudgetExceeded, ByteBudget, DEFAULT_MRS_INFLATE_LIMIT};
use concord_common::cidr::{IpCidrSet, parse_prefix};
use serde_json::Value;

use super::{Behavior, Format, lines};
use crate::domain_set::DomainSetBuilder;
use crate::error::FormatError;
use crate::mrs::{self, Mrs, MrsBehavior, MrsPayload};

const MRS_CANDIDATES: [(Behavior, MrsBehavior); 2] = [
    (Behavior::Domain, MrsBehavior::Domain),
    (Behavior::IpCidr, MrsBehavior::IpCidr),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetInfo {
    pub behavior: Behavior,
    pub format: Format,
}

#[derive(Debug)]
pub struct CompiledRuleSet {
    pub info: SetInfo,
    /// The `.mrs` bytes to write beside the source; `None` when the set stays as it is.
    pub mrs: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CompileSetError {
    #[error("rule set has no usable entries")]
    Empty,
    #[error("rule set mixes domains and IP ranges")]
    Mixed,
    #[error("rule set is not a readable mrs file")]
    Invalid,
    #[error("rule set exceeds size limit: {0}")]
    Budget(
        #[source]
        #[from]
        BudgetExceeded,
    ),
}

impl CompileSetError {
    pub fn code(self) -> &'static str {
        match self {
            CompileSetError::Empty => "rule_set_empty",
            CompileSetError::Mixed => "rule_set_mixed",
            CompileSetError::Invalid => "rule_set_invalid",
            CompileSetError::Budget(_) => "rule_set_too_large",
        }
    }
}

fn yaml_string_list(value: &Value) -> Option<Option<Vec<String>>> {
    match value {
        Value::Null => Some(None),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::String(text) => Some(text.clone()),
                Value::Number(num) => Some(num.to_string()),
                Value::Bool(flag) => Some(flag.to_string()),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()
            .map(Some),
        _ => None,
    }
}

fn rule_set_entries(buf: &[u8]) -> (Format, Vec<String>) {
    if let Ok(text) = std::str::from_utf8(buf)
        && let Ok(parsed) = concord_config::yaml::parse_document_plain(text)
    {
        let payload = match parsed.root.get("payload") {
            Some(value) => yaml_string_list(value),
            None => Some(None),
        };
        let rules = match parsed.root.get("rules") {
            Some(value) => yaml_string_list(value),
            None => Some(None),
        };
        if let (Some(payload), Some(rules)) = (payload, rules)
            && (payload.is_some() || rules.is_some())
        {
            let entries = [payload, rules]
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.trim().to_string())
                .filter(|entry| !entry.is_empty())
                .collect();
            return (Format::Yaml, entries);
        }
    }
    (Format::Text, lines::text_items(buf))
}

fn parse_cidr(entry: &str) -> Option<String> {
    if parse_prefix(entry).is_some() {
        return Some(entry.to_string());
    }
    let ip: std::net::IpAddr = entry.parse().ok()?;
    Some(format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }))
}

fn plain_domain(value: &str) -> bool {
    !value.is_empty() && !value.starts_with('.') && !value.contains(['+', '*', '/'])
}

fn classify_classical(entries: &[String]) -> (Behavior, Vec<String>) {
    let mut domains = Vec::new();
    let mut cidrs = Vec::new();
    for entry in entries {
        let Some((rule_type, value)) = entry.split_once(',') else {
            return (Behavior::Classical, Vec::new());
        };
        if value.contains(',') {
            return (Behavior::Classical, Vec::new());
        }
        let value = value.trim();
        match rule_type.trim().to_uppercase().as_str() {
            "DOMAIN" if plain_domain(value) => domains.push(value.to_string()),
            "DOMAIN-SUFFIX" if plain_domain(value) => domains.push(format!("+.{value}")),
            "IP-CIDR" | "IP-CIDR6" if parse_prefix(value).is_some() => {
                cidrs.push(value.to_string())
            }
            _ => return (Behavior::Classical, Vec::new()),
        }
    }
    if cidrs.is_empty() {
        (Behavior::Domain, domains)
    } else if domains.is_empty() {
        (Behavior::IpCidr, cidrs)
    } else {
        (Behavior::Classical, Vec::new())
    }
}

pub(super) fn classify(entries: &[String]) -> Result<(Behavior, Vec<String>), CompileSetError> {
    if entries.is_empty() {
        return Err(CompileSetError::Empty);
    }
    if entries.iter().any(|entry| entry.contains(',')) {
        return Ok(classify_classical(entries));
    }
    let cidrs: Vec<String> = entries
        .iter()
        .filter_map(|entry| parse_cidr(entry))
        .collect();
    if cidrs.is_empty() {
        Ok((Behavior::Domain, entries.to_vec()))
    } else if cidrs.len() == entries.len() {
        Ok((Behavior::IpCidr, cidrs))
    } else {
        Err(CompileSetError::Mixed)
    }
}

fn encode_keys(behavior: Behavior, keys: &[String]) -> Result<Vec<u8>, CompileSetError> {
    let lines = lines::text_items(keys.join("\n").as_bytes());
    match behavior {
        Behavior::Domain => {
            let mut builder = DomainSetBuilder::new();
            let mut count = 0u64;
            for line in lines.iter().filter(|l| !l.contains('/')) {
                if builder.insert(line).is_ok() {
                    count += 1;
                }
            }
            let set = builder.build().ok_or(CompileSetError::Empty)?;
            Ok(mrs::encode(count, &MrsPayload::Domain(set)))
        }
        Behavior::IpCidr => {
            let mut set = IpCidrSet::new();
            let mut count = 0u64;
            for line in &lines {
                if set.add_str(line) {
                    count += 1;
                }
            }
            if count == 0 {
                return Err(CompileSetError::Empty);
            }
            set.merge();
            Ok(mrs::encode(count, &MrsPayload::IpCidr(set)))
        }
        Behavior::Classical => Err(CompileSetError::Empty),
    }
}

pub fn compile_rule_set(buf: &[u8], allow_empty: bool) -> Result<CompiledRuleSet, CompileSetError> {
    if mrs::is_zstd(buf) {
        for (behavior, mrs_behavior) in MRS_CANDIDATES {
            match nonempty_mrs(buf, mrs_behavior) {
                Ok(_) => {
                    return Ok(CompiledRuleSet {
                        info: SetInfo {
                            behavior,
                            format: Format::Mrs,
                        },
                        mrs: None,
                    });
                }
                Err(FormatError::Budget(exceeded)) => return Err(exceeded.into()),
                Err(FormatError::Message(_)) => {}
            }
        }
        return Err(CompileSetError::Invalid);
    }
    let (format, entries) = rule_set_entries(buf);
    if entries.is_empty() && allow_empty {
        return Ok(CompiledRuleSet {
            info: SetInfo {
                behavior: Behavior::Classical,
                format,
            },
            mrs: None,
        });
    }
    let (behavior, keys) = classify(&entries)?;
    let info = SetInfo { behavior, format };
    if behavior == Behavior::Classical {
        return Ok(CompiledRuleSet { info, mrs: None });
    }
    Ok(CompiledRuleSet {
        info,
        mrs: Some(encode_keys(behavior, &keys)?),
    })
}

fn bare(key: &str) -> &str {
    key.strip_prefix('.').unwrap_or(key)
}

fn group_domains(keys: &mut Vec<String>) {
    keys.sort_by(|left, right| bare(left).cmp(bare(right)));
    let mut index = 0;
    while let Some([first, second]) = keys.get_mut(index..index + 2) {
        if bare(first) == bare(second) {
            *first = format!("+.{}", bare(first));
            second.clear();
            index += 1;
        }
        index += 1;
    }
    keys.retain(|key| !key.is_empty());
    keys.sort();
}

fn nonempty_mrs(buf: &[u8], behavior: MrsBehavior) -> Result<Mrs, FormatError> {
    match mrs::decode(buf, behavior)? {
        Mrs { count: 0, .. } => Err(FormatError::new("empty rule")),
        file => Ok(file),
    }
}

pub(super) fn mrs_text(buf: &[u8], kind: MrsBehavior, limit: u64) -> Result<String, FormatError> {
    let file = nonempty_mrs(buf, kind)?;
    // Two stored patterns can become one output line when an exact and a suffix rule combine.
    let mut budget = ByteBudget::new(match kind {
        MrsBehavior::Domain => limit.saturating_mul(2),
        MrsBehavior::IpCidr => limit,
    });
    let mut lines = Vec::new();
    let mut append = |key: &str| -> Result<(), BudgetExceeded> {
        budget
            .charge_usize(key.len() + 1)
            .map(|()| lines.push(key.to_owned()))
    };
    let size = match &file.payload {
        MrsPayload::Domain(set) => {
            let mut result = Ok(());
            set.foreach(|key| {
                result = append(key);
                result.is_ok()
            });
            result?;
            group_domains(&mut lines);
            let mut output = ByteBudget::new(limit);
            lines
                .iter()
                .try_for_each(|line| output.charge_usize(line.len() + 1))?;
            output.used()
        }
        MrsPayload::IpCidr(set) => {
            set.try_prefixes(|(ip, bits)| append(&format!("{ip}/{bits}")))?;
            budget.used()
        }
    };
    let mut text = String::new();
    text.try_reserve_exact(concord_common::budget::check_slice_len(size, limit)?)
        .map_err(|err| FormatError::new(err.to_string()))?;
    text.extend(lines.iter().flat_map(|line| [line.as_str(), "\n"]));
    Ok(text)
}

/// The text of an `.mrs` file. On failure, the error of each behavior tried.
pub fn dump_mrs(buf: &[u8]) -> Result<String, Vec<String>> {
    let mut errors = Vec::new();
    for (_, behavior) in MRS_CANDIDATES {
        match mrs_text(buf, behavior, DEFAULT_MRS_INFLATE_LIMIT) {
            Ok(text) => return Ok(text),
            Err(err) => errors.push(err.to_string()),
        }
    }
    Err(errors)
}
