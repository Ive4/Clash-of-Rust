//! Merge redundant compatible protocols targeting the same server IP/domain.
use super::multi_subscription::{
    effective_value, ensure_explicit_mapping, ensure_explicit_sequence,
};
use super::profile_extensions::{replace_token, rule_target};
use super::{DNS_UPSTREAM_FIELDS, parse_profile};
use anyhow::{Result, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use yaml_serde::{Mapping, Value};

pub const RECOMMENDED_PROTOCOL_PRIORITY: &[&str] = &[
    "vless",
    "anytls",
    "hysteria2",
    "tuic",
    "trojan",
    "wireguard",
    "snell",
    "vmess",
    "ss",
    "hysteria",
    "ssr",
    "socks5",
    "http",
];

pub const MAX_PROTOCOL_PRIORITY_ENTRIES: usize = 64;
pub const MAX_PREVIEW_GROUPS: usize = 200;

pub fn recommended_protocol_priority() -> Vec<String> {
    RECOMMENDED_PROTOCOL_PRIORITY
        .iter()
        .map(|entry| (*entry).to_owned())
        .collect()
}

pub fn is_recommended_protocol_priority(list: &[String]) -> bool {
    list.len() == RECOMMENDED_PROTOCOL_PRIORITY.len()
        && list
            .iter()
            .zip(RECOMMENDED_PROTOCOL_PRIORITY.iter())
            .all(|(left, right)| left == right)
}

pub fn normalize_protocol_type(raw: &str) -> String {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "shadowsocks" => "ss".to_owned(),
        "shadowsocksr" => "ssr".to_owned(),
        "hy2" => "hysteria2".to_owned(),
        "hy" => "hysteria".to_owned(),
        "wg" => "wireguard".to_owned(),
        "socks" => "socks5".to_owned(),
        _ => normalized,
    }
}

pub fn protocol_display_label(proto: &str) -> Cow<'_, str> {
    match normalize_protocol_type(proto).as_str() {
        "vless" => Cow::Borrowed("VLESS"),
        "anytls" => Cow::Borrowed("AnyTLS"),
        "hysteria2" => Cow::Borrowed("Hysteria2"),
        "tuic" => Cow::Borrowed("TUIC"),
        "trojan" => Cow::Borrowed("Trojan"),
        "wireguard" => Cow::Borrowed("WireGuard"),
        "snell" => Cow::Borrowed("Snell"),
        "vmess" => Cow::Borrowed("VMess"),
        "ss" => Cow::Borrowed("Shadowsocks"),
        "hysteria" => Cow::Borrowed("Hysteria"),
        "ssr" => Cow::Borrowed("ShadowsocksR"),
        "socks5" => Cow::Borrowed("SOCKS5"),
        "http" => Cow::Borrowed("HTTP"),
        _ => Cow::Borrowed(proto.trim()),
    }
}

pub fn normalize_protocol_priority(list: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::with_capacity(list.len());
    for entry in list.drain(..) {
        let item = normalize_protocol_type(&entry);
        if !item.is_empty() && seen.insert(item.clone()) {
            normalized.push(item);
        }
    }
    if normalized.is_empty() {
        normalized = recommended_protocol_priority();
    }
    *list = normalized;
}

pub fn validate_protocol_priority(list: &[String]) -> Result<()> {
    ensure!(!list.is_empty(), "协议优先级列表不能为空");
    ensure!(
        list.len() <= MAX_PROTOCOL_PRIORITY_ENTRIES,
        "协议优先级最多包含 {MAX_PROTOCOL_PRIORITY_ENTRIES} 项"
    );
    let mut seen = BTreeSet::new();
    for entry in list {
        let normalized = normalize_protocol_type(entry);
        ensure!(
            !normalized.is_empty()
                && normalized.len() <= 32
                && normalized
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')),
            "协议优先级条目无效：{entry}"
        );
        ensure!(seen.insert(normalized), "协议优先级存在重复条目：{entry}");
    }
    Ok(())
}

pub fn parse_protocol_priority_input(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("recommended") || trimmed.eq_ignore_ascii_case("default") {
        return recommended_protocol_priority();
    }
    let mut list: Vec<String> = trimmed
        .split([',', '\n'])
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_owned)
        .collect();
    normalize_protocol_priority(&mut list);
    list
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SameIpMergeNodeInfo {
    pub name: String,
    pub protocol: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SameIpMergeGroupPreview {
    pub address: String,
    pub kept: SameIpMergeNodeInfo,
    pub removed: Vec<SameIpMergeNodeInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SameIpMergePreview {
    pub profile_name: String,
    pub builtin: bool,
    pub total_nodes: usize,
    pub merged_group_count: usize,
    pub resulting_nodes: usize,
    pub removed_nodes: usize,
    pub groups: Vec<SameIpMergeGroupPreview>,
}

#[derive(Clone)]
struct Candidate {
    index: usize,
    name: String,
    protocol: String,
    security_tier: u8,
    detail: String,
}

#[derive(Clone, Ord, PartialOrd, Eq, PartialEq)]
struct GroupKey {
    server: String,
    dialer: Option<String>,
}

struct MergePlan {
    total_nodes: usize,
    removed_indices: BTreeSet<usize>,
    replacements: BTreeMap<String, String>,
    groups: Vec<SameIpMergeGroupPreview>,
    merged_group_count: usize,
}

fn is_skipped_protocol(protocol: &str) -> bool {
    matches!(protocol, "dns" | "rematch" | "direct" | "reject")
}

fn extract_server(map: &Mapping, protocol: &str) -> Option<String> {
    if let Some(server) = effective_value(map, "server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|server| !server.is_empty())
    {
        return Some(server.to_owned());
    }
    if protocol == "wireguard"
        && let Some(peers) = effective_value(map, "peers").and_then(Value::as_sequence)
        && peers.len() == 1
        && let Some(peer) = peers[0].as_mapping()
        && let Some(server) = effective_value(peer, "server")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|server| !server.is_empty())
    {
        return Some(server.to_owned());
    }
    None
}

fn extract_port(map: &Mapping, protocol: &str) -> Option<u16> {
    let parse_port = |value: &Value| -> Option<u16> {
        if let Some(port) = value.as_u64() {
            return u16::try_from(port).ok().filter(|&port| port != 0);
        }
        value
            .as_str()
            .and_then(|text| text.trim().parse::<u16>().ok())
            .filter(|&port| port != 0)
    };
    if let Some(port) = effective_value(map, "port").and_then(parse_port) {
        return Some(port);
    }
    if protocol == "wireguard"
        && let Some(peers) = effective_value(map, "peers").and_then(Value::as_sequence)
        && peers.len() == 1
        && let Some(peer) = peers[0].as_mapping()
    {
        return effective_value(peer, "port").and_then(parse_port);
    }
    None
}

fn normalize_server(raw: &str) -> Option<(String, bool)> {
    let trimmed = raw.trim();
    let unwrapped = if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
        trimmed[1..trimmed.len() - 1].trim()
    } else {
        trimmed
    };
    if unwrapped.is_empty() {
        return None;
    }
    if let Ok(ip) = unwrapped.parse::<IpAddr>() {
        return Some((ip.to_string(), true));
    }
    let domain = unwrapped.trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        None
    } else {
        Some((domain, false))
    }
}

fn security_tier_and_label(map: &Mapping, protocol: &str) -> (u8, Option<&'static str>) {
    let has_reality = effective_value(map, "reality-opts")
        .and_then(Value::as_mapping)
        .is_some_and(|opts| !opts.is_empty());
    if has_reality {
        return (0, Some("reality"));
    }
    let explicit_tls = effective_value(map, "tls").and_then(Value::as_bool) == Some(true);
    let inherent_tls = matches!(
        protocol,
        "anytls" | "hysteria2" | "tuic" | "trojan" | "hysteria"
    );
    if explicit_tls || inherent_tls {
        let label = explicit_tls.then_some("tls");
        return (1, label);
    }
    (2, None)
}

fn format_node_detail(map: &Mapping, protocol: &str, security_label: Option<&str>) -> String {
    let mut parts = vec![protocol_display_label(protocol).into_owned()];
    if let Some(security) = security_label {
        parts.push(security.to_owned());
    }
    if let Some(network) = effective_value(map, "network")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|net| !net.is_empty())
    {
        let sanitized: String = network
            .chars()
            .filter(|ch| !ch.is_control())
            .take(24)
            .collect();
        if !sanitized.is_empty() {
            parts.push(sanitized);
        }
    }
    if let Some(port) = extract_port(map, protocol) {
        parts.push(format!(":{port}"));
    }
    parts.join(" · ")
}

fn build_merge_plan(map: &Mapping, match_domains: bool, priority: &[String]) -> MergePlan {
    let proxies = effective_value(map, "proxies")
        .and_then(Value::as_sequence)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let total_nodes = proxies.len();
    if total_nodes < 2 {
        return MergePlan {
            total_nodes,
            removed_indices: BTreeSet::new(),
            replacements: BTreeMap::new(),
            groups: Vec::new(),
            merged_group_count: 0,
        };
    }

    let normalized_priority: Vec<String> = priority
        .iter()
        .map(|item| normalize_protocol_type(item))
        .filter(|item| !item.is_empty())
        .collect();
    let mut grouped: BTreeMap<GroupKey, Vec<Candidate>> = BTreeMap::new();

    for (index, entry) in proxies.iter().enumerate() {
        let Some(proxy) = entry.as_mapping() else {
            continue;
        };
        let Some(name) = effective_value(proxy, "name")
            .and_then(Value::as_str)
            .filter(|name| !name.trim().is_empty())
        else {
            continue;
        };
        let Some(protocol) = effective_value(proxy, "type")
            .and_then(Value::as_str)
            .map(normalize_protocol_type)
            .filter(|proto| !proto.is_empty())
        else {
            continue;
        };
        if is_skipped_protocol(&protocol) {
            continue;
        }
        let Some(raw_server) = extract_server(proxy, &protocol) else {
            continue;
        };
        let Some((server, is_ip)) = normalize_server(&raw_server) else {
            continue;
        };
        if !match_domains && !is_ip {
            continue;
        }
        let dialer = effective_value(proxy, "dialer-proxy")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|dialer| !dialer.is_empty())
            .map(str::to_owned);
        let (security_tier, security_label) = security_tier_and_label(proxy, &protocol);
        let detail = format_node_detail(proxy, &protocol, security_label);
        grouped
            .entry(GroupKey { server, dialer })
            .or_default()
            .push(Candidate {
                index,
                name: name.to_owned(),
                protocol,
                security_tier,
                detail,
            });
    }

    let mut duplicate_groups: Vec<(usize, GroupKey, Vec<Candidate>)> = grouped
        .into_iter()
        .filter(|(_, members)| members.len() >= 2)
        .map(|(key, members)| {
            let first_index = members.iter().map(|m| m.index).min().unwrap_or(0);
            (first_index, key, members)
        })
        .collect();
    duplicate_groups.sort_by_key(|(first_index, _, _)| *first_index);

    let mut removed_indices = BTreeSet::new();
    let mut replacements = BTreeMap::new();
    let mut previews = Vec::new();
    let merged_group_count = duplicate_groups.len();

    for (_, key, members) in duplicate_groups {
        let winner_pos = members
            .iter()
            .enumerate()
            .min_by_key(|(_, candidate)| {
                let rank = normalized_priority
                    .iter()
                    .position(|proto| proto == &candidate.protocol)
                    .unwrap_or(usize::MAX);
                (rank, candidate.security_tier, candidate.index)
            })
            .map(|(pos, _)| pos)
            .expect("group has at least two candidates");

        let winner = &members[winner_pos];
        let mut removed_infos = Vec::with_capacity(members.len() - 1);
        for (pos, candidate) in members.iter().enumerate() {
            if pos == winner_pos {
                continue;
            }
            removed_indices.insert(candidate.index);
            if candidate.name != winner.name {
                replacements.insert(candidate.name.clone(), winner.name.clone());
            }
            removed_infos.push(SameIpMergeNodeInfo {
                name: candidate.name.clone(),
                protocol: candidate.protocol.clone(),
                detail: candidate.detail.clone(),
            });
        }
        if previews.len() < MAX_PREVIEW_GROUPS {
            let address = match &key.dialer {
                Some(dialer) => format!("{} ({dialer})", key.server),
                None => key.server,
            };
            previews.push(SameIpMergeGroupPreview {
                address,
                kept: SameIpMergeNodeInfo {
                    name: winner.name.clone(),
                    protocol: winner.protocol.clone(),
                    detail: winner.detail.clone(),
                },
                removed: removed_infos,
            });
        }
    }

    MergePlan {
        total_nodes,
        removed_indices,
        replacements,
        groups: previews,
        merged_group_count,
    }
}

pub fn preview(
    raw: &str,
    profile_name: &str,
    builtin: bool,
    match_domains: bool,
    priority: &[String],
) -> Result<SameIpMergePreview> {
    if builtin {
        return Ok(SameIpMergePreview {
            profile_name: profile_name.to_owned(),
            builtin: true,
            ..Default::default()
        });
    }
    let map = parse_profile(raw)?;
    let plan = build_merge_plan(&map, match_domains, priority);
    let removed_nodes = plan.removed_indices.len();
    let resulting_nodes = plan.total_nodes.saturating_sub(removed_nodes);
    Ok(SameIpMergePreview {
        profile_name: profile_name.to_owned(),
        builtin: false,
        total_nodes: plan.total_nodes,
        merged_group_count: plan.merged_group_count,
        resulting_nodes,
        removed_nodes,
        groups: plan.groups,
    })
}

pub fn apply(map: &mut Mapping, match_domains: bool, priority: &[String]) -> Result<usize> {
    let plan = build_merge_plan(map, match_domains, priority);
    if plan.removed_indices.is_empty() {
        return Ok(0);
    }

    let removed_count = plan.removed_indices.len();
    let replacements = &plan.replacements;

    let proxies = ensure_explicit_sequence(map, "proxies")?;
    let mut kept_proxies = Vec::with_capacity(proxies.len().saturating_sub(removed_count));
    for (index, mut entry) in proxies.drain(..).enumerate() {
        if plan.removed_indices.contains(&index) {
            continue;
        }
        if let Some(proxy_map) = entry.as_mapping_mut() {
            let self_name = effective_value(proxy_map, "name")
                .and_then(Value::as_str)
                .map(str::to_owned);
            rewrite_field(
                proxy_map,
                "dialer-proxy",
                replacements,
                self_name.as_deref(),
            );
        }
        kept_proxies.push(entry);
    }
    *proxies = kept_proxies;

    if !replacements.is_empty() {
        rewrite_all_references(map, replacements)?;
    }

    Ok(removed_count)
}

fn rewrite_field(
    map: &mut Mapping,
    key: &str,
    replacements: &BTreeMap<String, String>,
    self_name: Option<&str>,
) {
    let Some(text) = effective_value(map, key)
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return;
    };
    let target = text.trim();
    let Some(replacement) = replacements.get(target) else {
        return;
    };
    if self_name.is_some_and(|name| name == replacement.as_str()) {
        return;
    }
    let updated = replace_token(&text, target, replacement);
    map.insert(Value::from(key), Value::from(updated));
}

fn rewrite_all_references(
    map: &mut Mapping,
    replacements: &BTreeMap<String, String>,
) -> Result<()> {
    if effective_value(map, "proxy-groups")
        .and_then(Value::as_sequence)
        .is_some()
    {
        let groups = ensure_explicit_sequence(map, "proxy-groups")?;
        for group in groups.iter_mut() {
            let Some(group_map) = group.as_mapping_mut() else {
                continue;
            };
            let self_name = effective_value(group_map, "name")
                .and_then(Value::as_str)
                .map(str::to_owned);
            rewrite_field(
                group_map,
                "dialer-proxy",
                replacements,
                self_name.as_deref(),
            );
            rewrite_group_members(group_map, replacements)?;
        }
    }

    for field in ["proxy-providers", "rule-providers"] {
        if effective_value(map, field)
            .and_then(Value::as_mapping)
            .is_some()
        {
            let providers = ensure_explicit_mapping(map, field)?;
            for value in providers.values_mut() {
                let Some(provider) = value.as_mapping_mut() else {
                    continue;
                };
                let kind = effective_value(provider, "type").and_then(Value::as_str);
                let is_http = kind == Some("http");
                let has_node_defaults =
                    field == "proxy-providers" && matches!(kind, Some("http" | "file"));
                if is_http {
                    rewrite_field(provider, "proxy", replacements, None);
                }
                if has_node_defaults {
                    if let Some(defaults) = provider
                        .get_mut("override")
                        .filter(|value| !value.is_null())
                        .and_then(Value::as_mapping_mut)
                    {
                        rewrite_field(defaults, "dialer-proxy", replacements, None);
                    }
                    rewrite_field(provider, "dialer-proxy", replacements, None);
                }
            }
        }
    }

    for field in ["listeners", "subscriptions"] {
        if effective_value(map, field)
            .and_then(Value::as_sequence)
            .is_some()
        {
            let entries = ensure_explicit_sequence(map, field)?;
            for entry in entries.iter_mut() {
                if let Some(entry_map) = entry.as_mapping_mut() {
                    rewrite_field(entry_map, "proxy", replacements, None);
                }
            }
        }
    }

    for (field, key) in [("geodata", "proxy"), ("ntp", "dialer-proxy")] {
        if effective_value(map, field)
            .and_then(Value::as_mapping)
            .is_some()
        {
            let object = ensure_explicit_mapping(map, field)?;
            rewrite_field(object, key, replacements, None);
        }
    }

    if effective_value(map, "rules")
        .and_then(Value::as_sequence)
        .is_some()
    {
        let rules = ensure_explicit_sequence(map, "rules")?;
        rewrite_rule_sequence(rules, replacements);
    }

    if effective_value(map, "sub-rules")
        .and_then(Value::as_mapping)
        .is_some()
    {
        let sub_rules = ensure_explicit_mapping(map, "sub-rules")?;
        for entry in sub_rules.values_mut() {
            if let Some(rules) = entry.as_sequence_mut() {
                rewrite_rule_sequence(rules, replacements);
            }
        }
    }

    if effective_value(map, "dns")
        .and_then(Value::as_mapping)
        .is_some()
    {
        let dns = ensure_explicit_mapping(map, "dns")?;
        rewrite_dns_map(dns, replacements);
    }

    if effective_value(map, "profile-modules")
        .and_then(Value::as_sequence)
        .is_some()
    {
        let modules = ensure_explicit_sequence(map, "profile-modules")?;
        for module in modules.iter_mut() {
            let Some(module_map) = module.as_mapping_mut() else {
                continue;
            };
            if effective_value(module_map, "enabled").and_then(Value::as_bool) == Some(false) {
                continue;
            }
            if effective_value(module_map, "rules")
                .and_then(Value::as_sequence)
                .is_some()
            {
                let rules = ensure_explicit_sequence(module_map, "rules")?;
                rewrite_rule_sequence(rules, replacements);
            }
            if effective_value(module_map, "dns")
                .and_then(Value::as_mapping)
                .is_some()
            {
                let dns = ensure_explicit_mapping(module_map, "dns")?;
                rewrite_dns_map(dns, replacements);
            }
        }
    }

    Ok(())
}

fn rewrite_group_members(
    group_map: &mut Mapping,
    replacements: &BTreeMap<String, String>,
) -> Result<()> {
    let Some(members_slice) = effective_value(group_map, "proxies").and_then(Value::as_sequence)
    else {
        return Ok(());
    };
    let any_replaced = members_slice.iter().any(|member| {
        member
            .as_str()
            .is_some_and(|name| replacements.contains_key(name))
    });
    if !any_replaced {
        return Ok(());
    }
    let members = ensure_explicit_sequence(group_map, "proxies")?;
    let mut updated = Vec::with_capacity(members.len());
    let mut seen = BTreeSet::new();
    for member in members.drain(..) {
        if let Some(name) = member.as_str() {
            let target = replacements.get(name).map_or(name, String::as_str);
            if seen.insert(target.to_owned()) {
                updated.push(Value::from(target));
            }
        } else {
            updated.push(member);
        }
    }
    *members = updated;
    Ok(())
}

fn rewrite_rule_sequence(rules: &mut [Value], replacements: &BTreeMap<String, String>) {
    for rule in rules.iter_mut() {
        let Some(text) = rule.as_str() else {
            continue;
        };
        let Ok(Some(target)) = rule_target(text) else {
            continue;
        };
        if let Some(replacement) = replacements.get(target) {
            *rule = Value::from(replace_token(text, target, replacement));
        }
    }
}

fn rewrite_dns_map(dns: &mut Mapping, replacements: &BTreeMap<String, String>) {
    for field in DNS_UPSTREAM_FIELDS {
        let Some(current) = effective_value(dns, field).cloned() else {
            continue;
        };
        let mut next = current;
        if rewrite_dns_value(&mut next, replacements) {
            dns.insert(Value::from(*field), next);
        }
    }
}

fn rewrite_dns_value(value: &mut Value, replacements: &BTreeMap<String, String>) -> bool {
    match value {
        Value::Sequence(entries) => {
            let mut changed = false;
            for entry in entries {
                changed |= rewrite_dns_value(entry, replacements);
            }
            changed
        }
        Value::Mapping(entries) => {
            let mut changed = false;
            for entry in entries.values_mut() {
                changed |= rewrite_dns_value(entry, replacements);
            }
            changed
        }
        Value::String(upstream) => {
            if let Some(rewritten) = rewrite_dns_upstream(upstream, replacements) {
                *upstream = rewritten;
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

fn rewrite_dns_upstream(upstream: &str, replacements: &BTreeMap<String, String>) -> Option<String> {
    let trimmed = upstream.trim();
    if let Some((base, suffix)) = trimmed.split_once('#') {
        let (route, rest) = suffix
            .split_once('&')
            .map_or((suffix, ""), |(route, rest)| (route, rest));
        let route_trimmed = route.trim();
        if let Some(replacement) = replacements.get(route_trimmed) {
            return Some(if rest.is_empty() {
                format!("{base}#{replacement}")
            } else {
                format!("{base}#{replacement}&{rest}")
            });
        }
    }

    let (address_and_query, fragment) = trimmed
        .split_once('#')
        .map_or((trimmed, None), |(left, right)| (left, Some(right)));
    let (address, parameters) = address_and_query.rsplit_once('?')?;
    let Ok(mut url) = Url::parse(address) else {
        return None;
    };
    if !matches!(url.scheme(), "https" | "tls" | "quic") {
        return None;
    }
    url.set_query(Some(&parameters.replace('+', "%2B")));
    let mut changed = false;
    let mut rewritten_pairs = Vec::new();
    for (key, value) in url.query_pairs() {
        if key == "proxy"
            && let Some(replacement) = replacements.get(value.trim())
        {
            rewritten_pairs.push((key.into_owned(), replacement.clone()));
            changed = true;
        } else {
            rewritten_pairs.push((key.into_owned(), value.into_owned()));
        }
    }
    if !changed {
        return None;
    }
    let query = rewritten_pairs
        .into_iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                percent_encode_component(&key),
                percent_encode_component(&value)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    let mut result = format!("{address}?{query}");
    if let Some(fragment) = fragment {
        result.push('#');
        result.push_str(fragment);
    }
    Some(result)
}

fn percent_encode_component(raw: &str) -> String {
    use std::fmt::Write;
    let mut encoded = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            write!(encoded, "%{byte:02X}").expect("writing to String");
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_profile;

    #[test]
    fn recommended_order_picks_modern_protocol_and_custom_order_flips_winner() {
        let yaml = r#"
proxies:
  - {name: "HK SS", type: ss, server: 203.0.113.10, port: 8388, cipher: aes-128-gcm, password: secret}
  - {name: "HK Hy2", type: hysteria2, server: 203.0.113.10, port: 8443, password: secret}
  - {name: "HK VLESS", type: vless, server: 203.0.113.10, port: 443, uuid: secret, network: tcp, reality-opts: {public-key: secret}}
  - {name: "JP SS Only", type: ss, server: 203.0.113.20, port: 8388, cipher: aes-128-gcm, password: secret}
proxy-groups:
  - {name: "Proxy", type: select, proxies: ["HK SS", "HK Hy2", "HK VLESS", "JP SS Only"]}
rules:
  - DOMAIN,example.com,HK SS
  - MATCH,Proxy
"#;
        let recommended = recommended_protocol_priority();
        let preview_rec = preview(yaml, "Fixture", false, true, &recommended).unwrap();
        assert_eq!(preview_rec.total_nodes, 4);
        assert_eq!(preview_rec.merged_group_count, 1);
        assert_eq!(preview_rec.resulting_nodes, 2);
        assert_eq!(preview_rec.removed_nodes, 2);
        assert_eq!(preview_rec.groups[0].address, "203.0.113.10");
        assert_eq!(preview_rec.groups[0].kept.name, "HK VLESS");
        assert_eq!(
            preview_rec.groups[0]
                .removed
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>(),
            vec!["HK SS", "HK Hy2"]
        );

        let mut map_rec = parse_profile(yaml).unwrap();
        assert_eq!(apply(&mut map_rec, true, &recommended).unwrap(), 2);
        let kept_names: Vec<_> = map_rec["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(kept_names, vec!["HK VLESS", "JP SS Only"]);
        let group_members: Vec<_> = map_rec["proxy-groups"][0]["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        assert_eq!(group_members, vec!["HK VLESS", "JP SS Only"]);
        assert_eq!(
            map_rec["rules"][0].as_str().unwrap(),
            "DOMAIN,example.com,HK VLESS"
        );

        let custom = vec!["hysteria2".into(), "vless".into(), "ss".into()];
        let mut map_custom = parse_profile(yaml).unwrap();
        assert_eq!(apply(&mut map_custom, true, &custom).unwrap(), 2);
        let kept_custom: Vec<_> = map_custom["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(kept_custom, vec!["HK Hy2", "JP SS Only"]);
        assert_eq!(
            map_custom["rules"][0].as_str().unwrap(),
            "DOMAIN,example.com,HK Hy2"
        );
    }

    #[test]
    fn normalizes_ipv6_and_domain_and_respects_match_domains_flag() {
        let yaml = r#"
proxies:
  - {name: "V6-A", type: shadowsocks, server: "[2001:0db8:0000::1]", port: 8388}
  - {name: "V6-B", type: anytls, server: "2001:db8::1", port: 443}
  - {name: "Dom-A", type: trojan, server: "HK.Example.COM.", port: 443}
  - {name: "Dom-B", type: vless, server: "hk.example.com", port: 443, tls: true}
proxy-groups:
  - {name: "Auto", type: url-test, proxies: ["V6-A", "V6-B", "Dom-A", "Dom-B"]}
"#;
        let priority = recommended_protocol_priority();
        let mut ip_only = parse_profile(yaml).unwrap();
        assert_eq!(apply(&mut ip_only, false, &priority).unwrap(), 1);
        let names: Vec<_> = ip_only["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["V6-B", "Dom-A", "Dom-B"]);

        let mut with_domains = parse_profile(yaml).unwrap();
        assert_eq!(apply(&mut with_domains, true, &priority).unwrap(), 2);
        let names: Vec<_> = with_domains["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["V6-B", "Dom-B"]);
    }

    #[test]
    fn same_protocol_tiebreaker_prefers_reality_then_tls_then_original_order() {
        let yaml = r#"
proxies:
  - {name: "Plain", type: vless, server: 198.51.100.1, port: 80}
  - {name: "TLS", type: vless, server: 198.51.100.1, port: 443, tls: true, network: ws}
  - {name: "Reality", type: vless, server: 198.51.100.1, port: 443, reality-opts: {public-key: pub}}
  - {name: "TLS-First", type: vmess, server: 198.51.100.2, port: 443, tls: true}
  - {name: "TLS-Second", type: vmess, server: 198.51.100.2, port: 8443, tls: true}
"#;
        let mut map = parse_profile(yaml).unwrap();
        assert_eq!(
            apply(&mut map, true, &recommended_protocol_priority()).unwrap(),
            3
        );
        let kept: Vec<_> = map["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(kept, vec!["Reality", "TLS-First"]);
    }

    #[test]
    fn separates_different_dialer_proxies_and_unknown_protocols_follow_priority() {
        let yaml = r#"
proxies:
  - {name: "Relay-A", type: ss, server: 198.51.100.10, port: 8388}
  - {name: "Landing-Via-A", type: vless, server: 198.51.100.50, port: 443, dialer-proxy: "Relay-A"}
  - {name: "Landing-Via-B", type: ss, server: 198.51.100.50, port: 8388, dialer-proxy: "Relay-B"}
  - {name: "Direct-Unknown", type: mieru, server: 198.51.100.99, port: 443}
  - {name: "Direct-SS", type: ss, server: 198.51.100.99, port: 8388}
  - {name: "Relay-A-VLESS", type: vless, server: 198.51.100.10, port: 443}
"#;
        let mut map = parse_profile(yaml).unwrap();
        assert_eq!(
            apply(&mut map, true, &recommended_protocol_priority()).unwrap(),
            2
        );
        let kept: Vec<_> = map["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            kept,
            vec![
                "Landing-Via-A",
                "Landing-Via-B",
                "Direct-SS",
                "Relay-A-VLESS"
            ]
        );
        assert_eq!(
            map["proxies"][0]["dialer-proxy"].as_str().unwrap(),
            "Relay-A-VLESS"
        );
    }

    #[test]
    fn rewrites_all_outbound_references_with_merge_keys_and_redacts_preview() {
        let yaml = r#"
x-base: &base
  server: 192.0.2.44
proxies:
  - {name: "Old SS", <<: *base, type: ss, port: 8388, password: super-secret-password}
  - {name: "New AnyTLS", <<: *base, type: anytls, port: 443, password: super-secret-password}
  - {name: "WG-Peer", type: wireguard, peers: [{server: 192.0.2.55, port: 51820, public-key: secret-pk}], private-key: secret-priv}
  - {name: "WG-Vless", type: vless, server: 192.0.2.55, port: 443, uuid: secret-uuid}
proxy-groups:
  - {name: "Main", type: select, proxies: ["Old SS"]}
  - {name: "Both", type: select, proxies: ["Old SS", "New AnyTLS", "WG-Peer"]}
proxy-providers:
  remote: {type: http, url: "https://example.test/p.yaml", proxy: "Old SS", dialer-proxy: "WG-Peer"}
rule-providers:
  rules: {type: http, url: "https://example.test/r.yaml", proxy: "Old SS"}
listeners:
  - {name: "l1", type: mixed, listen: 127.0.0.1, port: 1081, proxy: "Old SS"}
dns:
  enable: true
  nameserver:
    - "https://1.1.1.1/dns-query#Old SS&h3=true"
    - "https://8.8.8.8/dns-query?proxy=WG-Peer&h3=true"
rules:
  - "AND,((DOMAIN,a.example),(DST-PORT,443)),Old SS"
  - "SUB-RULE,(DOMAIN,b.example),block,WG-Peer"
  - "MATCH,Old SS"
sub-rules:
  block:
    - "MATCH,Old SS"
"#;
        let priority = recommended_protocol_priority();
        let preview_info = preview(yaml, "SecretTest", false, true, &priority).unwrap();
        let serialized = serde_json::to_string(&preview_info).unwrap();
        assert!(!serialized.contains("super-secret-password"));
        assert!(!serialized.contains("secret-uuid"));
        assert!(!serialized.contains("secret-priv"));
        assert!(!serialized.contains("secret-pk"));
        assert_eq!(preview_info.removed_nodes, 2);

        let mut map = parse_profile(yaml).unwrap();
        assert_eq!(apply(&mut map, true, &priority).unwrap(), 2);
        assert_eq!(map["proxy-groups"][0]["proxies"][0], "New AnyTLS");
        let both: Vec<_> = map["proxy-groups"][1]["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(both, vec!["New AnyTLS", "WG-Vless"]);
        assert_eq!(map["proxy-providers"]["remote"]["proxy"], "New AnyTLS");
        assert_eq!(map["proxy-providers"]["remote"]["dialer-proxy"], "WG-Vless");
        assert_eq!(map["rule-providers"]["rules"]["proxy"], "New AnyTLS");
        assert_eq!(map["listeners"][0]["proxy"], "New AnyTLS");
        assert_eq!(
            map["dns"]["nameserver"][0],
            "https://1.1.1.1/dns-query#New AnyTLS&h3=true"
        );
        assert_eq!(
            map["dns"]["nameserver"][1],
            "https://8.8.8.8/dns-query?proxy=WG-Vless&h3=true"
        );
        assert_eq!(
            map["rules"][0],
            "AND,((DOMAIN,a.example),(DST-PORT,443)),New AnyTLS"
        );
        assert_eq!(
            map["rules"][1],
            "SUB-RULE,(DOMAIN,b.example),block,WG-Vless"
        );
        assert_eq!(map["rules"][2], "MATCH,New AnyTLS");
        assert_eq!(map["sub-rules"]["block"][0], "MATCH,New AnyTLS");
    }

    #[test]
    fn priority_parsing_and_validation_work() {
        assert_eq!(
            parse_protocol_priority_input("recommended"),
            recommended_protocol_priority()
        );
        assert_eq!(
            parse_protocol_priority_input("  Shadowsocks , HY2, vless , shadowsocks "),
            vec!["ss", "hysteria2", "vless"]
        );
        assert!(validate_protocol_priority(&[]).is_err());
        assert!(validate_protocol_priority(&["invalid proto".into()]).is_err());
        assert!(validate_protocol_priority(&["vless".into(), "VLESS".into()]).is_err());
        assert!(validate_protocol_priority(&recommended_protocol_priority()).is_ok());
    }
}
