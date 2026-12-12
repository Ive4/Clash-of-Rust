//! Pure per-profile edits. The saved subscription remains the source of truth.
use super::{SubscriptionGroupConflictPolicy, parse_profile, source_view};
use crate::rule_manager;
use anyhow::{Context, Result, anyhow, bail, ensure};
use regex::Regex;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use yaml_serde::{Mapping, Value};

mod composition;
mod custom;
mod script;
pub use composition::{
    AppliedProfileExtension, ProfileExtension, profile_extension_diff,
    validate_profile_extension_references,
};
pub use custom::{CustomProfile, ProviderRef, ProviderSource, compile_custom};
pub use script::{
    MAX_SCRIPT_BYTES, SCRIPT_EXECUTION_TIME, ScriptApproval, ScriptDraft, encode_script_config,
    evaluate,
};

#[cfg(test)]
#[path = "profile_extensions/composition_tests.rs"]
mod composition_tests;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExtensionMode {
    #[default]
    Standard,
    Script,
    Combined,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct StandardExtension {
    pub include: Option<String>,
    pub exclude: Option<String>,
    pub rename: BTreeMap<String, String>,
    pub groups: Vec<GroupEdit>,
}

impl StandardExtension {
    pub fn is_empty(&self) -> bool {
        self.include.is_none()
            && self.exclude.is_none()
            && self.rename.is_empty()
            && self.groups.is_empty()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GroupKind {
    Select,
    UrlTest,
    Auto,
    Fallback,
}

impl GroupKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::UrlTest => "url-test",
            Self::Auto => "auto",
            Self::Fallback => "fallback",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GroupEdit {
    pub name: String,
    pub kind: GroupKind,
    #[serde(default)]
    pub proxies: Vec<String>,
    #[serde(default)]
    pub providers: Vec<String>,
    pub health_check: Option<HealthCheck>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HealthCheck {
    #[serde(serialize_with = "serialize_url", deserialize_with = "deserialize_url")]
    pub url: Url,
    pub interval_seconds: u32,
}

fn serialize_url<S: serde::Serializer>(url: &Url, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(url.as_str())
}

fn deserialize_url<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Url, D::Error> {
    Url::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
}

/// Entries use one-based YAML positions so arbitrary source labels stay private.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ExtensionDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

/// Apply the extension to an independent candidate before replacing the input map.
pub fn apply_standard(map: &mut Mapping, extension: &StandardExtension) -> Result<()> {
    apply_standard_with_policy(map, extension, SubscriptionGroupConflictPolicy::PreferLocal)
}

pub fn apply_standard_with_policy(
    map: &mut Mapping,
    extension: &StandardExtension,
    conflict_policy: SubscriptionGroupConflictPolicy,
) -> Result<()> {
    if !extension.is_empty() {
        *map = standard_candidate(map, extension, false, conflict_policy)?.0;
    }
    Ok(())
}

pub fn preview_extension(raw: &str, extension: &StandardExtension) -> Result<ExtensionDiff> {
    // YAML parser diagnostics can include source values.
    let map = parse_profile(raw).map_err(|error| anyhow!("{error}"))?;
    if extension.is_empty() {
        return Ok(ExtensionDiff::default());
    }
    Ok(standard_candidate(
        &map,
        extension,
        true,
        SubscriptionGroupConflictPolicy::PreferLocal,
    )?
    .1)
}

const BUILTIN_TARGETS: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "COMPATIBLE",
    "PASS",
    "PASS-RULE",
];
// Matches meow_common::MAX_DURATION_SECS in the pinned core.
const MAX_GROUP_INTERVAL_SECS: u32 = 10 * 365 * 24 * 60 * 60;
type NodeChanges<'a> = BTreeMap<&'a str, Option<&'a str>>;

fn standard_candidate(
    source: &Mapping,
    extension: &StandardExtension,
    preview: bool,
    conflict_policy: SubscriptionGroupConflictPolicy,
) -> Result<(Mapping, ExtensionDiff)> {
    ensure!(
        !source.contains_key("<<"),
        "订阅扩展无法解析顶层 YAML 合并键"
    );
    let include = compile_filter(extension.include.as_deref(), "include")?;
    let exclude = compile_filter(extension.exclude.as_deref(), "exclude")?;
    let proxies = sequence(source.get("proxies"), "proxies")?;
    let groups = sequence(source.get("proxy-groups"), "proxy-groups")?;
    let providers = optional_object(source.get("proxy-providers"), "proxy-providers")?;
    let mut group_positions = named_positions(groups, "proxy-groups")?;
    let node_positions = named_positions(proxies, "proxies")?;
    for name in node_positions.keys() {
        ensure!(
            !group_positions.contains_key(name),
            "proxies 和 proxy-groups 的名称重复"
        );
    }
    let mut seen_edit_names = BTreeSet::new();
    let mut edits = BTreeMap::new();
    for (index, edit) in extension.groups.iter().enumerate() {
        let path = format!("groups[{}]", index + 1);
        validate_name(&edit.name, &path)?;
        ensure!(
            seen_edit_names.insert(edit.name.as_str()),
            "{path} 的策略组名称重复"
        );
        if conflict_policy == SubscriptionGroupConflictPolicy::PreferUpdated
            && group_positions.contains_key(edit.name.as_str())
        {
            continue;
        }
        let next = group_positions.len();
        let position = *group_positions.entry(edit.name.as_str()).or_insert(next);
        edits.insert(position, (edit, path));
    }
    let mut targets: BTreeSet<_> = group_positions
        .keys()
        .copied()
        .chain(BUILTIN_TARGETS.iter().copied())
        .collect();

    let mut changes = NodeChanges::new();
    let mut diff = ExtensionDiff::default();
    let mut retained = Vec::with_capacity(proxies.len());
    for (index, proxy) in proxies.iter().enumerate() {
        let name = proxy["name"].as_str().expect("validated node name");
        let path = format!("proxies[{}]", index + 1);
        if include
            .as_ref()
            .is_some_and(|filter| !filter.is_match(name))
            || exclude.as_ref().is_some_and(|filter| filter.is_match(name))
        {
            changes.insert(name, None);
            diff.removed.push(path);
            continue;
        }
        let next_name = extension.rename.get(name).map_or(name, String::as_str);
        if next_name != name {
            validate_name(next_name, &path)?;
            ensure!(next_name != "GLOBAL", "{path} 的节点名称为保留策略");
            changes.insert(name, Some(next_name));
            diff.changed.push(format!("{path}.name"));
        }
        ensure!(targets.insert(next_name), "{path} 的节点名称与现有策略重复");
        retained.push((index, next_name));
    }
    for (index, name) in extension.rename.keys().enumerate() {
        ensure!(
            node_positions.contains_key(name.as_str()) && changes.get(name.as_str()) != Some(&None),
            "rename[{}] 找不到筛选后的原节点",
            index + 1
        );
    }

    let mut candidate = source.clone();
    if !changes.is_empty() {
        let updated = retained
            .iter()
            .map(|&(index, name)| {
                let mut node = proxies[index].clone();
                if changes.contains_key(node["name"].as_str().expect("validated node name")) {
                    node["name"] = Value::from(name);
                }
                if has_dialer(&node) {
                    let path = format!("proxies[{}]", index + 1);
                    let node = node.as_mapping_mut().expect("validated proxy object");
                    rewrite_field(node, "dialer-proxy", &path, &changes, &mut diff)?;
                }
                Ok(node)
            })
            .collect::<Result<Vec<_>>>()?;
        candidate.insert("proxies".into(), Value::Sequence(updated));
        rewrite_outbound_references(&mut candidate, &changes, &mut diff)?;
    }
    if !changes.is_empty() || !edits.is_empty() {
        let mut updated = groups.to_vec();
        for (index, group) in updated.iter_mut().enumerate() {
            if !edits.contains_key(&index) && !changes.is_empty() {
                let path = format!("proxy-groups[{}]", index + 1);
                rewrite_members(
                    group, &path, &changes, &targets, providers, &retained, &mut diff,
                )?;
            }
        }
        for (index, (edit, path)) in edits {
            let existing = updated.get(index);
            let next = build_group(
                edit,
                existing,
                &path,
                &changes,
                &targets,
                providers,
                retained.len(),
            )?;
            if existing == Some(&next) {
                continue;
            }
            let position = format!("proxy-groups[{}]", index + 1);
            let entry = if preview {
                group_preview(position, edit)?
            } else {
                position
            };
            if let Some(group) = updated.get_mut(index) {
                *group = next;
                diff.changed.push(entry);
            } else {
                updated.push(next);
                diff.added.push(entry);
            }
        }
        if !updated.is_empty() {
            candidate.insert("proxy-groups".into(), Value::Sequence(updated));
        }
        check_group_cycles(&candidate)?;
    }
    Ok((candidate, diff))
}

fn compile_filter(pattern: Option<&str>, field: &str) -> Result<Option<Regex>> {
    pattern
        .map(|pattern| Regex::new(pattern).map_err(|_| anyhow!("{field} 筛选正则表达式无效")))
        .transpose()
}

fn sequence<'a>(value: Option<&'a Value>, path: &str) -> Result<&'a [Value]> {
    match value {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Sequence(entries)) => Ok(entries),
        _ => bail!("{path} 必须是列表"),
    }
}

fn check_object(value: &Value, path: &str) -> Result<()> {
    let object = value
        .as_mapping()
        .with_context(|| format!("{path} 必须是配置对象"))?;
    ensure!(!object.contains_key("<<"), "{path} 无法解析 YAML 合并键");
    Ok(())
}

fn optional_object<'a>(value: Option<&'a Value>, path: &str) -> Result<Option<&'a Mapping>> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    check_object(value, path)?;
    Ok(value.as_mapping())
}

fn named_positions<'a>(entries: &'a [Value], field: &str) -> Result<BTreeMap<&'a str, usize>> {
    let mut positions = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let path = format!("{field}[{}]", index + 1);
        check_object(entry, &path)?;
        let name = entry["name"]
            .as_str()
            .filter(|name| !name.trim().is_empty())
            .with_context(|| format!("{path}.name 必须是非空字符串"))?;
        ensure!(
            !BUILTIN_TARGETS.contains(&name) && positions.insert(name, index).is_none(),
            "{path}.name 重复或为保留策略"
        );
    }
    Ok(positions)
}

fn validate_name(name: &str, path: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.trim() == name
            && !name
                .chars()
                .any(|character| character == ',' || character.is_control())
            && !BUILTIN_TARGETS
                .iter()
                .any(|target| target.eq_ignore_ascii_case(name)),
        "{path} 的策略名称无效或为保留策略"
    );
    Ok(())
}

fn includes_static(group: &Value) -> bool {
    group["include-all-proxies"].as_bool() == Some(true)
}

fn includes_providers(group: &Value) -> bool {
    group["include-all"].as_bool() == Some(true)
        || group["include-all-providers"].as_bool() == Some(true)
}

fn has_dialer(node: &Value) -> bool {
    !matches!(node["type"].as_str(), Some("dns" | "rematch"))
}

fn rewrite_members(
    group: &mut Value,
    path: &str,
    changes: &NodeChanges<'_>,
    targets: &BTreeSet<&str>,
    providers: Option<&Mapping>,
    retained: &[(usize, &str)],
    diff: &mut ExtensionDiff,
) -> Result<()> {
    let member_path = format!("{path}.proxies");
    let members = sequence(group.get("proxies"), &member_path)?;
    let mut updated = Vec::with_capacity(members.len());
    for member in members {
        let name = member
            .as_str()
            .with_context(|| format!("{member_path} 的成员必须是策略名称"))?;
        match changes.get(name) {
            Some(Some(next)) => updated.push(Value::from(*next)),
            Some(None) => {}
            None => updated.push(member.clone()),
        }
    }
    if updated != members {
        ensure!(
            group["type"].as_str() != Some("app-route"),
            "{member_path} 需要同步应用分流的稳定来源引用"
        );
    }
    let implicit = includes_static(group);
    if updated.len() < members.len() || (implicit && !diff.removed.is_empty()) {
        let explicit: usize = updated
            .iter()
            .filter_map(Value::as_str)
            .map(|name| {
                if targets.contains(name) {
                    1
                } else if super::is_wildcard_pattern(name) {
                    usize::from(
                        retained
                            .iter()
                            .any(|(_, leaf)| super::wildcard_matches(name, leaf)),
                    )
                } else {
                    0
                }
            })
            .sum();
        let available = explicit + usize::from(implicit) * retained.len();
        let relay = group["type"].as_str() == Some("relay");
        let provider_slots = providers.is_some_and(|providers| {
            if includes_providers(group) {
                return !providers.is_empty();
            }
            group["use"].as_sequence().is_some_and(|names| {
                names
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|name| providers.contains_key(name))
            })
        });
        ensure!(
            if relay {
                available >= 2
            } else {
                available != 0 || provider_slots
            },
            "{member_path} 筛选后没有足够的可用成员"
        );
    }
    if updated != members {
        group["proxies"] = Value::Sequence(updated);
        diff.changed.push(member_path);
    }
    Ok(())
}

fn build_group(
    edit: &GroupEdit,
    existing: Option<&Value>,
    path: &str,
    changes: &NodeChanges<'_>,
    targets: &BTreeSet<&str>,
    providers: Option<&Mapping>,
    static_count: usize,
) -> Result<Value> {
    let same_kind = existing.filter(|group| group["type"].as_str() == Some(edit.kind.as_str()));
    let implicit_members = same_kind.is_some_and(|group| {
        (includes_static(group) && static_count != 0)
            || (includes_providers(group)
                && providers.is_some_and(|providers| !providers.is_empty()))
    });
    ensure!(
        !edit.proxies.is_empty() || !edit.providers.is_empty() || implicit_members,
        "{path} 至少需要一个成员或提供者"
    );
    let mut seen = BTreeSet::new();
    let mut members = Vec::new();
    for (index, name) in edit.proxies.iter().enumerate() {
        // Candidate names take precedence when a rename swaps two names.
        let name = if targets.contains(name.as_str()) {
            name
        } else {
            changes
                .get(name.as_str())
                .copied()
                .flatten()
                .unwrap_or(name)
        };
        let valid_target = targets.contains(name) || super::is_wildcard_pattern(name);
        ensure!(
            valid_target && seen.insert(name),
            "{path}.proxies[{}] 引用的策略不存在或重复",
            index + 1
        );
        members.push(Value::from(name));
    }
    let mut seen = BTreeSet::new();
    for (index, name) in edit.providers.iter().enumerate() {
        ensure!(
            providers.is_some_and(|providers| providers.contains_key(name.as_str()))
                && seen.insert(name),
            "{path}.providers[{}] 引用的节点提供者不存在或重复",
            index + 1
        );
    }
    let mut group = same_kind
        .and_then(Value::as_mapping)
        .cloned()
        .unwrap_or_default();
    group.insert("name".into(), Value::from(edit.name.as_str()));
    group.insert("type".into(), Value::from(edit.kind.as_str()));
    if members.is_empty() {
        group.shift_remove("proxies");
    } else {
        group.insert("proxies".into(), Value::Sequence(members));
    }
    if edit.providers.is_empty() {
        group.shift_remove("use");
    } else {
        group.insert("use".into(), yaml_serde::to_value(&edit.providers)?);
    }
    if let Some(health) = &edit.health_check {
        ensure!(
            matches!(health.url.scheme(), "http" | "https") && health.url.has_host(),
            "{path}.health-check 需要 HTTP/HTTPS 地址"
        );
        ensure!(
            (1..=MAX_GROUP_INTERVAL_SECS).contains(&health.interval_seconds),
            "{path}.health-check 的间隔必须为 1 到 {MAX_GROUP_INTERVAL_SECS} 秒"
        );
        group.insert("url".into(), Value::from(health.url.as_str()));
        group.insert("interval".into(), Value::from(health.interval_seconds));
    } else {
        ensure!(
            same_kind.is_some() || edit.kind == GroupKind::Select,
            "{path}.health-check 缺少自动策略组的测速配置"
        );
    }
    Ok(Value::Mapping(group))
}

fn group_preview(path: String, edit: &GroupEdit) -> Result<String> {
    let Some(health) = &edit.health_check else {
        return Ok(path);
    };
    let text = yaml_serde::to_string(&health)?;
    let redacted = source_view::mask_credentials(&text, "", false, || false)?
        .context("无法安全遮盖策略组的测速地址")?;
    Ok(format!("{path}\n{}", redacted.as_str()?.trim_end()))
}

fn check_group_cycles(map: &Mapping) -> Result<()> {
    let groups = sequence(map.get("proxy-groups"), "proxy-groups")?;
    let proxies = sequence(map.get("proxies"), "proxies")?;
    let entries: Vec<_> = groups.iter().chain(proxies).collect();
    let positions: BTreeMap<_, _> = entries
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| entry["name"].as_str().map(|name| (name, index)))
        .collect();
    // A single vertex represents implicit static membership for all such groups.
    let all_static = entries.len();
    let mut dependents = vec![Vec::new(); entries.len() + 1];
    let mut remaining = vec![0usize; entries.len() + 1];
    let mut add_edge = |from: usize, to: usize| {
        dependents[to].push(from);
        remaining[from] += 1;
    };
    for (index, entry) in entries.iter().enumerate() {
        if index < groups.len() {
            if includes_static(entry) {
                add_edge(index, all_static);
            }
            for name in sequence(entry.get("proxies"), "proxy-groups.proxies")?
                .iter()
                .filter_map(Value::as_str)
            {
                if let Some(&target) = positions.get(name) {
                    add_edge(index, target);
                }
            }
        } else {
            add_edge(all_static, index);
            if has_dialer(entry)
                && let Some(name) = entry["dialer-proxy"].as_str()
                && let Some(&target) = positions.get(name.trim())
            {
                add_edge(index, target);
            }
        }
    }
    let mut ready: Vec<_> = (0..remaining.len())
        .filter(|&index| remaining[index] == 0)
        .collect();
    while let Some(index) = ready.pop() {
        for &parent in &dependents[index] {
            remaining[parent] -= 1;
            if remaining[parent] == 0 {
                ready.push(parent);
            }
        }
    }
    for (index, &count) in remaining[..entries.len()].iter().enumerate() {
        let (field, position) = if index < groups.len() {
            ("proxy-groups", index + 1)
        } else {
            ("proxies", index + 1 - groups.len())
        };
        ensure!(count == 0, "{field}[{position}] 存在循环策略依赖");
    }
    Ok(())
}

fn rewrite_outbound_references(
    map: &mut Mapping,
    changes: &NodeChanges<'_>,
    diff: &mut ExtensionDiff,
) -> Result<()> {
    for field in ["proxy-providers", "rule-providers"] {
        let Some(value) = map.get_mut(field).filter(|value| !value.is_null()) else {
            continue;
        };
        check_object(value, field)?;
        let providers = value.as_mapping_mut().expect("validated providers");
        for (index, value) in providers.values_mut().enumerate() {
            let path = format!("{field}[{}]", index + 1);
            check_object(value, &path)?;
            let provider = value.as_mapping_mut().expect("validated provider");
            let kind = provider.get("type").and_then(Value::as_str);
            let has_fetch = kind == Some("http")
                && !provider
                    .get("proxy")
                    .and_then(Value::as_str)
                    .is_some_and(|name| name.trim().eq_ignore_ascii_case("DIRECT"));
            let has_node_defaults =
                field == "proxy-providers" && matches!(kind, Some("http" | "file"));
            if has_fetch {
                rewrite_field(provider, "proxy", &path, changes, diff)?;
            }
            if has_node_defaults {
                let override_path = format!("{path}.override");
                if let Some(defaults) = provider
                    .get_mut("override")
                    .filter(|value| !value.is_null())
                {
                    check_object(defaults, &override_path)?;
                    let defaults = defaults.as_mapping_mut().expect("validated override");
                    if defaults
                        .get("dialer-proxy")
                        .is_some_and(|value| !value.is_null())
                    {
                        rewrite_field(defaults, "dialer-proxy", &override_path, changes, diff)?;
                        continue;
                    }
                }
                rewrite_field(provider, "dialer-proxy", &path, changes, diff)?;
            }
        }
    }
    for field in ["listeners", "subscriptions"] {
        let Some(value) = map.get_mut(field).filter(|value| !value.is_null()) else {
            continue;
        };
        let entries = value
            .as_sequence_mut()
            .with_context(|| format!("{field} 必须是列表"))?;
        for (index, entry) in entries.iter_mut().enumerate() {
            let path = format!("{field}[{}]", index + 1);
            check_object(entry, &path)?;
            rewrite_field(
                entry.as_mapping_mut().expect("validated object"),
                "proxy",
                &path,
                changes,
                diff,
            )?;
        }
    }
    for (field, key) in [("geodata", "proxy"), ("ntp", "dialer-proxy")] {
        if let Some(value) = map.get_mut(field).filter(|value| !value.is_null()) {
            check_object(value, field)?;
            rewrite_field(
                value.as_mapping_mut().expect("validated object"),
                key,
                field,
                changes,
                diff,
            )?;
        }
    }
    if let Some(rules) = map.get_mut("rules") {
        rewrite_rules(rules, "rules", changes, diff)?;
    }
    if let Some(value) = map.get_mut("sub-rules").filter(|value| !value.is_null()) {
        check_object(value, "sub-rules")?;
        for (index, rules) in value
            .as_mapping_mut()
            .expect("validated sub-rules")
            .values_mut()
            .enumerate()
        {
            rewrite_rules(rules, &format!("sub-rules[{}]", index + 1), changes, diff)?;
        }
    }
    check_dns_references(map.get("dns"), "dns", changes)?;
    if let Some(modules) = map
        .get_mut("profile-modules")
        .filter(|value| !value.is_null())
    {
        let modules = modules
            .as_sequence_mut()
            .context("profile-modules 必须是列表")?;
        for (index, module) in modules.iter_mut().enumerate() {
            if module.get("enabled").and_then(Value::as_bool) == Some(false) {
                continue;
            }
            let path = format!("profile-modules[{}]", index + 1);
            check_object(module, &path)?;
            if let Some(rules) = module.get_mut("rules") {
                rewrite_rules(rules, &format!("{path}.rules"), changes, diff)?;
            }
            check_dns_references(module.get("dns"), &format!("{path}.dns"), changes)?;
        }
    }
    Ok(())
}

fn check_dns_references(
    value: Option<&Value>,
    path: &str,
    changes: &NodeChanges<'_>,
) -> Result<()> {
    if let Some(dns) = optional_object(value, path)? {
        for field in super::DNS_UPSTREAM_FIELDS {
            ensure!(
                !dns.get(*field)
                    .is_some_and(|value| dns_uses_changed_target(value, changes)),
                "{path}.{field} 引用的代理需要手动同步"
            );
        }
    }
    Ok(())
}

fn dns_uses_changed_target(value: &Value, changes: &NodeChanges<'_>) -> bool {
    match value {
        Value::Sequence(entries) => entries
            .iter()
            .any(|entry| dns_uses_changed_target(entry, changes)),
        Value::Mapping(entries) => entries
            .values()
            .any(|entry| dns_uses_changed_target(entry, changes)),
        Value::String(upstream) => {
            let upstream = upstream.trim();
            if let Some((_, fragment)) = upstream.split_once('#')
                && let Some(name) = fragment.split('&').next()
                && changes.contains_key(name.trim())
            {
                return true;
            }
            let Some((address, parameters)) = upstream.rsplit_once('?') else {
                return false;
            };
            let address = address.split('#').next().unwrap_or(address);
            let parameters = parameters.split('#').next().unwrap_or(parameters);
            let Ok(mut url) = Url::parse(address) else {
                return false;
            };
            if !matches!(url.scheme(), "https" | "tls" | "quic") {
                return false;
            }
            // The core percent-decodes proxy names and accepts parameters
            // before or after the SNI fragment. A literal '+' stays literal.
            url.set_query(Some(&parameters.replace('+', "%2B")));
            url.query_pairs()
                .any(|(key, name)| key == "proxy" && changes.contains_key(name.trim()))
        }
        _ => false,
    }
}

fn rewrite_field(
    map: &mut Mapping,
    key: &str,
    parent: &str,
    changes: &NodeChanges<'_>,
    diff: &mut ExtensionDiff,
) -> Result<()> {
    let Some(value) = map.get_mut(key).filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let path = format!("{parent}.{key}");
    let text = value
        .as_str()
        .with_context(|| format!("{path} 必须是策略名称"))?;
    let target = text.trim();
    if let Some(rename) = changes.get(target) {
        let next = rename.with_context(|| format!("{path} 引用的节点已被筛除"))?;
        *value = Value::from(replace_token(text, target, next));
        diff.changed.push(path);
    }
    Ok(())
}

fn rewrite_rules(
    value: &mut Value,
    field: &str,
    changes: &NodeChanges<'_>,
    diff: &mut ExtensionDiff,
) -> Result<()> {
    if value.is_null() {
        return Ok(());
    }
    let rules = value
        .as_sequence_mut()
        .with_context(|| format!("{field} 必须是规则列表"))?;
    for (index, rule) in rules.iter_mut().enumerate() {
        let path = || format!("{field}[{}]", index + 1);
        let text = rule
            .as_str()
            .with_context(|| format!("{} 必须是规则文本", path()))?;
        let target = match rule_target(text) {
            Ok(Some(target)) => target,
            Ok(None) => continue,
            Err(()) => {
                ensure!(
                    !text.split(',').skip(1).any(|token| {
                        let token = token.trim();
                        changes.contains_key(token)
                            || changes.contains_key(token.trim_matches(['(', ')']).trim())
                    }),
                    "{} 的策略引用无法安全解析",
                    path()
                );
                continue;
            }
        };
        if let Some(rename) = changes.get(target) {
            let next = rename.with_context(|| format!("{} 引用的节点已被筛除", path()))?;
            *rule = Value::from(replace_token(text, target, next));
            diff.changed.push(path());
        }
    }
    Ok(())
}

pub(super) fn replace_token(text: &str, token: &str, replacement: &str) -> String {
    // All callers pass a slice of this same string.
    let start = token.as_ptr().addr() - text.as_ptr().addr();
    let mut result = text.to_owned();
    result.replace_range(start..start + token.len(), replacement);
    result
}

pub(super) fn rule_target(rule: &str) -> Result<Option<&str>, ()> {
    let rule = rule.trim();
    if rule.is_empty() || rule.starts_with('#') {
        return Ok(None);
    }
    let (kind, rest) = rule.split_once(',').ok_or(())?;
    let kind = kind.trim();
    let rest = rest.trim();
    let target = match kind {
        "MATCH" | "Match" => rest.split(',').next().ok_or(())?,
        _ if is_regex_rule(kind) => {
            let (pattern, target) = rest.rsplit_once(',').ok_or(())?;
            if pattern.trim().is_empty() {
                return Err(());
            }
            target
        }
        _ if kind.eq_ignore_ascii_case("SUB-RULE") || kind == "SubRules" => {
            if !rest.starts_with('(') {
                return if !rest.is_empty() && !rest.contains(',') {
                    Ok(None)
                } else {
                    Err(())
                };
            }
            let Some(tail) = condition_tail(rest)? else {
                return Ok(None);
            };
            let (name, fallback) = tail.split_once(',').unwrap_or((tail, ""));
            if name.trim().is_empty() || fallback.contains(',') {
                return Err(());
            }
            if fallback.is_empty() {
                return Ok(None);
            }
            fallback
        }
        _ if ["AND", "OR", "NOT"]
            .iter()
            .any(|logic| kind.eq_ignore_ascii_case(logic)) =>
        {
            condition_tail(rest)?
                .ok_or(())?
                .rsplit(',')
                .next()
                .ok_or(())?
        }
        _ if rule_manager::FORM_TYPES.contains(&kind) || is_other_policy_rule(kind) => {
            if let Ok(parts) = rule_manager::parts(rule) {
                return Ok(Some(parts.policy));
            }
            // The core reads its third field as the target, including when
            // multiple flags follow it or the API's kind spelling is used.
            let mut fields = rest.splitn(3, ',');
            if fields
                .next()
                .is_none_or(|payload| payload.trim().is_empty())
            {
                return Err(());
            }
            fields.next().ok_or(())?
        }
        _ => return Err(()),
    };
    let target = target.trim();
    if target.is_empty() {
        Err(())
    } else {
        Ok(Some(target))
    }
}

fn condition_tail(rest: &str) -> Result<Option<&str>, ()> {
    if !rest.starts_with('(') {
        return Err(());
    }
    let mut quoted_groups = Vec::new();
    let mut character_class = false;
    let mut input = rest.char_indices();
    while let Some((index, character)) = input.next() {
        let in_regex = quoted_groups.last().copied().unwrap_or(false);
        match character {
            '\\' if in_regex => {
                input.next();
            }
            ']' if character_class => character_class = false,
            _ if character_class => {}
            '[' if in_regex => character_class = true,
            '(' => {
                let next = rest[index + 1..].trim_start();
                let end = next
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                    .unwrap_or(next.len());
                quoted_groups
                    .push(is_regex_rule(&next[..end]) && next[end..].trim_start().starts_with(','));
            }
            ')' => {
                quoted_groups.pop();
                if quoted_groups.is_empty() {
                    let tail = rest[index + 1..].trim_start();
                    return if tail.is_empty() && !rest[..index].contains(',') {
                        Ok(None)
                    } else {
                        tail.strip_prefix(',').map(Some).ok_or(())
                    };
                }
            }
            _ => {}
        }
    }
    Err(())
}

fn is_regex_rule(kind: &str) -> bool {
    matches!(
        kind,
        "DOMAIN-REGEX"
            | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX"
            | "DomainRegex"
            | "ProcessNameRegex"
            | "ProcessPathRegex"
    )
}

fn is_other_policy_rule(kind: &str) -> bool {
    kind.eq_ignore_ascii_case("REMATCH-NAME")
        || matches!(
            kind,
            "DOMAIN-WILDCARD"
                | "IP-SUFFIX"
                | "SRC-IP-SUFFIX"
                | "SRC-GEOIP"
                | "SRC-IP-ASN"
                | "PROCESS-NAME"
                | "PROCESS-PATH"
                | "PROCESS-NAME-WILDCARD"
                | "PROCESS-PATH-WILDCARD"
                | "IN-NAME"
                | "IN-USER"
                | "UID"
                | "Domain"
                | "DomainSuffix"
                | "DomainKeyword"
                | "DomainWildcard"
                | "GeoSite"
                | "GeoIP"
                | "SrcGeoIP"
                | "IPASN"
                | "SrcIPASN"
                | "IPCIDR"
                | "SrcIPCIDR"
                | "IPSuffix"
                | "SrcIPSuffix"
                | "SrcPort"
                | "DstPort"
                | "InPort"
                | "InUser"
                | "InName"
                | "InType"
                | "ProcessName"
                | "ProcessPath"
                | "ProcessNameWildcard"
                | "ProcessPathWildcard"
                | "RuleSet"
                | "Network"
                | "Uid"
                | "RematchName"
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        Settings, overrides::GlobalOverride, parse_profile, read_profile,
        runtime_config_with_override,
    };
    use yaml_serde::Value;

    const SOURCE: &str = r"# Keep this source comment.
proxies:
  - {name: 节点, type: socks5, server: example.test, port: 1080, password: fixture-node-secret}
  - {name: spare, type: socks5, server: example.test, port: 1081, dialer-proxy: ' 节点 '}
  - {name: drop, type: direct}
proxy-providers:
  upstream: {type: http, url: 'https://example.test/fixture-provider-secret'}
proxy-groups:
  - {name: choice, type: select, proxies: [节点, drop]}
  - {name: remote, type: select, use: [upstream]}
rules:
  - DOMAIN,example.test,节点
  - MATCH,DIRECT
";

    #[test]
    fn rename_updates_group_and_rule_references_atomically() {
        let mut map = parse_profile(SOURCE).unwrap();
        let original = map.clone();
        let mut extension = StandardExtension {
            include: Some("节点|spare|drop".into()),
            exclude: Some("^drop$".into()),
            rename: [("节点".into(), "节点新名".into())].into(),
            ..StandardExtension::default()
        };
        apply_standard(&mut map, &extension).unwrap();
        let candidate = Value::Mapping(map.clone());
        assert_eq!(candidate["proxy-groups"][0]["proxies"], names(["节点新名"]));
        assert_eq!(
            candidate["rules"],
            names(["DOMAIN,example.test,节点新名", "MATCH,DIRECT"])
        );
        assert_eq!(candidate["proxies"][0]["name"], Value::from("节点新名"));
        assert_eq!(
            candidate["proxies"][1]["dialer-proxy"]
                .as_str()
                .unwrap()
                .trim(),
            "节点新名"
        );
        assert_eq!(candidate["proxies"].as_sequence().unwrap().len(), 2);
        assert_eq!(candidate["proxy-providers"], original["proxy-providers"]);
        assert_eq!(candidate["proxy-groups"][1]["use"], names(["upstream"]));

        extension.rename = [("节点新名".into(), "spare".into())].into();
        let mut failed = map.clone();
        assert!(apply_standard(&mut failed, &extension).is_err());
        assert_eq!(failed, map);
    }

    #[test]
    fn standard_empty_preserves_existing_runtime_config() {
        let source = SOURCE.replace('\n', "\r\n");
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("source.yaml");
        std::fs::write(&path, &source).unwrap();
        let raw = read_profile(&path).unwrap();
        let settings = Settings::default();
        let rules = crate::rule_manager::ProfileRules::default();
        let overrides =
            GlobalOverride::parse("prepend-rules: ['DOMAIN,override.test,choice']").unwrap();
        let runtime = |yaml: &str| {
            runtime_config_with_override(yaml, &settings, Some(&rules), false, Some(&overrides))
                .unwrap()
        };
        let original = parse_profile(&raw).unwrap();
        let mut candidate = original.clone();
        let extension = StandardExtension::default();
        apply_standard(&mut candidate, &extension).unwrap();
        assert_eq!(candidate, original);
        assert_eq!(
            runtime(&yaml_serde::to_string(&candidate).unwrap()),
            runtime(&raw)
        );
        assert_eq!(
            preview_extension(&raw, &extension).unwrap(),
            ExtensionDiff::default()
        );
        assert_eq!(read_profile(&path).unwrap(), source);
        assert_eq!(
            serde_json::from_str::<StandardExtension>("{}").unwrap(),
            extension
        );
        assert_eq!(ExtensionMode::default(), ExtensionMode::Standard);
    }

    #[test]
    fn group_edit_can_replace_members_and_create_a_provider_only_automatic_group() {
        let mut map = parse_profile(SOURCE).unwrap();
        let extension = StandardExtension {
            exclude: Some("^drop$".into()),
            groups: vec![group("choice", &["spare"]), auto_group("latency")],
            ..StandardExtension::default()
        };
        apply_standard(&mut map, &extension).unwrap();
        let candidate = Value::Mapping(map);
        assert_eq!(candidate["proxy-groups"][0]["proxies"], names(["spare"]));
        assert_eq!(candidate["proxy-groups"][2]["name"], Value::from("latency"));
        assert_eq!(
            candidate["proxy-groups"][2]["type"],
            Value::from("url-test")
        );
        assert_eq!(candidate["proxy-groups"][2]["use"], names(["upstream"]));
        assert_eq!(candidate["proxy-groups"][2]["interval"], Value::from(60));
    }

    #[test]
    fn same_kind_member_edit_preserves_provider_filters_and_probe_settings() {
        let mut map = parse_profile(SOURCE).unwrap();
        let original: Value = yaml_serde::from_str(
            "name: remote\n\
             type: url-test\n\
             proxies: [节点]\n\
             use: [upstream]\n\
             url: https://probe.example.test/check\n\
             interval: 120\n\
             filter: '^approved-'\n\
             exclude-filter: '^approved-internal'\n\
             include-all-providers: true\n\
             disable-udp: true\n\
             hidden: true\n\
             expected-status: 204\n\
             timeout: 750\n",
        )
        .unwrap();
        map.get_mut("proxy-groups").unwrap()[1] = original.clone();
        let edit = GroupEdit {
            proxies: vec!["drop".into()],
            ..auto_group("remote")
        };
        let extension = StandardExtension {
            groups: vec![edit],
            ..StandardExtension::default()
        };
        apply_standard(&mut map, &extension).unwrap();
        let mut expected = original;
        expected["proxies"] = names(["drop"]);
        expected["url"] = Value::from("https://example.test/check");
        expected["interval"] = Value::from(60);
        assert_eq!(map["proxy-groups"][1], expected);

        let extension = StandardExtension {
            groups: vec![GroupEdit {
                proxies: vec!["节点".into()],
                health_check: None,
                ..auto_group("remote")
            }],
            ..StandardExtension::default()
        };
        apply_standard(&mut map, &extension).unwrap();
        expected["proxies"] = names(["节点"]);
        assert_eq!(map["proxy-groups"][1], expected);
    }

    #[test]
    fn same_kind_edit_accepts_implicit_provider_members_after_clearing_static_members() {
        let mut map = parse_profile(
            r"proxies:
  - {name: through-remote, type: socks5, server: origin.example.test, port: 1080, dialer-proxy: remote}
proxy-providers:
  upstream: {type: file, path: ./nodes.yaml}
proxy-groups:
  - {name: remote, type: select, proxies: [DIRECT], include-all: true, filter: '^approved-'}
rules: ['MATCH,remote']
",
        )
        .unwrap();
        let extension = StandardExtension {
            groups: vec![group("remote", &[])],
            ..StandardExtension::default()
        };
        apply_standard(&mut map, &extension).unwrap();
        let group = &map["proxy-groups"][0];
        assert!(group.get("proxies").is_none());
        assert_eq!(group["include-all"], Value::from(true));
        assert_eq!(group["filter"], Value::from("^approved-"));
    }

    #[test]
    fn automatic_group_validates_the_meow_probe_interval_ceiling() {
        let mut automatic = auto_group("latency");
        automatic.health_check.as_mut().unwrap().interval_seconds = 315_360_000;
        let mut extension = StandardExtension {
            groups: vec![automatic],
            ..StandardExtension::default()
        };
        let original = parse_profile(SOURCE).unwrap();
        let mut map = original.clone();
        apply_standard(&mut map, &extension).unwrap();
        assert_eq!(map["proxy-groups"][2]["interval"], Value::from(315_360_000));

        extension.groups[0]
            .health_check
            .as_mut()
            .unwrap()
            .interval_seconds += 1;
        let mut map = original.clone();
        let error = apply_standard(&mut map, &extension).unwrap_err();
        assert!(
            error.to_string().contains("groups[1].health-check"),
            "{error}"
        );
        assert_eq!(map, original);
    }

    #[test]
    fn invalid_group_edits_and_filters_leave_the_whole_map_intact() {
        let original = parse_profile(SOURCE).unwrap();
        let mut bad_interval = auto_group("latency");
        bad_interval.health_check.as_mut().unwrap().interval_seconds = 0;
        let mut bad_url = auto_group("latency");
        bad_url.health_check.as_mut().unwrap().url = "file:///test".parse().unwrap();
        let no_health_check = GroupEdit {
            health_check: None,
            ..auto_group("latency")
        };
        let no_provider = GroupEdit {
            providers: vec!["missing".into()],
            ..auto_group("latency")
        };
        for groups in [
            vec![group("choice", &["missing"])],
            vec![group("empty", &[])],
            vec![group("choice", &["spare", "spare"])],
            vec![group("same", &["spare"]), group("same", &["DIRECT"])],
            vec![group("loop", &["loop"])],
            vec![group("outer", &["inner"]), group("inner", &["outer"])],
            vec![bad_interval],
            vec![bad_url],
            vec![no_health_check],
            vec![no_provider],
        ] {
            let extension = StandardExtension {
                groups,
                ..StandardExtension::default()
            };
            let mut map = original.clone();
            assert!(
                apply_standard(&mut map, &extension).is_err(),
                "{extension:?}"
            );
            assert_eq!(map, original);
        }
        for pattern in ["[", "^节点$", "^(节点|drop)$"] {
            let extension = StandardExtension {
                exclude: Some(pattern.into()),
                ..StandardExtension::default()
            };
            let mut map = original.clone();
            assert!(apply_standard(&mut map, &extension).is_err(), "{pattern}");
            assert_eq!(map, original);
        }
        for name in ["missing", "choice", "DIRECT", "bad,target", " padded "] {
            let rename = if name == "missing" {
                [(name.into(), "new".into())].into()
            } else {
                [("节点".into(), name.into())].into()
            };
            let extension = StandardExtension {
                rename,
                ..StandardExtension::default()
            };
            let mut map = original.clone();
            assert!(apply_standard(&mut map, &extension).is_err(), "{name}");
            assert_eq!(map, original);
        }
    }

    #[test]
    fn rewrites_policy_targets_without_touching_other_names_in_the_same_rule() {
        let source = format!(
            "{SOURCE}sub-rules:\n  节点:\n    - 'IP-CIDR,192.0.2.0/24, 节点 ,src,no-resolve'\n"
        );
        let mut map = parse_profile(&source).unwrap();
        map.insert(
            "rules".into(),
            names([
                "DOMAIN,节点, 节点 ",
                "AND,((DOMAIN,节点),(NETWORK,tcp)),节点",
                "DOMAIN-REGEX,^节点{1,3}$,节点",
                "SUB-RULE,节点",
                "SUB-RULE,(DOMAIN,节点),节点,节点",
                "DOMAIN,legacy.test,provider-node",
                "MATCH,DIRECT",
            ]),
        );
        let extension = StandardExtension {
            rename: [("节点".into(), "节点新名".into())].into(),
            ..StandardExtension::default()
        };
        apply_standard(&mut map, &extension).unwrap();
        assert_eq!(
            map["rules"],
            names([
                "DOMAIN,节点, 节点新名 ",
                "AND,((DOMAIN,节点),(NETWORK,tcp)),节点新名",
                "DOMAIN-REGEX,^节点{1,3}$,节点新名",
                "SUB-RULE,节点",
                "SUB-RULE,(DOMAIN,节点),节点,节点新名",
                "DOMAIN,legacy.test,provider-node",
                "MATCH,DIRECT",
            ])
        );
        assert_eq!(
            map["sub-rules"]["节点"],
            names(["IP-CIDR,192.0.2.0/24, 节点新名 ,src,no-resolve"])
        );
    }

    #[test]
    fn updates_effective_provider_dialers_and_preserves_ignored_keys() {
        let raw = r"proxies:
  - {name: old, type: direct}
  - {name: resolver, type: dns, dialer-proxy: old}
proxy-providers:
  downloaded: {type: http, proxy: old, dialer-proxy: old, override: {dialer-proxy: ' old ', prefix: old}}
  shared: {type: file, proxy: old, dialer-proxy: old}
rule-providers:
  external: {type: http, proxy: old}
  inline: {type: inline, proxy: old}
listeners:
  - {name: old, type: mixed, proxy: old, rule: old}
rules: ['MATCH,DIRECT']
";
        let extension = StandardExtension {
            rename: [("old".into(), "new".into())].into(),
            ..StandardExtension::default()
        };
        let mut map = parse_profile(raw).unwrap();
        apply_standard(&mut map, &extension).unwrap();
        let value = Value::Mapping(map);
        let providers = &value["proxy-providers"];
        assert_eq!(providers["downloaded"]["proxy"], Value::from("new"));
        assert_eq!(providers["downloaded"]["dialer-proxy"], Value::from("old"));
        assert_eq!(
            providers["downloaded"]["override"]["dialer-proxy"]
                .as_str()
                .unwrap()
                .trim(),
            "new"
        );
        assert_eq!(
            providers["downloaded"]["override"]["prefix"],
            Value::from("old")
        );
        assert_eq!(providers["shared"]["proxy"], Value::from("old"));
        assert_eq!(providers["shared"]["dialer-proxy"], Value::from("new"));
        assert_eq!(value["proxies"][1]["dialer-proxy"], Value::from("old"));
        assert_eq!(
            value["rule-providers"]["external"]["proxy"],
            Value::from("new")
        );
        assert_eq!(
            value["rule-providers"]["inline"]["proxy"],
            Value::from("old")
        );
        assert_eq!(value["listeners"][0]["proxy"], Value::from("new"));
        assert_eq!(value["listeners"][0]["rule"], Value::from("old"));
    }

    #[test]
    fn removed_dialer_or_ambiguous_rule_reports_its_location() {
        let extension = StandardExtension {
            exclude: Some("^节点$".into()),
            ..StandardExtension::default()
        };
        let original = parse_profile(SOURCE).unwrap();
        let mut map = original.clone();
        let error = apply_standard(&mut map, &extension).unwrap_err();
        assert!(error.to_string().contains("dialer-proxy"), "{error}");
        assert_eq!(map, original);

        map.get_mut("rules").unwrap()[0] = Value::from("AND,((DOMAIN,example.test),节点");
        let original = map.clone();
        let extension = StandardExtension {
            rename: [("节点".into(), "节点新名".into())].into(),
            ..StandardExtension::default()
        };
        let error = apply_standard(&mut map, &extension).unwrap_err();
        assert!(error.to_string().contains("rules[1]"), "{error}");
        assert_eq!(map, original);
    }

    #[test]
    fn logical_rule_retains_regex_character_classes_and_escapes() {
        let rule = r"AND,((DOMAIN-REGEX,^ab[(]c\($),(NETWORK,tcp)),节点";
        let mut map = parse_profile(SOURCE).unwrap();
        map.insert("rules".into(), names([rule, "MATCH,DIRECT"]));
        apply_standard(&mut map, &rename_node()).unwrap();
        assert_eq!(
            map["rules"],
            names([
                r"AND,((DOMAIN-REGEX,^ab[(]c\($),(NETWORK,tcp)),节点新名",
                "MATCH,DIRECT"
            ])
        );
    }

    #[test]
    fn effective_download_policy_keeps_the_direct_alias() {
        let mut map = parse_profile(
            "proxies: [{name: direct, type: direct}]\n\
             proxy-providers: {http: {type: http, proxy: ' direct '}}\n\
             rule-providers: {http: {type: http, proxy: ' direct '}}\n\
             rules: ['DOMAIN,example.test,direct']\n",
        )
        .unwrap();
        let before = map.clone();
        let extension = StandardExtension {
            rename: [("direct".into(), "local".into())].into(),
            ..StandardExtension::default()
        };
        apply_standard(&mut map, &extension).unwrap();
        assert_eq!(map["rules"], names(["DOMAIN,example.test,local"]));
        assert_eq!(map["proxy-providers"], before["proxy-providers"]);
        assert_eq!(map["rule-providers"], before["rule-providers"]);
    }

    #[test]
    fn unsupported_dns_proxy_reference_rejects_changes_to_its_outbound() {
        for upstream in [
            "192.0.2.1#节点",
            "tls://192.0.2.1?proxy=%E8%8A%82%E7%82%B9",
            "tls://192.0.2.1#resolver.test?proxy=%E8%8A%82%E7%82%B9",
        ] {
            let source =
                format!("{SOURCE}dns:\n  nameserver-policy:\n    example.test: ['{upstream}']\n");
            let original = parse_profile(&source).unwrap();
            let mut map = original.clone();
            let error = apply_standard(&mut map, &rename_node()).unwrap_err();
            assert!(
                error.to_string().contains("dns.nameserver-policy"),
                "{error}"
            );
            assert_eq!(map, original);
        }
    }

    #[test]
    fn profile_modules_keep_rule_outbounds_through_a_node_name_swap() {
        let source = format!(
            "{SOURCE}{}",
            r"strict: true
profile-modules:
  - &route
    name: route
    rules: ['DOMAIN,spare,节点', 'DOMAIN,other.test,spare']
  - <<: *route
    name: disabled
    enabled: false
    rules: ['MATCH,节点']
    dns: {nameserver: ['192.0.2.1#节点']}
"
        );
        let mut map = parse_profile(&source).unwrap();
        let original = map.clone();
        let extension = StandardExtension {
            rename: [
                ("节点".into(), "spare".into()),
                ("spare".into(), "节点".into()),
            ]
            .into(),
            ..StandardExtension::default()
        };
        apply_standard(&mut map, &extension).unwrap();
        assert_eq!(
            map["profile-modules"][0]["rules"],
            names(["DOMAIN,spare,spare", "DOMAIN,other.test,节点"])
        );
        assert_eq!(map["profile-modules"][1], original["profile-modules"][1]);
        let diff = preview_extension(&source, &extension).unwrap();
        assert!(
            diff.changed
                .iter()
                .any(|path| path == "profile-modules[1].rules[2]")
        );
    }

    #[test]
    fn profile_module_rules_cannot_keep_a_removed_node() {
        let source = format!(
            "{SOURCE}profile-modules: [{{name: route, enabled: true, rules: ['MATCH,drop']}}]\n"
        );
        let original = parse_profile(&source).unwrap();
        let mut map = original.clone();
        let extension = StandardExtension {
            exclude: Some("^drop$".into()),
            ..StandardExtension::default()
        };
        let error = apply_standard(&mut map, &extension).unwrap_err();
        assert!(
            error.to_string().contains("profile-modules[1].rules[1]"),
            "{error}"
        );
        assert_eq!(map, original);
    }

    #[test]
    fn profile_module_dns_proxy_reference_rejects_changes_to_its_outbound() {
        let source = format!(
            "{SOURCE}{}",
            r"profile-modules:
  - name: resolver
    dns:
      proxy-server-nameserver-policy: {example.test: ['tls://192.0.2.1?proxy=%E8%8A%82%E7%82%B9']}
"
        );
        let original = parse_profile(&source).unwrap();
        let mut map = original.clone();
        let error = apply_standard(&mut map, &rename_node()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("profile-modules[1].dns.proxy-server-nameserver-policy"),
            "{error}"
        );
        assert_eq!(map, original);
    }

    #[test]
    fn simultaneous_renames_rebase_source_references_once() {
        let mut map = parse_profile(SOURCE).unwrap();
        let extension = StandardExtension {
            rename: [
                ("节点".into(), "spare".into()),
                ("spare".into(), "second".into()),
            ]
            .into(),
            groups: vec![group("new-group", &["节点", "second"])],
            ..StandardExtension::default()
        };
        apply_standard(&mut map, &extension).unwrap();
        assert_eq!(
            map["rules"],
            names(["DOMAIN,example.test,spare", "MATCH,DIRECT"])
        );
        assert_eq!(
            map["proxies"][1]["dialer-proxy"].as_str().unwrap().trim(),
            "spare"
        );
        assert_eq!(
            map["proxy-groups"][2]["proxies"],
            names(["spare", "second"])
        );
    }

    #[test]
    fn filters_reject_dangling_rule_targets_and_empty_implicit_groups() {
        let extension = StandardExtension {
            exclude: Some("^drop$".into()),
            ..StandardExtension::default()
        };
        let mut map = parse_profile(SOURCE).unwrap();
        map.insert("rules".into(), names(["MATCH,drop"]));
        let before = map.clone();
        let error = apply_standard(&mut map, &extension).unwrap_err();
        assert!(error.to_string().contains("rules[1]"), "{error}");
        assert_eq!(map, before);

        let mut map = parse_profile(
            "proxies: [{name: drop, type: direct}]\n\
             proxy-groups: [{name: auto, type: select, include-all-proxies: true}]\n",
        )
        .unwrap();
        let before = map.clone();
        let error = apply_standard(&mut map, &extension).unwrap_err();
        assert!(error.to_string().contains("proxy-groups[1]"), "{error}");
        assert_eq!(map, before);
    }

    #[test]
    fn preview_covers_edits_without_disclosing_source_or_group_credentials() {
        let source = SOURCE.replace("name: drop", "name: fixture-node-secret");
        let source = source.replace("节点, drop", "节点, fixture-node-secret");
        let mut automatic = auto_group("fixture-group-secret");
        automatic.health_check.as_mut().unwrap().url =
            "https://example.test/probe?token=fixture-url-secret"
                .parse()
                .unwrap();
        let extension = StandardExtension {
            exclude: Some("^fixture-node-secret$".into()),
            rename: [("节点".into(), "fixture-rename-secret".into())].into(),
            groups: vec![automatic],
            ..StandardExtension::default()
        };
        let diff = preview_extension(&source, &extension).unwrap();
        assert!(
            diff.added
                .iter()
                .any(|line| line.starts_with("proxy-groups[3]"))
        );
        assert_eq!(diff.removed, ["proxies[3]"]);
        assert!(diff.changed.iter().any(|line| line == "proxies[1].name"));
        assert!(diff.changed.iter().any(|line| line == "rules[1]"));
        let displayed = format!("{diff:?}");
        assert!(displayed.contains("[redacted]"));
        assert!(!displayed.contains("fixture-"));
        assert!(!displayed.contains("example.test"));
    }

    fn rename_node() -> StandardExtension {
        StandardExtension {
            rename: [("节点".into(), "节点新名".into())].into(),
            ..StandardExtension::default()
        }
    }

    fn names<const N: usize>(items: [&str; N]) -> Value {
        Value::Sequence(items.into_iter().map(Value::from).collect())
    }

    fn group(name: &str, members: &[&str]) -> GroupEdit {
        GroupEdit {
            name: name.into(),
            kind: GroupKind::Select,
            proxies: members.iter().map(|name| (*name).into()).collect(),
            providers: Vec::new(),
            health_check: None,
        }
    }

    fn auto_group(name: &str) -> GroupEdit {
        GroupEdit {
            name: name.into(),
            kind: GroupKind::UrlTest,
            proxies: Vec::new(),
            providers: vec!["upstream".into()],
            health_check: Some(HealthCheck {
                url: "https://example.test/check".parse().unwrap(),
                interval_seconds: 60,
            }),
        }
    }

    #[test]
    fn adaptive_auto_group_and_wildcard_members_round_trip() {
        let source = "\
proxies:
  - {name: HK-01, type: direct}
  - {name: SG-01, type: direct}
proxy-groups:
  - {name: Existing, type: auto, proxies: ['HK-*', SG-01]}
rules:
  - MATCH,Existing
";
        let mut map = parse_profile(source).unwrap();
        let extension = StandardExtension {
            exclude: Some("^SG-01$".into()),
            groups: vec![GroupEdit {
                name: "AutoNew".into(),
                kind: GroupKind::Auto,
                proxies: vec!["HK-*".into()],
                providers: Vec::new(),
                health_check: Some(HealthCheck {
                    url: "https://example.test/204".parse().unwrap(),
                    interval_seconds: 180,
                }),
            }],
            ..StandardExtension::default()
        };
        apply_standard(&mut map, &extension).unwrap();
        let groups = map["proxy-groups"].as_sequence().unwrap();
        assert_eq!(groups[0]["proxies"], names(["HK-*"]));
        assert_eq!(groups[1]["name"], "AutoNew");
        assert_eq!(groups[1]["type"], "auto");
        assert_eq!(groups[1]["proxies"], names(["HK-*"]));
    }

    #[test]
    fn standard_groups_respect_subscription_group_conflict_policy() {
        let source = "\
proxies:
  - {name: HK-01, type: direct}
proxy-groups:
  - {name: Proxy, type: select, proxies: [HK-01]}
rules:
  - MATCH,Proxy
";
        let extension = StandardExtension {
            groups: vec![
                GroupEdit {
                    name: "Proxy".into(),
                    kind: GroupKind::Fallback,
                    proxies: vec!["DIRECT".into()],
                    providers: Vec::new(),
                    health_check: Some(HealthCheck {
                        url: "https://example.test/204".parse().unwrap(),
                        interval_seconds: 120,
                    }),
                },
                GroupEdit {
                    name: "LocalOnly".into(),
                    kind: GroupKind::Select,
                    proxies: vec!["HK-01".into()],
                    providers: Vec::new(),
                    health_check: None,
                },
            ],
            ..StandardExtension::default()
        };

        let mut local_wins = parse_profile(source).unwrap();
        apply_standard_with_policy(
            &mut local_wins,
            &extension,
            SubscriptionGroupConflictPolicy::PreferLocal,
        )
        .unwrap();
        let groups = local_wins["proxy-groups"].as_sequence().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["name"], "Proxy");
        assert_eq!(groups[0]["type"], "fallback");
        assert_eq!(groups[1]["name"], "LocalOnly");

        let mut updated_wins = parse_profile(source).unwrap();
        apply_standard_with_policy(
            &mut updated_wins,
            &extension,
            SubscriptionGroupConflictPolicy::PreferUpdated,
        )
        .unwrap();
        let groups = updated_wins["proxy-groups"].as_sequence().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["name"], "Proxy");
        assert_eq!(groups[0]["type"], "select");
        assert_eq!(groups[1]["name"], "LocalOnly");
    }
}
