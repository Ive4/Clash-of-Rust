use super::{
    BUILTIN_TARGETS, GroupEdit, StandardExtension, apply_standard, has_dialer, includes_providers,
    includes_static, named_positions, sequence,
};
use crate::config::PROFILE_LIMIT;
use anyhow::{Context, Result, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt::Write,
};
use uuid::Uuid;
use yaml_serde::{Mapping, Value};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CustomProfile {
    pub providers: Vec<ProviderRef>,
    pub groups: Vec<GroupEdit>,
    #[serde(default)]
    pub dialers: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProviderRef {
    pub id: Uuid,
    pub label: String,
    pub source: ProviderSource,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ProviderSource {
    ProfileSnapshot {
        profile_id: String,
    },
    Https {
        #[serde(
            serialize_with = "super::serialize_url",
            deserialize_with = "super::deserialize_url"
        )]
        url: Url,
    },
}

impl ProviderRef {
    /// A stable node name for explicit group members and dialer references.
    pub fn member_name(&self, name: &str) -> String {
        let mut key = String::with_capacity(name.len() + 39);
        key.push('[');
        for character in name.chars() {
            if character == '%' || character == ',' || character.is_control() {
                for byte in character.encode_utf8(&mut [0; 4]).bytes() {
                    write!(key, "%{byte:02X}").expect("writing to String");
                }
            } else {
                key.push(character);
            }
        }
        write!(key, "] {}", self.id).expect("writing to String");
        key
    }
}

/// Combine already resolved node snapshots. Whole-source group membership uses
/// the source UUID in `GroupEdit.providers`. The first custom group routes unmatched traffic.
pub fn compile_custom(
    profile: &CustomProfile,
    sources: &BTreeMap<Uuid, Mapping>,
) -> Result<String> {
    validate_sources(&profile.providers)?;
    let first_group = profile
        .groups
        .first()
        .context("自建配置至少需要一个策略组")?;
    let mut proxies = Vec::new();
    let mut source_groups = Vec::new();
    let mut members_by_source = BTreeMap::new();
    let explicit_targets: BTreeSet<_> = profile.dialers.values().map(String::as_str).collect();
    for (index, provider) in profile.providers.iter().enumerate() {
        let path = format!("providers[{}]", index + 1);
        let snapshot = sources
            .get(&provider.id)
            .with_context(|| format!("{path} 缺少节点快照"))?;
        let members = collect_source(
            provider,
            snapshot,
            &path,
            &profile.dialers,
            &explicit_targets,
            &mut proxies,
            &mut source_groups,
        )?;
        members_by_source.insert(provider.id, members);
    }

    let source_group_names: BTreeSet<_> = source_groups
        .iter()
        .filter_map(|group| group["name"].as_str())
        .collect();
    let mut groups = profile.groups.clone();
    for (index, group) in groups.iter_mut().enumerate() {
        let path = format!("groups[{}]", index + 1);
        ensure!(
            !source_group_names.contains(group.name.as_str()),
            "{path}.name 与来源策略组冲突"
        );
        extend_members(group, &members_by_source, &path)?;
    }
    set_dialers(&profile.dialers, &mut proxies, &groups, &source_group_names)?;

    let source_group_count = source_groups.len();
    let mut candidate = Mapping::new();
    candidate.insert("proxies".into(), Value::Sequence(proxies));
    candidate.insert("proxy-groups".into(), Value::Sequence(source_groups));
    apply_standard(
        &mut candidate,
        &StandardExtension {
            groups,
            ..Default::default()
        },
    )?;
    candidate
        .get_mut("proxy-groups")
        .and_then(Value::as_sequence_mut)
        .expect("custom groups were validated")
        .rotate_left(source_group_count);
    candidate.insert(
        "rules".into(),
        Value::Sequence(vec![Value::from(format!("MATCH,{}", first_group.name))]),
    );
    let yaml = yaml_serde::to_string(&candidate)?;
    ensure!(yaml.len() <= PROFILE_LIMIT, "自建配置超过 10 MiB 限制");
    Ok(yaml)
}

pub(super) fn validate_sources(providers: &[ProviderRef]) -> Result<()> {
    ensure!(!providers.is_empty(), "自建配置至少需要一个节点来源");
    let mut ids = BTreeSet::new();
    let mut local = BTreeSet::new();
    let mut remote = BTreeSet::new();
    for (index, provider) in providers.iter().enumerate() {
        let path = format!("providers[{}]", index + 1);
        ensure!(ids.insert(provider.id), "{path}.id 重复");
        match &provider.source {
            ProviderSource::ProfileSnapshot { profile_id } => {
                let id = Uuid::parse_str(profile_id)
                    .with_context(|| format!("{path}.source 的订阅 ID 无效"))?;
                ensure!(local.insert(id), "{path}.source 重复");
            }
            ProviderSource::Https { url } => {
                ensure!(
                    url.scheme() == "https" && url.has_host(),
                    "{path}.source 需要 HTTPS 地址"
                );
                let mut identity = url.clone();
                identity.set_fragment(None);
                ensure!(remote.insert(identity), "{path}.source 重复");
            }
        }
    }
    Ok(())
}

fn extend_members(
    group: &mut GroupEdit,
    members_by_source: &BTreeMap<Uuid, Vec<String>>,
    path: &str,
) -> Result<()> {
    let mut members: BTreeSet<_> = group.proxies.iter().cloned().collect();
    let mut providers = BTreeSet::new();
    for (index, id) in group.providers.drain(..).enumerate() {
        let path = format!("{path}.providers[{}]", index + 1);
        let id = Uuid::parse_str(&id).with_context(|| format!("{path} 的来源 ID 无效"))?;
        let added = members_by_source
            .get(&id)
            .with_context(|| format!("{path} 的来源未加入自建配置"))?;
        ensure!(providers.insert(id), "{path} 的来源重复");
        group.proxies.extend(
            added
                .iter()
                .filter(|name| members.insert((*name).clone()))
                .cloned(),
        );
    }
    Ok(())
}

struct SourceNodes<'a> {
    provider: &'a ProviderRef,
    proxies: &'a [Value],
    groups: &'a [Value],
    proxy_names: BTreeMap<&'a str, usize>,
    group_names: BTreeMap<&'a str, usize>,
}

impl SourceNodes<'_> {
    fn resolve(
        &self,
        name: &str,
        path: &str,
        pending: &mut VecDeque<usize>,
        dialer: bool,
    ) -> Result<String> {
        if BUILTIN_TARGETS.contains(&name) {
            return Ok(name.to_owned());
        }
        if let Some(&index) = self.proxy_names.get(name) {
            ensure!(
                !dialer || has_dialer(&self.proxies[index]),
                "{path} 引用的节点无法用作前置代理"
            );
        } else if let Some(&index) = self.group_names.get(name) {
            pending.push_back(index);
        } else {
            anyhow::bail!("{path} 引用的策略不在所属来源的快照中");
        }
        Ok(self.provider.member_name(name))
    }
}

fn collect_source(
    provider: &ProviderRef,
    snapshot: &Mapping,
    path: &str,
    dialers: &BTreeMap<String, String>,
    explicit_targets: &BTreeSet<&str>,
    proxies: &mut Vec<Value>,
    groups: &mut Vec<Value>,
) -> Result<Vec<String>> {
    ensure!(
        !snapshot.contains_key("<<"),
        "{path} 无法解析顶层 YAML 合并键"
    );
    let proxy_path = format!("{path}.proxies");
    let group_path = format!("{path}.proxy-groups");
    let source_proxies = sequence(snapshot.get("proxies"), &proxy_path)?;
    ensure!(
        !source_proxies.is_empty(),
        "{proxy_path} 缺少已解析的静态节点"
    );
    let source_groups = sequence(snapshot.get("proxy-groups"), &group_path)?;
    let source = SourceNodes {
        provider,
        proxies: source_proxies,
        groups: source_groups,
        proxy_names: named_positions(source_proxies, &proxy_path)?,
        group_names: named_positions(source_groups, &group_path)?,
    };
    ensure!(
        !source
            .proxy_names
            .keys()
            .any(|name| source.group_names.contains_key(name)),
        "{path} 的节点与策略组名称重复"
    );
    let mut pending: VecDeque<_> = source
        .group_names
        .iter()
        .filter_map(|(&name, &index)| {
            explicit_targets
                .contains(provider.member_name(name).as_str())
                .then_some(index)
        })
        .collect();
    let mut members = Vec::with_capacity(source_proxies.len());
    for (index, proxy) in source.proxies.iter().enumerate() {
        let node_path = format!("{proxy_path}[{}]", index + 1);
        ensure!(
            proxy["type"].as_str() != Some("rematch"),
            "{node_path}.type 依赖来源的路由规则，无法导入自建配置"
        );
        let name = provider.member_name(proxy["name"].as_str().expect("validated name"));
        let mut proxy = proxy.clone();
        if !dialers.contains_key(&name) && has_dialer(&proxy) && !proxy["dialer-proxy"].is_null() {
            let dialer_path = format!("{node_path}.dialer-proxy");
            let front = proxy["dialer-proxy"]
                .as_str()
                .with_context(|| format!("{dialer_path} 必须是策略名称"))?;
            if !front.is_empty() {
                proxy["dialer-proxy"] =
                    Value::from(source.resolve(front.trim(), &dialer_path, &mut pending, true)?);
            }
        }
        proxy["name"] = Value::from(name.as_str());
        members.push(name);
        proxies.push(proxy);
    }
    let mut imported = BTreeSet::new();
    while let Some(index) = pending.pop_front() {
        if imported.insert(index) {
            let path = format!("{group_path}[{}]", index + 1);
            groups.push(collect_source_group(
                &source,
                index,
                &path,
                &members,
                &mut pending,
            )?);
        }
    }
    Ok(members)
}

fn collect_source_group(
    source: &SourceNodes<'_>,
    index: usize,
    path: &str,
    members: &[String],
    pending: &mut VecDeque<usize>,
) -> Result<Value> {
    let group = &source.groups[index];
    ensure!(
        matches!(
            group["type"].as_str(),
            Some("select" | "url-test" | "auto" | "fallback" | "load-balance" | "relay")
        ),
        "{path}.type 无法用作静态前置策略组"
    );
    ensure!(
        !includes_providers(group)
            && sequence(group.get("use"), &format!("{path}.use"))?.is_empty(),
        "{path} 引用的动态提供者需要先解析为静态节点"
    );
    let member_path = format!("{path}.proxies");
    let mut nodes = if includes_static(group) {
        members.to_vec()
    } else {
        Vec::new()
    };
    for member in sequence(group.get("proxies"), &member_path)? {
        let name = member
            .as_str()
            .with_context(|| format!("{member_path} 的成员必须是策略名称"))?;
        nodes.push(source.resolve(name, &member_path, pending, false)?);
    }
    ensure!(
        nodes.len()
            >= if group["type"].as_str() == Some("relay") {
                2
            } else {
                1
            },
        "{member_path} 没有足够的成员"
    );
    let mut group = group.as_mapping().expect("validated source group").clone();
    let name = group["name"].as_str().expect("validated name");
    group.insert(
        "name".into(),
        Value::from(source.provider.member_name(name)),
    );
    // Expanding only this source's statics keeps this group local after import.
    group.shift_remove("include-all-proxies");
    group.insert("proxies".into(), yaml_serde::to_value(nodes)?);
    Ok(Value::Mapping(group))
}

fn set_dialers(
    dialers: &BTreeMap<String, String>,
    proxies: &mut [Value],
    groups: &[GroupEdit],
    source_group_names: &BTreeSet<&str>,
) -> Result<()> {
    let positions: BTreeMap<_, _> = proxies
        .iter()
        .enumerate()
        .map(|(index, node)| {
            (
                node["name"].as_str().expect("imported name").to_owned(),
                index,
            )
        })
        .collect();
    for (index, (name, front)) in dialers.iter().enumerate() {
        let path = format!("dialers[{}]", index + 1);
        let &node = positions
            .get(name)
            .with_context(|| format!("{path} 的节点未加入自建配置"))?;
        ensure!(has_dialer(&proxies[node]), "{path} 的节点不支持前置代理");
        ensure!(
            if let Some(&target) = positions.get(front) {
                has_dialer(&proxies[target])
            } else {
                BUILTIN_TARGETS.contains(&front.as_str())
                    || source_group_names.contains(front.as_str())
                    || groups.iter().any(|group| group.name == *front)
            },
            "{path} 引用的前置策略不存在或不支持拨号"
        );
        proxies[node]["dialer-proxy"] = Value::from(front.as_str());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{CustomProfile, ProviderRef, ProviderSource, compile_custom};
    use crate::config::profile_extensions::{GroupEdit, GroupKind};
    use reqwest::Url;
    use std::collections::BTreeMap;
    use uuid::Uuid;
    use yaml_serde::{Mapping, Value};

    fn group(name: &str, proxies: Vec<String>, providers: Vec<String>) -> GroupEdit {
        GroupEdit {
            name: name.into(),
            kind: GroupKind::Select,
            proxies,
            providers,
            health_check: None,
        }
    }

    fn fixture() -> (CustomProfile, BTreeMap<Uuid, Mapping>) {
        let local = ProviderRef {
            id: Uuid::from_u128(1),
            label: "Local".into(),
            source: ProviderSource::ProfileSnapshot {
                profile_id: Uuid::from_u128(11).to_string(),
            },
        };
        let remote = ProviderRef {
            id: Uuid::from_u128(2),
            label: "Remote".into(),
            source: ProviderSource::Https {
                url: Url::parse("https://subscription.example.test/nodes").unwrap(),
            },
        };
        let sources = BTreeMap::from([
            (
                local.id,
                yaml_serde::from_str(
                    "proxies: [{name: edge, type: socks5, server: 192.0.2.1, port: 1080}]\
                     \nrules: ['MATCH,DIRECT']\nmixed-port: 19999",
                )
                .unwrap(),
            ),
            (
                remote.id,
                yaml_serde::from_str(
                    "proxies: [{name: edge, type: socks5, server: 192.0.2.2, port: 1080}]",
                )
                .unwrap(),
            ),
        ]);
        let groups = vec![group(
            "Combined",
            vec![],
            vec![local.id.to_string(), remote.id.to_string()],
        )];
        (
            CustomProfile {
                providers: vec![local, remote],
                groups,
                dialers: BTreeMap::new(),
            },
            sources,
        )
    }

    fn compiled(profile: &CustomProfile, sources: &BTreeMap<Uuid, Mapping>) -> Value {
        yaml_serde::from_str(&compile_custom(profile, sources).unwrap()).unwrap()
    }

    #[test]
    fn custom_groups_use_two_sources_with_stable_member_identity() {
        let (mut profile, sources) = fixture();
        let original = sources.clone();
        let map = compiled(&profile, &sources);
        let local = "[edge] 00000000-0000-0000-0000-000000000001";
        let remote = "[edge] 00000000-0000-0000-0000-000000000002";
        assert_eq!(map["proxies"][0]["name"], local);
        assert_eq!(map["proxies"][0]["server"], "192.0.2.1");
        assert_eq!(map["proxies"][1]["name"], remote);
        assert_eq!(map["proxies"][1]["server"], "192.0.2.2");
        assert_eq!(map["proxy-groups"][0]["proxies"][0], local);
        assert_eq!(map["proxy-groups"][0]["proxies"][1], remote);
        assert!(map.get("proxy-providers").is_none());
        assert!(map.get("mixed-port").is_none());
        assert_eq!(map["rules"][0], "MATCH,Combined");

        profile.providers[0].label = "Renamed source".into();
        assert_eq!(compiled(&profile, &sources), map);
        assert_eq!(sources, original);
    }

    #[test]
    fn custom_rewrites_inherited_dialers_and_source_local_group_members() {
        let (mut profile, mut sources) = fixture();
        let local = &profile.providers[0];
        let remote = &profile.providers[1];
        sources.insert(
            local.id,
            yaml_serde::from_str(
                r#"
proxies:
  - {name: edge, type: socks5, server: 192.0.2.1, port: 1080, dialer-proxy: ' front '}
  - {name: entry, type: socks5, server: 192.0.2.3, port: 1080, dialer-proxy: DIRECT}
proxy-groups:
  - {name: front, type: select, proxies: [entry]}
  - {name: unused, type: select, use: [missing-provider]}
"#,
            )
            .unwrap(),
        );
        profile.groups[0].providers.clear();
        profile.groups[0].proxies = vec![local.member_name("edge"), remote.member_name("edge")];
        profile
            .dialers
            .insert(remote.member_name("edge"), local.member_name("edge"));
        let map = compiled(&profile, &sources);
        let support = "[front] 00000000-0000-0000-0000-000000000001";
        assert_eq!(map["proxies"][0]["dialer-proxy"], support);
        assert_eq!(map["proxies"][1]["dialer-proxy"], "DIRECT");
        assert_eq!(
            map["proxies"][2]["dialer-proxy"],
            "[edge] 00000000-0000-0000-0000-000000000001"
        );
        assert_eq!(map["proxy-groups"][1]["name"], support);
        assert_eq!(
            map["proxy-groups"][1]["proxies"][0],
            "[entry] 00000000-0000-0000-0000-000000000001"
        );
        assert_eq!(map["proxy-groups"].as_sequence().unwrap().len(), 2);
    }

    #[test]
    fn custom_imports_source_groups_referenced_by_explicit_dialers() {
        for inherited in [false, true] {
            let (mut profile, mut sources) = fixture();
            let local = &profile.providers[0];
            let remote = &profile.providers[1];
            sources.insert(
                local.id,
                yaml_serde::from_str(
                    r#"
proxies:
  - {name: edge, type: socks5, server: 192.0.2.1, port: 1080}
  - {name: entry, type: socks5, server: 192.0.2.3, port: 1080}
proxy-groups:
  - {name: front, type: select, proxies: [entry]}
  - {name: unused, type: select, use: [missing-provider]}
"#,
                )
                .unwrap(),
            );
            let dialer_index = if inherited {
                sources.get_mut(&local.id).unwrap()["proxies"][0]["dialer-proxy"] =
                    Value::from("front");
                0
            } else {
                2
            };
            let node = if inherited { local } else { remote };
            let front = local.member_name("front");
            profile
                .dialers
                .insert(node.member_name("edge"), front.clone());

            let map = compiled(&profile, &sources);
            assert_eq!(map["proxies"][dialer_index]["dialer-proxy"], front);
            assert_eq!(map["proxy-groups"][1]["name"], front);
            assert_eq!(
                map["proxy-groups"][1]["proxies"][0],
                local.member_name("entry")
            );
            assert_eq!(map["proxy-groups"].as_sequence().unwrap().len(), 2);
        }
    }

    #[test]
    fn custom_rejects_dialer_and_group_cycles() {
        let (mut profile, sources) = fixture();
        let local = profile.providers[0].member_name("edge");
        let remote = profile.providers[1].member_name("edge");
        profile.dialers.insert(local.clone(), remote.clone());
        profile.dialers.insert(remote, local.clone());
        let cycle = compile_custom(&profile, &sources).unwrap_err();
        assert!(cycle.to_string().contains("循环"), "{cycle}");

        profile.dialers.clear();
        profile.dialers.insert(local, "Combined".into());
        let cycle = compile_custom(&profile, &sources).unwrap_err();
        assert!(cycle.to_string().contains("循环"), "{cycle}");

        profile.dialers.clear();
        profile.groups[0].providers.clear();
        profile.groups[0].proxies = vec!["Other".into()];
        profile
            .groups
            .push(group("Other", vec!["Combined".into()], vec![]));
        let cycle = compile_custom(&profile, &sources).unwrap_err();
        assert!(cycle.to_string().contains("循环"), "{cycle}");
    }

    #[test]
    fn custom_rejects_missing_members_without_affecting_the_last_candidate() {
        let (mut profile, sources) = fixture();
        let source = &profile.providers[0];
        profile.groups[0].providers.clear();
        profile.groups[0].proxies = vec![source.member_name("edge")];
        let previous = compile_custom(&profile, &sources).unwrap();
        let mut updated = sources.clone();
        updated.get_mut(&source.id).unwrap()["proxies"][0]["name"] = Value::from("replacement");
        let original_updated = updated.clone();
        let error = compile_custom(&profile, &updated).unwrap_err();
        assert!(
            error.to_string().contains("groups[1].proxies[1]"),
            "{error}"
        );
        assert_eq!(updated, original_updated);
        assert_eq!(compile_custom(&profile, &sources).unwrap(), previous);
    }

    #[test]
    fn custom_rejects_duplicate_missing_or_unowned_sources_and_empty_groups() {
        let (profile, sources) = fixture();
        let mut changed = profile.clone();
        changed.providers.push(changed.providers[0].clone());
        assert!(compile_custom(&changed, &sources).is_err());

        changed = profile.clone();
        changed.providers[1].source = changed.providers[0].source.clone();
        assert!(compile_custom(&changed, &sources).is_err());

        changed = profile.clone();
        changed.providers.pop();
        assert!(compile_custom(&changed, &sources).is_err());

        let mut unavailable = sources.clone();
        unavailable.remove(&profile.providers[1].id);
        assert!(compile_custom(&profile, &unavailable).is_err());

        changed = profile.clone();
        changed.groups[0].providers.clear();
        assert!(compile_custom(&changed, &sources).is_err());
    }

    #[test]
    fn custom_rejects_invalid_sources_and_reports_unsupported_node_dependencies() {
        let (mut profile, mut sources) = fixture();
        profile.providers[1].source = ProviderSource::Https {
            url: Url::parse("http://subscription.example.test/nodes").unwrap(),
        };
        assert!(compile_custom(&profile, &sources).is_err());

        profile.providers[1].source = ProviderSource::Https {
            url: Url::parse("https://subscription.example.test/nodes").unwrap(),
        };
        let local = sources.get_mut(&profile.providers[0].id).unwrap();
        local["proxies"][0]["dialer-proxy"] = Value::from("unresolved-front");
        let error = compile_custom(&profile, &sources).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("providers[1].proxies[1].dialer-proxy"),
            "{error}"
        );

        let local = sources.get_mut(&profile.providers[0].id).unwrap();
        local.insert(
            "proxy-groups".into(),
            yaml_serde::from_str(
                "[{name: unresolved-front, type: select, use: [missing-provider]}]",
            )
            .unwrap(),
        );
        let error = compile_custom(&profile, &sources).unwrap_err();
        assert!(
            error.to_string().contains("providers[1].proxy-groups[1]"),
            "{error}"
        );
    }
}
