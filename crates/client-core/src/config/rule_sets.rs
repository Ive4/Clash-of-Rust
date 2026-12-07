use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use reqwest::Url;
use uuid::Uuid;
use yaml_serde::{Mapping, Value};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RuleSetId(pub Uuid);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuleSetSource {
    Https(Url),
    LocalSnapshot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Yaml,
    Text,
    Mrs,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yaml => "yaml",
            Self::Text => "text",
            Self::Mrs => "mrs",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Behavior {
    Domain,
    IpCidr,
    Classical,
}

impl Behavior {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::IpCidr => "ipcidr",
            Self::Classical => "classical",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleSet {
    pub id: RuleSetId,
    pub label: String,
    pub source: RuleSetSource,
    pub format: Format,
    pub behavior: Behavior,
}

impl RuleSet {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (self.format, self.behavior) != (Format::Mrs, Behavior::Classical),
            "规则集 {} 的 MRS 格式仅支持 domain 和 ipcidr",
            self.id.0
        );
        if let RuleSetSource::Https(url) = &self.source {
            ensure!(
                url.scheme() == "https" && url.has_host(),
                "规则集 {} 的来源必须是 HTTPS URL",
                self.id.0
            );
        }
        Ok(())
    }

    pub fn snapshot_path(&self) -> String {
        format!("./rule-sets/{}.{}", self.id.0, self.format.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Binding {
    pub set_id: RuleSetId,
    pub target: String,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RuleSetView<'a> {
    pub sets: &'a [RuleSet],
    pub bindings: &'a [Binding],
}

pub fn inject_rule_sets(map: &mut Mapping, view: RuleSetView<'_>) -> Result<()> {
    if view.bindings.is_empty() {
        return Ok(());
    }

    let mut sets = BTreeMap::new();
    for set in view.sets {
        ensure!(
            sets.insert(set.id, set).is_none(),
            "规则集 ID 重复：{}",
            set.id.0
        );
        set.validate()?;
    }
    let existing_providers = map
        .get("rule-providers")
        .filter(|value| !value.is_null())
        .map(|value| value.as_mapping().context("rule-providers 必须是配置对象"))
        .transpose()?;
    let targets: BTreeSet<_> = ["proxies", "proxy-groups"]
        .into_iter()
        .filter_map(|key| map.get(key).and_then(Value::as_sequence))
        .flatten()
        .filter_map(|entry| entry.get("name").and_then(Value::as_str))
        .chain([
            "DIRECT",
            "REJECT",
            "REJECT-DROP",
            "COMPATIBLE",
            "PASS",
            "PASS-RULE",
            "GLOBAL",
        ])
        .collect();

    let mut new_providers = Mapping::new();
    let mut new_rules = Vec::with_capacity(view.bindings.len());
    for binding in view.bindings {
        let set = sets
            .get(&binding.set_id)
            .with_context(|| format!("规则集不存在：{}", binding.set_id.0))?;
        let target = binding.target.as_str();
        ensure!(
            !target.is_empty()
                && target == target.trim()
                && !target.contains([',', '\r', '\n', '\0'])
                && targets.contains(target),
            "规则集 {} 的目标策略无效：{target}",
            set.id.0
        );
        let key = format!("cor-set-{}", set.id.0);
        ensure!(
            !existing_providers.is_some_and(|providers| providers.contains_key(&key)),
            "受管规则集与现有 provider 键冲突：{key}"
        );
        new_providers
            .entry(Value::from(key.as_str()))
            .or_insert_with(|| {
                Value::Mapping(Mapping::from_iter([
                    ("type".into(), "file".into()),
                    ("path".into(), set.snapshot_path().into()),
                    ("format".into(), set.format.as_str().into()),
                    ("behavior".into(), set.behavior.as_str().into()),
                ]))
            });
        new_rules.push(Value::from(format!("RULE-SET,{key},{target}")));
    }

    let rules = map.entry(Value::from("rules")).or_insert(Value::Null);
    if rules.is_null() {
        *rules = Value::Sequence(Vec::new());
    }
    let rules = rules
        .as_sequence_mut()
        .context("订阅 rules 必须是规则列表")?;
    let fallback = rules
        .iter()
        .position(|rule| {
            rule.as_str()
                .and_then(|text| text.split_once(','))
                .is_some_and(|(kind, _)| kind.trim().eq_ignore_ascii_case("MATCH"))
        })
        .unwrap_or(rules.len());
    rules.splice(fallback..fallback, new_rules);

    let providers = map
        .entry(Value::from("rule-providers"))
        .or_insert(Value::Null);
    if let Some(providers) = providers.as_mapping_mut() {
        providers.extend(new_providers);
    } else {
        *providers = Value::Mapping(new_providers);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{
        Settings, overrides::GlobalOverride, runtime_config_with_override,
        runtime_config_with_rule_sets,
    };
    use super::*;

    const PROFILE: &str = "
proxies: [{name: node, type: direct}]
proxy-groups: [{name: 选择, type: select, proxies: [DIRECT]}]
rules:
  - DOMAIN,lan.example.test,DIRECT
  - MATCH,选择
  - MATCH,DIRECT
";

    fn settings() -> Settings {
        Settings {
            secret: "fixed-test-secret".into(),
            dns_override: false,
            ..Settings::default()
        }
    }

    fn rule_set(id: u128, format: Format, behavior: Behavior) -> RuleSet {
        RuleSet {
            id: RuleSetId(Uuid::from_u128(id)),
            label: "../same label".into(),
            source: RuleSetSource::LocalSnapshot,
            format,
            behavior,
        }
    }

    fn binding(set: &RuleSet, target: &str) -> Binding {
        Binding {
            set_id: set.id,
            target: target.to_owned(),
        }
    }

    #[test]
    fn rule_sets_insert_before_match_and_prevent_key_collision() {
        let sets = [
            RuleSet {
                source: RuleSetSource::Https(
                    Url::parse("https://rules.example.test/ignored.txt").unwrap(),
                ),
                ..rule_set(1, Format::Yaml, Behavior::Domain)
            },
            rule_set(2, Format::Text, Behavior::Classical),
            rule_set(3, Format::Mrs, Behavior::IpCidr),
        ];
        let bindings = [
            binding(&sets[0], "选择"),
            binding(&sets[1], "DIRECT"),
            binding(&sets[2], "node"),
            binding(&sets[1], "选择"),
        ];
        let view = RuleSetView {
            sets: &sets,
            bindings: &bindings,
        };
        let compile = |raw, overlay| {
            runtime_config_with_rule_sets(raw, &settings(), None, false, overlay, Some(view))
        };
        let result: Value = yaml_serde::from_str(&compile(PROFILE, None).unwrap()).unwrap();
        let keys = sets.each_ref().map(|set| format!("cor-set-{}", set.id.0));
        let rules = result["rules"].as_sequence().unwrap();
        assert_eq!(rules[0], "DOMAIN,lan.example.test,DIRECT");
        assert_eq!(rules[1], format!("RULE-SET,{},选择", keys[0]));
        assert_eq!(rules[2], format!("RULE-SET,{},DIRECT", keys[1]));
        assert_eq!(rules[3], format!("RULE-SET,{},node", keys[2]));
        assert_eq!(rules[4], format!("RULE-SET,{},选择", keys[1]));
        assert_eq!(rules[5], "MATCH,选择");
        assert_eq!(rules[6], "MATCH,DIRECT");
        let providers = result["rule-providers"].as_mapping().unwrap();
        assert_eq!(providers.len(), 3);
        for (index, (format, behavior)) in
            [("yaml", "domain"), ("text", "classical"), ("mrs", "ipcidr")]
                .into_iter()
                .enumerate()
        {
            let provider = &providers[&keys[index]];
            assert_eq!(provider["type"], "file");
            assert_eq!(
                provider["path"],
                format!("./rule-sets/{}.{format}", sets[index].id.0)
            );
            assert_eq!(provider["format"], format);
            assert_eq!(provider["behavior"], behavior);
            assert!(provider.get("url").is_none());
        }
        let collision = format!(
            "{PROFILE}\nrule-providers:\n  {}: {{type: inline}}",
            keys[0]
        );
        assert!(
            compile(&collision, None)
                .unwrap_err()
                .to_string()
                .contains(&keys[0])
        );

        let overlay = GlobalOverride::parse(
            "prepend-rules: ['DOMAIN,prepend.example.test,DIRECT']\nappend-rules: ['DOMAIN,append.example.test,DIRECT']",
        ).unwrap();
        let result: Value =
            yaml_serde::from_str(&compile(PROFILE, Some(&overlay)).unwrap()).unwrap();
        assert_eq!(result["rules"][0], "DOMAIN,prepend.example.test,DIRECT");
        assert_eq!(result["rules"][1], "DOMAIN,lan.example.test,DIRECT");
        assert_eq!(result["rules"][2], "DOMAIN,append.example.test,DIRECT");
        assert_eq!(result["rules"][3], format!("RULE-SET,{},选择", keys[0]));

        let no_fallback = PROFILE.split("  - MATCH").next().unwrap();
        let result: Value = yaml_serde::from_str(&compile(no_fallback, None).unwrap()).unwrap();
        assert_eq!(result["rules"][4], format!("RULE-SET,{},选择", keys[1]));
    }

    #[test]
    fn rule_sets_reject_invalid_views_without_mutating_yaml() {
        let set = rule_set(1, Format::Yaml, Behavior::Domain);
        let duplicate = rule_set(1, Format::Text, Behavior::Classical);
        let invalid_format = rule_set(2, Format::Mrs, Behavior::Classical);
        let invalid_source = RuleSet {
            source: RuleSetSource::Https(Url::parse("http://rules.example.test").unwrap()),
            ..set.clone()
        };
        let mut map: Mapping = yaml_serde::from_str(PROFILE).unwrap();
        let original = map.clone();
        for (sets, bindings) in [
            (vec![set.clone(), duplicate], vec![binding(&set, "DIRECT")]),
            (vec![set.clone()], vec![binding(&set, "missing")]),
            (vec![set.clone()], vec![binding(&invalid_format, "DIRECT")]),
            (vec![invalid_source], vec![binding(&set, "DIRECT")]),
            (
                vec![invalid_format.clone()],
                vec![binding(&invalid_format, "DIRECT")],
            ),
        ] {
            assert!(
                inject_rule_sets(
                    &mut map,
                    RuleSetView {
                        sets: &sets,
                        bindings: &bindings
                    }
                )
                .is_err()
            );
            assert_eq!(map, original);
        }
    }

    #[test]
    fn rule_sets_empty_preserves_existing_runtime_yaml() {
        let overlay = GlobalOverride::parse("prepend-rules: ['DOMAIN,local.test,DIRECT']").unwrap();
        let settings = settings();
        let sets = [rule_set(1, Format::Yaml, Behavior::Domain)];
        for builtin in [true, false] {
            let old =
                runtime_config_with_override(PROFILE, &settings, None, builtin, Some(&overlay))
                    .unwrap();
            for view in [
                None,
                Some(RuleSetView {
                    sets: &sets,
                    bindings: &[],
                }),
            ] {
                assert_eq!(
                    runtime_config_with_rule_sets(
                        PROFILE,
                        &settings,
                        None,
                        builtin,
                        Some(&overlay),
                        view
                    )
                    .unwrap(),
                    old
                );
            }
        }
    }
}
