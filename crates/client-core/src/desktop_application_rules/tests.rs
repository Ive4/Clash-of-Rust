use crate::application_rules::{Target, TargetKind, targets};
use crate::config::{Settings, Store, parse_profile, runtime_config};
use crate::desktop_application_rules::{
    Ingress, MatchMode, Rule, parent_directory, runtime, runtime_for_ingress, validate,
};
use std::sync::Arc;
use yaml_serde::Mapping;

const PROFILE: &str = "91cd9582-5bc7-493e-b426-5261e1d57ffc";
const IMAGE: &str = r"C:\Apps\应用, Suite (test)\browser.exe";
const RULES: &str = "local-application-rules";
const SOURCE: &str = r#"
proxies:
  - {name: Original, type: socks5, server: first.example, port: 1080, udp: true}
proxy-groups:
  - {name: ' Group, As Saved ', type: select, proxies: [Original]}
rules: ['DOMAIN,example.test,Original', 'MATCH,DIRECT']
find-process-mode: always
"#;

fn binding(kind: TargetKind) -> Rule {
    Rule::exact(
        IMAGE,
        Target {
            kind,
            ..Default::default()
        },
        true,
    )
}

fn settings(rule: Rule) -> Settings {
    let mut settings = Settings::default();
    settings
        .desktop_application_rules
        .insert(PROFILE.into(), Arc::new(vec![rule]));
    settings
}

fn compile(source: &str, settings: &Settings, tun: bool) -> Mapping {
    let payload = runtime_config(source, settings).unwrap();
    parse_profile(&runtime(source, &payload, settings, PROFILE, tun).unwrap()).unwrap()
}

fn route(config: &Mapping) -> &str {
    config[RULES][0].as_str().unwrap()
}

#[test]
fn exact_path_rule_is_tun_only() {
    let settings = settings(binding(TargetKind::Direct));
    let original = parse_profile(SOURCE).unwrap();
    let compiled = compile(SOURCE, &settings, true);
    assert_eq!(compiled["rules"], original["rules"]);
    assert_eq!(compiled["find-process-mode"].as_str(), Some("off"));
    let pattern = route(&compiled)
        .strip_prefix("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,")
        .unwrap()
        .strip_suffix(")),DIRECT")
        .unwrap();
    assert!(!pattern.contains(','));
    let regex = regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .unwrap();
    assert!(regex.is_match(IMAGE));
    for other in [
        r"C:\Other\browser.exe",
        r"C:\Apps\应用, Suite (test)\browser.exe\child",
        r"C:\Apps\应用, Suite (test)\Browser.exe",
    ] {
        assert!(!regex.is_match(other), "{other}");
    }
    assert!(!compile(SOURCE, &settings, false).contains_key(RULES));
    let old: Settings = serde_json::from_str(r#"{"application_rules":{}}"#).unwrap();
    assert!(old.desktop_application_rules.is_empty());
    assert!(!compile(SOURCE, &old, true).contains_key(RULES));
    let mut empty = settings.clone();
    empty
        .desktop_application_rules
        .insert(PROFILE.into(), Arc::new(vec![]));
    assert!(!compile(SOURCE, &empty, true).contains_key(RULES));
    for mode in ["global", "direct"] {
        let settings = Settings {
            run_mode: mode.into(),
            ..settings.clone()
        };
        assert!(!compile(SOURCE, &settings, true).contains_key(RULES));
    }
    let payload = runtime_config(SOURCE, &settings).unwrap();
    let mut protected = settings;
    protected.claude_protection = Some(Arc::new(crate::protection::Protection::new(
        PROFILE.into(),
        "Original".into(),
        crate::protection::Previous {
            mode: "rule".into(),
            proxy_mode: crate::model::ProxyMode::Tun,
            selectors: Default::default(),
        },
    )));
    assert_eq!(
        runtime(SOURCE, &payload, &protected, PROFILE, true).unwrap(),
        payload
    );
}

#[test]
fn trusted_capture_uses_managed_ingress_and_preserves_subscription_policy() {
    let mut settings = settings(binding(TargetKind::Direct));
    settings.udp = false;
    let ordinary = runtime_config(SOURCE, &settings).unwrap();
    let ordinary = ordinary.replace("find-process-mode: off", "find-process-mode: always");
    let compiled = super::runtime_for_ingress(
        SOURCE,
        &ordinary,
        &settings,
        PROFILE,
        super::Ingress::ManagedApplication,
    )
    .unwrap();
    let compiled = parse_profile(&compiled).unwrap();
    let base = parse_profile(&ordinary).unwrap();
    let tun = compile(SOURCE, &settings, true);
    for (managed, tun) in compiled[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .zip(tun[RULES].as_sequence().unwrap())
    {
        let tun = tun.as_str().unwrap();
        assert!(tun.contains("(IN-TYPE,TUN)"));
        assert_eq!(
            managed.as_str().unwrap(),
            tun.replace("(IN-TYPE,TUN)", "(IN-TYPE,MANAGED-APPLICATION)")
        );
    }
    assert_eq!(compiled[RULES].as_sequence().unwrap().len(), 2);
    assert_eq!(compiled["rules"], base["rules"]);
    assert_eq!(compiled["find-process-mode"].as_str(), Some("always"));
    assert_eq!(compiled["find-process-mode"], base["find-process-mode"]);
    assert!(!base.contains_key(RULES));
}

#[test]
fn outbound_follows_target_identity() {
    let targets = targets(SOURCE).unwrap();
    let node = targets
        .iter()
        .find(|target| target.kind == TargetKind::Node)
        .unwrap();
    let group = targets
        .iter()
        .find(|target| target.kind == TargetKind::Group)
        .unwrap();
    let mut rule = binding(TargetKind::Node);
    rule.target.name = node.name.clone();
    assert!(validate(&[rule.clone()]).is_err());
    rule.target = node.clone();
    assert!(validate(&[rule.clone(), binding(TargetKind::Direct)]).is_err());

    let mut saved = settings(rule.clone());
    let matched = compile(SOURCE, &saved, true);
    assert!(route(&matched).ends_with(",Original"));
    assert_eq!(matched["proxies"][0]["name"].as_str(), Some("Original"));
    assert_eq!(
        matched["proxy-groups"][0]["name"].as_str(),
        Some(group.name.as_str())
    );

    let changed = SOURCE.replace("first.example", "second.example");
    let mut persisted = serde_json::to_value(&rule).unwrap();
    persisted.as_object_mut().unwrap().remove("reject_missing");
    let defaulted: Rule = serde_json::from_value(persisted).unwrap();
    assert!(route(&compile(&changed, &settings(defaulted), true)).ends_with(",REJECT"));
    let ambiguous = SOURCE.replace(
        "proxy-groups:",
        "  - {name: Original, type: socks5, server: second.example, port: 1080}\nproxy-groups:",
    );
    for source in [&changed, &ambiguous] {
        assert!(route(&compile(source, &saved, true)).ends_with(",REJECT"));
    }
    rule.reject_missing = false;
    assert!(!compile(&changed, &settings(rule.clone()), true).contains_key(RULES));
    let replaced_payload = runtime_config(&changed, &saved).unwrap();
    let compiled = runtime(SOURCE, &replaced_payload, &saved, PROFILE, true).unwrap();
    assert!(route(&parse_profile(&compiled).unwrap()).ends_with(",REJECT"));

    saved.udp = false;
    let capped = compile(SOURCE, &saved, true);
    assert!(route(&capped).ends_with(",(NETWORK,UDP)),REJECT"));
    assert!(capped[RULES][1].as_str().unwrap().ends_with(",Original"));
    assert_eq!(capped[RULES].as_sequence().unwrap().len(), 3);
    assert_eq!(capped["proxy-groups"].as_sequence().unwrap().len(), 1);

    rule.target = group.clone();
    let selected = compile(SOURCE, &settings(rule), true);
    let selector = &selected["proxy-groups"][1];
    assert_eq!(
        selected["proxy-groups"][0]["name"].as_str(),
        Some(group.name.as_str())
    );
    assert_eq!(selector["proxies"][0].as_str(), Some(group.name.as_str()));
    assert!(route(&selected).ends_with(selector["name"].as_str().unwrap()));
}

#[test]
fn desktop_application_rules_catalog_offers_only_valid_target_names() {
    let oversized = "界".repeat(171);
    let source = format!(
        "proxies:\n  - {{name: 'Usable node', type: socks5, server: first.example, port: 1080}}\n\
         proxy-groups:\n  - {{name: \"Control\\tnamed\", type: select, proxies: [DIRECT]}}\n  - {{name: '{oversized}', type: select, proxies: [DIRECT]}}\n"
    );
    let desktop = super::targets(&source).unwrap();
    let names: Vec<_> = desktop
        .iter()
        .filter(|target| !target.name.is_empty())
        .map(|target| target.name.as_str())
        .collect();
    assert_eq!(names, ["Usable node"]);
    assert!(
        targets(&source)
            .unwrap()
            .iter()
            .any(|target| target.name == oversized)
    );
}

#[test]
fn merged_outbound_names_cannot_rebind_or_shadow_desktop_targets() {
    let node = targets(SOURCE)
        .unwrap()
        .into_iter()
        .find(|target| target.kind == TargetKind::Node)
        .unwrap();
    let saved = settings(Rule {
        target: node,
        ..binding(TargetKind::Node)
    });
    for name in [
        "<<: {name: Original}",
        "<<: [{type: socks5}, {<<: {name: Original}}]",
        "!str name: Original",
    ] {
        let duplicate = SOURCE.replace(
            "proxy-groups:",
            &format!(
                "  - {{{name}, type: socks5, server: second.example, port: 1080}}\nproxy-groups:"
            ),
        );
        let compiled = compile(&duplicate, &saved, true);
        assert!(route(&compiled).ends_with(",REJECT"), "{name}");
        let payload = runtime_config(&duplicate, &saved).unwrap();
        let compiled = runtime(SOURCE, &payload, &saved, PROFILE, true).unwrap();
        assert!(
            route(&parse_profile(&compiled).unwrap()).ends_with(",REJECT"),
            "{name}"
        );
    }
    let literal = SOURCE.replace(
        "proxy-groups:",
        "  - {!str <<: {name: Original}, type: socks5, server: second.example, port: 1080}\nproxy-groups:",
    );
    assert!(route(&compile(&literal, &saved, true)).ends_with(",Original"));
}

#[test]
fn declared_global_routes_without_an_extra_hop() {
    for group_type in ["select", "unsupported-fixture"] {
        let source = SOURCE
            .replace(" Group, As Saved ", "GLOBAL")
            .replace("type: select", &format!("type: {group_type}"));
        let target = targets(&source)
            .unwrap()
            .into_iter()
            .find(|target| target.kind == TargetKind::Group)
            .unwrap();
        for reject_missing in [true, false] {
            let saved = settings(Rule {
                target: target.clone(),
                reject_missing,
                ..binding(TargetKind::Group)
            });
            let compiled = compile(&source, &saved, true);
            let (condition, outbound) = route(&compiled).rsplit_once(',').unwrap();
            assert_eq!(outbound, "GLOBAL");
            let ordinary = parse_profile(&runtime_config(&source, &saved).unwrap()).unwrap();
            assert_eq!(compiled["proxy-groups"], ordinary["proxy-groups"]);
            let routes = compiled[RULES].as_sequence().unwrap();
            if reject_missing {
                assert_eq!(routes[1].as_str().unwrap(), format!("{condition},REJECT"));
            } else {
                assert_eq!(routes.len(), 1);
            }
        }
    }
}

#[test]
fn leniently_dropped_group_respects_missing_policy_for_direct_names_and_selectors() {
    for name in ["Ordinary", " Group, As Saved "] {
        let source = SOURCE
            .replace(" Group, As Saved ", name)
            .replace("type: select", "type: unsupported-fixture");
        let target = targets(&source)
            .unwrap()
            .into_iter()
            .find(|target| target.kind == TargetKind::Group)
            .unwrap();
        let mut rule = Rule {
            target,
            ..binding(TargetKind::Group)
        };
        let rejected = compile(&source, &settings(rule.clone()), true);
        let first = route(&rejected);
        let (condition, outbound) = first.rsplit_once(',').unwrap();
        assert_eq!(
            rejected[RULES][1].as_str().unwrap(),
            format!("{condition},REJECT")
        );
        rule.reject_missing = false;
        let mut follow = settings(rule);
        let followed = compile(&source, &follow, true);
        assert_eq!(followed[RULES].as_sequence().unwrap().len(), 1);
        assert_eq!(route(&followed), first);
        assert_eq!(followed["rules"], rejected["rules"]);
        if outbound != name {
            // When the only named member is dropped, Meow drops the selector
            // too. A second member would turn the missing alias into a live target.
            let selector = &followed["proxy-groups"][1];
            assert_eq!(selector["name"].as_str(), Some(outbound));
            assert_eq!(selector["proxies"], yaml_serde::to_value([name]).unwrap());
        }
        follow.udp = false;
        let capped = compile(&source, &follow, true);
        assert_eq!(
            route(&capped),
            format!(
                "{},(NETWORK,UDP)),REJECT",
                condition.strip_suffix(')').unwrap()
            )
        );
        assert_eq!(capped[RULES][1].as_str(), Some(first));
        assert_eq!(capped[RULES].as_sequence().unwrap().len(), 2);
        assert!(
            !compile("proxies: []\nrules: ['MATCH,DIRECT']", &follow, true).contains_key(RULES)
        );
    }
}

#[test]
fn internal_selectors_preserve_exact_names_and_avoid_subscription_outbounds() {
    for name in ["Group,With,Commas", " GroupWithPadding "] {
        let source = SOURCE.replace(" Group, As Saved ", name);
        let target = targets(&source)
            .unwrap()
            .into_iter()
            .find(|target| target.kind == TargetKind::Group)
            .unwrap();
        let saved = settings(Rule {
            target,
            ..binding(TargetKind::Group)
        });
        let first = compile(&source, &saved, true);
        let alias = first["proxy-groups"][1]["name"].as_str().unwrap();
        let inherited_group =
            source.replace("proxy-groups:\n  -", "<<: !map\n  proxy-groups:\n    -");
        for input in [
            source.replace("proxy-groups:", &format!("  - {{name: {alias}, type: socks5, server: example.test, port: 1080}}\nproxy-groups:")),
            source.replace("proxy-groups:", &format!("  - {{<<: {{name: {alias}}}, type: socks5, server: example.test, port: 1080}}\nproxy-groups:")),
            inherited_group.replace("<<: !map", &format!("  - {{<<: {{name: {alias}}}, type: socks5, server: example.test, port: 1080}}\n<<: !map")),
        ] {
            let compiled = compile(&input, &saved, true);
            let selector = &compiled["proxy-groups"][1];
            let safe_alias = selector["name"].as_str().unwrap();
            assert_ne!(safe_alias, alias);
            assert_eq!(compiled["proxy-groups"][0]["name"].as_str(), Some(name));
            assert_eq!(selector["proxies"][0].as_str(), Some(name));
            assert!(route(&compiled).ends_with(safe_alias));
        }
    }
}

#[test]
fn tagged_root_and_merge_keys_cannot_supply_the_local_route_table() {
    let settings = Settings::default();
    for injected in [
        format!("!str {RULES}: ['MATCH,REJECT']"),
        format!("!!merge <<: {{!str {RULES}: ['MATCH,REJECT'], x-merge: keep-value}}"),
        format!("<<: !map {{{RULES}: ['MATCH,REJECT'], x-merge: keep-value}}"),
        format!(
            "<<: !seq [!map {{<<: !map {{!str {RULES}: ['MATCH,REJECT'], x-merge: keep-value}}}}]"
        ),
    ] {
        let source = format!("{SOURCE}\n!str x-fixture: !str left-alone\n{injected}\n");
        for config in [
            runtime_config(&source, &settings).unwrap(),
            runtime(&source, &source, &settings, PROFILE, false).unwrap(),
        ] {
            assert!(!config.contains(RULES), "{injected}");
            assert!(config.contains("left-alone"), "{injected}");
            if injected.contains("keep-value") {
                assert!(config.contains("keep-value"), "{injected}");
            }
        }
    }
    let literal = format!("{SOURCE}\n!str <<: {{{RULES}: ['MATCH,REJECT']}}\n");
    for config in [
        runtime_config(&literal, &settings).unwrap(),
        runtime(&literal, &literal, &settings, PROFILE, false).unwrap(),
    ] {
        let literal_key = parse_profile(&config).unwrap();
        let (key, value) = literal_key
            .iter()
            .find(|(key, _)| key.as_str() == Some("<<"))
            .unwrap();
        assert!(matches!(key, yaml_serde::Value::Tagged(tag) if tag.tag == "str"));
        assert_eq!(value[RULES][0].as_str(), Some("MATCH,REJECT"));
    }
}

#[test]
fn subscription_cannot_supply_the_local_route_table() {
    let settings = Settings::default();
    for untrusted in [
        format!("{SOURCE}\n{RULES}: ['MATCH,REJECT']\n"),
        format!("{SOURCE}\n<<: {{{RULES}: ['MATCH,REJECT']}}\n"),
        format!("{SOURCE}\n<<: [{{{RULES}: ['MATCH,REJECT']}}, {{{RULES}: ['MATCH,DIRECT']}}]\n"),
        format!("{SOURCE}\n<<: [{{<<: {{{RULES}: ['MATCH,REJECT']}}}}, {{ipv4: true}}]\n"),
    ] {
        for config in [
            runtime_config(&untrusted, &settings).unwrap(),
            runtime(&untrusted, &untrusted, &settings, PROFILE, false).unwrap(),
        ] {
            let mut expanded = yaml_serde::Value::Mapping(parse_profile(&config).unwrap());
            expanded.apply_merge().unwrap();
            assert!(expanded.get(RULES).is_none());
        }
    }
    assert!(
        crate::config::overrides::GlobalOverride::parse("local-application-rules: []").is_err()
    );
}

#[test]
fn desktop_paths_round_trip_by_profile_through_settings_store() {
    let folder = tempfile::tempdir().unwrap();
    let store = Store::at(folder.path().to_path_buf()).unwrap();
    let rule = binding(TargetKind::Reject);
    let saved = settings(rule.clone());
    store.save_settings(&saved).unwrap();
    let reloaded = store.read_settings().unwrap();
    assert_eq!(
        reloaded.desktop_application_rules[PROFILE].as_slice(),
        &[rule]
    );
    let payload = runtime_config(SOURCE, &reloaded).unwrap();
    let another_profile = "3beea799-7d3f-45a9-889b-9f64bcd738d0";
    assert_eq!(
        runtime(SOURCE, &payload, &reloaded, another_profile, true).unwrap(),
        payload
    );
    let mut invalid = saved;
    invalid
        .desktop_application_rules
        .insert("bad-id".into(), Arc::new(vec![]));
    assert!(store.save_settings(&invalid).is_err());
    assert_eq!(store.read_settings().unwrap(), reloaded);
}

#[test]
fn desktop_document_catalog_matches_the_compilers_named_outbounds() {
    let raw = r#"
proxies:
  - {name: Ambiguous, type: direct}
  - {name: DIRECT, type: direct}
  - {name: Leaf, type: direct}
inherited: &groups
  proxy-groups:
    - {name: ' Group, One ', type: select, proxies: [Leaf]}
    - {name: Ambiguous, type: select, proxies: [Leaf]}
<<: *groups
"#;
    let catalog = super::targets(raw).unwrap();
    let names: Vec<_> = catalog
        .iter()
        .filter(|t| !t.name.is_empty())
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(names, [" Group, One ", "Leaf"]);
    assert_eq!(
        catalog
            .iter()
            .find(|t| t.name == "Leaf")
            .unwrap()
            .fingerprint
            .len(),
        64
    );
}

#[test]
fn directory_image_and_process_name_modes_compile_for_versioned_paths_and_both_ingresses() {
    let dir_rule = Rule {
        image_path: r"C:\Tools\Codex, Suite (dev)\app-1.2.3\codex.exe".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some(r"C:\Tools\Codex, Suite (dev)".into()),
        target: Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        reject_missing: true,
    };
    validate(std::slice::from_ref(&dir_rule)).unwrap();
    let dir_settings = settings(dir_rule.clone());
    let dir_compiled = compile(SOURCE, &dir_settings, true);
    let dir_pattern = route(&dir_compiled)
        .strip_prefix("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,")
        .unwrap()
        .strip_suffix(")),DIRECT")
        .unwrap();
    assert!(!dir_pattern.contains(','));
    let dir_regex = regex::RegexBuilder::new(dir_pattern)
        .case_insensitive(true)
        .build()
        .unwrap();
    for matched in [
        r"C:\Tools\Codex, Suite (dev)\codex.exe",
        r"C:\Tools\Codex, Suite (dev)\app-1.2.4\codex.exe",
        r"C:\Tools\Codex, Suite (dev)\v2\bin\Codex.exe",
        r"c:\tools\codex, suite (dev)\app-2.0.0\CODEX.EXE",
    ] {
        assert!(dir_regex.is_match(matched), "expected match: {matched}");
    }
    for unmatched in [
        r"C:\Tools\Codex, Suite (dev)2\codex.exe",
        r"C:\Tools\Codex, Suite (dev)\app-1.2.4\mycodex.exe",
        r"C:\Tools\Codex, Suite (dev)\app-1.2.4\codex.exe\child",
        r"D:\Other\codex.exe",
    ] {
        assert!(
            !dir_regex.is_match(unmatched),
            "unexpected match: {unmatched}"
        );
    }

    // POSIX directory matching stays case-sensitive and respects directory boundaries.
    let posix_rule = Rule {
        image_path: "/opt/codex,dev/v1/codex".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some("/opt/codex,dev".into()),
        target: Target {
            kind: TargetKind::Reject,
            ..Default::default()
        },
        reject_missing: true,
    };
    validate(std::slice::from_ref(&posix_rule)).unwrap();
    let posix_compiled = compile(SOURCE, &settings(posix_rule), true);
    let posix_pattern = route(&posix_compiled)
        .strip_prefix("AND,((IN-TYPE,TUN),(PROCESS-PATH-REGEX,")
        .unwrap()
        .strip_suffix(")),REJECT")
        .unwrap();
    assert!(!posix_pattern.contains(','));
    let posix_regex = regex::RegexBuilder::new(posix_pattern)
        .case_insensitive(true)
        .build()
        .unwrap();
    assert!(posix_regex.is_match("/opt/codex,dev/codex"));
    assert!(posix_regex.is_match("/opt/codex,dev/v2/bin/codex"));
    assert!(!posix_regex.is_match("/opt/codex,dev/v2/Codex"));
    assert!(!posix_regex.is_match("/opt/codex,dev2/codex"));

    // ProcessName matches any path with the same executable basename across both ingresses.
    let name_rule = Rule {
        image_path: r"C:\Tools\Codex\app-1.2.3\codex,cli.exe".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        reject_missing: true,
    };
    validate(std::slice::from_ref(&name_rule)).unwrap();
    let name_settings = settings(name_rule);
    let payload = runtime_config(SOURCE, &name_settings).unwrap();
    let managed = parse_profile(
        &runtime_for_ingress(
            SOURCE,
            &payload,
            &name_settings,
            PROFILE,
            Ingress::ManagedApplication,
        )
        .unwrap(),
    )
    .unwrap();
    let name_pattern = route(&managed)
        .strip_prefix("AND,((IN-TYPE,MANAGED-APPLICATION),(PROCESS-PATH-REGEX,")
        .unwrap()
        .strip_suffix(")),DIRECT")
        .unwrap();
    assert!(!name_pattern.contains(','));
    let name_regex = regex::RegexBuilder::new(name_pattern)
        .case_insensitive(true)
        .build()
        .unwrap();
    for matched in [
        r"C:\Tools\Codex\app-1.2.4\codex,cli.exe",
        r"D:\Portable\CODEX,CLI.EXE",
        "/usr/local/bin/codex,cli.exe",
        "codex,cli.exe",
    ] {
        assert!(name_regex.is_match(matched), "expected match: {matched}");
    }
    for unmatched in [
        r"C:\Tools\mycodex,cli.exe",
        r"C:\Tools\codex,cli.exe\helper.exe",
        r"C:\Tools\codex,cli.exe.bak",
    ] {
        assert!(
            !name_regex.is_match(unmatched),
            "unexpected match: {unmatched}"
        );
    }
}

#[test]
fn matching_modes_order_by_specificity_and_honor_narrower_follow_override() {
    let broad_name = Rule {
        image_path: r"C:\Tools\codex\v1\codex.exe".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target {
            kind: TargetKind::Reject,
            ..Default::default()
        },
        reject_missing: true,
    };
    let shallow_dir = Rule {
        image_path: r"C:\Tools\codex\v2\codex.exe".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some(r"C:\Tools\codex".into()),
        target: Target {
            kind: TargetKind::Direct,
            ..Default::default()
        },
        reject_missing: true,
    };
    let deep_dir = Rule {
        image_path: r"C:\Tools\codex\canary\v3\codex.exe".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some(r"C:\Tools\codex\canary".into()),
        target: Target {
            kind: TargetKind::Reject,
            ..Default::default()
        },
        reject_missing: true,
    };
    let exact_follow = Rule::exact(
        r"C:\Tools\codex\canary\pinned\codex.exe",
        Target {
            kind: TargetKind::Follow,
            ..Default::default()
        },
        true,
    );
    let rules = vec![broad_name, shallow_dir, deep_dir, exact_follow];
    validate(&rules).unwrap();

    let mut config_settings = Settings {
        udp: false,
        ..Default::default()
    };
    config_settings
        .desktop_application_rules
        .insert(PROFILE.into(), Arc::new(rules));
    let compiled = compile(SOURCE, &config_settings, true);
    let emitted: Vec<&str> = compiled[RULES]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|entry| entry.as_str().unwrap())
        .collect();
    // 1. ExactPath -> Follow emits PASS (without UDP reject) because broader active rules exist.
    assert!(emitted[0].contains(r"canary\\pinned\\codex\.exe") && emitted[0].ends_with(",PASS"));
    // 2. Deeper DirectoryImage (canary) precedes shallower DirectoryImage (codex).
    assert!(emitted[1].contains(r"codex\\canary\\(?:") && emitted[1].ends_with(",REJECT"));
    // 3. Shallower DirectoryImage (codex, Direct with udp=false -> UDP reject + Direct).
    assert!(
        emitted[2].contains(r"Tools\\codex\\(?:") && emitted[2].ends_with(",(NETWORK,UDP)),REJECT")
    );
    assert!(emitted[3].contains(r"Tools\\codex\\(?:") && emitted[3].ends_with(",DIRECT"));
    // 4. Catch-all ProcessName comes last.
    assert!(emitted[4].contains(r"(?:.*[/\\])?codex\.exe") && emitted[4].ends_with(",REJECT"));
    assert_eq!(emitted.len(), 5);
}

#[test]
fn match_mode_validation_parent_directory_and_legacy_json_compatibility() {
    // Legacy JSON without match_mode / match_directory deserializes cleanly to ExactPath,
    // and ExactPath serializes without emitting extra fields.
    let legacy_json = serde_json::json!({
        "image_path": IMAGE,
        "target": { "kind": "direct" }
    });
    let restored: Rule = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(restored.match_mode, MatchMode::ExactPath);
    assert_eq!(restored.match_directory, None);
    let serialized = serde_json::to_value(&restored).unwrap();
    assert!(serialized.get("match_mode").is_none());
    assert!(serialized.get("match_directory").is_none());

    // parent_directory steps up and stops before filesystem / share roots.
    assert_eq!(
        parent_directory(r"C:\Tools\codex\app-1.2.3\codex.exe").as_deref(),
        Some(r"C:\Tools\codex\app-1.2.3")
    );
    assert_eq!(
        parent_directory(r"C:\Tools\codex\app-1.2.3").as_deref(),
        Some(r"C:\Tools\codex")
    );
    assert_eq!(parent_directory(r"C:\Tools"), None);
    assert_eq!(parent_directory(r"C:\codex.exe"), None);
    assert_eq!(
        parent_directory("/opt/codex/v1/codex").as_deref(),
        Some("/opt/codex/v1")
    );
    assert_eq!(parent_directory("/opt"), None);
    assert_eq!(
        parent_directory(r"\\server\share\apps\codex.exe").as_deref(),
        Some(r"\\server\share\apps")
    );
    assert_eq!(parent_directory(r"\\server\share\apps"), None);

    // Reject invalid combinations and duplicate matchers across distinct image paths.
    let mut bad_exact_with_dir = binding(TargetKind::Direct);
    bad_exact_with_dir.match_directory = Some(r"C:\Apps".into());
    assert!(validate(&[bad_exact_with_dir]).is_err());

    let missing_dir = Rule {
        image_path: r"C:\Tools\codex\codex.exe".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: None,
        target: Target::default(),
        reject_missing: true,
    };
    assert!(validate(&[missing_dir]).is_err());

    for bad_dir in ["/", r"C:\", r"C:\Tools\", r"\\server\share", r"C:\Tools\.."] {
        let rule = Rule {
            image_path: r"C:\Tools\codex\codex.exe".into(),
            match_mode: MatchMode::DirectoryImage,
            match_directory: Some(bad_dir.into()),
            target: Target::default(),
            reject_missing: true,
        };
        assert!(
            validate(&[rule]).is_err(),
            "expected error for dir {bad_dir}"
        );
    }

    let dup_name_a = Rule {
        image_path: r"C:\Tools\v1\codex.exe".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target::default(),
        reject_missing: true,
    };
    let dup_name_b = Rule {
        image_path: r"D:\Tools\v2\CODEX.EXE".into(),
        match_mode: MatchMode::ProcessName,
        match_directory: None,
        target: Target::default(),
        reject_missing: true,
    };
    assert!(validate(&[dup_name_a, dup_name_b]).is_err());

    let dup_dir_a = Rule {
        image_path: r"C:\Tools\codex\v1\codex.exe".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some(r"C:\Tools\codex".into()),
        target: Target::default(),
        reject_missing: true,
    };
    let dup_dir_b = Rule {
        image_path: r"C:\Tools\codex\v2\Codex.exe".into(),
        match_mode: MatchMode::DirectoryImage,
        match_directory: Some(r"c:\tools\codex".into()),
        target: Target::default(),
        reject_missing: true,
    };
    assert!(validate(&[dup_dir_a, dup_dir_b]).is_err());
}
