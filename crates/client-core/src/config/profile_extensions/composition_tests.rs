use super::{
    ExtensionMode, ProfileExtension, ScriptApproval, StandardExtension,
    validate_profile_extension_references,
};
use crate::config::{Settings, Store, overrides::GlobalOverride, runtime_config_with_override};
use crate::rule_manager::{CustomRule, ProfileRules};
use serde_json::json;
use std::collections::BTreeMap;
use uuid::Uuid;

const ORIGINAL: &str = "proxies: [{name: First, type: socks5, server: 192.0.2.1, port: 1080}]\n\
    rules: ['MATCH,First']\n";

fn approved_extension() -> ProfileExtension {
    ProfileExtension {
        mode: ExtensionMode::Combined,
        standard: StandardExtension {
            rename: BTreeMap::from([("From Script".into(), "Final".into())]),
            ..Default::default()
        },
        script: Some(ScriptApproval {
            script_id: Uuid::new_v4(),
            content_sha256: "a".repeat(64),
        }),
        ..Default::default()
    }
}

fn scripted() -> serde_json::Value {
    json!({
        "proxies": [{"name": "From Script", "type": "socks5", "server": "192.0.2.1", "port": 1080}],
        "rules": ["MATCH,From Script"]
    })
}

#[test]
fn combined_extension_preview_matches_committed_runtime() {
    let prepared = approved_extension()
        .compose(ORIGINAL, Some(&scripted()))
        .unwrap();
    let settings = Settings::default();
    let rules = ProfileRules {
        custom: vec![CustomRule {
            id: Uuid::new_v4().to_string(),
            rule: "DOMAIN,app.example.test,Final".into(),
            enabled: true,
        }],
        ..Default::default()
    };
    let over =
        GlobalOverride::parse("prepend-rules:\n  - DOMAIN,lan.example.test,DIRECT\n").unwrap();
    let rendered =
        runtime_config_with_override(&prepared, &settings, Some(&rules), false, Some(&over))
            .unwrap();
    let actual = yaml_serde::from_str::<yaml_serde::Value>(&rendered).unwrap();
    assert_eq!(
        actual["rules"][0].as_str(),
        Some("DOMAIN,lan.example.test,DIRECT")
    );
    assert_eq!(
        actual["rules"][1].as_str(),
        Some("DOMAIN,app.example.test,Final")
    );
    assert_eq!(actual["rules"][2].as_str(), Some("MATCH,Final"));
    assert_eq!(actual["proxies"][0]["name"].as_str(), Some("Final"));
}

#[test]
fn script_cannot_leave_a_protected_outbound_reference_dangling() {
    let raw =
        format!("{ORIGINAL}dns:\n  nameserver: ['https://resolver.example.test/dns#First']\n");
    let draft = approved_extension();
    let mut output = scripted();
    output["dns"] = draft.script_input(&raw).unwrap()["dns"].clone();
    let error = draft.compose(&raw, Some(&output)).unwrap_err();
    assert!(error.to_string().contains("dns.nameserver"), "{error:#}");
}

#[test]
fn empty_extension_preserves_the_exact_source() {
    assert_eq!(
        ProfileExtension::default().compose(ORIGINAL, None).unwrap(),
        ORIGINAL,
    );
}

#[test]
fn layered_rules_cannot_keep_a_removed_static_policy() {
    let settings = Settings::default();
    let source = approved_extension()
        .compose(ORIGINAL, Some(&scripted()))
        .unwrap();
    let rules = ProfileRules {
        custom: vec![CustomRule {
            id: Uuid::new_v4().to_string(),
            rule: "DOMAIN,local.example.test,First".into(),
            enabled: true,
        }],
        ..Default::default()
    };
    let effective =
        runtime_config_with_override(&source, &settings, Some(&rules), false, None).unwrap();
    let failure = validate_profile_extension_references(ORIGINAL, &effective).unwrap_err();
    assert!(failure.to_string().contains("rules[1]"), "{failure:#}");
}

#[test]
fn cold_profile_reads_a_bound_artifact_without_restarting_the_script() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().into()).unwrap();
    let id = Uuid::new_v4().to_string();
    let draft = approved_extension();
    let source = draft.compose(ORIGINAL, Some(&scripted())).unwrap();
    let extension = store
        .persist_profile_extension(&id, ORIGINAL, draft, &source, BTreeMap::new())
        .unwrap();
    let mut settings = Settings::default();
    settings
        .profile_extensions
        .insert(id.clone(), std::sync::Arc::new(extension));
    store.save_settings(&settings).unwrap();
    let settings = store.read_settings().unwrap();
    assert_eq!(
        store
            .profile_extension_source(&id, ORIGINAL, &settings)
            .unwrap(),
        source
    );
    assert!(
        store
            .profile_extension_source(&id, &format!("{ORIGINAL}# new version"), &settings)
            .is_err()
    );
    let artifact = std::fs::read_dir(root.path().join("profile-extensions"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::write(artifact, ORIGINAL).unwrap();
    assert!(
        store
            .profile_extension_source(&id, ORIGINAL, &settings)
            .is_err()
    );
}
