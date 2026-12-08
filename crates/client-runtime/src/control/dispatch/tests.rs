use super::*;
use crate::claude_check::protection::{Previous, Protection};
use crate::config::Store;

#[tokio::test]
async fn protection_transition_cannot_overlap_a_login_service_change() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().into()).unwrap();
    let mut engine = crate::engine::test_support::fixture(store.clone());
    let service = store.protection_transition_lock().unwrap();
    let error = engine.claude_protection(true).await.unwrap_err();
    assert!(error.to_string().contains("登录自启动"));
    assert!(engine.settings.claude_protection.is_none());
    drop(service);
    assert!(store.protection_transition_lock().is_ok());
}

#[tokio::test]
async fn protected_measurement_cannot_start_a_stopped_core() {
    let root = tempfile::tempdir().unwrap();
    let mut engine = crate::engine::test_support::fixture(Store::at(root.path().into()).unwrap());
    engine.settings.claude_protection = Some(Arc::new(Protection::new(
        uuid::Uuid::new_v4().to_string(),
        "fixture".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: Default::default(),
        },
    )));
    engine.settings.active_profile = engine
        .settings
        .claude_protection
        .as_ref()
        .map(|protection| protection.profile_id.clone());
    let settings = serde_json::to_value(&engine.settings).unwrap();
    let shared = Arc::new(Mutex::new(engine));
    for command in [
        Command::Delay {
            name: None,
            group: false,
        },
        Command::Delay {
            name: Some("fixture".into()),
            group: true,
        },
        Command::Delay {
            name: Some("fixture".into()),
            group: false,
        },
    ] {
        let error = execute(&shared, command, Owner::Daemon, None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Claude 保护"), "{error:#}");
        let engine = shared.lock().await;
        assert!(!engine.running());
        assert_eq!(serde_json::to_value(&engine.settings).unwrap(), settings);
        assert!(!engine.store.runtime().join("config.yaml").exists());
        assert_eq!(engine.view_revision(), 0);
    }
    assert!(matches!(
        execute(&shared, Command::RecoverUnreachable, Owner::Daemon, None)
            .await
            .unwrap(),
        Payload::Json(Value::Null)
    ));
    let Payload::Json(meta) = execute(&shared, Command::Meta, Owner::Daemon, None)
        .await
        .unwrap()
    else {
        panic!("metadata command must return a JSON payload");
    };
    assert!(meta["settings"]["claude_protection"].is_object());
}

#[tokio::test]
async fn protected_display_patch_persists_without_starting_or_changing_protection() {
    let root = tempfile::tempdir().unwrap();
    let mut engine = crate::engine::test_support::fixture(Store::at(root.path().into()).unwrap());
    let profile = uuid::Uuid::new_v4().to_string();
    engine.settings.active_profile = Some(profile.clone());
    engine.settings.claude_protection = Some(Arc::new(Protection::new(
        profile,
        "fixture".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: Default::default(),
        },
    )));
    let protection = engine.settings.claude_protection.clone();
    let shared = Arc::new(Mutex::new(engine));
    execute(
        &shared,
        Command::ConfigSet {
            key: "accent_color".into(),
            value: json!("blue"),
        },
        Owner::Daemon,
        None,
    )
    .await
    .unwrap();
    execute(
        &shared,
        Command::ConfigSet {
            key: "tui_node_sort".into(),
            value: json!("name"),
        },
        Owner::Daemon,
        None,
    )
    .await
    .unwrap();
    execute(
        &shared,
        Command::ConfigSet {
            key: "language".into(),
            value: json!("en"),
        },
        Owner::Daemon,
        None,
    )
    .await
    .unwrap();
    execute(
        &shared,
        Command::ConfigSet {
            key: "proxy_groups_paginated".into(),
            value: json!(true),
        },
        Owner::Daemon,
        None,
    )
    .await
    .unwrap();
    let settings = {
        let engine = shared.lock().await;
        assert!(!engine.running());
        assert!(engine.store.load_settings().unwrap().proxy_groups_paginated);
        assert_eq!(engine.settings.claude_protection, protection);
        assert_eq!(
            engine.store.load_settings().unwrap().accent_color,
            crate::config::AccentColor::Blue
        );
        assert_eq!(
            engine.store.load_settings().unwrap().tui_node_sort,
            clash_client_core::proxy_order::NodeSort::Name
        );
        assert_eq!(
            engine.store.load_settings().unwrap().language,
            clash_client_core::config::LanguagePreference::English
        );
        assert!(!engine.store.runtime().join("config.yaml").exists());
        engine.settings.clone()
    };
    let mut mixed = settings.clone();
    mixed.text_scale = 125;
    mixed.ipv6 = !mixed.ipv6;
    let error = execute(
        &shared,
        Command::Settings {
            settings: mixed,
            expected: None,
        },
        Owner::Daemon,
        None,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("Claude 保护"));
    let engine = shared.lock().await;
    assert_eq!(engine.settings, settings);
    assert_eq!(engine.store.load_settings().unwrap(), settings);
}

#[tokio::test]
async fn desktop_application_rules_wire_defaults_and_general_settings_conflicts() {
    use clash_client_core::desktop_application_rules::Rule;
    let root = tempfile::tempdir().unwrap();
    let mut engine = crate::engine::test_support::fixture(Store::at(root.path().into()).unwrap());
    let id = uuid::Uuid::new_v4().to_string();
    let rule = Rule {
        image_path: "/opt/Desktop/App".into(),
        target: Default::default(),
        reject_missing: true,
    };
    let legacy_settings = serde_json::to_value(&engine.settings).unwrap();
    engine
        .settings
        .desktop_application_rules
        .insert(id.clone(), Arc::new(vec![rule.clone()]));
    engine.store.save_settings(&engine.settings).unwrap();
    let mut legacy_meta = serde_json::to_value(meta(&engine, Owner::Daemon).unwrap()).unwrap();
    assert_eq!(legacy_meta["desktop_application_rules_document"], true);
    legacy_meta
        .as_object_mut()
        .unwrap()
        .remove("desktop_application_rules_document");
    legacy_meta["settings"]
        .as_object_mut()
        .unwrap()
        .remove("desktop_application_rules");
    let old: Meta = serde_json::from_value(legacy_meta).unwrap();
    assert!(!old.desktop_application_rules_document);
    assert!(old.settings.desktop_application_rules.is_empty());

    let shared = Arc::new(Mutex::new(engine));
    let mut changed: Settings = serde_json::from_value(legacy_settings.clone()).unwrap();
    changed.text_scale = 125;
    let patch = Command::Settings {
        settings: changed,
        expected: Some(legacy_settings),
    };
    execute(&shared, patch.clone(), Owner::Gui, None)
        .await
        .unwrap();
    assert!(execute(&shared, patch, Owner::Gui, None).await.is_err());
    let engine = shared.lock().await;
    assert_eq!(engine.settings.text_scale, 125);
    assert_eq!(
        engine
            .store
            .read_settings()
            .unwrap()
            .desktop_application_rules[&id]
            .as_ref(),
        &[rule]
    );
}

#[tokio::test]
async fn application_capture_daemon_exposes_a_backward_compatible_snapshot() {
    #[derive(serde::Deserialize)]
    struct LegacyMeta {
        desktop_application_rules_document: bool,
        view_revision: u64,
        settings: StoreSettings,
        profiles: Vec<crate::config::Profile>,
        geo: crate::assets::GeoManifest,
        running: bool,
        version: String,
        owner: Owner,
        executable: std::path::PathBuf,
    }
    #[derive(serde::Deserialize)]
    struct StoreSettings {
        proxy_mode: ProxyMode,
    }

    let root = tempfile::tempdir().unwrap();
    let store = crate::config::Store::at(root.path().into()).unwrap();
    let engine = Arc::new(Mutex::new(crate::engine::test_support::fixture(store)));
    let request = serde_json::from_str(r#"{"command":"meta"}"#).unwrap();
    let reply = execute(&engine, request, Owner::Daemon, None)
        .await
        .unwrap();
    let Payload::Json(reply) = reply else {
        panic!("expected a JSON control reply");
    };
    assert_eq!(reply["settings"]["proxy_mode"], "off");
    assert_eq!(
        reply["application_capture"]["snapshot"]["saved"]["mode"],
        "all"
    );
    assert!(reply["application_capture"]["snapshot"]["applied"].is_null());
    assert_eq!(reply["application_capture"]["status"], "unavailable");
    let previous: LegacyMeta = serde_json::from_value(reply.clone()).unwrap();
    assert!(previous.desktop_application_rules_document);
    assert_eq!(previous.view_revision, 0);
    assert_eq!(previous.settings.proxy_mode, ProxyMode::Off);
    assert!(previous.profiles.is_empty());
    assert_eq!(previous.geo.version, "fixture");
    assert!(!previous.running);
    assert!(!previous.version.is_empty());
    assert_eq!(previous.owner, Owner::Daemon);
    assert!(previous.executable.is_absolute());

    let mut reply = reply;
    reply.as_object_mut().unwrap().remove("application_capture");
    let restored: Meta = serde_json::from_value(reply).unwrap();
    assert!(restored.application_capture.is_none());
}
