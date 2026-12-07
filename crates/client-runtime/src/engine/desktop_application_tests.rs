use super::*;
use crate::control::{
    DesktopApplicationRulesChange as Change, DesktopApplicationRulesStatus as Status,
};
use clash_client_core::{
    application_rules::{Target, TargetKind},
    desktop_application_rules::Rule,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use yaml_serde::Value as Yaml;

const RAW: &str = "proxies: [{name: Leaf, type: socks5, server: 192.0.2.1, port: 1080}]\nrules: ['MATCH,DIRECT']\nlocal-application-rules: [untrusted]\n";

fn reject(path: String) -> Rule {
    Rule {
        image_path: path,
        target: Target {
            kind: TargetKind::Reject,
            ..Target::default()
        },
        reject_missing: true,
    }
}

fn fixture() -> (tempfile::TempDir, Engine, String) {
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().into()).unwrap();
    let mut engine = test_support::fixture(store);
    let id = uuid::Uuid::new_v4().to_string();
    engine.profiles.push(Profile {
        id: id.clone(),
        name: "fixture".into(),
        source: "fixture.yaml".into(),
        updated: 0,
        usage: None,
        builtin: false,
    });
    std::fs::write(engine.store.profile_path(&id).unwrap(), RAW).unwrap();
    engine.settings.active_profile = Some(id.clone());
    engine.settings.proxy_mode = ProxyMode::Tun;
    engine.settings.run_mode = "rule".into();
    engine.settings.desktop_application_rules.insert(
        id.clone(),
        Arc::new(vec![reject("/missing/Browser".into())]),
    );
    engine.store.save_settings(&engine.settings).unwrap();
    (root, engine, id)
}

struct Controller {
    yaml: Yaml,
    reject_next: bool,
    reloads: usize,
}

async fn attach(engine: &mut Engine, id: &str) -> Arc<Mutex<Controller>> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    engine.settings.controller_port = listener.local_addr().unwrap().port();
    engine.api = Api::new(&engine.settings).unwrap();
    engine.test_desktop = Some(test_support::DesktopController {
        qualified: true,
        running: true,
        validate: |yaml| {
            let config: Yaml = yaml_serde::from_str(yaml)?;
            ensure!(
                config["mixed-port"].is_number() && config["rules"].is_sequence(),
                "invalid runtime"
            );
            Ok(())
        },
    });
    let payload = engine.profile_payload(RAW, &engine.settings, id).unwrap();
    let yaml = live_yaml(payload.selected("rule", true), "rule", true).unwrap();
    std::fs::write(engine.store.runtime().join("config.yaml"), &yaml).unwrap();
    engine.store.save_settings(&engine.settings).unwrap();
    let state = Arc::new(Mutex::new(Controller {
        yaml: yaml_serde::from_str(&yaml).unwrap(),
        reject_next: false,
        reloads: 0,
    }));
    let server = state.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut stream = BufReader::new(stream);
            let mut request = String::new();
            stream.read_line(&mut request).await.unwrap();
            let mut length = 0;
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap() == 0 || line.trim().is_empty() {
                    break;
                }
                if let Some(length_text) = line.to_ascii_lowercase().strip_prefix("content-length:")
                {
                    length = length_text.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await.unwrap();
            let (status, body) = {
                let mut state = server.lock().unwrap();
                if request.starts_with("PUT /configs?force=false ") {
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    use base64::Engine as _;
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(body["payload"].as_str().unwrap())
                        .unwrap();
                    state.yaml = yaml_serde::from_slice(&decoded).unwrap();
                    state.reloads += 1;
                    if std::mem::take(&mut state.reject_next) {
                        ("400 Bad Request", Value::Null)
                    } else {
                        ("200 OK", Value::Null)
                    }
                } else if request.starts_with("PATCH /configs ") {
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    if let Some(mode) = body["mode"].as_str() {
                        state.yaml["mode"] = mode.into();
                    }
                    if let Some(tun) = body["tun"]["enable"].as_bool() {
                        state.yaml["tun"]["enable"] = tun.into();
                    }
                    ("200 OK", Value::Null)
                } else if request.starts_with("GET /configs ") {
                    (
                        "200 OK",
                        json!({"mode": state.yaml["mode"], "tun": state.yaml["tun"]}),
                    )
                } else if request.starts_with("GET /proxies ") {
                    ("200 OK", json!({"proxies":{}}))
                } else if request.starts_with("GET /dns/query?") {
                    (
                        "200 OK",
                        json!({"Status":0,"Answer":[{"type":1,"data":"192.0.2.1"}]}),
                    )
                } else if request.starts_with("DELETE /connections ")
                    || request.starts_with("GET /logs?")
                {
                    ("200 OK", Value::Null)
                } else if request.starts_with("GET /connections ") {
                    ("200 OK", json!({"connections":[]}))
                } else if request.starts_with("GET /version ") {
                    ("200 OK", json!({"version":"fixture"}))
                } else {
                    panic!("unexpected controller request {request}");
                }
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.to_string().len()
            );
            stream
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
        }
    });
    state
}

#[tokio::test]
async fn desktop_application_rules_save_is_transactional() {
    let (root, mut engine, id) = fixture();
    let initial = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(initial.status, Status::Unqualified);
    assert!(initial.applied_rules_revision.is_none());
    let image = root.path().join("Mixed Case,App.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &image).unwrap();
    let change = Change {
        profile: id.clone(),
        expected_source_digest: initial.source_digest,
        expected_rules_revision: initial.rules_revision.clone(),
        rules: vec![reject(image.to_str().unwrap().into())],
    };
    assert!(
        engine
            .save_desktop_application_rules(change.clone())
            .await
            .is_err()
    );
    let controller = attach(&mut engine, &id).await;
    let old = engine.settings.clone();
    let old_runtime = controller.lock().unwrap().yaml.clone();
    for stale in [
        Change {
            expected_source_digest: "stale".into(),
            ..change.clone()
        },
        Change {
            expected_rules_revision: "stale".into(),
            ..change.clone()
        },
        Change {
            rules: vec![reject(
                root.path().join("missing.exe").to_str().unwrap().into(),
            )],
            ..change.clone()
        },
    ] {
        assert!(engine.save_desktop_application_rules(stale).await.is_err());
        assert_eq!(engine.store.read_settings().unwrap(), old);
        assert_eq!(controller.lock().unwrap().reloads, 0);
    }
    controller.lock().unwrap().reject_next = true;
    assert!(
        engine
            .save_desktop_application_rules(change.clone())
            .await
            .is_err()
    );
    assert_eq!(engine.store.read_settings().unwrap(), old);
    assert_eq!(engine.settings, old);
    assert_eq!(controller.lock().unwrap().yaml, old_runtime);
    assert_eq!(controller.lock().unwrap().reloads, 2);
    engine.save_desktop_application_rules(change).await.unwrap();
    let doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(doc.status, Status::Applied);
    assert_eq!(
        doc.applied_rules_revision.as_ref(),
        Some(&doc.rules_revision)
    );
    assert_ne!(doc.rules_revision, initial.rules_revision);
    assert!(doc.rules[0].image_path.ends_with("Mixed Case,App.exe"));
    #[cfg(windows)]
    assert!(!doc.rules[0].image_path.starts_with(r"\\?\"));
    assert!(
        controller.lock().unwrap().yaml["local-application-rules"][0]
            .as_str()
            .unwrap()
            .contains(r"Mixed Case\x{2c}App")
    );
    let mut stale = old;
    stale.desktop_application_rules.clear();
    stale.text_scale = 125;
    engine.save_settings(stale).await.unwrap();
    assert_eq!(
        *engine
            .store
            .read_settings()
            .unwrap()
            .desktop_application_rules[&id],
        doc.rules
    );
    engine.test_desktop.as_mut().unwrap().running = false;
    engine.settings.proxy_mode = ProxyMode::Off;
    engine.test_desktop.as_mut().unwrap().validate = |yaml| {
        ensure!(
            !yaml.contains("local-application-rules:"),
            "fixture rejected managed config"
        );
        Ok(())
    };
    let mut direct = doc.rules.clone();
    direct[0].target.kind = TargetKind::Direct;
    let staged = Change {
        profile: id.clone(),
        expected_source_digest: doc.source_digest.clone(),
        expected_rules_revision: doc.rules_revision.clone(),
        rules: direct,
    };
    let failure = engine
        .save_desktop_application_rules(staged.clone())
        .await
        .unwrap_err();
    assert!(
        failure
            .to_string()
            .contains("fixture rejected managed config")
    );
    assert_eq!(
        *engine
            .store
            .read_settings()
            .unwrap()
            .desktop_application_rules[&id],
        doc.rules
    );
    engine.test_desktop.as_mut().unwrap().validate = |_| Ok(());
    let applied_before_stop = controller.lock().unwrap().yaml.clone();
    engine.save_desktop_application_rules(staged).await.unwrap();
    let doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(doc.status, Status::Stopped);
    assert!(doc.applied_rules_revision.is_none());
    assert_eq!(doc.rules[0].target.kind, TargetKind::Direct);
    assert_eq!(controller.lock().unwrap().yaml, applied_before_stop);
    std::fs::remove_file(image).unwrap();
    engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: doc.source_digest,
            expected_rules_revision: doc.rules_revision,
            rules: vec![],
        })
        .await
        .unwrap();
    let doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert!(doc.rules.is_empty() && doc.applied_rules_revision.is_none());
    assert_eq!(doc.status, Status::Stopped);
}

#[tokio::test]
async fn desktop_application_rules_follow_engine_lifecycle() {
    let (_root, mut engine, id) = fixture();
    let payload = engine.profile_payload(RAW, &engine.settings, &id).unwrap();
    let config: Yaml = yaml_serde::from_str(payload.preview(&engine.settings)).unwrap();
    assert!(config["local-application-rules"].is_null());
    assert_eq!(config["find-process-mode"].as_str(), Some("off"));
    assert_eq!(config["tun"]["enable"].as_bool(), Some(false));
    let controller = attach(&mut engine, &id).await;
    let has_table = || controller.lock().unwrap().yaml["local-application-rules"].is_sequence();
    let payload = engine.profile_payload(RAW, &engine.settings, &id).unwrap();
    assert!(!payload.ordinary.contains("local-application-rules:"));
    assert!(
        engine
            .effective_config()
            .unwrap()
            .contains("local-application-rules:")
    );
    engine.select_mode("global").await.unwrap();
    assert!(!has_table());
    assert_eq!(
        engine
            .desktop_application_rules_document(&id)
            .await
            .unwrap()
            .status,
        Status::RuleModeRequired
    );
    engine.select_mode("rule").await.unwrap();
    assert!(has_table());
    set_fixture_tun(&engine, false).await;
    assert!(!has_table());
    assert_eq!(
        engine
            .desktop_application_rules_document(&id)
            .await
            .unwrap()
            .status,
        Status::TunRequired
    );
    set_fixture_tun(&engine, true).await;
    assert!(has_table());
    let other = uuid::Uuid::new_v4().to_string();
    engine
        .import_content(
            "other".into(),
            "other.yaml".into(),
            Some(other.clone()),
            DownloadedSubscription {
                raw: RAW.into(),
                usage: None,
                name: None,
            },
        )
        .await
        .unwrap();
    engine.activate(other.clone()).await.unwrap();
    assert!(!has_table());
    assert_eq!(
        engine
            .desktop_application_rules_document(&id)
            .await
            .unwrap()
            .status,
        Status::InactiveProfile
    );
    let mut inactive = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    inactive.rules[0].target.kind = TargetKind::Direct;
    let reloads = controller.lock().unwrap().reloads;
    engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: inactive.source_digest,
            expected_rules_revision: inactive.rules_revision,
            rules: inactive.rules,
        })
        .await
        .unwrap();
    let inactive = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_eq!(inactive.profile, id);
    assert_eq!(inactive.status, Status::InactiveProfile);
    assert!(inactive.applied_rules_revision.is_none());
    assert_eq!(controller.lock().unwrap().reloads, reloads);
    engine.activate(id.clone()).await.unwrap();
    assert!(has_table());
    let doc = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    let leaf = doc
        .targets
        .iter()
        .find(|target| target.name == "Leaf")
        .unwrap()
        .clone();
    let mut bound = doc.rules.clone();
    bound[0].target = leaf.clone();
    engine
        .save_desktop_application_rules(Change {
            profile: id.clone(),
            expected_source_digest: doc.source_digest.clone(),
            expected_rules_revision: doc.rules_revision.clone(),
            rules: bound,
        })
        .await
        .unwrap();
    let fresh = RAW
        .replace("MATCH,DIRECT", "MATCH,REJECT")
        .replace("Leaf", "Other Leaf");
    engine
        .import_content(
            "updated".into(),
            "fixture.yaml".into(),
            Some(id.clone()),
            DownloadedSubscription {
                raw: fresh,
                usage: None,
                name: None,
            },
        )
        .await
        .unwrap();
    assert!(has_table());
    let refreshed = engine
        .desktop_application_rules_document(&id)
        .await
        .unwrap();
    assert_ne!(refreshed.source_digest, doc.source_digest);
    assert_eq!(refreshed.rules[0].target, leaf);
    assert!(!refreshed.targets.contains(&leaf));
    assert!(
        controller.lock().unwrap().yaml["local-application-rules"][0]
            .as_str()
            .unwrap()
            .ends_with(",REJECT")
    );
    let mut protected = engine.settings.clone();
    use crate::claude_check::protection::{Previous, Protection};
    protected.claude_protection = Some(Arc::new(Protection::new(
        id.clone(),
        "node".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Tun,
            selectors: vec![],
        },
    )));
    let payload = engine.profile_payload(RAW, &protected, &id).unwrap();
    assert!(
        !payload
            .selected("rule", true)
            .contains("local-application-rules:")
    );
    assert!(
        engine
            .profile_payload(RAW, &engine.settings, &id)
            .unwrap()
            .selected("rule", true)
            .contains("local-application-rules:")
    );
    #[cfg(windows)]
    {
        // The fake core represents an already-authorized Windows TUN service.
        // Off/TUN transitions use its loopback API. The temp store has no OS proxy journal.
        engine.windows_tun = true;
        engine
            .apply_claude_protection(protected.claude_protection, None)
            .await
            .unwrap();
        engine.protection_guard = None;
        assert!(!has_table());
        assert_eq!(
            engine
                .desktop_application_rules_document(&id)
                .await
                .unwrap()
                .status,
            Status::Protected
        );
        assert!(
            engine
                .save_desktop_application_rules(Change {
                    profile: id.clone(),
                    expected_source_digest: refreshed.source_digest,
                    expected_rules_revision: refreshed.rules_revision.clone(),
                    rules: vec![]
                })
                .await
                .is_err()
        );
        engine.claude_protection(false).await.unwrap();
        assert!(has_table());
        assert_eq!(
            engine
                .desktop_application_rules_document(&id)
                .await
                .unwrap()
                .applied_rules_revision,
            Some(refreshed.rules_revision)
        );
    }
    engine
        .profiles
        .iter_mut()
        .find(|p| p.id == other)
        .unwrap()
        .builtin = true;
    engine.delete_profile(&id).await.unwrap();
    assert!(!has_table());
    assert_eq!(engine.settings.active_profile, Some(other));
    assert!(
        !engine
            .store
            .read_settings()
            .unwrap()
            .desktop_application_rules
            .contains_key(&id)
    );
}

async fn set_fixture_tun(engine: &Engine, enabled: bool) {
    // On Windows this entry talks only to the fake core. Unix additionally
    // inspects native TUN permissions or changes host DNS at this boundary.
    #[cfg(windows)]
    engine.set_tun_state(enabled).await.unwrap();
    #[cfg(not(windows))]
    {
        let current: ConfigStatus = engine.api.get("configs").await.unwrap();
        assert!(
            engine
                .transition_application_ingress(&current, "rule", enabled)
                .await
                .unwrap()
        );
    }
}

#[tokio::test]
async fn desktop_application_rules_runtime_source_uses_the_saved_or_applied_candidate() {
    let (_root, mut engine, id) = fixture();
    let _core = attach(&mut engine, &id).await;
    engine.test_desktop.as_mut().unwrap().running = false;
    let shared = Arc::new(tokio::sync::Mutex::new(engine));
    let request = source_view::Request {
        profile: id,
        view: source_view::View::Runtime,
        show_credentials: false,
        position: source_view::Position::From(0),
        revision: None,
    };
    let saved = Engine::subscription_source(&shared, request.clone(), None)
        .await
        .unwrap();
    assert!(!saved.applied && saved.text.contains("local-application-rules:"));
    {
        let mut engine = shared.lock().await;
        engine.settings.proxy_mode = ProxyMode::System;
    }
    let saved = Engine::subscription_source(&shared, request.clone(), None)
        .await
        .unwrap();
    assert!(!saved.applied && !saved.text.contains("local-application-rules:"));
    shared.lock().await.test_desktop.as_mut().unwrap().running = true;
    let live = Engine::subscription_source(&shared, request, None)
        .await
        .unwrap();
    assert!(live.applied && live.text.contains("local-application-rules:"));
}
