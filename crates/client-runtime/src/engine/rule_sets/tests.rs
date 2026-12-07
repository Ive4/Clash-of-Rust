use super::*;

async fn rejected_reload(listener: tokio::net::TcpListener) -> Vec<String> {
    use base64::Engine as _;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut payloads = Vec::new();
    for (method, status, body) in [
        ("GET", 200, r#"{"mode":"rule"}"#),
        ("PUT", 409, "{}"),
        ("PUT", 200, "{}"),
        ("GET", 200, r#"{"version":"fixture"}"#),
    ] {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        socket.read_line(&mut line).await.unwrap();
        assert!(line.starts_with(method), "{line}");
        let mut length = 0;
        loop {
            line.clear();
            socket.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
            if let Some((key, value)) = line.split_once(':')
                && key.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap();
            }
        }
        if length > 0 {
            let mut bytes = vec![0; length];
            socket.read_exact(&mut bytes).await.unwrap();
            let data: Value = serde_json::from_slice(&bytes).unwrap();
            let yaml = base64::engine::general_purpose::STANDARD
                .decode(data["payload"].as_str().unwrap())
                .unwrap();
            payloads.push(String::from_utf8(yaml).unwrap());
        }
        socket.get_mut().write_all(format!("HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
    }
    payloads
}

#[tokio::test]
#[ignore = "requires COR_RULE_SET_TEST_RESOURCES containing the pinned Meow binary"]
async fn rule_set_refresh_pinned_engine_commits_and_recovers() {
    let resources = PathBuf::from(std::env::var_os("COR_RULE_SET_TEST_RESOURCES").unwrap());
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().into()).unwrap();
    let mut engine = super::super::test_support::fixture(store.clone());
    engine.resources = resources;
    let profile = uuid::Uuid::new_v4().to_string();
    engine.profiles.push(Profile {
        id: profile.clone(),
        name: "sample".into(),
        source: "".into(),
        updated: 0,
        usage: None,
        builtin: true,
    });
    let raw = "proxies: []\nrules: ['MATCH,DIRECT']\n";
    std::fs::write(store.profile_path(&profile).unwrap(), raw).unwrap();
    store.save_settings(&engine.settings).unwrap();
    let draft = RuleSetImport {
        id: None,
        label: "Example".into(),
        source: RuleSetSource::LocalSnapshot,
        format: Format::Text,
        behavior: Behavior::Domain,
    };
    let bytes = b"example.test\n";
    let local = tmp.path().join("source.txt");
    std::fs::write(&local, bytes).unwrap();
    let shared = Arc::new(tokio::sync::Mutex::new(engine));
    let id = Engine::acquire_rule_set(
        &shared,
        ControlCommand::RuleSetImport {
            draft: draft.clone(),
            file: Some(local.clone()),
            expected: 0,
        },
        None,
    )
    .await
    .unwrap()
    .id;
    std::fs::remove_file(local).unwrap();
    let mut engine = Arc::try_unwrap(shared).ok().unwrap().into_inner();
    assert_eq!(
        engine.rule_set_preview(id).await.unwrap()["excerpt"],
        "example.test\n"
    );
    let first = Catalog::load(&store.root)
        .unwrap()
        .find(id)
        .unwrap()
        .clone();
    engine
        .bind_rule_sets(
            &profile,
            vec![Binding {
                set_id: id,
                target: "DIRECT".into(),
            }],
            1,
        )
        .await
        .unwrap();
    let before = engine
        .profile_payload(raw, &engine.settings, &profile)
        .unwrap();
    assert!(before.contains(&format!("RULE-SET,cor-set-{},DIRECT", id.0)));
    assert!(engine.remove_rule_set(id, 2).await.is_err());
    let refresh = RuleSetImport {
        id: Some(id),
        ..draft
    };
    let blocked_bytes = b"write-blocked.test";
    let would_be = Catalog::load(&store.root)
        .unwrap()
        .candidate(&refresh, blocked_bytes, 2)
        .unwrap();
    let blocked_path = store.runtime().join(would_be.snapshot_path());
    std::fs::create_dir(&blocked_path).unwrap();
    assert!(
        engine
            .commit_rule_set(refresh.clone(), blocked_bytes, 2)
            .await
            .is_err()
    );
    std::fs::remove_dir(&blocked_path).unwrap();
    assert_eq!(Catalog::load(&store.root).unwrap().generation, 2);
    assert_eq!(first.snapshot_bytes(&store.runtime()).unwrap(), bytes);
    let invalid = RuleSetImport {
        format: Format::Mrs,
        ..refresh.clone()
    };
    assert!(
        engine
            .commit_rule_set(invalid, &[0x28, 0xb5, 0x2f, 0xfd, 0], 2)
            .await
            .is_err()
    );
    assert_eq!(
        before,
        engine
            .profile_payload(raw, &engine.settings, &profile)
            .unwrap()
    );
    assert_eq!(first.snapshot_bytes(&store.runtime()).unwrap(), bytes);
    let shared = Arc::new(tokio::sync::Mutex::new(engine));
    assert!(
        Engine::acquire_rule_set(&shared, ControlCommand::RuleSetRefresh { id }, None)
            .await
            .is_err()
    );
    let catalog = Catalog::load(&store.root).unwrap();
    assert_eq!(catalog.generation, 2);
    assert!(catalog.status[&id].last_error.is_some());
    assert!(catalog.status[&id].last_success_unix.is_some());
    let mut engine = shared.lock().await;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    engine.settings.controller_port = listener.local_addr().unwrap().port();
    engine.settings.active_profile = Some(profile.clone());
    engine.api = Api::new(&engine.settings).unwrap();
    store.save_settings(&engine.settings).unwrap();
    let runtime_path = store.runtime().join("config.yaml");
    std::fs::write(&runtime_path, &before).unwrap();
    let mock = tokio::spawn(rejected_reload(listener));
    // An exited version probe represents an owned process handle without starting networking.
    let mut child = engine
        .validation_command()
        .unwrap()
        .arg("-v")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    child.wait().await.unwrap();
    engine.child = Some(child);
    let error = engine
        .commit_rule_set(refresh.clone(), b"rejected.test", 2)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("409"), "{error:#}");
    let observed = tokio::time::timeout(Duration::from_secs(5), mock)
        .await
        .unwrap()
        .unwrap();
    let key = format!("cor-set-{}", id.0);
    let old = parse_managed_yaml(&before).unwrap();
    let rollback = parse_managed_yaml(&observed[1]).unwrap();
    assert_eq!(
        rollback["rule-providers"][&key],
        old["rule-providers"][&key]
    );
    assert_eq!(rollback["rules"], old["rules"]);
    assert_ne!(
        parse_managed_yaml(&observed[0]).unwrap()["rule-providers"][&key],
        old["rule-providers"][&key]
    );
    assert_eq!(std::fs::read_to_string(&runtime_path).unwrap(), before);
    assert_eq!(Catalog::load(&store.root).unwrap().generation, 2);
    assert_eq!(first.snapshot_bytes(&store.runtime()).unwrap(), bytes);
    engine.child = None;
    engine.private_rule_sets = Some(PrivateRuleSets::capture(&store).unwrap());
    let result = engine
        .commit_rule_set(refresh, b"next.example.test\n", 2)
        .await
        .unwrap();
    assert_eq!(result.id, id);
    assert!(result.last_error.is_none());
    assert!(result.pending_activation);
    assert!(engine.rule_set_list().await.unwrap().status[&id].pending_activation);
    assert_eq!(std::fs::read_to_string(&runtime_path).unwrap(), before);
    assert_eq!(first.snapshot_bytes(&store.runtime()).unwrap(), bytes);
    // The ordinary startup path reads the newly selected revision into the next private snapshot.
    engine.private_rule_sets = Some(PrivateRuleSets::capture(&store).unwrap());
    assert!(!engine.rule_set_list().await.unwrap().status[&id].pending_activation);
    let generated = engine
        .profile_payload(raw, &engine.settings, &profile)
        .unwrap();
    let private = private_snapshot_payload(generated.as_bytes(), &store.runtime()).unwrap();
    assert_ne!(
        parse_managed_yaml(&private).unwrap()["rule-providers"][&key],
        old["rule-providers"][&key]
    );
    assert_eq!(
        engine.rule_set_preview(id).await.unwrap()["excerpt"],
        "next.example.test\n"
    );
    assert_ne!(
        before,
        engine
            .profile_payload(raw, &engine.settings, &profile)
            .unwrap()
    );
    engine.bind_rule_sets(&profile, vec![], 3).await.unwrap();
    engine.remove_rule_set(id, 4).await.unwrap();
    assert!(Catalog::load(&store.root).unwrap().sets.is_empty());
    assert!(
        !engine
            .profile_payload(raw, &engine.settings, &profile)
            .unwrap()
            .contains("cor-set-")
    );
}

#[test]
fn rule_set_refresh_rejects_foreign_destinations_even_on_unbound_profiles() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().into()).unwrap();
    let mut catalog = Catalog::default();
    let bytes = b"example.test";
    let set = catalog
        .candidate(
            &RuleSetImport {
                id: None,
                label: "owned".into(),
                format: Format::Text,
                behavior: Behavior::Domain,
                source: RuleSetSource::LocalSnapshot,
            },
            bytes,
            0,
        )
        .unwrap();
    set.install_snapshot(&store.runtime(), bytes).unwrap();
    let snapshot = store.runtime().join(set.snapshot_path());
    let alias = store.runtime().join("alias.txt");
    std::fs::hard_link(&snapshot, &alias).unwrap();
    catalog.select(set.clone(), 1).unwrap();
    let profile = "unbound";
    let paths = [
        snapshot.to_string_lossy().to_string(),
        String::from("alias.txt"),
        format!(
            "./rule-sets/./{}",
            snapshot.file_name().unwrap().to_str().unwrap()
        ),
    ];
    for path in paths {
        let raw =
            format!("proxies: []\nproxy-providers:\n  foreign: {{type: http, path: '{path}'}}");
        assert!(
            Engine::profile_payload_with_catalog(
                &store,
                &raw,
                &Settings::default(),
                profile,
                true,
                None,
                &catalog
            )
            .is_err(),
            "{raw}"
        );
    }
    let raw = format!(
        "proxies: []\nrule-providers:\n  foreign: {{type: inline, path: '{}', behavior: domain, payload: ['example.test']}}",
        set.snapshot_path()
    );
    assert!(
        Engine::profile_payload_with_catalog(
            &store,
            &raw,
            &Settings::default(),
            profile,
            true,
            None,
            &catalog
        )
        .is_ok()
    );
    catalog.bindings.insert(
        profile.into(),
        vec![Binding {
            set_id: set.id,
            target: "DIRECT".into(),
        }],
    );
    let yaml = "proxies: []\ndns: {enable: true, nameserver: [1.1.1.1], nameserver-policy: {first.test: 1.1.1.1, second.test: 8.8.8.8}}\nrule-providers:\n  '<<': {type: inline, behavior: domain, payload: ['example.test']}\nrules: ['RULE-SET,<<,DIRECT','MATCH,DIRECT']";
    let emitted = Engine::profile_payload_with_catalog(
        &store,
        yaml,
        &Settings {
            dns_override: false,
            ..Settings::default()
        },
        profile,
        true,
        None,
        &catalog,
    )
    .unwrap();
    let actual = parse_managed_yaml(&emitted).unwrap();
    let private = private_snapshot_payload(emitted.as_bytes(), &store.runtime()).unwrap();
    let private = parse_managed_yaml(&private).unwrap();
    assert_eq!(private["rule-providers"]["<<"]["type"], "inline");
    assert_eq!(private["rules"], actual["rules"]);
    let order: Vec<_> = private["dns"]["nameserver-policy"]
        .as_mapping()
        .unwrap()
        .keys()
        .map(|key| key.as_str().unwrap())
        .collect();
    assert_eq!(order, ["first.test", "second.test"]);
    assert_eq!(actual["rule-providers"]["<<"]["type"], "inline");
    assert_eq!(actual["rules"][0], "RULE-SET,<<,DIRECT");
    catalog
        .protect_paths(actual.as_mapping().unwrap(), &store.runtime(), profile)
        .unwrap();
}
