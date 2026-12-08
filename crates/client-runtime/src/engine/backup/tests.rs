use super::super::*;
use crate::config::backup::{PortableProfile, PortableSettings, PortableSnapshot, RestoreScope};
use base64::Engine as _;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::test]
#[ignore = "requires COR_BACKUP_TEST_RESOURCES containing the pinned Meow binary"]
async fn restore_preview_and_commit_preserve_old_state_on_failure() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("state")).unwrap();
    let mut engine = test_support::fixture(store.clone());
    engine.resources = std::env::var_os("COR_BACKUP_TEST_RESOURCES")
        .unwrap()
        .into();
    let old_id = uuid::Uuid::new_v4().to_string();
    let new_id = uuid::Uuid::new_v4().to_string();
    engine.settings.active_profile = Some(old_id.clone());
    let old = "proxies: []\nrules: ['MATCH,DIRECT']\n";
    let restored = "proxies: []\nrules: ['DOMAIN,backup.example.test,DIRECT','MATCH,DIRECT']\n";
    engine.profiles.push(Profile {
        id: old_id.clone(),
        name: "测试订阅".into(),
        source: "https://old.example.test/profile".into(),
        updated: 0,
        usage: None,
        builtin: false,
    });
    let old_path = store.profile_path(&old_id).unwrap();
    let new_path = store.profile_path(&new_id).unwrap();
    std::fs::write(&old_path, old).unwrap();
    store.save_profiles(&engine.profiles).unwrap();
    store.save_settings(&engine.settings).unwrap();
    let base_settings = engine.settings.clone();
    let mut portable = PortableSettings::from(&base_settings);
    portable.ipv6 = !base_settings.ipv6;
    let mut snapshot = PortableSnapshot {
        profiles: [old_id.clone(), new_id.clone()]
            .map(|id| PortableProfile {
                profile_id: id,
                name: "测试订阅".into(),
                remote_url: None,
                source_yaml: restored.into(),
                rules: None,
            })
            .into(),
        settings: Some(portable),
        global_override: None,
    };

    snapshot.profiles[1].source_yaml =
        "proxies: [{name: dummy, type: INVALID-BACKUP, server: 127.0.0.1, port: 80}]\n".into();
    assert!(
        engine
            .prepare_restore(snapshot.clone(), RestoreScope::ProfilesOnly)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&old_path).unwrap(), old);
    assert!(!new_path.exists());
    snapshot.profiles[1].source_yaml = restored.into();

    let preview = engine
        .prepare_restore(snapshot.clone(), RestoreScope::ProfilesOnly)
        .await
        .unwrap();
    assert_eq!(
        (preview.profiles_to_add, preview.profiles_to_update),
        (1, 1)
    );
    assert_eq!(preview.renamed, ["测试订阅 (2)"]);
    assert_eq!(std::fs::read_to_string(&old_path).unwrap(), old);
    assert!(!new_path.exists());
    std::fs::write(&old_path, format!("#{old}")).unwrap();
    assert!(
        engine
            .apply_restore(preview.ticket, preview.base_revision)
            .await
            .is_err()
    );
    assert_eq!(
        std::fs::read_to_string(&old_path).unwrap(),
        format!("#{old}")
    );
    assert!(!new_path.exists());
    std::fs::write(&old_path, old).unwrap();

    let preview = engine
        .prepare_restore(snapshot.clone(), RestoreScope::ProfilesOnly)
        .await
        .unwrap();
    engine.invalidate_views();
    assert!(
        engine
            .apply_restore(preview.ticket, preview.base_revision)
            .await
            .is_err()
    );
    let preview = engine
        .prepare_restore(snapshot.clone(), RestoreScope::ProfilesOnly)
        .await
        .unwrap();
    engine
        .apply_restore(preview.ticket, preview.base_revision)
        .await
        .unwrap();
    assert_eq!(engine.settings, base_settings);
    assert_eq!(store.load_settings().unwrap(), base_settings);
    assert_eq!(std::fs::read_to_string(&old_path).unwrap(), restored);
    assert_eq!(std::fs::read_to_string(&new_path).unwrap(), restored);
    assert_eq!(engine.profiles.len(), 2);
    assert_eq!(engine.profiles[1].name, "测试订阅 (2)");
    assert!(
        engine
            .apply_restore(preview.ticket, preview.base_revision)
            .await
            .is_err()
    );

    let repeat = engine
        .prepare_restore(snapshot, RestoreScope::PortableSettingsAndProfiles)
        .await
        .unwrap();
    assert_eq!((repeat.profiles_to_add, repeat.profiles_to_update), (0, 2));
    assert!(repeat.renamed.is_empty());
    engine
        .apply_restore(repeat.ticket, repeat.base_revision)
        .await
        .unwrap();
    assert_ne!(engine.settings.ipv6, base_settings.ipv6);
    assert_eq!(engine.settings.secret, base_settings.secret);
    assert_eq!(
        engine.settings.active_profile.as_deref(),
        Some(old_id.as_str())
    );
    assert_eq!(engine.profiles[1].name, "测试订阅 (2)");

    // Exercise the live apply path without starting a networking core or
    // changing system proxy state. The fake controller rejects the candidate.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    engine.settings.controller_port = listener.local_addr().unwrap().port();
    engine.api = Api::new(&engine.settings).unwrap();
    store.save_settings(&engine.settings).unwrap();
    let runtime = engine
        .profile_payload(restored, &engine.settings, &old_id)
        .unwrap();
    let runtime_path = store.runtime().join("config.yaml");
    std::fs::write(&runtime_path, &runtime).unwrap();
    let mut child = engine
        .validation_command()
        .unwrap()
        .arg("-v")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    assert!(child.wait().await.unwrap().success());
    engine.child = Some(child);
    let mut snapshot = engine.portable_snapshot().unwrap();
    snapshot.profiles.retain(|p| p.profile_id == old_id);
    snapshot.profiles[0].source_yaml = old.into();
    let preview = engine
        .prepare_restore(snapshot, RestoreScope::ProfilesOnly)
        .await
        .unwrap();
    let settings_bytes = std::fs::read(store.root.join("settings.json")).unwrap();
    let profiles_bytes = std::fs::read(store.root.join("profiles.json")).unwrap();
    let controller = tokio::spawn(reject_restore_reload(listener));
    let failure = engine
        .apply_restore(preview.ticket, preview.base_revision)
        .await
        .unwrap_err();
    assert_eq!(
        failure.downcast_ref::<Recovery>(),
        Some(&Recovery::Restored)
    );
    assert_eq!(std::fs::read_to_string(&old_path).unwrap(), restored);
    assert_eq!(std::fs::read_to_string(&runtime_path).unwrap(), runtime);
    assert_eq!(
        std::fs::read(store.root.join("settings.json")).unwrap(),
        settings_bytes
    );
    assert_eq!(
        std::fs::read(store.root.join("profiles.json")).unwrap(),
        profiles_bytes
    );
    assert!(!crate::profile_transaction::pending(&store.root).unwrap());
    let states = tokio::time::timeout(Duration::from_secs(5), controller)
        .await
        .unwrap()
        .unwrap();
    assert!(!states[0].contains("backup.example.test"));
    assert!(states[1].contains("backup.example.test"));
}

async fn reject_restore_reload(listener: tokio::net::TcpListener) -> Vec<String> {
    let responses = [
        (
            "GET /configs ",
            200,
            r#"{"mode":"rule","tun":{"enable":false}}"#,
        ),
        ("PUT /configs?", 409, "{}"),
        ("PUT /configs?", 204, ""),
        ("GET /version ", 200, r#"{"version":"fixture"}"#),
    ];
    let mut payloads = Vec::new();
    for (expected, status, body) in responses {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        socket.read_line(&mut line).await.unwrap();
        assert!(line.starts_with(expected), "unexpected method or path");
        let mut length = 0;
        loop {
            line.clear();
            assert!(socket.read_line(&mut line).await.unwrap() > 0);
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
            let request: Value = serde_json::from_slice(&bytes).unwrap();
            let yaml = base64::engine::general_purpose::STANDARD
                .decode(request["payload"].as_str().unwrap())
                .unwrap();
            payloads.push(String::from_utf8(yaml).unwrap());
        }
        socket.get_mut().write_all(format!(
            "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{body}",
            body.len()
        ).as_bytes()).await.unwrap();
    }
    payloads
}
