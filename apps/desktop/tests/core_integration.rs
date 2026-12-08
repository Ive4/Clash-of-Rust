//! Explicit opt-in tests against the bundled Meow core.
//! OS proxy/TUN smoke tests require scripts/test-proxy-modes.py on disposable CI.
use clash_of_rust::{
    config::{Settings, Store},
    engine::{Engine, Scope},
};

#[cfg(target_os = "macos")]
#[path = "support/macos_dns.rs"]
mod macos_dns;
#[cfg(target_os = "linux")]
#[path = "support/protected_dns.rs"]
mod protected_dns;

#[path = "support/proxy_benchmark.rs"]
mod proxy_benchmark;

fn test_resources() -> std::path::PathBuf {
    std::env::var_os("MEOW_TEST_RESOURCES")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            let directory = if cfg!(windows) {
                if cfg!(target_arch = "aarch64") {
                    "bundle/windows-arm64/resources".to_owned()
                } else {
                    "bundle/resources".to_owned()
                }
            } else {
                format!(
                    "bundle/{}-{}/resources",
                    if cfg!(target_os = "macos") {
                        "macos"
                    } else {
                        "linux"
                    },
                    if cfg!(target_arch = "aarch64") {
                        "arm64"
                    } else {
                        "x64"
                    }
                )
            };
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(directory)
        })
}

fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    // Mixed and DNS listeners need the same port for TCP and UDP. Windows
    // can allocate an ephemeral UDP port from a range excluded for TCP (and
    // vice versa), so repeating either allocator can exhaust a short retry
    // budget without reaching a usable port. Probe the unprivileged range
    // directly; keep both sockets bound until their shared port is confirmed.
    // The process offset and cursor spread concurrent test processes/calls.
    const FIRST: u32 = 1024;
    const COUNT: u32 = u16::MAX as u32 + 1 - FIRST;
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let mut last_error = None;
    for _ in 0..COUNT {
        let offset =
            (std::process::id() % COUNT + NEXT.fetch_add(1, Ordering::Relaxed) % COUNT) % COUNT;
        let port = (FIRST + offset) as u16;
        let bindings = (|| -> std::io::Result<_> {
            let tcp = std::net::TcpListener::bind(("127.0.0.1", port))?;
            let udp = std::net::UdpSocket::bind(("127.0.0.1", port))?;
            Ok((tcp, udp))
        })();
        match bindings {
            Ok((_tcp, _udp)) => return port,
            Err(error) => last_error = Some(error),
        }
    }
    panic!("could not allocate a port available for both TCP and UDP: {last_error:?}")
}

#[tokio::test]
#[ignore = "Requires bundled Meow resources and a disposable loopback network"]
async fn http_rule_provider_survives_subscription_refresh() {
    use clash_of_rust::{
        config::{
            overrides::Change,
            source_view::{Position, Request, View},
        },
        engine::ProxyMode,
        rule_manager::{CustomRule, ProfileRules},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let directory = tempfile::tempdir().unwrap();
    let store = Store::at(directory.path().join("data")).unwrap();
    store
        .save_settings(&Settings {
            controller_port: free_port(),
            mixed_port: free_port(),
            proxy_mode: ProxyMode::Off,
            ..Settings::default()
        })
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let old_source = "proxies: []\nrules: ['DOMAIN,old.fixture.invalid,REJECT', 'MATCH,DIRECT']\n";
    let new_source = "proxies: []\nrules: ['DOMAIN,new.fixture.invalid,REJECT', 'MATCH,DIRECT']\n";
    let updated = Arc::new(AtomicBool::new(false));
    let published = updated.clone();
    let server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let size = socket.read(&mut request).await.unwrap();
            let body = if request[..size].starts_with(b"GET /bilibili.yaml ") {
                "payload:\n  - DOMAIN-SUFFIX,bilibili.com\n"
            } else if request[..size].starts_with(b"GET /subscription.yaml ") {
                if published.load(Ordering::Relaxed) {
                    new_source
                } else {
                    old_source
                }
            } else {
                continue;
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    let source = format!("{base}/subscription.yaml");
    let rule = "RULE-SET,bilibili,DIRECT";
    let providers = format!(
        r#"rule-providers:
  bilibili:
    type: http
    behavior: classical
    format: yaml
    url: "{base}/bilibili.yaml"
    path: ./ruleset/bilibili.yaml
    interval: 86400
"#
    );
    let mut engine = Engine::with_resources(store.clone(), test_resources()).unwrap();
    engine
        .import("Fixture".into(), source.clone(), None)
        .await
        .unwrap();
    let profile = engine
        .profiles
        .iter()
        .find(|profile| profile.source == source)
        .unwrap()
        .id
        .clone();
    engine.activate(profile.clone()).await.unwrap();
    engine.start().await.unwrap();
    let document = engine.global_override_document().await.unwrap();
    let change = Change {
        text: format!("prepend-rules:\n  - {rule}\n{providers}"),
        enabled: true,
        revision: document.revision,
        expected_enabled: document.enabled,
    };
    engine.check_global_override(change.clone()).await.unwrap();
    engine.save_global_override(change).await.unwrap();
    let rules: serde_json::Value = engine.api.get("rules").await.unwrap();
    assert_eq!(rules["rules"][0]["payload"], "bilibili");
    assert_eq!(rules["rules"][0]["proxy"], "DIRECT");

    let document = engine.global_override_document().await.unwrap();
    engine
        .save_global_override(Change {
            text: providers.clone(),
            enabled: true,
            revision: document.revision,
            expected_enabled: document.enabled,
        })
        .await
        .unwrap();
    let custom_rules = ProfileRules {
        custom: vec![CustomRule {
            id: "88f48cd4-fa7b-45f8-9800-8a9ff6c93fc0".into(),
            rule: rule.into(),
            enabled: true,
        }],
        ..ProfileRules::default()
    };
    engine
        .save_profile_rules(&profile, custom_rules.clone())
        .await
        .unwrap();

    let shared = Arc::new(tokio::sync::Mutex::new(engine));
    for original in [old_source, new_source] {
        {
            let engine = shared.lock().await;
            let rules: serde_json::Value = engine.api.get("rules").await.unwrap();
            assert_eq!(rules["rules"][0]["payload"], "bilibili");
            assert_eq!(rules["rules"][0]["proxy"], "DIRECT");
            let providers: serde_json::Value = engine
                .api
                .request(
                    reqwest::Method::GET,
                    engine.api.url(&["providers", "rules"]).unwrap(),
                )
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(providers["providers"]["bilibili"]["ruleCount"], 1);
        }
        let page = Engine::subscription_source(
            &shared,
            Request {
                profile: profile.clone(),
                view: View::Runtime,
                show_credentials: false,
                position: Position::From(0),
                revision: None,
            },
            None,
        )
        .await
        .unwrap();
        assert!(page.applied);
        assert!(page.text.contains(rule));
        assert_eq!(
            std::fs::read_to_string(store.profile_path(&profile).unwrap()).unwrap(),
            original
        );
        assert_eq!(
            store.load_settings().unwrap().rule_profiles[&profile].as_ref(),
            &custom_rules
        );
        let mut engine = shared.lock().await;
        assert_eq!(
            engine.global_override_document().await.unwrap().text,
            providers
        );
        if original == old_source {
            updated.store(true, Ordering::Relaxed);
            engine
                .import("Fixture".into(), source.clone(), Some(profile.clone()))
                .await
                .unwrap();
        }
    }
    let mut engine = shared.lock().await;
    let state = engine.poll(Scope::Home).await.unwrap();
    assert!(!state.tun && !state.system_proxy);
    engine.stop().await.unwrap();
    server.abort();
}

fn assert_system_proxy_ports(store: &Store, port: u16) {
    use clash_of_rust::platform::{self, ProxyState, ProxyValue};
    let path = store.root.join("system-proxy.json");
    assert!(
        platform::is_owned(&path).unwrap(),
        "native settings must match the lease"
    );
    let journal: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let owned: ProxyState = serde_json::from_value(journal["owned"].clone()).unwrap();
    #[cfg(target_os = "linux")]
    for protocol in ["http", "https", "socks"] {
        assert_eq!(
            owned[&format!("org.gnome.system.proxy.{protocol}|host")],
            Some(ProxyValue::Text("'127.0.0.1'".into()))
        );
        assert_eq!(
            owned[&format!("org.gnome.system.proxy.{protocol}|port")],
            Some(ProxyValue::Text(port.to_string()))
        );
    }
    #[cfg(windows)]
    assert_eq!(
        owned["ProxyServer"],
        Some(ProxyValue::Text(format!("127.0.0.1:{port}")))
    );
    #[cfg(target_os = "macos")]
    for service in owned.values() {
        let Some(ProxyValue::Text(text)) = service else {
            panic!("invalid service proxy")
        };
        let value: serde_json::Value = serde_json::from_str(text).unwrap();
        for protocol in ["HTTP", "HTTPS", "SOCKS"] {
            assert_eq!(value[format!("{protocol}Enable")], 1);
            assert_eq!(value[format!("{protocol}Proxy")], "127.0.0.1");
            assert_eq!(value[format!("{protocol}Port")], port);
        }
    }
}

async fn check_network_refresh(engine: &mut Engine, store: &Store) {
    let path = store.runtime().join("config.yaml");
    let raw = std::fs::read_to_string(&path).unwrap();
    let settings = std::fs::read(store.root.join("settings.json")).unwrap();
    let journal = std::fs::read(store.root.join("system-proxy.json")).ok();
    let before = engine.poll(Scope::Home).await.unwrap();
    let config: serde_json::Value = engine.api.get("configs").await.unwrap();
    let proxies: clash_of_rust::api::Proxies = engine.api.get("proxies").await.unwrap();
    engine.api.refresh_network(&raw).await.unwrap();
    let after = engine.poll(Scope::Home).await.unwrap();
    assert!(after.running);
    assert_eq!(after.tun, before.tun);
    assert_eq!(after.system_proxy, before.system_proxy);
    let current: serde_json::Value = engine.api.get("configs").await.unwrap();
    assert_eq!(current["mode"], config["mode"]);
    let current: clash_of_rust::api::Proxies = engine.api.get("proxies").await.unwrap();
    for (name, proxy) in proxies.proxies {
        if proxy.kind == "Selector" && !proxy.now.is_empty() {
            assert_eq!(current.proxies[&name].now, proxy.now);
        }
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), raw);
    assert_eq!(
        std::fs::read(store.root.join("settings.json")).unwrap(),
        settings
    );
    assert_eq!(
        std::fs::read(store.root.join("system-proxy.json")).ok(),
        journal
    );
    println!(
        "PASS: network refresh preserves live mode, selectors, TUN, proxy ownership and disk settings"
    );
}

#[cfg(target_os = "macos")]
async fn check_macos_proxy_bypass_edits(engine: &mut Engine, store: &Store) {
    use clash_of_rust::{
        engine::ProxyMode,
        platform::{ProxyState, ProxyValue, macos},
    };
    let journal: serde_json::Value =
        serde_json::from_slice(&std::fs::read(store.root.join("system-proxy.json")).unwrap())
            .unwrap();
    let original: ProxyState = serde_json::from_value(journal["original"].clone()).unwrap();
    let mut changed = macos::read().unwrap();
    for value in changed.values_mut() {
        let Some(ProxyValue::Text(text)) = value else {
            panic!("enabled network service must have proxy properties")
        };
        let mut properties: serde_json::Value = serde_json::from_str(text).unwrap();
        properties["ExceptionsList"] = serde_json::json!(["later-edit.example"]);
        *text = properties.to_string();
    }
    macos::write(&changed).unwrap();
    assert!(engine.poll(Scope::Home).await.unwrap().system_proxy);
    assert_system_proxy_ports(store, engine.settings.mixed_port);
    engine.select_proxy_mode(ProxyMode::Off).await.unwrap();
    assert!(!engine.poll(Scope::Home).await.unwrap().system_proxy);
    let restored = macos::read().unwrap();
    for id in changed.keys() {
        let Some(ProxyValue::Text(text)) = &restored[id] else {
            panic!("later bypass edit must survive proxy restoration")
        };
        let mut properties: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            properties["ExceptionsList"],
            serde_json::json!(["later-edit.example"])
        );
        properties.as_object_mut().unwrap().remove("ExceptionsList");
        let mut previous: serde_json::Value = match &original[id] {
            Some(ProxyValue::Text(text)) => serde_json::from_str(text).unwrap(),
            None => serde_json::json!({}),
            _ => panic!("invalid original proxy properties"),
        };
        previous.as_object_mut().unwrap().remove("ExceptionsList");
        assert_eq!(properties, previous);
    }
    assert!(!store.root.join("system-proxy.json").exists());
    // The lease is closed; put the disposable runner's bypass values back.
    macos::service::restore_proxy(&original).unwrap();
    engine.select_proxy_mode(ProxyMode::System).await.unwrap();
    println!("PASS: macOS proxy status and helper restoration preserve later bypass edits");
}

// Use the on-disk format produced by a successful download to stage a known
// subscription revision. The test has no external feed or certificate setup.
async fn native_pac_subscription_fixture(store: &Store, mixed_port: u16) -> Engine {
    use clash_client_core::pac_rules::{Decision, Rules};
    use clash_of_rust::engine::{PacEffective, PacSource, refresh_pac, set_pac_source};
    use sha2::{Digest, Sha256};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Mutex;

    let filters = b"[AutoProxy 0.2.9]\n||proxy.example.test\n|https://path.example.test/private/*\n@@||direct.proxy.example.test";
    let rules = Rules::parse(filters).unwrap();
    let revision = clash_client_core::file_hash::hex(Sha256::digest(filters));
    let cache = store.root.join("pac-cache").join(&revision);
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("pac-rules.txt"), filters).unwrap();

    // Every refresh route targets this loopback socket, which closes each
    // connection before the TLS handshake. Its occupied port rules out races.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = listener.local_addr().unwrap();
    let failure = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            drop(socket);
        }
    });
    std::fs::write(
        store.root.join("pac-source.json"),
        serde_json::to_vec(&serde_json::json!({
            "source": { "type": "subscription", "url": format!("https://{origin}/rules"), "auto_update": false },
            "revision": revision,
            "last_success_unix": 1_700_000_000,
        })).unwrap(),
    ).unwrap();

    let mut engine = Engine::with_resources(store.clone(), test_resources()).unwrap();
    assert_eq!(engine.pac_status().effective, PacEffective::Cached);
    engine.start_with_proxy_mode().await.unwrap();
    let status = engine.pac_status();
    assert_eq!(status.effective, PacEffective::Active);
    assert_eq!(status.revision.as_deref(), Some(revision.as_str()));
    assert_eq!((status.rules, status.exceptions), (3, 1));

    let read_url = || {
        let contents = std::fs::read(store.root.join("system-proxy.json")).unwrap();
        let journal: serde_json::Value = serde_json::from_slice(&contents).unwrap();
        journal["pac_url"].as_str().unwrap().to_owned()
    };
    let old_url = read_url();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let old_script = client
        .get(&old_url)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(old_script, rules.render(mixed_port).unwrap());
    for (target, decision) in [
        ("http://proxy.example.test/", Decision::Proxy),
        ("https://path.example.test/private/task", Decision::Proxy),
        ("https://path.example.test/", Decision::Direct),
        ("http://direct.proxy.example.test/", Decision::Direct),
    ] {
        let preview = engine.preview_pac(target).unwrap();
        assert_eq!(preview.decision, decision, "{target}");
        assert_eq!(preview.revision, status.revision);
    }

    let owner = Arc::new(Mutex::new(engine));
    assert!(refresh_pac(&owner).await.is_err());
    let retained = owner.lock().await.pac_status();
    assert_eq!(retained.revision, status.revision);
    assert_eq!(retained.last_success_unix, status.last_success_unix);
    assert!(retained.last_error.is_some());
    assert_eq!(read_url(), old_url);
    assert_eq!(
        client
            .get(&old_url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        old_script
    );
    failure.abort();
    let _ = failure.await;

    let builtin = set_pac_source(&owner, PacSource::Builtin, retained.view_revision)
        .await
        .unwrap();
    assert_eq!(builtin.effective, PacEffective::Active);
    assert_eq!(builtin.source, PacSource::Builtin);
    let new_url = read_url();
    assert_ne!(new_url, old_url);
    assert!(client.get(&old_url).send().await.is_err());
    let new_script = client
        .get(new_url)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(new_script.contains(&format!("PROXY 127.0.0.1:{mixed_port}")));
    assert_ne!(old_script, new_script);
    println!(
        "PASS: native PAC selects cached rules, retains them on TLS failure and switches to a new built-in URL"
    );
    Arc::try_unwrap(owner).ok().unwrap().into_inner()
}

#[tokio::test]
#[ignore = "Requires the disposable native proxy/TUN CI wrapper"]
async fn basic_system_proxy_and_tun() {
    use clash_of_rust::engine::ProxyMode;
    #[cfg(windows)]
    use clash_of_rust::platform;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    assert_eq!(std::env::var("CLASH_PROXY_SMOKE").as_deref(), Ok("1"));
    #[cfg(target_os = "linux")]
    assert_eq!(
        std::env::var("CLASH_TUN_TEST_NAMESPACE").as_deref(),
        Ok("1")
    );
    #[cfg(windows)]
    {
        assert_eq!(std::env::var("CLASH_EXPECT_UNELEVATED").as_deref(), Ok("1"));
        assert!(
            !platform::is_elevated(),
            "Windows TUN must work in an ordinary GUI token"
        );
        let directory = platform::windows_service::installed_directory().unwrap();
        for artifact in ["clash-tun-launcher.exe", "meow.exe", "wintun.dll"] {
            let path = directory.join(artifact);
            assert!(path.is_file(), "privileged artifact {artifact} is missing");
            assert!(
                std::fs::OpenOptions::new().write(true).open(path).is_err(),
                "ordinary users must not be able to replace {artifact}"
            );
        }
        assert!(
            !std::process::Command::new(directory.join("clash-tun-launcher.exe"))
                .arg("--windows-service-install")
                .status()
                .unwrap()
                .success(),
            "ordinary users must not install services without authorization"
        );
    }
    let temporary = tempfile::tempdir().unwrap();
    let store = Store::at(temporary.path().join("data")).unwrap();
    let controller_port = free_port();
    let mut mixed_port = free_port();
    while mixed_port == controller_port {
        mixed_port = free_port();
    }
    store
        .save_settings(&Settings {
            controller_port,
            mixed_port,
            dns_override: false,
            ipv6: true,
            ..Default::default()
        })
        .unwrap();
    let mut engine = Engine::with_resources(store.clone(), test_resources()).unwrap();
    let profile = temporary.path().join("smoke.yaml");
    let tun_device = if cfg!(target_os = "macos") {
        ""
    } else {
        "  device: ClashRustTest\n"
    };
    let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_address = dns.local_addr().unwrap();
    let dns_server = tokio::spawn(async move {
        for _ in 0..2 {
            let mut packet = [0; 4096];
            let (count, peer) = tokio::time::timeout(
                std::time::Duration::from_secs(20),
                dns.recv_from(&mut packet),
            )
            .await
            .unwrap()
            .unwrap();
            let mut end = 12;
            while end < count && packet[end] != 0 {
                end += usize::from(packet[end]) + 1;
            }
            end += 5;
            assert!(end <= count);
            let kind = u16::from_be_bytes([packet[end - 4], packet[end - 3]]);
            let mut response = packet[..end].to_vec();
            response[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            response.extend_from_slice(&[0xc0, 0x0c]);
            response.extend_from_slice(&kind.to_be_bytes());
            response.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
            let address: std::net::IpAddr = if kind == 1 {
                "203.0.113.7"
            } else {
                "2001:db8::7"
            }
            .parse()
            .unwrap();
            let bytes = match address {
                std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
                std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            response.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            response.extend_from_slice(&bytes);
            dns.send_to(&response, peer).await.unwrap();
        }
    });
    // Linux checks default-route coverage inside its isolated namespace.
    // Other runners keep their control traffic outside the test subnet.
    let tun_routes = if cfg!(target_os = "linux") {
        ""
    } else {
        "  route-address: [203.0.113.0/24]\n"
    };
    let proxies = if std::env::var_os("CLASH_PROXY_BENCHMARK_FIXTURE").is_some() {
        format!(
            "proxies: [{{name: CI-Loopback, type: socks5, server: 127.0.0.1, port: {mixed_port}}}]"
        )
    } else {
        "proxies: []".into()
    };
    let untrusted_port = free_port();
    std::fs::write(&profile, format!("{proxies}\nrules: ['IP-CIDR,203.0.113.0/24,REJECT,no-resolve', 'MATCH,DIRECT']\nlog-level: debug\ntunnels: ['tcp/udp,0.0.0.0:{untrusted_port},127.0.0.1:9,DIRECT']\ndns: {{enable: true, enhanced-mode: redir-host, nameserver: ['{dns_address}'], listen: '0.0.0.0:{untrusted_port}'}}\ntun:\n{tun_device}  stack: system\n{tun_routes}  dns-hijack: []\n")).unwrap();
    engine
        .import("Proxy smoke".into(), profile.display().to_string(), None)
        .await
        .unwrap();
    engine
        .activate(engine.profiles.last().unwrap().id.clone())
        .await
        .unwrap();
    let conflicting_controller =
        std::net::TcpListener::bind(("127.0.0.1", controller_port)).unwrap();
    engine.start().await.unwrap();
    let generated: yaml_serde::Value = yaml_serde::from_str(
        &std::fs::read_to_string(store.runtime().join("config.yaml")).unwrap(),
    )
    .unwrap();
    assert!(generated["tunnels"].is_null());
    assert!(generated["dns"]["listen"].is_null());
    assert!(std::net::TcpListener::bind(("0.0.0.0", untrusted_port)).is_ok());
    assert!(std::net::UdpSocket::bind(("0.0.0.0", untrusted_port)).is_ok());
    println!("PASS: subscription tunnels and DNS listeners never open in the real core");
    assert_ne!(engine.settings.controller_port, controller_port);
    assert_eq!(
        store.load_settings().unwrap().controller_port,
        engine.settings.controller_port
    );
    assert!(std::net::TcpListener::bind(("127.0.0.1", controller_port)).is_err());
    drop(conflicting_controller);
    let addresses = engine
        .api
        .resolve_domain("connection.example.test")
        .await
        .unwrap();
    assert!(addresses.contains(&"203.0.113.7".parse().unwrap()));
    assert!(addresses.contains(&"2001:db8::7".parse().unwrap()));
    dns_server.await.unwrap();
    println!("PASS: Meow DNS API returns IPv4 and IPv6 for connection details");
    // The DNS probe needs both families. The TUN probe below has only IPv4 routes.
    let mut settings = engine.settings.clone();
    settings.ipv6 = false;
    engine.save_settings(settings).await.unwrap();
    engine.select_proxy_mode(ProxyMode::Pac).await.unwrap();
    engine.stop().await.unwrap();
    assert!(!store.root.join("system-proxy.json").exists());
    assert_eq!(store.load_settings().unwrap().proxy_mode, ProxyMode::Pac);
    engine.start_with_proxy_mode().await.unwrap();
    let snapshot = engine.poll(Scope::Home).await.unwrap();
    assert!(snapshot.running && !snapshot.tun && !snapshot.system_proxy);
    assert_eq!(snapshot.proxy_mode(), ProxyMode::Pac);
    let journal: serde_json::Value =
        serde_json::from_slice(&std::fs::read(store.root.join("system-proxy.json")).unwrap())
            .unwrap();
    let pac_url = journal["pac_url"].as_str().unwrap();
    assert!(pac_url.starts_with("http://127.0.0.1:"));
    let response = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap()
        .get(pac_url)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        response.headers()["content-type"],
        "application/x-ns-proxy-autoconfig"
    );
    assert!(
        response
            .text()
            .await
            .unwrap()
            .contains(&format!("PROXY 127.0.0.1:{mixed_port}"))
    );
    engine.stop().await.unwrap();
    assert!(!store.root.join("system-proxy.json").exists());
    drop(engine);
    let mut engine = native_pac_subscription_fixture(&store, mixed_port).await;
    engine.select_proxy_mode(ProxyMode::System).await.unwrap();
    assert_eq!(
        engine.poll(Scope::Home).await.unwrap().proxy_mode(),
        ProxyMode::System
    );
    println!("PASS: PAC script and native mode survive a core restart and switch to manual proxy");
    assert_system_proxy_ports(&store, mixed_port);
    proxy_benchmark::check(&engine.api, mixed_port)
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            assert!(socket.read(&mut request).await.unwrap() > 0);
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nproxy-ok",
                )
                .await
                .unwrap();
        }
    });
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::http(format!("http://127.0.0.1:{mixed_port}")).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    for proxy_mode in [ProxyMode::System, ProxyMode::Off] {
        if proxy_mode == ProxyMode::Off {
            engine.select_proxy_mode(proxy_mode).await.unwrap();
            let state = engine.poll(Scope::Home).await.unwrap();
            assert!(state.running && !state.system_proxy && !state.tun);
            assert_eq!(store.load_settings().unwrap().proxy_mode, ProxyMode::Off);
            assert!(!store.root.join("system-proxy.json").exists());
        }
        assert_eq!(
            client
                .get(format!("http://{target}/"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "proxy-ok"
        );
    }
    server.await.unwrap();
    println!("PASS: mixed port forwards with system proxy enabled and disabled");
    engine.select_proxy_mode(ProxyMode::System).await.unwrap();
    #[cfg(target_os = "macos")]
    check_macos_proxy_bypass_edits(&mut engine, &store).await;
    mixed_port = free_port();
    while mixed_port == engine.settings.controller_port {
        mixed_port = free_port();
    }
    engine.save_ports(mixed_port).await.unwrap();
    assert_system_proxy_ports(&store, mixed_port);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        assert!(socket.read(&mut request).await.unwrap() > 0);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nsocks-ok")
            .await
            .unwrap();
    });
    let socks = reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{mixed_port}")).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    assert_eq!(
        socks
            .get(format!("http://{target}/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "socks-ok"
    );
    server.await.unwrap();
    println!("PASS: changing mixed port updates native proxy endpoints and SOCKS forwards traffic");
    check_network_refresh(&mut engine, &store).await;
    engine.select_proxy_mode(ProxyMode::Tun).await.unwrap();
    assert!(std::net::TcpListener::bind(("0.0.0.0", untrusted_port)).is_ok());
    assert!(std::net::UdpSocket::bind(("0.0.0.0", untrusted_port)).is_ok());
    let state = engine.poll(Scope::Home).await.unwrap();
    assert!(state.running && state.tun && !state.system_proxy);
    let response = engine
        .api
        .request(reqwest::Method::PUT, engine.api.url(&["configs"]).unwrap())
        .json(&serde_json::json!({"path": &profile}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    assert!(
        response
            .text()
            .await
            .unwrap()
            .contains("managed desktop requires a config payload")
    );
    engine.poll(Scope::Logs).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let direct = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    assert!(
        direct
            .get("http://203.0.113.2/tun-smoke")
            .send()
            .await
            .is_err()
    );
    let mut captured = false;
    for _ in 0..50 {
        let logs = engine.poll(Scope::Logs).await.unwrap().logs;
        if logs
            .iter()
            .any(|line| line.contains("203.0.113.2") && line.contains("REJECT"))
        {
            captured = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        captured,
        "Unproxied traffic was not captured and routed by TUN"
    );
    println!("PASS: unproxied traffic captured by TUN");
    check_network_refresh(&mut engine, &store).await;
    #[cfg(target_os = "macos")]
    {
        // Keep a connection to the privileged core open through shutdown, as
        // happens during an update, then reopen with only persisted settings.
        let mut connection = tokio::net::TcpStream::connect(("127.0.0.1", mixed_port))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            connection.write_all(&[5, 1, 0]).await.unwrap();
            let mut greeting = [0; 2];
            connection.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 0]);
        })
        .await
        .expect("TUN core did not accept the SOCKS connection");
        engine.stop().await.unwrap();
        let mut byte = [0; 1];
        let _ = tokio::time::timeout(Duration::from_secs(5), connection.read(&mut byte)).await;
        drop(connection);
        drop(engine);
        engine = Engine::with_resources(store.clone(), test_resources()).unwrap();
        tokio::time::timeout(Duration::from_secs(25), engine.start_with_proxy_mode())
            .await
            .expect("saved macOS TUN startup waited for the old port state")
            .unwrap();
        let state = engine.poll(Scope::Home).await.unwrap();
        assert!(state.running && state.tun && !state.system_proxy);
        let initial_logs = engine.poll(Scope::Logs).await.unwrap().logs;
        assert_eq!(
            initial_logs
                .iter()
                .filter(|line| line.contains("Meow 已启动"))
                .count(),
            1,
            "saved TUN startup must not start and stop an ordinary-user core"
        );
        assert!(
            !initial_logs.iter().any(|line| line.contains("等待端口")),
            "saved TUN startup must not wait on the ordinary-user port probe"
        );
        assert!(
            direct
                .get("http://203.0.113.3/tun-restart")
                .send()
                .await
                .is_err()
        );
        let mut captured = false;
        for _ in 0..50 {
            let logs = engine.poll(Scope::Logs).await.unwrap().logs;
            if logs
                .iter()
                .any(|line| line.contains("203.0.113.3") && line.contains("REJECT"))
            {
                captured = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(captured, "restarted TUN did not capture unproxied traffic");
        engine.stop().await.unwrap();
        drop(engine);
        let mut settings = store.load_settings().unwrap();
        mixed_port = free_port();
        while mixed_port == settings.controller_port {
            mixed_port = free_port();
        }
        settings.mixed_port = mixed_port;
        store.save_settings(&settings).unwrap();
        let occupied = tokio::net::TcpListener::bind(("127.0.0.1", mixed_port))
            .await
            .unwrap();
        engine = Engine::with_resources(store.clone(), test_resources()).unwrap();
        let blocked = tokio::time::timeout(Duration::from_secs(25), engine.start_with_proxy_mode())
            .await
            .expect("a live listener must fail within the startup deadline");
        assert!(blocked.is_err() && !engine.running());
        let persisted = store.load_settings().unwrap();
        assert_eq!(persisted.mixed_port, mixed_port);
        assert_eq!(persisted.proxy_mode, ProxyMode::Tun);
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", mixed_port))
                .await
                .is_ok(),
            "startup must not terminate or replace another listener"
        );
        drop(occupied);
        tokio::time::timeout(Duration::from_secs(25), engine.start_with_proxy_mode())
            .await
            .expect("retry after releasing the listener timed out")
            .unwrap();
        assert!(engine.poll(Scope::Home).await.unwrap().tun);
        println!("PASS: macOS saved TUN restarts directly through its authorized core");
    }
    if let Some(helper_log) = clash_of_rust::platform::network_helper_log() {
        let report = clash_client_core::support::collect(&store.root, Some(&helper_log));
        let evidence = &report["local_evidence"];
        assert_eq!(evidence["core_startup"]["data"]["state"], "succeeded");
        assert_eq!(evidence["core_startup"]["data"]["saved_proxy_mode"], "tun");
        assert_eq!(
            evidence["last_core_startup_failure"]["data"]["state"],
            "failed"
        );
        let log = &evidence["network_helper_log"];
        match std::fs::File::open(helper_log) {
            Ok(_) => {
                assert_eq!(log["state"], "collected");
                assert!(log["contents"].as_str().unwrap().contains("open_tun ok"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                assert_eq!(log["state"], "permission_denied");
                assert!(log["contents"].is_null());
            }
            Err(error) => panic!("installed helper log unavailable: {error}"),
        }
    }
    #[cfg(windows)]
    {
        // Preserve TUN preference, but discard every in-memory Engine/session
        // flag. Reopening must recover TUN without relaunching the GUI as admin.
        engine.stop().await.unwrap();
        drop(engine);
        engine = Engine::with_resources(store.clone(), test_resources()).unwrap();
        engine.start().await.unwrap();
        engine.restore_proxy_mode().await.unwrap();
        let state = engine.poll(Scope::Home).await.unwrap();
        assert!(state.running && state.tun && !state.system_proxy);
        assert!(!platform::is_elevated());
        if let Some(path) = std::env::var_os("CLASH_SERVICE_CRASH_REPORT") {
            clash_of_rust::config::atomic_write(
                std::path::Path::new(&path),
                &serde_json::to_vec(&serde_json::json!({
                    "pid":std::process::id(), "controller":engine.settings.controller_port, "mixed":mixed_port,
                    "temporary":temporary.path()
                }))
                .unwrap(),
            )
            .unwrap();
            // The test driver kills this ordinary process, leaving the service
            // to notice its dead owner and reap the privileged core by itself.
            std::future::pending::<()>().await;
        }
    }
    #[cfg(target_os = "linux")]
    {
        use futures_util::FutureExt;
        let original_profile = engine.settings.active_profile.clone().unwrap();
        let original_source = std::fs::read(&profile).unwrap();
        let protected_profile = temporary.path().join("protected-dns.yaml");
        if let Err(panic) =
            std::panic::AssertUnwindSafe(protected_dns::run(&mut engine, &protected_profile))
                .catch_unwind()
                .await
        {
            for line in engine.poll(Scope::Logs).await.unwrap().logs {
                eprintln!("{line}");
            }
            std::panic::resume_unwind(panic);
        }
        engine.activate(original_profile).await.unwrap();
        assert_eq!(std::fs::read(&profile).unwrap(), original_source);
    }
    #[cfg(target_os = "macos")]
    macos_dns::run(&mut engine, &profile).await;
    engine.select_proxy_mode(ProxyMode::Off).await.unwrap();
    let state = engine.poll(Scope::Home).await.unwrap();
    assert!(!state.tun && !state.system_proxy);
    engine.stop().await.unwrap();
    assert!(!engine.running());
    assert!(!store.root.join("system-proxy.json").exists());
    println!("CLI smoke: creating the shared control endpoint");
    // Exercise the same native proxy/TUN lifecycle through the authenticated
    // console transport, including a GUI facade attaching without a second core.
    let engine = std::sync::Arc::new(tokio::sync::Mutex::new(engine));
    clash_of_rust::control::serve(&engine, clash_of_rust::control::Owner::Daemon)
        .await
        .unwrap();
    let remote = clash_of_rust::control::Remote::discover(&store, Duration::from_secs(60))
        .unwrap()
        .unwrap();
    use clash_of_rust::control::{Command as Control, Meta};
    let _: serde_json::Value = remote.request(Control::Start).await.unwrap();
    println!("CLI smoke: shared owner started; attaching GUI facade");
    let attach_store = store.clone();
    let mut facade =
        tokio::task::spawn_blocking(move || Engine::with_resources(attach_store, test_resources()))
            .await
            .unwrap()
            .unwrap();
    assert!(facade.is_remote() && facade.running());
    let cli =
        std::env::var_os("MEOW_TEST_CLI").expect("native wrapper must provide the bundled CLI");
    async fn console(
        executable: &std::ffi::OsStr,
        store: &Store,
        args: &[&str],
    ) -> serde_json::Value {
        println!("CLI smoke: {args:?}");
        let output = tokio::time::timeout(
            Duration::from_secs(45),
            tokio::process::Command::new(executable)
                .kill_on_drop(true)
                .arg("--data-dir")
                .arg(&store.root)
                .args(["--json", "--yes", "--timeout", "30"])
                .args(args)
                .output(),
        )
        .await
        .expect("console did not exit within 45 seconds")
        .unwrap();
        assert!(
            output.status.success(),
            "CLI {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["data"].take()
    }
    let status = console(&cli, &store, &["status"]).await;
    assert_eq!(status["running"], true);
    let settings_before_refresh = std::fs::read(store.root.join("settings.json")).unwrap();
    let config_before_refresh = std::fs::read(store.runtime().join("config.yaml")).unwrap();
    let refreshed = console(&cli, &store, &["restart", "--network-only"]).await;
    assert_eq!(refreshed["network_refreshed"], true);
    assert_eq!(
        std::fs::read(store.root.join("settings.json")).unwrap(),
        settings_before_refresh
    );
    assert_eq!(
        std::fs::read(store.runtime().join("config.yaml")).unwrap(),
        config_before_refresh
    );
    assert!(facade.poll(Scope::Home).await.unwrap().running);
    let original_revision = facade.view_revision();
    console(&cli, &store, &["config", "set", "dark", "true"]).await;
    facade.poll(Scope::Other).await.unwrap();
    assert!(facade.settings.dark);
    assert_ne!(facade.view_revision(), original_revision);
    assert_eq!(
        console(&cli, &store, &["config", "get", "dark"]).await["dark"],
        true
    );
    let secret = console(&cli, &store, &["config", "get", "secret"]).await;
    assert_eq!(secret["secret"], "[已隐藏]");
    let meta: Meta = remote.request(Control::Meta).await.unwrap();
    let active = meta.settings.active_profile.clone().unwrap();
    console(
        &cli,
        &store,
        &["profile", "edit", &active, "--name", "CLI renamed"],
    )
    .await;
    facade.poll(Scope::Other).await.unwrap();
    assert!(
        facade
            .profiles
            .iter()
            .any(|profile| profile.id == active && profile.name == "CLI renamed")
    );
    let original = facade
        .profiles
        .iter()
        .find(|profile| profile.id == active)
        .unwrap()
        .clone();
    let subscription_server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let update_url = format!(
        "http://{}/unavailable-subscription?token=secret",
        subscription_server.local_addr().unwrap()
    );
    let failing_source = tokio::spawn(async move {
        loop {
            let (mut socket, _) = subscription_server.accept().await.unwrap();
            let mut request = [0; 4096];
            if socket.read(&mut request).await.unwrap() == 0 {
                continue;
            }
            let _ = socket
                .write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    let files = [
        store.profile_path(&active).unwrap(),
        store.root.join("profiles.json"),
        store.root.join("settings.json"),
        store.runtime().join("config.yaml"),
    ];
    let before_files: Vec<_> = files
        .iter()
        .map(|path| std::fs::read(path).unwrap())
        .collect();
    let before: Meta = remote.request(Control::Meta).await.unwrap();
    let error = remote
        .request::<serde_json::Value>(Control::Import {
            name: original.name.clone(),
            source: update_url.clone(),
            id: Some(active.clone()),
            expect_current: false,
        })
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("已保留原配置与运行状态"));
    assert!(!format!("{error:#}").contains("token=secret"));
    let stale = remote
        .request::<serde_json::Value>(Control::Import {
            name: original.name.clone(),
            source: update_url,
            id: Some(active.clone()),
            expect_current: true,
        })
        .await
        .unwrap_err();
    assert!(format!("{stale:#}").contains("订阅已修改"));
    let after: Meta = remote.request(Control::Meta).await.unwrap();
    assert!(after.running);
    assert_eq!(after.view_revision, before.view_revision);
    assert_eq!(
        serde_json::to_value((&after.settings, &after.profiles)).unwrap(),
        serde_json::to_value((&before.settings, &before.profiles)).unwrap()
    );
    for (path, bytes) in files.iter().zip(&before_files) {
        assert_eq!(&std::fs::read(path).unwrap(), bytes);
    }
    facade.poll(Scope::Other).await.unwrap();
    assert_eq!(facade.view_revision(), before.view_revision);
    failing_source.abort();
    let _ = failing_source.await;
    let _: serde_json::Value = remote
        .request(Control::Import {
            name: original.name,
            source: original.source,
            id: Some(active.clone()),
            expect_current: true,
        })
        .await
        .unwrap();
    facade.poll(Scope::Other).await.unwrap();
    assert_eq!(facade.view_revision(), before.view_revision.wrapping_add(1));
    assert!(facade.running());
    println!(
        "PASS: failed subscription updates preserve files and live GUI/CLI state; retry works"
    );
    let builtin = meta
        .profiles
        .iter()
        .find(|p| p.id == active)
        .unwrap()
        .is_default();
    let previous =
        clash_of_rust::rule_manager::ProfileRules::for_profile(&meta.settings, &active, builtin);
    let revision = clash_of_rust::rule_manager::revision(&previous).unwrap();
    console(&cli, &store, &["rule", "add", "DOMAIN,cli.test,REJECT"]).await;
    facade.poll(Scope::Other).await.unwrap();
    assert!(
        clash_of_rust::rule_manager::ProfileRules::for_profile(&facade.settings, &active, builtin)
            .custom
            .iter()
            .any(|rule| rule.rule == "DOMAIN,cli.test,REJECT")
    );
    let conflict = engine
        .lock()
        .await
        .save_profile_rules_checked(&active, previous.as_ref().clone(), Some(revision))
        .await;
    assert!(
        conflict.is_err(),
        "a stale GUI draft must not replace a console edit"
    );
    let rules = console(&cli, &store, &["rule", "list"]).await;
    let rule = rules["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["rule"] == "DOMAIN,cli.test,REJECT")
        .unwrap();
    console(
        &cli,
        &store,
        &["rule", "remove", rule["id"].as_str().unwrap()],
    )
    .await;
    for mode in [ProxyMode::System, ProxyMode::Tun, ProxyMode::Off] {
        let _: serde_json::Value = remote.request(Control::Proxy { mode }).await.unwrap();
        let meta: Meta = remote.request(Control::Meta).await.unwrap();
        assert!(meta.running);
        assert_eq!(meta.settings.proxy_mode, mode);
        if mode == ProxyMode::Tun {
            facade.poll(Scope::Other).await.unwrap();
            facade.stop().await.unwrap();
            assert!(!facade.running());
            assert_eq!(facade.settings.proxy_mode, ProxyMode::Tun);
            if let Err(error) = facade.start_with_proxy_mode().await {
                for line in engine.lock().await.poll(Scope::Logs).await.unwrap().logs {
                    eprintln!("{line}");
                }
                panic!("attached GUI could not restore saved TUN: {error:#}");
            }
            assert!(facade.is_remote() && facade.running());
            let state = facade.poll(Scope::Home).await.unwrap();
            assert!(state.running && state.tun);
            println!("PASS: an attached GUI delegates saved TUN recovery to its owner");
        }
        if mode == ProxyMode::System {
            engine.lock().await.system_proxy(false).await.unwrap();
            let meta: Meta = remote.request(Control::Meta).await.unwrap();
            assert_eq!(meta.settings.proxy_mode, ProxyMode::System);
            assert_eq!(console(&cli, &store, &["proxy"]).await["proxy"], "off");
            assert_eq!(console(&cli, &store, &["status"]).await["proxy"], "off");
            assert!(!facade.poll(Scope::Other).await.unwrap().system_proxy);
            assert_eq!(
                console(&cli, &store, &["proxy", "system"]).await["proxy"],
                "system"
            );
            assert!(facade.poll(Scope::Other).await.unwrap().system_proxy);
            println!("PASS: GUI and CLI show live proxy state without changing saved preferences");
        }
    }
    drop(facade); // Releasing an attached GUI must not stop its owner.
    assert!(engine.lock().await.running());
    println!(
        "CLI smoke: GUI settings, profiles and rules synchronized; facade released without stopping the owner"
    );
    let _: serde_json::Value = remote.request(Control::Shutdown).await.unwrap();
    assert!(!engine.lock().await.running());
    assert!(!store.root.join("system-proxy.json").exists());
    let attach_store = store.clone();
    let mut orphaned =
        tokio::task::spawn_blocking(move || Engine::with_resources(attach_store, test_resources()))
            .await
            .unwrap()
            .unwrap();
    drop(engine);
    assert!(orphaned.poll(Scope::Other).await.is_err());
    assert!(
        !orphaned.running(),
        "a dead owner must not leave an attached GUI marked running"
    );
    drop(orphaned);
    // With the GUI owner gone, the same binary must create and clean up its own
    // headless owner rather than relying on the test process's runtime.
    let resources = test_resources();
    let settings = store.load_settings().unwrap();
    println!(
        "CLI smoke: starting a standalone owner (controller {}, mixed {})",
        settings.controller_port, settings.mixed_port
    );
    #[cfg(not(windows))]
    let output = tokio::process::Command::new(&cli)
        .arg("--data-dir")
        .arg(&store.root)
        .arg("--resources")
        .arg(resources)
        .args(["--json", "start"])
        .output()
        .await
        .unwrap();
    #[cfg(windows)]
    let output = tokio::process::Command::new(
        std::path::Path::new(&cli).with_file_name("clash-of-rust.exe"),
    )
    .arg("--cli-background")
    .arg("--data-dir")
    .arg(&store.root)
    .arg("--resources")
    .arg(resources)
    .output()
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut started = false;
    for _ in 0..100 {
        if console(&cli, &store, &["status"]).await["running"] == true {
            started = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        started,
        "the CLI login/start entry did not start its own core"
    );
    let gui = clash_of_rust::control::GuiSession::register(store.clone()).unwrap();
    console(&cli, &store, &["stop"]).await;
    assert!(
        store.root.join("control.json").exists(),
        "an attached GUI must retain a usable backend"
    );
    assert_eq!(console(&cli, &store, &["status"]).await["running"], false);
    drop(gui);
    console(&cli, &store, &["stop"]).await;
    assert!(
        !store.root.join("control.json").exists(),
        "cor stop returned before its independent owner finished cleanup"
    );
    println!("PASS: native system proxy, HTTP forwarding, TUN capture and cleanup");
}
