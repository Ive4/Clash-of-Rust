use super::*;
use clash_client_core::config::{PROFILE_LIMIT, Settings};
use yaml_serde::Value;

const VALID: &str = "# retain the original\nproxies: []\nrules: ['MATCH,DIRECT']\n";

#[test]
fn prepare_profile_yaml_rejects_invalid_yaml_and_unsafe_file_references() {
    for invalid in [
        "proxies: [",
        "[a, b]",
        "proxies: invalid",
        "proxies: []\nrules: {malformed: rule}",
        "proxies: []\nrule-providers: {outside: {type: file, path: /data/outside.yaml}}",
        "proxy-providers: {outside: {type: http, url: 'https://example.invalid/nodes', path: ../outside.yaml}}",
        r"proxy-providers: {outside: {type: http, url: 'https://example.invalid/nodes', path: 'C:\outside.yaml'}}",
        "proxy-providers: {outside: {type: file, path: rules/relative.yaml}}",
        "proxies: []\nrule-providers: {outside: {type: http, url: 'file:///data/outside.yaml'}}",
        "proxies: []\ngeodata: {mmdb-path: /data/outside.mmdb}",
        "proxies: []\nx: &provider {type: file, path: ../outside.yaml}\nrule-providers: {outside: {<<: *provider}}",
        "proxies: []\nhttp-actions: [{action: map-local, match: 'http://example.invalid/*', file: ../fixture.txt}]",
    ] {
        assert!(
            prepare_profile_yaml(invalid, &Settings::default()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn prepare_profile_yaml_preserves_supported_mobile_config_with_old_settings() {
    let settings: Settings =
        serde_json::from_str(r#"{"mixed_port":17892,"dns_override":false}"#).unwrap();
    let raw = "proxies: []\nproxy-providers: {nodes: {type: http, url: 'https://example.invalid/nodes', path: './providers/nodes.yaml'}}\nrule-providers: {inline: {type: inline, behavior: classical, payload: ['DOMAIN,example.invalid']}}\nrules: ['MATCH,DIRECT']\nexternal-controller: '0.0.0.0:9090'\nlisteners: [{type: socks, listen: '0.0.0.0', port: 1080}]\nallow-lan: true\ntun: {enable: true, auto-route: true}\ndns: {enable: false, listen: '0.0.0.0:53', nameserver: ['1.1.1.1']}\n";
    let prepared = prepare_profile_yaml(raw, &settings).unwrap();
    let config: Value = yaml_serde::from_str(&prepared).unwrap();
    assert_eq!(config["mixed-port"], 17892);
    assert_eq!(config["allow-lan"], false);
    assert_eq!(config["bind-address"], "127.0.0.1");
    assert!(
        config["external-controller"]
            .as_str()
            .unwrap()
            .starts_with("127.0.0.1:")
    );
    assert!(config["listeners"].is_null());
    assert_eq!(config["tun"].as_mapping().unwrap().len(), 1);
    assert_eq!(config["tun"]["enable"], false);
    assert_eq!(config["dns"]["listen"], "127.0.0.1:0");
    assert_eq!(config["dns"]["enable"], true);
    assert_eq!(config["dns"]["nameserver"][0], "1.1.1.1");
    assert_eq!(
        config["proxy-providers"]["nodes"]["path"],
        "providers/nodes.yaml"
    );
    assert_eq!(
        config["rule-providers"]["inline"]["payload"][0],
        "DOMAIN,example.invalid"
    );
    assert_eq!(config["rules"][0], "MATCH,DIRECT");
}

#[test]
fn prepare_profile_yaml_import_reopens_private_copy_and_preserves_it_on_failure() {
    let root = tempfile::tempdir().unwrap();
    let private = root.path().join("private");
    let chosen = root.path().join("selected.yaml");
    std::fs::write(&chosen, VALID).unwrap();
    assert!(!saved_profile(&private).unwrap());
    import_file(&private, std::fs::File::open(&chosen).unwrap()).unwrap();
    std::fs::remove_file(&chosen).unwrap();
    let destination = private.join("profiles/imported.yaml");
    assert_eq!(std::fs::read_to_string(&destination).unwrap(), VALID);
    assert!(saved_profile(&private).unwrap());

    for bad in [
        b"proxies: [".to_vec(),
        b"proxies: []\nproxy-providers: {bad: {type: file, path: ../fixture.yaml}}".to_vec(),
        b"proxies: []\nhttp-actions: [{action: map-local, match: 'http://example.invalid/*', file: ../fixture.txt}]".to_vec(),
        vec![0xff],
        vec![b'x'; PROFILE_LIMIT + 1],
    ] {
        std::fs::write(&chosen, bad).unwrap();
        assert!(import_file(&private, std::fs::File::open(&chosen).unwrap()).is_err());
        assert_eq!(std::fs::read_to_string(&destination).unwrap(), VALID);
        assert!(saved_profile(&private).unwrap());
    }

    let replacement = "proxies: []\nrules: ['MATCH,REJECT']\n";
    std::fs::write(&chosen, replacement).unwrap();
    import_file(&private, std::fs::File::open(&chosen).unwrap()).unwrap();
    assert_eq!(std::fs::read_to_string(&destination).unwrap(), replacement);
}

#[test]
fn prepare_profile_yaml_keeps_mobile_dns_authoritative_over_profile_modules() {
    let raw = "proxies: []\nprofile-modules: [{name: example, rules: ['DOMAIN,example.invalid,DIRECT'], dns: {enable: false, listen: '0.0.0.0:53', nftset: {}}}]\n";
    let prepared = prepare_profile_yaml(raw, &Settings::default()).unwrap();
    let config: Value = yaml_serde::from_str(&prepared).unwrap();
    assert!(config["profile-modules"][0]["dns"].is_null());
    assert_eq!(
        config["profile-modules"][0]["rules"][0],
        "DOMAIN,example.invalid,DIRECT"
    );
    assert_eq!(config["dns"]["listen"], "127.0.0.1:0");
    assert_eq!(config["dns"]["enable"], true);
}
