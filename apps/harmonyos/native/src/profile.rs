use anyhow::{Context, Result, ensure};
use clash_client_core::config::{self, PROFILE_LIMIT, Settings, Store};
use std::{fs::File, io::Read, path::Path};
use url::Url;
use yaml_serde::{Mapping, Value};

const IMPORTED_PROFILE: &str = "profiles/imported.yaml";

/// Compile a local profile without starting the core or accessing the network.
pub fn prepare_profile_yaml(source: &str, prefs: &Settings) -> Result<String> {
    let mut candidate = Value::Mapping(config::parse_profile(source)?);
    candidate.apply_merge()?;
    let map = candidate
        .as_mapping_mut()
        .context("Expected a profile mapping")?;
    validate_file_references(map)?;
    validate_and_protect_sections(map)?;

    let mut prefs = prefs.clone();
    prefs.direct_download_port = 0;
    prefs.claude_protection = None;
    let runtime = config::runtime_config(&yaml_serde::to_string(&candidate)?, &prefs)?;
    config::mobile_safe_config(&runtime)
}

fn validate_file_references(map: &mut Mapping) -> Result<()> {
    for key in ["proxies", "proxy-groups"] {
        if let Some(nodes) = map.get(key).filter(|value| !value.is_null()) {
            let nodes = nodes
                .as_sequence()
                .context("Expected a list of proxies or groups")?;
            for node in nodes {
                ensure!(node.is_mapping(), "Expected a proxy or group mapping");
                if key == "proxies" && node["type"].as_str() == Some("ssh") {
                    ensure!(
                        node["private-key"].as_str().is_none_or(|key| {
                            key.is_empty()
                                || key.trim_start().starts_with("-----BEGIN ")
                                    && key.contains("PRIVATE KEY-----")
                        }),
                        "SSH requires an inline private key"
                    );
                }
            }
        }
    }

    for key in ["proxy-providers", "rule-providers"] {
        let Some(providers) = map.get_mut(key).filter(|value| !value.is_null()) else {
            continue;
        };
        let providers = providers
            .as_mapping_mut()
            .context("Expected a provider mapping")?;
        for provider in providers.values_mut() {
            let provider = provider
                .as_mapping_mut()
                .context("Expected a provider definition")?;
            let kind = provider.get("type").and_then(Value::as_str);
            match (key, kind) {
                (_, Some("http")) => {
                    let raw = provider
                        .get("url")
                        .and_then(Value::as_str)
                        .context("HTTP provider URL is missing")?;
                    let url = Url::parse(raw).context("Invalid provider URL")?;
                    ensure!(
                        matches!(url.scheme(), "http" | "https") && url.host().is_some(),
                        "Provider URL must use HTTP or HTTPS"
                    );
                    if let Some(path) = provider.get_mut("path").filter(|path| !path.is_null()) {
                        let raw = path.as_str().context("Expected a provider cache path")?;
                        *path = Value::String(provider_cache_path(raw)?);
                    }
                    if key == "proxy-providers" {
                        provider.remove("allow-external-plugin");
                    }
                }
                ("rule-providers", Some("inline")) => {
                    ensure!(
                        !provider.contains_key("path"),
                        "Inline providers cannot refer to a file"
                    );
                }
                _ => anyhow::bail!("Only HTTP providers and inline rule providers are supported"),
            }
        }
    }

    if let Some(actions) = map.get("http-actions").filter(|value| !value.is_null()) {
        let actions = actions
            .as_sequence()
            .context("Expected a list of HTTP actions")?;
        for action in actions {
            let action = action
                .as_mapping()
                .context("Expected an HTTP action mapping")?;
            ensure!(
                action.get("file").is_none_or(Value::is_null),
                "HTTP actions cannot refer to a file"
            );
        }
    }

    if let Some(geodata) = map.get_mut("geodata").filter(|value| !value.is_null()) {
        let geodata = geodata
            .as_mapping_mut()
            .context("Expected a geodata mapping")?;
        ensure!(
            ["mmdb-path", "asn-path", "geosite-path"]
                .iter()
                .all(|key| !geodata.contains_key(*key)),
            "Geodata files are managed by the app"
        );
        geodata.remove("auto-update");
        geodata.remove("url");
    }
    map.remove("tls");
    Ok(())
}

fn validate_and_protect_sections(map: &mut Mapping) -> Result<()> {
    ensure!(
        map.get("profile")
            .is_none_or(|profile| profile.is_null() || profile.is_mapping()),
        "Expected a profile settings mapping"
    );
    if let Some(rules) = map.get("rules").filter(|value| !value.is_null()) {
        ensure!(
            rules
                .as_sequence()
                .is_some_and(|rules| rules.iter().all(Value::is_string)),
            "Expected a list of rule strings"
        );
    }
    if let Some(dns) = map.get_mut("dns").and_then(Value::as_mapping_mut) {
        dns.remove("nftset");
    }
    // The core composes module DNS after reading top-level DNS. Keep the
    // mobile resolver and user preferences authoritative at that boundary.
    if let Some(modules) = map
        .get_mut("profile-modules")
        .filter(|value| !value.is_null())
    {
        let modules = modules
            .as_sequence_mut()
            .context("Expected a list of profile modules")?;
        for module in modules {
            module
                .as_mapping_mut()
                .context("Expected a profile module mapping")?
                .remove("dns");
        }
    }
    Ok(())
}

fn provider_cache_path(path: &str) -> Result<String> {
    ensure!(
        !path.starts_with('/') && !path.contains(['\\', ':', '\0']),
        "Provider cache path must be relative"
    );
    let parts: Vec<_> = path
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .collect();
    ensure!(
        !parts.is_empty() && !parts.contains(&".."),
        "Provider cache path must stay inside the app"
    );
    if parts[0] == "providers" {
        ensure!(parts.len() > 1, "Provider cache path must name a file");
        Ok(parts.join("/"))
    } else {
        Ok(format!("providers/{}", parts.join("/")))
    }
}

pub fn import_file(root: &Path, source: File) -> Result<()> {
    let metadata = source.metadata()?;
    ensure!(metadata.is_file(), "Expected a regular YAML file");
    ensure!(
        metadata.len() <= PROFILE_LIMIT as u64,
        "Profile exceeds the import size limit"
    );
    let mut raw = String::new();
    source
        .take(PROFILE_LIMIT as u64 + 1)
        .read_to_string(&mut raw)?;
    ensure!(
        raw.len() <= PROFILE_LIMIT,
        "Profile exceeds the import size limit"
    );
    let store = Store::at(root.to_owned())?;
    prepare_profile_yaml(&raw, &profile_settings(&store)?)?;
    config::atomic_write(&store.root.join(IMPORTED_PROFILE), raw.as_bytes())
}

/// Re-open the private copy and re-validate it using the current preferences.
pub fn saved_profile(root: &Path) -> Result<bool> {
    let path = root.join(IMPORTED_PROFILE);
    let raw = match config::read_profile(&path) {
        Ok(raw) => raw,
        Err(error) if file_missing(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    let store = Store::at(root.to_owned())?;
    prepare_profile_yaml(&raw, &profile_settings(&store)?)?;
    Ok(true)
}

fn profile_settings(store: &Store) -> Result<Settings> {
    match store.read_settings() {
        Err(error) if file_missing(&error) => Ok(Settings::default()),
        result => result,
    }
}

fn file_missing(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
