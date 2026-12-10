//! Manifest schema, validation and matching for import plugins.

use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const SUPPORTED_API_VERSION: u32 = 1;
pub const MAX_PLUGIN_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_REQUESTS: u8 = 1;
pub const MAX_REQUESTS_LIMIT: u8 = 8;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub api_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_entry")]
    pub entry: String,
    #[serde(default, rename = "match")]
    pub matcher: MatchSpec,
    #[serde(default)]
    pub lifecycle: LifecycleSpec,
    #[serde(default)]
    pub fields: Vec<FieldSpec>,
    #[serde(default)]
    pub permissions: PermissionsSpec,
}

fn default_entry() -> String {
    "entry.js".to_owned()
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchSpec {
    #[serde(default)]
    pub schemes: Vec<String>,
    #[serde(default)]
    pub url_prefixes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleSpec {
    #[serde(default)]
    pub before_activate: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    Text,
    Secret,
    Checkbox,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldSpec {
    pub key: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: FieldType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub placeholder: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionsSpec {
    #[serde(default)]
    pub network: NetworkPermissions,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPermissions {
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default = "default_https_only")]
    pub https_only: bool,
    #[serde(default = "default_max_requests")]
    pub max_requests: u8,
}

impl Default for NetworkPermissions {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            https_only: default_https_only(),
            max_requests: default_max_requests(),
        }
    }
}

fn default_https_only() -> bool {
    true
}

fn default_max_requests() -> u8 {
    DEFAULT_MAX_REQUESTS
}

pub fn validate_plugin_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty() && id.len() <= 64,
        "插件 ID 长度必须在 1 到 64 个字符之间"
    );
    ensure!(
        !id.contains("..")
            && !id.starts_with('.')
            && !id.ends_with('.')
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
        "插件 ID 只能包含 ASCII 字母、数字、点、短横线或下划线"
    );
    Ok(())
}

fn validate_entry_filename(entry: &str) -> Result<()> {
    ensure!(
        !entry.is_empty()
            && entry.len() <= 128
            && !entry.contains('/')
            && !entry.contains('\\')
            && !entry.contains("..")
            && entry.ends_with(".js"),
        "插件入口必须是同目录下的 .js 文件名"
    );
    Ok(())
}

fn validate_field_key(key: &str) -> Result<()> {
    ensure!(
        !key.is_empty()
            && key.len() <= 64
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "插件字段键名无效：{key}"
    );
    Ok(())
}

impl PluginManifest {
    pub fn parse_json(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_PLUGIN_BYTES,
            "插件清单超过 1 MiB 大小限制"
        );
        let manifest: Self = serde_json::from_slice(bytes).context("无法解析插件 manifest.json")?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.api_version == SUPPORTED_API_VERSION,
            "不支持的插件 api_version：{}（当前仅支持 {}）",
            self.api_version,
            SUPPORTED_API_VERSION
        );
        validate_plugin_id(&self.id)?;
        ensure!(
            !self.name.trim().is_empty() && self.name.len() <= 128,
            "插件名称不能为空且不能超过 128 字节"
        );
        ensure!(
            !self.version.trim().is_empty() && self.version.len() <= 64,
            "插件版本不能为空且不能超过 64 字节"
        );
        ensure!(self.description.len() <= 512, "插件描述不能超过 512 字节");
        validate_entry_filename(&self.entry)?;

        for scheme in &self.matcher.schemes {
            ensure!(
                !scheme.is_empty()
                    && scheme.bytes().all(|b| b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'+' | b'-' | b'.'))
                    && scheme.as_bytes()[0].is_ascii_lowercase(),
                "插件匹配的 scheme 无效：{scheme}"
            );
        }

        let mut seen_keys = BTreeSet::new();
        for field in &self.fields {
            validate_field_key(&field.key)?;
            ensure!(
                seen_keys.insert(field.key.as_str()),
                "插件清单包含重复字段键名：{}",
                field.key
            );
            ensure!(
                !field.label.trim().is_empty() && field.label.len() <= 128,
                "插件字段标签无效：{}",
                field.key
            );
        }

        ensure!(
            self.permissions.network.max_requests <= MAX_REQUESTS_LIMIT,
            "插件声明的 max_requests 超过上限 {MAX_REQUESTS_LIMIT}"
        );
        for host in &self.permissions.network.allowed_hosts {
            validate_host_pattern(host)?;
        }
        Ok(())
    }

    pub fn matches_input(&self, input: &str) -> bool {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some((scheme, _)) = trimmed.split_once("://") {
            let lower = scheme.to_ascii_lowercase();
            if self.matcher.schemes.iter().any(|item| item == &lower) {
                return true;
            }
        }
        self.matcher
            .url_prefixes
            .iter()
            .any(|prefix| !prefix.is_empty() && trimmed.starts_with(prefix))
    }

    pub fn is_secret_field(&self, key: &str) -> bool {
        self.fields
            .iter()
            .any(|field| field.key == key && field.kind == FieldType::Secret)
    }

    pub fn check_request_url(&self, url: &Url, input_hosts: &BTreeSet<String>) -> Result<()> {
        match url.scheme() {
            "https" => {}
            "http" if !self.permissions.network.https_only => {}
            "http" => bail!("插件未声明允许 HTTP，仅允许 HTTPS 请求"),
            other => bail!("插件请求不支持协议：{other}"),
        }
        ensure!(
            url.username().is_empty() && url.password().is_none(),
            "插件请求地址不能在 URL 中携带基础认证凭据"
        );
        let host = url
            .host_str()
            .context("插件请求地址缺少主机名")?
            .to_ascii_lowercase();
        ensure!(
            !is_blocked_local_host(&host),
            "插件禁止访问本机回环或链路本地地址"
        );
        let allowed = self
            .permissions
            .network
            .allowed_hosts
            .iter()
            .any(|pattern| host_matches_pattern(&host, pattern, input_hosts));
        ensure!(
            allowed,
            "插件请求的主机 {host} 不在 manifest.json 声明的 allowed_hosts 白名单中"
        );
        Ok(())
    }
}

fn validate_host_pattern(pattern: &str) -> Result<()> {
    if pattern == "*" || pattern == "*input-host*" {
        return Ok(());
    }
    let domain = pattern.strip_prefix("*.").unwrap_or(pattern);
    ensure!(
        !domain.is_empty()
            && !domain.contains('*')
            && !domain.contains('/')
            && !domain.contains(':')
            && domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')),
        "插件 allowed_hosts 模式无效：{pattern}"
    );
    Ok(())
}

fn host_matches_pattern(host: &str, pattern: &str, input_hosts: &BTreeSet<String>) -> bool {
    if pattern == "*" {
        return true;
    }
    if pattern == "*input-host*" {
        return input_hosts.contains(host);
    }
    let pattern = pattern.to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host.ends_with(&format!(".{suffix}")) && host.len() > suffix.len() + 1
    } else {
        host == pattern
    }
}

fn is_blocked_local_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare == "localhost" || bare.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
    }
    false
}

/// Extract normalized hostnames from raw input and field values so `*input-host*`
/// only authorizes hosts explicitly supplied by the user.
pub fn collect_input_hosts(
    raw_input: Option<&str>,
    fields: &std::collections::BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    for candidate in raw_input
        .into_iter()
        .chain(fields.values().map(String::as_str))
    {
        extract_hosts_from_str(candidate, &mut hosts);
    }
    hosts
}

fn extract_hosts_from_str(text: &str, out: &mut BTreeSet<String>) {
    if let Ok(url) = Url::parse(text.trim()) {
        if let Some(host) = url.host_str()
            && matches!(url.scheme(), "http" | "https")
        {
            out.insert(host.to_ascii_lowercase());
        }
        for (_, value) in url.query_pairs() {
            if let Ok(nested) = Url::parse(value.trim())
                && matches!(nested.scheme(), "http" | "https")
                && let Some(host) = nested.host_str()
            {
                out.insert(host.to_ascii_lowercase());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_validates_and_matches_schemes_and_hosts() {
        let raw = serde_json::json!({
            "api_version": 1,
            "id": "example.nextin",
            "name": "Nextin",
            "version": "1.0.0",
            "match": { "schemes": ["nextin"], "url_prefixes": ["https://sub.example.invalid/"] },
            "lifecycle": { "before_activate": true },
            "fields": [
                { "key": "uri", "label": "URI", "type": "text", "required": true },
                { "key": "token", "label": "Token", "type": "secret" }
            ],
            "permissions": {
                "network": {
                    "allowed_hosts": ["*.example.invalid", "*input-host*"],
                    "https_only": true,
                    "max_requests": 3
                }
            }
        });
        let manifest = PluginManifest::parse_json(&serde_json::to_vec(&raw).unwrap()).unwrap();
        assert!(
            manifest.matches_input("nextin://install?url=https%3A%2F%2Fcdn.other.invalid%2Fsub")
        );
        assert!(manifest.matches_input("https://sub.example.invalid/abc"));
        assert!(!manifest.matches_input("https://unrelated.invalid/abc"));
        assert!(manifest.is_secret_field("token"));
        assert!(!manifest.is_secret_field("uri"));

        let hosts = collect_input_hosts(
            Some("nextin://install?url=https%3A%2F%2Fcdn.other.invalid%2Fsub"),
            &Default::default(),
        );
        assert!(
            manifest
                .check_request_url(
                    &Url::parse("https://api.example.invalid/v1").unwrap(),
                    &hosts
                )
                .is_ok()
        );
        assert!(
            manifest
                .check_request_url(
                    &Url::parse("https://cdn.other.invalid/sub").unwrap(),
                    &hosts
                )
                .is_ok()
        );
        assert!(
            manifest
                .check_request_url(&Url::parse("https://evil.invalid/steal").unwrap(), &hosts)
                .is_err()
        );
        assert!(
            manifest
                .check_request_url(&Url::parse("https://127.0.0.1/controller").unwrap(), &hosts)
                .is_err()
        );
    }
}
