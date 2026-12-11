use super::{
    CustomProfile, ExtensionDiff, ExtensionMode, NodeChanges, ScriptApproval, StandardExtension,
    apply_standard_with_policy, compile_custom, named_positions, rewrite_outbound_references,
    script, sequence,
};
use crate::config::{
    PROFILE_LIMIT, Settings, Store, SubscriptionGroupConflictPolicy, parse_profile,
    read_config_text,
};
use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;
use yaml_serde::Mapping;

#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProfileExtension {
    pub mode: ExtensionMode,
    pub standard: StandardExtension,
    pub custom: Option<CustomProfile>,
    pub script: Option<ScriptApproval>,
}

impl fmt::Debug for ProfileExtension {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileExtension")
            .field("mode", &self.mode)
            .field("custom", &self.custom.is_some())
            .field("script", &self.script.is_some())
            .finish_non_exhaustive()
    }
}

impl ProfileExtension {
    pub fn validate_sources(&self) -> Result<()> {
        if let Some(custom) = &self.custom {
            super::custom::validate_sources(&custom.providers)?;
        }
        Ok(())
    }

    pub fn active_script(&self) -> Result<Option<&ScriptApproval>> {
        if self.mode == ExtensionMode::Standard {
            return Ok(None);
        }
        let approval = self.script.as_ref().context("请选择并批准订阅脚本")?;
        approval.snapshot_name()?;
        Ok(Some(approval))
    }

    pub fn requires_snapshot(&self) -> bool {
        self.custom.is_some() || self.mode != ExtensionMode::Standard
    }

    pub fn base_source<'a>(
        &self,
        raw: &'a str,
        sources: &BTreeMap<Uuid, Mapping>,
    ) -> Result<Cow<'a, str>> {
        if let Some(custom) = &self.custom {
            return compile_custom(custom, sources).map(Cow::Owned);
        }
        Ok(Cow::Borrowed(raw))
    }

    /// The host supplies the result of its isolated script worker, if enabled.
    pub fn compose<'a>(
        &self,
        base: &'a str,
        output: Option<&serde_json::Value>,
    ) -> Result<Cow<'a, str>> {
        self.compose_with_policy(base, output, SubscriptionGroupConflictPolicy::PreferLocal)
    }

    pub fn compose_with_policy<'a>(
        &self,
        base: &'a str,
        output: Option<&serde_json::Value>,
        conflict_policy: SubscriptionGroupConflictPolicy,
    ) -> Result<Cow<'a, str>> {
        let scripted = self.active_script()?.is_some();
        ensure!(
            scripted == output.is_some(),
            "订阅脚本候选缺失或与模式不一致"
        );
        let standard = self.mode != ExtensionMode::Script && !self.standard.is_empty();
        if !scripted && !standard {
            return Ok(Cow::Borrowed(base));
        }
        let source = parse_extension_source(base)?;
        let mut candidate = source.clone();
        if let Some(output) = output {
            let input = script_config(&source)?;
            let output = script::validate_candidate(&input, output.clone())?;
            for field in script::EDITABLE_FIELDS {
                let before = input.get(field);
                let after = output.get(field);
                if before != after {
                    if let Some(value) = after {
                        candidate.insert(field.into(), yaml_serde::to_value(value)?);
                    } else {
                        candidate.shift_remove(field);
                    }
                }
            }
        }
        if standard {
            apply_standard_with_policy(&mut candidate, &self.standard, conflict_policy)?;
        }
        if scripted {
            check_script_references(&source, &mut candidate)?;
        }
        let candidate = yaml_serde::to_string(&candidate)?;
        ensure!(
            candidate.len() <= PROFILE_LIMIT,
            "订阅扩展候选超过 10 MiB 限制"
        );
        Ok(Cow::Owned(candidate))
    }

    pub fn script_input(&self, base: &str) -> Result<serde_json::Value> {
        script_config(&parse_extension_source(base)?)
    }
}

fn parse_extension_source(raw: &str) -> Result<Mapping> {
    let map = parse_profile(raw).map_err(|_| anyhow!("订阅扩展无法读取源 YAML"))?;
    ensure!(!map.contains_key("<<"), "订阅扩展无法解析顶层 YAML 合并键");
    Ok(map)
}

fn script_config(map: &Mapping) -> Result<serde_json::Value> {
    let mut input = serde_json::Map::new();
    for (key, value) in map {
        let Some(key) = key.as_str() else { continue };
        if key == "secret" || key.starts_with("external-controller") {
            continue;
        }
        match serde_json::to_value(value) {
            Ok(value) => {
                input.insert(key.into(), value);
            }
            Err(_) if script::EDITABLE_FIELDS.contains(&key) => {
                return Err(anyhow!("订阅脚本字段无法转换为 JSON：{key}"));
            }
            Err(_) => {}
        }
    }
    Ok(serde_json::Value::Object(input))
}

fn check_script_references(before: &Mapping, after: &mut Mapping) -> Result<()> {
    let positions = |map: &Mapping| -> Result<BTreeSet<String>> {
        let mut names = BTreeSet::new();
        for field in ["proxies", "proxy-groups"] {
            let entries = sequence(map.get(field), field)?;
            names.extend(
                named_positions(entries, field)?
                    .into_keys()
                    .map(str::to_owned),
            );
        }
        Ok(names)
    };
    let old = positions(before)?;
    let present = positions(after)?;
    let removed: NodeChanges<'_> = old
        .difference(&present)
        .map(|name| (name.as_str(), None))
        .collect();
    if removed.is_empty() {
        return Ok(());
    }
    rewrite_outbound_references(after, &removed, &mut ExtensionDiff::default())
}

/// Layered rules and overrides can retain a policy that an extension removed.
pub fn validate_profile_extension_references(previous: &str, effective: &str) -> Result<()> {
    let before = parse_profile(previous).map_err(|_| anyhow!("订阅扩展无法读取原有策略"))?;
    let mut after = super::super::rule_sets::parse_compiled_payload(effective)
        .map_err(|_| anyhow!("订阅扩展无法读取候选策略"))?;
    check_script_references(
        &before,
        after
            .as_mapping_mut()
            .context("订阅扩展候选必须是 YAML 对象")?,
    )
}

/// Return locations without copying node credentials, URLs or rule text into the preview.
pub fn profile_extension_diff(raw: &str, composed: &str) -> Result<ExtensionDiff> {
    if raw == composed {
        return Ok(ExtensionDiff::default());
    }
    let before = parse_profile(raw).map_err(|_| anyhow!("订阅扩展无法读取源 YAML"))?;
    let after = parse_profile(composed).map_err(|_| anyhow!("订阅扩展无法读取候选 YAML"))?;
    let mut result = ExtensionDiff::default();
    for key in ["proxies", "proxy-groups", "rules"] {
        let old = sequence(before.get(key), key)?;
        let new = sequence(after.get(key), key)?;
        for index in 0..old.len().max(new.len()) {
            let target = match (old.get(index), new.get(index)) {
                (None, Some(_)) => &mut result.added,
                (Some(_), None) => &mut result.removed,
                (left, right) if left != right => &mut result.changed,
                _ => continue,
            };
            target.push(format!("{key}[{}]", index + 1));
        }
    }
    Ok(result)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AppliedProfileExtension {
    pub draft: ProfileExtension,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snapshot: Option<Snapshot>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Snapshot {
    source_sha256: String,
    artifact_sha256: String,
    providers: BTreeMap<Uuid, String>,
}

impl AppliedProfileExtension {
    pub fn provider_sha256(&self, provider: Uuid) -> Option<&str> {
        self.snapshot
            .as_ref()?
            .providers
            .get(&provider)
            .map(String::as_str)
    }
}

fn sha256(bytes: &[u8]) -> String {
    crate::file_hash::hex(Sha256::digest(bytes))
}

fn snapshot_sha256(
    draft: &ProfileExtension,
    snapshot: &Snapshot,
    composed: &str,
) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(serde_json::to_vec(&(
        draft,
        &snapshot.source_sha256,
        &snapshot.providers,
    ))?);
    hash.update(Sha256::digest(composed.as_bytes()));
    Ok(crate::file_hash::hex(hash.finalize()))
}

impl Store {
    /// The immutable artifact has no runtime effect until the settings transaction
    /// publishes its reference. Its address binds the approved script and inputs.
    pub fn persist_profile_extension(
        &self,
        id: &str,
        raw: &str,
        draft: ProfileExtension,
        composed: &str,
        providers: BTreeMap<Uuid, String>,
    ) -> Result<AppliedProfileExtension> {
        let snapshot = if draft.requires_snapshot() {
            ensure!(
                composed.len() <= PROFILE_LIMIT,
                "订阅扩展候选超过 10 MiB 限制"
            );
            let mut snapshot = Snapshot {
                source_sha256: sha256(raw.as_bytes()),
                artifact_sha256: String::new(),
                providers,
            };
            snapshot.artifact_sha256 = snapshot_sha256(&draft, &snapshot, composed)?;
            self.persist_extension_artifact(&snapshot_name(id, &snapshot)?, composed)?;
            Some(snapshot)
        } else {
            None
        };
        Ok(AppliedProfileExtension { draft, snapshot })
    }

    /// Used by cold runtime, including the Android VPN service, before the other layers.
    /// A mismatched or missing artifact requires a fresh preview, never evaluation here.
    pub fn profile_extension_source<'a>(
        &self,
        id: &str,
        raw: &'a str,
        settings: &Settings,
    ) -> Result<Cow<'a, str>> {
        let Some(extension) = settings.profile_extensions.get(id) else {
            return Ok(Cow::Borrowed(raw));
        };
        if !extension.draft.requires_snapshot() {
            return extension.draft.compose_with_policy(
                raw,
                None,
                settings.subscription_group_conflict_policy,
            );
        }
        let snapshot = extension
            .snapshot
            .as_ref()
            .context("订阅扩展快照缺失，请重新预览")?;
        ensure!(
            snapshot.source_sha256 == sha256(raw.as_bytes()),
            "订阅源已改变，请重新预览扩展"
        );
        let path = self
            .extension_directory()?
            .join(snapshot_name(id, snapshot)?);
        let composed = read_artifact(&path)?;
        ensure!(
            snapshot_sha256(&extension.draft, snapshot, &composed)? == snapshot.artifact_sha256,
            "订阅扩展快照内容校验失败"
        );
        Ok(Cow::Owned(composed))
    }

    pub fn save_profile_provider_snapshot(&self, provider: Uuid, raw: &str) -> Result<String> {
        ensure!(raw.len() <= PROFILE_LIMIT, "节点来源超过 10 MiB 限制");
        let digest = sha256(raw.as_bytes());
        self.persist_extension_artifact(&provider_name(provider, &digest)?, raw)?;
        Ok(digest)
    }

    pub fn read_profile_provider_snapshot(&self, provider: Uuid, digest: &str) -> Result<String> {
        let path = self
            .extension_directory()?
            .join(provider_name(provider, digest)?);
        let snapshot = read_artifact(&path)?;
        ensure!(
            sha256(snapshot.as_bytes()) == digest,
            "节点来源快照内容校验失败"
        );
        Ok(snapshot)
    }

    fn persist_extension_artifact(&self, name: &str, raw: &str) -> Result<()> {
        let directory = self.extension_directory()?;
        fs::create_dir_all(directory)?;
        let directory = self.extension_directory()?;
        let path = directory.join(name);
        let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
        temporary.write_all(raw.as_bytes())?;
        temporary.as_file().sync_all()?;
        match temporary.persist_noclobber(&path) {
            Ok(_) => Ok(()),
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                ensure!(read_artifact(&path)? == raw, "订阅扩展快照内容校验失败");
                Ok(())
            }
            Err(error) => Err(error.error.into()),
        }
    }

    fn extension_directory(&self) -> Result<PathBuf> {
        let directory = self.root.canonicalize()?.join("profile-extensions");
        match fs::symlink_metadata(&directory) {
            Ok(metadata) => ensure!(
                metadata.is_dir() && directory.canonicalize()? == directory,
                "订阅扩展快照目录无效"
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(directory)
    }
}

fn snapshot_name(id: &str, snapshot: &Snapshot) -> Result<String> {
    let digest = &snapshot.artifact_sha256;
    let id = Uuid::parse_str(id).context("订阅 ID 无效")?;
    validate_digest(digest)?;
    Ok(format!("{id}-{digest}.yaml"))
}

fn provider_name(provider: Uuid, digest: &str) -> Result<String> {
    validate_digest(digest)?;
    Ok(format!("provider-{provider}-{digest}.yaml"))
}

fn validate_digest(digest: &str) -> Result<()> {
    ensure!(
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "订阅扩展快照摘要无效"
    );
    Ok(())
}

fn read_artifact(path: &Path) -> Result<String> {
    ensure!(
        fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
            && path.canonicalize()?.parent() == path.parent(),
        "订阅扩展快照缺失，请重新预览"
    );
    read_config_text(path, PROFILE_LIMIT).map_err(|_| anyhow!("无法读取订阅扩展快照"))
}
