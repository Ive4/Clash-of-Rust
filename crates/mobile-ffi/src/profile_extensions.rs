//! Review and install profile extensions without changing the saved source.
use super::{
    NativeHost, Session, backup::StampSet, compile_mobile_runtime, core, read_saved_settings,
};
use anyhow::{Context, Result, ensure};
use core::config::{
    PROFILE_LIMIT, Profile, Settings, Store,
    overrides::GlobalOverride,
    parse_profile,
    profile_extensions::{
        AppliedProfileExtension, ExtensionDiff, MAX_SCRIPT_BYTES, ProfileExtension, ProviderSource,
        ScriptApproval, ScriptDraft, profile_extension_diff, validate_profile_extension_references,
    },
    read_profile,
    rule_sets::Catalog,
};
use core::rule_manager::Document;
use reqwest::Url;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt, sync::Arc, time::Duration};
use uuid::Uuid;
use yaml_serde::Mapping;

#[derive(Debug)]
pub struct PreviewExpired;

impl fmt::Display for PreviewExpired {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("订阅扩展预览已过期，请重新预览")
    }
}

impl std::error::Error for PreviewExpired {}

pub struct ProfileExtensionPreview {
    ticket: Uuid,
    id: String,
    raw: String,
    previous: Option<String>,
    draft: ProfileExtension,
    store: Store,
    settings: Settings,
    profiles: Vec<Profile>,
    native: Arc<dyn NativeHost>,
    stamps: StampSet,
    running: bool,
    vpn: bool,
    generation: Option<u64>,
    application_supported: bool,
    sources: Sources,
    routes: Vec<core::network::Route>,
}

pub struct PreparedProfileExtension {
    preview: ProfileExtensionPreview,
    candidate: String,
    effective: String,
    pub diff: ExtensionDiff,
}

pub(super) struct RuntimeReview<'a> {
    pub effective: &'a str,
    pub generation: Option<u64>,
    pub stamps: &'a StampSet,
}

impl PreparedProfileExtension {
    pub fn ticket(&self) -> Uuid {
        self.preview.ticket
    }

    pub fn matches_ticket(&self, ticket: &str) -> bool {
        Uuid::parse_str(ticket).is_ok_and(|value| value == self.ticket())
    }
}

#[derive(Default)]
struct Sources {
    parsed: BTreeMap<Uuid, Mapping>,
    digests: BTreeMap<Uuid, String>,
    downloaded: BTreeMap<Uuid, String>,
    bytes: usize,
}

impl Sources {
    fn insert(&mut self, id: Uuid, raw: &str) -> Result<()> {
        self.bytes += raw.len();
        ensure!(
            self.bytes <= PROFILE_LIMIT,
            "所有节点来源合计不得超过 10 MiB"
        );
        let parsed =
            parse_profile(raw).map_err(|_| anyhow::anyhow!("节点来源不是有效的订阅配置"))?;
        self.parsed.insert(id, parsed);
        self.digests.insert(id, digest(raw));
        Ok(())
    }
}

impl Session {
    pub fn profile_extension(&self, id: &str) -> Result<ProfileExtension> {
        self.extension_profile(id)?;
        Ok(self
            .settings
            .profile_extensions
            .get(id)
            .map(|saved| saved.draft.clone())
            .unwrap_or_default())
    }

    pub fn approve_profile_script(
        &self,
        id: &str,
        source: String,
        origin: Option<Url>,
    ) -> Result<ScriptApproval> {
        self.ensure_storage_ready()?;
        self.settings.require_mutable()?;
        self.extension_profile(id)?;
        ensure!(!source.trim().is_empty(), "订阅脚本不能为空");
        let draft = ScriptDraft {
            id: Uuid::new_v4(),
            content_sha256: digest(&source),
            source,
            origin,
        };
        self.store.save_script_draft(&draft)?;
        Ok(ScriptApproval {
            script_id: draft.id,
            content_sha256: draft.content_sha256,
        })
    }

    pub fn profile_extension_routes(&self) -> Vec<core::network::Route> {
        core::network::download_routes(self.running.then_some(self.settings.download_ports()), None)
    }

    pub fn begin_profile_extension_preview(
        &self,
        id: &str,
        draft: ProfileExtension,
    ) -> Result<ProfileExtensionPreview> {
        self.ensure_storage_ready()?;
        self.settings.require_mutable()?;
        self.extension_profile(id)?;
        draft.validate_sources()?;
        draft.active_script()?;
        let runtime = self.store.runtime();
        let mut stamps = StampSet::new(&self.store.root, &runtime)?;
        for name in [
            "settings.json",
            "profiles.json",
            "merge.yaml",
            "rule-sets.json",
        ] {
            stamps.record(&self.store.root.join(name), false)?;
        }
        ensure!(
            read_saved_settings(&self.store.root)? == self.settings
                && self.store.profiles()? == self.profiles,
            PreviewExpired
        );
        let source = self.store.profile_path(id)?;
        stamps.record(&source, true)?;
        let raw = read_profile(&source)?;
        let previous = self
            .store
            .profile_extension_source(id, &raw, &self.settings)
            .ok()
            .and_then(|source| (source != raw).then(|| source.into_owned()));
        let active = self.settings.active_profile.as_deref() == Some(id);
        if active && self.running {
            let path = runtime.join("config.yaml");
            stamps.record(&path, true)?;
            stamps.providers(&core::config::read_runtime_config(&path)?)?;
        }
        let generation = active
            .then(|| self.backup_generation())
            .transpose()?
            .flatten();
        let mut sources = Sources::default();
        if let Some(custom) = &draft.custom {
            for provider in &custom.providers {
                if let ProviderSource::ProfileSnapshot { profile_id } = &provider.source {
                    let path = self.extension_source_path(id, profile_id)?;
                    stamps.record(&path, true)?;
                    sources.insert(provider.id, &read_profile(&path)?)?;
                }
            }
        }
        Ok(ProfileExtensionPreview {
            ticket: Uuid::new_v4(),
            id: id.into(),
            raw,
            previous,
            draft,
            store: Store {
                root: self.store.root.clone(),
            },
            settings: self.settings.clone(),
            profiles: self.profiles.clone(),
            native: self.native.clone(),
            stamps,
            running: self.running,
            vpn: self.vpn,
            generation,
            application_supported: self.application_runtime_supported(&self.settings, id)?,
            sources,
            routes: self.profile_extension_routes(),
        })
    }

    pub fn commit_profile_extension(
        &mut self,
        ticket: Uuid,
        prepared: PreparedProfileExtension,
    ) -> Result<()> {
        self.ensure_storage_ready()?;
        self.settings.require_mutable()?;
        let PreparedProfileExtension {
            preview,
            candidate,
            effective,
            ..
        } = prepared;
        ensure!(
            ticket == preview.ticket
                && self.settings == preview.settings
                && self.profiles == preview.profiles
                && self.running == preview.running
                && self.vpn == preview.vpn
                && self.application_runtime_supported(&self.settings, &preview.id)?
                    == preview.application_supported
                && preview.stamps.matches(),
            PreviewExpired
        );
        let active = self.settings.active_profile.as_deref() == Some(&preview.id);
        if active {
            ensure!(
                self.backup_generation()? == preview.generation,
                PreviewExpired
            );
        }
        if let Some(approval) = preview.draft.active_script()? {
            self.store.read_approved_script(approval)?;
        }
        let document = (self.rule_profile == preview.id)
            .then(|| Document::from_raw(&preview.id, false, &candidate))
            .transpose()?;
        let mut settings = self.settings.clone();
        if preview.draft == ProfileExtension::default() {
            settings.profile_extensions.remove(&preview.id);
        } else {
            for (id, raw) in preview.sources.downloaded {
                let saved = self.store.save_profile_provider_snapshot(id, &raw)?;
                ensure!(
                    preview.sources.digests.get(&id) == Some(&saved),
                    PreviewExpired
                );
            }
            let applied = self.store.persist_profile_extension(
                &preview.id,
                &preview.raw,
                preview.draft,
                &candidate,
                preview.sources.digests,
            )?;
            settings
                .profile_extensions
                .insert(preview.id.clone(), Arc::new(applied));
        }
        ensure!(preview.stamps.matches(), PreviewExpired);
        if active {
            self.apply_settings_checked(
                settings,
                None,
                Some(RuntimeReview {
                    effective: &effective,
                    generation: preview.generation,
                    stamps: &preview.stamps,
                }),
            )?;
            self.node.clear();
            self.clear_snapshot();
        } else {
            self.store.save_settings(&settings)?;
            self.settings = settings;
        }
        if let Some(document) = document {
            self.rule_document = document;
        }
        Ok(())
    }

    pub(super) fn refreshed_profile_extension(
        &self,
        id: &str,
        raw: &str,
    ) -> Result<Option<AppliedProfileExtension>> {
        let Some(saved) = self.settings.profile_extensions.get(id) else {
            return Ok(None);
        };
        if !saved.draft.requires_snapshot() {
            return Ok(None);
        }
        let previous = read_profile(&self.store.profile_path(id)?)?;
        if raw == previous {
            return Ok(None);
        }
        self.store
            .profile_extension_source(id, &previous, &self.settings)?;
        let mut sources = Sources::default();
        if let Some(custom) = &saved.draft.custom {
            for provider in &custom.providers {
                let expected = saved
                    .provider_sha256(provider.id)
                    .context("节点来源未预览")?;
                let source = match &provider.source {
                    ProviderSource::ProfileSnapshot { profile_id } => {
                        read_profile(&self.extension_source_path(id, profile_id)?)?
                    }
                    ProviderSource::Https { .. } => self
                        .store
                        .read_profile_provider_snapshot(provider.id, expected)?,
                };
                sources.insert(provider.id, &source)?;
                ensure!(
                    sources
                        .digests
                        .get(&provider.id)
                        .is_some_and(|value| value == expected),
                    "节点来源已变更，请重新预览订阅扩展"
                );
            }
        }
        let candidate = compose(
            self.native.as_ref(),
            &self.store,
            raw,
            &saved.draft,
            &sources.parsed,
        )?;
        self.store
            .persist_profile_extension(id, raw, saved.draft.clone(), &candidate, sources.digests)
            .map(Some)
    }

    fn extension_profile(&self, id: &str) -> Result<()> {
        ensure!(
            self.profiles
                .iter()
                .any(|profile| profile.id == id && !profile.is_default()),
            "默认直连配置不能编辑，或订阅已不存在"
        );
        Ok(())
    }

    fn extension_source_path(&self, id: &str, source: &str) -> Result<std::path::PathBuf> {
        ensure!(id != source, "自建配置不能引用自身");
        self.extension_profile(source)?;
        self.store.profile_path(source)
    }
}

impl ProfileExtensionPreview {
    pub async fn prepare(mut self) -> Result<PreparedProfileExtension> {
        if let Some(custom) = &self.draft.custom {
            for (index, provider) in custom.providers.iter().enumerate() {
                if let ProviderSource::Https { url } = &provider.source {
                    let download = core::subscription::download_https_routes(url, &self.routes)
                        .await
                        .map_err(|_| {
                            anyhow::anyhow!("无法下载第 {} 个 HTTPS 节点来源", index + 1)
                        })?;
                    self.sources.insert(provider.id, &download.raw)?;
                    self.sources.downloaded.insert(provider.id, download.raw);
                }
            }
        }
        tokio::task::spawn_blocking(move || self.preflight()).await?
    }

    fn preflight(mut self) -> Result<PreparedProfileExtension> {
        ensure!(self.stamps.matches(), PreviewExpired);
        let candidate = compose(
            self.native.as_ref(),
            &self.store,
            &self.raw,
            &self.draft,
            &self.sources.parsed,
        )?;
        let diff =
            profile_extension_diff(self.previous.as_deref().unwrap_or(&self.raw), &candidate)?;
        let overrides =
            GlobalOverride::applied(&self.store, self.settings.global_override_enabled, false)?;
        let catalog = Catalog::load(&self.store.root)?;
        let runtime = self.store.runtime();
        super::rule_sets::verify_bound_snapshots(&catalog, &self.id, &runtime)?;
        let payload = compile_mobile_runtime(
            &self.store,
            &candidate,
            &self.settings,
            &self.id,
            false,
            overrides.as_ref(),
            &catalog,
        )?;
        validate_profile_extension_references(&self.raw, &payload)?;
        if let Some(previous) = &self.previous {
            validate_profile_extension_references(previous, &payload)?;
        }
        let effective = core::application_rules::runtime(
            &candidate,
            &payload,
            &self.settings,
            &self.id,
            self.application_supported,
        )?;
        self.stamps.providers(&effective)?;
        self.native
            .validate_backup_runtime(&runtime, &effective)
            .context("订阅扩展候选未通过 Android 配置检查")?;
        ensure!(self.stamps.matches(), PreviewExpired);
        Ok(PreparedProfileExtension {
            preview: self,
            candidate,
            effective,
            diff,
        })
    }
}

fn compose(
    native: &dyn NativeHost,
    store: &Store,
    raw: &str,
    draft: &ProfileExtension,
    sources: &BTreeMap<Uuid, Mapping>,
) -> Result<String> {
    let base = draft.base_source(raw, sources)?;
    let output = if let Some(approval) = draft.active_script()? {
        let input = draft.script_input(&base)?;
        let source = store.read_approved_script(approval)?;
        Some(native.evaluate_profile_script(&source, &input)?)
    } else {
        None
    };
    Ok(draft.compose(&base, output.as_ref())?.into_owned())
}

pub struct DownloadedProfileScript {
    pub origin: Url,
    pub source: String,
}

pub async fn download_profile_script(
    text: &str,
    routes: &[core::network::Route],
) -> Result<DownloadedProfileScript> {
    let url = Url::parse(text.trim()).context("订阅脚本需要有效的 HTTPS 地址")?;
    ensure!(
        url.as_str().len() <= 8 * 1024
            && url.scheme() == "https"
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none(),
        "订阅脚本来源需要不含登录凭据的 HTTPS 地址"
    );
    for route in routes {
        let result: Result<String> = async {
            let client = route
                .apply(core::network::client_builder())?
                .https_only(true)
                .referer(false)
                .timeout(Duration::from_secs(15))
                .build()?;
            let mut response = client.get(url.clone()).send().await?.error_for_status()?;
            ensure!(
                response.content_length().unwrap_or_default() <= MAX_SCRIPT_BYTES as u64,
                "订阅脚本超过 1 MiB 限制"
            );
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                ensure!(
                    chunk.len() <= MAX_SCRIPT_BYTES - body.len(),
                    "订阅脚本超过 1 MiB 限制"
                );
                body.extend_from_slice(&chunk);
            }
            String::from_utf8(body).context("订阅脚本需要 UTF-8 文本")
        }
        .await;
        if let Ok(source) = result {
            return Ok(DownloadedProfileScript {
                origin: url,
                source,
            });
        }
    }
    anyhow::bail!("无法读取 HTTPS 脚本，请检查地址、编码和大小")
}

fn digest(raw: &str) -> String {
    core::file_hash::hex(Sha256::digest(raw.as_bytes()))
}
