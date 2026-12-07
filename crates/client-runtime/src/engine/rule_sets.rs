use super::*;
use crate::config::rule_sets::*;
use std::collections::BTreeSet;

pub(super) fn parse_payload(raw: &str, managed: bool) -> Result<yaml_serde::Value> {
    if managed {
        parse_managed_yaml(raw)
    } else {
        Ok(yaml_serde::from_str(raw)?)
    }
}

pub(super) fn emit_payload(value: &yaml_serde::Value, managed: bool) -> Result<String> {
    if managed {
        emit_managed_payload(value.as_mapping().context("无效运行配置")?)
    } else {
        Ok(yaml_serde::to_string(value)?)
    }
}

pub(super) struct PrivateRuleSets {
    available: Catalog,
    deferred: Option<(String, Catalog)>,
}

impl PrivateRuleSets {
    pub(super) fn capture(store: &Store) -> Result<Self> {
        let mut available = Catalog::load(&store.root)?;
        available
            .sets
            .retain(|set| set.snapshot_bytes(&store.runtime()).is_ok());
        Ok(Self {
            available,
            deferred: None,
        })
    }

    fn missing(&self, desired: &Catalog, profile: &str) -> bool {
        desired.view(profile).bindings.iter().any(|binding| {
            !desired.find(binding.set_id).is_ok_and(|set| {
                self.available
                    .find(set.id)
                    .is_ok_and(|cached| cached.snapshot_path() == set.snapshot_path())
            })
        })
    }
}

impl Engine {
    pub(super) fn private_missing(&self, catalog: &Catalog, profile: &str) -> bool {
        self.private_rule_sets
            .as_ref()
            .is_some_and(|state| state.missing(catalog, profile))
    }

    pub(super) fn effective_catalog<'a>(&'a self, saved: &'a Catalog) -> &'a Catalog {
        self.private_rule_sets
            .as_ref()
            .and_then(|state| state.deferred.as_ref())
            .filter(|(id, _)| self.settings.active_profile.as_ref() == Some(id))
            .map_or(saved, |(_, catalog)| catalog)
    }

    pub(crate) fn rule_sets_pending(&self, profile: &str) -> bool {
        self.private_rule_sets
            .as_ref()
            .and_then(|state| state.deferred.as_ref())
            .is_some_and(|(id, _)| {
                id == profile && self.settings.active_profile.as_ref() == Some(id)
            })
    }

    fn pending_sets(&self, desired: &Catalog) -> BTreeSet<RuleSetId> {
        let mut pending = BTreeSet::new();
        let Some((profile, live)) = self
            .private_rule_sets
            .as_ref()
            .and_then(|state| state.deferred.as_ref())
            .filter(|(id, _)| self.settings.active_profile.as_ref() == Some(id))
        else {
            return pending;
        };
        let current = live.view(profile).bindings;
        let next = desired.view(profile).bindings;
        for position in 0..current.len().max(next.len()) {
            let before = current.get(position);
            let after = next.get(position);
            if before != after {
                pending.extend(before.into_iter().chain(after).map(|b| b.set_id));
            } else if let Some(binding) = after {
                let provider = |catalog: &Catalog| {
                    catalog
                        .find(binding.set_id)
                        .ok()
                        .map(|s| (s.revision, s.format, s.behavior))
                };
                if provider(live) != provider(desired) {
                    pending.insert(binding.set_id);
                }
            }
        }
        pending
    }

    pub(super) fn clear_replaced_rule_set_deferral(&mut self) {
        if let Some(state) = &mut self.private_rule_sets
            && state
                .deferred
                .as_ref()
                .is_some_and(|(id, _)| self.settings.active_profile.as_ref() != Some(id))
        {
            state.deferred = None;
        }
    }

    fn current_catalog(&self, expected: u64) -> Result<Catalog> {
        ensure!(self.remote.is_none(), "规则集更改必须由后台所有者提交");
        ensure!(
            !crate::profile_transaction::pending(&self.store.root)?,
            "配置事务尚待恢复"
        );
        self.settings.require_mutable()?;
        self.store.read_settings()?.require_mutable()?;
        let catalog = Catalog::load(&self.store.root)?;
        catalog.check_generation(expected)?;
        Ok(catalog)
    }

    fn catalog_payload(&self, profile: &str, catalog: &Catalog) -> Result<String> {
        let (builtin, raw) = self.rule_source(profile)?;
        let overrides = overrides::GlobalOverride::applied(
            &self.store,
            self.settings.global_override_enabled,
            builtin,
        )?;
        Self::profile_payload_with_catalog(
            &self.store,
            &raw,
            &self.settings,
            profile,
            builtin,
            overrides.as_ref(),
            catalog,
        )
    }

    async fn save_catalog(
        &mut self,
        previous: &Catalog,
        next: &Catalog,
        changed: &[String],
    ) -> Result<()> {
        self.current_catalog(previous.generation)?;
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        transaction.stage(
            &self.store.root.join("rule-sets.json"),
            &serde_json::to_vec_pretty(next)?,
        )?;
        let mut active = None;
        let mut defer = false;
        for profile in changed {
            let payload = self.catalog_payload(profile, next)?;
            let selected = self.settings.active_profile.as_ref() == Some(profile);
            if selected && self.private_missing(next, profile) {
                defer = true;
            }
            if selected && !defer {
                active = Some(payload);
            } else {
                self.validate_candidate(&payload, &self.store.runtime(), true)
                    .await?;
            }
        }
        if let Some(payload) = active {
            self.commit_profile_with_catalog(
                transaction,
                &payload,
                self.settings.active_profile.as_deref(),
                None,
                previous,
                next,
            )
            .await?;
        } else {
            transaction.prepare()?;
            if let Err(e) = transaction.commit() {
                transaction.rollback().context(Recovery::FilesFailed)?;
                return Err(e);
            }
        }
        if let Some(profile) = &self.settings.active_profile
            && changed.contains(profile)
            && let Some(state) = &mut self.private_rule_sets
        {
            if defer {
                if state.deferred.as_ref().is_none_or(|(id, _)| id != profile) {
                    state.deferred = Some((profile.clone(), previous.clone()));
                }
            } else {
                state.deferred = None;
            }
        }
        self.invalidate_views();
        Ok(())
    }

    fn retire_snapshot(&self, set: &RuleSet) {
        if self.private_rule_sets.as_ref().is_some_and(|s| {
            s.available
                .find(set.id)
                .is_ok_and(|old| old.snapshot_path() == set.snapshot_path())
        }) {
            return;
        }
        let runtime = self.store.runtime();
        // Never unlink an unexpected file or a redirected path.
        if set.snapshot_bytes(&runtime).is_ok()
            && std::fs::remove_file(runtime.join(set.snapshot_path())).is_err()
        {
            append(&self.logs, "[客户端] 未能清理旧规则集快照");
        }
    }

    pub async fn commit_rule_set(
        &mut self,
        draft: RuleSetImport,
        bytes: &[u8],
        expected: u64,
    ) -> Result<RuleSetStatus> {
        let _transition = self.store.protection_transition_lock()?;
        let previous = self.current_catalog(expected)?;
        let set = previous.candidate(&draft, bytes, expected)?;
        let id = set.id;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut next = previous.clone();
        next.select(set.clone(), now)?;
        let refs: Vec<String> = next.references(id).into_iter().map(str::to_owned).collect();
        std::fs::create_dir_all(cache_directory(&self.store.runtime())?)?;
        for profile in &self.profiles {
            self.catalog_payload(&profile.id, &next)?;
        }
        if self.running() {
            let raw = read_runtime_config(&self.store.runtime().join("config.yaml"))?;
            let config = parse_managed_yaml(&raw)?;
            let effective = self.effective_catalog(&previous);
            let owners = if effective.sets.is_empty() {
                &next
            } else {
                effective
            };
            owners.protect_paths(
                config.as_mapping().context("Invalid live mapping")?,
                &self.store.runtime(),
                self.settings.active_profile.as_deref().unwrap_or_default(),
            )?;
        }
        // Strict isolated profile makes the core load a provider even before its first user binding.
        let mut probe = yaml_serde::Mapping::new();
        probe.insert("strict".into(), true.into());
        inject_rule_sets(
            &mut probe,
            RuleSetView {
                sets: std::slice::from_ref(&set),
                bindings: &[Binding {
                    set_id: id,
                    target: "DIRECT".into(),
                }],
            },
        )?;
        let probe = serialize_managed_yaml(&probe)?;
        let created = set.install_snapshot(&self.store.runtime(), bytes)?;
        let result = async {
            self.validate_candidate(&probe, &self.store.runtime(), true)
                .await?;
            self.save_catalog(&previous, &next, &refs).await
        }
        .await;
        if let Err(error) = result {
            // An unsuccessful runtime restore can still be serving the new path even when disk rolled back.
            if created
                && !previous
                    .find(id)
                    .is_ok_and(|old| old.snapshot_path() == set.snapshot_path())
                && !error
                    .downcast_ref::<Recovery>()
                    .is_some_and(|recovery| recovery.critical())
                && matches!(
                    crate::profile_transaction::pending(&self.store.root),
                    Ok(false)
                )
                && Catalog::load(&self.store.root).is_ok_and(|saved| {
                    !saved
                        .sets
                        .iter()
                        .any(|old| old.snapshot_path() == set.snapshot_path())
                })
            {
                self.retire_snapshot(&set);
            }
            return Err(error);
        }
        if let Ok(old) = previous.find(id)
            && old.snapshot_path() != set.snapshot_path()
        {
            self.retire_snapshot(old);
        }

        let mut status = next.status[&id].clone();
        status.pending_activation = self.pending_sets(&next).contains(&id);
        Ok(status)
    }

    pub async fn bind_rule_sets(
        &mut self,
        profile_id: &str,
        bindings: Vec<Binding>,
        expected: u64,
    ) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::RuleSetBindings {
                profile_id: profile_id.into(),
                bindings,
                expected,
            })
            .await?;
            return Ok(());
        }
        let _transition = self.store.protection_transition_lock()?;
        self.require_unprotected_profile(profile_id)?;
        let previous = self.current_catalog(expected)?;
        let mut next = previous.clone();
        for binding in &bindings {
            next.find(binding.set_id)?
                .snapshot_bytes(&self.store.runtime())?;
        }
        if bindings.is_empty() {
            next.bindings.remove(profile_id);
        } else {
            next.bindings.insert(profile_id.into(), bindings);
        }
        next.advance()?;
        self.save_catalog(&previous, &next, &[profile_id.to_owned()])
            .await
    }

    pub async fn remove_rule_set(&mut self, id: RuleSetId, expected: u64) -> Result<()> {
        if self.remote.is_some() {
            self.remote_mutate(ControlCommand::RuleSetRemove { id, expected })
                .await?;
            return Ok(());
        }
        let _transition = self.store.protection_transition_lock()?;
        let previous = self.current_catalog(expected)?;
        let mut next = previous.clone();
        if let Some(profile) = self.settings.active_profile.as_deref()
            && self.rule_sets_pending(profile)
        {
            ensure!(
                !self
                    .effective_catalog(&previous)
                    .view(profile)
                    .bindings
                    .iter()
                    .any(|b| b.set_id == id),
                "运行中的内核仍在使用此规则集"
            );
        }
        next.remove(id)?;
        self.save_catalog(&previous, &next, &[]).await?;
        self.retire_snapshot(previous.find(id)?);
        Ok(())
    }

    pub async fn rule_set_list(&self) -> Result<Catalog> {
        if let Some(remote) = &self.remote {
            return remote.request(ControlCommand::RuleSetList).await;
        }
        let mut catalog = Catalog::load(&self.store.root)?;
        let pending = self.pending_sets(&catalog);
        for (id, status) in &mut catalog.status {
            status.pending_activation = pending.contains(id);
        }
        Ok(catalog)
    }

    pub async fn rule_set_preview(
        &self,
        id: RuleSetId,
        include_revision: bool,
    ) -> Result<serde_json::Value> {
        if let Some(remote) = &self.remote {
            return remote
                .request(ControlCommand::RuleSetPreview {
                    id,
                    include_revision,
                })
                .await;
        }
        let catalog = Catalog::load(&self.store.root)?;
        let set = catalog.find(id)?;
        let bytes = set.snapshot_bytes(&self.store.runtime())?;
        let excerpt = if set.format == Format::Mrs {
            None
        } else {
            Some(
                std::str::from_utf8(&bytes)?
                    .chars()
                    .take(2048)
                    .collect::<String>(),
            )
        };
        let active = self.settings.active_profile.as_deref().unwrap_or_default();
        let rule_count = if set.format == Format::Mrs
            && self.running()
            && !self.pending_sets(&catalog).contains(&id)
            && catalog.view(active).bindings.iter().any(|b| b.set_id == id)
        {
            self.api
                .rule_provider_count(&format!("cor-set-{}", id.0))
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let mut preview = json!({
            "id": id, "format": set.format, "behavior": set.behavior,
            "bytes": bytes.len(), "excerpt": excerpt, "rule_count": rule_count,
        });
        if include_revision {
            preview["revision"] = json!(set.revision);
            preview["catalog_generation"] = json!(catalog.generation);
        }
        Ok(preview)
    }

    pub async fn acquire_rule_set(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        operation: ControlCommand,
        mut disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<RuleSetStatus> {
        let remote = shared.lock().await.remote.clone();
        if let Some(remote) = remote {
            let result = remote.request(operation).await?;
            shared
                .lock()
                .await
                .apply_meta(remote.request(ControlCommand::Meta).await?)?;
            return Ok(result);
        }
        let (mut job, draft, file, expected, captured, port) = {
            let engine = shared.lock().await;
            let (draft, file, expected) = match operation {
                ControlCommand::RuleSetImport {
                    draft,
                    file,
                    expected,
                } => (draft, file, expected),
                ControlCommand::RuleSetRefresh { id } => {
                    let catalog = Catalog::load(&engine.store.root)?;
                    let set = catalog.find(id)?;
                    (
                        RuleSetImport {
                            id: Some(id),
                            label: set.label.clone(),
                            source: set.source.clone(),
                            format: set.format,
                            behavior: set.behavior,
                        },
                        None,
                        catalog.generation,
                    )
                }
                _ => bail!("无效规则集操作"),
            };
            let catalog = engine.current_catalog(expected)?;
            let captured = draft.id.map(|id| catalog.find(id).cloned()).transpose()?;
            (
                engine.subscription_updates.begin("下载正在进行")?,
                draft,
                file,
                expected,
                captured,
                engine.running().then_some(engine.settings.download_ports()),
            )
        };
        let download = async {
            match (&draft.source, file) {
                (RuleSetSource::LocalSnapshot, Some(path)) => {
                    tokio::task::spawn_blocking(move || read_snapshot(&path)).await?
                }
                (RuleSetSource::LocalSnapshot, None) => bail!("请重新选择本地规则集文件"),
                (RuleSetSource::Https(url), None) => download_https(url, port).await,
                _ => bail!("来源与规则集文件不匹配"),
            }
        };
        let result = job.download(download, &mut disconnected).await;
        let mut engine = shared.lock().await;
        job.ensure_current(&disconnected)?;
        let catalog = engine.current_catalog(expected)?;
        if let Some(captured) = captured {
            ensure!(catalog.find(captured.id)? == &captured, "规则集来源已更改");
        }
        let id = draft.id;
        let result = match result {
            Ok(bytes) => engine.commit_rule_set(draft, &bytes, expected).await,
            Err(err) => Err(err),
        };
        if let Err(error) = &result
            && let Some(id) = id
        {
            let notice = match error.downcast_ref::<Recovery>() {
                // Never write status into a catalog whose disk recovery still needs attention.
                Some(Recovery::FilesFailed | Recovery::FilesAndRuntimeFailed) => return result,
                Some(Recovery::RuntimeFailed) => REFRESH_FAILED_RECOVERY_UNCONFIRMED,
                _ => REFRESH_FAILED_SNAPSHOT_KEPT,
            };
            let _transition = engine.store.protection_transition_lock()?;
            let mut catalog = engine.current_catalog(expected)?;
            if let Some(status) = catalog.status.get_mut(&id) {
                status.last_error = Some(notice.into());
                atomic_write(
                    &engine.store.root.join("rule-sets.json"),
                    &serde_json::to_vec_pretty(&catalog)?,
                )?;
                engine.invalidate_views();
            }
        }
        result
    }
}

async fn download_https(
    url: &reqwest::Url,
    port: Option<crate::network::DownloadPorts>,
) -> Result<Vec<u8>> {
    ensure!(url.scheme() == "https" && url.has_host(), "需要 HTTPS URL");
    let mut last = None;
    let routes = crate::network::available_routes(port, "https");
    for (index, route) in routes.iter().enumerate() {
        for attempt in 0..2 {
            let retry_slow =
                clash_client_core::download::monitor_slow(index + 1 < routes.len(), attempt);
            match download_route(url, route, retry_slow).await {
                Ok(bytes) => return Ok(bytes),
                Err(error) => {
                    let retry = clash_client_core::download::retry_same_route(&error, attempt);
                    last = Some(error);
                    if !retry {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("没有可用下载路由")))
}

async fn download_route(
    url: &reqwest::Url,
    route: &clash_client_core::network::Route,
    retry_slow: bool,
) -> Result<Vec<u8>> {
    let client = route
        .apply(
            clash_client_core::network::client_builder()
                .https_only(true)
                .connect_timeout(Duration::from_secs(5))
                .read_timeout(Duration::from_secs(15))
                .timeout(Duration::from_secs(30)),
        )?
        .build()?;
    let mut response = client
        .get(url.clone())
        .send()
        .await
        .map_err(|e| e.without_url())?;
    ensure!(
        response.status().is_success(),
        "规则集下载失败 HTTP {}",
        response.status()
    );
    clash_client_core::download::require_complete_response(&response)?;
    ensure!(
        response
            .content_length()
            .is_none_or(|n| n <= SNAPSHOT_LIMIT as u64),
        "规则集超过 8 MiB"
    );
    let mut bytes = Vec::new();
    let mut watchdog = clash_client_core::download::Watchdog::new(retry_slow);
    while let Some(chunk) = watchdog
        .chunk(&mut response)
        .await
        .context("规则集传输失败")?
    {
        let chunk = chunk.as_ref();
        ensure!(
            chunk.len() <= SNAPSHOT_LIMIT - bytes.len(),
            "规则集超过 8 MiB"
        );
        bytes.extend_from_slice(chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
