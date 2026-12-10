use super::*;
use crate::config::rule_sets::*;
use std::collections::{BTreeMap, BTreeSet};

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

fn missing_in_available(available: &Catalog, desired: &Catalog, profile: &str) -> bool {
    desired.view(profile).bindings.iter().any(|binding| {
        !desired.find(binding.set_id).is_ok_and(|set| {
            available
                .find(set.id)
                .is_ok_and(|cached| cached.snapshot_path() == set.snapshot_path())
        })
    })
}

fn compile_catalog_payload(
    store: &Store,
    profiles: &[Profile],
    settings: &Settings,
    ingress: RuleIngress,
    profile_id: &str,
    catalog: &Catalog,
) -> Result<super::ProfilePayload> {
    let profile = profiles
        .iter()
        .find(|p| p.id == profile_id)
        .context("订阅不存在")?;
    let builtin = profile.is_default();
    let raw = read_profile(&store.profile_path(profile_id)?)?;
    let source = store.profile_extension_source(profile_id, &raw, settings)?;
    let overrides =
        overrides::GlobalOverride::applied(store, settings.global_override_enabled, builtin)?;
    let ordinary = Engine::compiled_profile_payload(
        store,
        &source,
        settings,
        profile_id,
        builtin,
        overrides.as_ref(),
        catalog,
    )?;
    super::ProfilePayload::compile(
        store, None, &source, ordinary, settings, profile_id, ingress,
    )
}

fn retire_snapshot_with(
    store: &Store,
    available_private: Option<&Catalog>,
    logs: &LogBuffer,
    set: &RuleSet,
) {
    if available_private.is_some_and(|available| {
        available
            .find(set.id)
            .is_ok_and(|old| old.snapshot_path() == set.snapshot_path())
    }) {
        return;
    }
    let runtime = store.runtime();
    // Never unlink an unexpected file or a redirected path.
    if set.snapshot_bytes(&runtime).is_ok()
        && std::fs::remove_file(runtime.join(set.snapshot_path())).is_err()
    {
        append(logs, "[客户端] 未能清理旧规则集快照");
    }
}

fn cleanup_orphaned_snapshot(
    store: &Store,
    previous: &Catalog,
    available_private: Option<&Catalog>,
    logs: &LogBuffer,
    set: &RuleSet,
    error: Option<&anyhow::Error>,
) {
    // An unsuccessful runtime restore can still be serving the new path even when disk rolled back.
    let critical = error.is_some_and(|err| {
        err.downcast_ref::<Recovery>()
            .is_some_and(|recovery| recovery.critical())
    });
    if !previous
        .find(set.id)
        .is_ok_and(|old| old.snapshot_path() == set.snapshot_path())
        && !critical
        && matches!(crate::profile_transaction::pending(&store.root), Ok(false))
        && Catalog::load(&store.root).is_ok_and(|saved| {
            !saved
                .sets
                .iter()
                .any(|old| old.snapshot_path() == set.snapshot_path())
        })
    {
        retire_snapshot_with(store, available_private, logs, set);
    }
}

struct RuleSetPrepInput {
    store: Store,
    profiles: Vec<Profile>,
    settings: Settings,
    available_private: Option<Catalog>,
    effective_catalog: Catalog,
    running: bool,
    ingress: RuleIngress,
    validation: super::ValidationContext,
    previous: Catalog,
}

struct PreparedRuleSetCommit {
    previous: Catalog,
    next: Catalog,
    set: RuleSet,
    refs: Vec<String>,
    ref_payloads: BTreeMap<String, super::ProfilePayload>,
    prevalidated: BTreeSet<String>,
    next_catalog_json: Vec<u8>,
    created: bool,
    prep_input: RuleSetPrepInput,
}

async fn prepare_rule_set_commit(
    prep: RuleSetPrepInput,
    draft: RuleSetImport,
    bytes: Vec<u8>,
    expected: u64,
) -> Result<PreparedRuleSetCommit> {
    let store = prep.store.clone();
    let profiles = prep.profiles.clone();
    let settings = prep.settings.clone();
    let effective_catalog = prep.effective_catalog.clone();
    let previous = prep.previous.clone();
    let running = prep.running;
    let ingress = prep.ingress;
    let available_private = prep.available_private.clone();
    let logs = prep.validation.logs.clone();

    let (next, set, refs, ref_payloads, probe, next_catalog_json, created) =
        tokio::task::spawn_blocking(move || -> Result<_> {
            let set = previous.candidate(&draft, &bytes, expected)?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let mut next = previous.clone();
            next.select(set.clone(), now)?;
            let refs: Vec<String> = next
                .references(set.id)
                .into_iter()
                .map(str::to_owned)
                .collect();
            let ref_set: BTreeSet<&str> = refs.iter().map(String::as_str).collect();
            std::fs::create_dir_all(cache_directory(&store.runtime())?)?;
            let mut ref_payloads = BTreeMap::new();
            for profile in &profiles {
                let payload = compile_catalog_payload(
                    &store,
                    &profiles,
                    &settings,
                    ingress,
                    &profile.id,
                    &next,
                )?;
                if ref_set.contains(profile.id.as_str()) {
                    ref_payloads.insert(profile.id.clone(), payload);
                }
            }
            if running {
                let raw = read_runtime_config(&store.runtime().join("config.yaml"))?;
                let config = parse_managed_yaml(&raw)?;
                let owners = if effective_catalog.sets.is_empty() {
                    &next
                } else {
                    &effective_catalog
                };
                owners.protect_paths(
                    config.as_mapping().context("Invalid live mapping")?,
                    &store.runtime(),
                    settings.active_profile.as_deref().unwrap_or_default(),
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
                        set_id: set.id,
                        target: "DIRECT".into(),
                    }],
                },
            )?;
            let probe = serialize_managed_yaml(&probe)?;
            let next_catalog_json = serde_json::to_vec_pretty(&next)?;
            let created = set.install_snapshot(&store.runtime(), &bytes)?;
            Ok((
                next,
                set,
                refs,
                ref_payloads,
                probe,
                next_catalog_json,
                created,
            ))
        })
        .await??;

    let validation_result = async {
        prep.validation
            .validate_candidate(&probe, &prep.store.runtime(), true)
            .await?;
        let mut prevalidated = BTreeSet::new();
        for (profile, payload) in &ref_payloads {
            let selected = prep.settings.active_profile.as_deref() == Some(profile.as_str());
            let defer = selected
                && prep
                    .available_private
                    .as_ref()
                    .is_some_and(|avail| missing_in_available(avail, &next, profile));
            if !selected || defer || !prep.running {
                prep.validation
                    .validate_candidate(&payload.ordinary, &prep.store.runtime(), true)
                    .await?;
                super::desktop_application::validate_staged_application_rules_with(
                    payload,
                    &prep.validation,
                    &prep.store.runtime(),
                    true,
                )
                .await?;
                prevalidated.insert(profile.clone());
            }
        }
        Ok::<_, anyhow::Error>(prevalidated)
    }
    .await;

    let prevalidated = match validation_result {
        Ok(prevalidated) => prevalidated,
        Err(error) => {
            if created {
                let store = prep.store.clone();
                let previous = prep.previous.clone();
                let set = set.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    cleanup_orphaned_snapshot(
                        &store,
                        &previous,
                        available_private.as_ref(),
                        &logs,
                        &set,
                        None,
                    );
                })
                .await;
            }
            return Err(error);
        }
    };

    Ok(PreparedRuleSetCommit {
        previous: prep.previous.clone(),
        next,
        set,
        refs,
        ref_payloads,
        prevalidated,
        next_catalog_json,
        created,
        prep_input: prep,
    })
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
        missing_in_available(&self.available, desired, profile)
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

    fn catalog_payload(&self, profile: &str, catalog: &Catalog) -> Result<super::ProfilePayload> {
        compile_catalog_payload(
            &self.store,
            &self.profiles,
            &self.settings,
            self.desktop_rule_ingress(),
            profile,
            catalog,
        )
    }

    async fn save_catalog(
        &mut self,
        previous: &Catalog,
        next: &Catalog,
        changed: &[String],
    ) -> Result<()> {
        self.save_catalog_with_prepared(previous, next, changed, None, &BTreeSet::new(), None)
            .await
    }

    async fn save_catalog_with_prepared(
        &mut self,
        previous: &Catalog,
        next: &Catalog,
        changed: &[String],
        prepared_payloads: Option<&BTreeMap<String, super::ProfilePayload>>,
        prevalidated: &BTreeSet<String>,
        next_catalog_json: Option<&[u8]>,
    ) -> Result<()> {
        self.current_catalog(previous.generation)?;
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        let encoded;
        let json_bytes = match next_catalog_json {
            Some(bytes) => bytes,
            None => {
                encoded = serde_json::to_vec_pretty(next)?;
                &encoded
            }
        };
        transaction.stage(&self.store.root.join("rule-sets.json"), json_bytes)?;
        let mut active = None;
        let mut defer = false;
        for profile in changed {
            let payload = match prepared_payloads.and_then(|map| map.get(profile)) {
                Some(payload) => payload.clone(),
                None => self.catalog_payload(profile, next)?,
            };
            let selected = self.settings.active_profile.as_ref() == Some(profile);
            if selected && self.private_missing(next, profile) {
                defer = true;
            }
            if selected && !defer {
                active = Some(payload);
            } else if !prevalidated.contains(profile) {
                self.validate_candidate(&payload.ordinary, &self.store.runtime(), true)
                    .await?;
                self.validate_staged_application_rules(&payload, true)
                    .await?;
            }
        }
        if let Some(payload) = active {
            let active = self.settings.active_profile.clone();
            self.commit_profile_with_catalog(
                transaction,
                &payload,
                active.as_deref(),
                super::ProfileCommitMode::Ordinary(None),
                previous,
                next,
            )
            .await?;
        } else {
            transaction.prepare()?;
            if let Err(e) = transaction.commit_with_logs(&self.logs) {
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
        retire_snapshot_with(
            &self.store,
            self.private_rule_sets
                .as_ref()
                .map(|state| &state.available),
            &self.logs,
            set,
        );
    }

    fn rule_set_prep_input(&self, previous: Catalog) -> RuleSetPrepInput {
        RuleSetPrepInput {
            store: self.store.clone(),
            profiles: self.profiles.clone(),
            settings: self.settings.clone(),
            available_private: self
                .private_rule_sets
                .as_ref()
                .map(|state| state.available.clone()),
            effective_catalog: self.effective_catalog(&previous).clone(),
            running: self.running(),
            ingress: self.desktop_rule_ingress(),
            validation: self.validation_context(),
            previous,
        }
    }

    fn matches_rule_set_prep(&self, prep: &RuleSetPrepInput, current: &Catalog) -> bool {
        self.profiles == prep.profiles
            && self.settings == prep.settings
            && self.running() == prep.running
            && self.desktop_rule_ingress() == prep.ingress
            && self
                .private_rule_sets
                .as_ref()
                .map(|state| &state.available)
                == prep.available_private.as_ref()
            && self.effective_catalog(current) == &prep.effective_catalog
    }

    fn cleanup_prepared_snapshot(
        &self,
        prepared: &PreparedRuleSetCommit,
        error: Option<&anyhow::Error>,
    ) {
        if prepared.created {
            cleanup_orphaned_snapshot(
                &self.store,
                &prepared.previous,
                self.private_rule_sets
                    .as_ref()
                    .map(|state| &state.available),
                &self.logs,
                &prepared.set,
                error,
            );
        }
    }

    async fn commit_prepared_rule_set(
        &mut self,
        prepared: PreparedRuleSetCommit,
    ) -> Result<RuleSetStatus> {
        let id = prepared.set.id;
        let result = self
            .save_catalog_with_prepared(
                &prepared.previous,
                &prepared.next,
                &prepared.refs,
                Some(&prepared.ref_payloads),
                &prepared.prevalidated,
                Some(&prepared.next_catalog_json),
            )
            .await;
        if let Err(error) = result {
            self.cleanup_prepared_snapshot(&prepared, Some(&error));
            return Err(error);
        }
        if let Ok(old) = prepared.previous.find(id)
            && old.snapshot_path() != prepared.set.snapshot_path()
        {
            self.retire_snapshot(old);
        }
        let mut status = prepared.next.status[&id].clone();
        status.pending_activation = self.pending_sets(&prepared.next).contains(&id);
        Ok(status)
    }

    pub async fn commit_rule_set(
        &mut self,
        draft: RuleSetImport,
        bytes: &[u8],
        expected: u64,
    ) -> Result<RuleSetStatus> {
        let _transition = self.store.protection_transition_lock()?;
        let previous = self.current_catalog(expected)?;
        let prep = self.rule_set_prep_input(previous);
        let prepared = prepare_rule_set_commit(prep, draft, bytes.to_vec(), expected).await?;
        self.commit_prepared_rule_set(prepared).await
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
        let id = draft.id;
        let commit_result = match result {
            Ok(bytes) => {
                let mut attempts = 0;
                loop {
                    let prep = {
                        let engine = shared.lock().await;
                        job.ensure_current(&disconnected)?;
                        let previous = engine.current_catalog(expected)?;
                        if let Some(captured) = &captured {
                            ensure!(previous.find(captured.id)? == captured, "规则集来源已更改");
                        }
                        engine.rule_set_prep_input(previous)
                    };
                    let prepared =
                        match prepare_rule_set_commit(prep, draft.clone(), bytes.clone(), expected)
                            .await
                        {
                            Ok(prepared) => prepared,
                            Err(error) => break Err(error),
                        };
                    let mut engine = shared.lock().await;
                    if let Err(error) = job.ensure_current(&disconnected) {
                        engine.cleanup_prepared_snapshot(&prepared, Some(&error));
                        break Err(error);
                    }
                    let _transition = match engine.store.protection_transition_lock() {
                        Ok(guard) => guard,
                        Err(error) => {
                            engine.cleanup_prepared_snapshot(&prepared, Some(&error));
                            break Err(error);
                        }
                    };
                    let current = match engine.current_catalog(expected) {
                        Ok(catalog) => catalog,
                        Err(error) => {
                            engine.cleanup_prepared_snapshot(&prepared, Some(&error));
                            break Err(error);
                        }
                    };
                    if let Some(captured) = &captured
                        && let Err(error) = current.find(captured.id).and_then(|found| {
                            ensure!(found == captured, "规则集来源已更改");
                            Ok(())
                        })
                    {
                        engine.cleanup_prepared_snapshot(&prepared, Some(&error));
                        break Err(error);
                    }
                    if engine.matches_rule_set_prep(&prepared.prep_input, &current) {
                        break engine.commit_prepared_rule_set(prepared).await;
                    }
                    engine.cleanup_prepared_snapshot(&prepared, None);
                    if attempts == 0 {
                        attempts += 1;
                        continue;
                    }
                    break Err(anyhow::anyhow!("规则集提交期间运行状态已变化，请重试"));
                }
            }
            Err(err) => Err(err),
        };
        if let Err(error) = &commit_result
            && let Some(id) = id
        {
            let notice = match error.downcast_ref::<Recovery>() {
                // Never write status into a catalog whose disk recovery still needs attention.
                Some(Recovery::FilesFailed | Recovery::FilesAndRuntimeFailed) => {
                    return commit_result;
                }
                Some(Recovery::RuntimeFailed) => REFRESH_FAILED_RECOVERY_UNCONFIRMED,
                _ => REFRESH_FAILED_SNAPSHOT_KEPT,
            };
            let mut engine = shared.lock().await;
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
        commit_result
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
            match clash_client_core::config::rule_sets::download_snapshot_route(
                url, route, retry_slow,
            )
            .await
            {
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

#[cfg(test)]
mod tests;
