use super::*;
use anyhow::{Context, Result, ensure};
use clash_client_core::config::rule_sets::{
    Behavior, Catalog, Format, RuleSetId, RuleSetImport, RuleSetSource, refresh_error_in,
};
use clash_client_runtime::control::Command;
use clash_desktop_protocol::{Choice, Intent, UiData, models::ViewModels};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub(super) struct State {
    pub(super) catalog: Catalog,
    pub(super) selected: Option<RuleSetId>,
    pub(super) target: String,
    open: bool,
    pub(super) loaded: bool,
    name: String,
    source: String,
    local: bool,
    replacement: String,
    format: Format,
    behavior: Behavior,
    error: String,
    catalog_error: String,
    preview: Option<Preview>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            catalog: Catalog::default(),
            selected: None,
            target: String::new(),
            open: false,
            loaded: false,
            name: String::new(),
            source: String::new(),
            local: false,
            replacement: String::new(),
            format: Format::Yaml,
            behavior: Behavior::Domain,
            error: String::new(),
            catalog_error: String::new(),
            preview: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct Preview {
    id: RuleSetId,
    format: Format,
    revision: Option<[u8; 32]>,
    catalog_generation: Option<u64>,
    bytes: u64,
    excerpt: Option<String>,
    rule_count: Option<u64>,
}

impl Preview {
    fn verified(mut self, catalog: &Catalog) -> Option<Self> {
        let set = catalog.find(self.id).ok()?;
        if self.revision.is_none() || self.revision != set.revision || self.format != set.format {
            return None;
        }
        if self.catalog_generation != Some(catalog.generation)
            || catalog
                .status
                .get(&self.id)
                .is_some_and(|status| status.pending_activation)
        {
            self.rule_count = None;
        }
        Some(self)
    }
}

#[derive(Clone, Debug)]
pub(super) enum Effect {
    Imported(RuleSetId),
    Refreshed(RuleSetId),
    Previewed(Preview),
    Changed,
}

#[derive(Clone, Debug)]
pub(super) struct Reply {
    pub(super) catalog: Result<Catalog, String>,
    pub(super) effect: Option<Result<Effect, String>>,
    pub(super) critical: bool,
}

impl State {
    pub(super) fn accept(&mut self, reply: Reply) {
        match reply.catalog {
            Ok(catalog) => {
                self.preview = self
                    .preview
                    .take()
                    .and_then(|preview| preview.verified(&catalog));
                if self.selected.is_some_and(|id| catalog.find(id).is_err()) {
                    self.selected = None;
                    self.target.clear();
                }
                self.catalog = catalog;
                self.loaded = true;
                self.catalog_error.clear();
            }
            Err(error) => {
                self.loaded = false;
                self.preview = None;
                self.catalog_error = error;
            }
        }
        let Some(effect) = reply.effect else { return };
        match effect {
            Ok(effect) => {
                self.error.clear();
                match effect {
                    Effect::Imported(id) => {
                        self.name.clear();
                        self.source.clear();
                        self.select(id);
                    }
                    Effect::Refreshed(id) if self.selected == Some(id) => {
                        self.replacement.clear();
                        self.preview = None;
                    }
                    Effect::Previewed(preview) if self.loaded => {
                        if self.selected == Some(preview.id)
                            && let Some(preview) = preview.verified(&self.catalog)
                        {
                            self.preview = Some(preview);
                        } else {
                            self.error = "无法确认预览对应当前快照，请重试".into();
                        }
                    }
                    _ => {}
                }
            }
            Err(error) => self.error = error,
        }
    }

    fn select(&mut self, id: RuleSetId) {
        if self.catalog.find(id).is_ok() && self.selected != Some(id) {
            self.selected = Some(id);
            self.target.clear();
            self.replacement.clear();
            self.preview = None;
        }
    }

    fn import(&self, language: Language) -> Result<Command> {
        let label = self.name.trim();
        ensure!(
            !label.is_empty(),
            "{}",
            language.text("请输入规则集名称", "Enter a rule set name")
        );
        ensure!(
            (self.format, self.behavior) != (Format::Mrs, Behavior::Classical),
            "{}",
            language.text(
                "MRS 格式仅支持 domain 和 ipcidr",
                "MRS supports domain and ipcidr only"
            )
        );
        let (source, file) = if self.local {
            (
                RuleSetSource::LocalSnapshot,
                Some(local_file(&self.source, language)?),
            )
        } else {
            let invalid = language.text("请输入有效的 HTTPS 地址", "Enter a valid HTTPS URL");
            let url = reqwest::Url::parse(self.source.trim())
                .ok()
                .filter(|url| url.scheme() == "https" && url.has_host())
                .context(invalid)?;
            (RuleSetSource::Https(url), None)
        };
        Ok(Command::RuleSetImport {
            draft: RuleSetImport {
                id: None,
                label: label.into(),
                source,
                format: self.format,
                behavior: self.behavior,
            },
            file,
            expected: self.catalog.generation,
        })
    }

    fn refresh(&self, language: Language) -> Result<Command> {
        let id = self.selected.context("Missing rule set selection")?;
        let set = self.catalog.find(id)?;
        if matches!(set.source, RuleSetSource::Https(_)) {
            return Ok(Command::RuleSetRefresh { id });
        }
        Ok(Command::RuleSetImport {
            draft: RuleSetImport {
                id: Some(id),
                label: set.label.clone(),
                source: set.source.clone(),
                format: set.format,
                behavior: set.behavior,
            },
            file: Some(local_file(&self.replacement, language)?),
            expected: self.catalog.generation,
        })
    }

    fn binding(&self, profile: &str, unbind: bool, language: Language) -> Result<Command> {
        let id = self.selected.context("Missing rule set selection")?;
        let mut bindings = self.catalog.view(profile).bindings.to_vec();
        if unbind {
            bindings.retain(|binding| binding.set_id != id);
        } else {
            let target = &self.target;
            ensure!(
                !target.is_empty()
                    && target == target.trim()
                    && !target.contains([',', '\r', '\n', '\0']),
                "{}",
                language.text("规则集的目标策略无效", "Invalid rule set target policy")
            );
            if let Some(binding) = bindings.iter_mut().find(|binding| binding.set_id == id) {
                binding.target.clone_from(target);
            } else {
                bindings.push(clash_client_core::config::rule_sets::Binding {
                    set_id: id,
                    target: target.clone(),
                });
            }
        }
        Ok(Command::RuleSetBindings {
            profile_id: profile.into(),
            bindings,
            expected: self.catalog.generation,
        })
    }
}

fn local_file(input: &str, language: Language) -> Result<PathBuf> {
    let path = Path::new(input.trim());
    ensure!(
        path.is_absolute(),
        "{}",
        language.text(
            "请输入本地文件的完整路径",
            "Enter the full path to the local file"
        )
    );
    Ok(path.into())
}

impl App {
    fn rule_library_profile(&self) -> Option<&Profile> {
        let document = self.rule_state.document.as_ref()?;
        self.profiles
            .iter()
            .find(|profile| profile.id == document.profile_id)
    }

    pub(super) fn rule_library_intent(&mut self, intent: Intent, value: &str) -> Task<Message> {
        if self.page != Page::Rules || self.working || self.exiting {
            return Task::none();
        }
        let language = self.presentation_language;
        let profile = self
            .rule_library_profile()
            .map(|profile| profile.id.clone());
        let state = &mut self.rule_library;
        state.error.clear();
        let selected = state.selected;
        let command = match intent {
            Intent::RuleSetToggle => {
                state.open = !state.open;
                if !state.open {
                    return Task::none();
                }
                Ok(Command::RuleSetList)
            }
            Intent::RuleSetList => Ok(Command::RuleSetList),
            Intent::RuleSetSelect => {
                if let Ok(id) = value.parse() {
                    state.select(RuleSetId(id));
                }
                return Task::none();
            }
            Intent::RuleSetName => {
                state.name = value.into();
                return Task::none();
            }
            Intent::RuleSetSource => {
                state.source = value.into();
                return Task::none();
            }
            Intent::RuleSetLocal => {
                state.local = value == "true";
                return Task::none();
            }
            Intent::RuleSetReplacement => {
                state.replacement = value.into();
                return Task::none();
            }
            Intent::RuleSetFormat => {
                match value {
                    "yaml" => state.format = Format::Yaml,
                    "text" => state.format = Format::Text,
                    "mrs" => state.format = Format::Mrs,
                    _ => {
                        state.error = language
                            .text("未知规则集格式", "Unknown rule set format")
                            .into()
                    }
                }
                return Task::none();
            }
            Intent::RuleSetBehavior => {
                match value {
                    "domain" => state.behavior = Behavior::Domain,
                    "ipcidr" => state.behavior = Behavior::IpCidr,
                    "classical" => state.behavior = Behavior::Classical,
                    _ => {
                        state.error = language
                            .text("未知规则集行为", "Unknown rule set behavior")
                            .into()
                    }
                }
                return Task::none();
            }
            Intent::RuleSetTarget => {
                state.target = value.into();
                return Task::none();
            }
            Intent::RuleSetImport if state.loaded => state.import(language),
            Intent::RuleSetRefresh if state.loaded && selected.is_some() => state.refresh(language),
            Intent::RuleSetPreview if let Some(id) = selected => Ok(Command::RuleSetPreview {
                id,
                include_revision: true,
            }),
            Intent::RuleSetBind | Intent::RuleSetUnbind if state.loaded && selected.is_some() => {
                match profile {
                    Some(profile) => {
                        state.binding(&profile, intent == Intent::RuleSetUnbind, language)
                    }
                    None => Err(anyhow::anyhow!(
                        "{}",
                        language.text("请先选择要绑定的订阅", "Choose the profile to bind first")
                    )),
                }
            }
            Intent::RuleSetRemove
                if state.loaded
                    && let Some(id) = selected =>
            {
                let Ok(set) = state.catalog.find(id) else {
                    return Task::none();
                };
                if !state.catalog.references(id).is_empty() {
                    return Task::none();
                }
                let expected = state.catalog.generation;
                let description = set.label.clone();
                return self.ask(
                    language.text("移除规则集？", "Remove rule set?"),
                    description,
                    language.text("移除", "Remove"),
                    desktop_view::Pending::RemoveRuleSet(id, expected),
                );
            }
            _ => return Task::none(),
        };
        match command {
            Ok(command) => {
                self.dispatch_scope(Action::RuleLibrary(Box::new(command)), Scope::Rules)
            }
            Err(error) => {
                self.rule_library.error = error.to_string();
                Task::none()
            }
        }
    }

    pub(super) fn present_rule_library(&self, data: &UiData, models: &ViewModels) {
        use clash_desktop_protocol::models::reconcile;
        use presentation::strings;
        let state = &self.rule_library;
        let language = self.presentation_language;
        data.set_rule_set_open(state.open);
        data.set_rule_set_pending(
            state
                .catalog
                .status
                .values()
                .any(|status| status.pending_activation),
        );
        if !state.open {
            return;
        }
        let choices: Vec<_> = state
            .catalog
            .sets
            .iter()
            .map(|set| Choice {
                id: set.id.0.to_string().into(),
                label: format!("{} · {}", set.label, set.id.0.as_simple()).into(),
            })
            .collect();
        let selected = state.selected.and_then(|id| state.catalog.find(id).ok());
        data.set_rule_set_choice(
            state
                .selected
                .and_then(|id| {
                    let id = id.0.to_string();
                    choices
                        .iter()
                        .find(|choice| choice.id == id.as_str())
                        .map(|choice| choice.label.clone())
                })
                .unwrap_or_default(),
        );
        data.set_rule_set_options(strings(
            data.get_rule_set_options(),
            choices.iter().map(|choice| choice.label.as_str()),
        ));
        reconcile(&models.rule_sets, choices);
        data.set_rule_set_ready(state.loaded);
        data.set_rule_set_name(state.name.as_str().into());
        data.set_rule_set_source(state.source.as_str().into());
        data.set_rule_set_local(state.local);
        data.set_rule_set_format(state.format.as_str().into());
        data.set_rule_set_behavior(state.behavior.as_str().into());
        data.set_rule_set_target(state.target.as_str().into());
        data.set_rule_set_replacement(state.replacement.as_str().into());
        let error = if state.error.is_empty() {
            &state.catalog_error
        } else {
            &state.error
        };
        data.set_rule_set_error(
            clash_client_core::error_message::localize(error, language)
                .as_ref()
                .into(),
        );
        data.set_rule_set_selected(selected.is_some());
        data.set_rule_set_selected_local(
            selected.is_some_and(|set| matches!(set.source, RuleSetSource::LocalSnapshot)),
        );
        let profile = self.rule_library_profile();
        data.set_rule_set_profile(profile.is_some());
        let current = selected.and_then(|set| {
            profile.and_then(|profile| {
                state
                    .catalog
                    .view(&profile.id)
                    .bindings
                    .iter()
                    .find(|binding| binding.set_id == set.id)
            })
        });
        data.set_rule_set_current_target(
            current.map_or("", |binding| binding.target.as_str()).into(),
        );
        let references = selected
            .map(|set| state.catalog.references(set.id))
            .unwrap_or_default();
        data.set_rule_set_can_remove(selected.is_some() && references.is_empty());
        let references = references
            .into_iter()
            .map(|id| {
                self.profiles
                    .iter()
                    .find(|profile| profile.id == id)
                    .map_or_else(
                        || id.to_owned(),
                        |profile| format!("{} ({id})", profile.display_name(language)),
                    )
            })
            .collect::<Vec<_>>()
            .join("\n");
        data.set_rule_set_references(references.into());
        let status = selected.and_then(|set| state.catalog.status.get(&set.id));
        data.set_rule_set_selected_pending(status.is_some_and(|status| status.pending_activation));
        let last_success = status
            .and_then(|status| status.last_success_unix)
            .and_then(|seconds| i64::try_from(seconds).ok())
            .and_then(|seconds| chrono::DateTime::from_timestamp(seconds, 0))
            .map(|time| {
                time.with_timezone(&chrono::Local)
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string()
            })
            .unwrap_or_default();
        data.set_rule_set_last_success(last_success.into());
        let last_error = status
            .and_then(|status| status.last_error.as_deref())
            .unwrap_or_default();
        data.set_rule_set_last_error(refresh_error_in(last_error, language).into());
        data.set_rule_set_metadata(
            selected
                .map_or_else(String::new, |set| {
                    format!(
                        "{} · {} · {}",
                        set.format.as_str(),
                        set.behavior.as_str(),
                        if matches!(set.source, RuleSetSource::LocalSnapshot) {
                            language.text("本地文件", "Local file")
                        } else {
                            "HTTPS"
                        }
                    )
                })
                .into(),
        );
        let preview = state.preview.as_ref();
        data.set_rule_set_preview_bytes(
            preview
                .map(|preview| preview.bytes.to_string())
                .unwrap_or_default()
                .into(),
        );
        data.set_rule_set_preview_count(
            preview
                .and_then(|preview| preview.rule_count)
                .map(|count| count.to_string())
                .unwrap_or_default()
                .into(),
        );
        data.set_rule_set_preview_text(
            preview
                .and_then(|preview| preview.excerpt.as_deref())
                .unwrap_or_default()
                .into(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clash_client_core::config::rule_sets::RuleSet;

    #[test]
    fn rule_library_accepts_preview_of_current_revision_on_first_click() {
        let id = RuleSetId(uuid::Uuid::new_v4());
        let catalog = |revision| Catalog {
            generation: u64::from(revision),
            sets: vec![RuleSet {
                id,
                label: "Fixture".into(),
                source: RuleSetSource::LocalSnapshot,
                format: Format::Text,
                behavior: Behavior::Domain,
                revision: Some([revision; 32]),
            }],
            ..Catalog::default()
        };
        let effect = |revision, excerpt| {
            Some(Ok(Effect::Previewed(
            serde_json::from_value(serde_json::json!({
                "id": id, "format": "Text", "revision": vec![revision; 32], "catalog_generation": revision,
                "bytes": 8, "excerpt": excerpt, "rule_count": null
            })).unwrap(),
        )))
        };
        let mut state = State {
            catalog: catalog(1),
            selected: Some(id),
            ..State::default()
        };
        state.accept(Reply {
            catalog: Ok(catalog(2)),
            effect: effect(2u8, "new.test"),
            critical: false,
        });
        assert_eq!(
            state
                .preview
                .as_ref()
                .and_then(|preview| preview.excerpt.as_deref()),
            Some("new.test")
        );

        state.accept(Reply {
            catalog: Ok(catalog(3)),
            effect: effect(2u8, "new.test"),
            critical: false,
        });
        assert!(state.preview.is_none());
        assert!(!state.error.is_empty());

        state.accept(Reply {
            catalog: Ok(Catalog::default()),
            effect: effect(3u8, "stale.test"),
            critical: false,
        });
        assert!(state.preview.is_none());
        assert!(!state.error.is_empty());
    }
    #[test]
    fn rule_library_hides_a_live_count_when_catalog_context_changes() {
        let id = RuleSetId(uuid::Uuid::new_v4());
        let mut catalog = Catalog {
            generation: 7,
            sets: vec![RuleSet {
                id,
                label: "Fixture".into(),
                source: RuleSetSource::LocalSnapshot,
                format: Format::Mrs,
                behavior: Behavior::Domain,
                revision: Some([1; 32]),
            }],
            ..Catalog::default()
        };
        let mut state = State {
            catalog: catalog.clone(),
            selected: Some(id),
            ..State::default()
        };
        state.accept(Reply {
            catalog: Ok(catalog.clone()),
            effect: Some(Ok(Effect::Previewed(Preview {
                id,
                format: Format::Mrs,
                revision: Some([1; 32]),
                catalog_generation: Some(7),
                bytes: 8,
                excerpt: None,
                rule_count: Some(5),
            }))),
            critical: false,
        });
        let rule_count = |state: &State| state.preview.as_ref().unwrap().rule_count;
        assert_eq!(rule_count(&state), Some(5));

        catalog.status.insert(
            id,
            clash_client_core::config::rule_sets::RuleSetStatus {
                id,
                last_success_unix: Some(1),
                last_error: None,
                pending_activation: true,
            },
        );
        state.accept(Reply {
            catalog: Ok(catalog.clone()),
            effect: None,
            critical: false,
        });
        assert_eq!(rule_count(&state), None);

        catalog.status.get_mut(&id).unwrap().pending_activation = false;
        state.accept(Reply {
            catalog: Ok(catalog),
            effect: None,
            critical: false,
        });
        assert_eq!(rule_count(&state), None);
    }
}
