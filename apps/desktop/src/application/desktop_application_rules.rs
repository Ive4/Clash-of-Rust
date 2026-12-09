use super::*;
use clash_client_core::{
    application_rules::{LIMIT, Target, TargetKind},
    desktop_application_rules::{MatchMode, Rule, parent_directory, validate},
};
use clash_desktop_protocol::{ApplicationRuleItem, UiData};
use clash_of_rust::control::{
    DesktopApplicationRulesChange as Change, DesktopApplicationRulesDocument as Document,
    DesktopApplicationRulesReceipt as Receipt, DesktopApplicationRulesStatus as Status,
};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub(super) enum Event {
    Open,
    Profile(String),
    Search(String),
    Pick,
    MatchMode {
        path: String,
        mode: MatchMode,
    },
    MatchDir {
        path: String,
        reset: bool,
    },
    Target {
        path: String,
        context: u64,
        index: usize,
    },
    Missing(String, bool),
    Remove(String),
    Revert,
    Refresh,
    Save,
}

#[derive(Clone)]
pub(super) enum Leave {
    Close,
    Profile(String),
    Navigate(Page),
    Window(runtime::window::Id),
}

pub(super) type ReadResult = Result<Option<Document>, String>;
pub(super) type SaveResult = Result<(Option<Receipt>, Option<Document>), String>;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Issue {
    Legacy,
    Load,
    Save,
    Conflict,
    Unconfirmed,
    Pick,
    InvalidPath,
    DuplicateMatch,
    InvalidDirectory,
}

impl Issue {
    fn text(self, lang: Language) -> &'static str {
        match self {
            Self::Legacy => messages::application_rules_legacy(lang),
            Self::Load => messages::application_rules_load_error(lang),
            Self::Save => messages::application_rules_save_error(lang),
            Self::Conflict => messages::application_rules_conflict(lang),
            Self::Unconfirmed => messages::application_rules_save_unconfirmed(lang),
            Self::Pick => messages::application_rules_pick_error(lang),
            Self::InvalidPath => messages::application_rules_invalid_path(lang),
            Self::DuplicateMatch => messages::application_rules_duplicate_match(lang),
            Self::InvalidDirectory => messages::application_rules_invalid_directory(lang),
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct State {
    pub(super) editor: Option<Editor>,
    pub(super) generation: u64,
    pub(super) poll_unconfirmed: bool,
    request: u64,
}

#[derive(PartialEq, Eq)]
pub(super) struct LiveContext {
    revision: u64,
    active_profile: Option<String>,
    running: bool,
    proxy_mode: ProxyMode,
    mode: String,
    protected: bool,
    poll_unconfirmed: bool,
}

impl State {
    pub(super) fn dirty(&self) -> bool {
        self.editor.as_ref().is_some_and(Editor::dirty)
    }

    pub(super) fn saving(&self) -> bool {
        self.editor.as_ref().is_some_and(|editor| editor.saving)
    }
}

#[derive(Debug, Default)]
pub(super) struct Editor {
    profile: String,
    document: Option<Document>,
    latest: Option<Document>,
    draft: Vec<Rule>,
    query: String,
    loading: Option<u64>,
    saving: bool,
    refresh_after_save: bool,
    confirmed: bool,
    issue: Option<Issue>,
}

impl Editor {
    fn dirty(&self) -> bool {
        self.document
            .as_ref()
            .is_some_and(|doc| doc.rules != self.draft)
    }

    fn busy(&self) -> bool {
        self.loading.is_some() || self.saving
    }

    fn replace_document(&mut self, doc: Document) {
        self.draft.clone_from(&doc.rules);
        self.document = Some(doc);
        self.latest = None;
        self.confirmed = true;
        self.issue = None;
    }

    fn read(&mut self, doc: Document) {
        if self.issue == Some(Issue::Unconfirmed) {
            self.latest = Some(doc);
            return;
        }
        if self.dirty()
            && self.document.as_ref().is_some_and(|base| {
                doc.source_digest != base.source_digest || doc.rules_revision != base.rules_revision
            })
        {
            self.latest = Some(doc);
            self.issue = Some(Issue::Conflict);
            self.confirmed = false;
        } else if self.dirty() {
            self.document = Some(doc);
            self.confirmed = true;
            if matches!(self.issue, Some(Issue::Legacy | Issue::Load)) {
                self.issue = None;
            }
        } else {
            self.replace_document(doc);
        }
    }

    fn writable(&self) -> bool {
        self.confirmed
            && !self.busy()
            && self.editable_document()
            && !matches!(self.issue, Some(Issue::Conflict | Issue::Unconfirmed))
    }

    fn editable_document(&self) -> bool {
        self.document
            .as_ref()
            .is_some_and(|doc| !matches!(doc.status, Status::Unqualified | Status::Protected))
    }

    fn can_save(&self) -> bool {
        self.dirty() && self.writable() && validate(&self.draft).is_ok()
    }

    fn draft_issue(&self) -> Option<Issue> {
        if self.draft.iter().any(|rule| {
            rule.match_mode == MatchMode::DirectoryImage && rule.match_directory.is_none()
        }) {
            return Some(Issue::InvalidDirectory);
        }
        let Err(error) = validate(&self.draft) else {
            return None;
        };
        let message = error.to_string();
        if message.contains("重复") || message.contains("只能有一条") {
            Some(Issue::DuplicateMatch)
        } else if message.contains("目录") {
            Some(Issue::InvalidDirectory)
        } else {
            Some(Issue::InvalidPath)
        }
    }

    fn change(&self) -> Option<Change> {
        let doc = self.document.as_ref()?;
        self.can_save().then(|| Change {
            profile: doc.profile.clone(),
            expected_source_digest: doc.source_digest.clone(),
            expected_rules_revision: doc.rules_revision.clone(),
            rules: self.draft.clone(),
        })
    }

    fn rule_mut(&mut self, path: &str) -> Option<&mut Rule> {
        self.draft.iter_mut().find(|rule| rule.image_path == path)
    }
}

impl App {
    pub(super) fn application_rules_context(&self) -> Option<LiveContext> {
        self.application_rules.editor.as_ref().map(|_| LiveContext {
            revision: self.view_revision,
            active_profile: self.settings.active_profile.clone(),
            running: self.snapshot.running,
            proxy_mode: self.snapshot.proxy_mode(),
            mode: self.snapshot.mode.clone(),
            protected: self.settings.claude_protection.is_some(),
            poll_unconfirmed: self.application_rules.poll_unconfirmed,
        })
    }

    pub(super) fn refresh_application_rules(&mut self) -> Task<Message> {
        let Some(editor) = &mut self.application_rules.editor else {
            return Task::none();
        };
        if editor.profile.is_empty() || self.exiting {
            return Task::none();
        }
        editor.confirmed = false;
        if editor.saving {
            editor.refresh_after_save = true;
            return Task::none();
        }
        self.application_rules.request = self.application_rules.request.wrapping_add(1);
        let request = self.application_rules.request;
        editor.loading = Some(request);
        let profile = editor.profile.clone();
        let engine = self.engine.clone();
        Task::perform(
            async move {
                let Some(engine) = engine else {
                    return Ok(None);
                };
                let engine = engine.lock().await;
                if !engine.supports_desktop_application_rules_document() {
                    return Ok(None);
                }
                engine
                    .desktop_application_rules_document(&profile)
                    .await
                    .map(Some)
                    .map_err(|error| error.to_string())
            },
            move |result| Message::ApplicationRulesLoaded(request, result),
        )
    }

    pub(super) fn finish_application_rules_read(&mut self, request: u64, result: ReadResult) {
        let Some(editor) = self
            .application_rules
            .editor
            .as_mut()
            .filter(|editor| editor.loading == Some(request))
        else {
            return;
        };
        editor.loading = None;
        match result {
            Ok(Some(doc)) if doc.profile == editor.profile => editor.read(doc),
            _ if matches!(
                editor.issue,
                Some(Issue::Save | Issue::Conflict | Issue::Unconfirmed)
            ) => {}
            Ok(None) => editor.issue = Some(Issue::Legacy),
            _ => editor.issue = Some(Issue::Load),
        }
    }

    fn open_application_rules(&mut self, profile: String) -> Task<Message> {
        self.application_rules.generation = self.application_rules.generation.wrapping_add(1);
        self.application_rules.editor = Some(Editor {
            profile,
            ..Default::default()
        });
        self.refresh_application_rules()
    }

    pub(super) fn leave_application_rules(&mut self, leave: Leave) -> Task<Message> {
        if self.application_rules.saving() {
            return Task::none();
        }
        if self.application_rules.dirty() {
            let lang = self.presentation_language;
            return self.ask(
                messages::application_rules_discard_title(lang),
                messages::application_rules_discard_detail(lang).into(),
                messages::discard_changes(lang),
                desktop_view::Pending::ApplicationRules(leave),
            );
        }
        self.finish_application_rules(leave)
    }

    pub(super) fn finish_application_rules(&mut self, leave: Leave) -> Task<Message> {
        self.application_rules.editor = None;
        match leave {
            Leave::Close => Task::none(),
            Leave::Profile(id) => self.open_application_rules(id),
            Leave::Navigate(page) => self.update(Message::Navigate(page)),
            Leave::Window(id) => self.update(Message::Window((
                id,
                runtime::window::Event::CloseRequested,
            ))),
        }
    }

    fn application_rules_writable(&self, editor: &Editor) -> bool {
        editor.writable() && self.application_rules_can_edit(editor) && !self.picking_file
    }

    fn application_rules_can_edit(&self, editor: &Editor) -> bool {
        self.confirmation.is_none()
            && self.settings.claude_protection.is_none()
            && self.claude.protection_pending.is_none()
            && !self.working
            && !self.exiting
            && !self.updates.busy()
            && self
                .profiles
                .iter()
                .any(|profile| profile.id == editor.profile)
    }

    pub(super) fn application_rules_event(&mut self, event: Event) -> Task<Message> {
        if self.exiting || self.page != Page::Settings || self.confirmation.is_some() {
            return Task::none();
        }
        let Some(editor) = &self.application_rules.editor else {
            if matches!(event, Event::Open) {
                let profile = self
                    .settings
                    .active_profile
                    .clone()
                    .or_else(|| self.profiles.first().map(|profile| profile.id.clone()))
                    .unwrap_or_default();
                return self.open_application_rules(profile);
            }
            return Task::none();
        };
        let writable = self.application_rules_writable(editor);
        let editor = self.application_rules.editor.as_mut().unwrap();
        match event {
            Event::Profile(id)
                if id != editor.profile && self.profiles.iter().any(|p| p.id == id) =>
            {
                return self.leave_application_rules(Leave::Profile(id));
            }
            Event::Search(query) => editor.query = query,
            Event::Refresh => return self.refresh_application_rules(),
            Event::Revert if !editor.busy() => {
                if let Some(doc) = editor.latest.take() {
                    editor.replace_document(doc);
                } else if let Some(doc) = &editor.document {
                    editor.draft.clone_from(&doc.rules);
                    editor.issue = None;
                }
                return self.refresh_application_rules();
            }
            Event::Pick if writable && editor.draft.len() < LIMIT => {
                return self.pick_file(desktop_view::Picker::Application(
                    self.application_rules.generation,
                ));
            }
            Event::MatchMode { path, mode } if writable => {
                if let Some(rule) = editor.rule_mut(&path) {
                    rule.match_mode = mode;
                    match mode {
                        MatchMode::ExactPath | MatchMode::ProcessName => {
                            rule.match_directory = None;
                        }
                        MatchMode::DirectoryImage => {
                            if rule.match_directory.is_none() {
                                rule.match_directory = parent_directory(&rule.image_path);
                            }
                        }
                    }
                    editor.issue = None;
                }
            }
            Event::MatchDir { path, reset } if writable => {
                if let Some(rule) = editor.rule_mut(&path)
                    && rule.match_mode == MatchMode::DirectoryImage
                {
                    if reset {
                        rule.match_directory = parent_directory(&rule.image_path);
                    } else if let Some(parent) =
                        rule.match_directory.as_deref().and_then(parent_directory)
                    {
                        rule.match_directory = Some(parent);
                    }
                    editor.issue = None;
                }
            }
            Event::Target {
                path,
                context,
                index,
            } if writable && context == self.application_rules.request => {
                if let Some(target) = editor
                    .document
                    .as_ref()
                    .and_then(|doc| doc.targets.get(index))
                    .cloned()
                    && let Some(rule) = editor.rule_mut(&path)
                {
                    rule.target = target;
                    editor.issue = None;
                }
            }
            Event::Missing(path, reject) if writable => {
                if let Some(rule) = editor.rule_mut(&path) {
                    rule.reject_missing = reject;
                    editor.issue = None;
                }
            }
            Event::Remove(path) if writable => {
                editor.draft.retain(|rule| rule.image_path != path);
                editor.issue = None;
            }
            Event::Save if writable => {
                if let Some(change) = editor.change() {
                    return self.save_application_rules(change);
                }
            }
            _ => {}
        }
        Task::none()
    }

    pub(super) fn application_file_picked(
        &mut self,
        generation: u64,
        result: &Result<Option<PathBuf>, String>,
    ) {
        if generation != self.application_rules.generation
            || !self
                .application_rules
                .editor
                .as_ref()
                .is_some_and(|editor| {
                    !editor.saving
                        && editor.editable_document()
                        && self.application_rules_can_edit(editor)
                })
        {
            return;
        }
        let editor = self.application_rules.editor.as_mut().unwrap();
        let issue = editor.issue;
        let report_pick_problem = |editor: &mut Editor, problem| {
            if !matches!(issue, Some(Issue::Conflict | Issue::Unconfirmed)) {
                editor.issue = Some(problem);
            }
        };
        match result {
            Ok(None) => {}
            Err(_) => report_pick_problem(editor, Issue::Pick),
            Ok(Some(path)) => {
                let Some(path) = path.to_str() else {
                    report_pick_problem(editor, Issue::InvalidPath);
                    return;
                };
                if editor.draft.iter().any(|rule| rule.image_path == path) {
                    editor.query.clear();
                    return;
                }
                let rule = Rule::exact(path, Target::default(), true);
                if editor.draft.len() >= LIMIT || validate(std::slice::from_ref(&rule)).is_err() {
                    report_pick_problem(editor, Issue::InvalidPath);
                    return;
                }
                editor.draft.push(rule);
                editor.query.clear();
                if matches!(editor.issue, Some(Issue::Pick | Issue::InvalidPath)) {
                    editor.issue = None;
                }
            }
        }
    }

    fn save_application_rules(&mut self, change: Change) -> Task<Message> {
        let editor = self.application_rules.editor.as_mut().unwrap();
        editor.saving = true;
        editor.issue = None;
        let generation = self.application_rules.generation;
        let engine = self.engine.clone();
        Task::perform(
            async move {
                let engine = engine.ok_or_else(String::new)?;
                let mut engine = engine.lock().await;
                let profile = change.profile.clone();
                let receipt = engine
                    .save_desktop_application_rules(change)
                    .await
                    .map_err(|error| error.to_string())?;
                let document = engine
                    .desktop_application_rules_document(&profile)
                    .await
                    .ok();
                Ok((receipt, document))
            },
            move |result| Message::ApplicationRulesSaved(generation, result),
        )
    }

    pub(super) fn finish_application_rules_save(
        &mut self,
        generation: u64,
        result: SaveResult,
    ) -> Task<Message> {
        if generation != self.application_rules.generation {
            return Task::none();
        }
        let Some(editor) = self
            .application_rules
            .editor
            .as_mut()
            .filter(|editor| editor.saving)
        else {
            return Task::none();
        };
        editor.saving = false;
        let refresh_after_save = std::mem::take(&mut editor.refresh_after_save);
        match result {
            Ok((Some(receipt), Some(doc)))
                if editor.document.as_ref().is_some_and(|base| {
                    receipt.profile == base.profile && receipt.source_digest == base.source_digest
                }) && receipt.profile == doc.profile
                    && receipt.source_digest == doc.source_digest
                    && receipt.rules_revision == doc.rules_revision
                    && receipt.rules == doc.rules =>
            {
                if editor
                    .document
                    .as_ref()
                    .is_some_and(|previous| previous.targets != doc.targets)
                {
                    self.application_rules.request = self.application_rules.request.wrapping_add(1);
                }
                editor.replace_document(doc);
            }
            Ok((_, observed)) => {
                editor.latest = observed.filter(|doc| doc.profile == editor.profile);
                editor.confirmed = false;
                editor.issue = Some(Issue::Unconfirmed);
            }
            Err(error) if error.contains("已被另一客户端修改") || error.contains("订阅已刷新") =>
            {
                editor.issue = Some(Issue::Conflict);
                return self.refresh_application_rules();
            }
            Err(_) => {
                // A failed reload can also invalidate the previous runtime receipt.
                editor.issue = Some(Issue::Save);
                return self.refresh_application_rules();
            }
        }
        if refresh_after_save {
            self.refresh_application_rules()
        } else {
            Task::none()
        }
    }

    pub(super) fn present_application_rules(&self, data: &UiData) {
        let editor = self.application_rules.editor.as_ref();
        let lang = self.presentation_language;
        let document = editor.and_then(|editor| editor.document.as_ref());
        let targets = document.map_or(&[][..], |doc| doc.targets.as_slice());
        let writable = editor.is_some_and(|editor| self.application_rules_writable(editor));
        data.set_application_rules_writable(writable);
        data.set_application_rules_can_add(
            writable && editor.is_some_and(|editor| editor.draft.len() < LIMIT),
        );
        data.set_application_rules_busy(editor.is_some_and(Editor::busy) || self.picking_file);
        data.set_application_rules_dirty(self.application_rules.dirty());
        data.set_application_rules_profile(editor.map_or("", |editor| &editor.profile).into());
        data.set_application_rules_query(editor.map_or("", |editor| &editor.query).into());
        let profiles = if editor.is_some() {
            self.profiles.as_slice()
        } else {
            &[]
        };
        let label = editor
            .and_then(|editor| profiles.iter().find(|profile| profile.id == editor.profile))
            .map_or_else(
                || messages::application_rules_choose_profile(lang),
                |profile| profile.display_name(lang),
            );
        data.set_application_rules_profile_label(if editor.is_some() { label } else { "" }.into());
        data.set_application_rules_profile_ids(presentation::model(
            data.get_application_rules_profile_ids(),
            profiles
                .iter()
                .map(|profile| profile.id.as_str().into())
                .collect(),
        ));
        data.set_application_rules_profile_options(presentation::model(
            data.get_application_rules_profile_options(),
            profiles
                .iter()
                .map(|profile| profile.display_name(lang).into())
                .collect(),
        ));
        data.set_application_rules_targets(presentation::model(
            data.get_application_rules_targets(),
            targets
                .iter()
                .map(|target| target_label(target, lang).into())
                .collect(),
        ));
        data.set_application_rules_match_modes(presentation::model(
            data.get_application_rules_match_modes(),
            MatchMode::ALL
                .into_iter()
                .map(|mode| match_mode_label(mode, lang).into())
                .collect(),
        ));
        let context = editor
            .map(|_| self.application_rules.request.to_string())
            .unwrap_or_default();
        data.set_application_rules_target_context(context.into());

        let rows = editor.map_or_else(Vec::new, |editor| {
            let query = editor.query.trim().to_lowercase();
            editor
                .draft
                .iter()
                .filter(|rule| {
                    contains_query(&rule.image_path, &query)
                        || rule
                            .match_directory
                            .as_deref()
                            .is_some_and(|dir| contains_query(dir, &query))
                })
                .map(|rule| {
                    let label = target_label(&rule.target, lang);
                    let default_dir = parent_directory(&rule.image_path);
                    let active_dir = rule.match_directory.as_deref().unwrap_or("");
                    ApplicationRuleItem {
                        path: rule.image_path.as_str().into(),
                        name: image_name(&rule.image_path).into(),
                        match_scope: match_scope_label(rule, lang).into(),
                        match_mode: rule.match_mode.index() as i32,
                        match_mode_label: match_mode_label(rule.match_mode, lang).into(),
                        match_directory: active_dir.into(),
                        can_parent_dir: rule.match_mode == MatchMode::DirectoryImage
                            && parent_directory(active_dir).is_some(),
                        can_reset_dir: rule.match_mode == MatchMode::DirectoryImage
                            && default_dir.is_some()
                            && rule.match_directory != default_dir,
                        target_label: if targets.contains(&rule.target) {
                            label
                        } else {
                            messages::application_rules_target_missing(lang, &label)
                        }
                        .into(),
                        reject_missing: rule.reject_missing,
                    }
                })
                .collect()
        });
        data.set_application_rules_rows(presentation::model(
            data.get_application_rules_rows(),
            rows,
        ));
        data.set_application_rules_applied("".into());
    }

    pub(super) fn present_application_rules_dialog(&self, data: &UiData, editor: &Editor) {
        let lang = self.presentation_language;
        let (status, applied) = self.application_rules_status(editor);
        let issue = editor.issue.or_else(|| editor.draft_issue());
        data.set_modal_title(messages::application_rules_title(lang).into());
        data.set_modal_description(status.into());
        data.set_modal_error(issue.map_or("", |issue| issue.text(lang)).into());
        data.set_application_rules_applied(applied.into());
        data.set_modal_accept(messages::button_save(lang).into());
        data.set_modal_can_accept(self.application_rules_writable(editor) && editor.can_save());
    }

    fn application_rules_status<'a>(&self, editor: &'a Editor) -> (&'static str, &'a str) {
        let lang = self.presentation_language;
        if self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some() {
            return (messages::application_rules_protected(lang), "");
        }
        if editor.profile.is_empty() {
            return (messages::application_rules_no_profile(lang), "");
        }
        let Some(doc) = &editor.document else {
            return if editor.loading.is_some() {
                (messages::application_rules_loading(lang), "")
            } else {
                (messages::application_rules_read_only(lang), "")
            };
        };
        let status = match doc.status {
            Status::Unqualified => messages::application_rules_unqualified(lang),
            Status::Protected => messages::application_rules_protected(lang),
            Status::Stopped => messages::application_rules_stopped(lang),
            Status::InactiveProfile => messages::application_rules_inactive(lang),
            Status::TunRequired => messages::application_rules_tun_required(lang),
            Status::RuleModeRequired => messages::application_rules_rule_mode(lang),
            Status::NoRules => messages::application_rules_no_rules(lang),
            Status::RuntimeUnconfirmed => messages::application_rules_runtime_unconfirmed(lang),
            Status::Applied if !self.snapshot.running => messages::application_rules_stopped(lang),
            Status::Applied if self.settings.active_profile.as_deref() != Some(&editor.profile) => {
                messages::application_rules_inactive(lang)
            }
            Status::Applied if !self.snapshot.tun => messages::application_rules_tun_required(lang),
            Status::Applied if !self.snapshot.mode.eq_ignore_ascii_case("rule") => {
                messages::application_rules_rule_mode(lang)
            }
            Status::Applied => {
                if editor.confirmed
                    && !self.application_rules.poll_unconfirmed
                    && !editor.saving
                    && doc.applied_rules_revision.as_ref() == Some(&doc.rules_revision)
                {
                    return (messages::application_rules_live(lang), &doc.rules_revision);
                }
                messages::application_rules_runtime_unconfirmed(lang)
            }
        };
        (status, "")
    }
}

fn target_label(target: &Target, lang: Language) -> String {
    match target.kind {
        TargetKind::Follow => messages::application_rules_follow(lang).into(),
        TargetKind::Direct => messages::application_rules_direct(lang).into(),
        TargetKind::Reject => messages::application_rules_reject(lang).into(),
        TargetKind::Group => messages::application_rules_group(lang, &target.name),
        TargetKind::Node => messages::application_rules_node(lang, &target.name),
    }
}

fn match_mode_label(mode: MatchMode, lang: Language) -> &'static str {
    match mode {
        MatchMode::ExactPath => messages::application_rules_mode_exact(lang),
        MatchMode::DirectoryImage => messages::application_rules_mode_directory(lang),
        MatchMode::ProcessName => messages::application_rules_mode_process_name(lang),
    }
}

fn match_scope_label(rule: &Rule, lang: Language) -> String {
    let name = image_name(&rule.image_path);
    match rule.match_mode {
        MatchMode::ExactPath => rule.image_path.clone(),
        MatchMode::DirectoryImage => match rule.match_directory.as_deref() {
            Some(dir) if dir.starts_with('/') => format!("{dir}/**/{name}"),
            Some(dir) => format!(r"{dir}\**\{name}"),
            None => rule.image_path.clone(),
        },
        MatchMode::ProcessName => messages::application_rules_scope_process_name(lang, name),
    }
}

pub(super) fn image_name(path: &str) -> &str {
    clash_client_core::desktop_application_rules::image_name(path)
}
