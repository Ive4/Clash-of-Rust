use super::*;
use clash_desktop_protocol::Intent;
use clash_of_rust::{
    control::{Command, desktop_pac_request},
    engine::{
        DEFAULT_PAC_SUBSCRIPTION_URL, PacEffective, PacPreview, PacSource, PacStatus,
        localize_pac_error,
    },
};
use std::time::Instant;

#[derive(Default)]
pub(super) struct State {
    pub open: bool,
    pub status: Option<PacStatus>,
    pub busy: bool,
    pub subscription: bool,
    pub auto_update: bool,
    pub url: String,
    pub target: String,
    pub error: String,
    pub preview: Option<PacPreview>,
    status_error: String,
    base_source: Option<PacSource>,
    source_conflict: bool,
    expected: u64,
    dirty: bool,
    last_poll: Option<Instant>,
}

#[derive(Debug, Clone)]
pub(super) struct Reply {
    status: Result<PacStatus, String>,
    effect: Effect,
}

#[derive(Debug, Clone)]
enum Effect {
    Read {
        rebase: bool,
    },
    Changed {
        source: bool,
        result: Result<(), String>,
    },
    Previewed(Result<PacPreview, String>),
}

impl State {
    pub fn accept(&mut self, reply: Reply) {
        self.busy = false;
        let (reload_draft, rebase) = match reply.effect {
            Effect::Read { rebase } => {
                if rebase {
                    self.error.clear();
                }
                (false, rebase)
            }
            Effect::Changed { source, result } => {
                self.error = result.as_ref().err().cloned().unwrap_or_default();
                (source && result.is_ok(), false)
            }
            Effect::Previewed(result) => {
                self.error = result.as_ref().err().cloned().unwrap_or_default();
                self.preview = result.ok();
                (false, false)
            }
        };
        match reply.status {
            Ok(status) => {
                self.status_error.clear();
                if reload_draft || !self.dirty {
                    (self.subscription, self.url, self.auto_update) = match &status.source {
                        PacSource::Builtin => (false, String::new(), true),
                        PacSource::Subscription { url, auto_update } => {
                            (true, url.to_string(), *auto_update)
                        }
                    };
                    self.dirty = false;
                }
                if !self.dirty || rebase {
                    self.source_conflict = false;
                } else if self.base_source.as_ref() != Some(&status.source) {
                    self.source_conflict = true;
                }
                if !self.source_conflict {
                    self.expected = status.view_revision;
                    self.base_source = Some(status.source.clone());
                }
                if self.preview.as_ref().is_some_and(|preview| {
                    preview.revision != status.revision
                        || matches!(
                            status.effective,
                            PacEffective::Partial | PacEffective::Unknown
                        )
                }) {
                    self.preview = None;
                }
                self.status = Some(status);
            }
            Err(error) => {
                self.status_error = error;
                self.status = None;
                self.preview = None;
            }
        }
    }

    pub fn error_in(&self, language: Language) -> String {
        let error = if self.status_error.is_empty() {
            &self.error
        } else {
            &self.status_error
        };
        localize_pac_error(error, language)
    }

    pub fn select_source(&mut self, subscription: bool) {
        self.dirty = true;
        self.subscription = subscription;
        if subscription && self.url.is_empty() {
            self.url = DEFAULT_PAC_SUBSCRIPTION_URL.into();
            self.auto_update = true;
        }
    }
}

impl App {
    pub(super) fn pac_intent(&mut self, intent: Intent, value: &str) -> Task<Message> {
        let state = &mut self.pac_settings;
        if state.busy {
            return Task::none();
        }
        let operation = match intent {
            Intent::PacStatus => {
                state.open = true;
                return self.request_pac(Command::PacStatus, true);
            }
            Intent::PacSource => {
                state.select_source(value == "subscription");
                return Task::none();
            }
            Intent::PacUrl => {
                state.url = value.into();
                state.dirty = true;
                return Task::none();
            }
            Intent::PacAutoUpdate => {
                state.auto_update = value == "true";
                state.dirty = true;
                return Task::none();
            }
            Intent::PacTarget => {
                state.target = value.into();
                state.preview = None;
                return Task::none();
            }
            Intent::PacSave => {
                if state.status.is_none() {
                    return Task::none();
                }
                if state.source_conflict {
                    state.error = "PAC 设置已变更，请刷新后重试".into();
                    return Task::none();
                }
                let source = if state.subscription {
                    match PacSource::subscription(&state.url, state.auto_update) {
                        Ok(source) => source,
                        Err(error) => {
                            state.error = error.to_string();
                            return Task::none();
                        }
                    }
                } else {
                    PacSource::Builtin
                };
                Command::PacSetSource {
                    source,
                    expected: state.expected,
                }
            }
            Intent::PacRefresh => Command::PacRefresh,
            Intent::PacPreview => Command::PacPreview {
                input: state.target.clone(),
            },
            _ => unreachable!("PAC settings intent"),
        };
        self.pac_request(operation)
    }

    pub(super) fn pac_poll(&mut self) -> Task<Message> {
        if self
            .pac_settings
            .last_poll
            .is_some_and(|last| last.elapsed() < Duration::from_secs(5))
        {
            return Task::none();
        }
        self.pac_request(Command::PacStatus)
    }

    pub(super) fn pac_request(&mut self, operation: Command) -> Task<Message> {
        self.request_pac(operation, false)
    }

    fn request_pac(&mut self, operation: Command, rebase: bool) -> Task<Message> {
        if self.pac_settings.busy || self.exiting {
            return Task::none();
        }
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        self.pac_settings.busy = true;
        self.pac_settings.last_poll = Some(Instant::now());
        Task::perform(
            async move {
                let effect = match operation {
                    Command::PacStatus => Effect::Read { rebase },
                    Command::PacPreview { .. } => Effect::Previewed(
                        desktop_pac_request(&engine, operation)
                            .await
                            .and_then(|value| Ok(serde_json::from_value(value)?))
                            .map_err(|error| format!("{error:#}")),
                    ),
                    Command::PacRefresh | Command::PacSetSource { .. } => {
                        let source = matches!(operation, Command::PacSetSource { .. });
                        let result = desktop_pac_request(&engine, operation)
                            .await
                            .and_then(|value| Ok(serde_json::from_value(value)?));
                        match result {
                            Ok(status) => {
                                return Reply {
                                    status: Ok(status),
                                    effect: Effect::Changed {
                                        source,
                                        result: Ok(()),
                                    },
                                };
                            }
                            Err(error) => Effect::Changed {
                                source,
                                result: Err(format!("{error:#}")),
                            },
                        }
                    }
                    _ => unreachable!("PAC settings operation"),
                };
                let status = desktop_pac_request(&engine, Command::PacStatus)
                    .await
                    .and_then(|value| Ok(serde_json::from_value(value)?))
                    .map_err(|error| format!("{error:#}"));
                Reply { status, effect }
            },
            |reply| Message::PacSettingsDone(Box::new(reply)),
        )
    }
}

#[cfg(test)]
impl Reply {
    pub(super) fn fixture(status: PacStatus) -> Self {
        Self {
            status: Ok(status),
            effect: Effect::Read { rebase: false },
        }
    }
}

#[test]
fn pac_settings_preserves_source_draft_across_owner_changes() {
    let mut state = State::default();
    let original = PacStatus {
        view_revision: 1,
        ..PacStatus::default()
    };
    state.accept(Reply::fixture(original.clone()));
    state.select_source(true);
    assert_eq!(state.url, DEFAULT_PAC_SUBSCRIPTION_URL);
    assert!(state.auto_update);
    state.url = "https://draft.example.test/rules".into();
    let actual = PacStatus {
        source: PacSource::subscription("https://changed.example.test/rules", false).unwrap(),
        view_revision: 2,
        ..PacStatus::default()
    };
    state.accept(Reply::fixture(actual.clone()));
    state.accept(Reply::fixture(actual.clone()));
    assert_eq!(state.expected, 1);
    assert_eq!(state.url, "https://draft.example.test/rules");
    state.accept(Reply {
        status: Ok(actual.clone()),
        effect: Effect::Changed {
            source: false,
            result: Ok(()),
        },
    });
    assert_eq!(state.url, "https://draft.example.test/rules");

    let restored = PacStatus {
        view_revision: 3,
        ..original
    };
    state.accept(Reply::fixture(restored.clone()));
    assert_eq!(
        state.expected, 1,
        "a conflicting source was already observed"
    );
    assert!(state.source_conflict);
    assert_eq!(state.url, "https://draft.example.test/rules");
    state.accept(Reply {
        status: Ok(restored.clone()),
        effect: Effect::Read { rebase: true },
    });
    assert_eq!(state.expected, 3);
    assert!(!state.source_conflict);
    assert_eq!(state.url, "https://draft.example.test/rules");

    state.accept(Reply::fixture(PacStatus {
        view_revision: 4,
        ..restored
    }));
    assert_eq!(state.expected, 4, "same-source progress may advance again");
}
