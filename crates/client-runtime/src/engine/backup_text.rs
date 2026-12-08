use super::RestorePreview;
use crate::{
    config::{Language, backup::RestoreScope},
    messages,
};
use std::fmt::Write;

pub fn backup_export_note(language: Language) -> &'static str {
    language.text(
        "归档包含订阅、规则、覆写和可移植设置，可能含节点凭据。",
        "The archive includes subscriptions, rules, overrides and portable settings. It may contain node credentials.",
    )
}

impl RestorePreview {
    pub fn describe(&self, scope: RestoreScope, language: Language) -> String {
        describe_restore(
            scope,
            self.profiles_to_add,
            self.profiles_to_update,
            self.renamed.iter().map(String::as_str),
            self.warnings.iter().map(String::as_str),
            language,
        )
    }
}

pub fn describe_restore<'a>(
    scope: RestoreScope,
    added: usize,
    updated: usize,
    renamed: impl IntoIterator<Item = &'a str>,
    warnings: impl IntoIterator<Item = &'a str>,
    language: Language,
) -> String {
    let scope = match scope {
        RestoreScope::ProfilesOnly => language.text("仅订阅", "Subscriptions only"),
        RestoreScope::PortableSettingsAndProfiles => {
            language.text("订阅与可移植设置", "Subscriptions and portable settings")
        }
    };
    let mut description = match language {
        Language::SimplifiedChinese => {
            format!("{scope}\n新增 {added} 个订阅 · 更新 {updated} 个订阅")
        }
        Language::English => format!("{scope}\nSubscriptions to add {added} · to update {updated}"),
    };
    let mut renamed = renamed.into_iter().peekable();
    if renamed.peek().is_some() {
        let title = language.text("同名冲突会另存为", "Renamed to avoid a duplicate name");
        let _ = write!(description, "\n{title}");
        for name in renamed {
            let _ = write!(description, "\n  {name}");
        }
    }
    for warning in warnings {
        let _ = write!(
            description,
            "\n{}",
            localize_backup_message(warning, language)
        );
    }
    description
}

pub fn localize_backup_message(message: &str, language: Language) -> &str {
    const MESSAGES: &[fn(Language) -> &'static str] = &[
        messages::backup_absolute_file,
        messages::backup_archive_invalid,
        messages::backup_cancelled,
        messages::backup_capture_failed,
        messages::backup_destination_exists,
        messages::backup_expired,
        messages::backup_local_assets_not_included,
        messages::backup_provider_missing,
        messages::backup_read_failed,
        messages::backup_replace_disabled_override,
        messages::backup_replace_enabled_override,
        messages::backup_rule_set_restart_required,
        messages::backup_stage_failed,
        messages::backup_validation_failed,
        messages::backup_write_failed,
    ];
    MESSAGES
        .iter()
        .find(|translation| {
            [Language::SimplifiedChinese, Language::English]
                .into_iter()
                .any(|language| translation(language) == message)
        })
        .map_or(message, |translation| translation(language))
}
