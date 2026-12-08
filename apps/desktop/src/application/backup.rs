use super::*;
use clash_of_rust::{
    control::{Command, desktop_backup_request},
    engine::RestorePreview,
};

#[derive(Debug, Clone)]
pub(super) enum Reply {
    Exported(Result<(), String>),
    Previewed(RestoreScope, Result<RestorePreview, String>),
}

impl App {
    pub(super) fn backup_available(&self) -> bool {
        self.engine.is_some()
            && !self.working
            && !self.exiting
            && !self.picking_file
            && !self.backup_busy
            && self.settings.claude_protection.is_none()
            && self.claude.protection_pending.is_none()
    }

    pub(super) fn request_backup_file(
        &mut self,
        path: std::path::PathBuf,
        saving: bool,
    ) -> Task<Message> {
        if !self.backup_available() {
            return Task::none();
        }
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        let scope = self.backup_scope;
        self.backup_busy = true;
        Task::perform(
            async move {
                if saving {
                    return Reply::Exported(
                        desktop_backup_request(&engine, Command::BackupCreate { path })
                            .await
                            .map(|_| ())
                            .map_err(|error| format!("{error:#}")),
                    );
                }
                Reply::Previewed(
                    scope,
                    desktop_backup_request(&engine, Command::BackupPreview { path, scope })
                        .await
                        .and_then(|value| Ok(serde_json::from_value(value)?))
                        .map_err(|error| format!("{error:#}")),
                )
            },
            Message::BackupDone,
        )
    }

    pub(super) fn finish_backup(&mut self, reply: Reply) {
        self.backup_busy = false;
        if self.exiting {
            return;
        }
        let language = self.presentation_language;
        match reply {
            Reply::Exported(Ok(())) => {
                self.show_notice(language.text("备份已导出", "Backup exported").into(), false);
            }
            Reply::Previewed(scope, Ok(preview))
                if self.page == Page::Settings
                    && self.confirmation.is_none()
                    && self.settings.claude_protection.is_none()
                    && self.claude.protection_pending.is_none() =>
            {
                let _ = self.ask(
                    language.text("预览恢复", "Preview restore"),
                    preview.describe(scope, language),
                    language.text("确认恢复", "Restore"),
                    desktop_view::Pending::RestoreBackup(preview.ticket, preview.base_revision),
                );
            }
            Reply::Exported(Err(error)) | Reply::Previewed(_, Err(error)) => {
                self.show_notice(error, true);
            }
            Reply::Previewed(_, Ok(_)) => {}
        }
    }
}
