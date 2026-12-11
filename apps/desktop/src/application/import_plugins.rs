//! Desktop plugin manager state and async installation bridge (GitHub `owner/repo` or local dir).

use super::*;
use clash_client_core::{
    import_plugins::{InstalledPlugin, install_import_plugin_from_source},
    network::Route,
};
use clash_desktop_protocol::{ImportPluginItem, UiData};

#[derive(Debug, Default)]
pub(super) struct ImportPluginManager {
    pub source: String,
    pub items: Vec<InstalledPlugin>,
    pub busy: bool,
    pub error: String,
}

impl App {
    fn plugin_store(&self) -> Result<Store, String> {
        if let Some(engine) = &self.engine
            && let Ok(guard) = engine.try_lock()
        {
            return Ok(guard.store.clone());
        }
        Store::default_root()
            .map(|root| Store { root })
            .map_err(|err| format!("{err:#}"))
    }

    pub(super) fn open_import_plugins(&mut self) -> Task<Message> {
        self.import_open = false;
        self.reset_edit_age_key();
        self.profile_editor = None;
        let mut manager = ImportPluginManager::default();
        match self.plugin_store().and_then(|store| {
            store
                .list_import_plugins()
                .map_err(|err| format!("{err:#}"))
        }) {
            Ok(items) => manager.items = items,
            Err(err) => manager.error = err,
        }
        self.import_plugins = Some(manager);
        Task::none()
    }

    pub(super) fn handle_import_plugin_action(
        &mut self,
        action: &str,
        value: &str,
    ) -> Task<Message> {
        match action {
            "source" => {
                if let Some(manager) = self.import_plugins.as_mut() {
                    manager.source = value.to_owned();
                    manager.error.clear();
                }
                Task::none()
            }
            "install" => {
                let source = match self.import_plugins.as_mut() {
                    Some(manager) if !manager.busy => {
                        let source = manager.source.trim().to_owned();
                        if source.is_empty() {
                            manager.error = self
                                .presentation_language
                                .text(
                                    "请输入 GitHub 仓库（如 ive4/Clash-Plugins）或本地目录",
                                    "Enter a GitHub repo (e.g. ive4/Clash-Plugins) or local folder",
                                )
                                .to_owned();
                            return Task::none();
                        }
                        manager.busy = true;
                        manager.error.clear();
                        source
                    }
                    _ => return Task::none(),
                };

                let engine = self.engine.clone();
                let mixed_port = self.snapshot.running.then_some(self.settings.mixed_port);
                Task::perform(
                    async move {
                        let store = match engine {
                            Some(engine) => engine.lock().await.store.clone(),
                            None => Store {
                                root: Store::default_root().map_err(|err| format!("{err:#}"))?,
                            },
                        };
                        let mut routes = Vec::new();
                        if let Some(port) = mixed_port {
                            routes.push(Route {
                                label: "当前代理",
                                proxy: Some(format!("http://127.0.0.1:{port}")),
                            });
                        }
                        routes.push(Route {
                            label: "直连",
                            proxy: None,
                        });
                        let installed = install_import_plugin_from_source(&store, &source, &routes)
                            .await
                            .map_err(|err| format!("{err:#}"))?;
                        let enabled = store
                            .set_import_plugin_enabled(&installed.manifest.id, true)
                            .map_err(|err| format!("{err:#}"))?;
                        Ok(enabled)
                    },
                    Message::ImportPluginInstalled,
                )
            }
            "toggle" => {
                let Some(manager) = self.import_plugins.as_mut() else {
                    return Task::none();
                };
                if manager.busy {
                    return Task::none();
                }
                let next_enabled = manager
                    .items
                    .iter()
                    .find(|item| item.manifest.id == value)
                    .map(|item| !item.is_active())
                    .unwrap_or(true);
                match self.plugin_store().and_then(|store| {
                    let updated = store
                        .set_import_plugin_enabled(value, next_enabled)
                        .map_err(|err| format!("{err:#}"))?;
                    let items = store
                        .list_import_plugins()
                        .map_err(|err| format!("{err:#}"))?;
                    Ok((updated, items))
                }) {
                    Ok((updated, items)) => {
                        if let Some(manager) = self.import_plugins.as_mut() {
                            manager.items = items;
                            manager.error.clear();
                        }
                        let msg = if updated.is_active() {
                            format!("已启用插件：{}", updated.manifest.name)
                        } else {
                            format!("已禁用插件：{}", updated.manifest.name)
                        };
                        self.show_notice(msg, false);
                    }
                    Err(err) => {
                        if let Some(manager) = self.import_plugins.as_mut() {
                            manager.error = err;
                        }
                    }
                }
                Task::none()
            }
            "remove" => {
                let Some(manager) = self.import_plugins.as_mut() else {
                    return Task::none();
                };
                if manager.busy {
                    return Task::none();
                }
                let removed_name = manager
                    .items
                    .iter()
                    .find(|item| item.manifest.id == value)
                    .map(|item| item.manifest.name.clone())
                    .unwrap_or_else(|| value.to_owned());
                match self.plugin_store().and_then(|store| {
                    store
                        .remove_import_plugin(value)
                        .map_err(|err| format!("{err:#}"))?;
                    store
                        .list_import_plugins()
                        .map_err(|err| format!("{err:#}"))
                }) {
                    Ok(items) => {
                        if let Some(manager) = self.import_plugins.as_mut() {
                            manager.items = items;
                            manager.error.clear();
                        }
                        self.show_notice(format!("已删除插件：{removed_name}"), false);
                    }
                    Err(err) => {
                        if let Some(manager) = self.import_plugins.as_mut() {
                            manager.error = err;
                        }
                    }
                }
                Task::none()
            }
            _ => Task::none(),
        }
    }

    pub(super) fn finish_import_plugin_install(&mut self, result: Result<InstalledPlugin, String>) {
        match result {
            Ok(installed) => {
                let items = self
                    .plugin_store()
                    .and_then(|store| {
                        store
                            .list_import_plugins()
                            .map_err(|err| format!("{err:#}"))
                    })
                    .unwrap_or_default();
                if let Some(manager) = self.import_plugins.as_mut() {
                    manager.busy = false;
                    manager.source.clear();
                    manager.error.clear();
                    manager.items = items;
                }
                self.show_notice(
                    format!("已安装并启用插件：{}", installed.manifest.name),
                    false,
                );
            }
            Err(err) => {
                if let Some(manager) = self.import_plugins.as_mut() {
                    manager.busy = false;
                    manager.error = err;
                }
            }
        }
    }

    pub(super) fn present_import_plugins(&self, data: &UiData, language: Language) {
        let Some(manager) = &self.import_plugins else {
            return;
        };
        data.set_modal_title(language.text("插件管理", "Plugin Manager").into());
        data.set_modal_error(manager.error.as_str().into());
        data.set_import_plugin_source(manager.source.as_str().into());
        data.set_import_plugin_busy(manager.busy);
        let rows: Vec<ImportPluginItem> = manager
            .items
            .iter()
            .map(|plugin| {
                let mut parts = vec![plugin.manifest.id.clone()];
                if !plugin.manifest.matcher.schemes.is_empty() {
                    let schemes = plugin
                        .manifest
                        .matcher
                        .schemes
                        .iter()
                        .map(|s| format!("{s}://"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    parts.push(schemes);
                }
                if !plugin.manifest.permissions.network.allowed_hosts.is_empty() {
                    parts.push(plugin.manifest.permissions.network.allowed_hosts.join(", "));
                }
                let status_label = if plugin.is_active() {
                    language.text("已启用", "Enabled")
                } else if plugin.approved {
                    language.text("已禁用", "Disabled")
                } else {
                    language.text("待启用", "Pending")
                };
                ImportPluginItem {
                    id: plugin.manifest.id.as_str().into(),
                    name: plugin.manifest.name.as_str().into(),
                    version: plugin.manifest.version.as_str().into(),
                    description: plugin.manifest.description.as_str().into(),
                    detail: parts.join(" · ").into(),
                    active: plugin.is_active(),
                    before_activate: plugin.manifest.lifecycle.before_activate,
                    status_label: status_label.into(),
                }
            })
            .collect();
        data.set_import_plugins(clash_desktop_protocol::List::from(rows));
    }
}
