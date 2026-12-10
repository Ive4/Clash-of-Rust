use super::*;
use clash_client_core::import_plugins::{
    PluginEvent, PluginOutcome, PluginRunInput, ProfilePluginBinding, apply_session_update,
    run_plugin, split_fields,
};
use std::collections::BTreeMap;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PluginImportReceipt {
    pub profile_id: String,
    pub imported: String,
    pub plugin_id: String,
    pub warnings: Vec<String>,
    pub managed_by_plugin: bool,
}

impl Engine {
    pub async fn import_with_plugin(
        &mut self,
        plugin_id: String,
        name: String,
        raw_input: Option<String>,
        fields: BTreeMap<String, String>,
    ) -> Result<PluginImportReceipt> {
        if let Some(remote) = self.remote.clone() {
            let receipt: PluginImportReceipt = remote
                .request(ControlCommand::ImportWithPlugin {
                    plugin_id,
                    name,
                    raw_input,
                    fields,
                })
                .await?;
            self.apply_meta(remote.request(ControlCommand::Meta).await?)?;
            return Ok(receipt);
        }
        self.settings.require_mutable()?;

        let plugin = self.store.load_import_plugin(&plugin_id)?;
        ensure!(
            plugin.is_active(),
            "导入插件 {} 未启用或尚未批准，请先在插件管理中启用后再使用",
            plugin.manifest.id
        );

        let routes = crate::network::available_routes(
            self.running().then_some(self.settings.download_ports()),
            "https",
        );
        let outcome = run_plugin(
            &plugin.manifest,
            &plugin.entry_source,
            PluginRunInput {
                event: PluginEvent::Import,
                raw_input: raw_input.clone(),
                fields: fields.clone(),
                session: None,
            },
            &routes,
        )
        .await?;

        match outcome {
            PluginOutcome::Yaml {
                yaml,
                name: suggested,
                usage,
                warnings,
                session,
                ..
            } => {
                let effective_name = if name.trim().is_empty() {
                    suggested
                        .clone()
                        .unwrap_or_else(|| plugin.manifest.name.clone())
                } else {
                    name
                };
                let profile_id = uuid::Uuid::new_v4().to_string();
                let source_label = format!("plugin://{}", plugin.manifest.id);
                let download = DownloadedSubscription {
                    raw: yaml,
                    usage,
                    name: suggested,
                };
                self.import_content(
                    effective_name.clone(),
                    source_label,
                    Some(profile_id.clone()),
                    download,
                    None,
                )
                .await?;

                let (public_fields, secret_fields) = split_fields(&plugin.manifest, &fields);
                let next_session = apply_session_update(None, session);
                let binding = ProfilePluginBinding {
                    plugin_id: plugin.manifest.id.clone(),
                    raw_input,
                    public_fields,
                    secret_fields,
                    session: next_session,
                };
                self.store
                    .save_profile_plugin_binding(&profile_id, &binding)?;

                Ok(PluginImportReceipt {
                    profile_id,
                    imported: effective_name,
                    plugin_id: plugin.manifest.id,
                    warnings,
                    managed_by_plugin: true,
                })
            }
            PluginOutcome::SubscriptionUrl {
                url,
                name: suggested,
                warnings,
                ..
            } => {
                let effective_name = if name.trim().is_empty() {
                    suggested.unwrap_or_default()
                } else {
                    name
                };
                let download = crate::subscription::download(
                    &url,
                    self.running().then_some(self.settings.download_ports()),
                    None,
                )
                .await
                .context("插件返回的订阅地址下载失败")?;
                let profile_id = uuid::Uuid::new_v4().to_string();
                let imported = self
                    .import_content(
                        effective_name.clone(),
                        url.to_string(),
                        Some(profile_id.clone()),
                        download,
                        None,
                    )
                    .await?
                    .unwrap_or_else(|| {
                        if effective_name.trim().is_empty() {
                            UNNAMED_NAME.to_owned()
                        } else {
                            effective_name
                        }
                    });
                Ok(PluginImportReceipt {
                    profile_id,
                    imported,
                    plugin_id: plugin.manifest.id,
                    warnings,
                    managed_by_plugin: false,
                })
            }
            PluginOutcome::ReauthRequired { message, .. } => {
                bail!("插件认证失败：{message}")
            }
        }
    }

    /// Execute the bound import plugin for `before_activate` or `refresh` events.
    /// Always fetches a fresh YAML when triggered and aborts activation on failure
    /// so stale credentials are never reused silently.
    pub(super) async fn refresh_plugin_profile(
        &mut self,
        id: &str,
        event: PluginEvent,
    ) -> Result<Option<String>> {
        let Some(mut binding) = self.store.load_profile_plugin_binding(id)? else {
            return Ok(None);
        };
        let plugin = self.store.load_import_plugin(&binding.plugin_id)?;
        if event == PluginEvent::BeforeActivate && !plugin.manifest.lifecycle.before_activate {
            return Ok(None);
        }
        ensure!(
            plugin.is_active(),
            "订阅绑定的导入插件 {} 已禁用或内容已变更，已中止操作以防使用过期配置",
            plugin.manifest.id
        );

        let routes = crate::network::available_routes(
            self.running().then_some(self.settings.download_ports()),
            "https",
        );
        let outcome = run_plugin(
            &plugin.manifest,
            &plugin.entry_source,
            PluginRunInput {
                event,
                raw_input: binding.raw_input.clone(),
                fields: binding.merged_fields(),
                session: binding.session.clone(),
            },
            &routes,
        )
        .await
        .with_context(|| {
            format!(
                "插件 {} 获取最新配置失败，已中止操作以防复用过期配置",
                plugin.manifest.name
            )
        })?;

        match outcome {
            PluginOutcome::Yaml {
                yaml,
                usage,
                warnings,
                session,
                ..
            } => {
                let mut settings = self.settings.clone();
                self.refresh_profile_extension(id, &yaml, &mut settings)
                    .await?;
                let _ = self.profile_payload(&yaml, &settings, id)?;

                binding.session = apply_session_update(binding.session, session);
                self.store.save_profile_plugin_binding(id, &binding)?;

                let path = self.store.profile_path(id)?;
                let mut profiles = self.profiles.clone();
                if let Some(profile) = profiles.iter_mut().find(|p| p.id == id) {
                    profile.updated = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                    if usage.is_some() {
                        profile.usage = usage;
                    }
                }
                let mut transaction =
                    crate::profile_transaction::Transaction::new(&self.store.root)?;
                transaction.stage(&path, yaml.as_bytes())?;
                transaction.stage(
                    &self.store.root.join("profiles.json"),
                    &encode_profiles(&profiles)?,
                )?;
                transaction.prepare()?;
                transaction.commit()?;
                self.profiles = profiles;
                self.invalidate_views();

                for warning in warnings {
                    append(
                        &self.logs,
                        format!("[导入插件:{}] {warning}", plugin.manifest.id),
                    );
                }
                append(
                    &self.logs,
                    format!("[客户端] 已通过插件 {} 获取最新配置", plugin.manifest.name),
                );
                Ok(Some(yaml))
            }
            PluginOutcome::SubscriptionUrl { .. } => {
                bail!("插件在刷新或启用前阶段必须返回标准 YAML，不能返回 subscription_url")
            }
            PluginOutcome::ReauthRequired {
                message,
                clear_session,
                ..
            } => {
                if clear_session {
                    binding.session = None;
                    let _ = self.store.save_profile_plugin_binding(id, &binding);
                }
                bail!("订阅需要重新认证：{message}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn before_activate_fetches_fresh_yaml_and_blocks_on_reauth() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("data"),
        };
        std::fs::create_dir_all(store.root.join("profiles")).unwrap();
        let mut engine = test_support::fixture(store);

        let src = dir.path().join("nextin-plugin");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("manifest.json"),
            serde_json::to_vec(&json!({
                "api_version": 1,
                "id": "example.nextin-session",
                "name": "Nextin Session",
                "version": "1.0.0",
                "lifecycle": { "before_activate": true },
                "fields": [
                    { "key": "token", "label": "Token", "type": "secret", "required": true }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            src.join("entry.js"),
            r#"
function resolve(ctx) {
  const rev = ctx.session && typeof ctx.session.rev === "number" ? ctx.session.rev + 1 : 1;
  if (ctx.event === "before_activate" && rev >= 3) {
    return { action: "reauth_required", message: "token expired", clear_session: true };
  }
  const yaml = cor.yamlStringify({
    proxies: [{ name: "node-rev-" + rev, type: "socks5", server: "1.1.1.1", port: 1080 + rev }],
    "proxy-groups": [{ name: "Proxy", type: "select", proxies: ["node-rev-" + rev] }],
    rules: ["MATCH,Proxy"]
  });
  return {
    action: "result",
    yaml: yaml,
    name: "Nextin Sub",
    session: { rev: rev, token_seen: ctx.fields.token || "" }
  };
}
"#,
        )
        .unwrap();

        engine.store.install_import_plugin(&src).unwrap();
        engine
            .store
            .approve_import_plugin("example.nextin-session")
            .unwrap();

        // Seed an already-imported profile and its isolated plugin binding (rev 1).
        let id = uuid::Uuid::new_v4().to_string();
        let initial_yaml = "proxies:\n  - name: node-rev-1\n    type: socks5\n    server: 1.1.1.1\n    port: 1081\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [node-rev-1]\nrules:\n  - MATCH,Proxy\n";
        std::fs::write(engine.store.profile_path(&id).unwrap(), initial_yaml).unwrap();
        engine.profiles.push(Profile {
            id: id.clone(),
            name: "Nextin Sub".into(),
            source: "plugin://example.nextin-session".into(),
            updated: 0,
            usage: None,
            builtin: false,
            age_secret_key: None,
        });
        engine
            .store
            .save_profile_plugin_binding(
                &id,
                &ProfilePluginBinding {
                    plugin_id: "example.nextin-session".into(),
                    raw_input: None,
                    public_fields: BTreeMap::new(),
                    secret_fields: BTreeMap::from([("token".into(), "secret-abc".into())]),
                    session: Some(json!({ "rev": 1 })),
                },
            )
            .unwrap();

        // 1. BeforeActivate fetches fresh rev 2 YAML and persists rotated session.
        let fresh = engine
            .refresh_plugin_profile(&id, PluginEvent::BeforeActivate)
            .await
            .unwrap()
            .expect("before_activate must produce fresh yaml");
        assert!(fresh.contains("node-rev-2"));
        let on_disk = read_profile(&engine.store.profile_path(&id).unwrap()).unwrap();
        assert!(on_disk.contains("node-rev-2"));
        assert!(!on_disk.contains("node-rev-1"));
        let binding = engine
            .store
            .load_profile_plugin_binding(&id)
            .unwrap()
            .unwrap();
        assert_eq!(
            binding.session,
            Some(json!({ "rev": 2, "token_seen": "secret-abc" }))
        );

        // 2. Next activation hits `reauth_required`, blocking activation and clearing session.
        let err = engine
            .refresh_plugin_profile(&id, PluginEvent::BeforeActivate)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("需要重新认证"));
        let binding = engine
            .store
            .load_profile_plugin_binding(&id)
            .unwrap()
            .unwrap();
        assert!(binding.session.is_none());
    }
}
