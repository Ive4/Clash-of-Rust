use super::*;

impl Engine {
    pub async fn recover_unreachable_shared(
        shared: &Arc<tokio::sync::Mutex<Self>>,
    ) -> Result<Option<String>> {
        Self::recover_unreachable_cancellable(shared, None).await
    }

    pub(crate) async fn recover_unreachable_cancellable(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        mut disconnected: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<Option<String>> {
        let (mut job, api, settings, child, revision) = {
            let engine = shared.lock().await;
            if let Some(remote) = engine.remote.clone() {
                drop(engine);
                let result = remote.request(ControlCommand::RecoverUnreachable).await?;
                let mut engine = shared.lock().await;
                engine.apply_meta(remote.request(ControlCommand::Meta).await?)?;
                return Ok(result);
            }
            if !engine.running()
                || engine.settings.claude_protection.is_some()
                || engine.settings.proxy_selection().is_off()
            {
                return Ok(None);
            }
            (
                engine.unreachable_recovery.begin("正在确认全部节点状态")?,
                engine.api.clone(),
                serde_json::to_value(&engine.settings)?,
                engine.network_core(),
                engine.view_revision(),
            )
        };
        if !job
            .download(
                async {
                    tokio::time::timeout(
                        Duration::from_secs(120),
                        api.confirm_all_nodes_unreachable(),
                    )
                    .await
                    .context("全部节点复测超时，已保留网络设置")?
                },
                &mut disconnected,
            )
            .await?
        {
            return Ok(None);
        }
        let engine = shared.lock().await;
        job.ensure_current(&disconnected)?;
        if !engine.running()
            || engine.network_core() != child
            || engine.view_revision() != revision
            || serde_json::to_value(&engine.settings)? != settings
            || engine.settings.claude_protection.is_some()
        {
            return Ok(None);
        }
        let message = unreachable_notice(engine.settings.proxy_selection());
        append(
            &engine.logs,
            format!("[客户端] 全部节点经两个独立目标复测仍不可达；{message}"),
        );
        Ok(Some(message.into()))
    }

    pub(crate) fn network_core(&self) -> Option<u32> {
        if self.is_remote() {
            return None;
        }
        self.child.as_ref().and_then(Child::id)
    }

    pub(crate) async fn network_changed(&mut self, routes: platform::network::Snapshot) {
        if !self.network_monitor.observe(routes, Instant::now()) {
            return;
        }
        if super::protection_pauses_network(&self.settings) {
            append(
                &self.logs,
                "[客户端] Claude 保护期间网络发生变化，已暂停自动刷新内核出站与 DNS",
            );
            #[cfg(target_os = "linux")]
            if let Err(error) = self.check_protection_tun_routes().await {
                self.record_failure(&format!(
                    "网络变化后 Claude 保护的 TUN 覆盖不完整：{error:#}"
                ));
            }
            self.network_monitor.finish(true, Instant::now());
            return;
        }
        append(
            &self.logs,
            "[客户端] 网络已恢复或默认路由已变化，正在刷新内核出站与 DNS",
        );
        let result = self.refresh_network().await;
        self.network_monitor.finish(result.is_ok(), Instant::now());
        match result {
            Ok(()) => append(
                &self.logs,
                "[客户端] 网络刷新完成，已刷新出站与 DNS 并清理旧连接；目标服务是否可用仍需检查",
            ),
            Err(error) => self.record_failure(&format!(
                "网络恢复未完成，将退避重试；保留原订阅与设置：{error:#}"
            )),
        }
    }

    pub(crate) async fn recover_network(&mut self) -> Result<()> {
        anyhow::ensure!(self.running() && !self.is_remote(), "当前用户内核未运行");
        append(&self.logs, "[客户端] 正在手动刷新内核出站与 DNS");
        match self.refresh_network().await {
            Ok(()) => {
                append(
                    &self.logs,
                    "[客户端] 手动网络刷新完成；目标服务是否可用仍需检查",
                );
                Ok(())
            }
            Err(error) => {
                self.record_failure(&format!("手动网络刷新未完成：{error:#}"));
                Err(error.context("网络刷新未完成，部分步骤可能已经生效，请检查状态"))
            }
        }
    }

    async fn refresh_network(&mut self) -> Result<()> {
        let path = self.store.runtime().join("config.yaml");
        let live: ConfigStatus = self.api.get("configs").await?;
        let saved = read_runtime_config(&path);
        let confirmed = self
            .runtime_receipt()
            .zip(saved.as_ref().ok())
            .filter(|(receipt, yaml)| receipt.matches(yaml));
        let (payload, changed, rules) = if let Some((receipt, _)) = confirmed {
            let (payload, changed) = self.refresh_network_config(saved?)?;
            (payload, changed, receipt.rules())
        } else {
            let id = self
                .settings
                .active_profile
                .as_deref()
                .context("请选择订阅")?;
            let raw = read_profile(&self.store.profile_path(id)?)?;
            let candidate = self.profile_payload(&raw, &self.settings, id)?;
            let next = live_yaml(
                candidate.selected(&live.mode, live.tun.enable),
                &live.mode,
                live.tun.enable,
            )?;
            self.validate(&next).await?;
            (next, true, candidate.receipt(&live.mode, live.tun.enable))
        };
        self.set_runtime_receipt(None);
        self.advance_request_diagnostics_generation();
        self.api.refresh_network(&payload).await?;
        self.healthy().await?;
        self.check_application_ingress(&live.mode, live.tun.enable)
            .await?;
        #[cfg(target_os = "linux")]
        {
            let config: Value = self.api.get("configs").await?;
            if config["tun"]["enable"] == true {
                self.check_tun_routes(&config, self.settings.claude_protection.is_some())
                    .await?;
            }
        }
        if changed {
            atomic_write(&path, payload.as_bytes())?;
        }
        self.set_runtime_receipt(Some(RuntimeReceipt::new(&payload, rules)));
        self.last_totals = None;
        self.node_root.lock().expect("header route lock").take();
        Ok(())
    }

    fn refresh_network_config(&self, payload: String) -> Result<(String, bool)> {
        if self.settings.claude_protection.is_some() {
            return Ok((payload, false));
        }
        let id = self
            .settings
            .active_profile
            .as_deref()
            .context("请选择订阅")?;
        let raw = read_profile(&self.store.profile_path(id)?)?;
        let candidate = rule_sets::parse_payload(
            &self.profile_payload(&raw, &self.settings, id)?.ordinary,
            payload.starts_with(clash_client_core::config::rule_sets::MANAGED_HEADER),
        )?;
        let managed = payload.starts_with(clash_client_core::config::rule_sets::MANAGED_HEADER);
        let mut current = rule_sets::parse_payload(&payload, managed)?;
        let mut changed = false;
        let dns = crate::config::DNS_UPSTREAM_FIELDS
            .iter()
            .copied()
            .chain(["fake-ip-range6"])
            .map(|key| ("dns", key));
        for (section, key) in [("tun", "inet6-address")].into_iter().chain(dns) {
            if current[section][key] == candidate[section][key] {
                continue;
            }
            if candidate[section][key].is_null() {
                if let Some(map) = current[section].as_mapping_mut() {
                    map.remove(key);
                }
            } else {
                current[section][key] = candidate[section][key].clone();
            }
            changed = true;
        }
        if changed {
            Ok((rule_sets::emit_payload(&current, managed)?, true))
        } else {
            Ok((payload, false))
        }
    }
}

pub(crate) fn unreachable_notice(selection: ProxySelection) -> &'static str {
    let selection = selection.normalized();
    if selection.tun && selection.uses_system_proxy() {
        "全部节点不可达，TUN 与系统代理仍开启。请更换节点；更新失败后会自动尝试直连。"
    } else if selection.tun {
        "全部节点不可达，TUN 仍开启。请更换节点；更新失败后会自动尝试直连。"
    } else {
        "全部节点不可达，系统代理仍开启。请更换节点；更新失败后会自动尝试直连。"
    }
}
