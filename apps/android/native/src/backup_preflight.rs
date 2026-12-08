use anyhow::{Result, ensure};
use meow_config::raw::RawConfig;
use meow_proxy::{
    SelectionBacking,
    shadowsocks_adapter::{is_builtin_sip003_plugin, missing_plugin_feature},
};
use std::{collections::HashMap, path::Path};

/// Check a private routing generation without acquiring any network resources.
pub(super) fn validate(raw: &RawConfig, home: &Path) -> Result<()> {
    let mut scoped = meow_config::profile_modules::effective_config(raw)?.into_owned();
    meow_config::validate_named_listeners(&scoped)?;
    meow_config::resolve_tcp_idle_timeout(&scoped)?;
    meow_config::resolve_tcp_keepalive(&scoped)?;
    meow_config::resolve_outbound_tcp_keepalive(&scoped)?;
    meow_config::resolve_lan_acl(&scoped)?;
    meow_config::sniffer_config_from_raw(&scoped)?;
    meow_config::auth::parse_auth_config(
        scoped.authentication.as_deref(),
        scoped.skip_auth_prefixes.as_deref(),
    )
    .map_err(anyhow::Error::msg)?;
    meow_config::proxy_parser::check_mux_shape(&scoped, scoped.strict.unwrap_or(false))
        .map_err(anyhow::Error::msg)?;
    meow_config::validate_rule_admission_candidate(&scoped, Some(home))?;

    // Engine startup disables external SIP003 subprocesses. Enforce the same
    // admission here, including when the first engine has not started yet.
    if let Some(proxies) = &mut scoped.proxies {
        let external = |proxy: &HashMap<String, serde_json::Value>| {
            proxy.get("type").and_then(|value| value.as_str()) == Some("ss")
                && proxy
                    .get("plugin")
                    .and_then(|value| value.as_str())
                    .filter(|plugin| !plugin.is_empty())
                    .is_some_and(|plugin| {
                        !is_builtin_sip003_plugin(plugin)
                            && missing_plugin_feature(plugin).is_none()
                    })
        };
        ensure!(
            scoped.strict != Some(true) || !proxies.iter().any(external),
            "Android does not enable external proxy plugins"
        );
        for proxy in proxies.iter_mut().filter(|proxy| external(proxy)) {
            // Fail before the plugin constructor while keeping the declared
            // name and adapter type for Meow's lenient unavailable binding.
            proxy.remove("server");
        }
    }

    // Admission above uses an offline rule context. Rebuild only routing here
    // so remote rule sets and Geo databases stay out of the preview. Modules
    // have already been applied. An explicit empty rule-provider set skips
    // prefetch. The private rebuild loads local proxy-provider files and keeps
    // HTTP proxy providers empty without attaching them to the live engine.
    scoped.profile_modules = None;
    scoped.rules = None;
    scoped.sub_rules = None;
    scoped.rule_providers = None;
    scoped.dns = None;
    meow_config::rebuild_from_raw_with_resolver(
        &scoped,
        None,
        Some(home),
        &HashMap::new(),
        Some(HashMap::new()),
        &SelectionBacking::unpersisted(),
    )?;
    Ok(())
}
