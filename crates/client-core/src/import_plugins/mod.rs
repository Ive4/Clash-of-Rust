//! Sandboxed import plugins that translate custom protocols/sessions into standard Clash YAML.

pub mod github;
pub mod manifest;
pub mod runtime;
pub mod store;

pub use github::{
    GitHubPluginSpec, install_import_plugin_from_github, install_import_plugin_from_source,
    parse_github_spec,
};

pub use manifest::{
    DEFAULT_MAX_REQUESTS, FieldCondition, FieldOption, FieldSpec, FieldType, LifecycleSpec,
    MAX_PLUGIN_BYTES, MAX_REQUESTS_LIMIT, MatchSpec, NetworkPermissions, PermissionsSpec,
    PluginManifest, RawInputSpec, SUPPORTED_API_VERSION, collect_input_hosts, validate_plugin_id,
};
pub use runtime::{
    HttpTraceStep, PluginEvent, PluginOutcome, PluginRunInput, ReauthRequiredError, SessionUpdate,
    reauth_error_message, run_plugin,
};
pub use store::{
    InstalledPlugin, PluginApproval, PluginDigest, PluginSummary, ProfilePluginBinding,
    ProfilePluginBindingView, load_plugin_from_dir,
};

use serde_json::Value;
use std::collections::BTreeMap;

/// Partition incoming fields into public fields and locally isolated secret fields
/// according to the plugin manifest.
pub fn split_fields(
    manifest: &PluginManifest,
    fields: &BTreeMap<String, String>,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut public = BTreeMap::new();
    let mut secret = BTreeMap::new();
    for (key, value) in fields {
        if manifest.is_secret_field(key) {
            secret.insert(key.clone(), value.clone());
        } else {
            public.insert(key.clone(), value.clone());
        }
    }
    (public, secret)
}

pub fn apply_session_update(current: Option<Value>, update: SessionUpdate) -> Option<Value> {
    match update {
        SessionUpdate::Keep => current,
        SessionUpdate::Replace(next) => Some(next),
        SessionUpdate::Clear => None,
    }
}

pub(crate) fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
