use anyhow::{Result, ensure};
use clash_client_core::application_scope::Scope;
#[cfg(any(target_env = "ohos", test))]
use clash_client_core::application_scope::ScopeMode;
#[cfg(any(target_env = "ohos", test))]
use clash_client_core::config::atomic_write;
#[cfg(any(target_env = "ohos", test))]
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[cfg(any(target_env = "ohos", test))]
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

const MAX_APPLICATIONS: usize = 256;
#[cfg(any(target_env = "ohos", test))]
const MAX_SCOPE_BYTES: u64 = 36 * 1024;
#[cfg(any(target_env = "ohos", test))]
const DRAFT: &str = "application-scope.json";

#[cfg(any(target_env = "ohos", test))]
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScopeCandidate {
    #[serde(default)]
    pub(crate) scope: Scope,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) confirmed_absent: BTreeSet<String>,
}

#[cfg(any(target_env = "ohos", test))]
impl ScopeCandidate {
    pub(crate) fn resolve(
        scope: &Scope,
        verified: &BTreeSet<String>,
        confirmed_absent: &BTreeSet<String>,
        api_version: u32,
    ) -> Result<Self> {
        let candidate = Self {
            scope: verified_scope(scope, verified, confirmed_absent, api_version)?,
            confirmed_absent: if scope.mode == ScopeMode::All {
                BTreeSet::new()
            } else {
                scope
                    .app_ids
                    .intersection(confirmed_absent)
                    .cloned()
                    .collect()
            },
        };
        candidate.validate()?;
        Ok(candidate)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        validate_candidate(&self.scope)?;
        ensure!(
            self.scope.app_ids.len() + self.confirmed_absent.len() <= MAX_APPLICATIONS
                && self.scope.app_ids.is_disjoint(&self.confirmed_absent)
                && (self.scope.mode != ScopeMode::All || self.confirmed_absent.is_empty())
                && self.confirmed_absent.iter().all(|id| valid_bundle_name(id)),
            "Invalid resolved VPN application identities"
        );
        Ok(())
    }
}

/// Check the candidate system list after resolving the saved identities.
pub fn verified_scope(
    scope: &Scope,
    verified: &BTreeSet<String>,
    confirmed_absent: &BTreeSet<String>,
    api_version: u32,
) -> Result<Scope> {
    let candidate = scope.for_apply(verified, confirmed_absent)?;
    let limit = if api_version < 23 {
        64
    } else {
        MAX_APPLICATIONS
    };
    ensure!(
        candidate.app_ids.len() <= limit,
        "This HarmonyOS version supports at most {limit} applications per VPN list"
    );
    ensure!(
        candidate.app_ids.iter().all(|id| valid_bundle_name(id)),
        "Invalid HarmonyOS bundle name"
    );
    Ok(candidate)
}

#[cfg(any(target_env = "ohos", test))]
pub(crate) fn read_draft(root: &Path) -> Result<Scope> {
    ensure!(root.is_absolute(), "Missing application files directory");
    let file = match File::open(root.join(DRAFT)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Scope::default()),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_SCOPE_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_SCOPE_BYTES, "Oversized VPN scope");
    let scope = serde_json::from_slice(&bytes)?;
    validate_draft(&scope)?;
    Ok(scope)
}

#[cfg(any(target_env = "ohos", test))]
pub(crate) fn save_draft(root: &Path, scope: &Scope) -> Result<()> {
    ensure!(root.is_absolute(), "Missing application files directory");
    validate_draft(scope)?;
    atomic_write(&root.join(DRAFT), &serde_json::to_vec(scope)?)
}

#[cfg(any(target_env = "ohos", test))]
fn validate_draft(scope: &Scope) -> Result<()> {
    ensure!(
        scope.app_ids.len() <= MAX_APPLICATIONS,
        "Oversized VPN scope"
    );
    ensure!(
        scope.app_ids.iter().all(|id| valid_bundle_name(id)),
        "Invalid HarmonyOS bundle name"
    );
    Ok(())
}

#[cfg(any(target_env = "ohos", test))]
pub(crate) fn validate_candidate(scope: &Scope) -> Result<()> {
    let normalized = verified_scope(scope, &scope.app_ids, &BTreeSet::new(), 23)?;
    ensure!(scope == &normalized, "Invalid candidate VPN scope");
    Ok(())
}

fn valid_bundle_name(name: &str) -> bool {
    if !(7..=128).contains(&name.len()) || !name.as_bytes()[0].is_ascii_alphabetic() {
        return false;
    }
    let segments = name.split('.');
    segments.clone().count() >= 3
        && segments.into_iter().all(|segment| {
            let segment = segment.as_bytes();
            segment.first().is_some_and(u8::is_ascii_alphanumeric)
                && segment.last().is_some_and(u8::is_ascii_alphanumeric)
                && segment
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        })
}

#[cfg(test)]
#[path = "scope_tests.rs"]
mod tests;
