use anyhow::{Result, ensure};
use clash_client_core::application_scope::Scope;
use std::collections::BTreeSet;

/// Check the candidate system list after resolving the saved identities.
pub fn verified_scope(
    scope: &Scope,
    verified: &BTreeSet<String>,
    confirmed_absent: &BTreeSet<String>,
    api_version: u32,
) -> Result<Scope> {
    let candidate = scope.for_apply(verified, confirmed_absent)?;
    let limit = if api_version < 23 { 64 } else { 256 };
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
