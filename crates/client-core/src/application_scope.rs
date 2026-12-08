use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScopeMode {
    #[default]
    All,
    Only,
    Exclude,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Scope {
    pub mode: ScopeMode,
    pub app_ids: BTreeSet<String>,
}

impl Scope {
    /// Resolve a candidate without changing the saved selection or the active scope.
    pub fn for_apply(
        &self,
        verified: &BTreeSet<String>,
        confirmed_absent: &BTreeSet<String>,
    ) -> Result<Self> {
        if self.mode == ScopeMode::All {
            return Ok(Self::default());
        }
        let mut app_ids = BTreeSet::new();
        for id in &self.app_ids {
            match (verified.contains(id), confirmed_absent.contains(id)) {
                (true, false) => {
                    app_ids.insert(id.clone());
                }
                (false, true) => {}
                _ => anyhow::bail!("Application identity could not be verified: {id}"),
            }
        }
        ensure!(
            self.mode != ScopeMode::Only || !app_ids.is_empty(),
            "Select at least one verified application"
        );
        Ok(Self {
            mode: self.mode,
            app_ids,
        })
    }
}

#[cfg(test)]
#[path = "application_scope_tests.rs"]
mod tests;
