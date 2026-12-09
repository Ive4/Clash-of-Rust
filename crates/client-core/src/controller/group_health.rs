//! Typed DTOs for Meow kernel capability negotiation and group-scoped LB health inspection.
use serde::{Deserialize, Serialize};

pub const REQUIRED_CROSS_SUB_LB_CAPABILITIES: [&str; 5] = [
    "lb-random",
    "lb-health-policy",
    "lb-dial-failover",
    "scoped-provider",
    "group-member-health",
];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VersionCapabilities {
    pub version: String,
    pub capabilities: Vec<String>,
}

impl VersionCapabilities {
    pub fn missing_cross_sub_lb(&self) -> Vec<&'static str> {
        REQUIRED_CROSS_SUB_LB_CAPABILITIES
            .iter()
            .copied()
            .filter(|cap| !self.capabilities.iter().any(|present| present == cap))
            .collect()
    }

    pub fn supports_cross_sub_lb(&self) -> bool {
        self.missing_cross_sub_lb().is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupMemberHealthInfo {
    pub source: String,
    #[serde(default)]
    pub source_label: Option<String>,
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub udp: bool,
    pub status: String,
    pub consecutive_successes: u32,
    pub consecutive_failures: u32,
    #[serde(default)]
    pub last_delay_ms: Option<u16>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub last_checked_at: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupFailoverInfo {
    #[serde(default)]
    pub at: Option<String>,
    pub from_source: String,
    pub from_name: String,
    pub to_source: String,
    pub to_name: String,
    pub reason: String,
    pub succeeded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupHealthSnapshot {
    pub group: String,
    pub strategy: String,
    pub health_policy_enabled: bool,
    pub probe_url: String,
    pub expected_status: String,
    pub interval_secs: u64,
    pub timeout_ms: u64,
    pub lazy: bool,
    pub matched_count: usize,
    pub healthy_count: usize,
    pub probing_count: usize,
    pub evicted_count: usize,
    pub group_status: String,
    #[serde(default)]
    pub members: Vec<GroupMemberHealthInfo>,
    #[serde(default)]
    pub last_failover: Option<GroupFailoverInfo>,
}
