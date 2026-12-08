//! Source-level gate for the separately built transparent proxy candidate.

const QUALIFICATION: &[u8] = include_bytes!("../../../native/macos/Qualification.json");

#[cfg(test)]
pub(crate) fn assert_unqualified() {
    let qualification: serde_json::Value = serde_json::from_slice(QUALIFICATION).unwrap();
    assert_eq!(qualification["verifiedBuilds"], serde_json::json!([]));
}
