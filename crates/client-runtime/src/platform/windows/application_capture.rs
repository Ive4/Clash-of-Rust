//! Windows ALE identity and TCP capture candidate. The installed product keeps
//! the gate closed until the signed driver and both network families qualify.

#[path = "application_capture/wfp.rs"]
pub(crate) mod wfp;

pub(crate) const QUALIFICATION: &str = "windows_native_capture_unqualified";
pub(crate) const QUALIFIED: bool = false;

pub(crate) fn verify_application(path: &std::path::Path) -> anyhow::Result<()> {
    wfp::local_app_id(path).map(drop)
}
