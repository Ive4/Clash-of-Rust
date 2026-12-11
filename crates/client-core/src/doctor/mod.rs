//! Shared doctor models, pure diagnostic rules, and redacted report projections.
mod advice;
pub mod model;
pub mod rules;

pub use model::{
    ActionKind, Category, CategorySummary, CheckResult, DiagnoseIssue, DiagnoseSummary,
    DoctorOptions, DoctorReport, EvidenceEntry, FixTier, HostCheckProvider, Remediation,
    ReportCounts, SCHEMA, Status,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::MeasurementDiagnostic;
    use crate::config::Language;
    use serde_json::json;

    #[test]
    fn absent_data_directory_stays_absent_after_pure_checks() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("nonexistent");
        let geo = rules::check_geodata(&root.join("runtime"), Language::SimplifiedChinese);
        let update = rules::check_update_failure(&root, Language::SimplifiedChinese);
        let (files, settings, profiles) =
            rules::check_core_files(&root, Language::SimplifiedChinese);
        let profile_state = rules::check_profile_state(
            &root,
            settings.as_ref(),
            profiles.as_deref(),
            Language::SimplifiedChinese,
        );
        let startup = rules::check_startup_failure(&root, None, Language::SimplifiedChinese);
        assert!(!root.exists());
        assert_eq!(geo.status, Status::Pass);
        assert_eq!(update.status, Status::Pass);
        assert_eq!(files.status, Status::Pass);
        assert_eq!(profile_state.status, Status::Pass);
        assert_eq!(startup.status, Status::Pass);
    }

    #[test]
    fn corrupted_settings_and_profiles_report_destructive_manual_and_stay_intact() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        std::fs::write(root.join("settings.json"), b"{broken").unwrap();
        let (check, settings, profiles) = rules::check_core_files(root, Language::English);
        assert!(settings.is_none());
        assert!(profiles.is_none());
        assert_eq!(check.status, Status::Fail);
        assert_eq!(check.code.as_deref(), Some("settings_corrupted"));
        assert_eq!(
            check.remediation.as_ref().map(|r| r.tier),
            Some(FixTier::DestructiveManual)
        );
        assert_eq!(
            std::fs::read(root.join("settings.json")).unwrap(),
            b"{broken"
        );

        std::fs::remove_file(root.join("settings.json")).unwrap();
        std::fs::write(root.join("profiles.json"), b"not-json").unwrap();
        let (check, _, profiles) = rules::check_core_files(root, Language::English);
        assert!(profiles.is_none());
        assert_eq!(check.status, Status::Fail);
        assert_eq!(check.code.as_deref(), Some("profiles_corrupted"));
        assert_eq!(
            check.remediation.as_ref().map(|r| r.tier),
            Some(FixTier::DestructiveManual)
        );
        assert_eq!(
            std::fs::read(root.join("profiles.json")).unwrap(),
            b"not-json"
        );
    }

    #[test]
    fn geo_recovery_state_warns_and_preserves_evidence() {
        let temporary = tempfile::tempdir().unwrap();
        let runtime = temporary.path().join("runtime");
        std::fs::create_dir_all(runtime.join(".geo-recovery-1")).unwrap();
        std::fs::write(runtime.join("geo-transaction.json"), b"{}").unwrap();
        let check = rules::check_geodata(&runtime, Language::SimplifiedChinese);
        assert_eq!(check.status, Status::Warn);
        assert_eq!(check.code.as_deref(), Some("geo_recovery_pending"));
        assert!(runtime.join("geo-transaction.json").exists());
        assert!(runtime.join(".geo-recovery-1").is_dir());
    }

    #[test]
    fn windows_update_failures_classify_win32_codes_and_exit_codes() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        for (win32, exit_code, keyword) in
            [(32, 68, "占用"), (5, 68, "拒绝"), (112, 68, "空间不足")]
        {
            let record = json!({
                "version": "0.7.7",
                "state": "failed",
                "message": "安装未完成",
                "error": true,
                "updated_at": 100,
                "directory": "C:/temp/ignored",
                "acknowledged": false,
                "installer_failure": {
                    "schema": 1,
                    "stage": "preflight",
                    "file": "resources/GeoIP.dat",
                    "win32_error": win32,
                    "exit_code": exit_code
                }
            });
            std::fs::write(
                root.join("update-install.json"),
                serde_json::to_vec(&record).unwrap(),
            )
            .unwrap();
            let check = rules::check_update_failure(root, Language::SimplifiedChinese);
            assert_eq!(check.status, Status::Warn);
            assert_eq!(check.code.as_deref(), Some("update_install_failed"));
            assert!(check.summary.contains(keyword), "{}", check.summary);
            assert!(
                !serde_json::to_string(&check)
                    .unwrap()
                    .contains("C:/temp/ignored")
            );
        }
    }

    #[test]
    fn startup_failure_compares_timestamps_with_latest_success() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        std::fs::write(
            root.join("core-startup.failure.json"),
            serde_json::to_vec(&json!({
                "started_at": "2026-12-10T10:00:00Z",
                "state": "failed",
                "failed_stage": "tun_session",
                "cause": { "os_code": 5, "explicit_timeout": false }
            }))
            .unwrap(),
        )
        .unwrap();

        let check = rules::check_startup_failure(root, Some(false), Language::English);
        assert_eq!(check.status, Status::Fail);
        assert_eq!(check.code.as_deref(), Some("core_startup_failed"));

        std::fs::write(
            root.join("core-startup.json"),
            serde_json::to_vec(&json!({
                "started_at": "2026-12-10T11:00:00Z",
                "state": "succeeded"
            }))
            .unwrap(),
        )
        .unwrap();
        let recovered = rules::check_startup_failure(root, Some(true), Language::English);
        assert_eq!(recovered.status, Status::Pass);

        std::fs::write(
            root.join("core-startup.json"),
            serde_json::to_vec(&json!({
                "started_at": "2026-12-10T09:00:00Z",
                "state": "succeeded"
            }))
            .unwrap(),
        )
        .unwrap();
        let still_broken = rules::check_startup_failure(root, Some(true), Language::English);
        assert_eq!(still_broken.status, Status::Warn);
    }

    #[test]
    fn env_proxy_conflict_detects_mismatch_without_leaking_credentials() {
        let check = rules::check_env_proxy_conflict(
            Some(7890),
            |key| match key {
                "http_proxy" => Some("http://alice:supersecret@127.0.0.1:9999/path?x=1".into()),
                "HTTPS_PROXY" => Some("http://bob:othersecret@proxy.internal.corp:8080".into()),
                _ => None,
            },
            Language::English,
        );
        assert_eq!(check.status, Status::Warn);
        assert_eq!(check.code.as_deref(), Some("env_proxy_port_mismatch"));
        let serialized = serde_json::to_string(&check).unwrap();
        for secret in [
            "alice",
            "supersecret",
            "bob",
            "othersecret",
            "proxy.internal.corp",
        ] {
            assert!(!serialized.contains(secret), "{serialized}");
        }
        assert!(serialized.contains("loopback:9999"));
    }

    #[test]
    fn diagnose_summary_contains_only_structured_issue_fields() {
        let checks = vec![
            CheckResult::pass("install.resources", Category::Install, "Resources", "ok", 1),
            CheckResult::issue(
                "network.mixed_port",
                Category::Network,
                "Mixed port",
                Status::Fail,
                "secret-path-should-not-enter-summary C:\\Users\\Alice",
                "mixed_port_in_use",
                2,
            ),
        ];
        let report = DoctorReport::from_checks(checks, false, 3, Language::English);
        let summary = report.diagnose_summary();
        let text = serde_json::to_string(&summary).unwrap();
        assert_eq!(summary.overall, Status::Fail);
        assert_eq!(summary.issues.len(), 1);
        assert_eq!(summary.issues[0].code.as_deref(), Some("mixed_port_in_use"));
        assert!(!text.contains("Alice"));
    }

    #[test]
    fn measurements_distinguish_controller_failure_from_node_outage() {
        let diag: MeasurementDiagnostic = serde_json::from_value(json!({
            "schema": 1,
            "scope": "all",
            "started_at": "2026-12-10T00:00:00Z",
            "duration_ms": 100,
            "phase": "measure",
            "completed": false,
            "probe_timeout_ms": 5000,
            "concurrency": 6,
            "attempted": 0,
            "succeeded": 0,
            "node_failures": 0,
            "request_failures": 1,
            "targets": [],
            "codes": {"controller_timeout": 1},
            "http_statuses": {},
            "failure": {"code": "controller_timeout", "http_status": null}
        }))
        .unwrap();
        let controller = rules::check_measurements(&[diag], Language::English);
        assert_eq!(controller.status, Status::Fail);
        assert_eq!(
            controller.code.as_deref(),
            Some("measurement_controller_error")
        );
    }
}
