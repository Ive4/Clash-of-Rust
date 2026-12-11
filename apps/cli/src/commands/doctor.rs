use crate::{args::Args, backend, diagnostics, output};
use anyhow::Result;
use clash_client_core::doctor::{Category, DoctorOptions, DoctorReport, SCHEMA};
use clash_client_runtime::doctor::{DoctorContext, run, run_with_callback};
use serde_json::{Value, json};
use std::io::Write;

fn parse_categories(args: &Args) -> Option<Vec<Category>> {
    args.get("category").map(|raw| {
        let mut selected = Vec::new();
        for token in raw.split(',') {
            if let Some(category) = Category::parse(token)
                && !selected.contains(&category)
            {
                selected.push(category);
            }
        }
        selected
    })
}

pub(crate) fn context_from_args(args: &Args, force_local_only: bool) -> Result<DoctorContext> {
    Ok(DoctorContext {
        data_root: backend::data_root(args)?,
        explicit_resources: args.get("resources").map(backend::absolute).transpose()?,
        options: DoctorOptions {
            online: !force_local_only && args.flag("online"),
            categories: if force_local_only {
                None
            } else {
                parse_categories(args)
            },
            language: args.language(),
            all_users: args.flag("all-users"),
        },
    })
}

fn sanitize(value: Value, show_secrets: bool) -> Value {
    if show_secrets {
        value
    } else {
        output::redact(value)
    }
}

async fn run_jsonl_to(
    ctx: DoctorContext,
    show_secrets: bool,
    out: &mut dyn Write,
) -> Result<DoctorReport> {
    let mut write_error: Option<std::io::Error> = None;
    let report = run_with_callback(ctx, |check| {
        if write_error.is_some() {
            return;
        }
        if let Ok(check_value) = serde_json::to_value(check) {
            let record = json!({
                "schema": SCHEMA,
                "command": "doctor",
                "data": {
                    "event": "check",
                    "check": sanitize(check_value, show_secrets),
                }
            });
            if let Err(error) = writeln!(out, "{record}") {
                write_error = Some(error);
            }
        }
    })
    .await;

    if let Some(error) = write_error {
        return Err(error.into());
    }

    let summary_record = json!({
        "schema": SCHEMA,
        "command": "doctor",
        "data": {
            "event": "summary",
            "report": sanitize(serde_json::to_value(&report)?, show_secrets),
        }
    });
    writeln!(out, "{summary_record}")?;
    Ok(report)
}

pub(super) async fn execute(args: &Args) -> Result<()> {
    diagnostics::validate_output(args)?;
    let ctx = context_from_args(args, false)?;
    let report = if args.flag("jsonl") && args.get("output").is_none() {
        let mut stdout = std::io::stdout().lock();
        let report = run_jsonl_to(ctx, args.flag("show-secrets"), &mut stdout).await?;
        drop(stdout);
        if report.counts.fail > 0 {
            diagnostics::failure_hint(Some(args));
        }
        report
    } else {
        let report = run(ctx).await;
        output::emit(args, serde_json::to_value(&report)?)?;
        report
    };

    if report.counts.fail > 0
        || (args.flag("strict") && (report.counts.warn + report.counts.unknown) > 0)
    {
        return Err(crate::commands::DoctorFailed.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::parse;

    #[tokio::test]
    async fn doctor_rejects_output_inside_data_directory_before_writing() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let inside_output = root.join("doctor.json");
        let parsed = parse([
            "doctor".to_owned(),
            "--data-dir".to_owned(),
            root.to_string_lossy().into_owned(),
            "--output".to_owned(),
            inside_output.to_string_lossy().into_owned(),
        ])
        .unwrap();
        let error = execute(&parsed).await.unwrap_err();
        assert!(!inside_output.exists());
        assert!(
            format!("{error:#}").contains("数据目录之外")
                || format!("{error:#}").contains("outside")
        );
    }

    #[tokio::test]
    async fn doctor_keeps_nonexistent_data_dir_absent_and_emits_schema_one_report() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("absent-cli-doctor-root");
        let output_dir = tempfile::tempdir().unwrap();
        let out_file = output_dir.path().join("doctor-report.json");
        let parsed = parse([
            "doctor".to_owned(),
            "--data-dir".to_owned(),
            missing.to_string_lossy().into_owned(),
            "--category".to_owned(),
            "storage".to_owned(),
            "--output".to_owned(),
            out_file.to_string_lossy().into_owned(),
            "--lang".to_owned(),
            "en".to_owned(),
            "--quiet".to_owned(),
        ])
        .unwrap();
        execute(&parsed).await.unwrap();
        assert!(!missing.exists());
        let saved: Value = serde_json::from_slice(&std::fs::read(&out_file).unwrap()).unwrap();
        assert_eq!(saved["schema"], 1);
        assert_eq!(saved["command"], "doctor");
        assert_eq!(saved["data"]["schema"], 1);
        assert!(
            saved["data"]["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["id"] == "storage.data_dir")
        );
    }

    #[tokio::test]
    async fn doctor_jsonl_streams_check_events_then_summary() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("absent-jsonl-doctor-root");
        let parsed = parse([
            "doctor".to_owned(),
            "--data-dir".to_owned(),
            missing.to_string_lossy().into_owned(),
            "--category".to_owned(),
            "storage".to_owned(),
            "--jsonl".to_owned(),
            "--lang".to_owned(),
            "en".to_owned(),
        ])
        .unwrap();
        let ctx = context_from_args(&parsed, false).unwrap();
        let mut buffer = Vec::new();
        let report = run_jsonl_to(ctx, false, &mut buffer).await.unwrap();
        assert!(!missing.exists());

        let text = String::from_utf8(buffer).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect();
        assert!(lines.len() >= 2);
        for check_line in &lines[..lines.len() - 1] {
            assert_eq!(check_line["schema"], 1);
            assert_eq!(check_line["command"], "doctor");
            assert_eq!(check_line["data"]["event"], "check");
            assert!(check_line["data"]["check"]["id"].is_string());
        }
        let summary_line = lines.last().unwrap();
        assert_eq!(summary_line["schema"], 1);
        assert_eq!(summary_line["command"], "doctor");
        assert_eq!(summary_line["data"]["event"], "summary");
        assert_eq!(
            summary_line["data"]["report"]["checks"]
                .as_array()
                .unwrap()
                .len(),
            report.checks.len()
        );
    }
}
