use super::fields::clean;
use anyhow::Result;
use clash_client_core::config::Language;
use clash_client_core::doctor::{CategorySummary, DoctorReport, Status};
use serde_json::Value;
use std::io::Write;

fn write_category_header(
    out: &mut dyn Write,
    summary: &CategorySummary,
    language: Language,
) -> Result<()> {
    let mut parts = Vec::new();
    for (count, zh, en) in [
        (summary.pass, "通过", "pass"),
        (summary.warn, "警告", "warn"),
        (summary.fail, "失败", "fail"),
        (summary.unknown, "未知", "unknown"),
        (summary.skipped, "跳过", "skipped"),
    ] {
        if count > 0 {
            parts.push(match language {
                Language::SimplifiedChinese => format!("{count} {zh}"),
                _ => format!("{count} {en}"),
            });
        }
    }
    writeln!(
        out,
        "[{} ({})] {}",
        clean(&summary.title),
        summary.category.id(),
        parts.join(" · ")
    )?;
    Ok(())
}

pub(super) fn write(out: &mut dyn Write, value: &Value, language: Language) -> Result<()> {
    let report: DoctorReport = serde_json::from_value(value.clone())?;
    let mode = if report.online {
        language.text("本地 + 在线回环", "Local + online loopback")
    } else {
        language.text(
            "仅本地检测（传入 --online 可附加外网回环检查）",
            "Local checks only (pass --online for loopback probes)",
        )
    };
    writeln!(
        out,
        "{}  [{}] {}  ·  {}  ·  {} ms",
        language.text("环境体检", "Environment Doctor"),
        report.overall.tag(),
        report.overall.label(language),
        mode,
        report.elapsed_ms,
    )?;

    for category in &report.categories {
        let checks: Vec<_> = report
            .checks
            .iter()
            .filter(|check| check.category == category.category)
            .collect();
        if checks.is_empty() {
            continue;
        }
        writeln!(out)?;
        write_category_header(out, category, language)?;
        for check in checks {
            if matches!(check.status, Status::Pass | Status::Skipped) {
                writeln!(
                    out,
                    "  [{}] {} — {}",
                    check.status.tag(),
                    clean(&check.title),
                    clean(&check.summary),
                )?;
                continue;
            }
            writeln!(
                out,
                "  [{}] {} ({})",
                check.status.tag(),
                clean(&check.title),
                clean(&check.id),
            )?;
            writeln!(out, "    {}", clean(&check.summary))?;
            if !check.evidence.is_empty() {
                let evidence = check
                    .evidence
                    .iter()
                    .map(|entry| format!("{}={}", clean(&entry.label), clean(&entry.value)))
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(
                    out,
                    "    {}{}",
                    language.text("证据：", "Evidence: "),
                    evidence,
                )?;
            }
            if let Some(remediation) = &check.remediation {
                writeln!(
                    out,
                    "    {}{}",
                    language.text("建议修复：", "Suggested fix: "),
                    clean(&remediation.summary),
                )?;
                for (index, step) in remediation.steps.iter().enumerate() {
                    writeln!(out, "      {}. {}", index + 1, clean(step))?;
                }
                if let Some(command) = &remediation.command {
                    writeln!(
                        out,
                        "    {}{}",
                        language.text("命令：", "Command: "),
                        clean(command),
                    )?;
                }
                if let Some(blocked) = &remediation.blocked_reason {
                    writeln!(
                        out,
                        "    {}{}",
                        language.text("限制：", "Blocked: "),
                        clean(blocked),
                    )?;
                }
            }
        }
    }

    writeln!(out)?;
    writeln!(
        out,
        "{}",
        match language {
            Language::SimplifiedChinese => format!(
                "汇总：通过 {} · 警告 {} · 失败 {} · 未知 {} · 跳过 {}",
                report.counts.pass,
                report.counts.warn,
                report.counts.fail,
                report.counts.unknown,
                report.counts.skipped,
            ),
            _ => format!(
                "Summary: Pass {} · Warn {} · Fail {} · Unknown {} · Skipped {}",
                report.counts.pass,
                report.counts.warn,
                report.counts.fail,
                report.counts.unknown,
                report.counts.skipped,
            ),
        }
    )?;
    if !report.online {
        writeln!(
            out,
            "{}",
            language.text(
                "提示：运行 cor doctor --online 可附加本地代理外网闭环与 DNS 对照检查。",
                "Tip: run cor doctor --online to include proxy loopback and DNS comparison probes.",
            )
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clash_client_core::doctor::{
        ActionKind, Category, CheckResult, EvidenceEntry, FixTier, Remediation,
    };

    fn sample_report(language: Language) -> DoctorReport {
        let pass = CheckResult::pass(
            "storage.data_dir",
            Category::Storage,
            language.text("数据目录", "Data directory"),
            language.text("目录可读可写。", "Directory is readable and writable."),
            2,
        );
        let issue = CheckResult::issue(
            "network.mixed_port",
            Category::Network,
            language.text("混合端口", "Mixed port"),
            Status::Fail,
            language.text("端口已被占用。", "Port is already in use."),
            "mixed_port_in_use",
            4,
        )
        .with_evidence(vec![
            EvidenceEntry::new("mixed_port", "7890"),
            EvidenceEntry::new("suggested_port", "7891"),
        ])
        .with_remediation(Remediation {
            tier: FixTier::SafeAuto,
            fix_id: Some("network.switch_mixed_port".into()),
            action: ActionKind::Fix,
            action_target: Some("7891".into()),
            summary: language
                .text("切换到空闲端口 7891。", "Switch to free port 7891.")
                .to_owned(),
            steps: vec![
                language
                    .text(
                        "关闭冲突进程或更换端口",
                        "Stop conflicting app or switch port",
                    )
                    .to_owned(),
            ],
            command: Some("cor config set mixed_port 7891".into()),
            blocked_reason: Some(
                language
                    .text("Claude 保护启用中。", "Claude protection is active.")
                    .to_owned(),
            ),
        });
        DoctorReport::from_checks(vec![pass, issue], false, 6, language)
    }

    #[test]
    fn renders_doctor_report_cleanly_in_chinese_and_english() {
        for (language, expected_fragments) in [
            (
                Language::SimplifiedChinese,
                [
                    "环境体检",
                    "[FAIL] 异常",
                    "[OK] 数据目录",
                    "[FAIL] 混合端口 (network.mixed_port)",
                    "证据：mixed_port=7890, suggested_port=7891",
                    "建议修复：切换到空闲端口 7891。",
                    "命令：cor config set mixed_port 7891",
                    "限制：Claude 保护启用中。",
                    "汇总：通过 1 · 警告 0 · 失败 1",
                ],
            ),
            (
                Language::English,
                [
                    "Environment Doctor",
                    "[FAIL] Fail",
                    "[OK] Data directory",
                    "[FAIL] Mixed port (network.mixed_port)",
                    "Evidence: mixed_port=7890, suggested_port=7891",
                    "Suggested fix: Switch to free port 7891.",
                    "Command: cor config set mixed_port 7891",
                    "Blocked: Claude protection is active.",
                    "Summary: Pass 1 · Warn 0 · Fail 1",
                ],
            ),
        ] {
            let value = serde_json::to_value(sample_report(language)).unwrap();
            let mut buffer = Vec::new();
            write(&mut buffer, &value, language).unwrap();
            let rendered = String::from_utf8(buffer).unwrap();
            assert!(
                !rendered.contains('\x1b'),
                "unexpected ANSI escape: {rendered}"
            );
            for fragment in expected_fragments {
                assert!(
                    rendered.contains(fragment),
                    "missing `{fragment}` in:\n{rendered}"
                );
            }
        }
    }
}
