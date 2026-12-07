use super::*;
use crate::messages;
use clash_client_core::config::rule_sets::{
    Behavior, Binding, Catalog, Format, RuleSetId, RuleSetImport, RuleSetSource,
};
use clash_client_runtime::{
    control::RuleChange,
    rule_manager::{Document, ProfileRules, ShortcutStatus, warning_in},
};
const SHORTCUTS: [&str; 5] = ["ads", "private-domain", "private-ip", "cn-domain", "cn-ip"];

pub(super) async fn execute(args: &Args) -> Result<()> {
    let meta = backend::meta(args).await?;
    let p = super::profile(&meta, args.get("profile"), args.language())?;
    let id = p.id.clone();
    if args.path == "rule list" || (args.path == "rule shortcut" && args.positional.len() < 2) {
        let summary_only = args.path == "rule shortcut";
        let command = Command::RuleDocument {
            id: id.clone(),
            summary_only,
        };
        if args.path == "rule shortcut" {
            let status: ShortcutStatus = backend::request(args, command).await?;
            let draft = ProfileRules::for_profile(&meta.settings, &id, status.builtin);
            let selected = args.positional.first();
            if let Some(name) = selected {
                ensure!(
                    SHORTCUTS.contains(&name.as_str()),
                    "{}",
                    args.language()
                        .text("未知快捷规则", "Unknown rule shortcut")
                );
            }
            return output::emit(args,json!(SHORTCUTS.iter().enumerate().filter(|(_,name)|selected.is_none_or(|v|v==*name))
                .map(|(i,name)|json!({"name":name,"enabled":draft.enabled[i],"already_in_subscription":status.included[i],"rule":clash_client_core::config::SUBSCRIPTION_RULES[i]})).collect::<Vec<_>>()));
        }
        let doc: Document = backend::request(args, command).await?;
        let draft = ProfileRules::for_profile(&meta.settings, &id, doc.builtin);
        let (rows, warnings) = doc.rows(&draft);
        let has_warnings = !warnings.is_empty();
        for warning in warnings {
            if !args.flag("quiet") {
                eprintln!("{}", warning_in(&warning, args.language()));
            }
        }
        if has_warnings {
            crate::diagnostics::failure_hint(Some(args));
        }
        let filter = args.get("filter").unwrap_or("").to_lowercase();
        let rows=rows.iter().enumerate().filter(|(_,r)|r.raw.to_lowercase().contains(&filter)||r.id.contains(&filter))
            .map(|(i,r)|json!({"position":i+1,"id":r.id,"rule":r.raw,"source":r.source,"enabled":r.enabled,"duplicate":r.duplicate})).collect();
        return output::emit(args, output::page(args, rows)?);
    }
    let first = &args.positional[0];
    let change = match args.path.as_str() {
        "rule add" => RuleChange::Add {
            raw: first.clone(),
            position: args.number("position", 1, usize::MAX)?,
            enabled: !args.flag("disabled"),
        },
        "rule edit" => RuleChange::Edit {
            rule: first.clone(),
            raw: args.positional[1].clone(),
        },
        "rule remove" => {
            output::confirm(
                args,
                args.language()
                    .text("删除这条自定义规则？", "Delete this custom rule?"),
            )
            .await?;
            RuleChange::Remove {
                rule: first.clone(),
            }
        }
        "rule move" => RuleChange::Move {
            rule: first.clone(),
            position: args.positional[1].parse()?,
        },
        "rule enable" => RuleChange::Enable {
            rule: first.clone(),
            enabled: output::on_off(&args.positional[1], args.language())?,
        },
        "rule shortcut" => RuleChange::Shortcut {
            index: SHORTCUTS.iter().position(|s| s == first).ok_or_else(|| {
                anyhow::anyhow!(
                    "{}",
                    args.language()
                        .text("未知快捷规则", "Unknown rule shortcut")
                )
            })?,
            enabled: output::on_off(&args.positional[1], args.language())?,
        },
        _ => unreachable!(),
    };
    let _: Value = backend::request(
        args,
        Command::RuleChange {
            id: id.clone(),
            change,
        },
    )
    .await?;
    output::emit(args, json!({"saved":true,"profile":id}))
}

fn rule_set_draft(args: &Args) -> Result<RuleSetImport> {
    let language = args.language();
    let label = args.get("name").unwrap_or_default().trim();
    ensure!(
        !label.is_empty(),
        "{}",
        language.text("请输入规则集名称", "Enter a rule set name")
    );
    let input = &args.positional[0];
    let source = if input.contains("://") {
        let invalid = || {
            anyhow::anyhow!(
                "{}",
                language.text(
                    "规则集来源必须是有效的 HTTPS 地址或本地文件",
                    "Use a valid HTTPS URL or local file for the rule set source"
                )
            )
        };
        let source = RuleSetSource::Https(input.parse().map_err(|_| invalid())?);
        if let RuleSetSource::Https(url) = &source {
            ensure!(url.scheme() == "https" && url.has_host(), invalid());
        }
        source
    } else {
        RuleSetSource::LocalSnapshot
    };
    let format = match args.get("format") {
        Some("yaml") => Format::Yaml,
        Some("text") => Format::Text,
        Some("mrs") => Format::Mrs,
        _ => anyhow::bail!(
            "{}",
            messages::argument_choices(language, "yaml / text / mrs", "rule-set import")
        ),
    };
    let behavior = match args.get("behavior") {
        Some("domain") => Behavior::Domain,
        Some("ipcidr") => Behavior::IpCidr,
        Some("classical") => Behavior::Classical,
        _ => anyhow::bail!(
            "{}",
            messages::argument_choices(language, "domain / ipcidr / classical", "rule-set import")
        ),
    };
    ensure!(
        (format, behavior) != (Format::Mrs, Behavior::Classical),
        "{}",
        language.text(
            "MRS 格式仅支持 domain 和 ipcidr",
            "MRS supports domain and ipcidr only"
        )
    );
    Ok(RuleSetImport {
        id: None,
        label: label.into(),
        source,
        format,
        behavior,
    })
}

fn rule_set_id(args: &Args) -> Result<RuleSetId> {
    Ok(RuleSetId(args.positional[0].parse().map_err(|_| {
        anyhow::anyhow!(
            "{}",
            args.language()
                .text("规则集 ID 必须是 UUID", "The rule set ID must be a UUID")
        )
    })?))
}

fn rule_set_target(args: &Args) -> Result<Option<&str>> {
    let target = args.get("target");
    let language = args.language();
    ensure!(
        target.is_some() != args.flag("unbind"),
        "{}",
        language.text(
            "请选择 --target 或 --unbind",
            "Specify either --target or --unbind"
        )
    );
    if let Some(target) = target {
        ensure!(
            !target.is_empty()
                && target == target.trim()
                && !target.contains([',', '\r', '\n', '\0']),
            "{}",
            language.text("规则集的目标策略无效", "Invalid rule set target policy")
        );
    }
    Ok(target)
}

pub(crate) fn validate_rule_set(args: &Args) -> Result<()> {
    match args.path.as_str() {
        "rule-set list" => {}
        "rule-set import" => {
            rule_set_draft(args)?;
        }
        "rule-set bind" => {
            rule_set_id(args)?;
            rule_set_target(args)?;
        }
        _ => {
            rule_set_id(args)?;
        }
    }
    Ok(())
}

pub(super) async fn execute_rule_set(args: &Args) -> Result<()> {
    if args.path == "rule-set preview" {
        let preview: Value = backend::request(
            args,
            Command::RuleSetPreview {
                id: rule_set_id(args)?,
                include_revision: false,
            },
        )
        .await?;
        return output::emit(args, preview);
    }
    if args.path == "rule-set refresh" && args.positional.len() == 1 {
        let status: Value = backend::request(
            args,
            Command::RuleSetRefresh {
                id: rule_set_id(args)?,
            },
        )
        .await?;
        return output::emit(args, status);
    }
    let catalog: Catalog = backend::request(args, Command::RuleSetList).await?;
    let expected = catalog.generation;
    let command = match args.path.as_str() {
        "rule-set list" => {
            let sets: Vec<_> = catalog.sets.iter().map(|set| {
                let status = catalog.status.get(&set.id);
                json!({
                    "id": set.id, "name": set.label, "format": set.format.as_str(),
                    "behavior": set.behavior.as_str(),
                    "source": match &set.source { RuleSetSource::Https(_) => "https", RuleSetSource::LocalSnapshot => "local" },
                    "references": catalog.references(set.id),
                    "last_success_unix": status.and_then(|s| s.last_success_unix),
                    "last_error": status.and_then(|s| s.last_error.as_deref()),
                    "pending_activation": status.is_some_and(|s| s.pending_activation),
                })
            }).collect();
            return output::emit(args, json!(sets));
        }
        "rule-set import" => {
            let draft = rule_set_draft(args)?;
            let file = matches!(draft.source, RuleSetSource::LocalSnapshot)
                .then(|| backend::absolute(&args.positional[0]))
                .transpose()?;
            Command::RuleSetImport {
                draft,
                file,
                expected,
            }
        }
        "rule-set refresh" => {
            let id = rule_set_id(args)?;
            let set = catalog.find(id)?;
            ensure!(
                matches!(set.source, RuleSetSource::LocalSnapshot),
                "{}",
                args.language().text(
                    "只有本地规则集可以从文件替换快照",
                    "Only a local rule set can be replaced from a file"
                )
            );
            Command::RuleSetImport {
                draft: RuleSetImport {
                    id: Some(id),
                    label: set.label.clone(),
                    source: set.source.clone(),
                    format: set.format,
                    behavior: set.behavior,
                },
                file: Some(backend::absolute(&args.positional[1])?),
                expected,
            }
        }
        "rule-set bind" => {
            let id = rule_set_id(args)?;
            catalog.find(id)?;
            let target = rule_set_target(args)?;
            let meta = backend::meta(args).await?;
            let selected = super::profile(&meta, args.get("profile"), args.language())?;
            let mut bindings = catalog.view(&selected.id).bindings.to_vec();
            if let Some(target) = target {
                if let Some(existing) = bindings.iter_mut().find(|binding| binding.set_id == id) {
                    existing.target = target.into();
                } else {
                    bindings.push(Binding {
                        set_id: id,
                        target: target.into(),
                    });
                }
            } else {
                bindings.retain(|binding| binding.set_id != id);
            }
            Command::RuleSetBindings {
                profile_id: selected.id.clone(),
                bindings,
                expected,
            }
        }
        "rule-set remove" => {
            let id = rule_set_id(args)?;
            catalog.find(id)?;
            output::confirm(
                args,
                args.language()
                    .text("移除此规则集？", "Remove this rule set?"),
            )
            .await?;
            Command::RuleSetRemove { id, expected }
        }
        _ => unreachable!(),
    };
    let result: Value = backend::request(args, command).await?;
    output::emit(args, result)
}
