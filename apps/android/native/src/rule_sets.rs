use super::*;
use config::rule_sets::{
    Behavior, Binding, Catalog, Format, RuleSet, RuleSetId, RuleSetImport, RuleSetSource,
    SNAPSHOT_LIMIT, refresh_error_in,
};

pub(super) fn validate_snapshot(set: &RuleSet, bytes: &[u8]) -> Result<()> {
    let definition = meow_config::raw::RawRuleProvider {
        provider_type: "file".into(),
        behavior: set.behavior.as_str().into(),
        format: Some(set.format.as_str().into()),
        path: Some(set.snapshot_path()),
        url: None,
        interval: None,
        proxy: None,
        header: None,
        payload: None,
        extra: Default::default(),
    };
    meow_config::validate_candidate_rule_provider(
        &definition,
        bytes,
        &meow_rules::ParserContext::empty(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_provider_validation_uses_the_declared_file_format() {
        let mut set = Catalog::default()
            .candidate(
                &RuleSetImport {
                    id: None,
                    label: "IP routes".into(),
                    source: RuleSetSource::LocalSnapshot,
                    format: Format::Yaml,
                    behavior: Behavior::IpCidr,
                },
                b"payload: ['192.0.2.0/24']\n",
                0,
            )
            .unwrap();
        assert!(validate_snapshot(&set, b"payload: ['192.0.2.0/24']\n").is_ok());
        assert!(validate_snapshot(&set, b"payload: []\nrules: ['ignored.invalid']\n").is_ok());
        assert!(validate_snapshot(&set, b"rules: ['192.0.2.0/24']\n").is_err());
        assert!(
            validate_snapshot(&set, b"payload: ['invalid']\nrules: ['192.0.2.0/24']\n").is_err()
        );
        assert!(validate_snapshot(&set, b"192.0.2.0/24\n").is_err());

        set.format = Format::Text;
        assert!(validate_snapshot(&set, b"# comment\n192.0.2.0/24\n").is_ok());
        assert!(validate_snapshot(&set, b"rules: ['192.0.2.0/24']\n").is_err());
    }
}

pub(super) struct Input {
    generation: u64,
    profile: String,
    draft: RuleSetImport,
}

pub(super) struct Pick {
    pub request: i32,
    input: Option<Input>,
}

impl Pick {
    pub fn cancel(&mut self) {
        self.input = None;
    }
}

pub(super) struct ReadResult {
    pub generation: u64,
    pub id: RuleSetId,
    pub text: String,
}

pub(super) fn options(
    catalog: &Catalog,
    profile: &str,
    language: config::Language,
) -> Vec<(String, String, String)> {
    catalog
        .sets
        .iter()
        .map(|set| {
            let source = match set.source {
                RuleSetSource::LocalSnapshot => language.text("本地文档", "Local document"),
                RuleSetSource::Https(_) => "HTTPS",
            };
            let mut details = vec![format!(
                "{} · {} · {source}",
                set.format.as_str(),
                set.behavior.as_str()
            )];
            if let Some(binding) = catalog
                .view(profile)
                .bindings
                .iter()
                .find(|binding| binding.set_id == set.id)
            {
                details.push(format!(
                    "{} · {}",
                    language.text("已绑定", "Bound"),
                    binding.target
                ));
            }
            if let Some(status) = catalog.status.get(&set.id) {
                if let Some(success) = status.last_success_unix {
                    let summary = core::subscription::summary(None, success, language);
                    if !summary.is_empty() {
                        details.push(summary);
                    }
                }
                if let Some(error) = &status.last_error {
                    details.push(refresh_error_in(error, language).into());
                }
            }
            (set.id.0.to_string(), set.label.clone(), details.join("\n"))
        })
        .collect()
}

pub(super) fn picked(state: &mut State, value: &Value, kind: &str) -> Result<()> {
    let pick = state
        .rule_set_picker
        .take()
        .context("Missing document request")?;
    EVENTS.finish_file(pick.request);
    let Some(input) = pick.input else {
        return Ok(());
    };
    if kind == "file-cancelled" {
        return Ok(());
    }
    let bytes = (|| {
        ensure!(
            kind == "file",
            "{}",
            value["message"]
                .as_str()
                .unwrap_or("Document import failed")
        );
        let content = value["content"]
            .as_str()
            .context("Missing document bytes")?;
        ensure!(
            content.len() <= SNAPSHOT_LIMIT.div_ceil(3) * 4,
            "Rule sets are limited to 8 MiB"
        );
        Ok(BASE64.decode(content)?)
    })();
    complete(state, input, bytes)
}

pub(super) fn complete(state: &mut State, input: Input, bytes: Result<Vec<u8>>) -> Result<()> {
    crate::protection_intent::check(
        MobileIntent::RuleSet,
        "refresh",
        state.session.settings.claude_protection.is_some(),
        state.protection_change.is_some() || state.saved_protection_recovery.is_active(),
        state.presentation_language,
    )?;
    ensure!(
        input.profile == state.session.rule_profile,
        "Profile changed"
    );
    state
        .session
        .rule_set_catalog()?
        .check_generation(input.generation)?;
    match bytes {
        Ok(bytes) => {
            state
                .session
                .import_rule_set(input.generation, &input.draft, &bytes)?;
        }
        Err(error) => {
            if let Some(id) = input.draft.id
                && let Err(status_error) =
                    state
                        .session
                        .record_rule_set_failure(input.generation, id, &error)
            {
                return Err(error.context(format!(
                    "Could not save rule set refresh status: {status_error:#}"
                )));
            }
            return Err(error);
        }
    }
    Ok(())
}

pub(super) fn action(
    state: &mut State,
    action: &str,
    input: &str,
    updates: &mpsc::Sender<Update>,
) -> Result<()> {
    ensure!(input.len() <= 16 * 1024, "Invalid rule set form");
    let fields: Vec<_> = input.split('\n').collect();
    let [revision, profile, id, label, format, behavior, url, target] = fields.as_slice() else {
        anyhow::bail!("Invalid rule set form");
    };
    let generation: u64 = revision.parse()?;
    let catalog = state.session.rule_set_catalog()?;
    catalog.check_generation(generation)?;
    ensure!(*profile == state.session.rule_profile, "Profile changed");
    let selected = || -> Result<RuleSetId> { Ok(RuleSetId(id.parse()?)) };
    if matches!(action, "preview" | "references") {
        let set = catalog.find(selected()?)?;
        let text = if action == "preview" {
            let bytes = state.session.preview_rule_set(generation, set.id)?;
            let preview = match set.format {
                Format::Mrs => format!("MRS · {} B", bytes.len()),
                _ => String::from_utf8(bytes)?.chars().take(2048).collect(),
            };
            format!("{}\n{preview}", set.label)
        } else {
            let refs = catalog.references(set.id);
            let names: Vec<_> = state
                .session
                .profiles
                .iter()
                .filter(|p| refs.contains(&p.id.as_str()))
                .map(|p| p.display_name(state.presentation_language))
                .collect();
            if names.is_empty() {
                state
                    .presentation_language
                    .text("无引用", "No references")
                    .into()
            } else {
                names.join("\n")
            }
        };
        state.rule_set_result = Some(ReadResult {
            generation,
            id: set.id,
            text,
        });
        return Ok(());
    }
    ensure!(
        state.rule_set_download.is_none() && state.rule_set_picker.is_none(),
        "Rule set import is in progress"
    );
    state.session.settings.require_mutable()?;
    match action {
        "remove" => return state.session.remove_rule_set(generation, selected()?),
        "bind" | "unbind" => {
            let id = selected()?;
            catalog.find(id)?;
            let mut bindings = catalog.view(profile).bindings.to_vec();
            if action == "unbind" {
                bindings.retain(|b| b.set_id != id);
            } else if let Some(binding) = bindings.iter_mut().find(|b| b.set_id == id) {
                binding.target = target.to_string();
            } else {
                bindings.push(Binding {
                    set_id: id,
                    target: target.to_string(),
                });
            }
            return state.session.bind_rule_sets(generation, profile, bindings);
        }
        _ => {}
    }
    let draft = match action {
        "refresh" => {
            let set = catalog.find(selected()?)?;
            RuleSetImport {
                id: Some(set.id),
                label: set.label.clone(),
                source: set.source.clone(),
                format: set.format,
                behavior: set.behavior,
            }
        }
        "document" | "https" => RuleSetImport {
            id: None,
            label: label.to_string(),
            source: if action == "document" {
                RuleSetSource::LocalSnapshot
            } else {
                RuleSetSource::Https(url.parse()?)
            },
            format: match *format {
                "yaml" => Format::Yaml,
                "text" => Format::Text,
                "mrs" => Format::Mrs,
                _ => anyhow::bail!("Invalid rule set format"),
            },
            behavior: match *behavior {
                "domain" => Behavior::Domain,
                "ipcidr" => Behavior::IpCidr,
                "classical" => Behavior::Classical,
                _ => anyhow::bail!("Invalid rule set behavior"),
            },
        },
        _ => anyhow::bail!("Unknown rule set operation"),
    };
    ensure!(
        !draft.label.trim().is_empty() && !draft.label.chars().any(char::is_control),
        "Invalid rule set name"
    );
    ensure!(
        (draft.format, draft.behavior) != (Format::Mrs, Behavior::Classical),
        "MRS supports domain and ipcidr"
    );
    let input = Input {
        generation,
        profile: profile.to_string(),
        draft,
    };
    if let RuleSetSource::Https(url) = &input.draft.source {
        ensure!(
            url.scheme() == "https" && url.has_host(),
            "HTTPS URL required"
        );
        let ports = state
            .session
            .running
            .then_some(state.session.settings.download_ports());
        let url = url.clone();
        let updates = updates.clone();
        let request = profile_picker::next_id().context("Rule set download unavailable")?;
        state.rule_set_download = Some((
            request,
            tokio::spawn(async move {
                let routes = core::network::download_routes(ports, None);
                let mut result = Err(anyhow::anyhow!("No download route"));
                for route in &routes {
                    result = config::rule_sets::download_snapshot_route(&url, route, false).await;
                    if result.is_ok() {
                        break;
                    }
                }
                let _ = updates
                    .send(Update::RuleSetDownload(request, input, result))
                    .await;
            }),
        ));
    } else {
        ensure!(
            state.theme_picker.is_none()
                && state.profile_picker.pending().is_none()
                && !state.backup.busy(),
            "Document picker is already open"
        );
        let request = profile_picker::next_id().context("Document picker unavailable")?;
        EVENTS.expect_file(request);
        if let Err(error) = state
            .session
            .native
            .request(json!({"op":"pick-file","request":request,"ruleSet":true}))
        {
            EVENTS.finish_file(request);
            return Err(error);
        }
        state.rule_set_picker = Some(Pick {
            request,
            input: Some(input),
        });
    }
    Ok(())
}
