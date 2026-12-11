use crate::config::rule_sets::parse_managed_yaml;
use anyhow::{Context, Result, anyhow, ensure};
use serde::Serialize;

#[derive(Debug, Default, Serialize)]
pub(super) struct DomainRules {
    exact: Vec<String>,
    suffixes: Vec<String>,
}

impl DomainRules {
    pub(super) fn recognizes(text: &str) -> bool {
        text.lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.starts_with('#') && *line != "---")
            .is_some_and(|line| line.starts_with("payload:"))
    }

    pub(super) fn parse(text: &str) -> Result<Self> {
        let invalid = || anyhow!("PAC domain YAML needs a non-empty string payload list");
        let value = parse_managed_yaml(text).map_err(|_| invalid())?;
        let payload = value
            .as_mapping()
            .filter(|map| map.len() == 1)
            .and_then(|_| value.get("payload"))
            .and_then(|payload| payload.as_sequence())
            .filter(|payload| !payload.is_empty())
            .ok_or_else(invalid)?;
        let mut rules = Self::default();
        for (index, entry) in payload.iter().enumerate() {
            let raw = entry.as_str().with_context(invalid)?;
            let raw = raw.trim();
            let raw = raw.strip_suffix('.').unwrap_or(raw);
            let (domain, group) = match raw.strip_prefix("+.") {
                Some(suffix) => (suffix, &mut rules.suffixes),
                None => (raw, &mut rules.exact),
            };
            ensure!(
                valid_domain(domain),
                "Unsupported PAC domain rule in payload item {}",
                index + 1,
            );
            group.push(domain.to_ascii_lowercase());
        }
        for group in [&mut rules.exact, &mut rules.suffixes] {
            group.sort_unstable();
            group.dedup();
        }
        Ok(rules)
    }

    pub(super) fn len(&self) -> usize {
        self.exact.len() + self.suffixes.len()
    }

    pub(super) fn matches(&self, host: &str) -> bool {
        let contains = |entries: &[String], name| {
            entries
                .binary_search_by(|entry| entry.as_str().cmp(name))
                .is_ok()
        };
        contains(&self.exact, host)
            || std::iter::successors(Some(host), |name| {
                name.split_once('.').map(|(_, tail)| tail)
            })
            .any(|suffix| contains(&self.suffixes, suffix))
    }
}

fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        })
}
