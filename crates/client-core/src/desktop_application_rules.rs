use crate::application_rules::{LIMIT, TargetKind, fingerprint, validate_target};
use crate::config::{Settings, parse_profile};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use yaml_serde::{Mapping, Value};

pub use crate::application_rules::Target;

const CONFIG_KEY: &str = "local-application-rules";

fn is_merge_key(key: &Value) -> bool {
    // yaml_serde represents implicit and !!merge keys as strings and retains
    // local tags. Meow treats a locally tagged !str << as a literal key.
    matches!(key, Value::String(name) if name == "<<")
}

pub(crate) fn strip_untrusted_table(config: &mut Mapping) -> bool {
    let len = config.len();
    config.retain(|key, _| key.as_str() != Some(CONFIG_KEY));
    let mut stripped = config.len() != len;
    // Meow expands root YAML merge keys. Sanitize each contributing mapping
    // without removing the idiom or changing any unrelated subscription value.
    for (key, merge) in config.iter_mut() {
        if !is_merge_key(key) {
            continue;
        }
        // The Value accessors see through YAML tags, as Meow does.
        if let Some(map) = merge.as_mapping_mut() {
            stripped |= strip_untrusted_table(map);
        } else if let Some(maps) = merge.as_sequence_mut() {
            for map in maps.iter_mut().filter_map(Value::as_mapping_mut) {
                stripped |= strip_untrusted_table(map);
            }
        }
    }
    stripped
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// Matches the exact canonical executable path.
    #[default]
    ExactPath,
    /// Matches any executable with the same file name inside `match_directory`,
    /// including nested version subdirectories (such as `app-1.2.3\codex.exe`).
    DirectoryImage,
    /// Matches any executable with the same file name across all paths.
    ProcessName,
}

impl MatchMode {
    pub const ALL: [Self; 3] = [Self::ExactPath, Self::DirectoryImage, Self::ProcessName];

    pub fn from_index(index: usize) -> Option<Self> {
        Self::ALL.get(index).copied()
    }

    pub const fn index(self) -> usize {
        match self {
            Self::ExactPath => 0,
            Self::DirectoryImage => 1,
            Self::ProcessName => 2,
        }
    }

    fn is_exact(&self) -> bool {
        *self == Self::ExactPath
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub image_path: String,
    #[serde(default, skip_serializing_if = "MatchMode::is_exact")]
    pub match_mode: MatchMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_directory: Option<String>,
    pub target: Target,
    #[serde(default = "reject_when_missing")]
    pub reject_missing: bool,
}

impl Rule {
    pub fn exact(image_path: impl Into<String>, target: Target, reject_missing: bool) -> Self {
        Self {
            image_path: image_path.into(),
            match_mode: MatchMode::ExactPath,
            match_directory: None,
            target,
            reject_missing,
        }
    }
}

fn reject_when_missing() -> bool {
    true
}

pub fn image_name(path: &str) -> &str {
    if path.starts_with('/') {
        path.rsplit('/').next().unwrap_or(path)
    } else {
        path.rsplit(['/', '\\']).next().unwrap_or(path)
    }
}

fn valid_image_name(name: &str) -> bool {
    !name.is_empty()
        && !name.chars().any(char::is_control)
        && !name.contains(['/', '\\'])
        && !matches!(name, "." | "..")
}

pub fn absolute_directory_path(path: &str) -> bool {
    if path.chars().any(char::is_control) || path.ends_with(['/', '\\']) {
        return false;
    }
    if let Some(unc) = path.strip_prefix(r"\\") {
        let mut parts = unc.split('\\');
        let (Some(server), Some(share)) = (parts.next(), parts.next()) else {
            return false;
        };
        if server.is_empty()
            || share.is_empty()
            || matches!(server, "." | "..")
            || matches!(share, "." | "..")
        {
            return false;
        }
        let mut has_dir = false;
        for segment in parts {
            if segment.is_empty() || matches!(segment, "." | "..") {
                return false;
            }
            has_dir = true;
        }
        return has_dir;
    }
    if let Some(rest) = path.strip_prefix('/') {
        return !rest.is_empty()
            && rest
                .split('/')
                .all(|segment| !segment.is_empty() && !matches!(segment, "." | ".."));
    }
    if matches!(path.as_bytes(), [drive, b':', b'\\' | b'/', rest @ ..]
        if drive.is_ascii_alphabetic() && !rest.is_empty())
    {
        return path[3..]
            .split(['\\', '/'])
            .all(|segment| !segment.is_empty() && !matches!(segment, "." | ".."));
    }
    false
}

pub fn parent_directory(path: &str) -> Option<String> {
    let parent = if path.starts_with('/') {
        path.trim_end_matches('/').rsplit_once('/')?.0
    } else {
        path.trim_end_matches(['\\', '/'])
            .rsplit_once(['\\', '/'])?
            .0
    };
    absolute_directory_path(parent).then(|| parent.to_owned())
}

fn is_windows_path(path: &str) -> bool {
    path.starts_with(r"\\")
        || matches!(path.as_bytes(), [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
}

fn normalized_windows_path(path: &str) -> String {
    path.replace('/', r"\").to_lowercase()
}

fn matcher_key(rule: &Rule) -> (MatchMode, String) {
    match rule.match_mode {
        MatchMode::ExactPath => (MatchMode::ExactPath, rule.image_path.clone()),
        MatchMode::DirectoryImage => {
            let dir = rule.match_directory.as_deref().unwrap_or_default();
            let name = image_name(&rule.image_path);
            let key = if is_windows_path(dir) {
                format!("{}\0{}", normalized_windows_path(dir), name.to_lowercase())
            } else {
                format!("{dir}\0{name}")
            };
            (MatchMode::DirectoryImage, key)
        }
        MatchMode::ProcessName => (
            MatchMode::ProcessName,
            image_name(&rule.image_path).to_lowercase(),
        ),
    }
}

pub fn validate(rules: &[Rule]) -> Result<()> {
    ensure!(rules.len() <= LIMIT, "应用规则最多 {LIMIT} 条");
    let mut paths = BTreeSet::new();
    let mut matchers = BTreeSet::new();
    for rule in rules {
        ensure!(
            !rule.image_path.chars().any(char::is_control),
            "应用路径包含无效字符"
        );
        match rule.match_mode {
            MatchMode::ExactPath => {
                ensure!(
                    absolute_image_path(&rule.image_path),
                    "应用映像必须使用完整路径"
                );
                ensure!(
                    rule.match_directory.is_none(),
                    "精确路径规则不能设置匹配目录"
                );
            }
            MatchMode::DirectoryImage => {
                ensure!(
                    (absolute_image_path(&rule.image_path) || valid_image_name(&rule.image_path))
                        && valid_image_name(image_name(&rule.image_path)),
                    "目录内同名规则必须指定有效的应用文件名"
                );
                let dir = rule
                    .match_directory
                    .as_deref()
                    .context("目录内同名规则必须指定匹配目录")?;
                ensure!(
                    absolute_directory_path(dir),
                    "匹配目录必须使用有效的完整目录路径"
                );
            }
            MatchMode::ProcessName => {
                ensure!(
                    (absolute_image_path(&rule.image_path) || valid_image_name(&rule.image_path))
                        && valid_image_name(image_name(&rule.image_path)),
                    "应用进程名无效"
                );
                ensure!(rule.match_directory.is_none(), "进程名规则不能设置匹配目录");
            }
        }
        ensure!(paths.insert(&rule.image_path), "同一应用只能有一条应用规则");
        ensure!(matchers.insert(matcher_key(rule)), "存在重复的应用匹配规则");
        validate_target(&rule.target)?;
        ensure!(
            rule.target.provider.is_empty(),
            "桌面应用规则只支持静态节点和已有策略组"
        );
        ensure!(
            rule.target.kind != TargetKind::Node || !rule.target.fingerprint.is_empty(),
            "请选择带有身份的静态节点"
        );
    }
    Ok(())
}

pub fn absolute_image_path(path: &str) -> bool {
    // Persist either platform's spelling without rewriting the path returned by the OS.
    if let Some(unc) = path.strip_prefix(r"\\") {
        let mut parts = unc.split('\\');
        return matches!(
            (parts.next(), parts.next(), parts.next_back()),
            (Some(server), Some(share), Some(image))
                if !server.is_empty() && !share.is_empty() && !image.is_empty()
        );
    }
    (path.starts_with('/') && !path.ends_with('/'))
        || matches!(path.as_bytes(), [drive, b':', b'\\' | b'/', rest @ ..]
            if drive.is_ascii_alphabetic() && !rest.is_empty() && !path.ends_with(['\\', '/']))
}

type Outbounds<'a> = BTreeMap<&'a str, Option<(TargetKind, &'a Value)>>;

fn effective_value<'a>(config: &'a Mapping, key: &str) -> Option<&'a Value> {
    let lookup = |name| {
        config
            .iter()
            .find_map(|(field, value)| (field.as_str() == Some(name)).then_some(value))
    };
    lookup(key).or_else(|| {
        let merge = config
            .iter()
            .find_map(|(field, value)| is_merge_key(field).then_some(value))?;
        if let Some(map) = merge.as_mapping() {
            effective_value(map, key)
        } else {
            merge
                .as_sequence()?
                .iter()
                .filter_map(Value::as_mapping)
                .find_map(|map| effective_value(map, key))
        }
    })
}

fn outbounds(config: &Mapping) -> Outbounds<'_> {
    let mut names = BTreeMap::new();
    for (key, kind) in [
        ("proxies", TargetKind::Node),
        ("proxy-groups", TargetKind::Group),
    ] {
        for outbound in effective_value(config, key)
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            if let Some(name) = outbound
                .as_mapping()
                .and_then(|values| effective_value(values, "name"))
                .and_then(Value::as_str)
            {
                names
                    .entry(name)
                    .and_modify(|entry| *entry = None)
                    .or_insert_with(|| Some((kind.clone(), outbound)));
            }
        }
    }
    names
}

fn selectable_name(name: &str) -> bool {
    // Meow retains these built-ins even when a subscription tries to shadow them.
    !name.trim().is_empty()
        && !matches!(
            name,
            "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS" | "PASS-RULE"
        )
}

/// The editor and runtime resolve names in the same subscription namespace.
pub fn targets(raw: &str) -> Result<Vec<Target>> {
    let config = parse_profile(raw)?;
    let mut choices: Vec<_> = [TargetKind::Follow, TargetKind::Direct, TargetKind::Reject]
        .into_iter()
        .map(|kind| Target {
            kind,
            ..Default::default()
        })
        .collect();
    for (name, entry) in outbounds(&config) {
        if let Some((kind, value)) = entry
            && selectable_name(name)
        {
            let fingerprint = if kind == TargetKind::Node {
                fingerprint(value)?
            } else {
                String::new()
            };
            let target = Target {
                kind,
                name: name.into(),
                fingerprint,
                ..Default::default()
            };
            if validate_target(&target).is_ok() {
                choices.push(target);
            }
        }
    }
    Ok(choices)
}

fn named_target_matches(
    target: &Target,
    source: &Outbounds<'_>,
    payload: &Outbounds<'_>,
    udp: bool,
) -> Result<bool> {
    let name = target.name.as_str();
    if !selectable_name(name) {
        return Ok(false);
    }
    let (Some(Some((source_kind, source))), Some(Some((payload_kind, payload)))) =
        (source.get(name), payload.get(name))
    else {
        return Ok(false);
    };
    if *source_kind != target.kind || *payload_kind != target.kind {
        return Ok(false);
    }
    if target.kind == TargetKind::Group {
        return Ok(true);
    }
    if fingerprint(source)? != target.fingerprint {
        return Ok(false);
    }
    if source == payload {
        return Ok(true);
    }
    // Base runtime configuration applies the client's UDP setting after loading
    // the subscription. Only that known transformation can change a bound leaf.
    let mut expected = (*source).clone();
    expected["udp"] = Value::from(udp);
    Ok(&expected == *payload)
}

/// Adds local application rules for a qualified TUN candidate.
pub fn runtime(
    source: &str,
    payload: &str,
    settings: &Settings,
    profile: &str,
    tun_available: bool,
) -> Result<String> {
    let ingress = if tun_available {
        Ingress::Tun
    } else {
        Ingress::Unavailable
    };
    runtime_for_ingress(source, payload, settings, profile, ingress)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Ingress {
    Unavailable,
    Tun,
    /// The owning native capture candidate has authorized its private Meow ingress.
    ManagedApplication,
}

/// Compile for the trusted ingress of the owning candidate.
pub fn runtime_for_ingress(
    source: &str,
    payload: &str,
    settings: &Settings,
    profile: &str,
    ingress: Ingress,
) -> Result<String> {
    let managed = payload.starts_with(crate::config::rule_sets::MANAGED_HEADER);
    let mut config = crate::config::parse_profile_yaml(payload, managed).context("运行配置无效")?;
    let stripped = strip_untrusted_table(&mut config);
    let emit = |config: &Mapping| -> Result<String> {
        if managed {
            crate::config::rule_sets::emit_managed_payload(config)
        } else {
            Ok(yaml_serde::to_string(config)?)
        }
    };
    let unchanged = |config: &Mapping| {
        if stripped {
            emit(config)
        } else {
            Ok(payload.to_owned())
        }
    };
    let kind = match ingress {
        Ingress::Unavailable => return unchanged(&config),
        Ingress::Tun => "TUN",
        Ingress::ManagedApplication => "MANAGED-APPLICATION",
    };
    let Some(rules) = settings
        .desktop_application_rules
        .get(profile)
        .filter(|rules| {
            !rules.is_empty() && settings.run_mode == "rule" && settings.claude_protection.is_none()
        })
    else {
        return unchanged(&config);
    };
    validate(rules)?;
    let source_config = parse_profile(source)?;
    let source = outbounds(&source_config);
    let payload_targets = outbounds(&config);
    let mut occupied: BTreeSet<String> =
        payload_targets.keys().map(|name| (*name).into()).collect();
    let mut aliases = BTreeMap::new();
    let mut groups = Vec::new();
    let mut routes = Vec::new();
    let mut ordered: Vec<&Rule> = rules.iter().collect();
    // Evaluate more specific rules first so exact paths beat directory rules and
    // deeper directories beat shallower directories and catch-all process names.
    ordered.sort_by_key(|rule| match rule.match_mode {
        MatchMode::ExactPath => (0u8, 0usize),
        MatchMode::DirectoryImage => (
            1u8,
            usize::MAX - rule.match_directory.as_deref().map_or(0, str::len),
        ),
        MatchMode::ProcessName => (2u8, 0usize),
    });
    for (position, rule) in ordered.iter().enumerate() {
        let target = &rule.target;
        let destination = match target.kind {
            TargetKind::Follow => {
                if ordered[position + 1..].iter().any(|broader| {
                    broader.target.kind != TargetKind::Follow
                        && rule_overlaps_broader(rule, broader)
                }) {
                    "PASS"
                } else {
                    continue;
                }
            }
            TargetKind::Reject => "REJECT",
            TargetKind::Direct => "DIRECT",
            TargetKind::Group | TargetKind::Node => {
                if !named_target_matches(target, &source, &payload_targets, settings.udp)? {
                    if !rule.reject_missing {
                        continue;
                    }
                    "REJECT"
                } else if !target.name.contains(',') && target.name.trim() == target.name {
                    target.name.as_str()
                } else {
                    match aliases.entry(target.name.as_str()) {
                        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            let hash =
                                crate::file_hash::hex(Sha256::digest(target.name.as_bytes()));
                            let base = format!("cor-application-{}", &hash[..16]);
                            let mut alias = base.clone();
                            for index in 1.. {
                                if occupied.insert(alias.clone()) {
                                    break;
                                }
                                alias = format!("{base}-{index}");
                            }
                            groups.push(yaml_serde::to_value(serde_json::json!({
                                "name": alias,
                                "type": "select",
                                "hidden": true,
                                "proxies": [target.name],
                            }))?);
                            entry.insert(alias)
                        }
                    }
                }
            }
        };
        let condition = compile_condition(rule, kind);
        // The ordinary selector's UDP capability follows its member in Meow.
        // Enforce the client preference directly in the managed rule table.
        if !matches!(destination, "REJECT" | "PASS") && !settings.udp {
            routes.push(format!("AND,({condition},(NETWORK,UDP)),REJECT"));
        }
        routes.push(format!("AND,({condition}),{destination}"));
        if rule.reject_missing
            && !matches!(destination, "REJECT" | "PASS")
            && matches!(target.kind, TargetKind::Node | TargetKind::Group)
        {
            // A lenient Meow build can drop a declared group or its single-member
            // alias. The managed matcher continues to this rule on a registry miss.
            routes.push(format!("AND,({condition}),REJECT"));
        }
    }
    if routes.is_empty() {
        return unchanged(&config);
    }
    if !groups.is_empty() {
        // An explicit sequence takes precedence over a root merge in Meow.
        // Carry over inherited groups before making the sequence explicit.
        let explicit = config
            .keys()
            .find(|key| key.as_str() == Some("proxy-groups"))
            .cloned();
        let group_key = explicit.unwrap_or_else(|| {
            let key = Value::from("proxy-groups");
            let inherited = effective_value(&config, "proxy-groups")
                .cloned()
                .unwrap_or_else(|| Value::Sequence(Vec::new()));
            config.insert(key.clone(), inherited);
            key
        });
        config
            .get_mut(group_key)
            .and_then(Value::as_sequence_mut)
            .context("策略组配置无效")?
            .extend(groups);
    }
    config.insert(CONFIG_KEY.into(), yaml_serde::to_value(routes)?);
    emit(&config)
}

fn escape_regex_literal(text: &str) -> String {
    regex::escape(text).replace(',', r"\x{2c}")
}

fn compile_condition(rule: &Rule, kind: &str) -> String {
    match rule.match_mode {
        MatchMode::ExactPath => {
            let literal = escape_regex_literal(&rule.image_path);
            format!(r"(IN-TYPE,{kind}),(PROCESS-PATH-REGEX,(?-i:\A{literal}\z))")
        }
        MatchMode::DirectoryImage => {
            let dir = rule
                .match_directory
                .as_deref()
                .expect("validated directory match requires match_directory");
            let name = escape_regex_literal(image_name(&rule.image_path));
            if dir.starts_with('/') {
                let dir_escaped = escape_regex_literal(dir);
                format!(
                    r"(IN-TYPE,{kind}),(PROCESS-PATH-REGEX,(?-i)\A{dir_escaped}/(?:[^/]+/)*{name}\z)"
                )
            } else {
                let normalized = dir.replace('/', r"\");
                let dir_escaped = escape_regex_literal(&normalized);
                format!(
                    r"(IN-TYPE,{kind}),(PROCESS-PATH-REGEX,(?i)\A{dir_escaped}\\(?:[^\\]+\\)*{name}\z)"
                )
            }
        }
        MatchMode::ProcessName => {
            let name = escape_regex_literal(image_name(&rule.image_path));
            format!(r"(IN-TYPE,{kind}),(PROCESS-PATH-REGEX,(?i)\A(?:.*[/\\])?{name}\z)")
        }
    }
}

fn directory_contains_path(dir: &str, candidate: &str) -> bool {
    if dir.starts_with('/') {
        candidate
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
    } else if is_windows_path(dir) && is_windows_path(candidate) {
        let dir = normalized_windows_path(dir);
        let candidate = normalized_windows_path(candidate);
        candidate
            .strip_prefix(&dir)
            .is_some_and(|rest| rest.starts_with('\\'))
    } else {
        false
    }
}

fn rule_overlaps_broader(narrow: &Rule, broad: &Rule) -> bool {
    match broad.match_mode {
        MatchMode::ExactPath => false,
        MatchMode::ProcessName => {
            image_name(&narrow.image_path).eq_ignore_ascii_case(image_name(&broad.image_path))
        }
        MatchMode::DirectoryImage => {
            let Some(broad_dir) = broad.match_directory.as_deref() else {
                return false;
            };
            let narrow_name = image_name(&narrow.image_path);
            let broad_name = image_name(&broad.image_path);
            let same_name = if is_windows_path(broad_dir) {
                narrow_name.eq_ignore_ascii_case(broad_name)
            } else {
                narrow_name == broad_name
            };
            if !same_name {
                return false;
            }
            match narrow.match_mode {
                MatchMode::ExactPath => directory_contains_path(broad_dir, &narrow.image_path),
                MatchMode::DirectoryImage => narrow
                    .match_directory
                    .as_deref()
                    .is_some_and(|narrow_dir| directory_contains_path(broad_dir, narrow_dir)),
                MatchMode::ProcessName => false,
            }
        }
    }
}

#[cfg(all(test, not(target_os = "android"), not(target_env = "ohos")))]
mod tests;
