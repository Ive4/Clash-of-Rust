use super::*;
use crate::config::{PROFILE_LIMIT, Profile};
use crate::profile_transaction::Transaction;

/// Merge portable data with the receiving device's configuration. Preparing a
/// plan neither writes store files nor chooses a new active profile.
pub struct RestorePlan {
    pub profiles: Vec<Profile>,
    pub settings: Settings,
    pub sources: BTreeMap<String, String>,
    pub global_override: Option<String>,
    pub profiles_to_add: usize,
    pub profiles_to_update: usize,
    pub renamed: Vec<String>,
}

impl RestorePlan {
    pub fn new(
        snapshot: PortableSnapshot,
        scope: RestoreScope,
        settings: &Settings,
        profiles: &[Profile],
        now: u64,
    ) -> Result<Self> {
        settings.require_mutable()?;
        ensure!(
            snapshot.profiles.len()
                + 1
                + usize::from(snapshot.global_override.is_some())
                + snapshot
                    .profiles
                    .iter()
                    .filter(|p| p.rules.is_some())
                    .count()
                <= MAX_ENTRIES,
            ENTRY_LIMIT
        );
        let mut ids = BTreeSet::new();
        for profile in &snapshot.profiles {
            validate_identity(&profile.profile_id, &profile.name, &mut ids)?;
            ensure!(
                profile.source_yaml.len() <= PROFILE_LIMIT,
                "备份订阅超过 10 MiB 限制"
            );
            if let Some(rules) = &profile.rules {
                validate_rules(rules)?;
            }
            ensure!(
                profile.remote_url.as_ref().is_none_or(is_remote_url),
                "备份订阅仅支持 HTTP 或 HTTPS 更新地址"
            );
        }

        let mut plan = Self {
            profiles: profiles.to_vec(),
            settings: settings.clone(),
            sources: BTreeMap::new(),
            global_override: None,
            profiles_to_add: 0,
            profiles_to_update: 0,
            renamed: Vec::new(),
        };
        if scope == RestoreScope::PortableSettingsAndProfiles {
            if let Some(settings) = snapshot.settings {
                settings.validate()?;
                settings.apply_to(&mut plan.settings);
                plan.settings.normalize();
            }
            if let Some(text) = snapshot.global_override {
                overrides::GlobalOverride::parse(&text)
                    .map_err(|_| anyhow!("备份中的全局覆写无效或超过 128 KiB 限制"))?;
                plan.global_override = Some(text);
            }
        }
        let mut positions = BTreeMap::new();
        let mut names: BTreeMap<String, usize> = BTreeMap::new();
        for (index, profile) in profiles.iter().enumerate() {
            if let Ok(id) = Uuid::parse_str(&profile.id)
                && ids.contains(&id)
            {
                ensure!(!profile.is_default(), "备份不能替换默认直连配置");
                let canonical = id.to_string();
                ensure!(profile.id == canonical, "本机订阅 ID 格式与备份不一致");
                ensure!(
                    positions.insert(canonical, index).is_none(),
                    "本机订阅 ID 重复"
                );
            }
            *names.entry(profile.name.clone()).or_default() += 1;
        }
        let mut profiles = snapshot.profiles;
        // Existing profiles claim their names before new entries.
        profiles.sort_by_key(|item| !positions.contains_key(&item.profile_id));
        let mut next_suffix: BTreeMap<String, usize> = BTreeMap::new();
        for item in profiles {
            let id = item.profile_id;
            let position = positions.get(&id).copied();
            let previous = position.map(|index| &plan.profiles[index]);
            if let Some(previous) = previous {
                let count = names
                    .get_mut(&previous.name)
                    .expect("existing subscription name");
                *count -= 1;
                if *count == 0 {
                    names.remove(&previous.name);
                }
            }
            let mut name = item.name;
            if names.contains_key(&name) {
                let start = if previous.is_some() {
                    2
                } else {
                    *next_suffix.get(&name).unwrap_or(&2)
                };
                let (suffix, unique) = (start..)
                    .map(|suffix| (suffix, format!("{name} ({suffix})")))
                    .find(|(_, name)| !names.contains_key(name))
                    .expect("finite set of subscription names");
                if previous.is_none() {
                    next_suffix.insert(name, suffix + 1);
                }
                if previous.is_none_or(|profile| profile.name != unique) {
                    // Limit preview text independently of the saved label.
                    let mut display: String = unique
                        .chars()
                        .filter(|ch| !ch.is_control())
                        .take(240)
                        .collect();
                    if display.len() < unique.len() {
                        display.push('…');
                    }
                    plan.renamed.push(display);
                }
                name = unique;
            }
            *names.entry(name.clone()).or_default() += 1;
            let source = item.remote_url.map_or_else(String::new, |url| url.into());
            let profile = Profile {
                id: id.clone(),
                name,
                usage: previous
                    .filter(|profile| profile.source == source)
                    .and_then(|profile| profile.usage.clone()),
                source,
                updated: now,
                builtin: false,
            };
            if let Some(index) = position {
                plan.profiles[index] = profile;
                plan.profiles_to_update += 1;
            } else {
                plan.profiles.push(profile);
                plan.profiles_to_add += 1;
            }
            plan.sources.insert(id.clone(), item.source_yaml);
            if let Some(rules) = item.rules {
                plan.settings.rule_profiles.insert(id, rules.into());
            } else if plan.settings.rule_overrides.enabled.contains(&true) {
                // An archive without rules must not inherit legacy global shortcuts.
                plan.settings
                    .rule_profiles
                    .insert(id, ProfileRules::default().into());
            } else {
                plan.settings.rule_profiles.remove(&id);
            }
        }
        plan.settings
            .validate()
            .map_err(|_| anyhow!("备份设置无效"))?;
        Ok(plan)
    }

    pub fn affects_active(&self, current: &Settings, active: &Profile) -> bool {
        self.sources.contains_key(&active.id)
            || (!active.is_default()
                && self.global_override.is_some()
                && current.global_override_enabled)
            || self.settings.ipv6 != current.ipv6
            || self.settings.udp != current.udp
            || self.settings.dns_override != current.dns_override
            || self.settings.fake_ip != current.fake_ip
            || self.settings.fake_ip_exclusions != current.fake_ip_exclusions
            || self.settings.fake_ip_disabled_defaults != current.fake_ip_disabled_defaults
    }

    pub fn has_changes(&self, current: &Settings) -> bool {
        !self.sources.is_empty() || self.settings != *current || self.global_override.is_some()
    }

    /// Hosts may stage their generated runtime configuration in the same transaction.
    pub fn stage(&self, store: &Store, current: &Settings) -> Result<Transaction> {
        let mut transaction = Transaction::new_restore(&store.root)?;
        for (id, source) in &self.sources {
            transaction.stage(&store.profile_path(id)?, source.as_bytes())?;
        }
        if !self.sources.is_empty() {
            transaction.stage(
                &store.root.join("profiles.json"),
                &serde_json::to_vec_pretty(&self.profiles)?,
            )?;
        }
        if self.settings != *current {
            transaction.stage(
                &store.root.join("settings.json"),
                &serde_json::to_vec_pretty(&self.settings)?,
            )?;
        }
        if let Some(text) = &self.global_override {
            transaction.stage(&store.root.join(GLOBAL_OVERRIDE), text.as_bytes())?;
        }
        Ok(transaction)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_restore_plan_preserves_device_fields_and_blocks_legacy_shortcuts() {
        let id = Uuid::new_v4().to_string();
        let mut settings = Settings {
            active_profile: Some(id.clone()),
            controller_port: 32144,
            secret: "local-controller-fixture".into(),
            global_override_enabled: true,
            ..Settings::default()
        };
        settings.rule_overrides.enabled[0] = true;
        let mut previous_rules = ProfileRules::default();
        previous_rules.enabled[1] = true;
        settings
            .rule_profiles
            .insert(id.clone(), previous_rules.into());
        let profile = Profile {
            id: id.clone(),
            name: "restore fixture".into(),
            source: String::new(),
            updated: 1,
            usage: None,
            builtin: false,
        };
        let mut portable = PortableSettings::from(&settings);
        portable.text_scale = 130;
        let snapshot = PortableSnapshot {
            profiles: vec![PortableProfile {
                profile_id: id.clone(),
                name: profile.name.clone(),
                remote_url: None,
                source_yaml: "proxies: []\n".into(),
                rules: None,
            }],
            settings: Some(portable),
            global_override: Some("prepend-rules: ['DOMAIN,backup.test,DIRECT']\n".into()),
        };
        let subscriptions = RestorePlan::new(
            snapshot.clone(),
            RestoreScope::ProfilesOnly,
            &settings,
            std::slice::from_ref(&profile),
            2,
        )
        .unwrap();
        assert_eq!(subscriptions.settings.text_scale, settings.text_scale);
        assert!(subscriptions.global_override.is_none());
        assert_eq!(
            subscriptions.settings.rule_profiles[&id].enabled,
            [false; 5]
        );
        let all = RestorePlan::new(
            snapshot.clone(),
            RestoreScope::PortableSettingsAndProfiles,
            &settings,
            std::slice::from_ref(&profile),
            2,
        )
        .unwrap();
        assert_eq!(all.settings.text_scale, 130);
        assert_eq!(all.settings.active_profile, settings.active_profile);
        assert_eq!(all.settings.secret, settings.secret);
        assert_eq!(all.settings.controller_port, 32144);
        assert!(all.settings.global_override_enabled);
        assert_eq!(all.global_override, snapshot.global_override);
        let builtin = Profile {
            builtin: true,
            ..profile
        };
        assert!(
            RestorePlan::new(
                snapshot,
                RestoreScope::ProfilesOnly,
                &settings,
                &[builtin],
                2
            )
            .is_err()
        );
    }
}
