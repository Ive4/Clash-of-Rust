//! Ownership covers the proxy fields we write, never an entire network service.
use crate::platform::{ProxyState, ProxyValue};
use anyhow::{Result, bail, ensure};
use serde_json::{Map, Value};

const MANAGED: [&str; 11] = [
    "HTTPEnable",
    "HTTPProxy",
    "HTTPPort",
    "HTTPSEnable",
    "HTTPSProxy",
    "HTTPSPort",
    "SOCKSEnable",
    "SOCKSProxy",
    "SOCKSPort",
    "ProxyAutoConfigEnable",
    "ProxyAutoDiscoveryEnable",
];
const PAC_URL: &str = "ProxyAutoConfigURLString";
const PAC_MANAGED: [&str; 6] = [
    "HTTPEnable",
    "HTTPSEnable",
    "SOCKSEnable",
    "ProxyAutoConfigEnable",
    "ProxyAutoDiscoveryEnable",
    PAC_URL,
];

fn properties(value: &Option<ProxyValue>) -> Result<Map<String, Value>> {
    match value {
        Some(ProxyValue::Text(text)) => match serde_json::from_str(text)? {
            Value::Object(value) => Ok(value),
            _ => bail!("invalid network proxy properties"),
        },
        None => Ok(Map::new()),
        _ => bail!("invalid network proxy properties"),
    }
}

pub(crate) fn desired(original: &ProxyState, port: u16) -> Result<ProxyState> {
    ensure!(port > 0, "invalid proxy port");
    original
        .iter()
        .map(|(id, value)| {
            let mut value = properties(value)?;
            for prefix in ["HTTP", "HTTPS", "SOCKS"] {
                value.insert(format!("{prefix}Enable"), 1.into());
                value.insert(format!("{prefix}Proxy"), "127.0.0.1".into());
                value.insert(format!("{prefix}Port"), port.into());
            }
            for key in ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"] {
                value.insert(key.into(), 0.into());
            }
            Ok((
                id.clone(),
                Some(ProxyValue::Text(Value::Object(value).to_string())),
            ))
        })
        .collect()
}

pub(crate) fn desired_pac(original: &ProxyState, url: &str) -> Result<ProxyState> {
    original
        .iter()
        .map(|(id, value)| {
            let mut value = properties(value)?;
            for key in [
                "HTTPEnable",
                "HTTPSEnable",
                "SOCKSEnable",
                "ProxyAutoDiscoveryEnable",
            ] {
                value.insert(key.into(), 0.into());
            }
            value.insert("ProxyAutoConfigEnable".into(), 1.into());
            value.insert(PAC_URL.into(), url.into());
            Ok((
                id.clone(),
                Some(ProxyValue::Text(Value::Object(value).to_string())),
            ))
        })
        .collect()
}

fn managed_fields(owned: &Map<String, Value>) -> &[&'static str] {
    if owned.get("ProxyAutoConfigEnable").and_then(Value::as_u64) == Some(1) {
        &PAC_MANAGED
    } else {
        &MANAGED
    }
}

fn same_field(key: &str, current: Option<&Value>, owned: Option<&Value>) -> bool {
    if key.ends_with("Enable") {
        let flag = |value: Option<&Value>| match value {
            None => Some(false),
            Some(Value::Bool(value)) => Some(*value),
            Some(Value::Number(value)) if value.as_u64() == Some(0) => Some(false),
            Some(Value::Number(value)) if value.as_u64() == Some(1) => Some(true),
            _ => None,
        };
        return flag(current).is_some_and(|value| Some(value) == flag(owned));
    }
    current == owned
}

fn matches_service(current: &Map<String, Value>, owned: &Map<String, Value>) -> bool {
    managed_fields(owned)
        .iter()
        .all(|key| owned.contains_key(*key) && same_field(key, current.get(*key), owned.get(*key)))
}

pub(crate) fn matches_managed(current: &ProxyState, owned: &ProxyState) -> Result<bool> {
    let mut shared = false;
    for (id, expected) in owned {
        let Some(actual) = current.get(id) else {
            continue;
        };
        shared = true;
        if !matches_service(&properties(actual)?, &properties(expected)?) {
            return Ok(false);
        }
    }
    Ok(shared)
}

/// Return a patch for surviving services that still use our proxy. Merge into
/// their latest dictionaries so new exceptions and unrelated settings survive.
pub(crate) fn restoration(
    current: &ProxyState,
    original: &ProxyState,
    owned: &ProxyState,
) -> Result<ProxyState> {
    let mut patch = ProxyState::new();
    for (id, expected) in owned {
        let (Some(actual), Some(previous)) = (current.get(id), original.get(id)) else {
            continue;
        };
        let mut value = properties(actual)?;
        let expected = properties(expected)?;
        if !matches_service(&value, &expected) {
            continue;
        }
        let previous_properties = properties(previous)?;
        for &key in managed_fields(&expected) {
            match previous_properties.get(key) {
                Some(previous) => {
                    value.insert(key.into(), previous.clone());
                }
                None => {
                    value.remove(key);
                }
            }
        }
        let restored = if previous.is_none() && value.is_empty() {
            None
        } else {
            Some(ProxyValue::Text(Value::Object(value).to_string()))
        };
        if &restored != actual {
            patch.insert(id.clone(), restored);
        }
    }
    Ok(patch)
}

/// Compare the service set and route fields across a potentially interactive
/// helper upgrade. Keep bypass and exclusion fields out of the comparison.
pub(crate) fn route_snapshot(current: &ProxyState) -> Result<ProxyState> {
    current
        .iter()
        .map(|(id, value)| {
            let mut fields = properties(value)?;
            fields.retain(|name, _| {
                MANAGED.contains(&name.as_str()) || PAC_MANAGED.contains(&name.as_str())
            });
            Ok((
                id.clone(),
                Some(ProxyValue::Text(Value::Object(fields).to_string())),
            ))
        })
        .collect()
}

/// Build the PAC write and record its lease from the preferences held under lock.
pub(crate) fn stage_pac_activation(
    current: &ProxyState,
    expected_routes: &ProxyState,
    url: &str,
    record: impl FnOnce(&ProxyState, &ProxyState) -> Result<()>,
) -> Result<ProxyState> {
    if route_snapshot(current)? != *expected_routes {
        return Ok(ProxyState::new());
    }
    let owned = desired_pac(current, url)?;
    record(current, &owned)?;
    Ok(owned)
}

pub(crate) fn has_uncovered_pac_url(
    state: &ProxyState,
    url: &str,
    covered: Option<&ProxyState>,
) -> Result<bool> {
    for (id, value) in state {
        let value = properties(value)?;
        if !same_field(
            "ProxyAutoConfigEnable",
            value.get("ProxyAutoConfigEnable"),
            Some(&Value::Bool(true)),
        ) || value.get(PAC_URL).and_then(Value::as_str) != Some(url)
        {
            continue;
        }
        if let Some(expected) = covered.and_then(|covered| covered.get(id))
            && matches_service(&value, &properties(expected)?)
        {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

pub(crate) fn project_managed(
    current: &ProxyState,
    owned: &ProxyState,
    previous: Option<&ProxyState>,
) -> Result<ProxyState> {
    let mut projection = ProxyState::new();
    for (service, actual) in current {
        let actual = properties(actual)?;
        for expected in [
            owned.get(service),
            previous.and_then(|state| state.get(service)),
        ]
        .into_iter()
        .flatten()
        {
            if matches_service(&actual, &properties(expected)?) {
                projection.insert(service.clone(), expected.clone());
                break;
            }
        }
    }
    Ok(projection)
}

pub(super) fn is_pac(state: &ProxyState) -> bool {
    !state.is_empty()
        && state.values().all(|value| {
            properties(value).is_ok_and(|value| {
                value.contains_key(PAC_URL) && managed_fields(&value) == PAC_MANAGED
            })
        })
}

pub(crate) fn restore_pac_alternates(
    current: &ProxyState,
    original: &ProxyState,
    owned: &ProxyState,
    previous: Option<&ProxyState>,
) -> Result<ProxyState> {
    let mut patch = restoration(current, original, owned)?;
    if let Some(previous) = previous {
        patch.extend(restoration(current, original, previous)?);
    }
    Ok(patch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn state(value: Value) -> ProxyState {
        ProxyState::from([("wifi".into(), Some(ProxyValue::Text(value.to_string())))])
    }
    fn value(state: &ProxyState, id: &str) -> Value {
        Value::Object(properties(&state[id]).unwrap())
    }

    #[test]
    fn pac_native_switch_rejects_route_and_service_changes_at_activation() {
        let before = state(json!({"HTTPEnable": 1, "HTTPProxy": "original.example"}));
        let expected = route_snapshot(&before).unwrap();
        let edited = state(json!({"HTTPEnable": 1, "HTTPProxy": "new.example"}));
        let mut added_service = before;
        added_service.insert("vpn".into(), None);
        let url = "http://127.0.0.1:17890/abc/proxy.pac";
        for locked in [edited, added_service] {
            let patch = stage_pac_activation(&locked, &expected, url, |_, _| {
                panic!("a rejected activation must not record a lease")
            })
            .unwrap();
            assert!(patch.is_empty());
        }
    }

    #[test]
    fn pac_native_switch_records_locked_activation_and_preserves_bypass_edit() {
        let before = state(json!({
            "HTTPEnable": 1, "HTTPProxy": "original.example", "ExceptionsList": ["before.example"]
        }));
        let expected = route_snapshot(&before).unwrap();
        let locked = state(json!({
            "HTTPEnable": 1, "HTTPProxy": "original.example", "ExceptionsList": ["current.example"]
        }));
        let url = "http://127.0.0.1:17890/abc/proxy.pac";
        let mut lease = None;
        let patch = stage_pac_activation(&locked, &expected, url, |original, owned| {
            lease = Some((original.clone(), owned.clone()));
            Ok(())
        })
        .unwrap();
        assert_eq!(lease, Some((locked, patch.clone())));
        let wifi = value(&patch, "wifi");
        assert_eq!(wifi[PAC_URL], url);
        assert_eq!(wifi["ProxyAutoConfigEnable"], 1);
        assert_eq!(wifi["HTTPEnable"], 0);
        assert_eq!(wifi["HTTPProxy"], "original.example");
        assert_eq!(wifi["ExceptionsList"], json!(["current.example"]));
    }

    #[test]
    fn pac_native_switch_rejects_changed_off_routes_across_authorization() {
        let original = state(json!({"HTTPEnable": 1, "HTTPProxy": "old.example", "HTTPPort": 80}));
        let mut edited =
            state(json!({"HTTPEnable": 1, "HTTPProxy": "edited.example", "HTTPPort": 80}));
        assert_ne!(
            route_snapshot(&original).unwrap(),
            route_snapshot(&edited).unwrap()
        );
        edited = original.clone();
        edited.insert("vpn".into(), None);
        assert_ne!(
            route_snapshot(&original).unwrap(),
            route_snapshot(&edited).unwrap()
        );
    }

    #[test]
    fn pac_native_switch_detects_uncovered_same_url_on_new_service() {
        let app = "http://127.0.0.1:7890/app/proxy.pac";
        let owned = desired_pac(&state(json!({})), app).unwrap();
        let mut actual = owned.clone();
        assert!(!has_uncovered_pac_url(&actual, app, Some(&owned)).unwrap());
        let vpn = json!({"HTTPEnable": 1, "ProxyAutoConfigEnable": true, "ProxyAutoConfigURLString": app});
        actual.insert("vpn".into(), Some(ProxyValue::Text(vpn.to_string())));
        assert!(matches_managed(&actual, &owned).unwrap());
        assert!(has_uncovered_pac_url(&actual, app, Some(&owned)).unwrap());
        let updated = desired_pac(&owned, "http://127.0.0.1:7900/new/proxy.pac").unwrap();
        actual.insert("wifi".into(), updated["wifi"].clone());
        assert!(matches_managed(&actual, &updated).unwrap());
        assert!(has_uncovered_pac_url(&actual, app, None).unwrap());
        actual.insert("wifi".into(), Some(ProxyValue::Text(vpn.to_string())));
        assert!(has_uncovered_pac_url(&actual, app, Some(&owned)).unwrap());
    }

    #[test]
    fn pac_native_switch_helper_reactivation_requires_original_route_fields() {
        let original = state(
            json!({"HTTPEnable": 1, "HTTPProxy": "old.example", "ExceptionsList": ["old.example"]}),
        );
        let owned = desired_pac(&original, "http://127.0.0.1:17890/app/proxy.pac").unwrap();
        let mut before = owned.clone();
        let mut wifi = value(&before, "wifi");
        wifi["ExceptionsList"] = json!(["edited.example"]);
        before.insert("wifi".into(), Some(ProxyValue::Text(wifi.to_string())));
        let mut expected = before.clone();
        expected.extend(restore_pac_alternates(&before, &original, &owned, None).unwrap());
        let mut after = value(&original, "wifi");
        after["ExceptionsList"] = json!(["later.example"]);
        assert_eq!(
            route_snapshot(&state(after.clone())).unwrap(),
            route_snapshot(&expected).unwrap()
        );
        let mut with_new_service = state(after.clone());
        with_new_service.insert("vpn".into(), None);
        assert_ne!(
            route_snapshot(&with_new_service).unwrap(),
            route_snapshot(&expected).unwrap()
        );
        after["HTTPProxy"] = "external.example".into();
        assert_ne!(
            route_snapshot(&state(after)).unwrap(),
            route_snapshot(&expected).unwrap()
        );
    }

    #[test]
    fn pac_native_switch_detects_live_url_after_user_enables_manual_proxy() {
        let app = "http://127.0.0.1:7890/app/proxy.pac";
        let owned = desired_pac(&state(json!({})), app).unwrap();
        let mut actual = value(&owned, "wifi");
        actual["HTTPEnable"] = 1.into();
        assert!(!matches_managed(&state(actual.clone()), &owned).unwrap());
        assert!(has_uncovered_pac_url(&state(actual.clone()), app, None).unwrap());
        assert!(
            !has_uncovered_pac_url(&state(actual.clone()), "https://external.test/pac", None)
                .unwrap()
        );
        actual["ProxyAutoConfigEnable"] = false.into();
        assert!(!has_uncovered_pac_url(&state(actual), app, None).unwrap());
    }

    #[test]
    fn pac_native_switch_recovers_observed_prior_routes_on_retried_switch() {
        let mut original = state(json!({"ExceptionsList": ["original.example"]}));
        original.insert("lan".into(), None);
        original.insert("vpn".into(), None);
        let a = desired_pac(&original, "http://127.0.0.1:10000/a/proxy.pac").unwrap();
        let b = desired_pac(&original, "http://127.0.0.1:10001/b/proxy.pac").unwrap();
        let c = desired_pac(&original, "http://127.0.0.1:10002/c/proxy.pac").unwrap();

        // A->B ran partially. The retry records the services it still actually
        // owns before attempting C, including A that was absent from the B state.
        let mut actual = a.clone();
        let mut wifi = value(&a, "wifi");
        wifi["ExceptionsList"] = json!(["edited.example"]);
        actual.insert("wifi".into(), Some(ProxyValue::Text(wifi.to_string())));
        actual.insert("lan".into(), b["lan"].clone());
        actual.insert(
            "vpn".into(),
            Some(ProxyValue::Text(
                json!({
                    "ProxyAutoConfigEnable": 1,
                    "ProxyAutoConfigURLString": "https://user.invalid/pac"
                })
                .to_string(),
            )),
        );
        assert!(!matches_managed(&actual, &a).unwrap());
        assert!(!matches_managed(&actual, &b).unwrap());

        let observed = project_managed(&actual, &b, Some(&a)).unwrap();
        let persisted = serde_json::to_vec(&(c, observed)).unwrap();
        let (owned, previous): (ProxyState, ProxyState) =
            serde_json::from_slice(&persisted).unwrap();
        assert_eq!(previous["wifi"], a["wifi"]);
        assert_eq!(previous["lan"], b["lan"]);
        assert!(!previous.contains_key("vpn"));
        let restored = restore_pac_alternates(&actual, &original, &owned, Some(&previous)).unwrap();
        assert_eq!(
            value(&restored, "wifi"),
            json!({"ExceptionsList": ["edited.example"]})
        );
        assert_eq!(restored["lan"], None);
        assert!(!restored.contains_key("vpn"));
    }

    #[test]
    fn pac_native_switch_restores_services_on_either_recovery_url() {
        let mut original = state(json!({"ExceptionsList": ["*.local"]}));
        original.insert("lan".into(), None);
        let old = desired_pac(&original, "http://127.0.0.1:10000/old/proxy.pac").unwrap();
        let new = desired_pac(&original, "http://127.0.0.1:10001/new/proxy.pac").unwrap();
        assert!(is_pac(&old) && is_pac(&new) && !is_pac(&original));
        let mut current = old.clone();
        let mut wifi = value(&new, "wifi");
        wifi["ExceptionsList"] = json!(["edited.example"]);
        current.insert("wifi".into(), Some(ProxyValue::Text(wifi.to_string())));
        current.insert(
            "new-vpn".into(),
            Some(ProxyValue::Text(
                json!({PAC_URL: "https://external.invalid/proxy.pac"}).to_string(),
            )),
        );
        let restored = restore_pac_alternates(&current, &original, &new, Some(&old)).unwrap();
        assert_eq!(
            value(&restored, "wifi"),
            json!({"ExceptionsList": ["edited.example"]})
        );
        assert_eq!(restored["lan"], None);
        assert!(!restored.contains_key("new-vpn"));
    }

    #[test]
    fn unrelated_fields_and_service_changes_do_not_hide_an_enabled_proxy() {
        let original = state(json!({"ExceptionsList": ["*.local"]}));
        let owned = desired(&original, 7890).unwrap();
        let mut changed = value(&owned, "wifi");
        changed["ExceptionsList"] = json!(["*.local", "new.example"]);
        changed["ExcludeSimpleHostnames"] = 1.into();
        let mut current = state(changed);
        current.insert("new-vpn".into(), None);
        assert!(matches_managed(&current, &owned).unwrap());
        assert!(!matches_managed(&ProxyState::new(), &owned).unwrap());
        assert!(!matches_managed(&current, &ProxyState::new()).unwrap());
        let mut with_removed = owned.clone();
        with_removed.insert("removed".into(), owned["wifi"].clone());
        assert!(matches_managed(&current, &with_removed).unwrap());
    }

    #[test]
    fn actual_route_changes_are_not_reported_as_ours_or_overwritten() {
        let original = state(json!({}));
        let owned = desired(&original, 7890).unwrap();
        for key in MANAGED {
            let mut changed = value(&owned, "wifi");
            changed[key] = match key {
                "HTTPProxy" | "HTTPSProxy" | "SOCKSProxy" => "external.example".into(),
                "ProxyAutoConfigEnable" | "ProxyAutoDiscoveryEnable" => 1.into(),
                _ => 0.into(),
            };
            let current = state(changed);
            assert!(!matches_managed(&current, &owned).unwrap(), "{key}");
            assert!(
                restoration(&current, &original, &owned).unwrap().is_empty(),
                "{key}"
            );
        }
    }

    #[test]
    fn disabled_flags_accept_native_missing_and_boolean_representations() {
        let original = state(json!({}));
        let owned = desired(&original, 7890).unwrap();
        let mut changed = value(&owned, "wifi");
        changed
            .as_object_mut()
            .unwrap()
            .remove("ProxyAutoConfigEnable");
        changed["ProxyAutoDiscoveryEnable"] = false.into();
        changed["HTTPEnable"] = true.into();
        assert!(matches_managed(&state(changed.clone()), &owned).unwrap());
        changed["HTTPEnable"] = Value::Null;
        assert!(!matches_managed(&state(changed), &owned).unwrap());
    }

    #[test]
    fn restoration_preserves_later_exceptions_pac_urls_and_new_services() {
        let original = state(json!({
            "HTTPEnable": 0, "HTTPPort": 80, "ProxyAutoConfigEnable": 1,
            "ProxyAutoConfigURLString": "https://old.example/proxy.pac",
            "ExceptionsList": ["*.local"]
        }));
        let owned = desired(&original, 7890).unwrap();
        let mut changed = value(&owned, "wifi");
        changed["ExceptionsList"] = json!(["new.example"]);
        changed["ProxyAutoConfigURLString"] = "https://new.example/proxy.pac".into();
        let mut current = state(changed);
        current.insert("new-vpn".into(), None);
        let patch = restoration(&current, &original, &owned).unwrap();
        assert_eq!(patch.len(), 1);
        let restored = value(&patch, "wifi");
        assert_eq!(restored["HTTPEnable"], 0);
        assert_eq!(restored["HTTPPort"], 80);
        assert_eq!(restored["ProxyAutoConfigEnable"], 1);
        assert_eq!(restored["ExceptionsList"], json!(["new.example"]));
        assert_eq!(
            restored["ProxyAutoConfigURLString"],
            "https://new.example/proxy.pac"
        );
        assert!(restored.get("HTTPProxy").is_none());
        assert!(restored.get("SOCKSEnable").is_none());
    }

    #[test]
    fn pac_owns_its_url_and_restores_the_original_without_touching_inactive_manual_fields() {
        let original = state(json!({
            "HTTPEnable": 1, "HTTPPort": 3128, "ProxyAutoConfigEnable": 1,
            "ProxyAutoConfigURLString": "https://previous.example/proxy.pac",
        }));
        let owned = desired_pac(&original, "http://127.0.0.1:4321/proxy.pac").unwrap();
        let mut current = value(&owned, "wifi");
        assert_eq!(current["HTTPEnable"], 0);
        current["HTTPPort"] = 8080.into();
        let patch = restoration(&state(current.clone()), &original, &owned).unwrap();
        let restored = value(&patch, "wifi");
        assert_eq!(restored["HTTPPort"], 8080);
        assert_eq!(restored["HTTPEnable"], 1);
        assert_eq!(restored[PAC_URL], "https://previous.example/proxy.pac");
        current[PAC_URL] = "https://later.example/proxy.pac".into();
        assert!(!matches_managed(&state(current.clone()), &owned).unwrap());
        assert!(
            restoration(&state(current), &original, &owned)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn restore_surviving_owned_services_without_recreating_removed_or_foreign_ones() {
        let original = ProxyState::from([
            ("wifi".into(), None),
            ("removed".into(), None),
            ("external".into(), None),
        ]);
        let owned = desired(&original, 7890).unwrap();
        let mut current = owned.clone();
        current.remove("removed");
        current.insert("external".into(), None);
        assert!(!matches_managed(&current, &owned).unwrap());
        let patch = restoration(&current, &original, &owned).unwrap();
        assert_eq!(patch, ProxyState::from([("wifi".into(), None)]));
        let mut changed = value(&owned, "wifi");
        changed["ExceptionsList"] = json!(["keep.example"]);
        current.insert("wifi".into(), state(changed)["wifi"].clone());
        let patch = restoration(&current, &original, &owned).unwrap();
        assert_eq!(
            value(&patch, "wifi"),
            json!({"ExceptionsList":["keep.example"]})
        );
    }
}
