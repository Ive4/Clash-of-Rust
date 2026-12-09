use super::*;

fn ids(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn only_requires_verified_ids() {
    let verified = ids(&["/opt/a client"]);
    let absent = ids(&["gone"]);
    for app_ids in [ids(&["gone"]), ids(&["/opt/a client", "unknown"])] {
        let candidate = Scope {
            mode: ScopeMode::Only,
            app_ids,
        };
        assert!(candidate.for_apply(&verified, &absent).is_err());
    }
    let candidate = Scope {
        mode: ScopeMode::Only,
        app_ids: ids(&["/opt/a client", "gone"]),
    };
    assert_eq!(
        candidate.for_apply(&verified, &absent).unwrap().app_ids,
        verified
    );
}

#[test]
fn exclude_drops_only_confirmed_absent_ids() {
    let verified = ids(&["installed"]);
    let absent = ids(&["gone"]);
    let mut candidate = Scope {
        mode: ScopeMode::Exclude,
        app_ids: ids(&["installed", "gone"]),
    };
    let applied = candidate.for_apply(&verified, &absent).unwrap();
    assert_eq!(applied.app_ids, verified);
    candidate.app_ids.insert("hidden".into());
    assert!(candidate.for_apply(&verified, &absent).is_err());
    assert_eq!(applied.app_ids, verified);
    assert!(candidate.app_ids.contains("hidden"));
    assert!(
        candidate
            .for_apply(&verified, &ids(&["installed", "gone", "hidden"]))
            .is_err()
    );
}

#[test]
fn all_ignores_stale_ids_and_legacy_data_defaults_to_all() {
    let legacy: Scope = serde_json::from_str(r#"{"app_ids":["missing"]}"#).unwrap();
    assert_eq!(legacy.mode, ScopeMode::All);
    assert_eq!(
        legacy.for_apply(&ids(&[]), &ids(&[])).unwrap(),
        Scope::default()
    );
    for (mode, value) in [
        (ScopeMode::All, "all"),
        (ScopeMode::Only, "only"),
        (ScopeMode::Exclude, "exclude"),
    ] {
        let candidate = Scope {
            mode,
            app_ids: ids(&["saved"]),
        };
        let serialized = serde_json::to_value(&candidate).unwrap();
        assert_eq!(serialized["mode"], value);
        assert_eq!(
            serde_json::from_value::<Scope>(serialized).unwrap(),
            candidate
        );
    }
}
