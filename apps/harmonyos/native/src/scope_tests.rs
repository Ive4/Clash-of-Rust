use crate::scope::verified_scope;
use clash_client_core::application_scope::{Scope, ScopeMode};
use std::collections::BTreeSet;

#[test]
fn harmony_scope_validates_bundle_names_and_limits_for_the_running_api() {
    let names: BTreeSet<String> = (0..257).map(|id| format!("org.example.app_{id}")).collect();
    for (api, count, accepts) in [
        (22, 64, true),
        (22, 65, false),
        (23, 65, true),
        (26, 256, true),
        (26, 257, false),
    ] {
        let scope = Scope {
            mode: ScopeMode::Only,
            app_ids: names.iter().take(count).cloned().collect(),
        };
        assert_eq!(
            verified_scope(&scope, &names, &BTreeSet::new(), api).is_ok(),
            accepts
        );
    }
    for name in [
        "x",
        "1org.example.app",
        "org.example/a",
        "org..app",
        "org.example.中文",
    ] {
        let app_ids = BTreeSet::from([name.to_owned()]);
        let scope = Scope {
            mode: ScopeMode::Exclude,
            app_ids: app_ids.clone(),
        };
        assert!(
            verified_scope(&scope, &app_ids, &BTreeSet::new(), 26).is_err(),
            "{name}"
        );
    }
}

#[test]
fn harmony_scope_keeps_saved_rows_when_identities_are_unknown() {
    let verified = BTreeSet::from(["org.example.installed".to_owned()]);
    let mut scope = Scope {
        mode: ScopeMode::Exclude,
        app_ids: verified.clone(),
    };
    let previous = verified_scope(&scope, &verified, &BTreeSet::new(), 26).unwrap();
    scope.app_ids.insert("org.example.hidden".into());
    assert!(verified_scope(&scope, &verified, &BTreeSet::new(), 26).is_err());
    assert_eq!(previous.app_ids, verified);
    assert_eq!(scope.app_ids.len(), 2);
    let absent = BTreeSet::from(["org.example.hidden".to_owned()]);
    assert_eq!(
        verified_scope(&scope, &verified, &absent, 26).unwrap(),
        previous
    );
}
