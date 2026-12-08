use crate::receipt::{self, Lease, Phase};
use crate::scope::{ScopeCandidate, read_draft, save_draft, verified_scope};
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

#[test]
fn harmony_scope_reconnect_keeps_last_applied_on_failure() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let first = "a".repeat(32);
    let cancelled = "b".repeat(32);
    let rejected = "c".repeat(32);
    let restored = "d".repeat(32);
    let previous = Scope::default();
    let draft = Scope {
        mode: ScopeMode::Only,
        app_ids: BTreeSet::from(["org.example.one".into(), "org.example.removed".into()]),
    };
    let verified = BTreeSet::from(["org.example.one".into()]);
    let absent = BTreeSet::from(["org.example.removed".into()]);
    let candidate = ScopeCandidate::resolve(&draft, &verified, &absent, 26).unwrap();

    assert_eq!(read_draft(dir).unwrap(), previous);
    receipt::reserve(dir, &first, ScopeCandidate::default()).unwrap();
    let mut lease = Lease::begin(dir, &first).unwrap();
    lease.publish(Phase::Ready).unwrap();
    save_draft(dir, &draft).unwrap();
    assert!(receipt::reserve(dir, &cancelled, candidate.clone()).is_err());
    let active = receipt::read_receipt(dir).unwrap().unwrap();
    assert_eq!(active.phase, Phase::Ready);
    assert_eq!(active.last_applied.unwrap().generation, first);
    assert_eq!(read_draft(dir).unwrap(), draft);

    // An explicit disconnect has completed; authorization rejects the first retry.
    lease.publish(Phase::Stopping).unwrap();
    lease.publish(Phase::Stopped).unwrap();
    drop(lease);
    receipt::reserve(dir, &cancelled, candidate.clone()).unwrap();
    receipt::retire(dir, &cancelled, false).unwrap();
    assert!(Lease::begin(dir, &cancelled).is_err());

    // The system rejects creation after the next extension has started.
    receipt::reserve(dir, &rejected, candidate.clone()).unwrap();
    let mut lease = Lease::begin(dir, &rejected).unwrap();
    assert_eq!(lease.candidate().scope.app_ids, verified);
    assert_eq!(lease.candidate().confirmed_absent, absent);
    lease.publish(Phase::Stopping).unwrap();
    lease.publish(Phase::Failed).unwrap();
    drop(lease);
    let failed = receipt::read_receipt(dir).unwrap().unwrap();
    assert_eq!(failed.phase, Phase::Failed);
    assert!(failed.candidate.confirmed_absent.is_empty());
    let applied = failed.last_applied.unwrap();
    assert_eq!(applied.generation, first);
    assert_eq!(applied.scope, previous);
    assert_eq!(read_draft(dir).unwrap(), draft);
    assert!(receipt::reserve(dir, &restored, ScopeCandidate::default()).is_err());
    receipt::retire(dir, &rejected, false).unwrap();

    // A controlled retry with the prior scope proves recovery only at ready.
    receipt::reserve(dir, &restored, ScopeCandidate::default()).unwrap();
    let mut lease = Lease::begin(dir, &restored).unwrap();
    assert_eq!(
        receipt::read_receipt(dir)
            .unwrap()
            .unwrap()
            .last_applied
            .unwrap()
            .generation,
        first
    );
    lease.publish(Phase::Ready).unwrap();
    let applied = receipt::read_receipt(dir)
        .unwrap()
        .unwrap()
        .last_applied
        .unwrap();
    assert_eq!(applied.generation, restored);
    assert_eq!(applied.scope, previous);
    assert_eq!(read_draft(dir).unwrap(), draft);
}
