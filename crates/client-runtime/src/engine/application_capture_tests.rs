use super::*;
use crate::control::{
    CaptureCapability, CaptureChange, CaptureSnapshot, CaptureState, CaptureStatus, Command, Meta,
    Owner, Remote, serve,
};
use crate::engine::application_capture::{Adapter, Applications, Receipt, Session};
use clash_client_core::application_scope::{Scope, ScopeMode};
use futures_util::future::BoxFuture;
use std::collections::BTreeSet;

#[derive(Default)]
struct Native {
    active: Option<Receipt>,
    owned: usize,
    deny_authorization: bool,
    fail_activation: bool,
    wrong_receipt: bool,
    fail_restore: bool,
    #[cfg(windows)]
    deny_commit: Option<PathBuf>,
}

struct CaptureAdapter(Arc<Mutex<Native>>);

impl Adapter for CaptureAdapter {
    fn capability(&self) -> CaptureCapability {
        CaptureCapability {
            modes: vec![ScopeMode::All, ScopeMode::Only, ScopeMode::Exclude],
            reason: None,
        }
    }

    fn applications<'a>(
        &'a self,
        ids: &'a BTreeSet<String>,
    ) -> BoxFuture<'a, Result<Applications>> {
        Box::pin(async {
            Ok(Applications {
                verified: ids
                    .iter()
                    .filter(|id| matches!(id.as_str(), "A" | "B"))
                    .cloned()
                    .collect(),
                confirmed_absent: ids.get("gone").cloned().into_iter().collect(),
            })
        })
    }

    fn prepare(
        &self,
        expected: Receipt,
        _interactive: bool,
    ) -> BoxFuture<'_, Result<Box<dyn Session>>> {
        Box::pin(async move {
            let mut native = self.0.lock().unwrap();
            ensure!(
                !std::mem::take(&mut native.deny_authorization),
                "authorization denied"
            );
            native.owned += 1;
            Ok(Box::new(CaptureSession {
                native: self.0.clone(),
                expected,
                armed: false,
                started: false,
                #[cfg(windows)]
                settings_guard: None,
            }) as Box<dyn Session>)
        })
    }
}

struct CaptureSession {
    native: Arc<Mutex<Native>>,
    expected: Receipt,
    armed: bool,
    started: bool,
    #[cfg(windows)]
    settings_guard: Option<std::fs::File>,
}

impl Session for CaptureSession {
    fn activate(&mut self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async {
            let mut native = self.native.lock().unwrap();
            assert!(native.active.is_none(), "capture entries overlap");
            let restoring = self.started;
            self.started = true;
            self.armed = true;
            let mut receipt = self.expected.clone();
            if std::mem::take(&mut native.wrong_receipt) {
                receipt.revision += 1;
            }
            native.active = Some(receipt);
            #[cfg(windows)]
            if let Some(path) = native.deny_commit.take() {
                use std::os::windows::fs::OpenOptionsExt;
                use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
                self.settings_guard = Some(
                    std::fs::OpenOptions::new()
                        .read(true)
                        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                        .open(path)?,
                );
            }
            ensure!(
                !std::mem::take(if restoring {
                    &mut native.fail_restore
                } else {
                    &mut native.fail_activation
                }),
                "fixture failed after installing the capture entry"
            );
            Ok(())
        })
    }

    fn deactivate(&mut self) -> Result<()> {
        self.armed = false;
        self.native.lock().unwrap().active = None;
        Ok(())
    }

    fn receipt(&self) -> Option<Receipt> {
        self.armed
            .then(|| self.native.lock().unwrap().active.clone())
            .flatten()
    }
}

impl Drop for CaptureSession {
    fn drop(&mut self) {
        if self.armed {
            self.deactivate().unwrap();
        }
        self.native.lock().unwrap().owned -= 1;
    }
}

fn scope(mode: ScopeMode, ids: &[&str]) -> Scope {
    Scope {
        mode,
        app_ids: ids.iter().map(|id| (*id).to_owned()).collect(),
    }
}

fn state(engine: &Engine) -> CaptureState {
    engine.application_capture_state().unwrap()
}

fn change(scope: Scope, expected_revision: u64) -> CaptureChange {
    CaptureChange {
        scope,
        expected_revision,
    }
}

fn native_adapter(engine: &mut Engine) -> Arc<Mutex<Native>> {
    let native = Arc::new(Mutex::new(Native::default()));
    engine.capture.adapter = Some(Box::new(CaptureAdapter(native.clone())));
    native
}

#[tokio::test]
async fn application_capture_switch_rolls_back_on_rejection() {
    let (_root, mut engine, id) = fixture();
    attach_with(&mut engine, &id, "rule", false).await;
    let native = native_adapter(&mut engine);
    let original = scope(ScopeMode::Only, &["A"]);
    let revision = state(&engine).snapshot.revision;
    let applied = engine
        .apply_application_capture(change(original.clone(), revision))
        .await
        .unwrap();
    assert_eq!(
        applied,
        CaptureSnapshot {
            saved: original.clone(),
            applied: Some(original),
            revision: revision + 1,
        }
    );
    assert_eq!(state(&engine).applied_revision, Some(revision + 1));
    assert_eq!(
        engine.store.read_settings().unwrap().proxy_mode,
        ProxyMode::Off
    );
    let path = engine.store.root.join("application-capture.json");
    let persisted = std::fs::read(&path).unwrap();
    let durable: Value = serde_json::from_slice(&persisted).unwrap();
    assert_eq!(durable["revision"], applied.revision);
    assert_eq!(durable["selected"], true);
    assert_eq!(durable["scope"]["app_ids"], json!(["A"]));

    let next = scope(ScopeMode::Exclude, &["B", "gone"]);
    for (candidate, expected, reason) in [
        (next.clone(), revision, "refresh the scope"),
        (
            scope(ScopeMode::Only, &[]),
            applied.revision,
            "Select at least one",
        ),
        (
            scope(ScopeMode::Exclude, &["unknown"]),
            applied.revision,
            "could not be verified",
        ),
    ] {
        let error = engine
            .apply_application_capture(change(candidate, expected))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains(reason), "{error:#}");
        assert_eq!(state(&engine).snapshot, applied);
    }

    for reason in [
        "authorization denied",
        "failed after installing",
        "receipt did not match",
    ] {
        {
            let mut native = native.lock().unwrap();
            match reason {
                "authorization denied" => native.deny_authorization = true,
                "failed after installing" => native.fail_activation = true,
                _ => native.wrong_receipt = true,
            }
        }
        let error = engine
            .apply_application_capture(change(next.clone(), applied.revision))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains(reason), "{error:#}");
        assert_eq!(state(&engine).snapshot, applied);
        assert_eq!(state(&engine).applied_revision, Some(applied.revision));
        assert_eq!(std::fs::read(&path).unwrap(), persisted);
        assert_eq!(native.lock().unwrap().owned, 1);
    }

    #[cfg(windows)]
    {
        native.lock().unwrap().deny_commit = Some(path.clone());
        let error = engine
            .apply_application_capture(change(next.clone(), applied.revision))
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("提交配置文件失败"),
            "{error:#}"
        );
        assert_eq!(state(&engine).snapshot, applied);
        assert_eq!(std::fs::read(&path).unwrap(), persisted);
        assert_eq!(native.lock().unwrap().owned, 1);
    }

    {
        let mut native = native.lock().unwrap();
        native.fail_activation = true;
        native.fail_restore = true;
    }
    let error = engine
        .apply_application_capture(change(next.clone(), applied.revision))
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("runtime recovery: Err"),
        "{error:#}"
    );
    let stopped = state(&engine);
    assert_eq!(stopped.snapshot.saved, applied.saved);
    assert_eq!(stopped.snapshot.revision, applied.revision);
    assert_eq!(stopped.snapshot.applied, None);
    assert_eq!(stopped.applied_revision, None);
    assert_eq!(stopped.status, CaptureStatus::Stopped);
    assert_eq!(std::fs::read(&path).unwrap(), persisted);
    assert_eq!(native.lock().unwrap().owned, 0);

    let verified = engine
        .apply_application_capture(change(next.clone(), applied.revision))
        .await
        .unwrap();
    assert_eq!(verified.saved, next);
    assert_eq!(verified.applied, Some(scope(ScopeMode::Exclude, &["B"])));
    assert_eq!(verified.revision, applied.revision + 1);
    assert_eq!(state(&engine).applied_revision, Some(verified.revision));
}

#[cfg(windows)]
#[tokio::test]
async fn application_capture_legacy_off_releases_owned_resources() {
    let (_root, mut engine, id) = fixture();
    attach_with(&mut engine, &id, "rule", false).await;
    let native = native_adapter(&mut engine);
    let revision = state(&engine).snapshot.revision;
    let selected = scope(ScopeMode::Only, &["A"]);
    engine.select_proxy_mode(ProxyMode::System).await.unwrap();
    assert!(crate::proxy::Backend::system_enabled(&engine).unwrap());
    native.lock().unwrap().fail_activation = true;
    assert!(
        engine
            .apply_application_capture(change(selected.clone(), revision + 1))
            .await
            .is_err()
    );
    assert!(crate::proxy::Backend::system_enabled(&engine).unwrap());
    assert_eq!(native.lock().unwrap().owned, 0);
    let applied = engine
        .apply_application_capture(change(selected.clone(), revision + 1))
        .await
        .unwrap();
    assert!(!crate::proxy::Backend::system_enabled(&engine).unwrap());
    assert!(!crate::proxy::Backend::tun_enabled(&engine).await.unwrap());

    let store = engine.store.clone();
    let owner = Arc::new(tokio::sync::Mutex::new(engine));
    serve(&owner, Owner::Daemon).await.unwrap();
    let remote = Remote::discover(&store, Duration::from_secs(5))
        .unwrap()
        .unwrap();
    let old_off: Command = serde_json::from_str(r#"{"command":"proxy","mode":"off"}"#).unwrap();
    let _: Value = remote.request(old_off).await.unwrap();
    let current: Meta = remote.request(Command::Meta).await.unwrap();
    let current = current.application_capture.unwrap();
    assert_eq!(current.snapshot.saved, selected);
    assert_eq!(current.snapshot.applied, None);
    assert_eq!(current.snapshot.revision, applied.revision + 1);
    assert!(!current.selected);
    assert_eq!(native.lock().unwrap().owned, 0);

    let _: CaptureSnapshot = remote
        .request(Command::ApplicationCapture {
            change: change(selected.clone(), current.snapshot.revision),
        })
        .await
        .unwrap();
    native.lock().unwrap().deny_authorization = true;
    let old_sys: Command = serde_json::from_str(r#"{"command":"proxy","mode":"system"}"#).unwrap();
    let _: Value = remote.request(old_sys).await.unwrap();
    {
        let engine = owner.lock().await;
        assert!(crate::proxy::Backend::system_enabled(&*engine).unwrap());
        assert_eq!(state(&engine).snapshot.saved, selected);
        assert!(!state(&engine).selected);
    }
    assert_eq!(native.lock().unwrap().owned, 0);

    {
        let mut engine = owner.lock().await;
        native.lock().unwrap().deny_authorization = false;
        engine.windows_tun = true;
        let revision = state(&engine).snapshot.revision;
        engine
            .apply_application_capture(change(selected.clone(), revision))
            .await
            .unwrap();
        engine.select_proxy_mode(ProxyMode::Tun).await.unwrap();
        assert!(crate::proxy::Backend::tun_enabled(&*engine).await.unwrap());
        assert!(!crate::proxy::Backend::system_enabled(&*engine).unwrap());
        assert_eq!(native.lock().unwrap().owned, 0);
        let revision = state(&engine).snapshot.revision;
        engine
            .apply_application_capture(change(selected, revision))
            .await
            .unwrap();
        assert!(!crate::proxy::Backend::tun_enabled(&*engine).await.unwrap());
        assert_eq!(native.lock().unwrap().owned, 1);
        // The fixture's controller listener is external to the owner.
        engine.windows_tun = false;
    }

    let old_stop: Command = serde_json::from_str(r#"{"command":"stop"}"#).unwrap();
    let _: Value = remote.request(old_stop).await.unwrap();
    assert_eq!(native.lock().unwrap().owned, 0);
}

#[tokio::test]
async fn application_capture_owner_fences_other_windows_and_crashed_sessions() {
    let (_root, mut engine, id) = fixture();
    attach_with(&mut engine, &id, "rule", false).await;
    let native = native_adapter(&mut engine);
    let store = engine.store.clone();
    let owner = Arc::new(tokio::sync::Mutex::new(engine));
    serve(&owner, Owner::Daemon).await.unwrap();
    let connect = || {
        Remote::discover(&store, Duration::from_secs(5))
            .unwrap()
            .unwrap()
    };
    let first = connect();
    let second = connect();
    let both: Meta = first.request(Command::Meta).await.unwrap();
    let revision = both.application_capture.unwrap().snapshot.revision;
    let command = |id| Command::ApplicationCapture {
        change: change(scope(ScopeMode::Only, &[id]), revision),
    };
    let (a, b) = tokio::join!(
        first.request::<CaptureSnapshot>(command("A")),
        second.request::<CaptureSnapshot>(command("B")),
    );
    let (accepted, rejected) = match (a, b) {
        (Ok(accepted), Err(rejected)) | (Err(rejected), Ok(accepted)) => (accepted, rejected),
        result => panic!("expected one capture update, got {result:?}"),
    };
    assert!(format!("{rejected:#}").contains("refresh the scope"));
    assert_eq!(accepted.revision, revision + 1);
    let old: Meta = first.request(Command::Meta).await.unwrap();
    let previous_capture = old.application_capture.unwrap();
    let expected = serde_json::to_value(&old.settings).unwrap();
    let mut older_settings = expected.clone();
    older_settings["dark"] = json!(!old.settings.dark);
    older_settings["application_capture"] = json!({"scope":{"mode":"all"}});
    let old_write: Command = serde_json::from_value(json!({
        "command":"settings", "settings":older_settings, "expected":expected,
    }))
    .unwrap();
    let _: Value = second.request(old_write).await.unwrap();
    let updated: Meta = second.request(Command::Meta).await.unwrap();
    assert_ne!(updated.settings.dark, old.settings.dark);
    assert_eq!(updated.application_capture.unwrap(), previous_capture);

    let mut generic = updated.settings.clone();
    generic.proxy_mode = ProxyMode::System;
    assert!(
        second
            .request::<Value>(Command::Settings {
                settings: generic,
                expected: None,
            })
            .await
            .is_err()
    );

    native.lock().unwrap().active = None;
    let stopped: Meta = second.request(Command::Meta).await.unwrap();
    let stopped = stopped.application_capture.unwrap();
    assert_eq!(stopped.snapshot.saved, accepted.saved);
    assert_eq!(stopped.snapshot.applied, None);
    assert_eq!(stopped.applied_revision, None);
    assert_eq!(stopped.snapshot.revision, accepted.revision + 1);
    assert_eq!(native.lock().unwrap().owned, 0);
    assert!(
        first
            .request::<CaptureSnapshot>(Command::ApplicationCapture {
                change: change(accepted.saved.clone(), accepted.revision)
            })
            .await
            .is_err()
    );

    drop(owner);
    let mut reopened = test_support::fixture(store.clone());
    reopened.settings = store.read_settings().unwrap();
    reopened.capture = crate::engine::application_capture::Capture::load(&store).unwrap();
    let reopened_native = native_adapter(&mut reopened);
    assert_eq!(state(&reopened).snapshot.saved, accepted.saved);
    assert_eq!(state(&reopened).snapshot.applied, None);
    assert_ne!(
        state(&reopened).snapshot.revision,
        stopped.snapshot.revision
    );
    let failed = reopened
        .apply_application_capture(change(accepted.saved.clone(), stopped.snapshot.revision))
        .await
        .unwrap_err();
    assert!(format!("{failed:#}").contains("refresh the scope"));
    let now = state(&reopened).snapshot.revision;
    let pending = reopened
        .apply_application_capture(change(scope(ScopeMode::Only, &["A"]), now))
        .await
        .unwrap();
    assert_eq!(pending.applied, None);
    assert_eq!(pending.revision, now + 1);
    assert_eq!(reopened_native.lock().unwrap().owned, 0);
    attach_with(&mut reopened, &id, "rule", false).await;
    reopened.restore_proxy_mode().await.unwrap();
    assert_eq!(state(&reopened).snapshot.applied, Some(pending.saved));
    assert_eq!(state(&reopened).applied_revision, Some(pending.revision));
    assert_eq!(reopened_native.lock().unwrap().owned, 1);
    drop(reopened);
    assert_eq!(reopened_native.lock().unwrap().owned, 0);

    // An older executable can still save its legacy mode. A subsequent
    // explicit Off must also clear the dormant application selection.
    let mut legacy = store.read_settings().unwrap();
    legacy.proxy_mode = ProxyMode::System;
    store.save_settings(&legacy).unwrap();
    let mut switched = test_support::fixture(store.clone());
    switched.settings = legacy;
    switched.capture = crate::engine::application_capture::Capture::load(&store).unwrap();
    assert!(!state(&switched).selected);
    switched.select_proxy_mode(ProxyMode::Off).await.unwrap();
    switched.capture = crate::engine::application_capture::Capture::load(&store).unwrap();
    assert!(!state(&switched).selected);
    assert_eq!(
        state(&switched).snapshot.saved,
        scope(ScopeMode::Only, &["A"])
    );
}

#[cfg(windows)]
#[tokio::test]
async fn application_capture_protection_pauses_and_restores_the_original_scope() {
    use crate::claude_check::protection::{Previous, Protection};

    let (_root, mut engine, id) = fixture();
    attach_with(&mut engine, &id, "rule", false).await;
    engine.windows_tun = true;
    let native = native_adapter(&mut engine);
    let chosen = scope(ScopeMode::Only, &["A"]);
    let revision = state(&engine).snapshot.revision;
    let original = engine
        .apply_application_capture(change(chosen.clone(), revision))
        .await
        .unwrap();
    let protection = Protection::new(
        id,
        "node".into(),
        Previous {
            mode: "rule".into(),
            proxy_mode: ProxyMode::Off,
            selectors: vec![],
        },
    );
    engine
        .apply_claude_protection(Some(Arc::new(protection)), None)
        .await
        .unwrap();
    engine.protection_guard = None;
    assert!(crate::proxy::Backend::tun_enabled(&engine).await.unwrap());
    assert_eq!(native.lock().unwrap().owned, 0);
    assert_eq!(state(&engine).status, CaptureStatus::Protected);
    assert_eq!(state(&engine).snapshot.saved, chosen);
    assert!(
        engine
            .apply_application_capture(change(scope(ScopeMode::All, &[]), original.revision))
            .await
            .is_err()
    );

    engine.claude_protection(false).await.unwrap();
    assert_eq!(state(&engine).snapshot, original);
    assert_eq!(state(&engine).applied_revision, Some(original.revision));
    assert!(!crate::proxy::Backend::tun_enabled(&engine).await.unwrap());
    assert_eq!(native.lock().unwrap().owned, 1);
}
