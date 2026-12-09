use crate::core::{CoreAbi, NativeCore};
use crate::profile::prepare_saved_for_core;
use crate::receipt::{Lease, Phase, read_receipt, reserve, retire};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

#[derive(Clone, Copy, PartialEq)]
enum Failure {
    None,
    EarlyExit,
    Auth,
    Config,
    Apply,
    Attach,
}

struct Descriptor(Arc<Mutex<Vec<&'static str>>>, &'static str);

impl Drop for Descriptor {
    fn drop(&mut self) {
        self.0.lock().unwrap().push(self.1);
    }
}

struct Boundary {
    failure: Failure,
    actions: Arc<Mutex<Vec<&'static str>>>,
    duplicate: Mutex<Option<Descriptor>>,
    stop_count: AtomicUsize,
}

fn frame(stream: &mut TcpStream, bytes: &[u8]) -> Result<()> {
    stream.write_all(&(bytes.len() as u32).to_le_bytes())?;
    stream.write_all(bytes)?;
    Ok(())
}

impl CoreAbi for Boundary {
    fn run(&self, settings: &str, _: &AtomicBool) -> Result<()> {
        self.actions.lock().unwrap().push("run");
        if self.failure == Failure::EarlyExit {
            bail!("core could not initialize");
        }
        let settings: Value = serde_json::from_str(settings)?;
        let mut stream = TcpStream::connect(settings["address"].as_str().unwrap())?;
        let token = settings["token"].as_str().unwrap();
        if self.failure == Failure::Auth {
            frame(&mut stream, &[b'b'; 64])?;
            return Ok(());
        }
        frame(&mut stream, token.as_bytes())?;
        let mut length = [0; 4];
        while stream.read_exact(&mut length).is_ok() {
            let mut body = vec![0; u32::from_le_bytes(length) as usize];
            stream.read_exact(&mut body)?;
            let call: Value = serde_json::from_slice(&body)?;
            let result = match call["method"].as_str().unwrap() {
                "initClash" | "startListener" => json!(true),
                method
                    if (method == "validateConfig" && self.failure == Failure::Config)
                        || (method == "setupConfig" && self.failure == Failure::Apply) =>
                {
                    frame(
                        &mut stream,
                        &serde_json::to_vec(
                            &json!({"id":call["id"],"error":{"code":"invalid_config"}}),
                        )?,
                    )?;
                    continue;
                }
                "validateConfig" | "setupConfig" => json!(""),
                _ => panic!("unexpected method"),
            };
            // An event and an unrelated response must not acknowledge this request.
            frame(&mut stream, br#"{"events":[{"type":"log"}]}"#)?;
            frame(&mut stream, br#"{"id":"unrelated","result":false}"#)?;
            frame(
                &mut stream,
                &serde_json::to_vec(&json!({"id":call["id"],"result":result}))?,
            )?;
        }
        self.actions.lock().unwrap().push("exit");
        Ok(())
    }

    fn start_tun(&self, _: i32, _: &str, _: Option<&str>) -> Result<()> {
        self.actions.lock().unwrap().push("attach");
        let dup = Descriptor(self.actions.clone(), "duplicate closed");
        if self.failure == Failure::Attach {
            bail!("unable to attach");
        }
        *self.duplicate.lock().unwrap() = Some(dup);
        Ok(())
    }

    fn stop_tun(&self) {
        self.duplicate.lock().unwrap().take();
    }

    fn stop_core(&self) {
        self.stop_count.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn harmony_core_lifecycle_does_not_leak_tun() {
    let root = tempfile::tempdir().unwrap();
    let prepared = root.path().join("prepared.yaml");
    std::fs::write(&prepared, "rules: [MATCH,DIRECT]\n").unwrap();
    for (failure, protected, create, expected) in [
        (Failure::None, false, true, vec![]),
        (Failure::EarlyExit, true, true, vec!["run"]),
        (Failure::Auth, true, true, vec!["run"]),
        (Failure::Config, true, true, vec!["run", "exit"]),
        (Failure::Apply, true, true, vec!["run", "exit"]),
        (Failure::None, true, false, vec!["run", "exit"]),
        (
            Failure::Attach,
            true,
            true,
            vec![
                "run",
                "attach",
                "duplicate closed",
                "original closed",
                "exit",
            ],
        ),
        (
            Failure::None,
            true,
            true,
            vec![
                "run",
                "attach",
                "duplicate closed",
                "original closed",
                "exit",
            ],
        ),
    ] {
        let actions = Arc::new(Mutex::new(Vec::new()));
        let abi = Arc::new(Boundary {
            failure,
            actions: actions.clone(),
            duplicate: Mutex::new(None),
            stop_count: AtomicUsize::new(0),
        });
        let mut core = NativeCore::new(abi.clone(), Arc::new(AtomicBool::new(false)));
        let ready = (|| -> Result<()> {
            core.connect(root.path(), &"a".repeat(64), protected)?;
            core.validate_config(&prepared)?;
            core.apply_config("rules: [MATCH,DIRECT]\n")?;
            if !create {
                bail!("system could not create the interface")
            }
            core.start_tun(
                Descriptor(actions.clone(), "original closed"),
                42,
                "{}",
                None,
            )?;
            Ok(())
        })();
        assert_eq!(
            ready.is_ok(),
            protected && create && failure == Failure::None
        );
        core.stop_tun();
        core.request_stop();
        core.stop_core();
        core.stop_tun();
        core.stop_core();
        assert_eq!(*actions.lock().unwrap(), expected);
        assert_eq!(
            abi.stop_count.load(Ordering::Relaxed),
            usize::from(protected)
        );
    }
}

#[test]
fn harmony_core_receipt_requires_a_live_generation() {
    let root = tempfile::tempdir().unwrap();
    let first = "a".repeat(32);
    let next = "b".repeat(32);
    assert!(Lease::begin(root.path(), &first).is_err());
    reserve(root.path(), &first, Default::default()).unwrap();
    let requested = read_receipt(root.path()).unwrap().unwrap();
    assert_eq!(requested.generation, first);
    assert_eq!(requested.phase, Phase::Requested);
    let mut lease = Lease::begin(root.path(), &first).unwrap();
    assert_eq!(lease.phase(), Phase::Starting);
    lease.publish(Phase::Ready).unwrap();
    let active = read_receipt(root.path()).unwrap().unwrap();
    assert_eq!(active.generation, first);
    assert_eq!(active.phase, Phase::Ready);
    assert!(Lease::begin(root.path(), &next).is_err());
    assert!(reserve(root.path(), &next, Default::default()).is_err());
    assert!(retire(root.path(), &first, true).is_err());
    assert!(retire(root.path(), &first, false).is_err());

    // Simulate losing the extension process before it publishes a stopped receipt.
    drop(lease);
    let lost = read_receipt(root.path()).unwrap().unwrap();
    assert_eq!(lost.generation, first);
    assert_eq!(lost.phase, Phase::Failed);
    assert!(Lease::begin(root.path(), &first).is_err());
    assert!(reserve(root.path(), &next, Default::default()).is_err());
    retire(root.path(), &first, false).unwrap();

    reserve(root.path(), &next, Default::default()).unwrap();
    let mut lease = Lease::begin(root.path(), &next).unwrap();
    lease.publish(Phase::Stopping).unwrap();
    assert!(lease.publish(Phase::Ready).is_err());
    lease.publish(Phase::Stopped).unwrap();
    drop(lease);
    let stopped = read_receipt(root.path()).unwrap().unwrap();
    assert_eq!(stopped.generation, next);
    assert_eq!(stopped.phase, Phase::Stopped);
}

#[test]
fn harmony_core_retired_request_cannot_start_after_timeout() {
    let root = tempfile::tempdir().unwrap();
    let first = "a".repeat(32);
    let next = "b".repeat(32);
    reserve(root.path(), &first, Default::default()).unwrap();
    retire(root.path(), &first, true).unwrap();
    assert!(Lease::begin(root.path(), &first).is_err());
    assert!(reserve(root.path(), &next, Default::default()).is_err());

    retire(root.path(), &first, false).unwrap();
    reserve(root.path(), &next, Default::default()).unwrap();
    assert!(Lease::begin(root.path(), &first).is_err());
    assert!(retire(root.path(), &first, false).is_err());
    assert_eq!(
        Lease::begin(root.path(), &next).unwrap().phase(),
        Phase::Starting
    );
}

#[test]
fn harmony_core_prepared_profile_uses_only_private_control() {
    let root = tempfile::tempdir().unwrap();
    let profiles = root.path().join("profiles");
    std::fs::create_dir(&profiles).unwrap();
    std::fs::write(profiles.join("imported.yaml"), "proxies: []\nrule-providers:\n  TRUE: {type: inline, behavior: domain, payload: [example.invalid]}\nrules: ['RULE-SET,TRUE,DIRECT', 'MATCH,REJECT']\n").unwrap();
    let (prepared, _) = prepare_saved_for_core(root.path()).unwrap();
    let document: Value = yaml_serde::from_str(&prepared).unwrap();
    assert!(document["external-controller"].is_null());
    assert!(document["secret"].is_null());
    assert_eq!(document["mixed-port"], 0);
    assert_eq!(document["dns"]["listen"], "127.0.0.1:0");
    assert!(document["dns"]["ipv6-timeout"].is_null());
    assert_eq!(document["rules"][0], "RULE-SET,TRUE,DIRECT");
    assert_eq!(document["rule-providers"]["TRUE"]["type"], "inline");

    for timeout in [100, 250] {
        let raw = format!("proxies: []\ndns: {{ipv6-timeout: {timeout}}}\n");
        let path = profiles.join("imported.yaml");
        std::fs::write(&path, &raw).unwrap();
        let (prepared, _) = prepare_saved_for_core(root.path()).unwrap();
        let document: Value = yaml_serde::from_str(&prepared).unwrap();
        assert_eq!(document["dns"]["ipv6-timeout"].as_u64(), Some(timeout));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
    }
}
