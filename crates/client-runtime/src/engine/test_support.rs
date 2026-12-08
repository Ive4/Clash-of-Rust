use super::*;

pub(crate) fn fixture(store: Store) -> Engine {
    let settings = Settings::default();
    Engine {
        store,
        api: Api::new(&settings).unwrap(),
        settings,
        profiles: Vec::new(),
        geo_manifest: GeoManifest {
            version: "fixture".into(),
            updated: 0,
            installed_at: None,
            files: Vec::new(),
        },
        geo_updates: Default::default(),
        app_updates: Default::default(),
        subscription_updates: Default::default(),
        unreachable_recovery: Default::default(),
        subscription_failure: None,
        subscription_failure_revision: 0,
        resources: PathBuf::new(),
        child: None,
        pac_server: Mutex::default(),
        pac_state: Default::default(),
        #[cfg(windows)]
        windows_tun: false,
        #[cfg(target_os = "macos")]
        mac_tun: None,
        #[cfg(target_os = "macos")]
        retained_startup_proxy: false,
        #[cfg(target_os = "macos")]
        mac_dns_error: None,
        logs: Arc::new(Mutex::new(VecDeque::new())),
        readers: Vec::new(),
        log_pump: None,
        last_totals: None,
        version: String::new(),
        node_root: Mutex::new(None),
        rule_shortcut_cache: None,
        private_rule_sets: None,
        restore: Default::default(),
        extension_preview: None,
        backup_transfers: Default::default(),
        protection_guard: None,
        _instance_lock: None,
        remote: None,
        remote_running: false,
        control_server: None,
        external_logs_until: None,
        view_revision: 0,
        request_diagnostics: Default::default(),
        network_monitor: Default::default(),
    }
}

pub(crate) fn own_diagnostics_fixture_process(engine: &mut Engine, test: &str) {
    let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
    #[cfg(windows)]
    command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    engine.child = Some(
        command
            .args(["--exact", "--ignored", test])
            .kill_on_drop(true)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
}

#[cfg(target_os = "macos")]
pub(crate) async fn stop_diagnostics_fixture_process(engine: &mut Engine) {
    // Stop the fixture without asking the privileged helper to restore system DNS.
    engine.child.take().unwrap().kill().await.unwrap();
    engine.reset_request_diagnostics();
}
