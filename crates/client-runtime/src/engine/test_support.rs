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
        #[cfg(windows)]
        windows_tun: false,
        #[cfg(windows)]
        windows_capture_launch: None,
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
        protection_guard: None,
        _instance_lock: None,
        remote: None,
        remote_running: false,
        remote_desktop_documents: false,
        runtime_receipt: Default::default(),
        capture: Default::default(),
        test_desktop: None,
        control_server: None,
        external_logs_until: None,
        view_revision: 0,
        network_monitor: Default::default(),
    }
}

pub(super) struct DesktopController {
    pub qualified: bool,
    pub running: Option<bool>,
    #[cfg(target_os = "linux")]
    pub start: Option<fn(&mut Engine) -> Result<()>>,
    pub system_proxy: Mutex<DesktopSystemProxy>,
    pub validate: fn(&str) -> Result<()>,
}

#[derive(Default)]
pub(super) struct DesktopSystemProxy {
    pub enabled: bool,
    pub reject_next_enable: bool,
    #[cfg(windows)]
    pub block_settings_commit: bool,
    #[cfg(windows)]
    settings_guard: Option<std::fs::File>,
}

impl DesktopSystemProxy {
    pub fn set(&mut self, enabled: bool, _store: &Store) -> Result<()> {
        self.enabled = enabled;
        if enabled && std::mem::take(&mut self.reject_next_enable) {
            bail!("fixture rejected system proxy acquisition after enabling");
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
            self.settings_guard = if enabled && self.block_settings_commit {
                Some(
                    std::fs::OpenOptions::new()
                        .read(true)
                        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                        .open(_store.root.join("settings.json"))?,
                )
            } else {
                None
            };
        }
        Ok(())
    }
}
