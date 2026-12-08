//! OS-specific integration stays behind this module. Linux GUI/core code is identical.
use crate::config::atomic_write;
use crate::proxy::ProxyMode;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub mod host_network;
pub mod memory;
pub(crate) mod network;
pub use network::{HostInfo, host_info};
pub mod notification;
mod proxy_state;
pub use proxy_state::{ProxyState, ProxyValue};
// Exercise the Mac preference semantics on all desktop CI hosts as pure logic.
#[cfg(all(test, not(target_os = "macos")))]
#[path = "macos/proxy_preferences.rs"]
mod macos_proxy_preferences;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Journal {
    original: ProxyState,
    owned: ProxyState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pac_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_pac: Option<PreviousPac>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PreviousPac {
    url: String,
    owned: ProxyState,
}

enum ProxyConfig<'a> {
    Manual(u16),
    Pac(&'a str),
}

#[cfg(target_os = "linux")]
#[path = "linux/cli_service.rs"]
pub mod cli_service;
#[cfg(target_os = "linux")]
#[path = "linux/desktop.rs"]
mod desktop;
#[cfg(target_os = "linux")]
#[path = "linux/gio.rs"]
mod gio;
#[cfg(target_os = "linux")]
#[path = "linux/kde.rs"]
mod kde;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
#[path = "linux/startup.rs"]
mod linux_startup;
#[cfg(target_os = "linux")]
#[path = "linux/tun/mod.rs"]
mod linux_tun;
#[cfg(windows)]
#[path = "windows/autostart.rs"]
mod windows_autostart;
#[cfg(target_os = "linux")]
pub use linux_tun::{
    authorize_tun, authorize_tun_for_user, authorize_tun_terminal, check_tun_environment,
    core_has_tun_permissions, core_launcher, tun_helper_main,
};
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
#[path = "windows/process.rs"]
mod windows_process;
#[cfg(windows)]
pub use windows_process::{BackgroundChild, spawn as spawn_background_console};
#[cfg(windows)]
#[path = "windows/service/mod.rs"]
pub mod windows_service;
#[cfg(target_os = "linux")]
use linux as native;
#[cfg(target_os = "macos")]
use macos as native;
#[cfg(windows)]
use windows as native;

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod native {
    use super::*;
    pub fn read() -> Result<ProxyState> {
        bail!("当前平台尚未实现系统代理")
    }
    pub fn desired(_: u16) -> ProxyState {
        ProxyState::new()
    }
    pub fn read_pac() -> Result<ProxyState> {
        read()
    }
    pub fn desired_pac(_: &str) -> ProxyState {
        ProxyState::new()
    }
    pub fn write(_: &ProxyState) -> Result<()> {
        bail!("当前平台尚未实现系统代理")
    }
    pub fn description() -> &'static str {
        "当前平台系统代理暂不支持"
    }
}

pub fn description() -> &'static str {
    native::description()
}

pub fn network_helper_log() -> Option<std::path::PathBuf> {
    #[cfg(target_os = "macos")]
    {
        Some(macos::service::diagnostic_log_path())
    }
    #[cfg(not(target_os = "macos"))]
    None
}

/// Configure Linux GUI integration before any other initialization.
///
/// # Safety
/// Must be called before the process starts threads or libraries that read
/// environment variables concurrently.
#[cfg(target_os = "linux")]
pub unsafe fn initialize_desktop() {
    unsafe { desktop::initialize() }
}

#[cfg(target_os = "linux")]
pub fn ensure_tray_available() -> Result<()> {
    gio::ensure_tray_available()
}
#[cfg(target_os = "linux")]
pub fn desktop_startup_diagnostics() -> serde_json::Value {
    serde_json::json!({"autostart":linux_startup::diagnostics(),"tray_bus":gio::tray_diagnostics()})
}
#[cfg(target_os = "linux")]
pub fn migrate_autostart() {
    let _ = linux_startup::migrate();
}
#[cfg(windows)]
pub fn ensure_tray_available() -> Result<()> {
    windows::ensure_tray_available()
}

/// A session-wide marker prevents duplicate GUI instances and coordinates shutdown.
#[cfg(windows)]
pub struct ApplicationGuard(*mut std::ffi::c_void);
#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateMutexW(
        attributes: *mut std::ffi::c_void,
        owner: i32,
        name: *const u16,
    ) -> *mut std::ffi::c_void;
    fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    fn OpenMutexW(access: u32, inherit: i32, name: *const u16) -> *mut std::ffi::c_void;
    fn GetLastError() -> u32;
}
#[cfg(windows)]
pub fn application_guard() -> Result<Option<ApplicationGuard>> {
    let name: Vec<u16> = "Local\\ClashOfRust.Desktop"
        .encode_utf16()
        .chain([0])
        .collect();
    let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr()) };
    if handle.is_null() {
        if unsafe { GetLastError() } == 5 {
            // CreateMutex requests full access, which a normal launch may not
            // have on the elevated TUN instance's mutex. Read access suffices.
            let existing = unsafe { OpenMutexW(0x100000, 0, name.as_ptr()) };
            if !existing.is_null() {
                unsafe {
                    CloseHandle(existing);
                }
                return Ok(None);
            }
        }
        return Err(std::io::Error::last_os_error()).context("创建桌面单实例锁失败");
    }
    if unsafe { GetLastError() } == 183 {
        unsafe {
            CloseHandle(handle);
        }
        return Ok(None);
    }
    let guard = ApplicationGuard(handle);
    windows::initialize_events().context("初始化桌面控制事件失败")?;
    Ok(Some(guard))
}
#[cfg(windows)]
impl Drop for ApplicationGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}
#[cfg(not(windows))]
pub fn application_guard() {}

#[cfg(all(test, windows))]
mod application_guard_tests {
    use super::*;

    #[test]
    fn ordinary_user_can_initialize_desktop_control() {
        let guard = application_guard()
            .unwrap_or_else(|error| panic!("{error:#}"))
            .expect("test desktop must not have an existing GUI");
        assert!(application_guard().unwrap().is_none());
        drop(guard);
    }
}

pub fn autostart_enabled() -> Result<bool> {
    native::autostart_enabled()
}
#[cfg(windows)]
pub fn headless_startup(
    data: &Path,
    resources: Option<&Path>,
    enabled: Option<bool>,
) -> Result<bool> {
    let backend = windows_autostart::Backend::headless(data, resources)?;
    if let Some(enabled) = enabled {
        backend.set(enabled)?;
    }
    backend.enabled()
}
/// The ordinary autostart/update target remains the desktop executable even
/// when requested from its sibling console program. Headless startup is separate.
pub fn autostart_executable() -> Result<std::path::PathBuf> {
    let executable = std::env::current_exe()?;
    if executable.file_stem().is_some_and(|name| name == "cor") {
        let gui = executable.with_file_name(if cfg!(windows) {
            "clash-of-rust.exe"
        } else {
            "clash-of-rust"
        });
        if gui.is_file() {
            return Ok(gui);
        }
    }
    Ok(executable)
}
pub fn set_autostart(enabled: bool) -> Result<()> {
    native::set_autostart(enabled)
}
pub fn open_directory(path: &Path) -> Result<()> {
    native::open_directory(path)
}
pub fn open_text_editor(path: &Path) -> Result<()> {
    native::open_text_editor(path)
}
pub fn open_url(url: &str) -> Result<()> {
    let parsed = reqwest::Url::parse(url)?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() || url.contains('\0') {
        bail!("网页地址无效");
    }
    native::open_url(url)
}
/// Only the short-lived region diagnostic receiver may open an HTTP URL.
pub fn open_diagnostic(url: &str) -> Result<()> {
    crate::claude_check::browser::validate_submit_url(&format!("{url}report"))?;
    native::open_url(url)
}
pub fn configured_proxy(scheme: &str) -> Result<Option<String>> {
    native::configured_proxy(scheme)
}
#[cfg(windows)]
pub fn is_elevated() -> bool {
    windows::is_elevated()
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn is_elevated() -> bool {
    unsafe { libc::geteuid() == 0 }
}
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn is_elevated() -> bool {
    false
}
#[cfg(windows)]
pub use windows::{autostart_helper_main, migrate_autostart};
#[cfg(windows)]
pub use windows::{
    installed_executable, launch_after_install, launch_update_installer, restart_after_update,
};
#[cfg(windows)]
pub fn exit_requested() -> bool {
    windows::exit_requested()
}
#[cfg(not(windows))]
pub fn exit_requested() -> bool {
    false
}
#[cfg(windows)]
pub fn show_requested() -> bool {
    windows::show_requested()
}
#[cfg(windows)]
pub fn show_existing() {
    windows::signal_show();
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn show_requested() -> bool {
    native::show_requested()
}
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn show_requested() -> bool {
    false
}

pub(crate) fn ensure_system_proxy_supported() -> Result<()> {
    #[cfg(target_os = "linux")]
    native::ensure_system_proxy_supported()?;
    Ok(())
}

fn read_proxy(pac: bool) -> Result<ProxyState> {
    #[cfg(not(target_os = "macos"))]
    if pac {
        return native::read_pac();
    }
    #[cfg(target_os = "macos")]
    let _ = pac;
    native::read()
}

pub fn enable(journal_path: &Path, port: u16) -> Result<()> {
    enable_config(journal_path, ProxyConfig::Manual(port))
}

pub(crate) fn enable_pac(journal_path: &Path, url: &str) -> Result<()> {
    enable_config(journal_path, ProxyConfig::Pac(url))
}

fn enable_config(journal_path: &Path, config: ProxyConfig<'_>) -> Result<()> {
    if matches!(config, ProxyConfig::Manual(0)) {
        bail!("代理端口无效");
    }
    if journal_path.exists() {
        bail!("存在未恢复的系统代理，请先关闭系统代理或重新启动客户端");
    }
    ensure_system_proxy_supported()?;
    let pac_url = match config {
        ProxyConfig::Pac(url) => Some(url.to_owned()),
        ProxyConfig::Manual(_) => None,
    };
    let original = read_proxy(pac_url.is_some())?;
    #[cfg(target_os = "macos")]
    let owned = match config {
        ProxyConfig::Manual(port) => native::desired(&original, port)?,
        ProxyConfig::Pac(url) => native::desired_pac(&original, url)?,
    };
    #[cfg(not(target_os = "macos"))]
    let owned = match config {
        ProxyConfig::Manual(port) => native::desired(port),
        ProxyConfig::Pac(url) => native::desired_pac(url),
    };
    let journal = Journal {
        original,
        owned,
        pac_url,
        previous_pac: None,
    };
    // Persist restoration information before changing any OS setting.
    atomic_write(journal_path, &serde_json::to_vec_pretty(&journal)?)?;
    if let Err(error) = native::write(&journal.owned) {
        if native::write(&journal.original).is_ok() {
            std::fs::remove_file(journal_path)?;
        }
        return Err(error.context("系统代理启用失败，已尝试恢复原设置"));
    }
    if !owns(&read_proxy(journal.pac_url.is_some())?, &journal.owned)? {
        bail!("系统代理设置未生效，恢复记录已保留");
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn auxiliary_key(key: &str) -> bool {
    matches!(
        key,
        "ProxyOverride"
            | "org.gnome.system.proxy|ignore-hosts"
            | "kde|NoProxyFor"
            | "kde|ReversedException"
    )
}

#[cfg(not(target_os = "macos"))]
fn same_route_value(
    key: &str,
    current: Option<&Option<ProxyValue>>,
    owned: Option<&Option<ProxyValue>>,
) -> bool {
    if key == "AutoConfigURL" {
        let disabled = |value: Option<&Option<ProxyValue>>| {
            matches!(value, Some(None))
                || matches!(value, Some(Some(ProxyValue::Text(text))) if text.is_empty())
        };
        if disabled(current) && disabled(owned) {
            return true;
        }
    }
    current == owned
}

fn owns(current: &ProxyState, owned: &ProxyState) -> Result<bool> {
    #[cfg(target_os = "macos")]
    {
        native::matches_managed(current, owned)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let owned_matches = !owned.is_empty()
            && owned.keys().any(|key| !auxiliary_key(key))
            && current.len() == owned.len()
            && owned.iter().all(|(key, value)| {
                current.contains_key(key)
                    && (auxiliary_key(key) || same_route_value(key, current.get(key), Some(value)))
            });
        #[cfg(target_os = "linux")]
        {
            Ok(owned_matches || linux::owns_legacy(current, owned))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(owned_matches)
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn restoration(current: &ProxyState, journal: &Journal) -> Result<ProxyState> {
    let owned = if owns(current, &journal.owned)? {
        &journal.owned
    } else if let Some(previous) = &journal.previous_pac
        && owns(current, &previous.owned)?
    {
        &previous.owned
    } else {
        return Ok(ProxyState::new());
    };
    Ok(journal
        .original
        .iter()
        .filter(|(key, _)| owned.contains_key(*key) && current.get(*key) == owned.get(*key))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect())
}

/// Restore our routing settings while preserving later user changes.
pub fn restore(journal_path: &Path) -> Result<bool> {
    if !journal_path.exists() {
        return Ok(false);
    }
    let journal: Journal =
        serde_json::from_slice(&std::fs::read(journal_path)?).context("代理恢复记录损坏")?;
    #[cfg(target_os = "macos")]
    let restored = native::restore_write(
        &journal.original,
        &journal.owned,
        journal
            .previous_pac
            .as_ref()
            .map(|previous| &previous.owned),
    )?;
    #[cfg(not(target_os = "macos"))]
    let restored = {
        let patch = restoration(&read_proxy(journal.pac_url.is_some())?, &journal)?;
        if !patch.is_empty() {
            native::write(&patch)?;
        }
        !patch.is_empty()
    };
    if journal.pac_url.is_some() {
        let current = read_proxy(true)?;
        ensure!(
            matching_pac(&journal, &current)?.is_none()
                && !has_live_pac_url(&journal, &current, None)?,
            "系统仍引用本机 PAC 地址，请先检查系统代理设置"
        );
    }
    std::fs::remove_file(journal_path)?;
    Ok(restored)
}

pub fn is_owned(journal_path: &Path) -> Result<bool> {
    Ok(owned_proxy_mode(journal_path)?.uses_system_proxy())
}

fn read_journal(path: &Path) -> Result<Option<Journal>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(
            serde_json::from_slice(&bytes).context("代理恢复记录损坏")?,
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn matching_pac<'a>(
    journal: &'a Journal,
    current: &ProxyState,
) -> Result<Option<(&'a str, &'a ProxyState)>> {
    if let Some(url) = journal.pac_url.as_deref()
        && owns(current, &journal.owned)?
    {
        return Ok(Some((url, &journal.owned)));
    }
    if let Some(previous) = &journal.previous_pac
        && owns(current, &previous.owned)?
    {
        return Ok(Some((&previous.url, &previous.owned)));
    }
    Ok(None)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PacOwnership {
    Off,
    Owned(String),
    Partial,
}

pub(crate) fn pac_ownership(path: &Path) -> Result<PacOwnership> {
    let Some(journal) = read_journal(path)?.filter(|journal| journal.pac_url.is_some()) else {
        return Ok(PacOwnership::Off);
    };
    let current = read_proxy(true)?;
    let matched = matching_pac(&journal, &current)?;
    let partial = has_live_pac_url(&journal, &current, matched.map(|(url, _)| url))?;
    Ok(match (partial, matched) {
        (true, _) => PacOwnership::Partial,
        (false, Some((url, _))) => PacOwnership::Owned(url.to_owned()),
        (false, None) => PacOwnership::Off,
    })
}

fn has_live_pac_url(journal: &Journal, current: &ProxyState, except: Option<&str>) -> Result<bool> {
    #[cfg(any(windows, target_os = "macos"))]
    for url in [
        journal.pac_url.as_deref(),
        journal
            .previous_pac
            .as_ref()
            .map(|previous| previous.url.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        if except == Some(url) {
            continue;
        }
        #[cfg(windows)]
        let enabled = native::has_enabled_pac_url(current, url);
        #[cfg(target_os = "macos")]
        let enabled = native::has_enabled_pac_url(current, url)?;
        if enabled {
            return Ok(true);
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    let _ = (journal, current, except);
    Ok(false)
}

pub(crate) fn owned_proxy_mode(path: &Path) -> Result<ProxyMode> {
    let Some(journal) = read_journal(path)? else {
        return Ok(ProxyMode::Off);
    };
    if journal.pac_url.is_some() {
        return Ok(if matching_pac(&journal, &read_proxy(true)?)?.is_some() {
            ProxyMode::Pac
        } else {
            ProxyMode::Off
        });
    }
    Ok(if owns(&read_proxy(false)?, &journal.owned)? {
        ProxyMode::System
    } else {
        ProxyMode::Off
    })
}

pub(crate) fn replace_pac(path: &Path, old: &str, new: &str) -> Result<()> {
    replace_pac_with(
        path,
        old,
        new,
        || read_proxy(true),
        |current, owned, url| {
            #[cfg(target_os = "macos")]
            {
                let managed = current
                    .iter()
                    .filter(|(id, _)| owned.contains_key(*id))
                    .map(|(id, value)| (id.clone(), value.clone()))
                    .collect();
                native::desired_pac(&managed, url)
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (current, owned);
                Ok(native::desired_pac(url))
            }
        },
        |state, old, next| {
            #[cfg(target_os = "macos")]
            return native::write_pac_replacement(state, old, next);
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (old, next);
                native::write(state)
            }
        },
    )
}

/// Publish recovery information for both URLs before changing the native URL.
/// The original proxy settings remain the original settings for the whole lease.
fn replace_pac_with(
    path: &Path,
    old: &str,
    new: &str,
    read: impl Fn() -> Result<ProxyState>,
    desired: impl FnOnce(&ProxyState, &ProxyState, &str) -> Result<ProxyState>,
    write: impl Fn(&ProxyState, &ProxyState, &ProxyState) -> Result<()>,
) -> Result<()> {
    let journal = read_journal(path)?.context("PAC 代理恢复记录缺失")?;
    let current = read()?;
    let (url, owned) = matching_pac(&journal, &current)?.context("系统 PAC 已被其他程序修改")?;
    ensure!(url == old, "当前系统 PAC 地址已变化");
    let following = Journal {
        owned: desired(&current, owned, new)?,
        pac_url: Some(new.to_owned()),
        previous_pac: Some(PreviousPac {
            url: old.to_owned(),
            owned: owned.clone(),
        }),
        original: journal.original.clone(),
    };
    atomic_write(path, &serde_json::to_vec_pretty(&following)?)?;

    ensure!(owns(&read()?, owned)?, "系统 PAC 已被其他程序修改");
    let applied = write(&following.owned, owned, &following.owned).and_then(|()| {
        ensure!(owns(&read()?, &following.owned)?, "新版系统 PAC 地址未生效");
        Ok(())
    });
    if let Err(error) = applied {
        let restore = (|| {
            let latest = read()?;
            if owns(&latest, owned)? {
                return Ok(());
            }
            #[cfg(target_os = "macos")]
            let patch = native::pac_replacement_rollback(&latest, &current, &following.owned)?;
            #[cfg(not(target_os = "macos"))]
            let patch = if owns(&latest, &following.owned)? {
                current
            } else {
                ProxyState::new()
            };
            if !patch.is_empty() {
                write(&patch, owned, &following.owned)?;
            }
            ensure!(owns(&read()?, owned)?, "原系统 PAC 地址未完全恢复");
            Ok(())
        })();
        return match restore {
            Ok(()) => Err(error),
            Err(restore) => Err(error.context(format!("恢复原 PAC 地址失败：{restore:#}"))),
        };
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn adopt_owned_proxy(journal_path: &Path) -> Result<()> {
    if !journal_path.exists() {
        return Ok(());
    }
    let journal: Journal = serde_json::from_slice(&std::fs::read(journal_path)?)?;
    let current = native::read()?;
    let matched = if journal.pac_url.is_some() {
        matching_pac(&journal, &current)?.map(|(_, owned)| owned)
    } else if owns(&current, &journal.owned)? {
        Some(&journal.owned)
    } else {
        None
    };
    if let Some(owned) = matched {
        native::service::adopt_proxy(&journal.original, owned)?;
    } else {
        // A restarted helper may already have recovered a stale GUI journal.
        // Still restore surviving owned services before discarding the journal.
        restore(journal_path)?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn adopt_exact_pac(journal_path: &Path, expected: &str) -> Result<()> {
    let journal = read_journal(journal_path)?.context("PAC 代理恢复记录缺失")?;
    let current = native::read()?;
    let (url, owned) = matching_pac(&journal, &current)?.context("系统 PAC 已被其他程序修改")?;
    ensure!(url == expected, "当前系统 PAC 地址已变化");
    native::service::adopt_proxy(&journal.original, owned)
}

#[cfg(target_os = "macos")]
pub(crate) fn original_pac_fields_restored(journal_path: &Path, url: &str) -> Result<bool> {
    let journal = read_journal(journal_path)?.context("PAC 代理恢复记录缺失")?;
    let managed = if journal.pac_url.as_deref() == Some(url) {
        &journal.owned
    } else {
        &journal
            .previous_pac
            .as_ref()
            .filter(|previous| previous.url == url)
            .context("PAC 恢复地址已变化")?
            .owned
    };
    native::matches_original_pac_fields(&native::read()?, &journal.original, managed)
}

#[cfg(target_os = "macos")]
pub fn is_owned_at_port(journal_path: &Path, port: u16) -> Result<bool> {
    if !journal_path.exists() {
        return Ok(false);
    }
    let journal: Journal = serde_json::from_slice(&std::fs::read(journal_path)?)?;
    Ok(journal.pac_url.is_none()
        && owns(&journal.owned, &native::desired(&journal.original, port)?)?
        && owns(&native::read()?, &journal.owned)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_journal_never_changes_os_settings() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!restore(&tmp.path().join("absent.json")).unwrap());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn pac_native_switch_journal_preserves_original_after_partial_write_and_rollback() {
        use std::cell::RefCell;
        const OLD: &str = "http://127.0.0.1:10000/old/proxy.pac";
        const NEW: &str = "http://127.0.0.1:10001/new/proxy.pac";
        let text = |value: &str| Some(ProxyValue::Text(value.to_owned()));
        let owned = |url: &str| {
            ProxyState::from([
                ("AutoConfigURL".into(), text(url)),
                ("WinInetFlags".into(), Some(ProxyValue::Number(5))),
                ("ProxyOverride".into(), text("original-bypass")),
            ])
        };
        let original = ProxyState::from([
            ("AutoConfigURL".into(), None),
            ("WinInetFlags".into(), Some(ProxyValue::Number(3))),
            ("ProxyOverride".into(), text("original-bypass")),
        ]);
        for restore_fails in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("journal.json");
            let journal = Journal {
                original: original.clone(),
                owned: owned(OLD),
                pac_url: Some(OLD.into()),
                previous_pac: None,
            };
            atomic_write(&path, &serde_json::to_vec(&journal).unwrap()).unwrap();
            let mut prior = owned(OLD);
            prior.insert("ProxyOverride".into(), text("user-bypass"));
            let actual = RefCell::new(prior);
            let error = replace_pac_with(
                &path,
                OLD,
                NEW,
                || Ok(actual.borrow().clone()),
                |_, _, url| Ok(owned(url)),
                |state, _, _| {
                    let durable = read_journal(&path)?.unwrap();
                    assert_eq!(durable.original, original);
                    assert_eq!(durable.previous_pac.unwrap().url, OLD);
                    if state["AutoConfigURL"] == text(NEW) {
                        actual
                            .borrow_mut()
                            .insert("AutoConfigURL".into(), text(NEW));
                        bail!("fixture write failed after setting the URL");
                    }
                    if restore_fails {
                        bail!("fixture rollback failed");
                    }
                    actual.replace(state.clone());
                    Ok(())
                },
            )
            .unwrap_err();
            assert!(format!("{error:#}").contains("fixture write failed"));
            let durable = read_journal(&path).unwrap().unwrap();
            let latest = actual.borrow();
            let (effective, _) = matching_pac(&durable, &latest).unwrap().unwrap();
            assert_eq!(effective, if restore_fails { NEW } else { OLD });
            assert_eq!(latest["ProxyOverride"], text("user-bypass"));
            let restored = restoration(&latest, &durable).unwrap();
            assert_eq!(restored["AutoConfigURL"], None);
            assert_eq!(restored["WinInetFlags"], Some(ProxyValue::Number(3)));
            assert!(!restored.contains_key("ProxyOverride"));
            let mut external = latest.clone();
            external.insert("AutoConfigURL".into(), text("https://external.invalid/pac"));
            assert!(restoration(&external, &durable).unwrap().is_empty());
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn windows_empty_pac_url_is_disabled_but_an_external_url_loses_ownership() {
        let owned = ProxyState::from([
            ("ProxyEnable".into(), Some(ProxyValue::Number(1))),
            (
                "ProxyServer".into(),
                Some(ProxyValue::Text("127.0.0.1:7890".into())),
            ),
            ("AutoConfigURL".into(), None),
        ]);
        let mut current = owned.clone();
        current.insert(
            "AutoConfigURL".into(),
            Some(ProxyValue::Text(String::new())),
        );
        assert!(owns(&current, &owned).unwrap());
        current.insert(
            "AutoConfigURL".into(),
            Some(ProxyValue::Text(
                "https://external.example/proxy.pac".into(),
            )),
        );
        assert!(!owns(&current, &owned).unwrap());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn bypass_edits_do_not_hide_proxy_or_get_overwritten_during_restore() {
        for (mode, endpoint, bypass) in [
            ("ProxyEnable", "ProxyServer", "ProxyOverride"),
            (
                "org.gnome.system.proxy|mode",
                "org.gnome.system.proxy.http|port",
                "org.gnome.system.proxy|ignore-hosts",
            ),
            ("kde|ProxyType", "kde|httpProxy", "kde|NoProxyFor"),
            ("kde|ProxyType", "kde|httpProxy", "kde|ReversedException"),
        ] {
            let original = ProxyState::from([
                (mode.into(), Some(ProxyValue::Text("off".into()))),
                (endpoint.into(), Some(ProxyValue::Text("old".into()))),
                (bypass.into(), Some(ProxyValue::Text("previous".into()))),
            ]);
            let owned = ProxyState::from([
                (mode.into(), Some(ProxyValue::Text("on".into()))),
                (endpoint.into(), Some(ProxyValue::Text("local".into()))),
                (bypass.into(), Some(ProxyValue::Text("default".into()))),
            ]);
            let journal = Journal {
                original: original.clone(),
                owned: owned.clone(),
                pac_url: None,
                previous_pac: None,
            };
            assert!(owns(&owned, &owned).unwrap());
            assert_eq!(restoration(&owned, &journal).unwrap(), original);
            let mut current = owned.clone();
            current.insert(bypass.into(), Some(ProxyValue::Text("later edit".into())));
            assert!(owns(&current, &owned).unwrap(), "{bypass}");
            let patch = restoration(&current, &journal).unwrap();
            assert!(!patch.contains_key(bypass));
            current.extend(patch);
            assert_eq!(current[mode], original[mode]);
            assert_eq!(current[endpoint], original[endpoint]);
            assert_eq!(current[bypass], Some(ProxyValue::Text("later edit".into())));
            assert!(!owns(&current, &owned).unwrap());
            let mut external = owned.clone();
            external.insert(endpoint.into(), Some(ProxyValue::Text("external".into())));
            assert!(!owns(&external, &owned).unwrap());
            assert!(restoration(&external, &journal).unwrap().is_empty());
            external = owned.clone();
            external.insert(mode.into(), Some(ProxyValue::Text("off".into())));
            assert!(!owns(&external, &owned).unwrap());
        }
        assert!(!owns(&ProxyState::new(), &ProxyState::new()).unwrap());
    }
}
