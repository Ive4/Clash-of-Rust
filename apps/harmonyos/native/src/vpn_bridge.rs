use crate::{
    core::{CoreAbi, NativeCore},
    profile::prepare_saved_for_core,
    receipt::{self, Control, Lease, Phase},
    scope,
};
use anyhow::{Context, Result, ensure};
use clash_client_core::{application_scope::Scope, config::atomic_write};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString, c_char, c_int, c_void},
    fs::File,
    os::fd::FromRawFd,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

unsafe extern "C" {
    fn cor_harmony_meow_available() -> c_int;
    fn cor_harmony_meow_run(
        settings: *const c_char,
        cancelled: extern "C" fn(*const c_void) -> c_int,
        context: *const c_void,
    ) -> *mut c_char;
    fn cor_harmony_meow_attach(fd: c_int, settings: *const c_char) -> *mut c_char;
    fn cor_harmony_meow_tun_active() -> c_int;
    fn cor_harmony_meow_stop_tun();
    fn cor_harmony_meow_stop_core();
    fn cor_harmony_meow_free(value: *mut c_char);
}

struct Meow;

impl Meow {
    fn available() -> bool {
        // SAFETY: The loader resolves the H1 ABI before any Core call and pins the handle.
        unsafe { cor_harmony_meow_available() != 0 }
    }

    fn active() -> bool {
        // SAFETY: Called after successful H1 initialization and while the handle is pinned.
        unsafe { cor_harmony_meow_tun_active() != 0 }
    }

    fn result(value: *mut c_char) -> Result<()> {
        if !value.is_null() {
            // SAFETY: A non-null H1 operation result is owned by the caller and freed once
            // through the allocator in the same pinned library.
            unsafe { cor_harmony_meow_free(value) };
            anyhow::bail!("Meow H1 operation failed");
        }
        Ok(())
    }
}

extern "C" fn cancelled_flag(context: *const c_void) -> c_int {
    // SAFETY: The blocking run call retains this borrowed AtomicBool until it returns.
    c_int::from(unsafe { &*context.cast::<AtomicBool>() }.load(Ordering::Acquire))
}

impl CoreAbi for Meow {
    fn run(&self, settings: &str, cancelled: &AtomicBool) -> Result<()> {
        let settings = CString::new(settings)?;
        // SAFETY: The worker keeps both the terminated settings and cancellation flag
        // alive until the blocking call returns. Meow calls back only within that call.
        Self::result(unsafe {
            cor_harmony_meow_run(
                settings.as_ptr(),
                cancelled_flag,
                (cancelled as *const AtomicBool).cast(),
            )
        })
    }

    fn start_tun(&self, fd: i32, settings: &str) -> Result<()> {
        let settings = CString::new(settings)?;
        // SAFETY: The original descriptor and terminated JSON are live for this call.
        // The H1 ABI borrows the descriptor and owns only its own duplicate.
        Self::result(unsafe { cor_harmony_meow_attach(fd, settings.as_ptr()) })
    }

    fn stop_tun(&self) {
        // SAFETY: The session serializes attach and stop calls and keeps the library loaded.
        unsafe { cor_harmony_meow_stop_tun() };
    }

    fn stop_core(&self) {
        // SAFETY: This ABI is thread-safe and the worker keeps the callback context alive.
        unsafe { cor_harmony_meow_stop_core() };
    }
}

struct Session {
    generation: String,
    cancelled: Arc<AtomicBool>,
    publish_ready: Mutex<()>,
    state: Mutex<State>,
}

struct State {
    root: PathBuf,
    lease: Lease,
    core: NativeCore<Meow, File>,
    prepared_ipv6: Option<bool>,
}

impl Session {
    fn cancel(&self) {
        let _ready = self.publish_ready.lock().unwrap();
        self.cancelled.store(true, Ordering::Release);
    }
}

static ACTIVE: Mutex<Option<Arc<Session>>> = Mutex::new(None);

fn session(generation: &str) -> Result<Arc<Session>> {
    ACTIVE
        .lock()
        .unwrap()
        .as_ref()
        .filter(|session| session.generation == generation)
        .cloned()
        .context("VPN generation is no longer current")
}

fn ffi(operation: impl FnOnce() -> Result<c_int>) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation)) {
        Ok(Ok(result)) => result,
        _ => -1,
    }
}

fn input<'a>(ptr: *const c_char) -> Result<&'a str> {
    ensure!(!ptr.is_null(), "Missing VPN argument");
    // SAFETY: The N-API worker owns this checked NUL-terminated input for the call.
    Ok(unsafe { CStr::from_ptr(ptr) }.to_str()?)
}

fn output_json(value: &impl Serialize, output: *mut c_char, capacity: usize) -> Result<c_int> {
    let encoded = serde_json::to_vec(value)?;
    ensure!(
        !output.is_null() && capacity > encoded.len(),
        "Invalid VPN output buffer"
    );
    // SAFETY: N-API owns the writable buffer for the duration of the call.
    unsafe {
        output
            .cast::<u8>()
            .copy_from_nonoverlapping(encoded.as_ptr(), encoded.len());
        *output.add(encoded.len()) = 0;
    }
    Ok(0)
}

#[derive(Deserialize)]
struct ScopeResolution {
    scope: Scope,
    verified: BTreeSet<String>,
    confirmed_absent: BTreeSet<String>,
    api_version: u32,
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_scope_read(
    root: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        output_json(
            &scope::read_draft(Path::new(input(root)?))?,
            output,
            capacity,
        )
    })
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_control(root: *const c_char, output: *mut *const Control) -> c_int {
    ffi(|| {
        ensure!(!output.is_null(), "Missing VPN controller output");
        let control = Control::acquire(Path::new(input(root)?))?.map(Arc::new);
        let opened = control.is_some();
        // SAFETY: The N-API worker passes a writable pointer slot and owns the Arc returned here.
        unsafe { *output = control.map_or(std::ptr::null(), Arc::into_raw) };
        Ok(c_int::from(opened))
    })
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_control_retain(control: *const Control) {
    // SAFETY: N-API retains a live reference before lending the controller to a worker.
    unsafe { Arc::increment_strong_count(control) };
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_control_release(control: *const Control) {
    // SAFETY: Each non-null owned N-API reference is released exactly once.
    unsafe { Arc::decrement_strong_count(control) };
}

fn control_ref<'a>(control: *const Control) -> Result<&'a Control> {
    // SAFETY: The N-API worker holds its owned reference through this call.
    unsafe { control.as_ref() }.context("Missing VPN controller")
}

#[derive(Deserialize)]
struct ScopeEdit {
    revision: String,
    scope: Scope,
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_scope_save(
    control: *const Control,
    draft: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        let edit: ScopeEdit = serde_json::from_str(input(draft)?)?;
        let saved = control_ref(control)?.save_scope(&edit.revision, &edit.scope)?;
        output_json(&saved, output, capacity)
    })
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_scope_resolve(
    evidence: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        let evidence: ScopeResolution = serde_json::from_str(input(evidence)?)?;
        let resolved = scope::ScopeCandidate::resolve(
            &evidence.scope,
            &evidence.verified,
            &evidence.confirmed_absent,
            evidence.api_version,
        )?;
        output_json(&resolved, output, capacity)
    })
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_available() -> c_int {
    c_int::from(Meow::available())
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_reserve(
    control: *const Control,
    generation: *const c_char,
    candidate: *const c_char,
) -> c_int {
    #[derive(Deserialize)]
    struct Reservation {
        revision: String,
        candidate: scope::ScopeCandidate,
    }

    ffi(|| {
        let reservation: Reservation = serde_json::from_str(input(candidate)?)?;
        Ok(c_int::from(control_ref(control)?.reserve(
            input(generation)?,
            &reservation.revision,
            reservation.candidate,
        )?))
    })
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_prepare_stop(
    control: *const Control,
    generation: *const c_char,
    failed_only: c_int,
) -> c_int {
    ffi(|| Ok(control_ref(control)?.prepare_stop(input(generation)?, failed_only != 0)? as c_int))
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_finish_stop(
    control: *const Control,
    generation: *const c_char,
) -> c_int {
    ffi(|| Ok(control_ref(control)?.finish_stop(input(generation)?)? as c_int))
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_begin(
    root: *const c_char,
    generation: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        let root = PathBuf::from(input(root)?);
        let generation = input(generation)?;
        let mut active = ACTIVE.lock().unwrap();
        ensure!(active.is_none(), "VPN session already active");
        let lease = Lease::begin(&root, generation)?;
        output_json(lease.candidate(), output, capacity)?;
        let cancelled = Arc::new(AtomicBool::new(false));
        *active = Some(Arc::new(Session {
            generation: generation.into(),
            cancelled: cancelled.clone(),
            publish_ready: Mutex::new(()),
            state: Mutex::new(State {
                root,
                lease,
                core: NativeCore::new(Arc::new(Meow), cancelled),
                prepared_ipv6: None,
            }),
        }));
        Ok(0)
    })
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_prepare(generation: *const c_char, token: *const c_char) -> c_int {
    ffi(|| {
        let session = session(input(generation)?)?;
        let mut state = session.state.lock().unwrap();
        ensure!(
            state.lease.phase() == Phase::Starting && !session.cancelled.load(Ordering::Acquire),
            "VPN start cancelled"
        );
        ensure!(Meow::available(), "The H1 Meow C ABI is unavailable");
        let (yaml, ipv6) = prepare_saved_for_core(&state.root)?;
        let home = state.root.join("runtime");
        let path = home.join("profile-prepared.yaml");
        atomic_write(&path, yaml.as_bytes())?;
        // The VPN Extension queues this work only after protectProcessNet resolves.
        state.core.connect(&home, input(token)?, true)?;
        state.core.validate_config(&path)?;
        // Provider and Geo preparation must finish before the OS installs the VPN routes.
        state.core.apply_config(&yaml)?;
        state.prepared_ipv6 = Some(ipv6);
        Ok(c_int::from(ipv6))
    })
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_attach(generation: *const c_char, fd: c_int) -> c_int {
    if fd < 0 {
        return -1;
    }
    // SAFETY: The N-API worker transfers the live original VpnConnection descriptor once.
    let original = unsafe { File::from_raw_fd(fd) };
    ffi(|| {
        let session = session(input(generation)?)?;
        let mut state = session.state.lock().unwrap();
        ensure!(
            state.lease.phase() == Phase::Starting,
            "VPN is not starting"
        );
        let ipv6 = state
            .prepared_ipv6
            .take()
            .context("Missing active profile")?;
        let options = if ipv6 {
            r#"{"address":"198.18.0.1/30,fdfe:dcba:9876::1/126","dns":"0.0.0.0,::","mtu":1500}"#
        } else {
            r#"{"address":"198.18.0.1/30","dns":"0.0.0.0","mtu":1500}"#
        };
        state.core.start_tun(original, fd, options)?;
        let _ready = session.publish_ready.lock().unwrap();
        ensure!(
            state.core.is_running() && Meow::active(),
            "VPN stopped before activation"
        );
        state.lease.publish(Phase::Ready)?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_cancel(generation: *const c_char) -> c_int {
    ffi(|| {
        session(input(generation)?)?.cancel();
        Ok(0)
    })
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_stop(generation: *const c_char) -> c_int {
    ffi(|| {
        let session = session(input(generation)?)?;
        session.cancel();
        let mut state = session.state.lock().unwrap();
        let receipt = if state.lease.phase() == Phase::Stopping {
            Ok(())
        } else {
            state.lease.publish(Phase::Stopping)
        };
        state.core.request_stop();
        state.prepared_ipv6.take();
        let _ = std::fs::remove_file(state.root.join("runtime/profile-prepared.yaml"));
        receipt?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_finish(generation: *const c_char, failed: c_int) -> c_int {
    ffi(|| {
        let generation = input(generation)?;
        let session = session(generation)?;
        let result = {
            let mut state = session.state.lock().unwrap();
            let result = if state.lease.phase() != Phase::Stopping {
                state.lease.publish(Phase::Stopping)
            } else {
                Ok(())
            };
            state.core.stop_core();
            result.and_then(|()| {
                state.lease.publish(if failed == 0 {
                    Phase::Stopped
                } else {
                    Phase::Failed
                })
            })
        };
        let mut active = ACTIVE.lock().unwrap();
        if active
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &session))
        {
            active.take();
        }
        result?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_running(generation: *const c_char) -> c_int {
    ffi(|| {
        let session = session(input(generation)?)?;
        let state = session.state.lock().unwrap();
        Ok(c_int::from(
            state.lease.phase() == Phase::Ready && state.core.is_running() && Meow::active(),
        ))
    })
}

#[unsafe(no_mangle)]
extern "C" fn cor_harmony_vpn_receipt(
    root: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        let root = Path::new(input(root)?);
        ensure!(root.is_absolute(), "Missing application files directory");
        output_json(&receipt::read_receipt(root)?, output, capacity)
    })
}
