//! A demand-start Windows service owns only the fixed, verified Meow core and driver.
//! The GUI and its bridge retain the user's ordinary token across every launch.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    System::{
        Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
        Threading::{GetProcessId, WaitForSingleObject},
    },
    UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
};
#[path = "../application_capture.rs"]
pub(crate) mod application_capture;
mod capture;
pub(crate) mod capture_launch;
mod cli_path;
mod pipe;
mod rundown;
mod runtime;
mod scm;
mod security;
pub(crate) use rundown::pending as pending_capture_rundown;
const NAME: &str = "ClashOfRust.Network";
static STOP: AtomicBool = AtomicBool::new(false);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    protocol: u8,
    directory: PathBuf,
    config: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capture: Option<capture::Request>,
    #[serde(default, skip_serializing_if = "is_false")]
    reserve_capture: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capture_rundown: Option<uuid::Uuid>,
}

fn is_false(value: &bool) -> bool {
    !value
}
#[derive(Default, Serialize, Deserialize)]
struct Event {
    line: Option<String>,
    exit: Option<i32>,
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capture: Option<(uuid::Uuid, u8)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capture_diagnostics: Option<(uuid::Uuid, capture::Counts)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capture_prepare_failure: Option<(uuid::Uuid, CapturePrepareFailure)>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CapturePrepareFailure {
    Resources,
    Snapshot,
}

impl CapturePrepareFailure {
    fn message(self) -> &'static str {
        match self {
            Self::Resources => {
                "Windows capture could not reserve authorized identities and resources"
            }
            Self::Snapshot => {
                "Windows capture could not prepare its privileged configuration snapshot"
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureControl {
    generation: uuid::Uuid,
    command: u8,
}

struct Reservation<T = (capture::Pending, runtime::Snapshot)> {
    request: capture::Request,
    owner: security::Handle,
    keeper: security::Handle,
    pid: u32,
    directory: PathBuf,
    resources: T,
}

impl<T> Reservation<T> {
    fn matches(&self, capture: &capture::Request, pid: u32, request: &Request) -> bool {
        self.pid == pid
            && self.request == *capture
            && self.directory == request.directory
            && request.config == request.directory.join("config.yaml")
            && self.live()
    }

    fn live(&self) -> bool {
        // SAFETY: Both process handles stay pinned through each wait.
        [&self.owner, &self.keeper].into_iter().all(|handle| {
            (unsafe { WaitForSingleObject(handle.raw(), 0) })
                == windows_sys::Win32::Foundation::WAIT_TIMEOUT
        })
    }
}

pub fn installed() -> bool {
    scm::exists()
}
pub fn installed_directory() -> Result<PathBuf> {
    security::installed_directory()
}

/// Prepare the existing machine service without elevating the GUI. The
/// exceptional install/repair path elevates only the fixed helper executable.
pub fn ensure_available(source: &Path, interactive: bool) -> Result<()> {
    let root = installed_directory()?;
    let installed = root.join("clash-tun-launcher.exe");
    let resources = source
        .parent()
        .context("无法定位 Windows 网络助手安装资源")?
        .join("resources");
    ensure!(
        !resources.join(".meow-update").exists(),
        "Meow 内核更新尚未完成，请检查安装资源"
    );
    let current = scm::exists()
        && installed.is_file()
        && crate::file_hash::hash_file(source).is_ok_and(|source| {
            crate::file_hash::hash_file(&installed).is_ok_and(|installed| source == installed)
        })
        && runtime::matches_bundle(&root, &resources);
    if !current {
        ensure!(
            interactive,
            "Windows TUN 助手需要安装或修复，请打开客户端并点击 TUN 模式授权一次"
        );
        runtime::verify_core(&resources)
            .context("Windows TUN 需要完整的 Meow 和 Wintun 安装资源")?;
        let file = security::wide(source);
        let verb = security::wide("runas");
        let parameters = security::wide("--windows-service-install");
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of_val(&info) as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = parameters.as_ptr();
        info.nShow = 0;
        ensure!(
            unsafe { ShellExecuteExW(&mut info) } != 0,
            "网络助手授权未完成：{}",
            std::io::Error::last_os_error()
        );
        let process = security::Handle::new(info.hProcess)?;
        ensure!(
            unsafe { WaitForSingleObject(process.raw(), 60_000) } == 0,
            "网络助手安装未完成，请稍后重试"
        );
        let mut code = 1;
        unsafe {
            windows_sys::Win32::System::Threading::GetExitCodeProcess(process.raw(), &mut code);
        }
        ensure!(
            code == 0,
            "网络助手安装失败，请运行安装程序修复（错误 {code}）"
        );
    }
    scm::start()
}

pub fn command() -> Result<tokio::process::Command> {
    helper_command("--windows-bridge")
}

fn helper_command(entry: &str) -> Result<tokio::process::Command> {
    let mut command =
        tokio::process::Command::new(installed_directory()?.join("clash-tun-launcher.exe"));
    command
        .arg(entry)
        .kill_on_drop(true)
        .creation_flags(0x08000000);
    Ok(command)
}

fn lines(reader: impl Read, sender: std::sync::mpsc::SyncSender<Event>) {
    let mut reader = std::io::BufReader::new(reader);
    let mut bytes = Vec::with_capacity(4096);
    loop {
        bytes.clear();
        let Ok(count) = reader.by_ref().take(8192).read_until(b'\n', &mut bytes) else {
            break;
        };
        if count == 0 {
            break;
        }
        if bytes.last() != Some(&b'\n') && count == 8192 {
            loop {
                let Ok(chunk) = reader.fill_buf() else {
                    return;
                };
                if chunk.is_empty() {
                    break;
                }
                let end = chunk.iter().position(|&b| b == b'\n');
                let used = end.map_or(chunk.len(), |p| p + 1);
                reader.consume(used);
                if end.is_some() {
                    break;
                }
            }
        }
        let line: String = String::from_utf8_lossy(&bytes)
            .trim_end_matches(['\r', '\n'])
            .chars()
            .take(4096)
            .collect();
        if sender
            .send(Event {
                line: Some(line),
                ..Default::default()
            })
            .is_err()
        {
            break;
        }
    }
}

fn lease(
    pipe: &mut pipe::Pipe,
    core_writer: &Mutex<()>,
    capture_writer: &Mutex<()>,
    reservations: &Mutex<Vec<Reservation>>,
) -> Result<()> {
    let mut pid = 0;
    ensure!(
        unsafe { GetNamedPipeClientProcessId(pipe.0.raw(), &mut pid) } != 0,
        "无法验证调用进程"
    );
    let process = security::process(pid)?;
    ensure!(
        security::image(&process)?.canonicalize()?
            == installed_directory()?
                .join("clash-tun-launcher.exe")
                .canonicalize()?,
        "只有已安装的桥接程序可以启动内核"
    );
    let owner = security::parent(pid)?;
    ensure!(
        security::user(owner.raw())? == security::user(process.raw())?,
        "桥接与客户端账户不一致"
    );
    let mut request: Request = pipe.read(Duration::from_secs(5))?;
    ensure!(request.protocol == 1, "网络助手协议不兼容，请修复安装");
    if let Some(generation) = request.capture_rundown {
        ensure!(
            request.capture.is_none() && !request.reserve_capture,
            "Invalid Windows capture rundown request"
        );
        let _lease = capture_writer
            .try_lock()
            .map_err(|_| anyhow::anyhow!("Windows capture owner is still settling"))?;
        ensure!(
            application_capture::QUALIFIED || rundown::pending()? == Some(generation),
            "Windows capture rundown is unavailable"
        );
        let mut reserved = reservations.lock().expect("Windows capture reservations");
        if let Some(index) = reserved
            .iter()
            .position(|entry| entry.request.generation == generation)
        {
            ensure!(
                !reserved[index].live()
                    || security::user(reserved[index].owner.raw())? == security::user(owner.raw())?,
                "Windows capture owner changed"
            );
            reserved.swap_remove(index);
        }
        rundown::recover(generation)?;
        return pipe.write(&Event {
            capture: Some((generation, capture::CLOSED)),
            ..Default::default()
        });
    }
    // SAFETY: The owner remains pinned while its Windows PID is queried.
    let owner_pid = unsafe { GetProcessId(owner.raw()) };
    if request.reserve_capture {
        let capture = request
            .capture
            .take()
            .context("Missing Windows capture reservation")?;
        let generation = capture.generation;
        ensure!(
            rundown::pending()? != Some(generation),
            "Windows capture generation is already retiring"
        );
        let resources = match capture::Pending::prepare(
            capture.clone(),
            &installed_directory()?,
            &runtime::windows_directory()?,
            pipe.0.raw(),
        ) {
            Ok(resources) => resources,
            Err(_) => {
                return pipe.write(&Event {
                    capture_prepare_failure: Some((generation, CapturePrepareFailure::Resources)),
                    ..Default::default()
                });
            }
        };
        let snapshot = match runtime::snapshot(pipe.0.raw(), &request, Some(generation)) {
            Ok(snapshot) => snapshot,
            Err(_) => {
                return pipe.write(&Event {
                    capture_prepare_failure: Some((generation, CapturePrepareFailure::Snapshot)),
                    ..Default::default()
                });
            }
        };
        let mut reserved = reservations.lock().expect("Windows capture reservations");
        ensure!(owner_pid != 0, "Windows capture owner PID is unavailable");
        ensure!(
            !reserved
                .iter()
                .any(|entry| entry.request.generation == generation),
            "Windows capture generation already reserved"
        );
        reserved.retain(|entry| entry.pid != owner_pid);
        ensure!(reserved.len() < 3, "Windows capture reservations are full");
        reserved.push(Reservation {
            request: capture,
            owner,
            keeper: process,
            pid: owner_pid,
            directory: request.directory,
            resources: (resources, snapshot),
        });
        let acknowledged = pipe.write(&Event {
            capture: Some((generation, capture::RESERVED)),
            ..Default::default()
        });
        if acknowledged.is_err() {
            reserved.retain(|entry| entry.request.generation != generation);
        }
        return acknowledged;
    }
    let _lease = core_writer.lock().expect("Windows core owner");
    let _capture_writer = request
        .capture
        .as_ref()
        .map(|_| {
            capture_writer
                .lock()
                .map_err(|_| anyhow::anyhow!("Windows capture owner is busy"))
        })
        .transpose()?;
    let pending_capture = if let Some(capture) = request.capture.take() {
        let mut reserved = reservations.lock().expect("Windows capture reservations");
        let index = reserved
            .iter()
            .position(|entry| entry.matches(&capture, owner_pid, &request))
            .context("Windows capture reservation is absent or expired")?;
        Some(reserved.swap_remove(index).resources)
    } else {
        None
    };
    let (snapshot, pending_capture) = match pending_capture {
        Some((pending, snapshot)) => (snapshot, Some(pending)),
        None => (runtime::snapshot(pipe.0.raw(), &request, None)?, None),
    };
    let mut core = runtime::Core::start(
        &snapshot,
        pending_capture
            .as_ref()
            .map(|capture| capture.instance.as_str()),
    )?;
    let mut capture = pending_capture
        .map(|capture| capture::Worker::start(capture, core.pid()))
        .transpose()?;
    let (sender, receiver) = std::sync::mpsc::sync_channel(8);
    let out = core.stdout.take().unwrap();
    let error = core.stderr.take().unwrap();
    let output_sender = sender.clone();
    let output = std::thread::spawn(move || lines(out, output_sender));
    let errors = std::thread::spawn(move || lines(error, sender));
    let result = (|| -> Result<()> {
        loop {
            if STOP.load(Ordering::SeqCst)
                || unsafe { WaitForSingleObject(owner.raw(), 0) } == 0
                || unsafe { WaitForSingleObject(process.raw(), 0) } == 0
            {
                break;
            }
            if let Some(worker) = &mut capture {
                if worker.finished() {
                    let (generation, _) = worker.state();
                    let result = worker.close();
                    if worker.state().1 == capture::CLOSED {
                        pipe.write(&Event {
                            capture: Some((generation, capture::CLOSED)),
                            capture_diagnostics: Some(worker.diagnostics()),
                            ..Default::default()
                        })?;
                    }
                    result?;
                    capture.take();
                } else if pipe.pending()? {
                    let command: CaptureControl = pipe.read(Duration::from_millis(500))?;
                    worker.control(command.generation, command.command)?;
                }
            }
            if let Some(code) = core.exit() {
                if let Some(mut worker) = capture.take() {
                    let (generation, _) = worker.state();
                    let result = worker.close();
                    if worker.state().1 == capture::CLOSED {
                        pipe.write(&Event {
                            capture: Some((generation, capture::CLOSED)),
                            capture_diagnostics: Some(worker.diagnostics()),
                            ..Default::default()
                        })?;
                    }
                    result?;
                }
                pipe.write(&Event {
                    exit: Some(code),
                    ..Default::default()
                })?;
                break;
            }
            let mut event = receiver
                .recv_timeout(Duration::from_millis(200))
                .unwrap_or_default();
            event.capture = capture.as_ref().map(capture::Worker::state);
            event.capture_diagnostics = capture.as_ref().map(capture::Worker::diagnostics);
            pipe.write(&event)?;
        }
        Ok(())
    })();
    let capture = capture.as_mut().map(capture::Worker::close).transpose();
    drop(receiver);
    core.stop();
    let _ = output.join();
    let _ = errors.join();
    // Restore provider caches as the original user, even after bridge loss.
    let cache = snapshot.save_cache();
    result.and(capture.map(|_| ())).and(cache)
}

fn serve() -> Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    let core = Arc::new(Mutex::new(()));
    let capture_writer = Arc::new(Mutex::new(()));
    let reservations = Arc::new(Mutex::new(Vec::<Reservation>::new()));
    let mut workers = Vec::<std::thread::JoinHandle<()>>::new();
    let mut pipe = pipe::Pipe::server(true)?;
    let mut idle = Instant::now();
    while !STOP.load(Ordering::SeqCst) {
        workers.retain(|worker| !worker.is_finished());
        let reserved = {
            let mut reservations = reservations.lock().expect("Windows capture reservations");
            reservations.retain(Reservation::live);
            !reservations.is_empty()
        };
        if active.load(Ordering::SeqCst) > 0 || reserved {
            idle = Instant::now();
        }
        if idle.elapsed() > Duration::from_secs(15) {
            break;
        }
        if active.load(Ordering::SeqCst) < 3 && pipe.connected()? {
            let next = pipe::Pipe::server(false)?;
            let mut connected = std::mem::replace(&mut pipe, next);
            let active = active.clone();
            let core = core.clone();
            let capture_writer = capture_writer.clone();
            let reservations = reservations.clone();
            active.fetch_add(1, Ordering::SeqCst);
            workers.push(std::thread::spawn(move || {
                if let Err(error) = lease(&mut connected, &core, &capture_writer, &reservations) {
                    let _ = connected.write(&Event {
                        error: Some(format!("{error:#}")),
                        ..Default::default()
                    });
                }
                active.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    STOP.store(true, Ordering::SeqCst);
    for worker in workers {
        let _ = worker.join();
    }
    Ok(())
}

fn service_pipe() -> Result<pipe::Pipe> {
    // The service can be exiting its idle grace period. Retry a fresh SCM
    // start after a failed connection instead of requiring another UAC grant.
    scm::start()?;
    let pipe = pipe::Pipe::client()?;
    let mut server_pid = 0;
    ensure!(
        unsafe { GetNamedPipeServerProcessId(pipe.0.raw(), &mut server_pid) } != 0
            && server_pid == scm::server_pid()?,
        "网络助手身份验证失败"
    );
    Ok(pipe)
}

fn bridge(args: &[std::ffi::OsString], capture_request: Option<capture::Request>) -> Result<i32> {
    ensure!(
        args.len() == 4 && args[0] == "-d" && args[2] == "-f",
        "内核桥接参数无效"
    );
    let mut pipe = service_pipe()?;
    let channel = capture_request.as_ref().map(|_| {
        let (sender, receiver) = std::sync::mpsc::sync_channel(2);
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin().lock();
            loop {
                let mut byte = [0];
                if stdin.read_exact(&mut byte).is_err() || sender.send(byte[0]).is_err() {
                    break;
                }
            }
        });
        receiver
    });
    let generation = capture_request.as_ref().map(|request| request.generation);
    pipe.write(&Request {
        protocol: 1,
        directory: PathBuf::from(&args[1]),
        config: PathBuf::from(&args[3]),
        capture: capture_request,
        reserve_capture: false,
        capture_rundown: None,
    })?;
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    loop {
        if let Some((receiver, generation)) = channel.as_ref().zip(generation) {
            loop {
                match receiver.try_recv() {
                    Ok(command) => pipe.write(&CaptureControl {
                        generation,
                        command,
                    })?,
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        bail!("Windows capture owner closed the bridge")
                    }
                }
            }
        }
        let event: Event = pipe.read(Duration::from_secs(30))?;
        if channel.is_some() {
            serde_json::to_writer(&mut stdout, &event)?;
            writeln!(stdout)?;
            stdout.flush()?;
        }
        if let Some(error) = event.error {
            bail!("{error}");
        }
        if let Some(line) = event.line.filter(|_| channel.is_none()) {
            writeln!(stdout, "{line}")?;
            stdout.flush()?;
        }
        if let Some(code) = event.exit {
            return Ok(code);
        }
    }
}

fn reserve_capture(request: capture::Reserve) -> Result<i32> {
    let generation = request.capture.generation;
    let mut pipe = service_pipe()?;
    pipe.write(&Request {
        protocol: 1,
        directory: request.directory,
        config: request.config,
        capture: Some(request.capture),
        reserve_capture: true,
        capture_rundown: None,
    })?;
    let event: Event = pipe.read(Duration::from_secs(10))?;
    let reserved = event.capture == Some((generation, capture::RESERVED));
    ensure!(
        reserved
            || event
                .capture_prepare_failure
                .is_some_and(|(reported, _)| reported == generation),
        "Windows capture preparation was not acknowledged"
    );
    {
        let mut output = std::io::stdout().lock();
        serde_json::to_writer(&mut output, &event)?;
        writeln!(output)?;
        output.flush()?;
    }
    if !reserved {
        return Ok(1);
    }
    // The service pins this process as the reservation's keeper. It exits
    // as soon as the parent abandons its pipe or consumes the reservation.
    ensure!(
        std::io::stdin().read(&mut [0])? == 0,
        "Unexpected Windows capture reservation input"
    );
    Ok(0)
}

fn capture_rundown(generation: uuid::Uuid) -> Result<i32> {
    ensure!(
        application_capture::QUALIFIED || rundown::pending()? == Some(generation),
        "Windows capture rundown is unavailable"
    );
    let mut pipe = service_pipe()?;
    pipe.write(&Request {
        protocol: 1,
        directory: PathBuf::new(),
        config: PathBuf::new(),
        capture: None,
        reserve_capture: false,
        capture_rundown: Some(generation),
    })?;
    let event: Event = pipe.read(Duration::from_secs(10))?;
    ensure!(
        event.capture == Some((generation, capture::CLOSED)),
        "Windows capture rundown was not confirmed"
    );
    serde_json::to_writer(std::io::stdout().lock(), &event)?;
    Ok(0)
}

pub fn helper_main() -> Result<i32> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.first().and_then(|s| s.to_str()) {
        Some("--windows-service-install") if args.len() == 1 => scm::install()?,
        Some("--windows-service-uninstall") if args.len() == 1 => scm::uninstall()?,
        Some("--windows-cli-path-add") if args.len() == 1 => cli_path::set(true)?,
        Some("--windows-cli-path-remove") if args.len() == 1 => cli_path::set(false)?,
        Some("--windows-service-stop") if args.len() == 1 => {
            ensure!(security::administrator()?, "停止服务需要管理员权限");
            scm::stop()?;
        }
        Some("--windows-service") if args.len() == 1 => scm::dispatch()?,
        Some("--windows-bridge") => return bridge(&args[1..], None),
        Some("--windows-capture-rundown") if args.len() == 2 => {
            return capture_rundown(
                args[1]
                    .to_str()
                    .context("Invalid capture generation")?
                    .parse()?,
            );
        }
        Some("--windows-capture-bridge" | "--windows-capture-reserve") => {
            // Scope is passed over the child-control pipe, never through YAML,
            // the ordinary launcher flags, logs, or the controller token.
            ensure!(
                application_capture::QUALIFIED,
                "Windows application capture is unqualified"
            );
            let mut request = Vec::new();
            std::io::stdin()
                .lock()
                .take(64 * 1024 + 1)
                .read_until(b'\n', &mut request)?;
            ensure!(
                request.len() <= 64 * 1024,
                "Windows capture request exceeds the pipe limit"
            );
            if args[0] == "--windows-capture-reserve" {
                ensure!(args.len() == 1, "Invalid Windows capture reservation");
                return reserve_capture(serde_json::from_slice(&request)?);
            }
            return bridge(&args[1..], Some(serde_json::from_slice(&request)?));
        }
        _ => bail!("Windows 网络助手参数无效"),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_capture_windows_reservation_binds_scope_generation_owner_and_keeper() {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

        let capture = capture::Request {
            generation: uuid::Uuid::new_v4(),
            scope: Default::default(),
        };
        let request = Request {
            protocol: 1,
            directory: PathBuf::from(r"C:\data"),
            config: PathBuf::from(r"C:\data\config.yaml"),
            capture: None,
            reserve_capture: false,
            capture_rundown: None,
        };
        let pid = std::process::id();
        let mut reservation = Reservation {
            request: capture.clone(),
            owner: security::process(pid).unwrap(),
            keeper: security::process(pid).unwrap(),
            pid,
            directory: request.directory.clone(),
            resources: (),
        };
        assert!(reservation.matches(&capture, pid, &request));
        assert!(!reservation.matches(&capture, pid.wrapping_add(1), &request));
        let mut changed = capture.clone();
        changed.generation = uuid::Uuid::new_v4();
        assert!(!reservation.matches(&changed, pid, &request));

        let mut keeper = std::process::Command::new("cmd.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/D", "/C", "exit", "0"])
            .spawn()
            .unwrap();
        reservation.keeper = security::process(keeper.id()).unwrap();
        keeper.wait().unwrap();
        assert!(!reservation.matches(&capture, pid, &request));
    }
    #[test]
    fn protocol_has_no_executable_or_shell_command_parameters() {
        assert!(serde_json::from_str::<Request>(r#"{"protocol":1,"directory":"C:\\data","config":"C:\\data\\config.yaml","executable":"cmd.exe"}"#).is_err());
    }
}
