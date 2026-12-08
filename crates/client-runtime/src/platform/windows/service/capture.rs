//! The fixed network service is the single Windows capture writer. The
//! authorized core consumes flow evidence over SYSTEM-only local pipes.

use super::application_capture::{
    QUALIFICATION, QUALIFIED,
    wfp::{self, Filters, Policy, Redirect},
};
use super::security::{self, Descriptor};
use anyhow::{Result, ensure};
use clash_client_core::application_scope::{Scope, ScopeMode};
use serde::{Deserialize, Serialize};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    os::windows::io::{AsRawHandle, AsRawSocket},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{
        TcpListener, TcpSocket, TcpStream,
        windows::named_pipe::{NamedPipeServer, ServerOptions},
    },
    task::JoinSet,
    time::{interval, timeout},
};
use uuid::Uuid;
use windows_sys::Win32::{
    Networking::WinSock::{SO_EXCLUSIVEADDRUSE, SOL_SOCKET, WSAGetLastError, setsockopt},
    System::Pipes::GetNamedPipeClientProcessId,
};

const MAX_FLOWS: usize = 64;
const HANDSHAKE: Duration = Duration::from_secs(8);
const FRAME: usize = 8192;

pub(super) const PREPARING: u8 = 0;
pub(super) const PREPARED: u8 = 1;
pub(super) const ACTIVE: u8 = 2;
pub(super) const CLOSED: u8 = 3;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub(super) generation: Uuid,
    pub(super) scope: Scope,
}

pub(super) struct Pending {
    pub(super) instance: String,
    generation: Uuid,
    restricted: bool,
    policy: Policy,
}

impl Pending {
    pub(super) fn prepare(request: Request, installed: &Path, windows: &Path) -> Result<Self> {
        // This check runs before the privileged runtime snapshot or any
        // listener/filter creation. Only qualified packages may arm WFP.
        ensure!(QUALIFIED, "{QUALIFICATION}");
        let helper = installed.join("clash-tun-launcher.exe");
        let core = installed.join(super::runtime::CORE_EXE);
        let system_resolver = windows.join("System32").join("svchost.exe");
        let policy = Policy::prepare(
            request.generation,
            &request.scope,
            &[&helper, &core, &system_resolver],
        )?;
        Ok(Self {
            instance: Uuid::new_v4().simple().to_string(),
            generation: request.generation,
            restricted: request.scope.mode != ScopeMode::All,
            policy,
        })
    }
}

pub(super) struct Worker {
    command: Arc<AtomicU8>,
    ready: Arc<AtomicU8>,
    generation: Uuid,
    join: Option<std::thread::JoinHandle<Result<()>>>,
}

impl Worker {
    pub(super) fn start(prepared: Pending, core_pid: u32) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let generation = prepared.generation;
        let command = Arc::new(AtomicU8::new(PREPARING));
        let ready = Arc::new(AtomicU8::new(PREPARING));
        let task_command = command.clone();
        let task_ready = ready.clone();
        let join = std::thread::Builder::new()
            .name("windows-application-capture".into())
            .spawn(move || runtime.block_on(serve(prepared, core_pid, task_command, task_ready)))?;
        Ok(Self {
            command,
            ready,
            generation,
            join: Some(join),
        })
    }

    pub(super) fn finished(&self) -> bool {
        self.join
            .as_ref()
            .is_some_and(|thread| thread.is_finished())
    }

    pub(super) fn close(&mut self) -> Result<()> {
        self.command.store(CLOSED, Ordering::Release);
        if let Some(join) = self.join.take() {
            join.join()
                .map_err(|_| anyhow::anyhow!("Windows capture worker stopped unexpectedly"))??;
        }
        Ok(())
    }

    pub(super) fn control(&self, generation: Uuid, command: u8) -> Result<()> {
        ensure!(
            generation == self.generation,
            "Windows capture generation changed"
        );
        match command {
            ACTIVE => {
                ensure!(
                    self.ready.load(Ordering::Acquire) == PREPARED,
                    "Windows capture was not prepared"
                );
                self.command
                    .compare_exchange(PREPARING, ACTIVE, Ordering::AcqRel, Ordering::Acquire)
                    .map_err(|_| anyhow::anyhow!("Windows capture command already used"))?;
            }
            CLOSED => self.command.store(CLOSED, Ordering::Release),
            _ => anyhow::bail!("Invalid Windows capture command"),
        }
        Ok(())
    }

    pub(super) fn state(&self) -> (Uuid, u8) {
        (self.generation, self.ready.load(Ordering::Acquire))
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

async fn serve(
    prepared: Pending,
    core_pid: u32,
    command: Arc<AtomicU8>,
    ready: Arc<AtomicU8>,
) -> Result<()> {
    let acl = Descriptor::new("O:SYD:P(A;;GA;;;SY)")?;
    let base = format!(r"\\.\pipe\ClashOfRust.Capture.{}", prepared.instance);
    let flow_path = format!("{base}.flow");
    let mut control = server(&format!("{base}.control"), &acl, true)?;
    let mut first_flow = server(&flow_path, &acl, true)?;
    let v4 = listener(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0))?;
    let v6 = listener(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0))?;
    let ports = [v4.local_addr()?.port(), v6.local_addr()?.port()];

    timeout(HANDSHAKE, async {
        control.connect().await?;
        verify_core(&control, core_pid)?;
        control.write_all(b"CWP1").await?;
        control.write_all(prepared.generation.as_bytes()).await?;
        control.write_u8(u8::from(prepared.restricted)).await?;
        receive_generation(&mut control, prepared.generation).await
    })
    .await??;
    ready.store(PREPARED, Ordering::Release);
    let mut preparation = interval(Duration::from_millis(50));
    loop {
        match command.load(Ordering::Acquire) {
            ACTIVE => break,
            CLOSED => return Ok(()),
            _ => preparation.tick().await,
        };
    }
    timeout(HANDSHAKE, async {
        control.write_all(b"ACT1").await?;
        receive_generation(&mut control, prepared.generation).await
    })
    .await??;
    if command.load(Ordering::Acquire) == CLOSED {
        return Ok(());
    }

    let mut active = JoinSet::new();
    let mut filters = Filters::activate(&prepared.policy, std::process::id(), ports, &acl)?;
    ensure!(
        filters.live(),
        "Windows capture rules did not survive activation"
    );
    ready.store(ACTIVE, Ordering::Release);
    let mut liveness = interval(Duration::from_millis(200));
    let mut heartbeat = interval(Duration::from_secs(1));
    let mut awaiting_reply = false;
    let result = loop {
        tokio::select! {
            biased;
            _ = liveness.tick() => {
                if command.load(Ordering::Acquire) == CLOSED {
                    break Ok(());
                }
                if !filters.live() {
                    break Err(anyhow::anyhow!("Windows capture session lost"));
                }
            }
            reply = control.read_u8(), if awaiting_reply => {
                ensure!(reply? == 1, "Windows capture heartbeat rejected");
                awaiting_reply = false;
            }
            _ = heartbeat.tick() => {
                ensure!(!awaiting_reply, "Windows capture core did not acknowledge its lease");
                timeout(Duration::from_millis(200), control.write_u8(1)).await??;
                awaiting_reply = true;
            }
            joined = active.join_next(), if !active.is_empty() => { let _ = joined; }
            accepted = v4.accept(), if active.len() < MAX_FLOWS => {
                launch(accepted?.0, &prepared, &mut first_flow, &flow_path, &acl, core_pid, &mut active)?;
            }
            accepted = v6.accept(), if active.len() < MAX_FLOWS => {
                launch(accepted?.0, &prepared, &mut first_flow, &flow_path, &acl, core_pid, &mut active)?;
            }
        }
    };
    filters.close()?;
    active.shutdown().await;
    result
}

fn listener(addr: SocketAddr) -> Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    let exclusive = 1i32;
    // SAFETY: The unbound TCP socket and DWORD-sized option are live for
    // this synchronous call. Exclusive address use must precede bind.
    if unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&raw const exclusive).cast(),
            size_of::<i32>() as i32,
        )
    } != 0
    {
        // SAFETY: Read this thread's error immediately before releasing
        // the socket or making another Winsock call.
        return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }).into());
    }
    socket.bind(addr)?;
    Ok(socket.listen(MAX_FLOWS as u32)?)
}

async fn receive_generation(pipe: &mut NamedPipeServer, expected: Uuid) -> Result<()> {
    let mut generation = [0u8; 16];
    pipe.read_exact(&mut generation).await?;
    ensure!(
        generation == *expected.as_bytes(),
        "Windows capture generation changed"
    );
    Ok(())
}

fn server(name: &str, acl: &Descriptor, first: bool) -> Result<NamedPipeServer> {
    let mut attributes = acl.attributes();
    // SAFETY: This synchronous creation consumes no backing storage. The
    // terminated pipe name is owned by Tokio for the call, and attributes
    // borrows the live, non-inheritable SECURITY_DESCRIPTOR.
    let pipe = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .max_instances(MAX_FLOWS + 1)
            .create_with_security_attributes_raw(name, (&raw mut attributes).cast())
    }?;
    Ok(pipe)
}

fn verify_core(pipe: &NamedPipeServer, expected: u32) -> Result<()> {
    let mut pid = 0;
    // SAFETY: The connected server handle and caller-owned output stay live
    // through the call. The lease retains the spawned process handle while
    // this worker runs, including during teardown.
    let code = unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut pid) };
    ensure!(
        code != 0 && pid == expected && pid != 0,
        "Unverified Windows capture core peer"
    );
    Ok(())
}

fn launch(
    socket: TcpStream,
    prepared: &Pending,
    pending_pipe: &mut NamedPipeServer,
    flow_path: &str,
    acl: &Descriptor,
    core_pid: u32,
    tasks: &mut JoinSet<Result<()>>,
) -> Result<()> {
    let socket = socket.into_std()?;
    // The first local connection may be ordinary traffic. A missing or
    // mismatched WFP context is dropped before contacting the core.
    let Ok(redirect) = prepared.policy.verified_tcp(&socket) else {
        return Ok(());
    };
    let image = verified_image(&redirect);
    if prepared.restricted && image.is_none() {
        return Ok(());
    }
    let socket = TcpStream::from_std(socket)?;
    let next = server(flow_path, acl, false)?;
    let pipe = std::mem::replace(pending_pipe, next);
    let generation = prepared.generation;
    tasks.spawn(relay(socket, pipe, core_pid, generation, redirect, image));
    Ok(())
}

fn verified_image(redirect: &Redirect) -> Option<String> {
    if redirect.pid == 0 || redirect.id.is_empty() {
        return None;
    }
    let origin = security::process(redirect.pid).ok()?;
    let path = security::image(&origin).ok()?;
    (wfp::app_id(&path).ok()? == redirect.id)
        .then(|| path.into_os_string().into_string().ok())
        .flatten()
}

async fn relay(
    mut socket: TcpStream,
    mut pipe: NamedPipeServer,
    core_pid: u32,
    generation: Uuid,
    redirect: Redirect,
    image: Option<String>,
) -> Result<()> {
    timeout(HANDSHAKE, async {
        pipe.connect().await?;
        verify_core(&pipe, core_pid)?;
        pipe.write_u32(redirect.records.len().try_into()?).await?;
        pipe.write_all(&redirect.records).await?;
        let frame = flow_header(generation, &redirect, image.as_deref())?;
        for chunk in frame.chunks(FRAME) {
            pipe.write_u16(chunk.len().try_into()?).await?;
            pipe.write_all(chunk).await?;
        }
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    let (tcp_read, tcp_write) = socket.split();
    let (pipe_read, pipe_write) = tokio::io::split(pipe);
    tokio::try_join!(
        write_body(tcp_read, pipe_write),
        read_body(pipe_read, tcp_write),
    )?;
    Ok(())
}

// Named pipes have no TCP half-close. Zero-length frames carry directional
// EOF, while the opposite direction remains usable until its own EOF.
async fn write_body(
    mut read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
) -> Result<()> {
    let mut buffer = [0; FRAME];
    loop {
        let size = read.read(&mut buffer).await?;
        write.write_u16(size.try_into()?).await?;
        if size == 0 {
            return Ok(());
        }
        write.write_all(&buffer[..size]).await?;
    }
}

async fn read_body(
    mut read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
) -> Result<()> {
    let mut buffer = [0; FRAME];
    loop {
        let size = read.read_u16().await? as usize;
        ensure!(size <= buffer.len(), "Invalid Windows capture frame");
        if size == 0 {
            return Ok(write.shutdown().await?);
        }
        read.read_exact(&mut buffer[..size]).await?;
        write.write_all(&buffer[..size]).await?;
    }
}

fn flow_header(generation: Uuid, redirect: &Redirect, image: Option<&str>) -> Result<Vec<u8>> {
    let image = image.unwrap_or_default().as_bytes();
    ensure!(
        image.len() <= 128 * 1024,
        "Windows capture image is too large"
    );
    let mut frame = Vec::new();
    frame.extend_from_slice(b"MAF1");
    frame.extend_from_slice(generation.as_bytes());
    frame.push(6);
    for address in [redirect.source, redirect.destination] {
        match address {
            SocketAddr::V4(ip) => {
                frame.push(4);
                frame.extend_from_slice(&ip.ip().octets());
            }
            SocketAddr::V6(ip) => {
                frame.push(6);
                frame.extend_from_slice(&ip.ip().octets());
            }
        }
        frame.extend_from_slice(&address.port().to_be_bytes());
    }
    frame.extend_from_slice(&u32::try_from(image.len())?.to_be_bytes());
    frame.extend_from_slice(image);
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::windows::named_pipe::ClientOptions;

    #[tokio::test]
    async fn application_capture_windows_loopback_listener_uses_exclusive_address() {
        use windows_sys::Win32::Networking::WinSock::getsockopt;

        let listener = listener(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).unwrap();
        let mut option = 0i32;
        let mut size = size_of::<i32>() as i32;
        // SAFETY: The bound socket and both writable i32 values are alive
        // through this synchronous read of the effective Winsock option.
        let result = unsafe {
            getsockopt(
                listener.as_raw_socket() as _,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&raw mut option).cast(),
                &raw mut size,
            )
        };
        assert_eq!(result, 0);
        assert_eq!(size, 4);
        assert_ne!(option, 0);
    }

    #[tokio::test]
    async fn application_capture_windows_pipe_peer_pid_is_required() {
        let name = format!(r"\\.\pipe\ClashOfRust.Capture.Test.{}", Uuid::new_v4());
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&name)
            .unwrap();
        let _client = ClientOptions::new().open(&name).unwrap();
        server.connect().await.unwrap();
        assert!(verify_core(&server, std::process::id()).is_ok());
        assert!(verify_core(&server, std::process::id().wrapping_add(1)).is_err());
    }

    #[tokio::test]
    async fn application_capture_windows_half_close_preserves_response() {
        let (mut local, tcp) = tokio::io::duplex(1_024);
        let (mut peer, pipe) = tokio::io::duplex(1_024);
        let (tcp_read, tcp_write) = tokio::io::split(tcp);
        let (pipe_read, pipe_write) = tokio::io::split(pipe);
        let transfer = async {
            tokio::try_join!(
                write_body(tcp_read, pipe_write),
                read_body(pipe_read, tcp_write),
            )
            .unwrap();
        };
        let send_request = async {
            local.write_all(b"request").await.unwrap();
            local.shutdown().await.unwrap();
            let mut reply = Vec::new();
            local.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"response");
        };
        let respond = async {
            let mut request = [0; 11];
            peer.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"\0\x07request\0\0");
            peer.write_all(b"\0\x08response\0\0").await.unwrap();
        };
        timeout(Duration::from_secs(2), async {
            tokio::join!(transfer, send_request, respond);
        })
        .await
        .unwrap();
    }
}
