use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_REQUEST: usize = 64 * 1024 * 1024;
const MAX_RESPONSE: usize = 1024 * 1024;

pub(crate) struct Ipc {
    stream: TcpStream,
    next: u64,
}

impl Ipc {
    pub(crate) fn accept(
        listener: TcpListener,
        token: &str,
        cancelled: &AtomicBool,
        exited: &AtomicBool,
    ) -> Result<Self> {
        listener.set_nonblocking(true)?;
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        loop {
            check_deadline(cancelled, deadline)?;
            ensure!(
                !exited.load(Ordering::Acquire),
                "Core exited during startup"
            );
            match listener.accept() {
                Ok((mut stream, peer)) if peer.ip().is_loopback() => {
                    stream.set_nonblocking(false)?;
                    stream.set_read_timeout(Some(POLL_INTERVAL))?;
                    stream.set_write_timeout(Some(POLL_INTERVAL))?;
                    let auth_deadline = deadline.min(Instant::now() + Duration::from_secs(1));
                    if let Ok(received) = read_frame(&mut stream, 64, cancelled, auth_deadline)
                        && received.len() == token.len()
                        && received
                            .iter()
                            .zip(token.bytes())
                            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
                            == 0
                    {
                        return Ok(Self { stream, next: 0 });
                    }
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(POLL_INTERVAL)
                }
                Err(error) => return Err(error).context("Accept private Core connection"),
            }
        }
    }

    pub(crate) fn call(
        &mut self,
        method: &str,
        arguments: Value,
        expected: Value,
        cancelled: &AtomicBool,
    ) -> Result<()> {
        self.next += 1;
        let id = self.next.to_string();
        let encoded = serde_json::to_vec(&json!({"id":id,"method":method,"arguments":arguments}))?;
        ensure!(encoded.len() <= MAX_REQUEST, "Core request is too large");
        let deadline = Instant::now() + CALL_TIMEOUT;
        write_all(
            &mut self.stream,
            &(encoded.len() as u32).to_le_bytes(),
            cancelled,
            deadline,
        )?;
        write_all(&mut self.stream, &encoded, cancelled, deadline)?;
        loop {
            let response = read_frame(&mut self.stream, MAX_RESPONSE, cancelled, deadline)?;
            let response: Value =
                serde_json::from_slice(&response).context("Invalid Core response")?;
            if response["id"].as_str() != Some(id.as_str()) {
                continue;
            }
            ensure!(
                response["error"].is_null()
                    && response["file"].is_null()
                    && response["result"] == expected,
                "Core rejected {method}"
            );
            return Ok(());
        }
    }
}

fn check_deadline(cancelled: &AtomicBool, deadline: Instant) -> Result<()> {
    ensure!(!cancelled.load(Ordering::Acquire), "Core session cancelled");
    ensure!(Instant::now() < deadline, "Core command timed out");
    Ok(())
}

fn read_frame(
    stream: &mut TcpStream,
    limit: usize,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let mut header = [0; 4];
    read_exact(stream, &mut header, cancelled, deadline)?;
    let length = u32::from_le_bytes(header) as usize;
    ensure!(length <= limit, "Core frame is too large");
    let mut body = vec![0; length];
    read_exact(stream, &mut body, cancelled, deadline)?;
    Ok(body)
}

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

fn read_exact(
    stream: &mut TcpStream,
    mut bytes: &mut [u8],
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<()> {
    while !bytes.is_empty() {
        check_deadline(cancelled, deadline)?;
        match stream.read(bytes) {
            Ok(0) => bail!("Core connection closed"),
            Ok(read) => bytes = &mut bytes[read..],
            Err(error) if retryable(&error) => continue,
            Err(error) => return Err(error).context("Read private Core connection"),
        }
    }
    Ok(())
}

fn write_all(
    stream: &mut TcpStream,
    mut bytes: &[u8],
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<()> {
    while !bytes.is_empty() {
        check_deadline(cancelled, deadline)?;
        match stream.write(bytes) {
            Ok(0) => bail!("Core connection closed"),
            Ok(written) => bytes = &bytes[written..],
            Err(error) if retryable(&error) => continue,
            Err(error) => return Err(error).context("Write private Core connection"),
        }
    }
    Ok(())
}
