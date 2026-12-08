use super::{Event, capture, helper_command};
use anyhow::{Context, Result, ensure};
use clash_client_core::application_scope::Scope;
use std::{
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{ChildStdin, ChildStdout, Command},
    time::{interval, timeout},
};
use uuid::Uuid;

const LOST: u8 = u8::MAX;

#[derive(Clone)]
pub(crate) struct CaptureLaunch {
    request: capture::Request,
    state: Arc<State>,
}

struct State {
    command: AtomicU8,
    receipt: Mutex<(u8, Instant)>,
}

impl CaptureLaunch {
    pub(crate) fn new(generation: Uuid, scope: Scope) -> Self {
        Self {
            request: capture::Request { generation, scope },
            state: Arc::new(State {
                command: AtomicU8::new(capture::PREPARING),
                receipt: Mutex::new((capture::PREPARING, Instant::now())),
            }),
        }
    }

    pub(crate) fn command(&self) -> Result<Command> {
        let mut command = helper_command("--windows-capture-bridge")?;
        command.stdin(Stdio::piped());
        Ok(command)
    }

    pub(crate) fn active(&self) -> bool {
        let (received, latest) = *self.state.receipt.lock().expect("capture receipt");
        received == capture::ACTIVE
            && self.state.command.load(Ordering::Acquire) == capture::ACTIVE
            && latest.elapsed() < Duration::from_secs(3)
    }

    pub(crate) async fn activate(&self) -> Result<()> {
        self.wait_for(capture::PREPARED).await?;
        self.state
            .command
            .compare_exchange(
                capture::PREPARING,
                capture::ACTIVE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_| anyhow::anyhow!("Windows capture generation already used"))?;
        self.wait_for(capture::ACTIVE).await
    }

    pub(crate) fn release(&self) {
        self.state.command.store(capture::CLOSED, Ordering::Release);
    }

    pub(crate) async fn closed(&self) -> Result<()> {
        self.wait_for(capture::CLOSED).await
    }

    async fn wait_for(&self, expected: u8) -> Result<()> {
        timeout(Duration::from_secs(15), async {
            loop {
                let received = self.state.receipt.lock().expect("capture receipt").0;
                if received == expected {
                    return Ok(());
                }
                ensure!(
                    received != capture::CLOSED && received != LOST,
                    "Windows capture bridge ended"
                );
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .context("Windows capture receipt timeout")?
    }

    pub(crate) async fn monitor(
        self,
        mut input: ChildStdin,
        output: ChildStdout,
        mut log: impl FnMut(String),
    ) {
        let _ = self.monitor_inner(&mut input, output, &mut log).await;
        let mut receipt = self.state.receipt.lock().expect("capture receipt");
        if receipt.0 != capture::CLOSED {
            *receipt = (LOST, Instant::now());
        }
    }

    async fn monitor_inner(
        &self,
        input: &mut ChildStdin,
        output: ChildStdout,
        log: &mut impl FnMut(String),
    ) -> Result<()> {
        let mut wire = serde_json::to_vec(&self.request)?;
        wire.push(b'\n');
        ensure!(
            wire.len() <= 64 * 1024,
            "Windows capture request exceeds the pipe limit"
        );
        input.write_all(&wire).await?;
        let mut lines = BufReader::new(output).lines();
        let mut poll = interval(Duration::from_millis(30));
        let mut sent = capture::PREPARING;
        loop {
            tokio::select! {
                line = lines.next_line() => {
                    let Some(line) = line? else { break };
                    let event: Event = serde_json::from_str(&line)?;
                    self.record(event.capture)?;
                    if let Some(line) = event.line {
                        log(line);
                    }
                    ensure!(event.error.is_none() && event.exit.is_none(), "Windows capture bridge exited");
                }
                _ = poll.tick() => {
                    let command = self.state.command.load(Ordering::Acquire);
                    if command != sent {
                        input.write_u8(command).await?;
                        sent = command;
                    }
                }
            }
        }
        Ok(())
    }

    fn record(&self, receipt: Option<(Uuid, u8)>) -> Result<()> {
        let Some((generation, state)) = receipt else {
            return Ok(());
        };
        ensure!(
            generation == self.request.generation,
            "Windows capture bridge returned a stale generation"
        );
        let mut current = self.state.receipt.lock().expect("capture receipt");
        ensure!(
            state >= current.0 && state <= capture::CLOSED,
            "Invalid Windows capture receipt"
        );
        ensure!(
            state != capture::ACTIVE
                || self.state.command.load(Ordering::Acquire) >= capture::ACTIVE,
            "Windows capture activated before its owner requested it"
        );
        *current = (state, Instant::now());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn application_capture_windows_requires_matching_ready_and_close_receipts() {
        let generation = Uuid::new_v4();
        let launch = CaptureLaunch::new(generation, Scope::default());
        assert!(launch.record(Some((generation, capture::ACTIVE))).is_err());
        assert!(
            launch
                .record(Some((Uuid::new_v4(), capture::PREPARED)))
                .is_err()
        );
        assert!(!launch.active());
        launch
            .record(Some((generation, capture::PREPARED)))
            .unwrap();

        let activate = launch.activate();
        tokio::pin!(activate);
        assert!(
            timeout(Duration::from_millis(60), &mut activate)
                .await
                .is_err()
        );
        assert!(!launch.active());
        launch.record(Some((generation, capture::ACTIVE))).unwrap();
        activate.await.unwrap();
        assert!(launch.active());

        launch.release();
        assert!(!launch.active());
        let close = launch.closed();
        tokio::pin!(close);
        assert!(
            timeout(Duration::from_millis(60), &mut close)
                .await
                .is_err()
        );
        launch.record(Some((generation, capture::CLOSED))).unwrap();
        close.await.unwrap();
    }
}
