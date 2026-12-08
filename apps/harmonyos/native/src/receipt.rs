use anyhow::{Context, Result, ensure};
use clash_client_core::config::atomic_write;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Read},
    path::{Path, PathBuf},
};

const RECEIPT: &str = "receipt.json";
const MAX_RECEIPT: u64 = 512;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Phase {
    Starting,
    Ready,
    Stopping,
    Stopped,
    Failed,
}

impl Phase {
    fn terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Failed)
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Receipt {
    pub(crate) generation: String,
    pub(crate) phase: Phase,
}

pub(crate) struct Lease {
    dir: PathBuf,
    receipt: Receipt,
    live: Option<File>,
    _exclusive: File,
}

impl Lease {
    pub(crate) fn begin(root: &Path, generation: &str) -> Result<Self> {
        ensure!(
            root.is_absolute() && valid_generation(generation),
            "Invalid VPN generation"
        );
        let dir = root.join("vpn");
        fs::create_dir_all(&dir)?;
        let exclusive = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("extension.lock"))?;
        exclusive
            .try_lock()
            .context("VPN Extension is already active")?;
        if let Some(previous) = read_record(&dir)? {
            ensure!(
                previous.generation != generation,
                "VPN generation already used"
            );
            let _ = fs::remove_file(live_path(&dir, &previous.generation));
        }
        let live = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(live_path(&dir, generation))?;
        let lease = Self {
            dir,
            live: Some(live),
            _exclusive: exclusive,
            receipt: Receipt {
                generation: generation.into(),
                phase: Phase::Starting,
            },
        };
        lease
            .live
            .as_ref()
            .expect("Lease has a live file")
            .try_lock()?;
        lease.write(Phase::Starting)?;
        Ok(lease)
    }

    pub(crate) fn publish(&mut self, phase: Phase) -> Result<()> {
        use Phase::*;
        ensure!(
            matches!(
                (self.receipt.phase, phase),
                (Starting, Ready | Stopping) | (Ready, Stopping) | (Stopping, Stopped | Failed)
            ),
            "Invalid VPN receipt transition"
        );
        self.write(phase)?;
        self.receipt.phase = phase;
        Ok(())
    }

    pub(crate) fn phase(&self) -> Phase {
        self.receipt.phase
    }

    fn write(&self, phase: Phase) -> Result<()> {
        let record = Receipt {
            generation: self.receipt.generation.clone(),
            phase,
        };
        atomic_write(&self.dir.join(RECEIPT), &serde_json::to_vec(&record)?)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.live.take();
        let _ = fs::remove_file(live_path(&self.dir, &self.receipt.generation));
    }
}

pub(crate) fn read_receipt(root: &Path) -> Result<Option<Receipt>> {
    let dir = root.join("vpn");
    let Some(record) = read_record(&dir)? else {
        return Ok(None);
    };
    if record.phase.terminal() {
        return Ok(Some(record));
    }
    let live = match OpenOptions::new()
        .read(true)
        .write(true)
        .open(live_path(&dir, &record.generation))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    match live.try_lock() {
        Ok(()) => Ok(None),
        Err(TryLockError::WouldBlock) => Ok(Some(record)),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

pub(crate) fn valid_generation(generation: &str) -> bool {
    generation.len() == 32
        && generation
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn live_path(dir: &Path, generation: &str) -> PathBuf {
    dir.join(format!("{generation}.lock"))
}

fn read_record(dir: &Path) -> Result<Option<Receipt>> {
    let file = match File::open(dir.join(RECEIPT)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_RECEIPT + 1).read_to_end(&mut bytes)?;
    ensure!((bytes.len() as u64) <= MAX_RECEIPT, "Oversized VPN receipt");
    let record: Receipt = serde_json::from_slice(&bytes)?;
    ensure!(valid_generation(&record.generation), "Invalid VPN receipt");
    Ok(Some(record))
}
