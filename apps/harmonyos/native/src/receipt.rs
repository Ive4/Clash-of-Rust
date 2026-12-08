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
    Requested,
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

pub(crate) fn reserve(root: &Path, generation: &str) -> Result<()> {
    let (dir, _exclusive) = lock_extension(root, generation)?;
    let previous = read_record(&dir)?;
    ensure!(
        previous.as_ref().is_none_or(|record| {
            record.phase == Phase::Stopped && record.generation != generation
        }),
        "The previous VPN request needs cleanup"
    );
    write_record(&dir, generation, Phase::Requested)?;
    if let Some(previous) = previous {
        let _ = fs::remove_file(live_path(&dir, &previous.generation));
    }
    Ok(())
}

pub(crate) fn retire(root: &Path, generation: &str, failed: bool) -> Result<()> {
    let (dir, _exclusive) = lock_extension(root, generation)?;
    let current = read_record(&dir)?
        .filter(|record| record.generation == generation)
        .context("VPN generation changed")?;
    let phase = if failed {
        Phase::Failed
    } else {
        Phase::Stopped
    };
    ensure!(
        current.phase != Phase::Stopped || !failed,
        "VPN cleanup already confirmed"
    );
    write_record(&dir, generation, phase)
}

impl Lease {
    pub(crate) fn begin(root: &Path, generation: &str) -> Result<Self> {
        let (dir, exclusive) = lock_extension(root, generation)?;
        ensure!(
            read_record(&dir)?.is_some_and(|record| {
                record.phase == Phase::Requested && record.generation == generation
            }),
            "The VPN start request is no longer current"
        );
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
        write_record(&lease.dir, generation, Phase::Starting)?;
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
        write_record(&self.dir, &self.receipt.generation, phase)?;
        self.receipt.phase = phase;
        Ok(())
    }

    pub(crate) fn phase(&self) -> Phase {
        self.receipt.phase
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
    let Some(mut record) = read_record(&dir)? else {
        return Ok(None);
    };
    if record.phase.terminal() || record.phase == Phase::Requested {
        return Ok(Some(record));
    }
    let live = OpenOptions::new()
        .read(true)
        .write(true)
        .open(live_path(&dir, &record.generation));
    match live {
        Ok(file) => match file.try_lock() {
            Ok(()) => record.phase = Phase::Failed,
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(error)) => return Err(error.into()),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => record.phase = Phase::Failed,
        Err(error) => return Err(error.into()),
    }
    Ok(Some(record))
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

fn lock_extension(root: &Path, generation: &str) -> Result<(PathBuf, File)> {
    ensure!(
        root.is_absolute() && valid_generation(generation),
        "Invalid VPN generation"
    );
    let dir = root.join("vpn");
    fs::create_dir_all(&dir)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("extension.lock"))?;
    lock.try_lock().context("VPN Extension is already active")?;
    Ok((dir, lock))
}

fn write_record(dir: &Path, generation: &str, phase: Phase) -> Result<()> {
    let record = Receipt {
        generation: generation.into(),
        phase,
    };
    atomic_write(&dir.join(RECEIPT), &serde_json::to_vec(&record)?)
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
