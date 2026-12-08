use crate::scope::{ScopeCandidate, validate_candidate};
use anyhow::{Context, Result, ensure};
use clash_client_core::application_scope::Scope;
use clash_client_core::config::atomic_write;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Read},
    path::{Path, PathBuf},
};

const RECEIPT: &str = "receipt.json";
const MAX_RECEIPT: u64 = 72 * 1024;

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

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Receipt {
    pub(crate) generation: String,
    pub(crate) phase: Phase,
    #[serde(flatten)]
    pub(crate) candidate: ScopeCandidate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_applied: Option<AppliedScope>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct AppliedScope {
    pub(crate) generation: String,
    pub(crate) scope: Scope,
}

pub(crate) struct Lease {
    dir: PathBuf,
    receipt: Receipt,
    live: Option<File>,
    _exclusive: File,
}

pub(crate) fn reserve(root: &Path, generation: &str, candidate: ScopeCandidate) -> Result<()> {
    candidate.validate()?;
    let (dir, _exclusive) = lock_extension(root, generation)?;
    let previous = read_record(&dir)?;
    ensure!(
        previous.as_ref().is_none_or(|record| {
            record.phase == Phase::Stopped && record.generation != generation
        }),
        "The previous VPN request needs cleanup"
    );
    if let Some(previous) = &previous {
        let _ = fs::remove_file(live_path(&dir, &previous.generation));
    }
    write_record(
        &dir,
        &Receipt {
            generation: generation.into(),
            phase: Phase::Requested,
            candidate,
            last_applied: previous.and_then(|record| record.last_applied),
        },
    )
}

pub(crate) fn retire(root: &Path, generation: &str, failed: bool) -> Result<()> {
    let (dir, _exclusive) = lock_extension(root, generation)?;
    let mut current = read_record(&dir)?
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
    current.phase = phase;
    current.candidate = ScopeCandidate::default();
    write_record(&dir, &current)
}

impl Lease {
    pub(crate) fn begin(root: &Path, generation: &str) -> Result<Self> {
        let (dir, exclusive) = lock_extension(root, generation)?;
        let mut receipt = read_record(&dir)?
            .filter(|record| record.phase == Phase::Requested && record.generation == generation)
            .context("The VPN start request is no longer current")?;
        receipt.phase = Phase::Starting;
        let live = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(live_path(&dir, generation))?;
        let lease = Self {
            dir,
            live: Some(live),
            _exclusive: exclusive,
            receipt,
        };
        lease
            .live
            .as_ref()
            .expect("Lease has a live file")
            .try_lock()?;
        write_record(&lease.dir, &lease.receipt)?;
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
        let mut record = self.receipt.clone();
        record.phase = phase;
        if phase == Ready {
            record.last_applied = Some(AppliedScope {
                generation: record.generation.clone(),
                scope: record.candidate.scope.clone(),
            });
        } else if phase.terminal() {
            record.candidate = ScopeCandidate::default();
        }
        write_record(&self.dir, &record)?;
        self.receipt = record;
        Ok(())
    }

    pub(crate) fn phase(&self) -> Phase {
        self.receipt.phase
    }

    pub(crate) fn candidate(&self) -> &ScopeCandidate {
        &self.receipt.candidate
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

fn write_record(dir: &Path, record: &Receipt) -> Result<()> {
    atomic_write(&dir.join(RECEIPT), &serde_json::to_vec(record)?)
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
    record.candidate.validate()?;
    if let Some(applied) = &record.last_applied {
        ensure!(
            valid_generation(&applied.generation),
            "Invalid applied VPN generation"
        );
        validate_candidate(&applied.scope)?;
    }
    Ok(Some(record))
}
