//! Disk-backed subscription commits. An interrupted commit is rolled back before
//! settings/profiles are loaded on the next launch.
use crate::config::{atomic_write, persist_file, remove_file};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

const JOURNAL: &str = "profile-transaction.json";
const TRANSACTION_DIR_PREFIX: &str = ".profile-transaction-";
const MAX_STALE_DIRECTORY_SCANS: usize = 64;
const MAX_STALE_DIRECTORY_CLEANUPS: usize = 8;
#[derive(Serialize, Deserialize)]
struct Entry {
    target: PathBuf,
    existed: bool,
    #[serde(default)]
    remove: bool,
}
#[derive(Serialize, Deserialize)]
struct Journal {
    directory: String,
    entries: Vec<Entry>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    restore: bool,
}

pub struct Transaction {
    root: PathBuf,
    directory: PathBuf,
    temporary: Option<tempfile::TempDir>,
    journal: Journal,
    prepared: bool,
    cleanup_warning: Option<String>,
}
const MAX_ENTRIES: usize = 5; // Removing a bound active profile stages its catalog, profile, index, settings and runtime.
const MAX_JOURNAL_BYTES: u64 = 64 * 1024;
// A backup contains the manifest plus profiles and optional override. The
// restore additionally publishes its index, settings and runtime config.
const MAX_RESTORE_ENTRIES: usize = crate::config::backup::MAX_ENTRIES + 2;
const MAX_RESTORE_JOURNAL_BYTES: u64 = 256 * 1024;

impl Journal {
    fn entry_limit(&self) -> usize {
        if self.restore {
            MAX_RESTORE_ENTRIES
        } else {
            MAX_ENTRIES
        }
    }

    fn byte_limit(&self) -> u64 {
        if self.restore {
            MAX_RESTORE_JOURNAL_BYTES
        } else {
            MAX_JOURNAL_BYTES
        }
    }

    fn permits(&self, path: &Path, remove: bool) -> bool {
        if !allowed(path) {
            return false;
        }
        if !self.restore {
            return true;
        }
        !remove
            && path != Path::new("rule-sets.json")
            && (path.parent() != Some(Path::new("profiles"))
                || path
                    .file_stem()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        uuid::Uuid::parse_str(name).is_ok_and(|id| id.to_string() == name)
                    }))
    }
}

fn allowed(path: &Path) -> bool {
    if [
        "settings.json",
        "application-capture.json",
        "profiles.json",
        "merge.yaml",
        "rule-sets.json",
        "runtime/config.yaml",
    ]
    .iter()
    .any(|target| path == Path::new(target))
    {
        return true;
    }
    path.parent() == Some(Path::new("profiles"))
        && path.extension().is_some_and(|s| s == "yaml")
        && path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| uuid::Uuid::parse_str(s).is_ok())
}
fn copy_atomic(source: &Path, target: &Path) -> Result<()> {
    let parent = target.parent().context("无效配置路径")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    std::io::copy(&mut fs::File::open(source)?, &mut temporary)?;
    temporary.as_file().sync_all()?;
    persist_file(temporary, target)
        .with_context(|| format!("提交配置文件失败：{}", target.display()))
}
impl Transaction {
    pub fn new(root: &Path) -> Result<Self> {
        Self::create(root, false)
    }

    pub fn new_restore(root: &Path) -> Result<Self> {
        Self::create(root, true)
    }

    fn create(root: &Path, restore: bool) -> Result<Self> {
        ensure!(!pending(root)?, "上次配置提交未恢复，请重新启动客户端");
        let temporary = tempfile::Builder::new()
            .prefix(TRANSACTION_DIR_PREFIX)
            .tempdir_in(root)?;
        let directory = temporary.path().to_owned();
        let journal = Journal {
            directory: directory
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            entries: vec![],
            restore,
        };
        Ok(Self {
            root: root.into(),
            directory,
            temporary: Some(temporary),
            journal,
            prepared: false,
            cleanup_warning: None,
        })
    }
    pub fn stage(&mut self, target: &Path, bytes: &[u8]) -> Result<()> {
        self.stage_entry(target, Some(bytes))
    }
    pub fn stage_remove(&mut self, target: &Path) -> Result<()> {
        self.stage_entry(target, None)
    }
    fn stage_entry(&mut self, target: &Path, bytes: Option<&[u8]>) -> Result<()> {
        ensure!(!self.prepared, "配置事务已经准备完成");
        let relative = target
            .strip_prefix(&self.root)
            .context("配置路径不在数据目录内")?;
        ensure!(
            self.journal.permits(relative, bytes.is_none()),
            "无效的配置事务目标"
        );
        ensure!(
            !self
                .journal
                .entries
                .iter()
                .any(|entry| entry.target == relative),
            "重复的配置事务目标"
        );
        ensure!(
            self.journal.entries.len() < self.journal.entry_limit(),
            "配置事务目标过多"
        );
        fs::create_dir_all(target.parent().context("无效配置路径")?)?;
        if self.journal.restore {
            check_restore_parent(&self.root, target)?;
        }
        let metadata = if self.journal.restore {
            fs::symlink_metadata(target)
        } else {
            fs::metadata(target)
        };
        let existed = match metadata {
            Ok(metadata) => {
                ensure!(metadata.is_file(), "配置目标不是普通文件");
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        let index = self.journal.entries.len();
        if existed {
            let backup = self.directory.join(format!("{index}.old"));
            fs::copy(target, &backup)?;
            fs::OpenOptions::new()
                .write(true)
                .open(backup)?
                .sync_all()?;
        }
        if let Some(bytes) = bytes {
            let mut staged = fs::File::create(self.directory.join(format!("{index}.new")))?;
            staged.write_all(bytes)?;
            staged.sync_all()?;
        }
        self.journal.entries.push(Entry {
            target: relative.into(),
            existed,
            remove: bytes.is_none(),
        });
        Ok(())
    }
    pub fn prepare(&mut self) -> Result<()> {
        ensure!(
            !self.prepared && !self.journal.entries.is_empty(),
            "无效的配置事务"
        );
        // Record recovery before any live file or running core is changed.
        let bytes = serde_json::to_vec(&self.journal)?;
        ensure!(
            bytes.len() as u64 <= self.journal.byte_limit(),
            "配置恢复记录超过限制"
        );
        atomic_write(&self.root.join(JOURNAL), &bytes)?;
        self.directory = self.temporary.take().unwrap().keep();
        self.prepared = true;
        Ok(())
    }
    pub fn cleanup_warning(&self) -> Option<&str> {
        self.cleanup_warning.as_deref()
    }

    pub fn take_cleanup_warning(&mut self) -> Option<String> {
        self.cleanup_warning.take()
    }

    pub fn commit_with_logs(&mut self, logs: &crate::runtime::logging::LogBuffer) -> Result<()> {
        let result = self.commit();
        if let Some(warning) = self.take_cleanup_warning() {
            crate::runtime::logging::append(logs, format!("[客户端] {warning}"));
        }
        result
    }

    pub fn commit(&mut self) -> Result<()> {
        ensure!(self.prepared, "配置事务未准备");
        if self.journal.restore {
            for entry in &self.journal.entries {
                check_restore_parent(&self.root, &self.root.join(&entry.target))?;
            }
        }
        for (index, entry) in self.journal.entries.iter().enumerate() {
            if entry.remove {
                remove_if_present(&self.root.join(&entry.target))?;
            } else {
                copy_atomic(
                    &self.directory.join(format!("{index}.new")),
                    &self.root.join(&entry.target),
                )?;
            }
        }
        self.finish()
    }
    pub fn rollback(&mut self) -> Result<()> {
        ensure!(self.prepared, "配置事务未准备");
        restore(&self.root, &self.directory, &self.journal)?;
        self.finish()
    }
    fn finish(&mut self) -> Result<()> {
        let journal = self.root.join(JOURNAL);
        remove_file(&journal)
            .with_context(|| format!("无法完成配置事务，保留恢复记录：{}", journal.display()))?;
        self.prepared = false;
        self.cleanup_warning =
            remove_transaction_directory(&self.directory, "配置事务完成后清理临时目录失败");
        Ok(())
    }
}

fn remove_transaction_directory(directory: &Path, context: &str) -> Option<String> {
    match fs::remove_dir_all(directory) {
        Ok(()) => None,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => Some(format!("{context}（{}）：{error}", directory.display())),
    }
}

fn prune_stale_directories_with(
    root: &Path,
    warnings: &mut Vec<String>,
    remove_dir: impl Fn(&Path) -> std::io::Result<()>,
) {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            warnings.push(format!(
                "扫描残留配置事务目录失败（{}）：{error}",
                root.display()
            ));
            return;
        }
    };
    let mut cleaned = 0usize;
    for entry in entries.take(MAX_STALE_DIRECTORY_SCANS) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                warnings.push(format!(
                    "读取残留配置事务目录项失败（{}）：{error}",
                    root.display()
                ));
                continue;
            }
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with(TRANSACTION_DIR_PREFIX)
            || !entry.file_type().is_ok_and(|kind| kind.is_dir())
        {
            continue;
        }
        if cleaned >= MAX_STALE_DIRECTORY_CLEANUPS {
            break;
        }
        cleaned += 1;
        let path = entry.path();
        if let Err(error) = remove_dir(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            warnings.push(format!(
                "清理残留配置事务目录失败（{}）：{error}",
                path.display()
            ));
        }
    }
}
pub fn pending(root: &Path) -> Result<bool> {
    match fs::symlink_metadata(root.join(JOURNAL)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => {
            Err(error).with_context(|| format!("无法检查配置恢复记录：{}", root.display()))
        }
    }
}
fn remove_if_present(path: &Path) -> Result<()> {
    match remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("无法删除配置文件：{}", path.display())),
    }
}
fn restore(root: &Path, directory: &Path, journal: &Journal) -> Result<()> {
    // Check recovery sources before modifying any target.
    for (index, entry) in journal.entries.iter().enumerate() {
        if journal.restore {
            check_restore_parent(root, &root.join(&entry.target))?;
        }
        if entry.existed {
            let path = directory.join(format!("{index}.old"));
            ensure!(
                if journal.restore {
                    fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_file())
                } else {
                    path.is_file()
                },
                "配置恢复文件缺失"
            );
        }
    }
    for (index, entry) in journal.entries.iter().enumerate().rev() {
        let target = root.join(&entry.target);
        if entry.existed {
            copy_atomic(&directory.join(format!("{index}.old")), &target)?;
        } else {
            remove_if_present(&target)?;
        }
    }
    Ok(())
}

fn check_restore_parent(root: &Path, target: &Path) -> Result<()> {
    let relative = target.strip_prefix(root)?;
    let parent = relative.parent().context("无效配置路径")?;
    let canonical = root.canonicalize()?;
    ensure!(
        root.join(parent).canonicalize()? == canonical.join(parent),
        "配置事务目录不能使用链接"
    );
    Ok(())
}
pub fn recover(root: &Path) -> Result<bool> {
    let (recovered, _) = recover_with_warnings(root)?;
    Ok(recovered)
}

pub fn recover_with_warnings(root: &Path) -> Result<(bool, Vec<String>)> {
    let mut warnings = Vec::new();
    let path = root.join(JOURNAL);
    let file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            prune_stale_directories_with(root, &mut warnings, |dir| fs::remove_dir_all(dir));
            return Ok((false, warnings));
        }
        Err(error) => {
            return Err(error).with_context(|| format!("无法读取配置恢复记录：{}", path.display()));
        }
    };
    let mut bytes = Vec::new();
    file.take(MAX_RESTORE_JOURNAL_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_RESTORE_JOURNAL_BYTES,
        "配置恢复记录超过限制"
    );
    let journal: Journal = serde_json::from_slice(&bytes)?;
    ensure!(
        journal.directory.starts_with(TRANSACTION_DIR_PREFIX)
            && Path::new(&journal.directory).components().count() == 1,
        "配置恢复目录无效"
    );
    ensure!(
        bytes.len() as u64 <= journal.byte_limit()
            && (1..=journal.entry_limit()).contains(&journal.entries.len())
            && journal
                .entries
                .iter()
                .all(|entry| journal.permits(&entry.target, entry.remove))
            && journal
                .entries
                .iter()
                .map(|entry| &entry.target)
                .collect::<BTreeSet<_>>()
                .len()
                == journal.entries.len(),
        "配置恢复目标无效"
    );
    let directory = root.join(&journal.directory);
    if journal.restore {
        check_restore_parent(root, &directory.join("0.old"))?;
    }
    restore(root, &directory, &journal).context("恢复上次中断的订阅提交失败")?;
    remove_file(&path).with_context(|| format!("无法删除配置恢复记录：{}", path.display()))?;
    if let Some(warning) =
        remove_transaction_directory(&directory, "配置事务恢复后清理临时目录失败")
    {
        warnings.push(warning);
    }
    prune_stale_directories_with(root, &mut warnings, |dir| fs::remove_dir_all(dir));
    Ok((true, warnings))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn startup_recovery_waits_for_a_temporary_journal_lock() {
        use std::os::windows::fs::OpenOptionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let target = root.join("settings.json");
        fs::write(&target, b"old settings").unwrap();
        let mut transaction = Transaction::new(root).unwrap();
        transaction.stage(&target, b"new settings").unwrap();
        transaction.prepare().unwrap();
        fs::write(&target, b"partial settings").unwrap();
        drop(transaction);
        let journal = root.join(JOURNAL);
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(3) // FILE_SHARE_READ | FILE_SHARE_WRITE, no delete sharing.
            .open(&journal)
            .unwrap();
        // The direct deletion used in 0.4.13 fails here. The recovery path
        // below must succeed once the reader releases its Windows handle.
        assert!(matches!(
            fs::remove_file(&journal).unwrap_err().raw_os_error(),
            Some(5 | 32 | 33)
        ));
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            drop(reader);
        });
        let result = recover(root);
        release.join().unwrap();
        assert!(result.unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"old settings");
        assert!(!journal.exists());
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn locked_journal_keeps_recovery_material_until_the_next_startup() {
        use std::os::windows::fs::OpenOptionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let target = root.join("settings.json");
        fs::write(&target, b"old settings").unwrap();
        let mut transaction = Transaction::new(root).unwrap();
        transaction.stage(&target, b"new settings").unwrap();
        transaction.prepare().unwrap();
        let journal = root.join(JOURNAL);
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(3)
            .open(&journal)
            .unwrap();
        let error = transaction.commit().unwrap_err();
        assert!(format!("{error:#}").contains("profile-transaction.json"));
        assert!(journal.exists());
        assert!(transaction.directory.join("0.old").is_file());
        assert_eq!(fs::read(&target).unwrap(), b"new settings");
        drop(reader);
        drop(transaction);
        assert!(recover(root).unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"old settings");
        assert!(!journal.exists());
    }
    #[test]
    fn deleted_profile_is_restored_after_an_interrupted_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir(root.join("profiles")).unwrap();
        let path = root
            .join("profiles")
            .join(format!("{}.yaml", uuid::Uuid::new_v4()));
        fs::write(&path, b"old profile").unwrap();
        let mut tx = Transaction::new(root).unwrap();
        tx.stage_remove(&path).unwrap();
        tx.prepare().unwrap();
        fs::remove_file(&path).unwrap();
        drop(tx);
        assert!(recover(root).unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"old profile");
        let mut tx = Transaction::new(root).unwrap();
        tx.stage_remove(&path).unwrap();
        tx.prepare().unwrap();
        tx.commit().unwrap();
        assert!(!path.exists());
    }
    #[test]
    fn abandoned_partial_commit_restores_files_and_removes_new_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(root.join("settings.json"), b"old settings").unwrap();
        let mut tx = Transaction::new(root).unwrap();
        tx.stage(&root.join("settings.json"), b"new settings")
            .unwrap();
        tx.stage(&root.join("profiles.json"), b"new profiles")
            .unwrap();
        tx.prepare().unwrap();
        fs::write(root.join("settings.json"), b"partial settings").unwrap();
        fs::write(root.join("profiles.json"), b"partial profiles").unwrap();
        drop(tx);
        assert!(recover(root).unwrap());
        assert_eq!(
            fs::read(root.join("settings.json")).unwrap(),
            b"old settings"
        );
        assert!(!root.join("profiles.json").exists());
        assert!(!recover(root).unwrap());
    }
    #[test]
    fn interrupted_bulk_restore_recovers_after_the_old_journal_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let mut tx = Transaction::new_restore(root).unwrap();
        tx.stage(&root.join("settings.json"), b"new settings")
            .unwrap();
        let paths: Vec<_> = (0..1024_u128)
            .map(|index| {
                root.join("profiles")
                    .join(format!("{}.yaml", uuid::Uuid::from_u128(index)))
            })
            .collect();
        fs::create_dir(root.join("profiles")).unwrap();
        fs::write(&paths[0], b"old profile").unwrap();
        for path in &paths {
            tx.stage(path, b"new profile").unwrap();
        }
        tx.prepare().unwrap();
        assert!(fs::metadata(root.join(JOURNAL)).unwrap().len() > 64 * 1024);
        fs::write(&paths[0], b"partial profile").unwrap();
        fs::write(&paths[1], b"partial added profile").unwrap();
        fs::write(root.join("settings.json"), b"partial settings").unwrap();
        drop(tx);
        assert!(recover(root).unwrap());
        assert!(!root.join("settings.json").exists());
        assert_eq!(fs::read(&paths[0]).unwrap(), b"old profile");
        assert!(paths[1..].iter().all(|path| !path.exists()));
        assert!(!pending(root).unwrap());
    }

    #[test]
    fn failed_commit_keeps_recovery_material_and_can_roll_back() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(root.join("settings.json"), b"old").unwrap();
        let mut tx = Transaction::new(root).unwrap();
        tx.stage(&root.join("settings.json"), b"new").unwrap();
        tx.stage(&root.join("profiles.json"), b"profiles").unwrap();
        tx.prepare().unwrap();
        fs::create_dir(root.join("profiles.json")).unwrap();
        assert!(tx.commit().is_err());
        assert_eq!(fs::read(root.join("settings.json")).unwrap(), b"new");
        assert!(root.join(JOURNAL).exists());
        fs::remove_dir(root.join("profiles.json")).unwrap();
        tx.rollback().unwrap();
        assert_eq!(fs::read(root.join("settings.json")).unwrap(), b"old");
    }
    #[test]
    fn successful_commit_and_invalid_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let mut tx = Transaction::new(root).unwrap();
        assert!(tx.stage(&root.join("../outside"), b"bad").is_err());
        tx.stage(&root.join("settings.json"), b"new").unwrap();
        tx.prepare().unwrap();
        tx.commit().unwrap();
        assert_eq!(fs::read(root.join("settings.json")).unwrap(), b"new");
        assert!(!recover(root).unwrap());
    }

    #[test]
    fn runtime_path_uses_native_platform_components() {
        assert!(allowed(&Path::new("runtime").join("config.yaml")));
        assert!(!allowed(&Path::new("runtime").join("other.yaml")));
        assert!(!allowed(Path::new("runtime/../settings.json")));
    }

    #[test]
    fn stale_transaction_directories_are_bounded_cleaned_and_failures_recorded() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let mut stale = Vec::new();
        for index in 0..(MAX_STALE_DIRECTORY_CLEANUPS + 2) {
            let dir = root.join(format!("{TRANSACTION_DIR_PREFIX}stale-{index}"));
            fs::create_dir(&dir).unwrap();
            stale.push(dir);
        }
        let unrelated = root.join("keep-me");
        fs::create_dir(&unrelated).unwrap();

        let mut warnings = Vec::new();
        let failed = std::cell::RefCell::new(None::<PathBuf>);
        prune_stale_directories_with(root, &mut warnings, |dir| {
            let mut slot = failed.borrow_mut();
            if slot.is_none() {
                *slot = Some(dir.to_path_buf());
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "locked",
                ))
            } else {
                fs::remove_dir_all(dir)
            }
        });
        let locked_dir = failed.into_inner().unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains(&locked_dir.display().to_string()));
        assert!(locked_dir.is_dir());
        assert!(unrelated.is_dir());

        let remaining = stale.iter().filter(|dir| dir.exists()).count();
        assert_eq!(remaining, 3);

        let (recovered, final_warnings) = recover_with_warnings(root).unwrap();
        assert!(!recovered);
        assert!(final_warnings.is_empty());
        assert!(stale.iter().all(|dir| !dir.exists()));
        assert!(unrelated.is_dir());
    }
}
