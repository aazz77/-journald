//! 守护进程的存储层：runtime/persistent 目录、按 uid 分文件、轮转、空间限制、flush。

use crate::config::{Config, SplitMode, StorageMode};
use crate::reader::JournalReader;
use crate::util::{format_bytes, id_to_hex, random_id, Id128};
use crate::vacuum::{self, VacuumLimits};
use crate::writer::{archive_stale, JournalWriter, NewEntry};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

pub const SYSTEM_UID_MAX: u32 = 999;
const MAX_USER_FILES: usize = 64;
const MIN_FILE_SIZE: u64 = 512 * 1024;
const GIB4: u64 = 4 << 30;

pub struct Metrics {
    pub max_use: u64,
    pub max_file_size: u64,
    pub keep_free: u64,
    pub max_files: u64,
}

struct Backend {
    dir: PathBuf,
    seqnum_id: Id128,
    seqnum: u64,
    metrics: Metrics,
    limits_is_runtime: bool,
}

struct Managed {
    w: JournalWriter,
}

pub struct Storage {
    pub cfg: Config,
    machine_id: Id128,
    boot_id: Id128,
    runtime: Option<Backend>,
    system: Option<Backend>,
    uses_system: bool,
    /// key 0 = system.journal，否则 uid
    files: HashMap<u32, Managed>,
    journal_gid: Option<u32>,
    pub last_sync: std::time::Instant,
    dirty: bool,
}

fn lookup_group(name: &str) -> Option<u32> {
    let txt = fs::read_to_string("/etc/group").ok()?;
    for l in txt.lines() {
        let mut p = l.split(':');
        if p.next() == Some(name) {
            return p.nth(1)?.parse().ok();
        }
    }
    None
}

fn compute_metrics(dir: &Path, lim: &crate::config::Limits) -> Metrics {
    let probe = {
        let mut p = dir.to_path_buf();
        while !p.exists() && p.pop() {}
        p
    };
    let (total, avail) = crate::sys::fs_space(&probe).unwrap_or((1 << 40, 1 << 39));
    let used = vacuum::dir_usage(dir);
    let mut max_use = lim.max_use.unwrap_or_else(|| (total / 10).min(GIB4));
    let keep_free = lim.keep_free.unwrap_or_else(|| (total / 100 * 15).min(GIB4));
    // 保证文件系统剩余空间不低于 keep_free
    let allowed = (avail + used).saturating_sub(keep_free);
    max_use = max_use.min(allowed).max(1 << 20);
    let max_file_size = lim.max_file_size.unwrap_or(max_use / 8).clamp(MIN_FILE_SIZE, max_use.max(MIN_FILE_SIZE));
    Metrics { max_use, max_file_size, keep_free, max_files: lim.max_files }
}

/// 扫描目录里已有的 journal 文件，延续其 seqnum_id 与序号。
fn scan_seqnum(dir: &Path) -> Option<(Id128, u64)> {
    let mut best: Option<(u64, Id128, u64)> = None;
    for f in vacuum::scan_dir(dir) {
        if f.n_entries == 0 {
            continue;
        }
        let mut r = match JournalReader::open(&f.path) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let _ = r.refresh();
        let tail_seq = r.h.tail_entry_seqnum;
        let key = f.tail_realtime;
        if best.as_ref().is_none_or(|b| key >= b.0) {
            best = Some((key, r.h.seqnum_id, tail_seq));
        }
    }
    best.map(|(_, id, seq)| (id, seq))
}

fn ensure_dir(dir: &Path, gid: Option<u32>) -> io::Result<()> {
    if !dir.exists() {
        fs::DirBuilder::new().recursive(true).mode(0o2755).create(dir)?;
    }
    if let Some(g) = gid {
        let _ = crate::sys::chown_path(dir, u32::MAX, g);
    }
    Ok(())
}

impl Storage {
    pub fn new(cfg: Config, machine_id: Id128, boot_id: Id128) -> Storage {
        let mid = id_to_hex(&machine_id);
        let journal_gid = lookup_group("systemd-journal");
        let mut s = Storage {
            cfg,
            machine_id,
            boot_id,
            runtime: None,
            system: None,
            uses_system: false,
            files: HashMap::new(),
            journal_gid,
            last_sync: std::time::Instant::now(),
            dirty: false,
        };
        if s.cfg.storage == StorageMode::None {
            return s;
        }
        let run_dir = PathBuf::from("/run/log/journal").join(&mid);
        let var_dir = PathBuf::from("/var/log/journal").join(&mid);
        let var_parent_exists = Path::new("/var/log/journal").is_dir();
        let flushed = Path::new("/run/systemd/journal/flushed").exists();
        let want_system = match s.cfg.storage {
            StorageMode::Persistent => true,
            StorageMode::Auto => var_parent_exists,
            _ => false,
        };

        if want_system {
            if s.cfg.storage == StorageMode::Persistent {
                let _ = fs::create_dir_all("/var/log/journal");
            }
            if ensure_dir(&var_dir, journal_gid).is_ok() {
                s.system = Some(s.new_backend(var_dir, false));
            }
        }
        // runtime 目录：volatile 或 flush 之前的 auto/persistent
        let need_runtime = match s.cfg.storage {
            StorageMode::Volatile => true,
            StorageMode::Auto | StorageMode::Persistent => !(flushed && s.system.is_some()),
            StorageMode::None => false,
        };
        if (need_runtime || s.system.is_none())
            && ensure_dir(&run_dir, journal_gid).is_ok() {
                s.runtime = Some(s.new_backend(run_dir, true));
            }
        s.uses_system = s.system.is_some() && (flushed || s.runtime.is_none());
        s
    }

    fn new_backend(&self, dir: PathBuf, is_runtime: bool) -> Backend {
        // 先归档上次运行遗留的活动文件
        for f in vacuum::scan_dir(&dir) {
            if !f.archived {
                let _ = archive_stale(&f.path);
            }
        }
        let (seqnum_id, seqnum) = scan_seqnum(&dir).unwrap_or_else(|| (random_id(), 0));
        let lim = if is_runtime { &self.cfg.runtime } else { &self.cfg.system };
        let metrics = compute_metrics(&dir, lim);
        Backend { dir, seqnum_id, seqnum, metrics, limits_is_runtime: is_runtime }
    }

    fn backend_mut(&mut self) -> Option<&mut Backend> {
        if self.uses_system {
            self.system.as_mut()
        } else {
            self.runtime.as_mut()
        }
    }

    fn backend(&self) -> Option<&Backend> {
        if self.uses_system {
            self.system.as_ref()
        } else {
            self.runtime.as_ref()
        }
    }

    pub fn current_dir(&self) -> Option<&Path> {
        self.backend().map(|b| b.dir.as_path())
    }

    pub fn is_persistent(&self) -> bool {
        self.uses_system
    }

    fn file_key(&self, uid: u32) -> u32 {
        if self.cfg.split_mode == SplitMode::Uid && uid > SYSTEM_UID_MAX && uid != u32::MAX {
            uid
        } else {
            0
        }
    }

    fn needs_rotate(&self, m: &Managed, max_file_size: u64, now: u64, check_clock: bool) -> bool {
        m.w.size() >= max_file_size
            || m.w.rotate_suggested()
            || (self.cfg.max_file_us > 0 && now.saturating_sub(m.w.created_us) > self.cfg.max_file_us)
            || (check_clock && now < m.w.tail_realtime())
    }

    fn open_writer(&mut self, key: u32) -> io::Result<()> {
        let gid = self.journal_gid;
        let (dir, id, max) = match self.backend() {
            Some(b) => (b.dir.clone(), b.seqnum_id, b.metrics.max_file_size),
            None => return Err(io::Error::other("no journal storage available")),
        };
        let name = if key == 0 { "system.journal".to_string() } else { format!("user-{}.journal", key) };
        let path = dir.join(name);
        if path.exists() {
            let _ = archive_stale(&path);
        }
        if self.files.len() >= MAX_USER_FILES {
            // 淘汰最久未用的用户文件（这里简单地关闭任意一个非 system 文件）
            if let Some(k) = self.files.keys().copied().find(|k| *k != 0 && *k != key) {
                if let Some(mut m) = self.files.remove(&k) {
                    let _ = m.w.set_offline();
                }
            }
        }
        let owner = if key != 0 { Some((key, gid.unwrap_or(key))) } else { None };
        let w = JournalWriter::create(&path, self.machine_id, id, max, owner, gid)?;
        self.files.insert(key, Managed { w });
        Ok(())
    }

    /// 轮转某个文件：归档、重新创建时再 vacuum。
    fn rotate_key(&mut self, key: u32) {
        if let Some(m) = self.files.remove(&key) {
            let _ = m.w.archive();
        }
        self.vacuum_current();
    }

    pub fn vacuum_current(&mut self) {
        let max_retention = self.cfg.max_retention_us;
        let now = crate::sys::realtime_us();
        let lim_cfg = |rt: bool, cfg: &Config| if rt { cfg.runtime.clone() } else { cfg.system.clone() };
        let cfg = self.cfg.clone();
        for b in [self.runtime.as_mut(), self.system.as_mut()].into_iter().flatten() {
            b.metrics = compute_metrics(&b.dir, &lim_cfg(b.limits_is_runtime, &cfg));
            let lim = VacuumLimits {
                max_use: Some(b.metrics.max_use),
                max_files: Some(b.metrics.max_files),
                cutoff_realtime: (max_retention > 0).then(|| now.saturating_sub(max_retention)),
            };
            let _ = vacuum::vacuum(&b.dir, &lim);
        }
    }

    /// 追加一条日志。`ts` 为 None 时取当前时间；flush 时传入原始时间戳。
    pub fn append(
        &mut self,
        uid: u32,
        items: &[Vec<u8>],
        urgent: bool,
        ts: Option<(u64, u64, Id128)>,
    ) -> io::Result<()> {
        if self.cfg.storage == StorageMode::None {
            return Ok(());
        }
        let key = self.file_key(uid);
        let (now_rt, now_mono, boot) = match ts {
            Some(t) => t,
            None => (crate::sys::realtime_us(), crate::sys::monotonic_us(), self.boot_id),
        };
        let max_size = self.backend().map(|b| b.metrics.max_file_size).unwrap_or(MIN_FILE_SIZE);
        if let Some(m) = self.files.get(&key) {
            if self.needs_rotate(m, max_size, now_rt, ts.is_none()) {
                self.rotate_key(key);
            }
        }
        if !self.files.contains_key(&key) {
            self.open_writer(key)?;
        }
        let seqnum = {
            let b = self.backend_mut().ok_or_else(|| io::Error::other("no storage"))?;
            b.seqnum += 1;
            b.seqnum
        };
        let entry = NewEntry { seqnum, realtime: now_rt, monotonic: now_mono, boot_id: boot, items };
        let res = self.files.get_mut(&key).unwrap().w.append(&entry);
        if let Err(e) = res {
            // 写入失败（如 ENOSPC）：轮转并 vacuum 后重试一次
            self.rotate_key(key);
            self.open_writer(key)?;
            self.files.get_mut(&key).unwrap().w.append(&entry).map_err(|e2| {
                io::Error::other(format!("{} (after retry: {})", e, e2))
            })?;
        }
        self.dirty = true;
        if urgent {
            let _ = self.sync();
        }
        Ok(())
    }

    pub fn sync(&mut self) -> io::Result<()> {
        for m in self.files.values() {
            m.w.sync()?;
        }
        self.dirty = false;
        self.last_sync = std::time::Instant::now();
        Ok(())
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// SIGUSR2：归档全部活动文件并 vacuum（下次写入时创建新文件）。
    pub fn rotate_all(&mut self) {
        let keys: Vec<u32> = self.files.keys().copied().collect();
        for k in keys {
            if let Some(m) = self.files.remove(&k) {
                let _ = m.w.archive();
            }
        }
        self.vacuum_current();
    }

    /// 周期性检查：按时间轮转与空间限制。
    pub fn maintenance(&mut self) {
        let now = crate::sys::realtime_us();
        let max_size = self.backend().map(|b| b.metrics.max_file_size).unwrap_or(MIN_FILE_SIZE);
        let keys: Vec<u32> = self.files.keys().copied().collect();
        let mut rotated = false;
        for k in keys {
            if let Some(m) = self.files.get(&k) {
                if self.needs_rotate(m, max_size, now, false) {
                    self.rotate_key(k);
                    rotated = true;
                }
            }
        }
        if !rotated {
            self.vacuum_current();
        }
    }

    /// SIGUSR1 / `journalctl --flush`：把 /run 下的日志合并进 /var/log/journal。
    pub fn flush_to_system(&mut self) -> io::Result<bool> {
        if self.uses_system {
            let _ = fs::write("/run/systemd/journal/flushed", b"");
            return Ok(true);
        }
        if !matches!(self.cfg.storage, StorageMode::Auto | StorageMode::Persistent) {
            return Ok(false);
        }
        let mid = id_to_hex(&self.machine_id);
        if self.cfg.storage == StorageMode::Auto && !Path::new("/var/log/journal").is_dir() {
            return Ok(false);
        }
        let var_dir = PathBuf::from("/var/log/journal").join(&mid);
        let _ = fs::create_dir_all("/var/log/journal");
        ensure_dir(&var_dir, self.journal_gid)?;
        if self.system.is_none() {
            self.system = Some(self.new_backend(var_dir, false));
        }
        let runtime_dir = match &self.runtime {
            Some(b) => b.dir.clone(),
            None => {
                self.uses_system = true;
                return Ok(true);
            }
        };
        // 关闭运行时写入器，切换到 system 后台
        let keys: Vec<u32> = self.files.keys().copied().collect();
        for k in keys {
            if let Some(mut m) = self.files.remove(&k) {
                let _ = m.w.set_offline();
            }
        }
        self.uses_system = true;
        let mut files = vacuum::scan_dir(&runtime_dir);
        files.sort_by_key(|f| (f.head_realtime, f.head_seqnum));
        let mut copied = 0u64;
        for f in &files {
            let r = match JournalReader::open(&f.path) {
                Ok(r) => r,
                Err(_) => continue,
            };
            for k in 0..r.entry_count() {
                let off = match r.entry_offset(k) {
                    Some(o) => o,
                    None => continue,
                };
                let info = match r.entry_info(off) {
                    Some(i) => i,
                    None => continue,
                };
                let payloads = match r.entry_payloads(off) {
                    Some(p) => p,
                    None => continue,
                };
                let items: Vec<Vec<u8>> = payloads.into_iter().map(|p| p.into_owned()).collect();
                let uid = items
                    .iter()
                    .find_map(|p| p.strip_prefix(b"_UID=").and_then(|v| std::str::from_utf8(v).ok()?.parse::<u32>().ok()))
                    .unwrap_or(0);
                if self.append(uid, &items, false, Some((info.realtime, info.monotonic, info.boot_id))).is_ok() {
                    copied += 1;
                }
            }
        }
        for f in &files {
            let _ = fs::remove_file(&f.path);
        }
        let _ = fs::write("/run/systemd/journal/flushed", b"");
        let _ = copied;
        self.vacuum_current();
        Ok(true)
    }

    pub fn close(&mut self) {
        let keys: Vec<u32> = self.files.keys().copied().collect();
        for k in keys {
            if let Some(mut m) = self.files.remove(&k) {
                let _ = m.w.set_offline();
            }
        }
    }

    /// 与 journald 启动日志一致的空间描述。
    pub fn usage_message(&self) -> Option<String> {
        let b = self.backend()?;
        let used = vacuum::dir_usage(&b.dir);
        let (_, avail) = crate::sys::fs_space(&b.dir).unwrap_or((0, 0));
        let kind = if self.uses_system { "System" } else { "Runtime" };
        let cap_left = b.metrics.max_use.saturating_sub(used).min(avail);
        Some(format!(
            "{} Journal ({}) is {}, max {}, {} free.",
            kind,
            b.dir.display(),
            format_bytes(used),
            format_bytes(b.metrics.max_use),
            format_bytes(cap_left)
        ))
    }
}
