//! journal 目录扫描与 vacuum（守护进程的空间限制与 `journalctl --vacuum-*` 共用）。

use crate::format::{Header, HEADER_SIZE, STATE_ARCHIVED};
use crate::util::{format_bytes, Id128};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct JFile {
    pub path: PathBuf,
    pub size: u64,
    /// 已归档（或被废弃的 .journal~），可被 vacuum 删除
    pub archived: bool,
    pub head_realtime: u64,
    pub tail_realtime: u64,
    pub head_seqnum: u64,
    pub seqnum_id: Id128,
    pub n_entries: u64,
}

pub fn is_journal_name(name: &str) -> bool {
    name.ends_with(".journal") || name.ends_with(".journal~")
}

/// 扫描目录下的所有 journal 文件，仅读取头部。
pub fn scan_dir(dir: &Path) -> Vec<JFile> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return out,
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !is_journal_name(&name) {
            continue;
        }
        let meta = match e.metadata() {
            Ok(m) if m.is_file() => m,
            _ => continue,
        };
        let mut buf = [0u8; HEADER_SIZE as usize];
        let n = match File::open(e.path()).and_then(|mut f| f.read(&mut buf)) {
            Ok(n) => n,
            Err(_) => continue,
        };
        let archived_name = name.contains('@') || name.ends_with('~');
        match Header::parse(&buf[..n]) {
            Ok(h) => out.push(JFile {
                path: e.path(),
                size: meta.blocks() * 512,
                archived: archived_name || h.state == STATE_ARCHIVED,
                head_realtime: h.head_entry_realtime,
                tail_realtime: h.tail_entry_realtime,
                head_seqnum: h.head_entry_seqnum,
                seqnum_id: h.seqnum_id,
                n_entries: h.n_entries,
            }),
            Err(_) => out.push(JFile {
                path: e.path(),
                size: meta.blocks() * 512,
                archived: archived_name,
                head_realtime: 0,
                tail_realtime: 0,
                head_seqnum: 0,
                seqnum_id: [0; 16],
                n_entries: 0,
            }),
        }
    }
    out
}

pub fn dir_usage(dir: &Path) -> u64 {
    scan_dir(dir).iter().map(|f| f.size).sum()
}

#[derive(Clone, Debug, Default)]
pub struct VacuumLimits {
    pub max_use: Option<u64>,
    pub max_files: Option<u64>,
    /// 删除最后一条日志早于此实时时间（微秒）的归档文件
    pub cutoff_realtime: Option<u64>,
}

pub struct VacuumResult {
    pub freed: u64,
    pub deleted: Vec<(PathBuf, u64)>,
}

/// 从最旧的归档文件开始删除，直到满足限制；活动文件永不删除。
pub fn vacuum(dir: &Path, lim: &VacuumLimits) -> VacuumResult {
    let mut files = scan_dir(dir);
    let mut total: u64 = files.iter().map(|f| f.size).sum();
    let mut archived: Vec<JFile> = files.drain(..).filter(|f| f.archived).collect();
    archived.sort_by_key(|f| (f.head_realtime, f.head_seqnum));
    let mut n_archived = archived.len() as u64;
    let mut res = VacuumResult { freed: 0, deleted: Vec::new() };
    for f in archived {
        let too_old = lim.cutoff_realtime.map_or(false, |c| f.tail_realtime < c);
        let too_big = lim.max_use.map_or(false, |m| total > m);
        let too_many = lim.max_files.map_or(false, |m| n_archived > m);
        if !(too_old || too_big || too_many) {
            break; // 按时间升序：当前文件都不需要删，更新的文件也不需要
        }
        if fs::remove_file(&f.path).is_ok() {
            total = total.saturating_sub(f.size);
            n_archived -= 1;
            res.freed += f.size;
            res.deleted.push((f.path.clone(), f.size));
        }
    }
    res
}

pub fn describe_deleted(res: &VacuumResult, dir: &Path) -> String {
    let mut s = String::new();
    for (p, sz) in &res.deleted {
        s.push_str(&format!("Deleted archived journal {} ({}).\n", p.display(), format_bytes(*sz)));
    }
    s.push_str(&format!(
        "Vacuuming done, freed {} of archived journals from {}.\n",
        format_bytes(res.freed),
        dir.display()
    ));
    s
}
