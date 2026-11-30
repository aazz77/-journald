//! 多文件 journal 读取：匹配表达式、过滤、seek、cursor、follow 刷新。

use crate::reader::{EntryInfo, JournalReader};
use crate::util::{bytes_to_hex, hex_to_id, Id128};
use regex::bytes::Regex;
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct OwnedEntry {
    pub seqnum: u64,
    pub seqnum_id: Id128,
    pub realtime: u64,
    pub monotonic: u64,
    pub boot_id: Id128,
    pub xor_hash: u64,
    pub fields: Vec<(String, Vec<u8>)>,
}

impl OwnedEntry {
    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_slice())
    }
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|v| std::str::from_utf8(v).ok())
    }
    pub fn cursor(&self) -> String {
        format!(
            "s={};i={:x};b={};m={:x};t={:x};x={:x}",
            bytes_to_hex(&self.seqnum_id),
            self.seqnum,
            bytes_to_hex(&self.boot_id),
            self.monotonic,
            self.realtime,
            self.xor_hash
        )
    }
    pub fn priority(&self) -> Option<u8> {
        self.get_str("PRIORITY").and_then(|s| s.parse().ok())
    }
}

#[derive(Debug, Clone)]
pub struct ParsedCursor {
    pub seqnum_id: Option<Id128>,
    pub seqnum: Option<u64>,
    pub boot_id: Option<Id128>,
    pub monotonic: Option<u64>,
    pub realtime: Option<u64>,
    pub xor_hash: Option<u64>,
}

pub fn parse_cursor(s: &str) -> Result<ParsedCursor, String> {
    let mut c = ParsedCursor { seqnum_id: None, seqnum: None, boot_id: None, monotonic: None, realtime: None, xor_hash: None };
    for part in s.trim().split(';') {
        let (k, v) = part.split_once('=').ok_or_else(|| format!("invalid cursor '{}'", s))?;
        let hex = |v: &str| u64::from_str_radix(v, 16).map_err(|_| format!("invalid cursor '{}'", s));
        match k {
            "s" => c.seqnum_id = hex_to_id(v),
            "i" => c.seqnum = Some(hex(v)?),
            "b" => c.boot_id = hex_to_id(v),
            "m" => c.monotonic = Some(hex(v)?),
            "t" => c.realtime = Some(hex(v)?),
            "x" => c.xor_hash = Some(hex(v)?),
            _ => {}
        }
    }
    if c.realtime.is_none() && c.seqnum.is_none() {
        return Err(format!("invalid cursor '{}'", s));
    }
    Ok(c)
}

/// 一组 AND 条件：不同字段 AND，同一字段的多个值 OR。
#[derive(Clone, Debug, Default)]
pub struct Conj {
    /// ("FIELD=", [值...])
    pub terms: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
}

impl Conj {
    pub fn add(&mut self, field: &str, value: &[u8]) {
        let key = format!("{}=", field).into_bytes();
        if let Some((_, vals)) = self.terms.iter_mut().find(|(k, _)| *k == key) {
            if !vals.iter().any(|v| v == value) {
                vals.push(value.to_vec());
            }
        } else {
            self.terms.push((key, vec![value.to_vec()]));
        }
    }

    pub fn merge(&self, other: &Conj) -> Conj {
        let mut out = self.clone();
        for (k, vals) in &other.terms {
            for v in vals {
                let field = String::from_utf8_lossy(&k[..k.len() - 1]).into_owned();
                out.add(&field, v);
            }
        }
        out
    }

    pub fn matches(&self, payloads: &[Cow<[u8]>]) -> bool {
        self.terms.iter().all(|(k, vals)| {
            payloads.iter().any(|p| p.starts_with(k) && vals.iter().any(|v| &p[k.len()..] == v.as_slice()))
        })
    }
}

#[derive(Default)]
pub struct Filter {
    /// 为空表示不过滤；否则满足任一 Conj 即可
    pub disj: Vec<Conj>,
    pub boot: Option<Id128>,
    pub since: Option<u64>,
    pub until: Option<u64>,
    pub prio_min: Option<u8>,
    pub prio_max: Option<u8>,
    pub grep: Option<Regex>,
    /// -T/--exclude-identifier：排除这些 SYSLOG_IDENTIFIER
    pub not_idents: Vec<Vec<u8>>,
}

impl Filter {
    fn needs_payloads(&self) -> bool {
        !self.disj.is_empty()
            || self.prio_min.is_some()
            || self.prio_max.is_some()
            || self.grep.is_some()
            || !self.not_idents.is_empty()
    }
}

#[derive(Clone, Default)]
pub struct OpenSpec {
    pub dirs: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
    pub merge: bool,
    pub only_system: bool,
    pub only_user: bool,
}

fn list_journal_files(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if depth > 0 {
                    list_journal_files(&p, depth - 1, out);
                }
            } else if crate::vacuum::is_journal_name(&name) {
                out.push(p);
            }
        }
    }
}

pub fn default_dirs(merge: bool) -> Vec<PathBuf> {
    let mid = crate::util::read_machine_id().map(|m| bytes_to_hex(&m));
    let mut out = Vec::new();
    for base in ["/var/log/journal", "/run/log/journal"] {
        let b = Path::new(base);
        if merge || mid.is_none() {
            if let Ok(rd) = fs::read_dir(b) {
                for e in rd.flatten() {
                    if e.path().is_dir() {
                        out.push(e.path());
                    }
                }
            }
        } else if let Some(m) = &mid {
            let d = b.join(m);
            if d.is_dir() {
                out.push(d);
            }
        }
    }
    out
}

/// 简单 glob（仅 `*` 与 `?`，作用于路径最后一段）。
pub fn expand_glob(pattern: &str) -> Vec<PathBuf> {
    if !pattern.contains('*') && !pattern.contains('?') {
        return vec![PathBuf::from(pattern)];
    }
    let p = Path::new(pattern);
    let dir = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let pat = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            if glob_match(pat.as_bytes(), e.file_name().to_string_lossy().as_bytes()) {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}

pub fn glob_match(pat: &[u8], s: &[u8]) -> bool {
    match pat.split_first() {
        None => s.is_empty(),
        Some((b'*', rest)) => (0..=s.len()).any(|i| glob_match(rest, &s[i..])),
        Some((b'?', rest)) => !s.is_empty() && glob_match(rest, &s[1..]),
        Some((c, rest)) => s.first() == Some(c) && glob_match(rest, &s[1..]),
    }
}

pub struct BootInfo {
    pub boot_id: Id128,
    pub first: u64,
    pub last: u64,
}

pub struct Journal {
    pub files: Vec<JournalReader>,
    pos: Vec<usize>,
    pub filter: Filter,
    spec: OpenSpec,
    known: HashSet<(u64, u64)>,
    pub warnings: Vec<String>,
}

fn key_cmp(a: &(u64, Id128, u64), b: &(u64, Id128, u64)) -> Ordering {
    a.cmp(b)
}

impl Journal {
    pub fn open(spec: OpenSpec) -> Journal {
        let mut j = Journal { files: Vec::new(), pos: Vec::new(), filter: Filter::default(), spec, known: HashSet::new(), warnings: Vec::new() };
        j.rescan(0);
        j
    }

    fn candidate_paths(&self) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        if !self.spec.files.is_empty() {
            paths.extend(self.spec.files.iter().cloned());
        } else {
            for d in &self.spec.dirs {
                list_journal_files(d, 1, &mut paths);
            }
        }
        paths.retain(|p| {
            let name = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            let is_user = name.starts_with("user-");
            !(self.spec.only_system && is_user || self.spec.only_user && !is_user)
        });
        paths.sort();
        paths
    }

    /// 发现新文件；新文件从 `start_rt` 之后的第一条开始（初次打开传 0）。
    pub fn rescan(&mut self, start_rt: u64) -> bool {
        let mut added = false;
        for p in self.candidate_paths() {
            let meta = match fs::metadata(&p) {
                Ok(m) => m,
                Err(e) => {
                    self.warnings.push(format!("Failed to open {}: {}", p.display(), e));
                    continue;
                }
            };
            use std::os::unix::fs::MetadataExt;
            let id = (meta.dev(), meta.ino());
            if self.known.contains(&id) {
                continue;
            }
            match JournalReader::open(&p) {
                Ok(r) => {
                    self.known.insert(id);
                    let start = if start_rt == 0 { 0 } else { partition(&r, start_rt) };
                    self.files.push(r);
                    self.pos.push(start);
                    added = true;
                }
                Err(e) => {
                    if meta.len() > 0 {
                        self.warnings.push(format!("Journal file {} is not usable: {}", p.display(), e));
                    }
                    self.known.insert(id);
                }
            }
        }
        added
    }

    /// follow 模式：刷新全部文件，返回是否可能有新数据。
    pub fn refresh(&mut self, start_rt: u64) -> bool {
        let mut changed = self.rescan(start_rt);
        for f in &mut self.files {
            if let Ok(true) = f.refresh() {
                changed = true;
            }
        }
        changed
    }

    pub fn total_entries(&self) -> usize {
        self.files.iter().map(|f| f.entry_count()).sum()
    }

    pub fn positions(&self) -> Vec<usize> {
        self.pos.clone()
    }

    pub fn set_positions(&mut self, p: Vec<usize>) {
        if p.len() == self.pos.len() {
            self.pos = p;
        }
    }

    pub fn seek_head(&mut self) {
        self.pos.iter_mut().for_each(|p| *p = 0);
    }

    pub fn seek_tail(&mut self) {
        for (i, f) in self.files.iter().enumerate() {
            self.pos[i] = f.entry_count();
        }
    }

    /// 定位到第一条 realtime >= us 的位置。
    pub fn seek_realtime(&mut self, us: u64) {
        for (i, f) in self.files.iter().enumerate() {
            self.pos[i] = partition(f, us);
        }
    }

    pub fn seek_cursor(&mut self, c: &ParsedCursor, after: bool) -> Result<(), String> {
        let mut found_any = false;
        for (i, f) in self.files.iter().enumerate() {
            let t = c.realtime.unwrap_or(0);
            let mut idx = if c.realtime.is_some() { partition(f, t) } else { 0 };
            let mut exact = false;
            let mut k = idx;
            while k < f.entry_count() {
                let off = match f.entry_offset(k) {
                    Some(o) => o,
                    None => break,
                };
                let info = match f.entry_info(off) {
                    Some(i) => i,
                    None => break,
                };
                if c.realtime.is_some() && info.realtime != t {
                    break;
                }
                let same_seq = (c.seqnum_id == Some(f.h.seqnum_id)) && c.seqnum == Some(info.seqnum);
                let same_xor = c.xor_hash == Some(info.xor_hash) && c.monotonic.is_none_or(|m| m == info.monotonic);
                if same_seq || same_xor {
                    exact = true;
                    idx = k;
                    break;
                }
                k += 1;
            }
            if exact {
                found_any = true;
                self.pos[i] = if after { idx + 1 } else { idx };
            } else {
                self.pos[i] = idx;
            }
        }
        if found_any {
            Ok(())
        } else {
            Err("Failed to seek to cursor: No data available".into())
        }
    }

    fn passes(&self, fi: usize, off: u64, info: &EntryInfo) -> bool {
        let f = &self.filter;
        if let Some(b) = f.boot {
            if info.boot_id != b {
                return false;
            }
        }
        if f.since.is_some_and(|s| info.realtime < s) || f.until.is_some_and(|u| info.realtime > u) {
            return false;
        }
        if !f.needs_payloads() {
            return true;
        }
        let payloads = match self.files[fi].entry_payloads(off) {
            Some(p) => p,
            None => return false,
        };
        if f.prio_min.is_some() || f.prio_max.is_some() {
            let p = payloads
                .iter()
                .find_map(|p| p.strip_prefix(b"PRIORITY=").and_then(|v| std::str::from_utf8(v).ok()?.parse::<u8>().ok()))
                .unwrap_or(6);
            if f.prio_min.is_some_and(|m| p < m) || f.prio_max.is_some_and(|m| p > m) {
                return false;
            }
        }
        if !f.disj.is_empty() && !f.disj.iter().any(|c| c.matches(&payloads)) {
            return false;
        }
        if !f.not_idents.is_empty()
            && payloads.iter().any(|p| p.strip_prefix(b"SYSLOG_IDENTIFIER=").is_some_and(|v| f.not_idents.iter().any(|n| n == v)))
        {
            return false;
        }
        if let Some(re) = &f.grep {
            let ok = payloads.iter().any(|p| p.starts_with(b"MESSAGE=") && re.is_match(&p[8..]));
            if !ok {
                return false;
            }
        }
        true
    }

    fn materialize(&self, fi: usize, off: u64, info: &EntryInfo) -> Option<OwnedEntry> {
        let f = &self.files[fi];
        let payloads = f.entry_payloads(off)?;
        let mut fields = Vec::with_capacity(payloads.len());
        for p in payloads {
            if let Some(eq) = p.iter().position(|&b| b == b'=') {
                fields.push((String::from_utf8_lossy(&p[..eq]).into_owned(), p[eq + 1..].to_vec()));
            }
        }
        Some(OwnedEntry {
            seqnum: info.seqnum,
            seqnum_id: f.h.seqnum_id,
            realtime: info.realtime,
            monotonic: info.monotonic,
            boot_id: info.boot_id,
            xor_hash: info.xor_hash,
            fields,
        })
    }

    pub fn next_entry(&mut self) -> Option<OwnedEntry> {
        'outer: loop {
            let mut best: Option<(usize, (u64, Id128, u64), EntryInfo)> = None;
            for (fi, f) in self.files.iter().enumerate() {
                if self.pos[fi] >= f.entry_count() {
                    continue;
                }
                let off = match f.entry_offset(self.pos[fi]) {
                    Some(o) => o,
                    None => {
                        self.pos[fi] += 1;
                        continue 'outer;
                    }
                };
                let info = match f.entry_info(off) {
                    Some(i) => i,
                    None => {
                        self.pos[fi] += 1;
                        continue 'outer;
                    }
                };
                let key = (info.realtime, f.h.seqnum_id, info.seqnum);
                if best.as_ref().is_none_or(|b| key_cmp(&key, &b.1) == Ordering::Less) {
                    best = Some((fi, key, info));
                }
            }
            let (fi, _, info) = best?;
            if self.filter.until.is_some_and(|u| info.realtime > u) {
                return None;
            }
            let off = match self.files[fi].entry_offset(self.pos[fi]) {
                Some(o) => o,
                None => {
                    self.pos[fi] += 1;
                    continue 'outer;
                }
            };
            self.pos[fi] += 1;
            if self.passes(fi, off, &info) {
                if let Some(e) = self.materialize(fi, off, &info) {
                    return Some(e);
                }
            }
        }
    }

    pub fn previous_entry(&mut self) -> Option<OwnedEntry> {
        'outer: loop {
            let mut best: Option<(usize, (u64, Id128, u64), EntryInfo)> = None;
            for (fi, f) in self.files.iter().enumerate() {
                if self.pos[fi] == 0 {
                    continue;
                }
                let off = match f.entry_offset(self.pos[fi] - 1) {
                    Some(o) => o,
                    None => {
                        self.pos[fi] -= 1;
                        continue 'outer;
                    }
                };
                let info = match f.entry_info(off) {
                    Some(i) => i,
                    None => {
                        self.pos[fi] -= 1;
                        continue 'outer;
                    }
                };
                let key = (info.realtime, f.h.seqnum_id, info.seqnum);
                if best.as_ref().is_none_or(|b| key_cmp(&key, &b.1) == Ordering::Greater) {
                    best = Some((fi, key, info));
                }
            }
            let (fi, _, info) = best?;
            if self.filter.since.is_some_and(|s| info.realtime < s) {
                return None;
            }
            self.pos[fi] -= 1;
            let off = match self.files[fi].entry_offset(self.pos[fi]) {
                Some(o) => o,
                None => continue 'outer,
            };
            if self.passes(fi, off, &info) {
                if let Some(e) = self.materialize(fi, off, &info) {
                    return Some(e);
                }
            }
        }
    }

    /// 所有出现过的字段名。
    pub fn field_names(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for f in &self.files {
            for n in f.field_names() {
                out.insert(String::from_utf8_lossy(&n).into_owned());
            }
        }
        out
    }

    /// 某字段的所有取值；有过滤条件时扫描条目，否则直接走 field→data 链。
    pub fn unique_values(&mut self, field: &str) -> BTreeSet<Vec<u8>> {
        let mut out = BTreeSet::new();
        let trivial = !self.filter.needs_payloads() && self.filter.boot.is_none() && self.filter.since.is_none() && self.filter.until.is_none();
        if trivial {
            for f in &self.files {
                for v in f.field_values(field.as_bytes()) {
                    out.insert(v);
                }
            }
            return out;
        }
        self.seek_head();
        while let Some(e) = self.next_entry() {
            for (k, v) in &e.fields {
                if k == field {
                    out.insert(v.clone());
                }
            }
        }
        out
    }

    /// 按时间排序的启动列表。
    pub fn boots(&self) -> Vec<BootInfo> {
        let mut map: BTreeMap<Id128, (u64, u64)> = BTreeMap::new();
        for f in &self.files {
            if f.entry_count() == 0 {
                continue;
            }
            scan_boots(f, 0, f.entry_count() - 1, &mut map);
        }
        let mut v: Vec<BootInfo> = map.into_iter().map(|(b, (first, last))| BootInfo { boot_id: b, first, last }).collect();
        v.sort_by_key(|b| b.first);
        v
    }
}

fn partition(f: &JournalReader, us: u64) -> usize {
    let (mut lo, mut hi) = (0usize, f.entry_count());
    while lo < hi {
        let mid = (lo + hi) / 2;
        match f.entry_realtime(mid) {
            Some(t) if t < us => lo = mid + 1,
            _ => hi = mid,
        }
    }
    lo
}

fn boot_at(f: &JournalReader, idx: usize) -> Option<(Id128, u64)> {
    f.entry_info(f.entry_offset(idx)?).map(|i| (i.boot_id, i.realtime))
}

fn scan_boots(f: &JournalReader, lo: usize, hi: usize, map: &mut BTreeMap<Id128, (u64, u64)>) {
    let (a, b) = match (boot_at(f, lo), boot_at(f, hi)) {
        (Some(a), Some(b)) => (a, b),
        _ => return,
    };
    let mut note = |id: Id128, first: u64, last: u64| {
        let e = map.entry(id).or_insert((first, last));
        e.0 = e.0.min(first);
        e.1 = e.1.max(last);
    };
    if a.0 == b.0 {
        note(a.0, a.1, b.1);
    } else if hi - lo <= 1 {
        note(a.0, a.1, a.1);
        note(b.0, b.1, b.1);
    } else {
        let mid = (lo + hi) / 2;
        scan_boots(f, lo, mid, map);
        scan_boots(f, mid + 1, hi, map);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payloads(v: &[&str]) -> Vec<Cow<'static, [u8]>> {
        v.iter().map(|s| Cow::Owned(s.as_bytes().to_vec())).collect()
    }

    #[test]
    fn conj_and_or_semantics() {
        let mut c = Conj::default();
        c.add("_SYSTEMD_UNIT", b"a.service");
        c.add("_SYSTEMD_UNIT", b"b.service");
        c.add("PRIORITY", b"3");
        assert!(c.matches(&payloads(&["_SYSTEMD_UNIT=b.service", "PRIORITY=3"])));
        assert!(!c.matches(&payloads(&["_SYSTEMD_UNIT=c.service", "PRIORITY=3"])));
        assert!(!c.matches(&payloads(&["_SYSTEMD_UNIT=a.service", "PRIORITY=4"])));
    }

    #[test]
    fn cursor_roundtrip() {
        let e = OwnedEntry { seqnum: 10, seqnum_id: [1; 16], realtime: 0x123456, monotonic: 0x99, boot_id: [2; 16], xor_hash: 0xdead, fields: vec![] };
        let c = parse_cursor(&e.cursor()).unwrap();
        assert_eq!(c.seqnum, Some(10));
        assert_eq!(c.realtime, Some(0x123456));
        assert_eq!(c.xor_hash, Some(0xdead));
        assert!(parse_cursor("garbage").is_err());
    }

    #[test]
    fn globbing() {
        assert!(glob_match(b"ssh*", b"sshd.service"));
        assert!(glob_match(b"a?c", b"abc"));
        assert!(!glob_match(b"ssh*", b"cron.service"));
    }
}
