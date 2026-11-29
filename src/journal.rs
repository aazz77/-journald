//! journal 二进制格式、写入（含轮转）与读取。
//!
//! 文件布局：
//!   header 64B: magic "MJNL" | version u32 | header_len u32 | flags u32 |
//!               boot_id[16] | machine_id[16] | created_us i64 | reserved[8]
//!   record:     magic "ENTR" | body_len u32 | body | checksum u64(FNV-1a)
//!
//! body:
//!   realtime_us i64 | monotonic_us u64 | seq u64 | pid u32 | uid u32 | gid u32 |
//!   priority u8 | reserved u8 | field_count u16 | [key_len u16|val_len u32|key|val]...

use crate::util::{format_time, json_escape, prio_label};
use std::cmp::Ordering;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const FILE_MAGIC: &[u8; 4] = b"MJNL";
pub const ENTRY_MAGIC: &[u8; 4] = b"ENTR";
pub const VERSION: u32 = 2;
pub const HEADER_LEN: usize = 64;
pub const DEFAULT_MAX_FILE_SIZE: u64 = 64 * 1024 * 1024;
const MAX_BODY: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Entry {
    pub realtime_us: i64,
    pub monotonic_us: u64,
    pub seq: u64,
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub priority: u8,
    pub fields: Vec<(String, Vec<u8>)>,
}

impl Entry {
    pub fn new(priority: u8, pid: u32, uid: u32, gid: u32) -> Self {
        Entry {
            realtime_us: crate::util::now_us(),
            monotonic_us: 0,
            seq: 0,
            pid,
            uid,
            gid,
            priority,
            fields: Vec::new(),
        }
    }

    pub fn set(&mut self, key: &str, value: &str) {
        self.fields.push((key.to_string(), value.as_bytes().to_vec()));
    }

    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.fields
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_slice())
    }

    pub fn text(&self, key: &str) -> &str {
        self.get(key)
            .map(|v| std::str::from_utf8(v).unwrap_or("<invalid utf8>"))
            .unwrap_or("")
    }

    pub fn message(&self) -> &str {
        self.text("MESSAGE")
    }

    pub fn tag(&self) -> &str {
        let tag = self.text("SYSLOG_IDENTIFIER");
        if tag.is_empty() {
            self.text("_COMM")
        } else {
            tag
        }
    }

    pub fn matches(&self, key: &str, needle: &str) -> bool {
        self.text(key).contains(needle)
    }

    pub fn to_json(&self) -> String {
        let mut out = String::from("{");
        out.push_str(&format!("\"time\":\"{}\"", json_escape(&format_time(self.realtime_us))));
        out.push_str(&format!(",\"realtime_us\":{}", self.realtime_us));
        out.push_str(&format!(",\"monotonic_us\":{}", self.monotonic_us));
        out.push_str(&format!(",\"seq\":{}", self.seq));
        out.push_str(&format!(",\"pid\":{}", self.pid));
        out.push_str(&format!(",\"uid\":{}", self.uid));
        out.push_str(&format!(",\"gid\":{}", self.gid));
        out.push_str(&format!(",\"priority\":{}", self.priority));
        out.push_str(&format!(",\"priority_name\":\"{}\"", prio_label(self.priority).to_ascii_lowercase()));
        for (k, v) in &self.fields {
            let value = String::from_utf8_lossy(v);
            out.push(',');
            out.push_str(&format!("\"{}\":\"{}\"", json_escape(k), json_escape(&value)));
        }
        out.push('}');
        out
    }
}

fn fnv1a(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn active_name(base: &str) -> String {
    format!("{}.journal", base)
}

/// 写入器：顺序追加，按大小轮转，保留有限数量的历史文件。
pub struct JournalWriter {
    dir: PathBuf,
    base: String,
    file: Option<File>,
    path: Option<PathBuf>,
    size: u64,
    seq: u64,
    max_size: u64,
    keep: usize,
    boot_id: [u8; 16],
    machine_id: [u8; 16],
    origin: Instant,
}

impl JournalWriter {
    pub fn open(
        dir: &Path,
        base: &str,
        max_size: u64,
        keep: usize,
        boot_id: [u8; 16],
        machine_id: [u8; 16],
    ) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let mut writer = JournalWriter {
            dir: dir.to_path_buf(),
            base: base.to_string(),
            file: None,
            path: None,
            size: 0,
            seq: 0,
            max_size,
            keep,
            boot_id,
            machine_id,
            origin: Instant::now(),
        };
        writer.open_active()?;
        Ok(writer)
    }

    fn open_active(&mut self) -> io::Result<()> {
        let path = self.dir.join(active_name(&self.base));
        let exists = path.exists();
        let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
        self.size = if exists { file.metadata()?.len() } else { 0 };
        if self.size == 0 {
            let mut header = [0u8; HEADER_LEN];
            header[0..4].copy_from_slice(FILE_MAGIC);
            header[4..8].copy_from_slice(&VERSION.to_le_bytes());
            header[8..12].copy_from_slice(&(HEADER_LEN as u32).to_le_bytes());
            header[12..16].copy_from_slice(&1u32.to_le_bytes()); // flags: structured
            header[16..32].copy_from_slice(&self.boot_id);
            header[32..48].copy_from_slice(&self.machine_id);
            header[48..56].copy_from_slice(&crate::util::now_us().to_le_bytes());
            file.write_all(&header)?;
            file.sync_data()?;
            self.size = HEADER_LEN as u64;
        } else {
            let mut probe = BufReader::new(File::open(&path)?);
            let mut header = [0u8; HEADER_LEN];
            let bad = probe.read_exact(&mut header).is_err()
                || &header[..4] != FILE_MAGIC
                || u32::from_le_bytes([header[4], header[5], header[6], header[7]]) != VERSION;
            if bad {
                // 不 panic、也不覆盖原文件：把不兼容的文件挪开再重建。
                // 这一分支通常只在误把日志写到别的 journald 目录时触发。
                drop(probe);
                let stamp = crate::util::format_time(crate::util::now_us())
                    .replace('-', "")
                    .replace(':', "")
                    .replace(' ', "-")
                    .replace('.', "-");
                let quarantine = self
                    .dir
                    .join(format!("{}.incompatible-{}", active_name(&self.base), stamp));
                if fs::rename(&path, &quarantine).is_err() {
                    let _ = fs::remove_file(&path);
                }
                if path.exists() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("无法隔离不兼容的 journal 文件 {}", path.display()),
                    ));
                }
                return self.open_active();
            }
        }
        self.file = Some(file);
        self.path = Some(path);
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.take();
        let active = self.dir.join(active_name(&self.base));
        let stamp = crate::util::format_time(crate::util::now_us())
            .replace('-', "")
            .replace(':', "")
            .replace(' ', "-")
            .replace('.', "-");
        let archived = self.dir.join(format!("{}@{}.journal", self.base, stamp));
        if active.exists() {
            fs::rename(&active, &archived)?;
        }
        self.prune()?;
        self.open_active()?;
        Ok(())
    }

    fn prune(&self) -> io::Result<()> {
        let mut archived: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(&format!("{}@", self.base)) && name.ends_with(".journal") {
                archived.push(entry.path());
            }
        }
        archived.sort();
        while archived.len() > self.keep {
            let victim = archived.remove(0);
            let _ = fs::remove_file(victim);
        }
        Ok(())
    }

    /// 写入一条记录，自动分配序号与单调时钟。
    pub fn write(&mut self, entry: &mut Entry) -> io::Result<()> {
        self.seq += 1;
        entry.seq = self.seq;
        entry.monotonic_us = self.origin.elapsed().as_micros().min(u64::MAX as u128) as u64;
        entry.realtime_us = crate::util::now_us();

        let mut body = Vec::with_capacity(64 + entry.fields.len() * 32);
        body.extend_from_slice(&entry.realtime_us.to_le_bytes());
        body.extend_from_slice(&entry.monotonic_us.to_le_bytes());
        body.extend_from_slice(&entry.seq.to_le_bytes());
        body.extend_from_slice(&entry.pid.to_le_bytes());
        body.extend_from_slice(&entry.uid.to_le_bytes());
        body.extend_from_slice(&entry.gid.to_le_bytes());
        body.push(entry.priority);
        body.push(0);
        body.extend_from_slice(&(entry.fields.len() as u16).to_le_bytes());
        for (key, value) in &entry.fields {
            let key = key.as_bytes();
            body.extend_from_slice(&(key.len().min(u16::MAX as usize) as u16).to_le_bytes());
            body.extend_from_slice(&(value.len().min(u32::MAX as usize) as u32).to_le_bytes());
            body.extend_from_slice(&key[..key.len().min(u16::MAX as usize)]);
            body.extend_from_slice(value);
        }

        let record_len = 4 + 4 + body.len() + 8;
        if self.size + record_len as u64 > self.max_size && self.size > HEADER_LEN as u64 {
            self.rotate()?;
        }

        let file = self.file.as_mut().ok_or_else(|| io::Error::other("journal 未打开"))?;
        file.write_all(ENTRY_MAGIC)?;
        file.write_all(&(body.len() as u32).to_le_bytes())?;
        file.write_all(&body)?;
        file.write_all(&fnv1a(&body).to_le_bytes())?;
        file.flush()?;
        self.size += record_len as u64;
        Ok(())
    }

    /// 由守护进程周期性调用，避免每条日志都 fsync。
    pub fn sync(&self) -> io::Result<()> {
        match &self.file {
            Some(file) => file.sync_data(),
            None => Ok(()),
        }
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or_else(|| "长度溢出".to_string())?;
        let slice = self.data.get(self.pos..end).ok_or_else(|| "记录体被截断".to_string())?;
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
    fn i64(&mut self) -> Result<i64, String> {
        Ok(self.u64()? as i64)
    }
}

fn parse_body(body: &[u8]) -> Result<Entry, String> {
    let mut c = Cursor { data: body, pos: 0 };
    let realtime_us = c.i64()?;
    let monotonic_us = c.u64()?;
    let seq = c.u64()?;
    let pid = c.u32()?;
    let uid = c.u32()?;
    let gid = c.u32()?;
    let priority = c.u8()?;
    let _reserved = c.u8()?;
    let count = c.u16()?;
    if priority > 7 {
        return Err("非法优先级".into());
    }

    let mut fields = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let key_len = c.u16()? as usize;
        let value_len = c.u32()? as usize;
        let key = std::str::from_utf8(c.take(key_len)?)
            .map_err(|_| "字段名不是 UTF-8".to_string())?
            .to_string();
        let value = c.take(value_len)?.to_vec();
        fields.push((key, value));
    }
    if c.pos != body.len() {
        return Err("记录体末尾有多余字节".into());
    }

    Ok(Entry {
        realtime_us,
        monotonic_us,
        seq,
        pid,
        uid,
        gid,
        priority,
        fields,
    })
}

fn read_file(path: &Path, max_seq: &mut u64) -> io::Result<Vec<Entry>> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header)?;
    if &header[..4] != FILE_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "journal 文件 magic 不匹配"));
    }
    let version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if version != VERSION {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("不支持的版本 {}", version)));
    }

    let mut entries = Vec::new();
    loop {
        let mut magic = [0u8; 4];
        match reader.read_exact(&mut magic) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        if &magic != ENTRY_MAGIC {
            eprintln!("警告: {} 中出现非法记录标记，跳过该文件其余部分", path.display());
            break;
        }
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > MAX_BODY {
            eprintln!("警告: {} 中记录过长，跳过该文件其余部分", path.display());
            break;
        }
        let mut body = vec![0u8; len];
        if reader.read_exact(&mut body).is_err() {
            eprintln!("警告: {} 中记录体被截断", path.display());
            break;
        }
        let mut sum = [0u8; 8];
        if reader.read_exact(&mut sum).is_err() {
            eprintln!("警告: {} 中校验和被截断", path.display());
            break;
        }
        if u64::from_le_bytes(sum) != fnv1a(&body) {
            eprintln!("警告: {} 中记录校验和不匹配", path.display());
            break;
        }
        match parse_body(&body) {
            Ok(entry) => {
                *max_seq = (*max_seq).max(entry.seq);
                entries.push(entry);
            }
            Err(err) => {
                eprintln!("警告: 无法解析 {} 中的记录 ({})", path.display(), err);
                break;
            }
        }
    }
    Ok(entries)
}

/// 读取目录下全部 journal 文件，按时间顺序返回。
pub fn read_all(dir: &Path, base: &str) -> io::Result<Vec<Entry>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let active = active_name(base);
    let mut paths: Vec<PathBuf> = Vec::new();
    for item in fs::read_dir(dir)? {
        let item = item?;
        let name = item.file_name().to_string_lossy().into_owned();
        if (name == active || (name.starts_with(&format!("{}@", base)) && name.ends_with(".journal")))
            && item.path().is_file()
        {
            paths.push(item.path());
        }
    }
    paths.sort_by(|a, b| {
        let an = a.file_name().unwrap().to_string_lossy();
        let bn = b.file_name().unwrap().to_string_lossy();
        if an == active {
            Ordering::Greater
        } else if bn == active {
            Ordering::Less
        } else {
            an.cmp(&bn)
        }
    });

    let mut all = Vec::new();
    let mut max_seq = 0;
    for path in paths {
        match read_file(&path, &mut max_seq) {
            Ok(mut entries) => all.append(&mut entries),
            Err(err) => eprintln!("警告: 读取 {} 失败: {}", path.display(), err),
        }
    }
    all.sort_by_key(|e| (e.realtime_us, e.seq));
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_and_read() {
        let dir = std::env::temp_dir().join(format!("minijournal-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let boot = [1u8; 16];
        let machine = [2u8; 16];
        {
            let mut w = JournalWriter::open(&dir, "system", 1024 * 1024, 3, boot, machine).unwrap();
            let mut e = Entry::new(6, 42, 1000, 1000);
            e.set("SYSLOG_IDENTIFIER", "test");
            e.set("MESSAGE", "hello journal");
            w.write(&mut e).unwrap();
            assert_eq!(e.seq, 1);
            assert!(e.monotonic_us > 0);
        }
        let entries = read_all(&dir, "system").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].message(), "hello journal");
        assert_eq!(entries[0].tag(), "test");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn incompatible_file_is_quarantined() {
        let dir = std::env::temp_dir().join(format!("minijournal-incompat-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("system.journal"), b"other journald format").unwrap();
        {
            let mut w = JournalWriter::open(&dir, "system", 1024 * 1024, 3, [0u8; 16], [0u8; 16]).unwrap();
            let mut e = Entry::new(6, 1, 0, 0);
            e.set("MESSAGE", "fresh");
            w.write(&mut e).unwrap();
        }
        let entries = read_all(&dir, "system").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].message(), "fresh");
        let quarantined = fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).any(|e| {
            e.file_name().to_string_lossy().contains("incompatible-")
        });
        assert!(quarantined, "原文件应被隔离而不是覆盖");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_keeps_limit() {
        let dir = std::env::temp_dir().join(format!("minijournal-rotate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        {
            let mut w = JournalWriter::open(&dir, "system", 600, 2, [0u8; 16], [0u8; 16]).unwrap();
            for i in 0..20 {
                let mut e = Entry::new(6, 1, 0, 0);
                e.set("MESSAGE", &format!("line {}", i));
                w.write(&mut e).unwrap();
            }
        }
        let archived = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains('@'))
            .count();
        assert!(archived <= 2, "archived = {}", archived);
        let _ = fs::remove_dir_all(&dir);
    }
}
