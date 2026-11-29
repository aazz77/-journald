//! journal 文件写入器：按 systemd 原生格式追加条目（带密钥 siphash24、哈希表、entry array）。

use crate::format::*;
use crate::siphash::siphash24;
use crate::util::{id_to_hex, Id128};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub struct NewEntry<'a> {
    pub seqnum: u64,
    pub realtime: u64,
    pub monotonic: u64,
    pub boot_id: Id128,
    /// 每项是完整的 "KEY=VALUE" 载荷。
    pub items: &'a [Vec<u8>],
}

pub struct JournalWriter {
    file: File,
    path: PathBuf,
    h: Header,
    /// 下一个对象的写入偏移（已 8 字节对齐）
    tail: u64,
    data_buckets: u64,
    field_buckets: u64,
    pub created_us: u64,
    pub max_size: u64,
}

pub fn data_buckets_for(max_size: u64) -> u64 {
    (max_size / 768 * 4 / 3).clamp(2047, 1 << 22)
}

impl JournalWriter {
    /// 新建 journal 文件（O_EXCL）。`owner` 为 (uid, gid) 时 chown，用于每用户日志。
    pub fn create(
        path: &Path,
        machine_id: Id128,
        seqnum_id: Id128,
        max_size: u64,
        owner: Option<(u32, u32)>,
        group: Option<u32>,
    ) -> io::Result<JournalWriter> {
        let file = OpenOptions::new().read(true).write(true).create_new(true).mode(0o640).open(path)?;
        if let Some((uid, gid)) = owner {
            let _ = crate::sys::fchown_file(&file, uid, gid);
        } else if let Some(gid) = group {
            let _ = crate::sys::fchown_file(&file, u32::MAX, gid);
        }
        let data_buckets = data_buckets_for(max_size);
        let field_buckets = 1023;
        let mut w = JournalWriter {
            file,
            path: path.to_path_buf(),
            h: Header {
                compatible: COMPAT_TAIL_ENTRY_BOOT_ID,
                incompatible: INCOMPAT_KEYED_HASH,
                state: STATE_ONLINE,
                file_id: crate::util::random_id(),
                machine_id,
                seqnum_id,
                header_size: HEADER_SIZE,
                ..Default::default()
            },
            tail: HEADER_SIZE,
            data_buckets,
            field_buckets,
            created_us: crate::sys::realtime_us(),
            max_size,
        };
        // 哈希表对象：先 data 后 field，与 systemd 一致；内容全零（稀疏文件）。
        let dt = w.alloc_zero_object(OBJ_DATA_HASH_TABLE, OBJECT_HEADER_SIZE + data_buckets * 16)?;
        w.h.data_hash_table_offset = dt + OBJECT_HEADER_SIZE;
        w.h.data_hash_table_size = data_buckets * 16;
        let ft = w.alloc_zero_object(OBJ_FIELD_HASH_TABLE, OBJECT_HEADER_SIZE + field_buckets * 16)?;
        w.h.field_hash_table_offset = ft + OBJECT_HEADER_SIZE;
        w.h.field_hash_table_size = field_buckets * 16;
        w.flush_header()?;
        Ok(w)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn header(&self) -> &Header {
        &self.h
    }
    pub fn size(&self) -> u64 {
        self.tail
    }
    pub fn n_entries(&self) -> u64 {
        self.h.n_entries
    }
    pub fn tail_realtime(&self) -> u64 {
        self.h.tail_entry_realtime
    }

    fn rd(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.read_exact_at(buf, off)
    }
    fn rd_u64(&self, off: u64) -> io::Result<u64> {
        let mut b = [0u8; 8];
        self.rd(off, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn wr_u64(&self, off: u64, v: u64) -> io::Result<()> {
        self.file.write_all_at(&v.to_le_bytes(), off)
    }

    fn flush_header(&mut self) -> io::Result<()> {
        self.h.arena_size = self.tail - HEADER_SIZE;
        self.file.write_all_at(&self.h.to_bytes(), 0)
    }

    /// 分配并写入一个对象；返回对象偏移。`body` 是对象头之后的内容。
    fn write_object(&mut self, typ: u8, body: &[u8]) -> io::Result<u64> {
        let size = OBJECT_HEADER_SIZE + body.len() as u64;
        let off = self.tail;
        let padded = align8(size);
        let mut buf = Vec::with_capacity(padded as usize);
        buf.push(typ);
        buf.extend_from_slice(&[0u8; 7]);
        buf.extend_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(body);
        buf.resize(padded as usize, 0);
        self.file.write_all_at(&buf, off)?;
        self.tail = off + padded;
        self.h.tail_object_offset = off;
        self.h.n_objects += 1;
        Ok(off)
    }

    fn alloc_zero_object(&mut self, typ: u8, size: u64) -> io::Result<u64> {
        let off = self.tail;
        let mut hdr = [0u8; 16];
        hdr[0] = typ;
        hdr[8..16].copy_from_slice(&size.to_le_bytes());
        self.file.write_all_at(&hdr, off)?;
        self.tail = off + align8(size);
        self.file.set_len(self.tail)?; // 稀疏零填充
        self.h.tail_object_offset = off;
        self.h.n_objects += 1;
        Ok(off)
    }

    fn find_field(&mut self, name: &[u8], hash: u64) -> io::Result<Option<u64>> {
        let slot = self.h.field_hash_table_offset + (hash % self.field_buckets) * 16;
        let mut p = self.rd_u64(slot)?;
        let mut depth = 0;
        while p != 0 {
            depth += 1;
            let mut hdr = [0u8; 40];
            self.rd(p, &mut hdr)?;
            let size = rd_u64(&hdr, 8);
            if rd_u64(&hdr, 16) == hash && size == FIELD_PAYLOAD_OFFSET + name.len() as u64 {
                let mut buf = vec![0u8; name.len()];
                self.rd(p + FIELD_PAYLOAD_OFFSET, &mut buf)?;
                if buf == name {
                    return Ok(Some(p));
                }
            }
            p = rd_u64(&hdr, 24);
        }
        self.h.field_hash_chain_depth = self.h.field_hash_chain_depth.max(depth);
        Ok(None)
    }

    fn add_field(&mut self, name: &[u8]) -> io::Result<u64> {
        let hash = siphash24(&self.h.file_id, name);
        if let Some(p) = self.find_field(name, hash)? {
            return Ok(p);
        }
        let mut body = Vec::with_capacity(24 + name.len());
        body.extend_from_slice(&hash.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes()); // next_hash_offset
        body.extend_from_slice(&0u64.to_le_bytes()); // head_data_offset
        body.extend_from_slice(name);
        let off = self.write_object(OBJ_FIELD, &body)?;
        let slot = self.h.field_hash_table_offset + (hash % self.field_buckets) * 16;
        let tail = self.rd_u64(slot + 8)?;
        if tail == 0 {
            self.wr_u64(slot, off)?;
        } else {
            self.wr_u64(tail + 24, off)?;
        }
        self.wr_u64(slot + 8, off)?;
        self.h.n_fields += 1;
        Ok(off)
    }

    /// 查找或创建 data 对象，返回 (偏移, 哈希)。
    fn add_data(&mut self, payload: &[u8]) -> io::Result<(u64, u64)> {
        let hash = siphash24(&self.h.file_id, payload);
        let slot = self.h.data_hash_table_offset + (hash % self.data_buckets) * 16;
        let mut head_tail = [0u8; 16];
        self.rd(slot, &mut head_tail)?;
        let mut p = rd_u64(&head_tail, 0);
        let tail_p = rd_u64(&head_tail, 8);
        let mut depth = 0;
        while p != 0 {
            depth += 1;
            let mut hdr = [0u8; 64];
            self.rd(p, &mut hdr)?;
            if rd_u64(&hdr, 16) == hash && rd_u64(&hdr, 8) == DATA_PAYLOAD_OFFSET + payload.len() as u64 {
                let mut buf = vec![0u8; payload.len()];
                self.rd(p + DATA_PAYLOAD_OFFSET, &mut buf)?;
                if buf == payload {
                    self.h.data_hash_chain_depth = self.h.data_hash_chain_depth.max(depth);
                    return Ok((p, hash));
                }
            }
            p = rd_u64(&hdr, 24);
        }
        self.h.data_hash_chain_depth = self.h.data_hash_chain_depth.max(depth);

        let mut body = Vec::with_capacity(48 + payload.len());
        body.extend_from_slice(&hash.to_le_bytes());
        body.extend_from_slice(&[0u8; 40]); // next_hash, next_field, entry_offset, entry_array_offset, n_entries
        body.extend_from_slice(payload);
        let off = self.write_object(OBJ_DATA, &body)?;
        if tail_p == 0 {
            self.wr_u64(slot, off)?;
        } else {
            self.wr_u64(tail_p + 24, off)?;
        }
        self.wr_u64(slot + 8, off)?;
        self.h.n_data += 1;

        // 挂到所属 field 的 data 链表头部
        if let Some(eq) = payload.iter().position(|&c| c == b'=') {
            let foff = self.add_field(&payload[..eq])?;
            let fhead = self.rd_u64(foff + 32)?;
            self.wr_u64(off + 32, fhead)?; // data.next_field_offset
            self.wr_u64(foff + 32, off)?; // field.head_data_offset
        }
        Ok((off, hash))
    }

    /// 向 entry array 链追加一个条目偏移；返回（可能新建的）链头。
    fn link_chain(&mut self, head: u64, count_before: u64, item: u64) -> io::Result<u64> {
        if head == 0 {
            let a = self.new_array(4)?;
            self.wr_u64(a + ENTRY_ARRAY_ITEMS_OFFSET, item)?;
            return Ok(a);
        }
        let mut a = head;
        let mut remaining = count_before;
        loop {
            let mut hdr = [0u8; 24];
            self.rd(a, &mut hdr)?;
            let size = rd_u64(&hdr, 8);
            let cap = size.saturating_sub(ENTRY_ARRAY_ITEMS_OFFSET) / 8;
            if remaining < cap {
                self.wr_u64(a + ENTRY_ARRAY_ITEMS_OFFSET + remaining * 8, item)?;
                return Ok(head);
            }
            remaining -= cap;
            let next = rd_u64(&hdr, 16);
            if next == 0 {
                let n = self.new_array((cap * 2).max(4))?;
                self.wr_u64(n + ENTRY_ARRAY_ITEMS_OFFSET, item)?;
                self.wr_u64(a + 16, n)?;
                return Ok(head);
            }
            a = next;
        }
    }

    fn new_array(&mut self, cap: u64) -> io::Result<u64> {
        let body = vec![0u8; 8 + (cap as usize) * 8];
        let off = self.write_object(OBJ_ENTRY_ARRAY, &body)?;
        self.h.n_entry_arrays += 1;
        Ok(off)
    }

    pub fn append(&mut self, e: &NewEntry) -> io::Result<()> {
        let mut items: Vec<(u64, u64)> = Vec::with_capacity(e.items.len());
        for payload in e.items {
            items.push(self.add_data(payload)?);
        }
        items.sort_unstable();
        items.dedup_by_key(|i| i.0);
        let xor = items.iter().fold(0u64, |a, i| a ^ i.1);

        let mut body = Vec::with_capacity(48 + items.len() * 16);
        body.extend_from_slice(&e.seqnum.to_le_bytes());
        body.extend_from_slice(&e.realtime.to_le_bytes());
        body.extend_from_slice(&e.monotonic.to_le_bytes());
        body.extend_from_slice(&e.boot_id);
        body.extend_from_slice(&xor.to_le_bytes());
        for (o, h) in &items {
            body.extend_from_slice(&o.to_le_bytes());
            body.extend_from_slice(&h.to_le_bytes());
        }
        let entry_off = self.write_object(OBJ_ENTRY, &body)?;

        // 全局 entry array
        let head = self.h.entry_array_offset;
        self.h.entry_array_offset = self.link_chain(head, self.h.n_entries, entry_off)?;

        // 每个 data 对象的条目链
        for (doff, _) in &items {
            let n = self.rd_u64(doff + 56)?;
            if n == 0 {
                self.wr_u64(doff + 40, entry_off)?;
            } else {
                let dhead = self.rd_u64(doff + 48)?;
                let new_head = self.link_chain(dhead, n - 1, entry_off)?;
                if new_head != dhead {
                    self.wr_u64(doff + 48, new_head)?;
                }
            }
            self.wr_u64(doff + 56, n + 1)?;
        }

        if self.h.head_entry_seqnum == 0 {
            self.h.head_entry_seqnum = e.seqnum;
            self.h.head_entry_realtime = e.realtime;
        }
        self.h.n_entries += 1;
        self.h.tail_entry_seqnum = e.seqnum;
        self.h.tail_entry_realtime = e.realtime;
        self.h.tail_entry_monotonic = e.monotonic;
        self.h.tail_entry_boot_id = e.boot_id;
        self.flush_header()
    }

    /// 哈希表超过 75% 满、或链过深时，建议轮转。
    pub fn rotate_suggested(&self) -> bool {
        self.h.n_data * 4 > self.data_buckets * 3
            || self.h.n_fields * 4 > self.field_buckets * 3
            || self.h.data_hash_chain_depth > 100
            || self.h.field_hash_chain_depth > 100
    }

    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_data()
    }

    pub fn set_state(&mut self, state: u8) -> io::Result<()> {
        self.h.state = state;
        self.flush_header()
    }

    /// 干净关闭：置 OFFLINE 并落盘。
    pub fn set_offline(&mut self) -> io::Result<()> {
        self.set_state(STATE_OFFLINE)?;
        self.file.sync_all()
    }

    /// 归档：置 ARCHIVED，重命名为 `<base>@<seqnum_id>-<head_seqnum>-<head_realtime>.journal`。
    /// 空文件直接删除，返回 None。
    pub fn archive(mut self) -> io::Result<Option<PathBuf>> {
        if self.h.n_entries == 0 {
            let _ = std::fs::remove_file(&self.path);
            return Ok(None);
        }
        self.set_state(STATE_ARCHIVED)?;
        self.file.sync_all()?;
        let new = archived_name(&self.path, &self.h);
        std::fs::rename(&self.path, &new)?;
        Ok(Some(new))
    }
}

pub fn archived_name(active: &Path, h: &Header) -> PathBuf {
    let stem = active.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "system".into());
    // 活动文件名可能已经带 '@'（被误当活动文件时），取 '@' 之前
    let base = stem.split('@').next().unwrap_or(&stem).to_string();
    active.with_file_name(format!(
        "{}@{}-{:016x}-{:016x}.journal",
        base,
        id_to_hex(&h.seqnum_id),
        h.head_entry_seqnum,
        h.head_entry_realtime
    ))
}

/// 对磁盘上遗留的活动文件做归档（守护进程启动时使用）。
/// 返回归档后的路径；无法识别的文件改名为 `.journal~`。
pub fn archive_stale(path: &Path) -> io::Result<()> {
    let f = OpenOptions::new().read(true).write(true).open(path)?;
    let mut buf = [0u8; HEADER_SIZE as usize];
    let n = f.read_at(&mut buf, 0)?;
    let parsed = Header::parse(&buf[..n]);
    match parsed {
        Ok(h) if h.n_entries > 0 && h.state != STATE_ARCHIVED => {
            f.write_all_at(&[STATE_ARCHIVED], off::STATE as u64)?;
            f.sync_all()?;
            std::fs::rename(path, archived_name(path, &h))
        }
        Ok(h) if h.state == STATE_ARCHIVED => std::fs::rename(path, archived_name(path, &h)),
        Ok(_) => std::fs::remove_file(path), // 没有任何条目
        Err(_) => {
            let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            let ts = crate::sys::realtime_us();
            std::fs::rename(path, path.with_file_name(format!("{}@{:016x}-corrupt.journal~", stem, ts)))
        }
    }
}
