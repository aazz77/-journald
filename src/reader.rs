//! journal 文件读取器：mmap + entry array 链惰性定位。兼容 systemd 写出的 compact 格式以及
//! LZ4 / ZSTD / XZ 压缩的 data 对象，所有偏移访问都做边界检查（损坏文件不会 panic）。
//!
//! 内存模型：不建全量条目索引（O(条目数) 堆内存），只缓存数组链上各数组的
//! （偏移, 首条全局序号, 有效 item 数）——O(数组块数)，每块容纳数千条目。
//! 定位第 k 条 entry 时按缓存二分找到所属数组，再直接从 mmap 读取 item。

use crate::format::*;
use crate::sys::Mmap;
use crate::util::Id128;
use std::borrow::Cow;
use std::cell::RefCell;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const MAX_DECOMPRESSED: usize = 256 << 20;

/// entry array 链上单个数组的缓存节点。
#[derive(Clone, Copy)]
struct ArrayNode {
    /// 数组对象偏移
    off: u64,
    /// 该数组首条 entry 的全局序号（前面所有数组有效 item 数之和）
    start: u64,
    /// 缓存时的有效 item 数；仅链上最后一个数组会因追加而增长，定位时按需重扫
    valid: u64,
}

#[derive(Default)]
struct ChainCache {
    nodes: Vec<ArrayNode>,
    /// 链已走到末尾（next 指针为 0 或无效）
    end: bool,
}

pub struct JournalReader {
    pub path: PathBuf,
    file: File,
    map: Mmap,
    pub h: Header,
    pub compact: bool,
    /// entry array 链的惰性缓存（RefCell：定位接口保持 &self，缓存是实现细节）
    cache: RefCell<ChainCache>,
    pub dev: u64,
    pub ino: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct EntryInfo {
    pub seqnum: u64,
    pub realtime: u64,
    pub monotonic: u64,
    pub boot_id: Id128,
    pub xor_hash: u64,
    pub n_items: u64,
}

impl JournalReader {
    pub fn open(path: &Path) -> Result<JournalReader, String> {
        let file = File::open(path).map_err(|e| e.to_string())?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        let len = meta.len() as usize;
        if len < HEADER_SIZE_MIN as usize {
            return Err("file too short".into());
        }
        let map = Mmap::map(&file, len).map_err(|e| e.to_string())?;
        let h = Header::parse(map.as_slice())?;
        if h.incompatible & !INCOMPAT_SUPPORTED != 0 {
            return Err(format!("unsupported incompatible flags 0x{:x}", h.incompatible & !INCOMPAT_SUPPORTED));
        }
        let compact = h.incompatible & INCOMPAT_COMPACT != 0;
        let r = JournalReader {
            path: path.to_path_buf(),
            file,
            map,
            h,
            compact,
            cache: RefCell::new(ChainCache::default()),
            dev: meta.dev(),
            ino: meta.ino(),
        };
        Ok(r)
    }

    /// 重新读取头；返回是否可能有新数据（状态或条目数变化）。
    pub fn refresh(&mut self) -> io::Result<bool> {
        let len = self.file.metadata()?.len() as usize;
        if len > self.map.len() {
            self.map = Mmap::map(&self.file, len)?;
        }
        let before = (self.h.state, self.h.n_entries);
        if let Ok(h) = Header::parse(self.map.as_slice()) {
            self.h = h;
        }
        Ok(before != (self.h.state, self.h.n_entries))
    }

    pub fn bytes(&self) -> &[u8] {
        self.map.as_slice()
    }

    pub fn slice(&self, off: u64, len: u64) -> Option<&[u8]> {
        let end = off.checked_add(len)?;
        self.bytes().get(off as usize..end as usize)
    }

    pub fn u64_at(&self, off: u64) -> Option<u64> {
        self.slice(off, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }

    /// (type, flags, size)
    pub fn obj_header(&self, off: u64) -> Option<(u8, u8, u64)> {
        if off < self.h.header_size || !off.is_multiple_of(8) {
            return None;
        }
        let b = self.slice(off, 16)?;
        let size = u64::from_le_bytes(b[8..16].try_into().unwrap());
        if size < 16 || off.checked_add(size)? > self.map.len() as u64 {
            return None;
        }
        Some((b[0], b[1], size))
    }

    fn item_size(&self) -> u64 {
        if self.compact {
            4
        } else {
            8
        }
    }

    /// 有效条目数：以头部 n_entries 为准，按文件大小兜底（防损坏头导致的巨大值）。
    pub fn entry_count(&self) -> usize {
        (self.h.n_entries as usize).min(self.map.len() / ENTRY_ITEMS_OFFSET as usize)
    }

    /// entry array 对象的 item 容量（按对象 size 计算）。
    fn array_cap(&self, off: u64) -> Option<u64> {
        let (typ, _, size) = self.obj_header(off)?;
        if typ != OBJ_ENTRY_ARRAY || size < ENTRY_ARRAY_ITEMS_OFFSET {
            return None;
        }
        Some((size - ENTRY_ARRAY_ITEMS_OFFSET) / self.item_size())
    }

    /// 数组中有效 item 数：遇 0 槽位（尚未写入）即停止。
    /// 不逐项校验 entry 对象——那会把全文件的页摸进 RSS；
    /// 单条 entry 的合法性由 entry_info 在实际读取时校验。
    fn array_valid_items(&self, off: u64) -> u64 {
        let cap = self.array_cap(off).unwrap_or(0);
        let isz = self.item_size();
        let mut n = 0u64;
        while n < cap {
            let p = off + ENTRY_ARRAY_ITEMS_OFFSET + n * isz;
            let v = if self.compact {
                self.slice(p, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as u64)
            } else {
                self.u64_at(p)
            };
            match v {
                Some(o) if o != 0 => n += 1,
                _ => break,
            }
        }
        n
    }

    /// 扩展缓存，确保第 upto 条 entry（全局序号）落在某个缓存节点上。
    /// 已写满的数组不可变，仅链尾数组可能因追加而变长——覆盖不足时重扫链尾。
    fn extend_cache(&self, upto: usize) {
        let upto = upto as u64;
        let mut c = self.cache.borrow_mut();
        if c.nodes.is_empty() {
            if c.end {
                return;
            }
            let head = self.h.entry_array_offset;
            if head == 0 || self.array_cap(head).is_none() {
                c.end = true;
                return;
            }
            let valid = self.array_valid_items(head);
            c.nodes.push(ArrayNode { off: head, start: 0, valid });
        }
        loop {
            let last = *c.nodes.last().unwrap();
            if last.start + last.valid > upto {
                return; // 已覆盖
            }
            // 覆盖不足：链尾数组可能已增长，重扫
            let fresh = self.array_valid_items(last.off);
            if last.start + fresh > upto {
                c.nodes.last_mut().unwrap().valid = fresh;
                return;
            }
            c.nodes.last_mut().unwrap().valid = fresh;
            let next = self.u64_at(last.off + 16).unwrap_or(0);
            if next == 0 || self.array_cap(next).is_none() {
                c.end = true;
                return;
            }
            let valid = self.array_valid_items(next);
            if valid == 0 {
                c.end = true;
                return;
            }
            c.nodes.push(ArrayNode { off: next, start: last.start + fresh, valid });
        }
    }

    /// 第 idx 条 entry（按 seqnum 顺序）的对象偏移。
    pub fn entry_offset(&self, idx: usize) -> Option<u64> {
        if idx >= self.entry_count() {
            return None;
        }
        self.extend_cache(idx);
        let c = self.cache.borrow();
        let i = match c.nodes.binary_search_by_key(&(idx as u64), |n| n.start) {
            Ok(i) => i,
            Err(ins) => ins.checked_sub(1)?,
        };
        let n = &c.nodes[i];
        let within = idx as u64 - n.start;
        if within >= n.valid {
            return None;
        }
        let p = n.off + ENTRY_ARRAY_ITEMS_OFFSET + within * self.item_size();
        if self.compact {
            self.slice(p, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as u64)
        } else {
            self.u64_at(p)
        }
    }

    /// 沿 entry array 链流式遍历 entry 偏移（不建索引）；f 返回 false 提前终止。
    pub fn walk_entries<F: FnMut(u64) -> bool>(&self, mut f: F) -> u64 {
        let count = self.entry_count() as u64;
        let isz = self.item_size();
        let mut arr = self.h.entry_array_offset;
        let mut k = 0u64;
        while arr != 0 && k < count {
            let cap = match self.array_cap(arr) {
                Some(c) => c,
                None => break,
            };
            for i in 0..cap {
                if k >= count {
                    return k;
                }
                let p = arr + ENTRY_ARRAY_ITEMS_OFFSET + i * isz;
                let v = if self.compact {
                    self.slice(p, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as u64)
                } else {
                    self.u64_at(p)
                };
                match v {
                    Some(off) if off != 0 && self.obj_header(off).is_some_and(|(t, _, _)| t == OBJ_ENTRY) => {
                        if !f(off) {
                            return k;
                        }
                        k += 1;
                    }
                    _ => return k, // 0 槽位或非法 entry：链到此为止
                }
            }
            arr = self.u64_at(arr + 16).unwrap_or(0);
        }
        k
    }

    pub fn entry_info(&self, off: u64) -> Option<EntryInfo> {
        let (typ, _, size) = self.obj_header(off)?;
        if typ != OBJ_ENTRY || size < ENTRY_ITEMS_OFFSET {
            return None;
        }
        let b = self.slice(off, ENTRY_ITEMS_OFFSET)?;
        let isz = if self.compact { 4 } else { 16 };
        Some(EntryInfo {
            seqnum: rd_u64(b, 16),
            realtime: rd_u64(b, 24),
            monotonic: rd_u64(b, 32),
            boot_id: b[40..56].try_into().unwrap(),
            xor_hash: rd_u64(b, 56),
            n_items: (size - ENTRY_ITEMS_OFFSET) / isz,
        })
    }

    pub fn entry_realtime(&self, idx: usize) -> Option<u64> {
        self.entry_info(self.entry_offset(idx)?).map(|e| e.realtime)
    }

    /// 返回一个条目的全部 "KEY=VALUE" 载荷（必要时解压）。
    pub fn entry_payloads(&self, off: u64) -> Option<Vec<Cow<'_, [u8]>>> {
        let info = self.entry_info(off)?;
        let mut out = Vec::with_capacity(info.n_items as usize);
        let isz = if self.compact { 4 } else { 16 };
        for i in 0..info.n_items {
            let p = off + ENTRY_ITEMS_OFFSET + i * isz;
            let doff = if self.compact {
                u32::from_le_bytes(self.slice(p, 4)?.try_into().unwrap()) as u64
            } else {
                self.u64_at(p)?
            };
            if let Some(d) = self.data_payload(doff) {
                out.push(d);
            }
        }
        Some(out)
    }

    pub fn data_payload(&self, off: u64) -> Option<Cow<'_, [u8]>> {
        let (typ, flags, size) = self.obj_header(off)?;
        if typ != OBJ_DATA {
            return None;
        }
        let po = if self.compact { DATA_PAYLOAD_OFFSET_COMPACT } else { DATA_PAYLOAD_OFFSET };
        if size < po {
            return None;
        }
        let raw = self.slice(off + po, size - po)?;
        match flags & (OBJ_COMPRESSED_XZ | OBJ_COMPRESSED_LZ4 | OBJ_COMPRESSED_ZSTD) {
            0 => Some(Cow::Borrowed(raw)),
            OBJ_COMPRESSED_LZ4 => lz4_decompress_sized(raw).map(Cow::Owned),
            OBJ_COMPRESSED_ZSTD => {
                let mut dec = ruzstd::decoding::StreamingDecoder::new(raw).ok()?;
                let mut out = Vec::new();
                (&mut dec).take(MAX_DECOMPRESSED as u64).read_to_end(&mut out).ok()?;
                Some(Cow::Owned(out))
            }
            OBJ_COMPRESSED_XZ => {
                let mut out = Vec::new();
                let mut r = io::BufReader::new(raw);
                lzma_rs::xz_decompress(&mut r, &mut out).ok()?;
                if out.len() > MAX_DECOMPRESSED {
                    return None;
                }
                Some(Cow::Owned(out))
            }
            _ => None,
        }
    }

    /// 哈希表桶数上限（防止损坏头导致的巨大循环）。
    fn field_buckets(&self) -> u64 {
        (self.h.field_hash_table_size / 16).min(self.map.len() as u64 / 16)
    }

    /// 遍历 field 哈希表，返回所有字段名。
    pub fn field_names(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut budget = self.h.n_fields.min(self.map.len() as u64 / FIELD_PAYLOAD_OFFSET) + 16;
        for i in 0..self.field_buckets() {
            let slot = self.h.field_hash_table_offset + i * 16;
            let mut p = self.u64_at(slot).unwrap_or(0);
            while p != 0 && budget > 0 {
                budget -= 1;
                match self.obj_header(p) {
                    Some((OBJ_FIELD, _, size)) if size >= FIELD_PAYLOAD_OFFSET => {
                        if let Some(name) = self.slice(p + FIELD_PAYLOAD_OFFSET, size - FIELD_PAYLOAD_OFFSET) {
                            out.push(name.to_vec());
                        }
                        p = self.u64_at(p + 24).unwrap_or(0);
                    }
                    _ => break,
                }
            }
        }
        out
    }

    /// 某字段的全部不同取值（沿 field→data 链表）。
    pub fn field_values(&self, name: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut fbudget = self.h.n_fields.min(self.map.len() as u64 / FIELD_PAYLOAD_OFFSET) + 16;
        for i in 0..self.field_buckets() {
            let slot = self.h.field_hash_table_offset + i * 16;
            let mut p = self.u64_at(slot).unwrap_or(0);
            while p != 0 && fbudget > 0 {
                fbudget -= 1;
                let (typ, _, size) = match self.obj_header(p) {
                    Some(v) => v,
                    None => break,
                };
                if typ != OBJ_FIELD || size < FIELD_PAYLOAD_OFFSET {
                    break;
                }
                if self.slice(p + FIELD_PAYLOAD_OFFSET, size - FIELD_PAYLOAD_OFFSET) == Some(name) {
                    let mut d = self.u64_at(p + 32).unwrap_or(0);
                    let mut dbudget = self.h.n_data.min(self.map.len() as u64 / DATA_PAYLOAD_OFFSET) + 16;
                    while d != 0 && dbudget > 0 {
                        dbudget -= 1;
                        if let Some(pl) = self.data_payload(d) {
                            if pl.len() > name.len() && pl[name.len()] == b'=' {
                                out.push(pl[name.len() + 1..].to_vec());
                            }
                        }
                        d = self.u64_at(d + 32).unwrap_or(0);
                    }
                    return out;
                }
                p = self.u64_at(p + 24).unwrap_or(0);
            }
        }
        out
    }

    pub fn file_size(&self) -> u64 {
        self.map.len() as u64
    }
}

/// systemd 的 LZ4 data 对象：前 8 字节为解压后长度，其后是 LZ4 块。
fn lz4_decompress_sized(src: &[u8]) -> Option<Vec<u8>> {
    if src.len() < 8 {
        return None;
    }
    let out_len = u64::from_le_bytes(src[0..8].try_into().unwrap()) as usize;
    if out_len > MAX_DECOMPRESSED {
        return None;
    }
    lz4_block_decompress(&src[8..], out_len)
}

pub fn lz4_block_decompress(src: &[u8], out_len: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let mut i = 0usize;
    while i < src.len() {
        let token = src[i];
        i += 1;
        let mut lit = (token >> 4) as usize;
        if lit == 15 {
            loop {
                let b = *src.get(i)?;
                i += 1;
                lit += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        if i + lit > src.len() || out.len() + lit > out_len {
            return None;
        }
        out.extend_from_slice(&src[i..i + lit]);
        i += lit;
        if i >= src.len() {
            break; // 最后一段只有字面量
        }
        let offset = u16::from_le_bytes([*src.get(i)?, *src.get(i + 1)?]) as usize;
        i += 2;
        if offset == 0 || offset > out.len() {
            return None;
        }
        let mut ml = (token & 15) as usize;
        if ml == 15 {
            loop {
                let b = *src.get(i)?;
                i += 1;
                ml += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        ml += 4;
        if out.len() + ml > out_len {
            return None;
        }
        let start = out.len() - offset;
        for k in 0..ml {
            let b = out[start + k];
            out.push(b);
        }
    }
    (out.len() == out_len).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_literal_and_match() {
        // "abcabcabc"：3 个字面量 + 重复匹配（offset 3, len 6）
        let src = [0x32u8, b'a', b'b', b'c', 0x03, 0x00];
        assert_eq!(lz4_block_decompress(&src, 9).unwrap(), b"abcabcabc");
    }
}
