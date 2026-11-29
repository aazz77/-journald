//! journal 文件读取器：mmap + 条目索引。兼容 systemd 写出的 compact 格式以及
//! LZ4 / ZSTD / XZ 压缩的 data 对象，所有偏移访问都做边界检查（损坏文件不会 panic）。

use crate::format::*;
use crate::sys::Mmap;
use crate::util::Id128;
use std::borrow::Cow;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const MAX_DECOMPRESSED: usize = 256 << 20;

pub struct JournalReader {
    pub path: PathBuf,
    file: File,
    map: Mmap,
    pub h: Header,
    pub compact: bool,
    /// 按 seqnum 顺序排列的 entry 对象偏移
    pub entries: Vec<u64>,
    arr_off: u64,
    arr_idx: u64,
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
        let mut r = JournalReader {
            path: path.to_path_buf(),
            file,
            map,
            h,
            compact,
            entries: Vec::new(),
            arr_off: 0,
            arr_idx: 0,
            dev: meta.dev(),
            ino: meta.ino(),
        };
        r.load_entries();
        Ok(r)
    }

    /// 重新读取头与新追加的条目；返回是否有变化。
    pub fn refresh(&mut self) -> io::Result<bool> {
        let len = self.file.metadata()?.len() as usize;
        if len > self.map.len() {
            self.map = Mmap::map(&self.file, len)?;
        }
        let before = (self.entries.len(), self.h.state, self.h.n_entries);
        if let Ok(h) = Header::parse(self.map.as_slice()) {
            self.h = h;
        }
        self.load_entries();
        Ok(before != (self.entries.len(), self.h.state, self.h.n_entries))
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
        if off < self.h.header_size || off % 8 != 0 {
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

    fn load_entries(&mut self) {
        let target = (self.h.n_entries as usize).min(self.map.len() / ENTRY_ITEMS_OFFSET as usize);
        let isz = self.item_size();
        while self.entries.len() < target {
            if self.arr_off == 0 {
                self.arr_off = self.h.entry_array_offset;
                self.arr_idx = 0;
                if self.arr_off == 0 {
                    return;
                }
            }
            let (typ, _, size) = match self.obj_header(self.arr_off) {
                Some(v) => v,
                None => return,
            };
            if typ != OBJ_ENTRY_ARRAY || size < ENTRY_ARRAY_ITEMS_OFFSET {
                return;
            }
            let cap = (size - ENTRY_ARRAY_ITEMS_OFFSET) / isz;
            while self.arr_idx < cap && self.entries.len() < target {
                let p = self.arr_off + ENTRY_ARRAY_ITEMS_OFFSET + self.arr_idx * isz;
                let v = if self.compact {
                    self.slice(p, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as u64)
                } else {
                    self.u64_at(p)
                };
                match v {
                    Some(0) | None => return, // 尚未写入
                    Some(off) => {
                        if self.obj_header(off).map_or(true, |(t, _, _)| t != OBJ_ENTRY)
                            || self.entries.last().map_or(false, |&l| off <= l)
                        {
                            return; // 无效，或偏移没有递增（损坏/成环）
                        }
                        self.entries.push(off);
                        self.arr_idx += 1;
                    }
                }
            }
            if self.entries.len() >= target {
                return;
            }
            // 本数组已读完，跳到下一个
            match self.u64_at(self.arr_off + 16) {
                Some(next) if next != 0 => {
                    self.arr_off = next;
                    self.arr_idx = 0;
                }
                _ => return,
            }
        }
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
        self.entry_info(*self.entries.get(idx)?).map(|e| e.realtime)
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
