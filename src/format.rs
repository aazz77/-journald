//! systemd journal 文件格式（见 systemd 文档 JOURNAL_FILE_FORMAT / journal-def.h）。
//!
//! 所有整数为小端；对象 8 字节对齐；对象头 16 字节：type u8 | flags u8 | reserved[6] | size u64。

use crate::util::Id128;

pub const SIGNATURE: &[u8; 8] = b"LPKSHHRH";
/// 我们写出的头大小（含到 field_hash_chain_depth 为止，兼容 systemd 246+ 的全部读取方）。
pub const HEADER_SIZE: u64 = 256;
/// 读取时接受的最小头大小（到 n_data 之前）。
pub const HEADER_SIZE_MIN: u64 = 208;

pub const INCOMPAT_COMPRESSED_XZ: u32 = 1;
pub const INCOMPAT_COMPRESSED_LZ4: u32 = 2;
pub const INCOMPAT_KEYED_HASH: u32 = 4;
pub const INCOMPAT_COMPRESSED_ZSTD: u32 = 8;
pub const INCOMPAT_COMPACT: u32 = 16;
pub const INCOMPAT_SUPPORTED: u32 = 1 | 2 | 4 | 8 | 16;

pub const COMPAT_SEALED: u32 = 1;
pub const COMPAT_TAIL_ENTRY_BOOT_ID: u32 = 2;

pub const STATE_OFFLINE: u8 = 0;
pub const STATE_ONLINE: u8 = 1;
pub const STATE_ARCHIVED: u8 = 2;

pub const OBJ_UNUSED: u8 = 0;
pub const OBJ_DATA: u8 = 1;
pub const OBJ_FIELD: u8 = 2;
pub const OBJ_ENTRY: u8 = 3;
pub const OBJ_DATA_HASH_TABLE: u8 = 4;
pub const OBJ_FIELD_HASH_TABLE: u8 = 5;
pub const OBJ_ENTRY_ARRAY: u8 = 6;
pub const OBJ_TAG: u8 = 7;

pub const OBJ_COMPRESSED_XZ: u8 = 1;
pub const OBJ_COMPRESSED_LZ4: u8 = 2;
pub const OBJ_COMPRESSED_ZSTD: u8 = 4;

pub const OBJECT_HEADER_SIZE: u64 = 16;
/// DataObject 非 compact：头 16 + hash/next_hash/next_field/entry_offset/entry_array_offset/n_entries
pub const DATA_PAYLOAD_OFFSET: u64 = 64;
pub const DATA_PAYLOAD_OFFSET_COMPACT: u64 = 72;
pub const FIELD_PAYLOAD_OFFSET: u64 = 40;
pub const ENTRY_ITEMS_OFFSET: u64 = 64;
pub const ENTRY_ARRAY_ITEMS_OFFSET: u64 = 24;

// 头部字段偏移
pub mod off {
    pub const COMPATIBLE: usize = 8;
    pub const INCOMPATIBLE: usize = 12;
    pub const STATE: usize = 16;
    pub const FILE_ID: usize = 24;
    pub const MACHINE_ID: usize = 40;
    pub const TAIL_ENTRY_BOOT_ID: usize = 56;
    pub const SEQNUM_ID: usize = 72;
    pub const HEADER_SIZE: usize = 88;
    pub const ARENA_SIZE: usize = 96;
    pub const DATA_HASH_TABLE_OFFSET: usize = 104;
    pub const DATA_HASH_TABLE_SIZE: usize = 112;
    pub const FIELD_HASH_TABLE_OFFSET: usize = 120;
    pub const FIELD_HASH_TABLE_SIZE: usize = 128;
    pub const TAIL_OBJECT_OFFSET: usize = 136;
    pub const N_OBJECTS: usize = 144;
    pub const N_ENTRIES: usize = 152;
    pub const TAIL_ENTRY_SEQNUM: usize = 160;
    pub const HEAD_ENTRY_SEQNUM: usize = 168;
    pub const ENTRY_ARRAY_OFFSET: usize = 176;
    pub const HEAD_ENTRY_REALTIME: usize = 184;
    pub const TAIL_ENTRY_REALTIME: usize = 192;
    pub const TAIL_ENTRY_MONOTONIC: usize = 200;
    pub const N_DATA: usize = 208;
    pub const N_FIELDS: usize = 216;
    pub const N_TAGS: usize = 224;
    pub const N_ENTRY_ARRAYS: usize = 232;
    pub const DATA_HASH_CHAIN_DEPTH: usize = 240;
    pub const FIELD_HASH_CHAIN_DEPTH: usize = 248;
}

#[derive(Clone, Debug, Default)]
pub struct Header {
    pub compatible: u32,
    pub incompatible: u32,
    pub state: u8,
    pub file_id: Id128,
    pub machine_id: Id128,
    pub tail_entry_boot_id: Id128,
    pub seqnum_id: Id128,
    pub header_size: u64,
    pub arena_size: u64,
    pub data_hash_table_offset: u64,
    pub data_hash_table_size: u64,
    pub field_hash_table_offset: u64,
    pub field_hash_table_size: u64,
    pub tail_object_offset: u64,
    pub n_objects: u64,
    pub n_entries: u64,
    pub tail_entry_seqnum: u64,
    pub head_entry_seqnum: u64,
    pub entry_array_offset: u64,
    pub head_entry_realtime: u64,
    pub tail_entry_realtime: u64,
    pub tail_entry_monotonic: u64,
    pub n_data: u64,
    pub n_fields: u64,
    pub n_tags: u64,
    pub n_entry_arrays: u64,
    pub data_hash_chain_depth: u64,
    pub field_hash_chain_depth: u64,
}

pub fn rd_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
pub fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
pub fn wr_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
pub fn align8(v: u64) -> u64 {
    (v + 7) & !7
}

impl Header {
    pub fn parse(b: &[u8]) -> Result<Header, String> {
        if b.len() < HEADER_SIZE_MIN as usize {
            return Err("file too short for a journal header".into());
        }
        if &b[0..8] != SIGNATURE {
            return Err("bad signature (not a systemd journal file)".into());
        }
        let header_size = rd_u64(b, off::HEADER_SIZE);
        if header_size < HEADER_SIZE_MIN || header_size as usize > b.len() {
            return Err(format!("invalid header size {}", header_size));
        }
        // 按声明的头大小读取；缺失的新字段视为 0
        let hs = header_size as usize;
        let u64_at = |o: usize| if o + 8 <= hs { rd_u64(b, o) } else { 0 };
        let id_at = |o: usize| -> Id128 { b[o..o + 16].try_into().unwrap() };
        Ok(Header {
            compatible: rd_u32(b, off::COMPATIBLE),
            incompatible: rd_u32(b, off::INCOMPATIBLE),
            state: b[off::STATE],
            file_id: id_at(off::FILE_ID),
            machine_id: id_at(off::MACHINE_ID),
            tail_entry_boot_id: id_at(off::TAIL_ENTRY_BOOT_ID),
            seqnum_id: id_at(off::SEQNUM_ID),
            header_size,
            arena_size: rd_u64(b, off::ARENA_SIZE),
            data_hash_table_offset: rd_u64(b, off::DATA_HASH_TABLE_OFFSET),
            data_hash_table_size: rd_u64(b, off::DATA_HASH_TABLE_SIZE),
            field_hash_table_offset: rd_u64(b, off::FIELD_HASH_TABLE_OFFSET),
            field_hash_table_size: rd_u64(b, off::FIELD_HASH_TABLE_SIZE),
            tail_object_offset: rd_u64(b, off::TAIL_OBJECT_OFFSET),
            n_objects: rd_u64(b, off::N_OBJECTS),
            n_entries: rd_u64(b, off::N_ENTRIES),
            tail_entry_seqnum: rd_u64(b, off::TAIL_ENTRY_SEQNUM),
            head_entry_seqnum: rd_u64(b, off::HEAD_ENTRY_SEQNUM),
            entry_array_offset: rd_u64(b, off::ENTRY_ARRAY_OFFSET),
            head_entry_realtime: rd_u64(b, off::HEAD_ENTRY_REALTIME),
            tail_entry_realtime: rd_u64(b, off::TAIL_ENTRY_REALTIME),
            tail_entry_monotonic: rd_u64(b, off::TAIL_ENTRY_MONOTONIC),
            n_data: u64_at(off::N_DATA),
            n_fields: u64_at(off::N_FIELDS),
            n_tags: u64_at(off::N_TAGS),
            n_entry_arrays: u64_at(off::N_ENTRY_ARRAYS),
            data_hash_chain_depth: u64_at(off::DATA_HASH_CHAIN_DEPTH),
            field_hash_chain_depth: u64_at(off::FIELD_HASH_CHAIN_DEPTH),
        })
    }

    pub fn to_bytes(&self) -> [u8; HEADER_SIZE as usize] {
        let mut b = [0u8; HEADER_SIZE as usize];
        b[0..8].copy_from_slice(SIGNATURE);
        b[off::COMPATIBLE..off::COMPATIBLE + 4].copy_from_slice(&self.compatible.to_le_bytes());
        b[off::INCOMPATIBLE..off::INCOMPATIBLE + 4].copy_from_slice(&self.incompatible.to_le_bytes());
        b[off::STATE] = self.state;
        b[off::FILE_ID..off::FILE_ID + 16].copy_from_slice(&self.file_id);
        b[off::MACHINE_ID..off::MACHINE_ID + 16].copy_from_slice(&self.machine_id);
        b[off::TAIL_ENTRY_BOOT_ID..off::TAIL_ENTRY_BOOT_ID + 16].copy_from_slice(&self.tail_entry_boot_id);
        b[off::SEQNUM_ID..off::SEQNUM_ID + 16].copy_from_slice(&self.seqnum_id);
        wr_u64(&mut b, off::HEADER_SIZE, HEADER_SIZE);
        wr_u64(&mut b, off::ARENA_SIZE, self.arena_size);
        wr_u64(&mut b, off::DATA_HASH_TABLE_OFFSET, self.data_hash_table_offset);
        wr_u64(&mut b, off::DATA_HASH_TABLE_SIZE, self.data_hash_table_size);
        wr_u64(&mut b, off::FIELD_HASH_TABLE_OFFSET, self.field_hash_table_offset);
        wr_u64(&mut b, off::FIELD_HASH_TABLE_SIZE, self.field_hash_table_size);
        wr_u64(&mut b, off::TAIL_OBJECT_OFFSET, self.tail_object_offset);
        wr_u64(&mut b, off::N_OBJECTS, self.n_objects);
        wr_u64(&mut b, off::N_ENTRIES, self.n_entries);
        wr_u64(&mut b, off::TAIL_ENTRY_SEQNUM, self.tail_entry_seqnum);
        wr_u64(&mut b, off::HEAD_ENTRY_SEQNUM, self.head_entry_seqnum);
        wr_u64(&mut b, off::ENTRY_ARRAY_OFFSET, self.entry_array_offset);
        wr_u64(&mut b, off::HEAD_ENTRY_REALTIME, self.head_entry_realtime);
        wr_u64(&mut b, off::TAIL_ENTRY_REALTIME, self.tail_entry_realtime);
        wr_u64(&mut b, off::TAIL_ENTRY_MONOTONIC, self.tail_entry_monotonic);
        wr_u64(&mut b, off::N_DATA, self.n_data);
        wr_u64(&mut b, off::N_FIELDS, self.n_fields);
        wr_u64(&mut b, off::N_TAGS, self.n_tags);
        wr_u64(&mut b, off::N_ENTRY_ARRAYS, self.n_entry_arrays);
        wr_u64(&mut b, off::DATA_HASH_CHAIN_DEPTH, self.data_hash_chain_depth);
        wr_u64(&mut b, off::FIELD_HASH_CHAIN_DEPTH, self.field_hash_chain_depth);
        b
    }

    pub fn state_name(&self) -> &'static str {
        match self.state {
            STATE_OFFLINE => "OFFLINE",
            STATE_ONLINE => "ONLINE",
            STATE_ARCHIVED => "ARCHIVED",
            _ => "UNKNOWN",
        }
    }
}

/// 字段名合法性（journal_field_valid）：1..=64 字符，[A-Z0-9_]，首字符非数字；
/// allow_protected=false 时拒绝以 '_' 开头的受信任字段。
pub fn field_name_valid(name: &[u8], allow_protected: bool) -> bool {
    if name.is_empty() || name.len() > 64 {
        return false;
    }
    if !allow_protected && name[0] == b'_' {
        return false;
    }
    if name[0].is_ascii_digit() {
        return false;
    }
    name.iter().all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}
