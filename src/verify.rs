//! journal 文件完整性校验（`journalctl --verify`）与头信息展示（`--header`）。

use crate::format::*;
use crate::reader::JournalReader;
use crate::siphash::{jenkins_hash64, siphash24};
use crate::util::{bytes_to_hex, format_bytes, format_time, TimeStyle};
use std::collections::HashSet;
use std::path::Path;

fn hash_of(r: &JournalReader, payload: &[u8]) -> u64 {
    if r.h.incompatible & INCOMPAT_KEYED_HASH != 0 {
        siphash24(&r.h.file_id, payload)
    } else {
        jenkins_hash64(payload)
    }
}

/// 返回问题列表；空表示通过。
pub fn verify_file(path: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let r = match JournalReader::open(path) {
        Ok(r) => r,
        Err(e) => return vec![format!("cannot open: {}", e)],
    };
    let h = &r.h;
    let flen = r.file_size();
    if h.header_size + h.arena_size > flen {
        problems.push(format!("arena ({} + {}) exceeds file size {}", h.header_size, h.arena_size, flen));
    }
    // systemd 会预分配零填充空间并计入 arena_size，真正的末尾由 tail_object_offset 决定
    let mut end = (h.header_size + h.arena_size).min(flen);
    if h.tail_object_offset >= h.header_size {
        if let Some((_, _, size)) = r.obj_header(h.tail_object_offset) {
            end = end.min(h.tail_object_offset + align8(size));
        }
    }
    let compact = r.compact;

    let (mut n_data, mut n_fields, mut n_entries, mut n_arrays, mut n_objects) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut data_offsets: HashSet<u64> = HashSet::new();
    let mut entry_offsets: Vec<u64> = Vec::new();
    let mut last_obj = 0u64;
    let mut off = h.header_size;
    while off < end {
        let (typ, _, size) = match r.obj_header(off) {
            Some(v) => v,
            None => {
                problems.push(format!("invalid object header at offset {}", off));
                break;
            }
        };
        n_objects += 1;
        last_obj = off;
        let min = match typ {
            OBJ_DATA => if compact { DATA_PAYLOAD_OFFSET_COMPACT } else { DATA_PAYLOAD_OFFSET },
            OBJ_FIELD => FIELD_PAYLOAD_OFFSET,
            OBJ_ENTRY => ENTRY_ITEMS_OFFSET,
            OBJ_ENTRY_ARRAY => ENTRY_ARRAY_ITEMS_OFFSET,
            OBJ_DATA_HASH_TABLE | OBJ_FIELD_HASH_TABLE => OBJECT_HEADER_SIZE,
            OBJ_TAG => 64,
            _ => {
                problems.push(format!("object at {} has unknown type {}", off, typ));
                break;
            }
        };
        if size < min {
            problems.push(format!("object at {} (type {}) too small: {}", off, typ, size));
            break;
        }
        match typ {
            OBJ_DATA => {
                n_data += 1;
                data_offsets.insert(off);
                match r.data_payload(off) {
                    Some(p) => {
                        let stored = r.u64_at(off + 16).unwrap_or(0);
                        if hash_of(&r, &p) != stored {
                            problems.push(format!("data object at {} has a wrong hash", off));
                        }
                    }
                    None => problems.push(format!("data object at {} cannot be decoded", off)),
                }
            }
            OBJ_FIELD => {
                n_fields += 1;
                let name = r.slice(off + FIELD_PAYLOAD_OFFSET, size - FIELD_PAYLOAD_OFFSET).unwrap_or(&[]);
                if hash_of(&r, name) != r.u64_at(off + 16).unwrap_or(0) {
                    problems.push(format!("field object at {} has a wrong hash", off));
                }
            }
            OBJ_ENTRY => {
                n_entries += 1;
                entry_offsets.push(off);
            }
            OBJ_ENTRY_ARRAY => n_arrays += 1,
            _ => {}
        }
        off += align8(size);
    }
    if h.n_objects != n_objects {
        problems.push(format!("n_objects is {} but {} objects found", h.n_objects, n_objects));
    }
    if h.n_entries != n_entries {
        problems.push(format!("n_entries is {} but {} entry objects found", h.n_entries, n_entries));
    }
    if h.header_size >= 216 && h.n_data != n_data {
        problems.push(format!("n_data is {} but {} data objects found", h.n_data, n_data));
    }
    if h.header_size >= 224 && h.n_fields != n_fields {
        problems.push(format!("n_fields is {} but {} field objects found", h.n_fields, n_fields));
    }
    if h.header_size >= 240 && h.n_entry_arrays != n_arrays {
        problems.push(format!("n_entry_arrays is {} but {} found", h.n_entry_arrays, n_arrays));
    }
    if n_objects > 0 && h.tail_object_offset != last_obj {
        problems.push(format!("tail_object_offset is {} but last object is at {}", h.tail_object_offset, last_obj));
    }

    // 哈希表可达性：每个 data 对象必须能从其桶链上找到
    let nb = (h.data_hash_table_size / 16).min(flen / 16);
    if nb > 0 {
        let mut reachable = 0u64;
        for i in 0..nb {
            let mut p = r.u64_at(h.data_hash_table_offset + i * 16).unwrap_or(0);
            let mut guard = 0u64;
            while p != 0 && guard <= n_data + 1 {
                guard += 1;
                if !data_offsets.contains(&p) {
                    problems.push(format!("data hash chain points to non-data object at {}", p));
                    break;
                }
                if r.u64_at(p + 16).unwrap_or(0) % nb != i {
                    problems.push(format!("data object at {} is in the wrong hash bucket", p));
                }
                reachable += 1;
                p = r.u64_at(p + 24).unwrap_or(0);
            }
        }
        if reachable != n_data {
            problems.push(format!("{} of {} data objects are reachable through the hash table", reachable, n_data));
        }
    }

    // 条目：顺序、序号、items、xor_hash
    let mut last_seq = 0u64;
    let mut last_mono: Option<([u8; 16], u64)> = None;
    let mut last_rt = 0u64;
    for &eo in &entry_offsets {
        let info = match r.entry_info(eo) {
            Some(i) => i,
            None => continue,
        };
        if info.seqnum <= last_seq {
            problems.push(format!("entry at {} has out-of-order sequence number {}", eo, info.seqnum));
        }
        last_seq = info.seqnum;
        if info.realtime < last_rt {
            problems.push(format!("entry at {} has a realtime timestamp going backwards", eo));
        }
        last_rt = info.realtime;
        if let Some((b, m)) = last_mono {
            if b == info.boot_id && info.monotonic < m {
                problems.push(format!("entry at {} has a monotonic timestamp going backwards", eo));
            }
        }
        last_mono = Some((info.boot_id, info.monotonic));
        if !compact {
            let mut xor = 0u64;
            for i in 0..info.n_items {
                let p = eo + ENTRY_ITEMS_OFFSET + i * 16;
                let (d, hsh) = (r.u64_at(p).unwrap_or(0), r.u64_at(p + 8).unwrap_or(0));
                if !data_offsets.contains(&d) {
                    problems.push(format!("entry at {} references invalid data object {}", eo, d));
                } else if r.u64_at(d + 16) != Some(hsh) {
                    problems.push(format!("entry at {} has a stale item hash", eo));
                }
                xor ^= hsh;
            }
            if xor != info.xor_hash {
                problems.push(format!("entry at {} has a wrong xor_hash", eo));
            }
        }
    }
    // entry array 链：数量与顺序须与 arena 内 entry 对象一致
    let mut chain_count = 0u64;
    let mut order_ok = true;
    r.walk_entries(|off| {
        chain_count += 1;
        if entry_offsets.get(chain_count as usize - 1) != Some(&off) {
            order_ok = false;
        }
        true
    });
    if chain_count != h.n_entries {
        problems.push(format!("entry array chain yields {} of {} entries", chain_count, h.n_entries));
    } else if !order_ok {
        problems.push("entry array order does not match the entry object order".into());
    }
    if h.n_entries > 0
        && (h.head_entry_seqnum == 0 || h.tail_entry_seqnum < h.head_entry_seqnum) {
            problems.push("invalid head/tail sequence numbers".into());
        }
    problems
}

fn timespan(us: u64) -> String {
    if us < 1_000_000 {
        return format!("{}us", us);
    }
    let s = us / 1_000_000;
    if s < 60 {
        format!("{}s", s)
    } else if s < 3600 {
        format!("{}min {}s", s / 60, s % 60)
    } else {
        format!("{}h {}min", s / 3600, (s % 3600) / 60)
    }
}

pub fn describe_header(r: &JournalReader, utc: bool) -> String {
    let h = &r.h;
    let mut s = String::new();
    let mut line = |k: &str, v: String| {
        s.push_str(&format!("{}: {}\n", k, v));
    };
    let ts = |us: u64| {
        if us == 0 {
            "n/a".to_string()
        } else {
            format!("{} ({:x})", format_time(us, TimeStyle::Full, utc), us)
        }
    };
    let mut compat = Vec::new();
    if h.compatible & COMPAT_SEALED != 0 {
        compat.push("SEALED");
    }
    if h.compatible & COMPAT_TAIL_ENTRY_BOOT_ID != 0 {
        compat.push("TAIL_ENTRY_BOOT_ID");
    }
    let mut incompat = Vec::new();
    for (f, n) in [
        (INCOMPAT_COMPRESSED_XZ, "COMPRESSED-XZ"),
        (INCOMPAT_COMPRESSED_LZ4, "COMPRESSED-LZ4"),
        (INCOMPAT_KEYED_HASH, "KEYED-HASH"),
        (INCOMPAT_COMPRESSED_ZSTD, "COMPRESSED-ZSTD"),
        (INCOMPAT_COMPACT, "COMPACT"),
    ] {
        if h.incompatible & f != 0 {
            incompat.push(n);
        }
    }
    line("File path", r.path.display().to_string());
    line("File ID", bytes_to_hex(&h.file_id));
    line("Machine ID", bytes_to_hex(&h.machine_id));
    line("Boot ID", bytes_to_hex(&h.tail_entry_boot_id));
    line("Sequential number ID", bytes_to_hex(&h.seqnum_id));
    line("State", h.state_name().to_string());
    line("Compatible flags", compat.join(" "));
    line("Incompatible flags", incompat.join(" "));
    line("Header size", h.header_size.to_string());
    line("Arena size", h.arena_size.to_string());
    let (db, fb) = (h.data_hash_table_size / 16, h.field_hash_table_size / 16);
    line("Data hash table size", db.to_string());
    line("Field hash table size", fb.to_string());
    let rotate = h.n_data * 4 > db * 3 || h.n_fields * 4 > fb * 3 || h.header_size < 272;
    line("Rotate suggested", if rotate { "yes" } else { "no" }.to_string());
    line("Head sequential number", format!("{} ({:x})", h.head_entry_seqnum, h.head_entry_seqnum));
    line("Tail sequential number", format!("{} ({:x})", h.tail_entry_seqnum, h.tail_entry_seqnum));
    line("Head realtime timestamp", ts(h.head_entry_realtime));
    line("Tail realtime timestamp", ts(h.tail_entry_realtime));
    line("Tail monotonic timestamp", format!("{} ({:x})", timespan(h.tail_entry_monotonic), h.tail_entry_monotonic));
    line("Objects", h.n_objects.to_string());
    line("Entry objects", h.n_entries.to_string());
    if h.header_size >= 216 {
        line("Data objects", h.n_data.to_string());
        if db > 0 {
            line("  Data hash table fill", format!("{:.1}%", 100.0 * h.n_data as f64 / db as f64));
        }
    }
    if h.header_size >= 224 {
        line("Field objects", h.n_fields.to_string());
        if fb > 0 {
            line("  Field hash table fill", format!("{:.1}%", 100.0 * h.n_fields as f64 / fb as f64));
        }
    }
    if h.header_size >= 232 {
        line("Tag objects", h.n_tags.to_string());
    }
    if h.header_size >= 240 {
        line("Entry array objects", h.n_entry_arrays.to_string());
    }
    if h.header_size >= 256 {
        line("Deepest field hash chain", h.field_hash_chain_depth.to_string());
        line("Deepest data hash chain", h.data_hash_chain_depth.to_string());
    }
    use std::os::unix::fs::MetadataExt;
    if let Ok(m) = std::fs::metadata(&r.path) {
        line("Disk usage", format_bytes(m.blocks() * 512));
    }
    s
}
