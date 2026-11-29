//! 日志输入协议解析：native、syslog（/dev/log）、内核 kmsg。
//! 解析结果都是不含受信任（`_` 开头）字段的 `Fields`，由守护进程再补充元数据。

use crate::format::field_name_valid;

pub type Fields = Vec<(String, Vec<u8>)>;

pub const ENTRY_FIELD_COUNT_MAX: usize = 1024;
pub const ENTRY_SIZE_MAX: usize = 64 << 20;

pub fn get<'a>(fields: &'a Fields, key: &str) -> Option<&'a [u8]> {
    fields.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_slice())
}

pub fn get_str<'a>(fields: &'a Fields, key: &str) -> Option<&'a str> {
    get(fields, key).and_then(|v| std::str::from_utf8(v).ok())
}

pub fn set(fields: &mut Fields, key: &str, value: impl AsRef<[u8]>) {
    fields.push((key.to_string(), value.as_ref().to_vec()));
}

pub fn priority_of(fields: &Fields) -> u8 {
    get_str(fields, "PRIORITY").and_then(|v| v.parse::<u8>().ok()).filter(|p| *p <= 7).unwrap_or(6)
}

/// native 协议：`KEY=value\n`，或二进制安全形式 `KEY\n<u64 LE 长度><数据>\n`。
/// 非法/受保护字段名被丢弃；末尾没有换行的残余视为噪声。
pub fn parse_native(data: &[u8]) -> Fields {
    let mut out: Fields = Vec::new();
    let mut pos = 0usize;
    let mut total = 0usize;
    while pos < data.len() && out.len() < ENTRY_FIELD_COUNT_MAX {
        let nl = match data[pos..].iter().position(|&b| b == b'\n') {
            Some(r) => pos + r,
            None => break, // 尾部噪声
        };
        let line = &data[pos..nl];
        let eq = line.iter().position(|&b| b == b'=');
        let (key, value, next): (&[u8], Vec<u8>, usize) = match eq {
            Some(e) => (&line[..e], line[e + 1..].to_vec(), nl + 1),
            None => {
                // 二进制形式
                let start = nl + 1;
                if start + 8 > data.len() {
                    break;
                }
                let len = u64::from_le_bytes(data[start..start + 8].try_into().unwrap()) as usize;
                let vstart = start + 8;
                if len > data.len() || vstart + len > data.len() {
                    break;
                }
                let value = data[vstart..vstart + len].to_vec();
                let mut next = vstart + len;
                if next < data.len() && data[next] == b'\n' {
                    next += 1;
                } else {
                    // 缺少结尾换行：协议错误
                    break;
                }
                (line, value, next)
            }
        };
        pos = next;
        if !field_name_valid(key, false) {
            continue;
        }
        total += key.len() + value.len();
        if total > ENTRY_SIZE_MAX {
            break;
        }
        if key == b"PRIORITY" && !(value.len() == 1 && value[0] >= b'0' && value[0] <= b'7') {
            continue;
        }
        out.push((String::from_utf8_lossy(key).into_owned(), value));
    }
    out
}

fn strip_trailing(mut s: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = s.split_last() {
        if last == b'\n' || last == b'\0' || last == b'\r' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// 解析 `<PRI>`；返回 (facility<<3|level 的原值, 剩余部分)。无前缀时默认 user.info。
pub fn parse_syslog_pri(s: &[u8]) -> (u16, &[u8]) {
    if s.first() == Some(&b'<') {
        if let Some(end) = s.iter().position(|&b| b == b'>') {
            if end > 1 && end <= 4 {
                if let Ok(txt) = std::str::from_utf8(&s[1..end]) {
                    if let Ok(n) = txt.parse::<u16>() {
                        if n <= 191 {
                            return (n, &s[end + 1..]);
                        }
                    }
                }
            }
        }
    }
    (8 | 6, s)
}

/// 跳过 RFC3164 时间戳 "Mmm dd hh:mm:ss "。
fn skip_syslog_date(s: &[u8]) -> &[u8] {
    if s.len() >= 16
        && s[0].is_ascii_alphabetic()
        && s[3] == b' '
        && s[6] == b' '
        && s[9] == b':'
        && s[12] == b':'
        && s[15] == b' '
    {
        &s[16..]
    } else {
        s
    }
}

/// 解析 "ident[pid]: " 前缀，返回 (标识符, pid, 剩余)。
fn parse_identifier(s: &[u8]) -> (Option<&[u8]>, Option<&[u8]>, &[u8]) {
    let mut i = 0;
    while i < s.len() && s[i] == b' ' {
        i += 1;
    }
    let start = i;
    while i < s.len() && !matches!(s[i], b' ' | b':' | b'[' | b'\t') {
        i += 1;
    }
    if i == start {
        return (None, None, s);
    }
    let ident = &s[start..i];
    let mut pid = None;
    if i < s.len() && s[i] == b'[' {
        if let Some(close) = s[i..].iter().position(|&b| b == b']') {
            let p = &s[i + 1..i + close];
            if !p.is_empty() && p.iter().all(|c| c.is_ascii_digit()) {
                pid = Some(p);
                i += close + 1;
            } else {
                return (None, None, s);
            }
        } else {
            return (None, None, s);
        }
    }
    if i < s.len() && s[i] == b':' {
        i += 1;
        while i < s.len() && s[i] == b' ' {
            i += 1;
        }
        (Some(ident), pid, &s[i..])
    } else {
        (None, None, s)
    }
}

/// /dev/log 数据报（一个数据报 = 一条消息）。
pub fn parse_syslog(datagram: &[u8]) -> Option<Fields> {
    let s = strip_trailing(datagram);
    if s.is_empty() {
        return None;
    }
    let (pri, rest) = parse_syslog_pri(s);
    let rest = skip_syslog_date(rest);
    let (ident, pid, msg) = parse_identifier(rest);
    let mut f: Fields = Vec::new();
    set(&mut f, "PRIORITY", (pri & 7).to_string());
    if pri >> 3 != 0 {
        set(&mut f, "SYSLOG_FACILITY", (pri >> 3).to_string());
    }
    if let Some(i) = ident {
        set(&mut f, "SYSLOG_IDENTIFIER", i);
    }
    if let Some(p) = pid {
        set(&mut f, "SYSLOG_PID", p);
    }
    set(&mut f, "MESSAGE", msg);
    Some(f)
}

fn unescape_kmsg(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' && i + 3 < s.len() + 0 && s[i + 1] == b'x' {
            if let Ok(h) = u8::from_str_radix(&String::from_utf8_lossy(&s[i + 2..i + 4]), 16) {
                out.push(h);
                i += 4;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

pub struct KmsgRecord {
    pub fields: Fields,
    pub seqnum: u64,
    /// 内核时间戳（CLOCK_MONOTONIC 微秒）
    pub timestamp_us: u64,
}

/// `/dev/kmsg` 单条记录：`pri,seq,ts_us,flags[,..];message\n KEY=VALUE\n ...`
pub fn parse_kmsg(rec: &[u8]) -> Option<KmsgRecord> {
    let semi = rec.iter().position(|&b| b == b';')?;
    let header = std::str::from_utf8(&rec[..semi]).ok()?;
    let parts: Vec<&str> = header.split(',').collect();
    if parts.len() < 3 {
        return None;
    }
    let pri: u16 = parts[0].parse().ok()?;
    let seqnum: u64 = parts[1].parse().ok()?;
    let ts: u64 = parts[2].parse().ok()?;
    let body = &rec[semi + 1..];
    let mut lines = body.split(|&b| b == b'\n');
    let msg = unescape_kmsg(lines.next().unwrap_or(&[]));
    let mut f: Fields = Vec::new();
    set(&mut f, "PRIORITY", (pri & 7).to_string());
    set(&mut f, "SYSLOG_FACILITY", (pri >> 3).to_string());
    set(&mut f, "SYSLOG_IDENTIFIER", "kernel");
    set(&mut f, "_SOURCE_MONOTONIC_TIMESTAMP", ts.to_string());
    f.push(("MESSAGE".into(), msg));
    for l in lines {
        if let Some(rest) = l.strip_prefix(b" ") {
            if let Some(eq) = rest.iter().position(|&b| b == b'=') {
                let v = unescape_kmsg(&rest[eq + 1..]);
                match &rest[..eq] {
                    b"SUBSYSTEM" => f.push(("_KERNEL_SUBSYSTEM".into(), v)),
                    b"DEVICE" => f.push(("_KERNEL_DEVICE".into(), v)),
                    _ => {}
                }
            }
        }
    }
    Some(KmsgRecord { fields: f, seqnum, timestamp_us: ts })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_plain_and_binary() {
        let mut d = b"MESSAGE=hello\nPRIORITY=3\nSYSLOG_IDENTIFIER=demo\n_PID=1\nbad-name=x\n".to_vec();
        d.extend_from_slice(b"BLOB\n");
        d.extend_from_slice(&5u64.to_le_bytes());
        d.extend_from_slice(b"a\nb\nc\n");
        let f = parse_native(&d);
        assert_eq!(get_str(&f, "MESSAGE"), Some("hello"));
        assert_eq!(priority_of(&f), 3);
        assert!(get(&f, "_PID").is_none(), "protected field must be dropped");
        assert!(get(&f, "bad-name").is_none());
        assert_eq!(get(&f, "BLOB"), Some(&b"a\nb\nc"[..]));
    }

    #[test]
    fn native_trailing_noise_and_bad_priority() {
        let f = parse_native(b"MESSAGE=x\nPRIORITY=9\nNOEND");
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn syslog_libc_style() {
        let f = parse_syslog(b"<34>Nov 29 13:51:44 sshd[123]: accepted\n").unwrap();
        assert_eq!(get_str(&f, "PRIORITY"), Some("2"));
        assert_eq!(get_str(&f, "SYSLOG_FACILITY"), Some("4"));
        assert_eq!(get_str(&f, "SYSLOG_IDENTIFIER"), Some("sshd"));
        assert_eq!(get_str(&f, "SYSLOG_PID"), Some("123"));
        assert_eq!(get_str(&f, "MESSAGE"), Some("accepted"));
    }

    #[test]
    fn syslog_no_ident_multiline() {
        let f = parse_syslog(b"<14>line1\nline2").unwrap();
        assert_eq!(get_str(&f, "MESSAGE"), Some("line1\nline2"));
        assert!(get(&f, "SYSLOG_IDENTIFIER").is_none());
    }

    #[test]
    fn kmsg_record_with_dict() {
        let r = parse_kmsg(b"6,339,5140900,-;NET: Registered\\x20ok\n SUBSYSTEM=net\n DEVICE=+net:lo\n").unwrap();
        assert_eq!(r.seqnum, 339);
        assert_eq!(get_str(&r.fields, "MESSAGE"), Some("NET: Registered ok"));
        assert_eq!(get_str(&r.fields, "_KERNEL_SUBSYSTEM"), Some("net"));
        assert_eq!(get_str(&r.fields, "_KERNEL_DEVICE"), Some("+net:lo"));
        assert_eq!(get_str(&r.fields, "SYSLOG_FACILITY"), Some("0"));
    }
}
