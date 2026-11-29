//! journalctl 输出格式：short 系列、verbose、export、json 系列、cat。

use crate::journal::OwnedEntry;
use crate::util::{bytes_to_hex, format_bytes, format_time, TimeStyle};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Short,
    ShortFull,
    ShortIso,
    ShortIsoPrecise,
    ShortPrecise,
    ShortMonotonic,
    ShortUnix,
    ShortDelta,
    WithUnit,
    Verbose,
    Export,
    Json,
    JsonPretty,
    JsonSse,
    JsonSeq,
    Cat,
}

pub fn parse_mode(s: &str) -> Option<Mode> {
    Some(match s {
        "short" => Mode::Short,
        "short-full" => Mode::ShortFull,
        "short-iso" => Mode::ShortIso,
        "short-iso-precise" => Mode::ShortIsoPrecise,
        "short-precise" => Mode::ShortPrecise,
        "short-monotonic" => Mode::ShortMonotonic,
        "short-unix" => Mode::ShortUnix,
        "short-delta" => Mode::ShortDelta,
        "with-unit" => Mode::WithUnit,
        "verbose" => Mode::Verbose,
        "export" => Mode::Export,
        "json" => Mode::Json,
        "json-pretty" => Mode::JsonPretty,
        "json-sse" => Mode::JsonSse,
        "json-seq" => Mode::JsonSeq,
        "cat" => Mode::Cat,
        _ => return None,
    })
}

pub const MODE_NAMES: &str = "short, short-full, short-iso, short-iso-precise, short-precise, short-monotonic, short-unix, short-delta, with-unit, verbose, export, json, json-pretty, json-sse, json-seq, cat";

#[derive(Clone)]
pub struct OutOpts {
    pub mode: Mode,
    pub utc: bool,
    pub color: bool,
    /// --all：显示不可打印/过长的字段
    pub all: bool,
    pub no_hostname: bool,
    pub fields: Option<BTreeSet<String>>,
}

const JSON_THRESHOLD: usize = 4096;

fn printable(v: &[u8]) -> bool {
    match std::str::from_utf8(v) {
        Ok(s) => s.chars().all(|c| c == '\n' || c == '\t' || !c.is_control()),
        Err(_) => false,
    }
}

fn json_escape(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn json_value(v: &[u8], all: bool, out: &mut String) {
    if !all && v.len() > JSON_THRESHOLD {
        out.push_str("null");
    } else if let Ok(s) = std::str::from_utf8(v) {
        json_escape(s, out);
    } else {
        out.push('[');
        for (i, b) in v.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&b.to_string());
        }
        out.push(']');
    }
}

pub fn entry_to_json(e: &OwnedEntry, o: &OutOpts, pretty: bool) -> String {
    let mut items: Vec<(String, Vec<&[u8]>)> = Vec::new();
    let meta: Vec<(String, String)> = vec![
        ("__CURSOR".into(), e.cursor()),
        ("__REALTIME_TIMESTAMP".into(), e.realtime.to_string()),
        ("__MONOTONIC_TIMESTAMP".into(), e.monotonic.to_string()),
        ("__SEQNUM".into(), e.seqnum.to_string()),
        ("__SEQNUM_ID".into(), bytes_to_hex(&e.seqnum_id)),
    ];
    for (k, v) in &e.fields {
        if let Some(f) = &o.fields {
            if !f.contains(k) {
                continue;
            }
        }
        match items.iter_mut().find(|(n, _)| n == k) {
            Some((_, vals)) => vals.push(v),
            None => items.push((k.clone(), vec![v.as_slice()])),
        }
    }
    let (open, sep, indent, colon, close) = if pretty { ("{\n", ",\n", "\t", " : ", "\n}") } else { ("{", ",", "", ":", "}") };
    let mut out = String::from(open);
    let mut first = true;
    let mut push_key = |out: &mut String, k: &str| {
        if !first {
            out.push_str(sep);
        }
        first = false;
        out.push_str(indent);
        json_escape(k, out);
        out.push_str(colon);
    };
    for (k, v) in &meta {
        if o.fields.as_ref().map_or(true, |f| f.contains(k)) {
            push_key(&mut out, k);
            json_escape(v, &mut out);
        }
    }
    for (k, vals) in &items {
        push_key(&mut out, k);
        if vals.len() == 1 {
            json_value(vals[0], o.all, &mut out);
        } else {
            out.push('[');
            for (i, v) in vals.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                json_value(v, o.all, &mut out);
            }
            out.push(']');
        }
    }
    out.push_str(close);
    out
}

/// 显示用的实时时间：优先使用消息到达时记录的 _SOURCE_REALTIME_TIMESTAMP（与 systemd 一致）。
fn display_realtime(e: &OwnedEntry) -> u64 {
    e.get_str("_SOURCE_REALTIME_TIMESTAMP").and_then(|s| s.parse().ok()).unwrap_or(e.realtime)
}

fn display_monotonic(e: &OwnedEntry) -> u64 {
    e.get_str("_SOURCE_MONOTONIC_TIMESTAMP").and_then(|s| s.parse().ok()).unwrap_or(e.monotonic)
}

fn short_time(e: &OwnedEntry, o: &OutOpts, style: TimeStyle) -> String {
    format_time(display_realtime(e), style, o.utc)
}

fn message_text(e: &OwnedEntry, all: bool) -> String {
    match e.get("MESSAGE") {
        None => String::new(),
        Some(m) if printable(m) || all => String::from_utf8_lossy(m).into_owned(),
        Some(m) => format!("[{} blob data]", format_bytes(m.len() as u64)),
    }
}

fn color_for(prio: Option<u8>) -> (&'static str, &'static str) {
    match prio {
        Some(p) if p <= 3 => ("\x1b[1;31m", "\x1b[0m"),
        Some(4) => ("\x1b[1;33m", "\x1b[0m"),
        Some(5) => ("\x1b[1m", "\x1b[0m"),
        _ => ("", ""),
    }
}

pub fn format_entry(e: &OwnedEntry, o: &OutOpts, out: &mut Vec<u8>) {
    match o.mode {
        Mode::Cat => {
            // cat 模式原样输出消息字节（包括二进制）
            let msg = e.get("MESSAGE").unwrap_or(b"");
            if o.color {
                let (a, b) = color_for(e.priority());
                out.extend_from_slice(a.as_bytes());
                out.extend_from_slice(msg);
                out.extend_from_slice(b.as_bytes());
            } else {
                out.extend_from_slice(msg);
            }
            out.push(b'\n');
        }
        Mode::Json | Mode::JsonPretty => {
            out.extend_from_slice(entry_to_json(e, o, o.mode == Mode::JsonPretty).as_bytes());
            out.push(b'\n');
        }
        Mode::JsonSse => {
            out.extend_from_slice(format!("data: {}\n\n", entry_to_json(e, o, false)).as_bytes());
        }
        Mode::JsonSeq => {
            out.push(0x1e);
            out.extend_from_slice(entry_to_json(e, o, false).as_bytes());
            out.push(b'\n');
        }
        Mode::Export => {
            let emit = |out: &mut Vec<u8>, k: &str, v: &[u8]| {
                if let Some(f) = &o.fields {
                    if !k.starts_with("__") && !f.contains(k) {
                        return;
                    }
                }
                out.extend_from_slice(k.as_bytes());
                if v.iter().any(|&b| b == b'\n' || (b < 0x20 && b != b'\t')) || std::str::from_utf8(v).is_err() {
                    out.push(b'\n');
                    out.extend_from_slice(&(v.len() as u64).to_le_bytes());
                } else {
                    out.push(b'=');
                }
                out.extend_from_slice(v);
                out.push(b'\n');
            };
            emit(out, "__CURSOR", e.cursor().as_bytes());
            emit(out, "__REALTIME_TIMESTAMP", e.realtime.to_string().as_bytes());
            emit(out, "__MONOTONIC_TIMESTAMP", e.monotonic.to_string().as_bytes());
            emit(out, "__SEQNUM", e.seqnum.to_string().as_bytes());
            emit(out, "__SEQNUM_ID", bytes_to_hex(&e.seqnum_id).as_bytes());
            emit(out, "_BOOT_ID", bytes_to_hex(&e.boot_id).as_bytes());
            for (k, v) in &e.fields {
                if k == "_BOOT_ID" {
                    continue;
                }
                emit(out, k, v);
            }
            out.push(b'\n');
        }
        Mode::Verbose => {
            let hdr = format!("{} [{}]\n", short_time(e, o, TimeStyle::FullPrecise), e.cursor());
            out.extend_from_slice(hdr.as_bytes());
            for (k, v) in &e.fields {
                if let Some(f) = &o.fields {
                    if !f.contains(k) {
                        continue;
                    }
                }
                if printable(v) || o.all {
                    out.extend_from_slice(b"    ");
                    out.extend_from_slice(k.as_bytes());
                    out.push(b'=');
                    out.extend_from_slice(v);
                    out.push(b'\n');
                } else {
                    out.extend_from_slice(format!("    {}=[{} blob data]\n", k, format_bytes(v.len() as u64)).as_bytes());
                }
            }
        }
        _ => format_short(e, o, out),
    }
}

fn format_short(e: &OwnedEntry, o: &OutOpts, out: &mut Vec<u8>) {
    let mut line = String::new();
    match o.mode {
        Mode::ShortFull | Mode::WithUnit => line.push_str(&short_time(e, o, TimeStyle::Full)),
        Mode::ShortIso => line.push_str(&short_time(e, o, TimeStyle::Iso)),
        Mode::ShortIsoPrecise => line.push_str(&short_time(e, o, TimeStyle::IsoPrecise)),
        Mode::ShortPrecise => line.push_str(&short_time(e, o, TimeStyle::ShortPrecise)),
        Mode::ShortMonotonic | Mode::ShortDelta => {
            let m = display_monotonic(e);
            line.push_str(&format!("[{:>5}.{:06}]", m / 1_000_000, m % 1_000_000));
        }
        Mode::ShortUnix => {
            let t = display_realtime(e);
            line.push_str(&format!("{}.{:06}", t / 1_000_000, t % 1_000_000))
        }
        _ => line.push_str(&short_time(e, o, TimeStyle::Short)),
    }
    if !o.no_hostname {
        if let Some(h) = e.get_str("_HOSTNAME") {
            line.push(' ');
            line.push_str(h);
        }
    }
    let ident = e.get_str("SYSLOG_IDENTIFIER").filter(|s| !s.is_empty()).or_else(|| e.get_str("_COMM"));
    let pid = e.get_str("_PID").or_else(|| e.get_str("SYSLOG_PID"));
    match (ident, pid) {
        (Some(i), Some(p)) => line.push_str(&format!(" {}[{}]:", i, p)),
        (Some(i), None) => line.push_str(&format!(" {}:", i)),
        (None, Some(p)) => line.push_str(&format!(" [{}]:", p)),
        (None, None) => line.push(':'),
    }
    line.push(' ');
    line.push_str(&message_text(e, o.all).replace('\t', "        "));
    if o.color {
        let (a, b) = color_for(e.priority());
        out.extend_from_slice(a.as_bytes());
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b.as_bytes());
    } else {
        out.extend_from_slice(line.as_bytes());
    }
    out.push(b'\n');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> OwnedEntry {
        OwnedEntry {
            seqnum: 1,
            seqnum_id: [1; 16],
            realtime: 1_700_000_000_123_456,
            monotonic: 5_000_001,
            boot_id: [2; 16],
            xor_hash: 7,
            fields: vec![
                ("_HOSTNAME".into(), b"h".to_vec()),
                ("SYSLOG_IDENTIFIER".into(), b"app".to_vec()),
                ("_PID".into(), b"42".to_vec()),
                ("MESSAGE".into(), b"hi \"x\"\nz".to_vec()),
                ("DUP".into(), b"a".to_vec()),
                ("DUP".into(), b"b".to_vec()),
            ],
        }
    }

    fn opts(mode: Mode) -> OutOpts {
        OutOpts { mode, utc: true, color: false, all: false, no_hostname: false, fields: None }
    }

    #[test]
    fn short_utc() {
        let mut out = Vec::new();
        format_entry(&entry(), &opts(Mode::Short), &mut out);
        assert_eq!(String::from_utf8(out).unwrap(), "Nov 14 22:13:20 h app[42]: hi \"x\"\nz\n");
    }

    #[test]
    fn json_escapes_and_arrays() {
        let j = entry_to_json(&entry(), &opts(Mode::Json), false);
        assert!(j.contains("\"MESSAGE\":\"hi \\\"x\\\"\\nz\""));
        assert!(j.contains("\"DUP\":[\"a\",\"b\"]"));
        assert!(j.contains("\"__REALTIME_TIMESTAMP\":\"1700000000123456\""));
    }

    #[test]
    fn export_binary_safe() {
        let mut out = Vec::new();
        format_entry(&entry(), &opts(Mode::Export), &mut out);
        let s = String::from_utf8_lossy(&out).into_owned();
        assert!(s.contains("MESSAGE\n"));
        assert!(s.contains("_PID=42\n"));
        assert!(s.ends_with("\n\n"));
    }

    #[test]
    fn blob_message() {
        let mut e = entry();
        e.fields.retain(|(k, _)| k != "MESSAGE");
        e.fields.push(("MESSAGE".into(), vec![0xff, 0xfe, 0x00]));
        let mut out = Vec::new();
        format_entry(&e, &opts(Mode::Short), &mut out);
        assert!(String::from_utf8(out).unwrap().ends_with("app[42]: [3B blob data]\n"));
    }
}
