//! 通用工具：128 位 ID、时间格式化/解析、大小格式化。

use crate::sys;
use std::fs;
use std::io::Read;

pub type Id128 = [u8; 16];

pub fn id_to_hex(id: &Id128) -> String {
    bytes_to_hex(id)
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

pub fn hex_to_id(s: &str) -> Option<Id128> {
    let s = s.trim();
    let s: String = s.chars().filter(|c| *c != '-').collect();
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

pub fn random_id() -> Id128 {
    let mut id = [0u8; 16];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut id);
    }
    // 标记为 UUIDv4，与 sd_id128_randomize 一致
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    id
}

pub fn read_machine_id() -> Option<Id128> {
    hex_to_id(&fs::read_to_string("/etc/machine-id").ok()?)
        .or_else(|| hex_to_id(&fs::read_to_string("/var/lib/dbus/machine-id").ok()?))
}

pub fn read_boot_id() -> Id128 {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .and_then(|s| hex_to_id(&s))
        .unwrap_or_else(random_id)
}

pub fn hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "localhost".to_string())
}

// ---------- 时间格式化 ----------

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TimeStyle {
    /// "Nov 29 15:34:12"
    Short,
    /// "Nov 29 15:34:12.123456"
    ShortPrecise,
    /// "Sun 2026-11-29 15:34:12 CST"
    Full,
    /// "Sun 2026-11-29 15:34:12.123456 CST"
    FullPrecise,
    /// "2026-11-29T15:34:12+0800"
    Iso,
    /// "2026-11-29T15:34:12.123456+0800"
    IsoPrecise,
    /// "2026-11-29 15:34:12"（--since/--until 回显等）
    Plain,
}

pub fn format_time(us: u64, style: TimeStyle, utc: bool) -> String {
    let sec = (us / 1_000_000) as i64;
    let frac = us % 1_000_000;
    let tm = if utc { sys::utc_tm(sec) } else { sys::local_tm(sec) };
    let mon = MONTHS[(tm.tm_mon.rem_euclid(12)) as usize];
    let wday = DAYS[(tm.tm_wday.rem_euclid(7)) as usize];
    let year = tm.tm_year + 1900;
    let hms = format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec);
    let zone = if utc { "UTC".to_string() } else { tm.zone() };
    let off = tm.tm_gmtoff;
    let sign = if off < 0 { '-' } else { '+' };
    let offs = format!("{}{:02}:{:02}", sign, off.abs() / 3600, (off.abs() % 3600) / 60);
    match style {
        TimeStyle::Short => format!("{} {:02} {}", mon, tm.tm_mday, hms),
        TimeStyle::ShortPrecise => format!("{} {:02} {}.{:06}", mon, tm.tm_mday, hms, frac),
        TimeStyle::Full => format!("{} {}-{:02}-{:02} {} {}", wday, year, tm.tm_mon + 1, tm.tm_mday, hms, zone),
        TimeStyle::FullPrecise => {
            format!("{} {}-{:02}-{:02} {}.{:06} {}", wday, year, tm.tm_mon + 1, tm.tm_mday, hms, frac, zone)
        }
        TimeStyle::Iso => format!("{}-{:02}-{:02}T{}{}", year, tm.tm_mon + 1, tm.tm_mday, hms, offs),
        TimeStyle::IsoPrecise => {
            format!("{}-{:02}-{:02}T{}.{:06}{}", year, tm.tm_mon + 1, tm.tm_mday, hms, frac, offs)
        }
        TimeStyle::Plain => format!("{}-{:02}-{:02} {}", year, tm.tm_mon + 1, tm.tm_mday, hms),
    }
}

// ---------- 时间解析（--since / --until / vacuum-time）----------

fn unit_us(unit: &str) -> Option<u64> {
    Some(match unit {
        "us" | "usec" => 1,
        "ms" | "msec" => 1_000,
        "" | "s" | "sec" | "secs" | "second" | "seconds" => 1_000_000,
        "m" | "min" | "mins" | "minute" | "minutes" => 60_000_000,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3_600_000_000,
        "d" | "day" | "days" => 86_400_000_000,
        "w" | "week" | "weeks" => 7 * 86_400_000_000,
        "M" | "month" | "months" => 2_629_800_000_000,
        "y" | "year" | "years" => 31_557_600_000_000,
        _ => return None,
    })
}

/// 解析 "30s"、"1h 30min"、"2 days" 之类的时长，返回微秒；纯数字按秒。
pub fn parse_timespan(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if s == "infinity" {
        return Some(u64::MAX);
    }
    let mut total: f64 = 0.0;
    let bytes: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut any = false;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == '.') {
            i += 1;
        }
        if start == i {
            return None;
        }
        let num: f64 = bytes[start..i].iter().collect::<String>().parse().ok()?;
        while i < bytes.len() && bytes[i].is_whitespace() {
            i += 1;
        }
        let ustart = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit: String = bytes[ustart..i].iter().collect();
        total += num * unit_us(&unit)? as f64;
        any = true;
    }
    any.then_some(total as u64)
}

/// 解析 journalctl 的时间表达式。返回微秒级 epoch。
pub fn parse_timestamp(input: &str, now_us: u64) -> Option<u64> {
    let s = input.trim();
    match s {
        "now" => return Some(now_us),
        "today" | "yesterday" | "tomorrow" => {
            let sec = (now_us / 1_000_000) as i64;
            let mut tm = sys::local_tm(sec);
            tm.tm_hour = 0;
            tm.tm_min = 0;
            tm.tm_sec = 0;
            let base = sys::tm_to_epoch(tm, false);
            let delta = match s {
                "yesterday" => -86400,
                "tomorrow" => 86400,
                _ => 0,
            };
            return Some(((base + delta) as u64) * 1_000_000);
        }
        _ => {}
    }
    if let Some(rest) = s.strip_prefix('@') {
        let v: f64 = rest.parse().ok()?;
        return Some((v * 1_000_000.0) as u64);
    }
    if let Some(rest) = s.strip_suffix(" ago") {
        let d = parse_timespan(rest)?;
        return now_us.checked_sub(d);
    }
    if let Some(rest) = s.strip_prefix('-') {
        if let Some(d) = parse_timespan(rest) {
            return now_us.checked_sub(d);
        }
    }
    if let Some(rest) = s.strip_prefix('+') {
        if let Some(d) = parse_timespan(rest) {
            return Some(now_us + d);
        }
    }
    // 绝对时间："YYYY-MM-DD[ T]HH:MM[:SS[.ffffff]] [UTC]" 或 "HH:MM[:SS]"
    let (body, utc) = match s.strip_suffix("UTC").or_else(|| s.strip_suffix('Z')) {
        Some(b) => (b.trim(), true),
        None => (s, false),
    };
    let (date, time) = if body.contains('-') && body.as_bytes().first().map_or(false, |c| c.is_ascii_digit()) {
        match body.split_once(|c| c == ' ' || c == 'T') {
            Some((d, t)) => (Some(d), Some(t.trim())),
            None => (Some(body), None),
        }
    } else {
        (None, Some(body))
    };
    let now_sec = (now_us / 1_000_000) as i64;
    let mut tm = if utc { sys::utc_tm(now_sec) } else { sys::local_tm(now_sec) };
    if let Some(d) = date {
        let parts: Vec<&str> = d.split('-').collect();
        if parts.len() != 3 {
            return None;
        }
        tm.tm_year = parts[0].parse::<i32>().ok()? - 1900;
        tm.tm_mon = parts[1].parse::<i32>().ok()? - 1;
        tm.tm_mday = parts[2].parse().ok()?;
        tm.tm_hour = 0;
        tm.tm_min = 0;
        tm.tm_sec = 0;
    }
    let mut frac_us = 0u64;
    if let Some(t) = time {
        if !t.is_empty() {
            let (hms, frac) = match t.split_once('.') {
                Some((a, b)) => (a, Some(b)),
                None => (t, None),
            };
            let p: Vec<&str> = hms.split(':').collect();
            if p.len() < 2 || p.len() > 3 {
                return None;
            }
            tm.tm_hour = p[0].parse().ok()?;
            tm.tm_min = p[1].parse().ok()?;
            tm.tm_sec = if p.len() == 3 { p[2].parse().ok()? } else { 0 };
            if let Some(f) = frac {
                let mut f = f.to_string();
                f.truncate(6);
                while f.len() < 6 {
                    f.push('0');
                }
                frac_us = f.parse().ok()?;
            }
        }
    }
    if tm.tm_mon < 0 || tm.tm_mon > 11 || tm.tm_mday < 1 || tm.tm_mday > 31 || tm.tm_hour > 24 || tm.tm_min > 59 || tm.tm_sec > 61 {
        return None;
    }
    let epoch = sys::tm_to_epoch(tm, utc);
    if epoch < 0 {
        return None;
    }
    Some(epoch as u64 * 1_000_000 + frac_us)
}

// ---------- 大小 ----------

/// 解析 "128M"、"4G"、"1024" 等（1024 进制）。
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    if s == "infinity" {
        return Some(u64::MAX);
    }
    let split = s.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let num: f64 = num.parse().ok()?;
    let mult: u64 = match unit.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "K" | "KB" | "KIB" => 1 << 10,
        "M" | "MB" | "MIB" => 1 << 20,
        "G" | "GB" | "GIB" => 1 << 30,
        "T" | "TB" | "TIB" => 1 << 40,
        _ => return None,
    };
    Some((num * mult as f64) as u64)
}

/// 与 systemd format_bytes 一致的人类可读大小："1.5M"、"512B"。
pub fn format_bytes(n: u64) -> String {
    const UNITS: [(&str, u64); 6] = [("E", 1 << 60), ("P", 1 << 50), ("T", 1 << 40), ("G", 1 << 30), ("M", 1 << 20), ("K", 1 << 10)];
    for (name, size) in UNITS {
        if n >= size {
            let whole = n / size;
            let tenth = (n % size) * 10 / size;
            return format!("{}.{}{}", whole, tenth, name);
        }
    }
    format!("{}B", n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip() {
        let id = random_id();
        assert_eq!(hex_to_id(&id_to_hex(&id)), Some(id));
    }

    #[test]
    fn timespan() {
        assert_eq!(parse_timespan("30s"), Some(30_000_000));
        assert_eq!(parse_timespan("1h 30min"), Some(5_400_000_000));
        assert_eq!(parse_timespan("45"), Some(45_000_000));
        assert_eq!(parse_timespan("2 days"), Some(172_800_000_000));
        assert!(parse_timespan("abc").is_none());
    }

    #[test]
    fn timestamps() {
        let now = 1_700_000_000_000_000u64;
        assert_eq!(parse_timestamp("-1h", now), Some(now - 3_600_000_000));
        assert_eq!(parse_timestamp("2 hours ago", now), Some(now - 7_200_000_000));
        assert_eq!(parse_timestamp("@1700000000", now), Some(now));
        assert_eq!(parse_timestamp("2023-11-14 22:13:20 UTC", now), Some(now));
        assert!(parse_timestamp("garbage", now).is_none());
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("128M"), Some(128 << 20));
        assert_eq!(parse_size("1.5G"), Some((1.5 * (1u64 << 30) as f64) as u64));
        assert_eq!(format_bytes(1536), "1.5K");
        assert_eq!(format_bytes(100), "100B");
    }
}
