//! 通用工具：时间、优先级、十六进制 ID 与 JSON 转义。

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

pub const PRIORITY_NAMES: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];

const PRIORITY_LABELS: [&str; 8] = [
    "EMERG", "ALERT", "CRIT", "ERR", "WARN", "NOTICE", "INFO", "DEBUG",
];

pub fn now_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

pub fn parse_priority(s: &str) -> Option<u8> {
    if let Ok(n) = s.parse::<u8>() {
        if n <= 7 {
            return Some(n);
        }
    }
    let lower = s.to_ascii_lowercase();
    let name = match lower.as_str() {
        "warn" => "warning",
        "error" => "err",
        "fatal" | "panic" => "emerg",
        other => other,
    };
    PRIORITY_NAMES.iter().position(|p| *p == name).map(|i| i as u8)
}

pub fn prio_label(p: u8) -> &'static str {
    PRIORITY_LABELS.get(p as usize).copied().unwrap_or("?????")
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// 把 32 位十六进制 ID（machine-id / boot-id）转成 16 字节。读取失败返回全零。
pub fn read_hex_id(path: &str) -> [u8; 16] {
    let mut id = [0u8; 16];
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return id,
    };
    let hex: String = text
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(32)
        .collect();
    if hex.len() != 32 {
        return id;
    }
    for i in 0..16 {
        if let Ok(byte) = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
            id[i] = byte;
        }
    }
    id
}

pub fn format_time(us: i64) -> String {
    let secs = us.div_euclid(1_000_000);
    let micros = us.rem_euclid(1_000_000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:06}",
        y,
        m,
        d,
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60,
        micros
    )
}

/// 支持 `YYYY-MM-DD HH:MM:SS`、`YYYY-MM-DDTHH:MM:SS`、`HH:MM:SS`
/// 以及相对时间 `-10s` / `-5m` / `-2h` / `-1d`。
pub fn parse_time_spec(spec: &str, now: i64) -> Option<i64> {
    let s = spec.trim();
    if let Some(rest) = s.strip_prefix('-') {
        if rest.len() >= 2 {
            let (num, unit) = rest.split_at(rest.len() - 1);
            let n: i64 = num.parse().ok()?;
            let factor = match unit {
                "s" => 1_000_000,
                "m" => 60_000_000,
                "h" => 3_600_000_000,
                "d" => 86_400_000_000,
                _ => return None,
            };
            return now.checked_sub(n.checked_mul(factor)?);
        }
    }

    if s.len() == 8 && s.as_bytes()[2] == b':' && s.as_bytes()[5] == b':' {
        let h: i64 = s[0..2].parse().ok()?;
        let m: i64 = s[3..5].parse().ok()?;
        let sec: i64 = s[6..8].parse().ok()?;
        if h > 23 || m > 59 || sec > 59 {
            return None;
        }
        let today = now.div_euclid(86_400_000_000) * 86_400_000_000;
        return today
            .checked_add(h * 3_600_000_000 + m * 60_000_000 + sec * 1_000_000);
    }

    if s.len() < 19 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y: i64 = s[0..4].parse().ok()?;
    let mo: i64 = s[5..7].parse().ok()?;
    let d: i64 = s[8..10].parse().ok()?;
    let h: i64 = s[11..13].parse().ok()?;
    let mi: i64 = s[14..16].parse().ok()?;
    let se: i64 = s[17..19].parse().ok()?;
    if mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    days.checked_mul(86_400)?
        .checked_add(h * 3600 + mi * 60 + se)?
        .checked_mul(1_000_000)
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_roundtrip() {
        let us = 1_700_000_000_123_456;
        let text = format_time(us);
        assert!(text.starts_with("2023-11-14"), "{}", text);
    }

    #[test]
    fn priority_parsing() {
        assert_eq!(parse_priority("3"), Some(3));
        assert_eq!(parse_priority("warning"), Some(4));
        assert_eq!(parse_priority("ERR"), Some(3));
        assert_eq!(parse_priority("9"), None);
    }

    #[test]
    fn relative_time() {
        assert_eq!(parse_time_spec("-5m", 1_000_000_000), Some(700_000_000));
    }

    #[test]
    fn json_escaping() {
        assert_eq!(json_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
    }
}
