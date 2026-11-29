//! journald.conf 解析：/usr/lib、/run、/etc 下的 journald.conf 以及各 journald.conf.d/*.conf。

use crate::util::{parse_size, parse_timespan};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageMode {
    Auto,
    Persistent,
    Volatile,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitMode {
    Uid,
    None,
}

#[derive(Clone, Debug, Default)]
pub struct Limits {
    pub max_use: Option<u64>,
    pub keep_free: Option<u64>,
    pub max_file_size: Option<u64>,
    pub max_files: u64,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub storage: StorageMode,
    pub split_mode: SplitMode,
    pub rate_limit_interval_us: u64,
    pub rate_limit_burst: u32,
    pub system: Limits,
    pub runtime: Limits,
    pub max_retention_us: u64,
    pub max_file_us: u64,
    pub sync_interval_us: u64,
    pub forward_to_syslog: bool,
    pub forward_to_kmsg: bool,
    pub forward_to_console: bool,
    pub forward_to_wall: bool,
    pub tty_path: String,
    pub max_level_store: u8,
    pub max_level_syslog: u8,
    pub max_level_kmsg: u8,
    pub max_level_console: u8,
    pub max_level_wall: u8,
    pub line_max: usize,
    pub read_kmsg: bool,
    pub audit: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            storage: StorageMode::Auto,
            split_mode: SplitMode::Uid,
            rate_limit_interval_us: 30_000_000,
            rate_limit_burst: 10_000,
            system: Limits { max_files: 100, ..Default::default() },
            runtime: Limits { max_files: 100, ..Default::default() },
            max_retention_us: 0,
            max_file_us: 30 * 86_400_000_000,
            sync_interval_us: 300_000_000,
            forward_to_syslog: false,
            forward_to_kmsg: false,
            forward_to_console: false,
            forward_to_wall: true,
            tty_path: "/dev/console".into(),
            max_level_store: 7,
            max_level_syslog: 7,
            max_level_kmsg: 4,
            max_level_console: 6,
            max_level_wall: 0,
            line_max: 48 * 1024,
            read_kmsg: true,
            audit: true,
        }
    }
}

fn parse_bool(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "1" | "yes" | "true" | "on" | "y" | "t" => Some(true),
        "0" | "no" | "false" | "off" | "n" | "f" => Some(false),
        _ => None,
    }
}

pub fn parse_log_level(v: &str) -> Option<u8> {
    if let Ok(n) = v.parse::<u8>() {
        return (n <= 7).then_some(n);
    }
    match v {
        "emerg" => Some(0),
        "alert" => Some(1),
        "crit" => Some(2),
        "err" | "error" => Some(3),
        "warning" => Some(4),
        "notice" => Some(5),
        "info" => Some(6),
        "debug" => Some(7),
        _ => None,
    }
}

impl Config {
    pub fn config_files() -> Vec<PathBuf> {
        let mut files = Vec::new();
        let mut dropins: BTreeMap<String, PathBuf> = BTreeMap::new();
        for base in ["/usr/lib/systemd", "/usr/local/lib/systemd", "/etc/systemd"] {
            files.push(PathBuf::from(format!("{}/journald.conf", base)));
        }
        files.insert(2, PathBuf::from("/run/systemd/journald.conf"));
        // drop-in：同名文件按优先级 /etc > /run > /usr/local/lib > /usr/lib 覆盖，然后按文件名排序
        for dir in [
            "/usr/lib/systemd/journald.conf.d",
            "/usr/local/lib/systemd/journald.conf.d",
            "/run/systemd/journald.conf.d",
            "/etc/systemd/journald.conf.d",
        ] {
            if let Ok(rd) = fs::read_dir(dir) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if name.ends_with(".conf") {
                        dropins.insert(name, e.path());
                    }
                }
            }
        }
        files.extend(dropins.into_values());
        files
    }

    pub fn load() -> Config {
        let mut cfg = Config::default();
        for f in Self::config_files() {
            if let Ok(text) = fs::read_to_string(&f) {
                cfg.apply_text(&text, &f.display().to_string());
            }
        }
        cfg
    }

    pub fn apply_text(&mut self, text: &str, origin: &str) {
        let mut in_section = false;
        let mut cont = String::new();
        for (lineno, raw) in text.lines().enumerate() {
            let mut line = raw.trim().to_string();
            if !cont.is_empty() {
                line = format!("{}{}", cont, line);
                cont.clear();
            }
            if let Some(stripped) = line.strip_suffix('\\') {
                cont = stripped.to_string();
                continue;
            }
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                in_section = &line[1..line.len() - 1] == "Journal";
                continue;
            }
            if !in_section {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                if !self.set(k.trim(), v.trim()) {
                    eprintln!("systemd-journald: {}:{}: ignoring unknown or invalid setting '{}'", origin, lineno + 1, line);
                }
            }
        }
    }

    /// 应用单个键值；返回是否被识别且合法。空值表示恢复默认。
    pub fn set(&mut self, key: &str, v: &str) -> bool {
        let d = Config::default();
        macro_rules! boolean {
            ($f:ident) => {
                if v.is_empty() {
                    self.$f = d.$f;
                    true
                } else {
                    parse_bool(v).map(|b| self.$f = b).is_some()
                }
            };
        }
        macro_rules! size_opt {
            ($sec:ident . $f:ident) => {
                if v.is_empty() {
                    self.$sec.$f = None;
                    true
                } else {
                    parse_size(v).map(|n| self.$sec.$f = Some(n)).is_some()
                }
            };
        }
        macro_rules! level {
            ($f:ident) => {
                if v.is_empty() {
                    self.$f = d.$f;
                    true
                } else {
                    parse_log_level(v).map(|n| self.$f = n).is_some()
                }
            };
        }
        match key {
            "Storage" => match v.to_ascii_lowercase().as_str() {
                "" | "auto" => {
                    self.storage = StorageMode::Auto;
                    true
                }
                "persistent" => {
                    self.storage = StorageMode::Persistent;
                    true
                }
                "volatile" => {
                    self.storage = StorageMode::Volatile;
                    true
                }
                "none" => {
                    self.storage = StorageMode::None;
                    true
                }
                _ => false,
            },
            "SplitMode" => match v {
                "" | "uid" => {
                    self.split_mode = SplitMode::Uid;
                    true
                }
                "none" => {
                    self.split_mode = SplitMode::None;
                    true
                }
                _ => false,
            },
            "Compress" | "Seal" | "SyncIntervalSec_" | "ForwardToWall_" => true, // 接受但不影响行为
            "RateLimitIntervalSec" | "RateLimitInterval" => parse_timespan(v).map(|n| self.rate_limit_interval_us = n).is_some(),
            "RateLimitBurst" => v.parse::<u32>().map(|n| self.rate_limit_burst = n).is_ok(),
            "SystemMaxUse" => size_opt!(system.max_use),
            "SystemKeepFree" => size_opt!(system.keep_free),
            "SystemMaxFileSize" => size_opt!(system.max_file_size),
            "SystemMaxFiles" => v.parse::<u64>().map(|n| self.system.max_files = n).is_ok(),
            "RuntimeMaxUse" => size_opt!(runtime.max_use),
            "RuntimeKeepFree" => size_opt!(runtime.keep_free),
            "RuntimeMaxFileSize" => size_opt!(runtime.max_file_size),
            "RuntimeMaxFiles" => v.parse::<u64>().map(|n| self.runtime.max_files = n).is_ok(),
            "MaxRetentionSec" => parse_timespan(v).map(|n| self.max_retention_us = n).is_some() || v.is_empty(),
            "MaxFileSec" => parse_timespan(v).map(|n| self.max_file_us = n).is_some() || v.is_empty(),
            "SyncIntervalSec" => parse_timespan(v).map(|n| self.sync_interval_us = n).is_some(),
            "ForwardToSyslog" => boolean!(forward_to_syslog),
            "ForwardToKMsg" => boolean!(forward_to_kmsg),
            "ForwardToConsole" => boolean!(forward_to_console),
            "ForwardToWall" => boolean!(forward_to_wall),
            "ReadKMsg" => boolean!(read_kmsg),
            "Audit" => boolean!(audit),
            "TTYPath" => {
                self.tty_path = if v.is_empty() { d.tty_path } else { v.to_string() };
                true
            }
            "MaxLevelStore" => level!(max_level_store),
            "MaxLevelSyslog" => level!(max_level_syslog),
            "MaxLevelKMsg" => level!(max_level_kmsg),
            "MaxLevelConsole" => level!(max_level_console),
            "MaxLevelWall" => level!(max_level_wall),
            "LineMax" => parse_size(v).map(|n| self.line_max = (n as usize).clamp(79, 64 << 20)).is_some(),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_settings() {
        let mut c = Config::default();
        c.apply_text(
            "[Other]\nStorage=none\n[Journal]\n# c\nStorage=persistent\nSystemMaxUse=500M\nRateLimitIntervalSec=1min\nRateLimitBurst=5\nMaxLevelStore=warning\nSplitMode=none\nForwardToSyslog=yes\n",
            "test",
        );
        assert_eq!(c.storage, StorageMode::Persistent);
        assert_eq!(c.system.max_use, Some(500 << 20));
        assert_eq!(c.rate_limit_interval_us, 60_000_000);
        assert_eq!(c.rate_limit_burst, 5);
        assert_eq!(c.max_level_store, 4);
        assert_eq!(c.split_mode, SplitMode::None);
        assert!(c.forward_to_syslog);
    }

    #[test]
    fn empty_value_resets() {
        let mut c = Config::default();
        c.apply_text("[Journal]\nSystemMaxUse=1G\nSystemMaxUse=\n", "t");
        assert_eq!(c.system.max_use, None);
    }
}
