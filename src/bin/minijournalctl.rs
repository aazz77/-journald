//! minijournalctl —— 读取 minijournald 写入的 journal 文件。

use minijournal::journal::{self, Entry};
use minijournal::protocol;
use minijournal::util;
use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

#[derive(Debug)]
struct Options {
    dir: PathBuf,
    lines: Option<usize>,
    follow: bool,
    priority: Option<u8>,
    tag: Option<String>,
    unit: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    reverse: bool,
    json: bool,
    verbose: bool,
    matches: Vec<(String, String, bool)>, // (key, value, substring)
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut rest = args.to_vec();
        // journalctl 兼容参数：fail2ban 等工具常把 -q / --no-pager / -b 一起传进来。
        // 这些对本地查询没有实际意义，直接吞掉，避免被当成字段匹配条件而报错。
        {
            let mut i = 0;
            while i < rest.len() {
                let a = rest[i].clone();
                match a.as_str() {
                    "-q" | "--quiet" | "--no-pager" | "-a" | "--all"
                    | "--no-hostname" | "-l" | "--user" | "-D" | "--dmesg" => {
                        rest.remove(i);
                    }
                    "-b" | "--boot" => {
                        rest.remove(i);
                        // -b / -b 0 / -b -1：只在下一个参数确实像序号时吞掉
                        if i < rest.len() && is_boot_arg(&rest[i]) {
                            rest.remove(i);
                        }
                    }
                    _ => i += 1,
                }
            }
        }
        let mut opts = Options {
            dir: default_dir(),
            lines: None,
            follow: false,
            priority: None,
            tag: None,
            unit: None,
            since: None,
            until: None,
            reverse: false,
            json: false,
            verbose: false,
            matches: Vec::new(),
        };

        if let Some(v) = take_value(&mut rest, "-n", "--lines") {
            opts.lines = Some(v.parse().map_err(|_| format!("非法条数: {}", v))?);
        }
        if let Some(v) = take_value(&mut rest, "-p", "--priority") {
            opts.priority = Some(util::parse_priority(&v).ok_or_else(|| format!("非法优先级: {}", v))?);
        }
        if let Some(v) = take_value(&mut rest, "-t", "--tag") {
            opts.tag = Some(v);
        }
        if let Some(v) = take_value(&mut rest, "-u", "--unit") {
            opts.unit = Some(v);
        }
        if let Some(v) = take_value(&mut rest, "-S", "--since") {
            opts.since = Some(
                util::parse_time_spec(&v, util::now_us())
                    .ok_or_else(|| format!("非法时间: {}", v))?,
            );
        }
        if let Some(v) = take_value(&mut rest, "-U", "--until") {
            opts.until = Some(
                util::parse_time_spec(&v, util::now_us())
                    .ok_or_else(|| format!("非法时间: {}", v))?,
            );
        }
        if let Some(v) = take_value(&mut rest, "", "--dir") {
            opts.dir = PathBuf::from(v);
        }
        if let Some(v) = take_value(&mut rest, "-o", "--output") {
            match v.as_str() {
                "short" | "short-iso" | "short-precise" | "short-monotonic"
                | "short-unix" | "cat" => {}
                "json" | "json-pretty" | "json-sse" | "json-seq" => opts.json = true,
                "verbose" => opts.verbose = true,
                other => return Err(format!("未知输出格式: {}", other)),
            }
        }
        opts.follow = take_bool(&mut rest, &["-f", "--follow"]);
        opts.reverse = take_bool(&mut rest, &["-r", "--reverse"]);
        opts.json |= take_bool(&mut rest, &["--json"]);
        opts.verbose |= take_bool(&mut rest, &["--verbose"]);

        for arg in rest {
            if let Some((key, value)) = arg.split_once('=') {
                opts.matches.push((key.to_string(), value.to_string(), false));
            } else if let Some((key, value)) = arg.split_once('~') {
                opts.matches.push((key.to_string(), value.to_string(), true));
            } else {
                return Err(format!("无法识别的匹配条件: {}", arg));
            }
        }
        Ok(opts)
    }

    fn accepts(&self, entry: &Entry) -> bool {
        if let Some(p) = self.priority {
            if entry.priority > p {
                return false;
            }
        }
        if let Some(tag) = &self.tag {
            if !entry.tag().contains(tag) && !entry.text("_COMM").contains(tag) {
                return false;
            }
        }
        if let Some(unit) = &self.unit {
            if !entry.text("_SYSTEMD_UNIT").contains(unit) {
                return false;
            }
        }
        if let Some(since) = self.since {
            if entry.realtime_us < since {
                return false;
            }
        }
        if let Some(until) = self.until {
            if entry.realtime_us > until {
                return false;
            }
        }
        for (key, value, substring) in &self.matches {
            let actual = entry.text(key);
            if if *substring {
                !actual.contains(value.as_str())
            } else {
                actual != value
            } {
                return false;
            }
        }
        true
    }
}

fn is_boot_arg(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn take_value(rest: &mut Vec<String>, short: &str, long: &str) -> Option<String> {
    let mut found = None;
    let mut i = 0;
    let prefix = format!("{}=", long);
    while i < rest.len() {
        if (!short.is_empty() && rest[i] == short) || rest[i] == long {
            if i + 1 < rest.len() {
                found = Some(rest[i + 1].clone());
                rest.drain(i..i + 2);
                continue;
            }
        } else if let Some(value) = rest[i].strip_prefix(&prefix) {
            found = Some(value.to_string());
            rest.remove(i);
            continue;
        }
        i += 1;
    }
    found
}

fn take_bool(rest: &mut Vec<String>, names: &[&str]) -> bool {
    let mut found = false;
    for name in names {
        if let Some(pos) = rest.iter().position(|a| a == name) {
            rest.remove(pos);
            found = true;
        }
    }
    found
}

fn default_dir() -> PathBuf {
    if let Some(dir) = env::var_os("MINIJOURNAL_DIR") {
        return PathBuf::from(dir);
    }
    let machine = util::read_hex_id("/etc/machine-id");
    let hex = protocol::bytes_to_hex(&machine);
    let persistent = Path::new("/var/log/minijournal").join(&hex);
    if persistent.exists() {
        return persistent;
    }
    Path::new("/run/log/minijournal").join(hex)
}

fn print_entry(entry: &Entry, opts: &Options) {
    if opts.json {
        println!("{}", entry.to_json());
    } else if opts.verbose {
        println!("{}", entry.to_json());
    } else {
        println!(
            "{} {:<7} [{}] {}",
            util::format_time(entry.realtime_us),
            util::prio_label(entry.priority),
            if entry.tag().is_empty() { "-" } else { entry.tag() },
            entry.message()
        );
    }
}

fn help() {
    println!(
        "minijournalctl - 查询 minijournald 日志\n\n\
用法:\n  minijournalctl [选项] [字段=值 | 字段~子串]...\n\n\
选项:\n\
  -n, --lines N       只显示最后 N 条\n\
  -f, --follow        实时跟随新日志\n\
  -p, --priority P    显示该优先级及更严重者 (emerg..debug 或 0..7)\n\
  -t, --tag TAG       按标识符过滤\n\
  -u, --unit UNIT     按 _SYSTEMD_UNIT 过滤\n\
  -S, --since TIME    起始时间 (YYYY-MM-DD HH:MM:SS / -10m)\n\
  -U, --until TIME    结束时间\n\
  -o, --output FMT    short | json | verbose\n\
  -r, --reverse       倒序显示\n\
      --dir PATH      指定 journal 目录\n\
  -h, --help          显示帮助\n\n\
环境变量:\n  MINIJOURNAL_DIR  默认 journal 目录"
    );
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        help();
        return Ok(());
    }
    let opts = Options::parse(&args)?;

    let entries = journal::read_all(&opts.dir, "system").map_err(|e| e.to_string())?;
    let mut selected: Vec<&Entry> = entries.iter().filter(|e| opts.accepts(e)).collect();
    if opts.reverse {
        selected.reverse();
    }
    if let Some(n) = opts.lines {
        if selected.len() > n {
            selected = selected[selected.len() - n..].to_vec();
        }
    }
    for entry in &selected {
        print_entry(entry, &opts);
    }
    let _ = io::stdout().flush();

    if opts.follow {
        let mut offset = entries.len();
        loop {
            thread::sleep(Duration::from_millis(250));
            let all = match journal::read_all(&opts.dir, "system") {
                Ok(all) => all,
                Err(err) => {
                    eprintln!("读取 journal 失败: {}", err);
                    continue;
                }
            };
            if all.len() < offset {
                offset = all.len();
                continue;
            }
            if all.len() > offset {
                for entry in &all[offset..] {
                    if opts.accepts(entry) {
                        print_entry(entry, &opts);
                    }
                }
                let _ = io::stdout().flush();
                offset = all.len();
            }
        }
    }
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("minijournalctl: {}", err);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(args: &[&str]) -> Options {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        Options::parse(&args).unwrap()
    }

    #[test]
    fn parses_filters() {
        let o = opts(&["-p", "err", "-t", "sshd", "-n", "5", "MESSAGE~failed"]);
        assert_eq!(o.priority, Some(3));
        assert_eq!(o.tag.as_deref(), Some("sshd"));
        assert_eq!(o.lines, Some(5));
        assert_eq!(o.matches.len(), 1);
        assert!(o.matches[0].2);
    }

    #[test]
    fn journalctl_compat_flags() {
        let o = opts(&["-q", "--no-pager", "-b", "-1", "-o", "short-iso", "-n", "5"]);
        assert_eq!(o.lines, Some(5));
        assert!(o.matches.is_empty());
        let o2 = opts(&["-q", "-n", "3", "MESSAGE~ok"]);
        assert_eq!(o2.matches.len(), 1);
    }

    #[test]
    fn since_relative() {
        let o = opts(&["-S", "-5m"]);
        assert!(o.since.is_some());
    }
}
