//! journalctl —— 查询 systemd 原生 journal 文件。

use journald::control;
use journald::journal::{self, Conj, Journal, OpenSpec, OwnedEntry};
use journald::output::{self, Mode, OutOpts};
use journald::sys;
use journald::util::{self, bytes_to_hex, format_bytes, hex_to_id, parse_size, parse_timespan, parse_timestamp, TimeStyle};
use journald::vacuum;
use journald::verify;
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[derive(Default)]
struct Args {
    mode: Option<Mode>,
    no_pager: bool,
    quiet: bool,
    utc: bool,
    all: bool,
    no_hostname: bool,
    color: Option<bool>,
    lines: Option<String>,
    follow: bool,
    no_tail: bool,
    reverse: bool,
    since: Option<String>,
    until: Option<String>,
    boot: Option<String>,
    list_boots: bool,
    units: Vec<String>,
    user_units: Vec<String>,
    idents: Vec<String>,
    not_idents: Vec<String>,
    priority: Option<String>,
    kernel: bool,
    grep: Option<String>,
    case_sensitive: Option<bool>,
    cursor: Option<String>,
    after_cursor: Option<String>,
    cursor_file: Option<String>,
    show_cursor: bool,
    dirs: Vec<String>,
    files: Vec<String>,
    merge: bool,
    system: bool,
    user: bool,
    field: Option<String>,
    list_fields: bool,
    output_fields: Option<String>,
    disk_usage: bool,
    vacuum_size: Option<String>,
    vacuum_time: Option<String>,
    vacuum_files: Option<String>,
    verify: bool,
    header: bool,
    rotate: bool,
    flush: bool,
    sync: bool,
    new_id128: bool,
    version: bool,
    help: bool,
    matches: Vec<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Arg {
    Flag,
    Required,
    Optional,
}

const LONG: &[(&str, Arg)] = &[
    ("output", Arg::Required),
    ("no-pager", Arg::Flag),
    ("quiet", Arg::Flag),
    ("utc", Arg::Flag),
    ("all", Arg::Flag),
    ("full", Arg::Flag),
    ("no-full", Arg::Flag),
    ("no-hostname", Arg::Flag),
    ("lines", Arg::Optional),
    ("follow", Arg::Flag),
    ("no-tail", Arg::Flag),
    ("reverse", Arg::Flag),
    ("since", Arg::Required),
    ("until", Arg::Required),
    ("boot", Arg::Optional),
    ("list-boots", Arg::Flag),
    ("unit", Arg::Required),
    ("user-unit", Arg::Required),
    ("identifier", Arg::Required),
    ("exclude-identifier", Arg::Required),
    ("priority", Arg::Required),
    ("dmesg", Arg::Flag),
    ("grep", Arg::Required),
    ("case-sensitive", Arg::Optional),
    ("cursor", Arg::Required),
    ("after-cursor", Arg::Required),
    ("cursor-file", Arg::Required),
    ("show-cursor", Arg::Flag),
    ("directory", Arg::Required),
    ("file", Arg::Required),
    ("merge", Arg::Flag),
    ("system", Arg::Flag),
    ("user", Arg::Flag),
    ("field", Arg::Required),
    ("fields", Arg::Flag),
    ("output-fields", Arg::Required),
    ("disk-usage", Arg::Flag),
    ("vacuum-size", Arg::Required),
    ("vacuum-time", Arg::Required),
    ("vacuum-files", Arg::Required),
    ("verify", Arg::Flag),
    ("header", Arg::Flag),
    ("rotate", Arg::Flag),
    ("flush", Arg::Flag),
    ("sync", Arg::Flag),
    ("new-id128", Arg::Flag),
    ("version", Arg::Flag),
    ("help", Arg::Flag),
    ("catalog", Arg::Flag),
    ("pager-end", Arg::Flag),
    ("root", Arg::Required),
    ("machine", Arg::Required),
    ("namespace", Arg::Required),
    ("facility", Arg::Required),
    ("interval", Arg::Required),
    ("verify-key", Arg::Required),
    ("setup-keys", Arg::Flag),
    ("update-catalog", Arg::Flag),
    ("list-catalog", Arg::Flag),
    ("relinquish-var", Arg::Flag),
    ("smart-relinquish-var", Arg::Flag),
    ("truncate-newline", Arg::Flag),
    ("image", Arg::Required),
];

fn short_to_long(c: char) -> Option<(&'static str, Arg)> {
    Some(match c {
        'o' => ("output", Arg::Required),
        'q' => ("quiet", Arg::Flag),
        'a' => ("all", Arg::Flag),
        'l' => ("full", Arg::Flag),
        'n' => ("lines", Arg::Optional),
        'f' => ("follow", Arg::Flag),
        'r' => ("reverse", Arg::Flag),
        'S' => ("since", Arg::Required),
        'U' => ("until", Arg::Required),
        'b' => ("boot", Arg::Optional),
        'u' => ("unit", Arg::Required),
        't' => ("identifier", Arg::Required),
        'T' => ("exclude-identifier", Arg::Required),
        'p' => ("priority", Arg::Required),
        'k' => ("dmesg", Arg::Flag),
        'g' => ("grep", Arg::Required),
        'c' => ("cursor", Arg::Required),
        'D' => ("directory", Arg::Required),
        'm' => ("merge", Arg::Flag),
        'F' => ("field", Arg::Required),
        'N' => ("fields", Arg::Flag),
        'x' => ("catalog", Arg::Flag),
        'e' => ("pager-end", Arg::Flag),
        'M' => ("machine", Arg::Required),
        'i' => ("file", Arg::Required),
        'h' => ("help", Arg::Flag),
        _ => return None,
    })
}

fn looks_like_lines(s: &str) -> bool {
    s == "all" || s.trim_start_matches('+').chars().all(|c| c.is_ascii_digit()) && !s.is_empty()
}

fn looks_like_boot(s: &str) -> bool {
    let t = s.trim_start_matches(|c| c == '+' || c == '-');
    (!t.is_empty() && t.chars().all(|c| c.is_ascii_digit())) || (s.len() >= 32 && s[..32].chars().all(|c| c.is_ascii_hexdigit()))
}

fn apply(a: &mut Args, name: &str, val: Option<String>) -> Result<(), String> {
    let v = || val.clone().unwrap_or_default();
    match name {
        "output" => {
            a.mode = Some(output::parse_mode(&v()).ok_or_else(|| format!("Unknown output format '{}'. Known: {}", v(), output::MODE_NAMES))?)
        }
        "no-pager" => a.no_pager = true,
        "quiet" => a.quiet = true,
        "utc" => a.utc = true,
        "all" => a.all = true,
        "full" | "no-full" | "catalog" | "pager-end" | "truncate-newline" => {}
        "no-hostname" => a.no_hostname = true,
        "lines" => a.lines = Some(val.unwrap_or_default()),
        "follow" => a.follow = true,
        "no-tail" => a.no_tail = true,
        "reverse" => a.reverse = true,
        "since" => a.since = Some(v()),
        "until" => a.until = Some(v()),
        "boot" => a.boot = Some(val.unwrap_or_default()),
        "list-boots" => a.list_boots = true,
        "unit" => a.units.push(v()),
        "user-unit" => a.user_units.push(v()),
        "identifier" => a.idents.push(v()),
        "exclude-identifier" => a.not_idents.push(v()),
        "priority" => a.priority = Some(v()),
        "dmesg" => a.kernel = true,
        "grep" => a.grep = Some(v()),
        "case-sensitive" => {
            a.case_sensitive = Some(match val.as_deref() {
                None | Some("1") | Some("yes") | Some("true") | Some("on") => true,
                _ => false,
            })
        }
        "cursor" => a.cursor = Some(v()),
        "after-cursor" => a.after_cursor = Some(v()),
        "cursor-file" => a.cursor_file = Some(v()),
        "show-cursor" => a.show_cursor = true,
        "directory" => a.dirs.push(v()),
        "file" => a.files.push(v()),
        "merge" => a.merge = true,
        "system" => a.system = true,
        "user" => a.user = true,
        "field" => a.field = Some(v()),
        "fields" => a.list_fields = true,
        "output-fields" => a.output_fields = Some(v()),
        "disk-usage" => a.disk_usage = true,
        "vacuum-size" => a.vacuum_size = Some(v()),
        "vacuum-time" => a.vacuum_time = Some(v()),
        "vacuum-files" => a.vacuum_files = Some(v()),
        "verify" => a.verify = true,
        "header" => a.header = true,
        "rotate" => a.rotate = true,
        "flush" => a.flush = true,
        "sync" => a.sync = true,
        "new-id128" => a.new_id128 = true,
        "version" => a.version = true,
        "help" => a.help = true,
        "root" | "image" | "interval" | "facility" | "namespace" => {}
        "machine" => return Err("Operating on remote machines or containers is not supported.".into()),
        "setup-keys" | "verify-key" => return Err("Forward Secure Sealing (FSS) is not supported.".into()),
        "update-catalog" | "list-catalog" => return Err("The message catalog is not supported.".into()),
        "relinquish-var" | "smart-relinquish-var" => {}
        _ => return Err(format!("Unknown option --{}", name)),
    }
    Ok(())
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut a = Args::default();
    let mut i = 0;
    let mut only_positional = false;
    while i < argv.len() {
        let arg = &argv[i];
        i += 1;
        if only_positional || arg == "-" || !arg.starts_with('-') {
            a.matches.push(arg.clone());
            continue;
        }
        if arg == "--" {
            only_positional = true;
            continue;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name_in, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let (name, kind) = match LONG.iter().find(|(n, _)| *n == name_in) {
                Some(x) => *x,
                None => {
                    let cands: Vec<_> = LONG.iter().filter(|(n, _)| n.starts_with(name_in)).collect();
                    if cands.len() == 1 {
                        *cands[0]
                    } else {
                        return Err(format!("Unknown option '{}'", arg));
                    }
                }
            };
            let val = match kind {
                Arg::Flag => {
                    if inline.is_some() {
                        return Err(format!("Option --{} does not take an argument", name));
                    }
                    None
                }
                Arg::Required => match inline {
                    Some(v) => Some(v),
                    None => {
                        if i >= argv.len() {
                            return Err(format!("Option --{} requires an argument", name));
                        }
                        i += 1;
                        Some(argv[i - 1].clone())
                    }
                },
                Arg::Optional => match inline {
                    Some(v) => Some(v),
                    None => {
                        let next = argv.get(i);
                        let take = match (name, next) {
                            ("lines", Some(n)) => looks_like_lines(n),
                            ("boot", Some(n)) => looks_like_boot(n),
                            _ => false,
                        };
                        if take {
                            i += 1;
                            Some(argv[i - 1].clone())
                        } else {
                            None
                        }
                    }
                },
            };
            apply(&mut a, name, val)?;
            continue;
        }
        // 短选项簇
        let chars: Vec<char> = arg[1..].chars().collect();
        let mut k = 0;
        while k < chars.len() {
            let c = chars[k];
            k += 1;
            let (name, kind) = short_to_long(c).ok_or_else(|| format!("Unknown option '-{}'", c))?;
            let rest: String = chars[k..].iter().collect();
            match kind {
                Arg::Flag => apply(&mut a, name, None)?,
                Arg::Required => {
                    let v = if !rest.is_empty() {
                        k = chars.len();
                        rest
                    } else {
                        if i >= argv.len() {
                            return Err(format!("Option -{} requires an argument", c));
                        }
                        i += 1;
                        argv[i - 1].clone()
                    };
                    apply(&mut a, name, Some(v))?;
                }
                Arg::Optional => {
                    let v = if !rest.is_empty() {
                        k = chars.len();
                        Some(rest)
                    } else {
                        let take = match (name, argv.get(i)) {
                            ("lines", Some(n)) => looks_like_lines(n),
                            ("boot", Some(n)) => looks_like_boot(n),
                            _ => false,
                        };
                        if take {
                            i += 1;
                            Some(argv[i - 1].clone())
                        } else {
                            None
                        }
                    };
                    apply(&mut a, name, v)?;
                }
            }
        }
    }
    Ok(a)
}

const HELP: &str = "journalctl [OPTIONS...] [MATCHES...]

Query the journal.

Source Options:
     --system              Show the system journal
     --user                Show the user journals
  -D --directory=PATH      Show journal files from directory
     --file=PATH           Show journal file
  -m --merge               Show entries interleaved from all available journals

Filtering Options:
  -S --since=DATE          Show entries not older than the specified date
  -U --until=DATE          Show entries not newer than the specified date
  -c --cursor=CURSOR       Show entries starting at the specified cursor
     --after-cursor=CURSOR Show entries after the specified cursor
     --cursor-file=FILE    Show entries after cursor in FILE and update FILE
  -b --boot[=ID]           Show current boot or the specified boot
  -u --unit=UNIT           Show logs from the specified unit
     --user-unit=UNIT      Show logs from the specified user unit
  -t --identifier=STRING   Show entries with the specified syslog identifier
  -T --exclude-identifier=STRING
                           Hide entries with the specified syslog identifier
  -p --priority=RANGE      Show entries with the specified priority
  -g --grep=REGEX          Show entries with MESSAGE matching REGEX
     --case-sensitive[=BOOL]
                           Force case sensitive or insensitive matching
  -k --dmesg               Show kernel message log from the current boot

Output Control Options:
  -n --lines[=INTEGER]     Number of journal entries to show
     --no-tail             Show all lines, even in follow mode
  -r --reverse             Show the newest entries first
  -o --output=STRING       Change journal output mode (short, short-precise,
                           short-iso, short-iso-precise, short-full,
                           short-monotonic, short-unix, verbose, export,
                           json, json-pretty, json-sse, json-seq, cat,
                           with-unit)
     --output-fields=LIST  Select fields to print in verbose/export/json modes
     --utc                 Express time in Coordinated Universal Time (UTC)
  -a --all                 Show all fields, including long and unprintable
  -f --follow              Follow the journal
     --no-hostname         Suppress output of hostname field
     --no-pager            Do not pipe output into a pager
  -q --quiet               Do not show info messages and privilege warning
     --show-cursor         Print the cursor after the last entry

Pager Control Options:
     --no-pager            Do not pipe output into a pager

Commands:
  -h --help                Show this help text
     --version             Show package version
  -F --field=FIELD         List all values that a specified field takes
  -N --fields              List all field names currently used
     --disk-usage          Show total disk usage of all journal files
     --vacuum-size=BYTES   Reduce disk usage below specified size
     --vacuum-files=INT    Leave only the specified number of journal files
     --vacuum-time=TIME    Remove journal files older than specified time
     --verify              Verify journal file consistency
     --header              Show journal header information
     --list-boots          Show list of boots
     --flush               Flush all journal data from /run into /var/log/journal
     --rotate              Request immediate rotation of the journal files
     --sync                Synchronize unwritten journal messages to disk
     --new-id128           Generate a new 128-bit ID
";

fn die(msg: &str) -> ! {
    eprintln!("{}", msg);
    std::process::exit(1);
}

fn priority_range(s: &str) -> Result<(u8, u8), String> {
    let level = |x: &str| journald::config::parse_log_level(x).ok_or_else(|| format!("Unknown log level '{}'", x));
    let (lo, hi) = match s.split_once("..") {
        Some((a, b)) => (level(a)?, level(b)?),
        None => (0, level(s)?),
    };
    Ok((lo.min(hi), lo.max(hi)))
}

fn normalize_unit(u: &str) -> String {
    let has_glob = u.contains('*') || u.contains('?') || u.contains('[');
    if has_glob || u.rsplit_once('.').map_or(false, |(_, ext)| ["service", "socket", "target", "timer", "mount", "path", "scope", "slice", "swap", "device", "automount"].contains(&ext)) {
        u.to_string()
    } else {
        format!("{}.service", u)
    }
}

fn unit_conjs(j: &mut Journal, units: &[String], user: bool) -> Vec<Conj> {
    let mut names: Vec<String> = Vec::new();
    for u in units {
        let n = normalize_unit(u);
        if n.contains('*') || n.contains('?') {
            let fields: &[&str] = if user { &["_SYSTEMD_USER_UNIT"] } else { &["_SYSTEMD_UNIT", "UNIT"] };
            for f in fields {
                for v in j.unique_values(f) {
                    if let Ok(s) = String::from_utf8(v) {
                        if journal::glob_match(n.as_bytes(), s.as_bytes()) && !names.contains(&s) {
                            names.push(s);
                        }
                    }
                }
            }
        } else if !names.contains(&n) {
            names.push(n);
        }
    }
    let mut out = Vec::new();
    for n in names {
        let b = n.as_bytes();
        if user {
            for f in ["_SYSTEMD_USER_UNIT", "USER_UNIT", "OBJECT_SYSTEMD_USER_UNIT"] {
                let mut c = Conj::default();
                c.add(f, b);
                out.push(c);
            }
        } else {
            let mut c = Conj::default();
            c.add("_SYSTEMD_UNIT", b);
            out.push(c);
            let mut c = Conj::default();
            c.add("_PID", b"1");
            c.add("UNIT", b);
            out.push(c);
            let mut c = Conj::default();
            c.add("_UID", b"0");
            c.add("COREDUMP_UNIT", b);
            out.push(c);
            let mut c = Conj::default();
            c.add("OBJECT_SYSTEMD_UNIT", b);
            c.add("_UID", b"0");
            out.push(c);
            if n.ends_with(".slice") {
                let mut c = Conj::default();
                c.add("_SYSTEMD_SLICE", b);
                out.push(c);
            }
        }
    }
    out
}

fn match_conjs(matches: &[String]) -> Result<Vec<Conj>, String> {
    let mut out = Vec::new();
    let mut cur = Conj::default();
    let mut any = false;
    for m in matches {
        if m == "+" {
            if any {
                out.push(std::mem::take(&mut cur));
                any = false;
            }
            continue;
        }
        if let Some((k, v)) = m.split_once('=') {
            if k.is_empty() || !k.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_') {
                return Err(format!("Invalid match '{}'", m));
            }
            cur.add(k, v.as_bytes());
            any = true;
        } else if m.starts_with('/') {
            let meta = fs::metadata(m).map_err(|e| format!("Couldn't stat file {}: {}", m, e))?;
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o111 != 0 && meta.is_file() {
                cur.add("_EXE", m.as_bytes());
            } else {
                return Err(format!("File {} is not an executable or device node.", m));
            }
            any = true;
        } else {
            return Err(format!("Failed to add match '{}': invalid syntax", m));
        }
    }
    if any {
        out.push(cur);
    }
    Ok(out)
}

fn cross(groups: Vec<Vec<Conj>>) -> Vec<Conj> {
    let mut acc: Vec<Conj> = vec![Conj::default()];
    let mut had = false;
    for g in groups {
        if g.is_empty() {
            continue;
        }
        had = true;
        let mut next = Vec::new();
        for a in &acc {
            for b in &g {
                next.push(a.merge(b));
            }
        }
        acc = next;
    }
    if had {
        acc
    } else {
        Vec::new()
    }
}

fn resolve_boot(j: &Journal, spec: &str) -> Result<[u8; 16], String> {
    if spec.is_empty() {
        let boots = j.boots();
        return boots.last().map(|b| b.boot_id).ok_or_else(|| "No journal boots found.".to_string());
    }
    if spec.len() >= 32 && spec[..32].chars().all(|c| c.is_ascii_hexdigit()) {
        let id = hex_to_id(&spec[..32]).ok_or("Invalid boot ID")?;
        let rest = &spec[32..];
        if rest.is_empty() {
            return Ok(id);
        }
        let off: i64 = rest.parse().map_err(|_| format!("Failed to parse boot description '{}'", spec))?;
        let boots = j.boots();
        let idx = boots.iter().position(|b| b.boot_id == id).ok_or("Boot ID not found")? as i64 + off;
        return boots.get(idx as usize).filter(|_| idx >= 0).map(|b| b.boot_id).ok_or_else(|| "No such boot.".to_string());
    }
    let off: i64 = spec.parse().map_err(|_| format!("Failed to parse boot description '{}'", spec))?;
    let boots = j.boots();
    let idx = if off <= 0 { boots.len() as i64 - 1 + off } else { off - 1 };
    if idx < 0 || idx as usize >= boots.len() {
        return Err(format!("Boot offset {} is out of range; {} boots are available.", spec, boots.len()));
    }
    Ok(boots[idx as usize].boot_id)
}

/// 输出目标：可选地接入 pager。
struct Sink {
    child: Option<std::process::Child>,
    stdin: Option<std::process::ChildStdin>,
}

impl Sink {
    fn new(use_pager: bool) -> Sink {
        if use_pager {
            let cmd = std::env::var("SYSTEMD_PAGER").or_else(|_| std::env::var("PAGER")).unwrap_or_else(|_| "less".into());
            if !cmd.is_empty() && cmd != "cat" {
                let mut c = Command::new("sh");
                c.arg("-c").arg(&cmd).stdin(Stdio::piped());
                if std::env::var_os("LESS").is_none() {
                    c.env("LESS", "FRSXMK");
                }
                if std::env::var_os("LESSCHARSET").is_none() {
                    c.env("LESSCHARSET", "utf-8");
                }
                if let Ok(mut child) = c.spawn() {
                    let stdin = child.stdin.take();
                    return Sink { child: Some(child), stdin };
                }
            }
        }
        Sink { child: None, stdin: None }
    }

    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        match &mut self.stdin {
            Some(s) => s.write_all(data),
            None => {
                let out = io::stdout();
                let mut l = out.lock();
                l.write_all(data)?;
                l.flush()
            }
        }
    }

    fn finish(mut self) {
        self.stdin.take();
        if let Some(mut c) = self.child.take() {
            let _ = c.wait();
        }
    }
}

fn main() {
    sys::init_tz();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(e) => die(&format!("journalctl: {}", e)),
    };
    if let Err(e) = run(args) {
        if e.kind() != io::ErrorKind::BrokenPipe {
            eprintln!("journalctl: {}", e);
            std::process::exit(1);
        }
    }
}

fn run(a: Args) -> io::Result<()> {
    if a.help {
        print!("{}", HELP);
        return Ok(());
    }
    if a.version {
        println!("journalctl (journald-rs {})", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if a.new_id128 {
        let id = util::random_id();
        let hex = bytes_to_hex(&id);
        let uuid = format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32]);
        let bytes: Vec<String> = id.iter().map(|b| format!("0x{:02x}", b)).collect();
        println!("As string:\n{}\n\nAs UUID:\n{}\n\nAs macro:\n#define MESSAGE_XYZ SD_ID128_MAKE({})\n\nAs Python constant:\n>>> import uuid\n>>> MESSAGE_XYZ = uuid.UUID('{}')",
            hex, uuid, bytes.join(","), hex);
        return Ok(());
    }
    if a.rotate {
        return control::rotate().map_err(|e| io::Error::other(format!("Failed to rotate journal: {}", e)));
    }
    if a.flush {
        return control::flush().map_err(|e| io::Error::other(format!("Failed to flush journal: {}", e)));
    }
    if a.sync {
        return control::sync().map_err(|e| io::Error::other(format!("Failed to synchronize journal: {}", e)));
    }

    let now = sys::realtime_us();
    let tty = sys::is_tty(1);

    let mut spec = OpenSpec { merge: a.merge, only_system: a.system && !a.user, only_user: a.user && !a.system, ..Default::default() };
    for f in &a.files {
        spec.files.extend(journal::expand_glob(f));
    }
    if !a.dirs.is_empty() {
        spec.dirs = a.dirs.iter().map(PathBuf::from).collect();
    } else if a.files.is_empty() {
        spec.dirs = journal::default_dirs(a.merge);
    }

    // 不需要打开 journal 的命令：vacuum
    if a.vacuum_size.is_some() || a.vacuum_time.is_some() || a.vacuum_files.is_some() {
        let lim = vacuum::VacuumLimits {
            max_use: match &a.vacuum_size {
                Some(s) => Some(parse_size(s).ok_or_else(|| io::Error::other(format!("Failed to parse vacuum size: {}", s)))?),
                None => None,
            },
            max_files: match &a.vacuum_files {
                Some(s) => Some(s.parse::<u64>().map_err(|_| io::Error::other(format!("Failed to parse vacuum files: {}", s)))?),
                None => None,
            },
            cutoff_realtime: match &a.vacuum_time {
                Some(s) => Some(now.saturating_sub(parse_timespan(s).ok_or_else(|| io::Error::other(format!("Failed to parse vacuum time: {}", s)))?)),
                None => None,
            },
        };
        let mut dirs = spec.dirs.clone();
        if dirs.is_empty() {
            dirs = journal::default_dirs(false);
        }
        for d in dirs {
            let res = vacuum::vacuum(&d, &lim);
            print!("{}", vacuum::describe_deleted(&res, &d));
        }
        return Ok(());
    }

    let mut j = Journal::open(spec.clone());
    if !a.quiet {
        for w in &j.warnings {
            eprintln!("{}", w);
        }
    }
    if j.files.is_empty() && !a.follow {
        if !a.quiet {
            eprintln!("No journal files were found.");
        }
        if a.disk_usage || a.verify || a.header || a.list_boots || a.field.is_some() || a.list_fields {
            // 这些命令在没有文件时没有意义，但不报错
        }
    }

    if a.disk_usage {
        let mut total = 0u64;
        use std::os::unix::fs::MetadataExt;
        for f in &j.files {
            if let Ok(m) = fs::metadata(&f.path) {
                total += m.blocks() * 512;
            }
        }
        println!("Archived and active journals take up {} in the file system.", format_bytes(total));
        return Ok(());
    }
    if a.header {
        let mut first = true;
        for f in &j.files {
            if !first {
                println!();
            }
            first = false;
            print!("{}", verify::describe_header(f, a.utc));
        }
        return Ok(());
    }
    if a.verify {
        let mut bad = false;
        for w in &j.warnings {
            if w.starts_with("Journal file ") {
                bad = true;
                println!("FAIL: {}", w);
            }
        }
        for f in &j.files {
            let problems = verify::verify_file(&f.path);
            if problems.is_empty() {
                println!("PASS: {}", f.path.display());
            } else {
                bad = true;
                println!("FAIL: {}", f.path.display());
                for p in problems {
                    println!("  {}", p);
                }
            }
        }
        if bad {
            std::process::exit(1);
        }
        return Ok(());
    }
    if a.list_boots {
        let boots = j.boots();
        if boots.is_empty() {
            if !a.quiet {
                println!("No boot entries found.");
            }
            return Ok(());
        }
        let style = TimeStyle::Full;
        let n = boots.len() as i64;
        let rows: Vec<(String, String, String, String)> = boots
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let idx = i as i64 - (n - 1);
                (idx.to_string(), bytes_to_hex(&b.boot_id), util::format_time(b.first, style, a.utc), util::format_time(b.last, style, a.utc))
            })
            .collect();
        let w0 = rows.iter().map(|r| r.0.len()).max().unwrap_or(3).max(3);
        let w2 = rows.iter().map(|r| r.2.len()).max().unwrap_or(11).max(11);
        println!("{:>w0$} {:<32} {:<w2$} {}", "IDX", "BOOT ID", "FIRST ENTRY", "LAST ENTRY", w0 = w0, w2 = w2);
        for r in rows {
            println!("{:>w0$} {:<32} {:<w2$} {}", r.0, r.1, r.2, r.3, w0 = w0, w2 = w2);
        }
        return Ok(());
    }
    if a.list_fields {
        for n in j.field_names() {
            println!("{}", n);
        }
        return Ok(());
    }

    // ---- 构造过滤器 ----
    let mut boot = a.boot.clone();
    if a.kernel && boot.is_none() {
        boot = Some(String::new());
    }
    if let Some(b) = &boot {
        let nontrivial = !b.is_empty() && b != "0";
        let has_persistent = j.files.iter().any(|f| f.path.starts_with("/var/log/journal")) || !spec.dirs.is_empty() && spec.dirs.iter().any(|d| !d.starts_with("/run/log/journal"));
        if nontrivial && !has_persistent && j.boots().len() <= 1 {
            if !a.quiet {
                eprintln!("Specifying boot ID or boot offset has no effect, no persistent journal was found.");
            }
            return Ok(());
        }
        match resolve_boot(&j, b) {
            Ok(id) => j.filter.boot = Some(id),
            Err(e) => die(&e),
        }
    }
    if let Some(s) = &a.since {
        j.filter.since = Some(parse_timestamp(s, now).unwrap_or_else(|| die(&format!("Failed to parse timestamp: {}", s))));
    }
    if let Some(s) = &a.until {
        j.filter.until = Some(parse_timestamp(s, now).unwrap_or_else(|| die(&format!("Failed to parse timestamp: {}", s))));
    }
    if let (Some(s), Some(u)) = (j.filter.since, j.filter.until) {
        if s > u {
            die("--since= must be before --until=.");
        }
    }
    if let Some(p) = &a.priority {
        match priority_range(p) {
            Ok((lo, hi)) => {
                j.filter.prio_min = Some(lo);
                j.filter.prio_max = Some(hi);
            }
            Err(e) => die(&e),
        }
    }
    if let Some(g) = &a.grep {
        let insensitive = match a.case_sensitive {
            Some(cs) => !cs,
            None => !g.chars().any(|c| c.is_uppercase()), // smart case
        };
        let pat = if insensitive { format!("(?i){}", g) } else { g.clone() };
        match regex::bytes::Regex::new(&pat) {
            Ok(r) => j.filter.grep = Some(r),
            Err(e) => die(&format!("Failed to compile regular expression '{}': {}", g, e)),
        }
    }
    j.filter.not_idents = a.not_idents.iter().map(|s| s.as_bytes().to_vec()).collect();

    // 一个 -F 字段列表不需要后续的匹配，但允许带过滤
    let mut groups: Vec<Vec<Conj>> = Vec::new();
    match match_conjs(&a.matches) {
        Ok(c) => groups.push(c),
        Err(e) => die(&e),
    }
    if !a.units.is_empty() {
        groups.push(unit_conjs(&mut j, &a.units, false));
        if groups.last().map_or(false, |g| g.is_empty()) {
            // 单元不存在：保证没有匹配而不是匹配所有
            let mut c = Conj::default();
            c.add("_SYSTEMD_UNIT", b"\x00no-such-unit");
            groups.pop();
            groups.push(vec![c]);
        }
    }
    if !a.user_units.is_empty() {
        let mut g = unit_conjs(&mut j, &a.user_units, true);
        if g.is_empty() {
            let mut c = Conj::default();
            c.add("_SYSTEMD_USER_UNIT", b"\x00no-such-unit");
            g.push(c);
        }
        groups.push(g);
    }
    if !a.idents.is_empty() {
        groups.push(
            a.idents
                .iter()
                .map(|i| {
                    let mut c = Conj::default();
                    c.add("SYSLOG_IDENTIFIER", i.as_bytes());
                    c
                })
                .collect(),
        );
    }
    if a.kernel {
        let mut c = Conj::default();
        c.add("_TRANSPORT", b"kernel");
        groups.push(vec![c]);
    }
    j.filter.disj = cross(groups);

    if let Some(field) = &a.field {
        for v in j.unique_values(field) {
            let mut out = io::stdout().lock();
            out.write_all(&v)?;
            out.write_all(b"\n")?;
        }
        return Ok(());
    }

    // ---- 输出设置 ----
    let mode = a.mode.unwrap_or(Mode::Short);
    let is_json = matches!(mode, Mode::Json | Mode::JsonPretty | Mode::JsonSse | Mode::JsonSeq);
    let oo = OutOpts {
        mode,
        utc: a.utc,
        color: a.color.unwrap_or(tty && std::env::var_os("NO_COLOR").is_none() && std::env::var("TERM").map_or(false, |t| t != "dumb")),
        all: a.all,
        no_hostname: a.no_hostname,
        fields: a.output_fields.as_ref().map(|s| s.split(',').map(|x| x.trim().to_string()).collect::<BTreeSet<_>>()),
    };

    // 行数
    let (n_lines, from_start): (Option<usize>, bool) = match a.lines.as_deref() {
        None => (None, false),
        Some("") => (Some(10), false),
        Some("all") => (None, false),
        Some(s) => {
            let plus = s.starts_with('+');
            match s.trim_start_matches('+').parse::<usize>() {
                Ok(n) => (Some(n), plus),
                Err(_) => die(&format!("Failed to parse lines '{}'", s)),
            }
        }
    };
    let has_start = a.since.is_some() || a.cursor.is_some() || a.after_cursor.is_some() || a.cursor_file.is_some();
    let n_lines = match (n_lines, a.lines.as_deref()) {
        (None, None) if a.follow && !a.no_tail && !has_start && !a.reverse => Some(10),
        (n, _) => n,
    };

    // cursor 文件
    let mut after_cursor = a.after_cursor.clone();
    if let Some(cf) = &a.cursor_file {
        if after_cursor.is_none() && a.cursor.is_none() {
            if let Ok(c) = fs::read_to_string(cf) {
                if !c.trim().is_empty() {
                    after_cursor = Some(c.trim().to_string());
                }
            }
        }
    }

    let sink_use_pager = tty && !a.no_pager && !a.follow && !matches!(mode, Mode::Export);
    let mut sink = Sink::new(sink_use_pager);
    let mut printed = 0usize;
    let mut last_cursor: Option<String> = None;
    let mut buf: Vec<u8> = Vec::new();

    macro_rules! emit {
        ($e:expr) => {{
            output::format_entry(&$e, &oo, &mut buf);
            last_cursor = Some($e.cursor());
            printed += 1;
            if buf.len() > 1 << 16 {
                sink.write(&buf)?;
                buf.clear();
            }
        }};
    }

    let start_cursor = a.cursor.as_ref().map(|c| (c.clone(), false)).or(after_cursor.as_ref().map(|c| (c.clone(), true)));

    // 定位
    let seek_start = |j: &mut Journal| -> Result<(), String> {
        if let Some((c, after)) = &start_cursor {
            let pc = journal::parse_cursor(c)?;
            j.seek_cursor(&pc, *after)
        } else if let Some(s) = j.filter.since {
            j.seek_realtime(s);
            Ok(())
        } else {
            j.seek_head();
            Ok(())
        }
    };

    let tail_mode = (n_lines.is_some() && !from_start && start_cursor.is_none()) || a.reverse;
    if tail_mode {
        if let Some(u) = j.filter.until {
            j.seek_realtime(u.saturating_add(1));
        } else {
            j.seek_tail();
        }
        if start_cursor.is_some() && a.reverse {
            if let Err(e) = seek_start(&mut j) {
                die(&e);
            }
        }
        let after_pos = j.positions();
        let mut collected: Vec<OwnedEntry> = Vec::new();
        while n_lines.map_or(true, |n| collected.len() < n) {
            match j.previous_entry() {
                Some(e) => collected.push(e),
                None => break,
            }
        }
        if !a.reverse {
            collected.reverse();
        }
        for e in &collected {
            emit!(e);
        }
        if a.follow && !a.reverse {
            j.set_positions(after_pos);
        }
    } else {
        if let Err(e) = seek_start(&mut j) {
            die(&e);
        }
        let mut count = 0usize;
        while n_lines.map_or(true, |n| count < n) {
            match j.next_entry() {
                Some(e) => {
                    emit!(e);
                    count += 1;
                }
                None => break,
            }
        }
        if a.follow && n_lines.is_some() && from_start {
            j.seek_tail();
        }
    }
    if !buf.is_empty() {
        sink.write(&buf)?;
        buf.clear();
    }

    if a.follow {
        let follow_start = sys::realtime_us();
        loop {
            // 先刷新（包含新文件），再读取新条目
            let _ = j.refresh(follow_start);
            let mut got = false;
            while let Some(e) = j.next_entry() {
                output::format_entry(&e, &oo, &mut buf);
                last_cursor = Some(e.cursor());
                printed += 1;
                got = true;
            }
            if got {
                if let Err(e) = sink.write(&buf) {
                    if e.kind() == io::ErrorKind::BrokenPipe {
                        break;
                    }
                    return Err(e);
                }
                buf.clear();
            }
            thread::sleep(Duration::from_millis(200));
        }
    }

    if printed == 0 && !a.quiet && !is_json && !matches!(mode, Mode::Export) {
        sink.write(b"-- No entries --\n")?;
    }
    if a.show_cursor {
        if let Some(c) = &last_cursor {
            sink.write(format!("-- cursor: {}\n", c).as_bytes())?;
        }
    }
    sink.finish();
    if let (Some(cf), Some(c)) = (&a.cursor_file, &last_cursor) {
        let tmp = format!("{}.tmp", cf);
        if fs::write(&tmp, format!("{}\n", c)).is_ok() {
            let _ = fs::rename(&tmp, cf);
        }
    }
    Ok(())
}
