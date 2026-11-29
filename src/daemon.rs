//! systemd-journald 守护进程：接收 native / syslog / stdout / kmsg 日志，补充元数据，
//! 限速，写入原生 journal 文件，并响应 SIGHUP / SIGUSR1 / SIGUSR2 与 varlink 控制命令。

use crate::config::Config;
use crate::meta::{self, Cred, MetaCache};
use crate::protocol::{self, get_str, priority_of, set, Fields};
use crate::sock::{self, SOCK_DGRAM, SOCK_STREAM};
use crate::storage::Storage;
use crate::util::{self, bytes_to_hex, id_to_hex, TimeStyle};
use std::collections::HashMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{symlink, FileExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

const RUN_DIR: &str = "/run/systemd/journal";
const NATIVE_SOCKET: &str = "/run/systemd/journal/socket";
const DEVLOG_SOCKET: &str = "/run/systemd/journal/dev-log";
const STDOUT_SOCKET: &str = "/run/systemd/journal/stdout";
const VARLINK_SOCKET: &str = "/run/systemd/journal/io.systemd.journal";
const SYSLOG_FORWARD_SOCKET: &str = "/run/systemd/journal/syslog";
const KERNEL_SEQNUM_FILE: &str = "/run/systemd/journal/kernel-seqnum";
const DEV_LOG: &str = "/dev/log";

const SIGHUP: i32 = 1;
const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;
const SIGUSR1: i32 = 10;
const SIGUSR2: i32 = 12;

static STOP: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);
static FLUSH: AtomicBool = AtomicBool::new(false);
static ROTATE: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_: i32) {
    STOP.store(true, Ordering::SeqCst);
}
extern "C" fn on_reload(_: i32) {
    RELOAD.store(true, Ordering::SeqCst);
}
extern "C" fn on_flush(_: i32) {
    FLUSH.store(true, Ordering::SeqCst);
}
extern "C" fn on_rotate(_: i32) {
    ROTATE.store(true, Ordering::SeqCst);
}

fn diag(msg: &str) {
    eprintln!("systemd-journald: {}", msg);
}

// ---------------- 限速 ----------------

struct Group {
    begin: Instant,
    num: u32,
    suppressed: u32,
}

pub struct RateLimiter {
    interval: Duration,
    burst: u32,
    groups: HashMap<String, Group>,
}

impl RateLimiter {
    pub fn new(interval_us: u64, burst: u32) -> Self {
        RateLimiter { interval: Duration::from_micros(interval_us), burst, groups: HashMap::new() }
    }

    pub fn reconfigure(&mut self, interval_us: u64, burst: u32) {
        self.interval = Duration::from_micros(interval_us);
        self.burst = burst;
    }

    /// 返回 (是否放行, 需要报告的被抑制条数)。
    pub fn check(&mut self, key: &str, now: Instant) -> (bool, Option<u32>) {
        if self.interval.is_zero() || self.burst == 0 {
            return (true, None);
        }
        if self.groups.len() > 8192 {
            let iv = self.interval;
            self.groups.retain(|_, g| now.duration_since(g.begin) < iv * 2 || g.suppressed > 0);
        }
        let g = self.groups.entry(key.to_string()).or_insert(Group { begin: now, num: 0, suppressed: 0 });
        let mut report = None;
        if now.duration_since(g.begin) >= self.interval {
            if g.suppressed > 0 {
                report = Some(g.suppressed);
            }
            *g = Group { begin: now, num: 0, suppressed: 0 };
        }
        if g.num < self.burst {
            g.num += 1;
            (true, report)
        } else {
            g.suppressed += 1;
            (false, report)
        }
    }

    /// 周期清扫：窗口已过且有被抑制消息的组。
    pub fn sweep(&mut self, now: Instant) -> Vec<(String, u32)> {
        let mut out = Vec::new();
        let iv = self.interval;
        for (k, g) in self.groups.iter_mut() {
            if g.suppressed > 0 && now.duration_since(g.begin) >= iv {
                out.push((k.clone(), g.suppressed));
                g.suppressed = 0;
                g.begin = now;
                g.num = 0;
            }
        }
        out
    }
}

// ---------------- 共享状态 ----------------

#[derive(Clone, Copy, Default)]
struct Forward {
    syslog: bool,
    kmsg: bool,
    console: bool,
}

pub struct Shared {
    storage: Mutex<Storage>,
    cfg: RwLock<Config>,
    meta: Mutex<MetaCache>,
    limiter: Mutex<RateLimiter>,
    boot_hex: String,
    machine_hex: String,
    hostname: Mutex<String>,
    kernel_seqnum: AtomicU64,
    fwd_sock: Option<UnixDatagram>,
    kmsg_out: Mutex<Option<File>>,
    own_pid: u32,
}

fn kv(k: &str, v: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(k.len() + 1 + v.len());
    p.extend_from_slice(k.as_bytes());
    p.push(b'=');
    p.extend_from_slice(v);
    p
}

impl Shared {
    fn dispatch(&self, fields: Fields, cred: Option<Cred>, transport: &str, fwd: Forward, extra: Fields) {
        self.dispatch_inner(fields, cred, transport, fwd, extra, true);
    }

    fn dispatch_inner(
        &self,
        fields: Fields,
        cred: Option<Cred>,
        transport: &str,
        fwd: Forward,
        extra: Fields,
        rate_limit: bool,
    ) {
        let prio = priority_of(&fields);
        let ctx = cred.map(|c| self.meta.lock().unwrap().get(c));

        if rate_limit {
            if let (Some(ctx), Some(c)) = (&ctx, cred) {
                let key = ctx.unit.clone().unwrap_or_else(|| format!("pid {}", c.pid));
                let (allow, report) = self.limiter.lock().unwrap().check(&key, Instant::now());
                if let Some(n) = report {
                    self.log_suppressed(&key, n);
                }
                if !allow {
                    return;
                }
            }
        }

        let root_sender = cred.map_or(false, |c| c.uid == 0);
        let mut object_pid: Option<u32> = None;
        let mut items: Vec<Vec<u8>> = Vec::with_capacity(fields.len() + 24);
        for (k, v) in &fields {
            if k.starts_with("OBJECT_") {
                if root_sender && k == "OBJECT_PID" {
                    object_pid = std::str::from_utf8(v).ok().and_then(|s| s.parse().ok());
                }
                continue; // 一律重新生成，防止伪造
            }
            items.push(kv(k, v));
        }
        if let Some(pid) = object_pid {
            for (k, v) in meta::object_fields(pid) {
                items.push(kv(&k, &v));
            }
        }
        if let Some(ctx) = &ctx {
            for (k, v) in &ctx.fields {
                items.push(kv(k, v));
            }
        }
        items.push(kv("_TRANSPORT", transport.as_bytes()));
        items.push(kv("_BOOT_ID", self.boot_hex.as_bytes()));
        items.push(kv("_MACHINE_ID", self.machine_hex.as_bytes()));
        items.push(kv("_HOSTNAME", self.hostname.lock().unwrap().as_bytes()));
        items.push(kv("_RUNTIME_SCOPE", b"system"));
        if transport != "kernel" && transport != "driver" {
            items.push(kv("_SOURCE_REALTIME_TIMESTAMP", crate::sys::realtime_us().to_string().as_bytes()));
        }
        for (k, v) in &extra {
            items.push(kv(k, v));
        }

        let (max_store, uid) = {
            let cfg = self.cfg.read().unwrap();
            (cfg.max_level_store, cred.map_or(0, |c| c.uid))
        };
        if prio <= max_store {
            if let Err(e) = self.storage.lock().unwrap().append(uid, &items, prio <= 2, None) {
                diag(&format!("failed to write entry: {}", e));
            }
        }
        self.forward(&fields, ctx.as_deref().map(|c| &c.fields), cred, transport, prio, fwd);
    }

    fn log_driver(&self, message: String, message_id: Option<&str>, extra: Fields) {
        let mut f: Fields = Vec::new();
        set(&mut f, "PRIORITY", "6");
        set(&mut f, "SYSLOG_FACILITY", "3");
        set(&mut f, "SYSLOG_IDENTIFIER", "systemd-journald");
        if let Some(id) = message_id {
            set(&mut f, "MESSAGE_ID", id);
        }
        set(&mut f, "MESSAGE", message);
        f.extend(extra);
        self.dispatch_inner(
            f,
            Some(Cred { pid: self.own_pid, uid: 0, gid: 0 }),
            "driver",
            Forward::default(),
            Vec::new(),
            false,
        );
    }

    fn log_suppressed(&self, key: &str, n: u32) {
        let mut extra: Fields = Vec::new();
        set(&mut extra, "N_DROPPED", n.to_string());
        self.log_driver(format!("Suppressed {} messages from {}", n, key), Some("a596d6fe7bfa4994828e72309e95d61e"), extra);
    }

    fn forward(&self, fields: &Fields, trusted: Option<&Fields>, cred: Option<Cred>, transport: &str, prio: u8, fwd: Forward) {
        let cfg = self.cfg.read().unwrap();
        let want_syslog = (cfg.forward_to_syslog || fwd.syslog) && prio <= cfg.max_level_syslog;
        let want_kmsg = (cfg.forward_to_kmsg || fwd.kmsg) && prio <= cfg.max_level_kmsg && transport != "kernel";
        let want_console = (cfg.forward_to_console || fwd.console) && prio <= cfg.max_level_console;
        if !(want_syslog || want_kmsg || want_console) {
            return;
        }
        let msg = String::from_utf8_lossy(protocol::get(fields, "MESSAGE").unwrap_or(b"")).into_owned();
        let ident = get_str(fields, "SYSLOG_IDENTIFIER")
            .map(|s| s.to_string())
            .or_else(|| trusted.and_then(|t| get_str(t, "_COMM").map(|s| s.to_string())))
            .unwrap_or_default();
        let pid = get_str(fields, "SYSLOG_PID")
            .map(|s| s.to_string())
            .or_else(|| cred.filter(|c| c.pid > 0).map(|c| c.pid.to_string()));
        let tag = match (&ident.is_empty(), &pid) {
            (false, Some(p)) => format!("{}[{}]", ident, p),
            (false, None) => ident.clone(),
            (true, Some(p)) => format!("[{}]", p),
            (true, None) => String::new(),
        };
        let facility: u16 = get_str(fields, "SYSLOG_FACILITY").and_then(|s| s.parse().ok()).unwrap_or(1);
        if want_syslog {
            if let Some(sock) = &self.fwd_sock {
                if Path::new(SYSLOG_FORWARD_SOCKET).exists() {
                    let ts = util::format_time(crate::sys::realtime_us(), TimeStyle::Short, false);
                    let line = format!("<{}>{} {}: {}", (facility << 3) | prio as u16, ts, tag, msg);
                    let _ = sock::send_with_cred(sock, SYSLOG_FORWARD_SOCKET, line.as_bytes(), cred.unwrap_or_default());
                }
            }
        }
        if want_kmsg {
            let mut g = self.kmsg_out.lock().unwrap();
            if g.is_none() {
                *g = OpenOptions::new().write(true).open("/dev/kmsg").ok();
            }
            if let Some(f) = g.as_mut() {
                for l in msg.lines() {
                    let _ = f.write_all(format!("<{}>{}: {}\n", (3 << 3) | prio as u16, tag_or(&tag, "journal"), l).as_bytes());
                }
            }
        }
        if want_console {
            if let Ok(mut f) = OpenOptions::new().write(true).custom_flags_noctty().open(&cfg.tty_path) {
                let _ = f.write_all(format!("{}: {}\r\n", tag_or(&tag, "journal"), msg).as_bytes());
            }
        }
    }
}

fn tag_or<'a>(tag: &'a str, d: &'a str) -> &'a str {
    if tag.is_empty() {
        d
    } else {
        tag
    }
}

trait NoCtty {
    fn custom_flags_noctty(&mut self) -> &mut Self;
}
impl NoCtty for OpenOptions {
    fn custom_flags_noctty(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOCTTY | O_NONBLOCK
        self.custom_flags(0o400 | 0o4000)
    }
}

// ---------------- 接收循环 ----------------

fn read_memfd(fd: RawFd) -> Option<Vec<u8>> {
    let f = unsafe { File::from_raw_fd(fd) };
    let len = f.metadata().ok()?.len() as usize;
    if len == 0 || len > protocol::ENTRY_SIZE_MAX * 2 {
        return None;
    }
    let mut buf = vec![0u8; len];
    f.read_exact_at(&mut buf, 0).ok()?;
    Some(buf)
}

fn native_loop(sock: UnixDatagram, sh: Arc<Shared>) {
    let mut buf = vec![0u8; 2 << 20];
    loop {
        match sock::recv_with_fds(sock.as_raw_fd(), &mut buf, 1) {
            Ok(r) => {
                if r.truncated {
                    diag("dropped oversized native datagram");
                    for fd in r.fds {
                        sock::close_fd(fd);
                    }
                    continue;
                }
                let payload = if r.data.is_empty() && r.fds.len() == 1 {
                    match read_memfd(r.fds[0]) {
                        Some(p) => p,
                        None => continue,
                    }
                } else {
                    for fd in r.fds {
                        sock::close_fd(fd);
                    }
                    r.data
                };
                let fields = protocol::parse_native(&payload);
                if !fields.is_empty() {
                    sh.dispatch(fields, r.cred, "journal", Forward::default(), Vec::new());
                }
            }
            Err(e) => {
                diag(&format!("native socket receive error: {}", e));
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn syslog_loop(sock: UnixDatagram, sh: Arc<Shared>) {
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match sock::recv_with_fds(sock.as_raw_fd(), &mut buf, 1) {
            Ok(r) => {
                for fd in &r.fds {
                    sock::close_fd(*fd);
                }
                if r.truncated {
                    continue;
                }
                if let Some(fields) = protocol::parse_syslog(&r.data) {
                    sh.dispatch(fields, r.cred, "syslog", Forward::default(), Vec::new());
                }
            }
            Err(e) => {
                diag(&format!("syslog socket receive error: {}", e));
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

struct StreamCfg {
    identifier: String,
    priority: u16,
    level_prefix: bool,
    fwd: Forward,
}

impl Default for StreamCfg {
    fn default() -> Self {
        StreamCfg { identifier: String::new(), priority: 6, level_prefix: true, fwd: Forward::default() }
    }
}

fn stream_emit(sh: &Shared, cfg: &StreamCfg, stream_id: &str, cred: Cred, line: &[u8], brk: Option<&str>) {
    if line.is_empty() {
        return;
    }
    let (mut pri, mut msg) = (cfg.priority, line);
    if cfg.level_prefix {
        let (p, rest) = protocol::parse_syslog_pri(line);
        if rest.len() != line.len() {
            pri = if p >> 3 == 0 { (cfg.priority & !7) | (p & 7) } else { p };
            msg = rest;
        }
    }
    let mut f: Fields = Vec::new();
    set(&mut f, "PRIORITY", (pri & 7).to_string());
    if pri >> 3 != 0 {
        set(&mut f, "SYSLOG_FACILITY", (pri >> 3).to_string());
    }
    if !cfg.identifier.is_empty() {
        set(&mut f, "SYSLOG_IDENTIFIER", &cfg.identifier);
    }
    f.push(("MESSAGE".into(), msg.to_vec()));
    let mut extra: Fields = Vec::new();
    set(&mut extra, "_STREAM_ID", stream_id);
    if let Some(b) = brk {
        set(&mut extra, "_LINE_BREAK", b);
    }
    sh.dispatch(f, Some(cred), "stdout", cfg.fwd, extra);
}

fn parse_stream_header(lines: &[String]) -> StreamCfg {
    let flag = |i: usize| lines.get(i).map_or(false, |s| s.trim() == "1");
    StreamCfg {
        identifier: lines.first().cloned().unwrap_or_default(),
        priority: lines.get(2).and_then(|s| s.trim().parse().ok()).filter(|p: &u16| *p <= 191).unwrap_or(6),
        level_prefix: flag(3),
        fwd: Forward { syslog: flag(4), kmsg: flag(5), console: flag(6) },
    }
}

/// 一个 stdout 连接：先是 7 行头（identifier、unit_id、priority、level_prefix、
/// forward_to_syslog、forward_to_kmsg、forward_to_console），之后是按行日志。
fn stdout_conn(mut stream: UnixStream, sh: Arc<Shared>, preset: Option<StreamCfg>) {
    let cred = sock::peer_cred(stream.as_raw_fd());
    let stream_id = bytes_to_hex(&util::random_id());
    let line_max = sh.cfg.read().unwrap().line_max;
    let mut cfg = StreamCfg::default();
    let mut in_header = preset.is_none();
    if let Some(p) = preset {
        cfg = p;
    }
    let mut hdr: Vec<String> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) => {
                if !in_header && !buf.is_empty() {
                    stream_emit(&sh, &cfg, &stream_id, cred, &buf, Some("eof"));
                }
                return;
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        buf.extend_from_slice(&chunk[..n]);
        loop {
            if in_header {
                match buf.iter().position(|&b| b == b'\n') {
                    Some(p) => {
                        hdr.push(String::from_utf8_lossy(&buf[..p]).into_owned());
                        buf.drain(..=p);
                        if hdr.len() == 7 {
                            cfg = parse_stream_header(&hdr);
                            in_header = false;
                        }
                    }
                    None => {
                        if buf.len() > 4096 {
                            return; // 协议错误
                        }
                        break;
                    }
                }
            } else {
                match buf.iter().position(|&b| b == b'\n' || b == 0) {
                    Some(p) => {
                        let brk = if buf[p] == 0 { Some("nul") } else { None };
                        let line: Vec<u8> = buf.drain(..=p).take(p).collect();
                        stream_emit(&sh, &cfg, &stream_id, cred, &line, brk);
                    }
                    None => {
                        if buf.len() >= line_max {
                            let line: Vec<u8> = buf.drain(..line_max).collect();
                            stream_emit(&sh, &cfg, &stream_id, cred, &line, Some("line-max"));
                            continue;
                        }
                        break;
                    }
                }
            }
        }
    }
}

fn stdout_listener_loop(l: UnixListener, sh: Arc<Shared>) {
    for s in l.incoming() {
        match s {
            Ok(s) => {
                let sh = sh.clone();
                thread::spawn(move || stdout_conn(s, sh, None));
            }
            Err(e) => {
                diag(&format!("stdout accept error: {}", e));
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn kmsg_loop(sh: Arc<Shared>) {
    let mut f = match File::open("/dev/kmsg") {
        Ok(f) => f,
        Err(e) => {
            diag(&format!("cannot open /dev/kmsg: {} (kernel messages unavailable)", e));
            return;
        }
    };
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                if let Some(rec) = protocol::parse_kmsg(&buf[..n]) {
                    let last = sh.kernel_seqnum.load(Ordering::SeqCst);
                    if last != 0 && rec.seqnum < last {
                        continue; // 重启前已经处理过
                    }
                    sh.kernel_seqnum.store(rec.seqnum + 1, Ordering::SeqCst);
                    sh.dispatch(rec.fields, None, "kernel", Forward::default(), Vec::new());
                }
            }
            Err(e) if e.raw_os_error() == Some(32) => continue, // EPIPE：环形缓冲区溢出，继续读
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                diag(&format!("/dev/kmsg read error: {}", e));
                return;
            }
        }
    }
}

// ---------------- varlink（journalctl --rotate/--flush/--sync）----------------

fn varlink_conn(mut s: UnixStream, sh: Arc<Shared>) {
    let cred = sock::peer_cred(s.as_raw_fd());
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 1 << 20 {
            return;
        }
        while let Some(p) = buf.iter().position(|&b| b == 0) {
            let req = String::from_utf8_lossy(&buf[..p]).into_owned();
            buf.drain(..=p);
            let reply = varlink_handle(&sh, &req, cred);
            if s.write_all(reply.as_bytes()).is_err() || s.write_all(&[0]).is_err() {
                return;
            }
        }
    }
}

fn varlink_handle(sh: &Shared, req: &str, cred: Cred) -> String {
    let method = req
        .split("\"method\"")
        .nth(1)
        .and_then(|r| r.split('"').nth(1))
        .unwrap_or("")
        .to_string();
    let privileged = |name: &str| -> Option<String> {
        if cred.uid != 0 {
            Some(format!("{{\"error\":\"org.varlink.service.PermissionDenied\",\"parameters\":{{\"method\":\"{}\"}}}}", name))
        } else {
            None
        }
    };
    match method.as_str() {
        "io.systemd.Journal.Synchronize" => {
            thread::sleep(Duration::from_millis(100));
            let _ = sh.storage.lock().unwrap().sync();
            let _ = fs::write("/run/systemd/journal/synced", b"");
            "{\"parameters\":{}}".into()
        }
        "io.systemd.Journal.Rotate" => privileged(&method).unwrap_or_else(|| {
            sh.storage.lock().unwrap().rotate_all();
            "{\"parameters\":{}}".into()
        }),
        "io.systemd.Journal.FlushToVar" => privileged(&method).unwrap_or_else(|| {
            do_flush(sh);
            "{\"parameters\":{}}".into()
        }),
        "io.systemd.Journal.RelinquishVar" => "{\"parameters\":{}}".into(),
        "io.systemd.service.Ping" => "{\"parameters\":{}}".into(),
        _ => format!("{{\"error\":\"org.varlink.service.MethodNotFound\",\"parameters\":{{\"method\":\"{}\"}}}}", method),
    }
}

fn varlink_loop(l: UnixListener, sh: Arc<Shared>) {
    for s in l.incoming() {
        if let Ok(s) = s {
            let sh = sh.clone();
            thread::spawn(move || varlink_conn(s, sh));
        }
    }
}

fn do_flush(sh: &Shared) {
    let t0 = Instant::now();
    let mut st = sh.storage.lock().unwrap();
    match st.flush_to_system() {
        Ok(true) => {
            let dir = st.current_dir().map(|p| p.display().to_string()).unwrap_or_default();
            drop(st);
            sh.log_driver(
                format!("Time spent on flushing to {} is {:.3}ms", dir, t0.elapsed().as_secs_f64() * 1000.0),
                Some("ec387f577b844b8fa948f33cad9a75e6"),
                Vec::new(),
            );
        }
        Ok(false) => {}
        Err(e) => diag(&format!("flush failed: {}", e)),
    }
}

// ---------------- socket 准备 ----------------

fn remove_stale(path: &str) {
    if let Ok(m) = fs::symlink_metadata(path) {
        if m.file_type().is_socket() || m.file_type().is_symlink() {
            let _ = fs::remove_file(path);
        }
    }
}

fn bind_dgram(path: &str) -> io::Result<UnixDatagram> {
    remove_stale(path);
    let s = UnixDatagram::bind(path)?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o666));
    sock::enable_passcred(s.as_raw_fd())?;
    sock::grow_rcvbuf(s.as_raw_fd(), 8 << 20);
    Ok(s)
}

fn bind_stream(path: &str) -> io::Result<UnixListener> {
    remove_stale(path);
    let l = UnixListener::bind(path)?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o666));
    Ok(l)
}

fn hostname_cached() -> String {
    util::hostname()
}

// ---------------- 主流程 ----------------

pub fn run() {
    crate::sys::init_tz();
    sock::install_handler(SIGTERM, on_stop);
    sock::install_handler(SIGINT, on_stop);
    sock::install_handler(SIGHUP, on_reload);
    sock::install_handler(SIGUSR1, on_flush);
    sock::install_handler(SIGUSR2, on_rotate);

    let _ = fs::create_dir_all(RUN_DIR);
    let _ = fs::set_permissions(RUN_DIR, fs::Permissions::from_mode(0o755));

    let cfg = Config::load();
    let machine_id = util::read_machine_id().unwrap_or_else(util::random_id);
    let boot_id = util::read_boot_id();
    let storage = Storage::new(cfg.clone(), machine_id, boot_id);
    let usage = storage.usage_message();
    let kernel_seq = fs::read(KERNEL_SEQNUM_FILE)
        .ok()
        .and_then(|b| b.get(..8).map(|s| u64::from_le_bytes(s.try_into().unwrap())))
        .unwrap_or(0);

    let sh = Arc::new(Shared {
        limiter: Mutex::new(RateLimiter::new(cfg.rate_limit_interval_us, cfg.rate_limit_burst)),
        storage: Mutex::new(storage),
        cfg: RwLock::new(cfg.clone()),
        meta: Mutex::new(MetaCache::new()),
        boot_hex: id_to_hex(&boot_id),
        machine_hex: id_to_hex(&machine_id),
        hostname: Mutex::new(hostname_cached()),
        kernel_seqnum: AtomicU64::new(kernel_seq),
        fwd_sock: UnixDatagram::unbound().ok(),
        kmsg_out: Mutex::new(None),
        own_pid: std::process::id(),
    });

    // 1) 接管 systemd socket activation 传来的 fd
    let mut native = None;
    let mut stdout_l = None;
    let mut varlink_l = None;
    let mut syslog_socks: Vec<UnixDatagram> = Vec::new();
    let mut extra_streams: Vec<UnixStream> = Vec::new();
    for fd in sock::listen_fds() {
        match sock::socket_info(fd) {
            Some((p, SOCK_DGRAM)) if p == NATIVE_SOCKET => {
                let _ = sock::enable_passcred(fd);
                sock::grow_rcvbuf(fd, 8 << 20);
                native = Some(unsafe { UnixDatagram::from_raw_fd(fd) });
            }
            Some((p, SOCK_DGRAM)) if p == DEVLOG_SOCKET || p == DEV_LOG => {
                let _ = sock::enable_passcred(fd);
                sock::grow_rcvbuf(fd, 8 << 20);
                syslog_socks.push(unsafe { UnixDatagram::from_raw_fd(fd) });
            }
            Some((p, SOCK_STREAM)) if p == STDOUT_SOCKET => stdout_l = Some(unsafe { UnixListener::from_raw_fd(fd) }),
            Some((p, SOCK_STREAM)) if p == VARLINK_SOCKET => varlink_l = Some(unsafe { UnixListener::from_raw_fd(fd) }),
            Some((p, SOCK_STREAM)) if p.is_empty() => extra_streams.push(unsafe { UnixStream::from_raw_fd(fd) }),
            _ => sock::close_fd(fd),
        }
    }

    // 2) 手工启动：补齐缺失的 socket
    if native.is_none() {
        match bind_dgram(NATIVE_SOCKET) {
            Ok(s) => native = Some(s),
            Err(e) => diag(&format!("cannot bind {}: {}", NATIVE_SOCKET, e)),
        }
    }
    if syslog_socks.is_empty() {
        match bind_dgram(DEVLOG_SOCKET) {
            Ok(s) => {
                syslog_socks.push(s);
                if fs::symlink_metadata(DEV_LOG).map_or(true, |m| m.file_type().is_symlink() || m.file_type().is_socket()) {
                    let _ = fs::remove_file(DEV_LOG);
                    if let Err(e) = symlink(DEVLOG_SOCKET, DEV_LOG) {
                        diag(&format!("cannot create {}: {}", DEV_LOG, e));
                    }
                }
            }
            Err(e) => diag(&format!("cannot bind {}: {}", DEVLOG_SOCKET, e)),
        }
    }
    if stdout_l.is_none() {
        match bind_stream(STDOUT_SOCKET) {
            Ok(l) => stdout_l = Some(l),
            Err(e) => diag(&format!("cannot bind {}: {}", STDOUT_SOCKET, e)),
        }
    }
    if varlink_l.is_none() {
        match bind_stream(VARLINK_SOCKET) {
            Ok(l) => varlink_l = Some(l),
            Err(e) => diag(&format!("cannot bind {}: {}", VARLINK_SOCKET, e)),
        }
    }

    if let Some(s) = native {
        let sh = sh.clone();
        thread::spawn(move || native_loop(s, sh));
    }
    for s in syslog_socks {
        let sh = sh.clone();
        thread::spawn(move || syslog_loop(s, sh));
    }
    if let Some(l) = stdout_l {
        let sh = sh.clone();
        thread::spawn(move || stdout_listener_loop(l, sh));
    }
    if let Some(l) = varlink_l {
        let sh = sh.clone();
        thread::spawn(move || varlink_loop(l, sh));
    }
    for s in extra_streams {
        let sh = sh.clone();
        thread::spawn(move || stdout_conn(s, sh, Some(StreamCfg::default())));
    }
    if cfg.read_kmsg {
        let sh = sh.clone();
        thread::spawn(move || kmsg_loop(sh));
    }

    // 维护线程
    {
        let sh = sh.clone();
        thread::spawn(move || maintenance_loop(sh));
    }

    sh.log_driver("Journal started".into(), Some("f77379a8490b408bbe5f6940505a777b"), Vec::new());
    if let Some(u) = usage {
        sh.log_driver(u, Some("ec387f577b844b8fa948f33cad9a75e6"), Vec::new());
    }
    let _ = sock::notify("READY=1\nSTATUS=Processing requests...\n");

    // 主循环：处理信号
    loop {
        if STOP.load(Ordering::SeqCst) {
            break;
        }
        if RELOAD.swap(false, Ordering::SeqCst) {
            let _ = sock::notify(&format!("RELOADING=1\nMONOTONIC_USEC={}\n", crate::sys::monotonic_us()));
            let new = Config::load();
            sh.limiter.lock().unwrap().reconfigure(new.rate_limit_interval_us, new.rate_limit_burst);
            sh.storage.lock().unwrap().cfg = new.clone();
            *sh.cfg.write().unwrap() = new;
            let _ = sock::notify("READY=1\nSTATUS=Processing requests...\n");
        }
        if FLUSH.swap(false, Ordering::SeqCst) {
            do_flush(&sh);
        }
        if ROTATE.swap(false, Ordering::SeqCst) {
            sh.storage.lock().unwrap().rotate_all();
        }
        thread::sleep(Duration::from_millis(100));
    }

    let _ = sock::notify("STOPPING=1\nSTATUS=Shutting down...\n");
    sh.log_driver("Journal stopped".into(), Some("d93fb3c9c24d451a97cea615ce59c00b"), Vec::new());
    persist_kernel_seqnum(&sh);
    sh.storage.lock().unwrap().close();
}

fn persist_kernel_seqnum(sh: &Shared) {
    let v = sh.kernel_seqnum.load(Ordering::SeqCst);
    if v != 0 {
        let _ = fs::write(KERNEL_SEQNUM_FILE, v.to_le_bytes());
    }
}

fn maintenance_loop(sh: Arc<Shared>) {
    let watchdog = env::var("WATCHDOG_USEC").ok().and_then(|v| v.parse::<u64>().ok()).filter(|v| *v > 0);
    let mut tick = 0u64;
    let mut last_kseq = 0u64;
    let mut last_wd = Instant::now();
    loop {
        thread::sleep(Duration::from_secs(1));
        tick += 1;
        for (key, n) in sh.limiter.lock().unwrap().sweep(Instant::now()) {
            sh.log_suppressed(&key, n as u32);
        }
        if tick % 5 == 0 {
            *sh.hostname.lock().unwrap() = hostname_cached();
        }
        {
            let interval = sh.cfg.read().unwrap().sync_interval_us;
            let mut st = sh.storage.lock().unwrap();
            if st.is_dirty() && st.last_sync.elapsed() >= Duration::from_micros(interval) {
                let _ = st.sync();
            }
            if tick % 60 == 0 {
                st.maintenance();
            }
        }
        let k = sh.kernel_seqnum.load(Ordering::SeqCst);
        if k != last_kseq {
            last_kseq = k;
            persist_kernel_seqnum(&sh);
        }
        if let Some(us) = watchdog {
            if last_wd.elapsed() >= Duration::from_micros(us / 2) {
                let _ = sock::notify("WATCHDOG=1\n");
                last_wd = Instant::now();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_drops_and_reports() {
        let mut r = RateLimiter::new(1_000_000, 3);
        let t0 = Instant::now();
        assert!(r.check("u", t0).0);
        assert!(r.check("u", t0).0);
        assert!(r.check("u", t0).0);
        assert!(!r.check("u", t0).0);
        assert!(!r.check("u", t0).0);
        assert!(r.check("other", t0).0);
        let later = t0 + Duration::from_millis(1500);
        let (ok, report) = r.check("u", later);
        assert!(ok);
        assert_eq!(report, Some(2));
    }

    #[test]
    fn stream_header_parse() {
        let h: Vec<String> = ["myapp", "", "6", "1", "0", "1", "0"].iter().map(|s| s.to_string()).collect();
        let c = parse_stream_header(&h);
        assert_eq!(c.identifier, "myapp");
        assert_eq!(c.priority, 6);
        assert!(c.level_prefix);
        assert!(c.fwd.kmsg && !c.fwd.syslog);
    }
}
