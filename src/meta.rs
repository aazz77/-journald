//! 发送方元数据：/proc 与 cgroup 派生的受信任字段（_COMM/_EXE/_SYSTEMD_UNIT 等）。

use crate::protocol::{set, Fields};
use crate::sys;
use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Cred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct CgroupInfo {
    pub path: String,
    pub slice: Option<String>,
    pub unit: Option<String>,
    pub user_unit: Option<String>,
    pub user_slice: Option<String>,
    pub session: Option<String>,
    pub owner_uid: Option<u32>,
    /// 单元 cgroup 的目录路径（用于读取 invocation id）
    pub unit_cgroup_path: Option<String>,
}

const UNIT_SUFFIXES: [&str; 11] = [
    ".service", ".scope", ".socket", ".mount", ".swap", ".target", ".timer", ".path", ".automount", ".device", ".slice",
];

fn is_unit_name(s: &str) -> bool {
    !s.ends_with(".slice") && UNIT_SUFFIXES.iter().any(|x| s.ends_with(x)) && s.len() > 2
}

fn slice_uid(slice: &str) -> Option<u32> {
    slice.strip_prefix("user-")?.strip_suffix(".slice")?.parse().ok()
}

/// 按 cg_path_get_* 的规则从 cgroup 路径推导 unit / slice / session。
pub fn parse_cgroup(path: &str) -> CgroupInfo {
    let mut info = CgroupInfo { path: path.to_string(), ..Default::default() };
    let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    let mut i = 0;
    while i < comps.len() && comps[i].ends_with(".slice") {
        info.slice = Some(comps[i].to_string());
        if let Some(uid) = slice_uid(comps[i]) {
            info.owner_uid = Some(uid);
        }
        i += 1;
    }
    if i < comps.len() && is_unit_name(comps[i]) {
        let unit = comps[i];
        info.unit = Some(unit.to_string());
        info.unit_cgroup_path = Some(format!("/{}", comps[..=i].join("/")));
        if let Some(n) = unit.strip_prefix("session-").and_then(|s| s.strip_suffix(".scope")) {
            info.session = Some(n.to_string());
        }
        if let Some(uid) = unit.strip_prefix("user@").and_then(|s| s.strip_suffix(".service")) {
            if let Ok(uid) = uid.parse() {
                info.owner_uid = Some(uid);
            }
            // 用户管理器内部：user.slice 下的 slice 与 unit
            let mut j = i + 1;
            while j < comps.len() && comps[j].ends_with(".slice") {
                info.user_slice = Some(comps[j].to_string());
                j += 1;
            }
            if j < comps.len() && is_unit_name(comps[j]) {
                info.user_unit = Some(comps[j].to_string());
                info.unit_cgroup_path = Some(format!("/{}", comps[..=j].join("/")));
            }
        }
    }
    info
}

fn read_cgroup_path(pid: u32) -> Option<String> {
    let txt = fs::read_to_string(format!("/proc/{}/cgroup", pid)).ok()?;
    let mut fallback = None;
    for line in txt.lines() {
        let mut p = line.splitn(3, ':');
        let (_, ctrl, path) = (p.next()?, p.next()?, p.next()?);
        let path = path.trim_end_matches(" (deleted)").to_string();
        if ctrl.is_empty() || ctrl == "name=systemd" {
            return Some(path);
        }
        if fallback.is_none() {
            fallback = Some(path);
        }
    }
    fallback
}

fn invocation_id(cgroup_path: &str) -> Option<String> {
    let full = format!("/sys/fs/cgroup{}", cgroup_path);
    for name in ["trusted.invocation_id", "user.invocation_id"] {
        if let Some(v) = sys::get_xattr(&full, name) {
            if v.len() == 16 {
                return Some(crate::util::bytes_to_hex(&v));
            }
            if v.len() == 32 && v.iter().all(|c| c.is_ascii_hexdigit()) {
                return Some(String::from_utf8_lossy(&v).into_owned());
            }
        }
    }
    None
}

#[derive(Debug, Default)]
pub struct ClientContext {
    pub fields: Fields,
    pub unit: Option<String>,
    pub cgroup: String,
}

/// 读取 /proc/<pid>/... 产出受信任字段。
pub fn gather(cred: Cred) -> ClientContext {
    let mut ctx = ClientContext::default();
    let f = &mut ctx.fields;
    set(f, "_PID", cred.pid.to_string());
    set(f, "_UID", cred.uid.to_string());
    set(f, "_GID", cred.gid.to_string());
    if cred.pid == 0 {
        return ctx;
    }
    let pid = cred.pid;
    if let Ok(comm) = fs::read_to_string(format!("/proc/{}/comm", pid)) {
        set(f, "_COMM", comm.trim_end_matches('\n'));
    }
    if let Ok(exe) = fs::read_link(format!("/proc/{}/exe", pid)) {
        set(f, "_EXE", exe.to_string_lossy().as_bytes());
    }
    if let Ok(cmd) = fs::read(format!("/proc/{}/cmdline", pid)) {
        let mut text: Vec<u8> = cmd.iter().map(|&b| if b == 0 { b' ' } else { b }).collect();
        while text.last() == Some(&b' ') {
            text.pop();
        }
        if !text.is_empty() {
            f.push(("_CMDLINE".into(), text));
        }
    }
    if let Ok(status) = fs::read_to_string(format!("/proc/{}/status", pid)) {
        for line in status.lines() {
            if let Some(v) = line.strip_prefix("CapEff:") {
                let v = v.trim().trim_start_matches('0');
                set(f, "_CAP_EFFECTIVE", if v.is_empty() { "0" } else { v });
            }
        }
    }
    if let Ok(s) = fs::read_to_string(format!("/proc/{}/sessionid", pid)) {
        let s = s.trim();
        if !s.is_empty() && s != "4294967295" {
            set(f, "_AUDIT_SESSION", s);
        }
    }
    if let Ok(s) = fs::read_to_string(format!("/proc/{}/loginuid", pid)) {
        let s = s.trim();
        if !s.is_empty() && s != "4294967295" {
            set(f, "_AUDIT_LOGINUID", s);
        }
    }
    if let Some(cg) = read_cgroup_path(pid) {
        let info = parse_cgroup(&cg);
        set(f, "_SYSTEMD_CGROUP", &cg);
        if let Some(s) = &info.session {
            set(f, "_SYSTEMD_SESSION", s);
        }
        if let Some(uid) = info.owner_uid {
            set(f, "_SYSTEMD_OWNER_UID", uid.to_string());
        }
        if let Some(u) = &info.unit {
            set(f, "_SYSTEMD_UNIT", u);
        }
        if let Some(s) = &info.slice {
            set(f, "_SYSTEMD_SLICE", s);
        }
        if let Some(u) = &info.user_unit {
            set(f, "_SYSTEMD_USER_UNIT", u);
        }
        if let Some(s) = &info.user_slice {
            set(f, "_SYSTEMD_USER_SLICE", s);
        }
        if let Some(p) = &info.unit_cgroup_path {
            if let Some(id) = invocation_id(p) {
                let key = if info.user_unit.is_some() { "_SYSTEMD_USER_INVOCATION_ID" } else { "_SYSTEMD_INVOCATION_ID" };
                set(f, key, id);
            }
        }
        ctx.unit = info.user_unit.clone().or(info.unit.clone());
        ctx.cgroup = cg;
    }
    ctx
}

/// 带短期缓存的元数据获取：pid 复用通过 /proc/<pid>/stat 的 starttime 校验。
pub struct MetaCache {
    map: HashMap<u32, (Instant, u64, Arc<ClientContext>)>,
    ttl: Duration,
}

fn start_time(pid: u32) -> u64 {
    fs::read_to_string(format!("/proc/{}/stat", pid))
        .ok()
        .and_then(|s| {
            let after = s.rsplit_once(')')?.1.to_string();
            after.split_whitespace().nth(19)?.parse().ok()
        })
        .unwrap_or(0)
}

impl Default for MetaCache {
    fn default() -> Self {
        Self::new()
    }
}

impl MetaCache {
    pub fn new() -> Self {
        MetaCache { map: HashMap::new(), ttl: Duration::from_secs(2) }
    }

    pub fn get(&mut self, cred: Cred) -> Arc<ClientContext> {
        let now = Instant::now();
        if cred.pid == 0 {
            return Arc::new(gather(cred));
        }
        let st = start_time(cred.pid);
        if let Some((t, s, ctx)) = self.map.get(&cred.pid) {
            if *s == st && st != 0 && now.duration_since(*t) < self.ttl {
                // uid 可能因 setuid 改变；缓存只复用同 uid 的
                if ctx.fields.iter().any(|(k, v)| k == "_UID" && v == cred.uid.to_string().as_bytes()) {
                    return ctx.clone();
                }
            }
        }
        if self.map.len() > 4096 {
            self.map.retain(|_, (t, _, _)| now.duration_since(*t) < self.ttl);
        }
        let ctx = Arc::new(gather(cred));
        self.map.insert(cred.pid, (now, st, ctx.clone()));
        ctx
    }
}

/// 为 OBJECT_PID= 生成 OBJECT_* 字段（仅 root 或同 uid 发送方可用）。
pub fn object_fields(pid: u32) -> Fields {
    let mut out = Fields::new();
    let ctx = gather(Cred { pid, uid: 0, gid: 0 });
    for (k, v) in ctx.fields {
        let name = match k.as_str() {
            "_PID" => "OBJECT_PID",
            "_COMM" => "OBJECT_COMM",
            "_EXE" => "OBJECT_EXE",
            "_CMDLINE" => "OBJECT_CMDLINE",
            "_SYSTEMD_CGROUP" => "OBJECT_SYSTEMD_CGROUP",
            "_SYSTEMD_UNIT" => "OBJECT_SYSTEMD_UNIT",
            "_SYSTEMD_USER_UNIT" => "OBJECT_SYSTEMD_USER_UNIT",
            "_SYSTEMD_SESSION" => "OBJECT_SYSTEMD_SESSION",
            "_SYSTEMD_OWNER_UID" => "OBJECT_SYSTEMD_OWNER_UID",
            "_AUDIT_SESSION" => "OBJECT_AUDIT_SESSION",
            "_AUDIT_LOGINUID" => "OBJECT_AUDIT_LOGINUID",
            _ => continue,
        };
        out.push((name.into(), v));
    }
    // OBJECT_UID/GID 需要真实 uid
    if let Ok(status) = fs::read_to_string(format!("/proc/{}/status", pid)) {
        for line in status.lines() {
            if let Some(v) = line.strip_prefix("Uid:") {
                if let Some(u) = v.split_whitespace().next() {
                    out.push(("OBJECT_UID".into(), u.as_bytes().to_vec()));
                }
            } else if let Some(v) = line.strip_prefix("Gid:") {
                if let Some(g) = v.split_whitespace().next() {
                    out.push(("OBJECT_GID".into(), g.as_bytes().to_vec()));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_system_service() {
        let i = parse_cgroup("/system.slice/ssh.service");
        assert_eq!(i.unit.as_deref(), Some("ssh.service"));
        assert_eq!(i.slice.as_deref(), Some("system.slice"));
        assert!(i.user_unit.is_none());
    }

    #[test]
    fn cgroup_session_scope() {
        let i = parse_cgroup("/user.slice/user-1000.slice/session-3.scope");
        assert_eq!(i.unit.as_deref(), Some("session-3.scope"));
        assert_eq!(i.session.as_deref(), Some("3"));
        assert_eq!(i.owner_uid, Some(1000));
        assert_eq!(i.slice.as_deref(), Some("user-1000.slice"));
    }

    #[test]
    fn cgroup_user_manager() {
        let i = parse_cgroup("/user.slice/user-1000.slice/user@1000.service/app.slice/foo.service");
        assert_eq!(i.unit.as_deref(), Some("user@1000.service"));
        assert_eq!(i.user_unit.as_deref(), Some("foo.service"));
        assert_eq!(i.user_slice.as_deref(), Some("app.slice"));
        assert_eq!(i.owner_uid, Some(1000));
    }

    #[test]
    fn cgroup_init_and_unknown() {
        assert_eq!(parse_cgroup("/init.scope").unit.as_deref(), Some("init.scope"));
        assert!(parse_cgroup("/docker/abc").unit.is_none());
        assert!(parse_cgroup("/").unit.is_none());
    }
}
