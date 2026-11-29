//! 日志协议解析：journal native、syslog、内核 kmsg、服务 stdout。
//!
//! 所有解析器都产出统一的 RawMessage，再由守护进程补充受信任字段后落盘。

use std::fs;

#[derive(Debug, Clone, Copy, Default)]
pub struct Cred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone)]
pub struct RawMessage {
    pub priority: u8,
    pub fields: Vec<(String, Vec<u8>)>,
}

impl RawMessage {
    pub fn new(priority: u8) -> Self {
        RawMessage {
            priority,
            fields: Vec::new(),
        }
    }

    pub fn set(&mut self, key: &str, value: &str) {
        self.fields.push((key.to_string(), value.as_bytes().to_vec()));
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| std::str::from_utf8(v).ok())
    }

    pub fn remove_trusted(&mut self) {
        self.fields.retain(|(k, _)| !k.starts_with('_'));
    }

    pub fn set_priority_from_field(&mut self) {
        if let Some(p) = self.get("PRIORITY").and_then(|v| v.parse::<u8>().ok()) {
            if p <= 7 {
                self.priority = p;
            }
        }
        if self.get("PRIORITY").is_none() {
            self.set("PRIORITY", &self.priority.to_string());
        }
    }
}

/// journal native 协议：一个数据报 = 一个条目，字段为 `KEY=value\n`。
/// 值中含换行时采用 `KEY\n<u64 小端长度><值>\n` 编码，这里同时支持两种格式。
pub fn parse_native(data: &[u8]) -> Option<RawMessage> {
    let mut msg = RawMessage::new(6);
    let mut pos = 0usize;
    while pos < data.len() {
        let nl = match data[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => pos + rel,
            None => break,
        };
        let line = &data[pos..nl];
        pos = nl + 1;
        if line.is_empty() {
            continue;
        }

        if let Some(eq) = line.iter().position(|&b| b == b'=') {
            let key = std::str::from_utf8(&line[..eq]).ok()?;
            if key.is_empty() {
                continue;
            }
            msg.fields.push((key.to_string(), line[eq + 1..].to_vec()));
            continue;
        }

        // 二进制长度编码：KEY\n<len:u64 LE><value>\n
        let key = std::str::from_utf8(line).ok()?;
        if pos + 8 > data.len() {
            break;
        }
        let len = u64::from_le_bytes(data[pos..pos + 8].try_into().ok()?) as usize;
        pos += 8;
        if len > data.len() - pos {
            break;
        }
        let value = data[pos..pos + len].to_vec();
        pos += len;
        if pos < data.len() && data[pos] == b'\n' {
            pos += 1;
        }
        msg.fields.push((key.to_string(), value));
    }

    if msg.fields.is_empty() {
        return None;
    }
    msg.set_priority_from_field();
    Some(msg)
}

/// syslog RFC3164 / RFC5424，接受带或不带 `<PRI>` 前缀的行。
pub fn parse_syslog(line: &str) -> Option<RawMessage> {
    let line = line.trim_end_matches(|c| c == '\r' || c == '\n');
    if line.is_empty() {
        return None;
    }

    let (priority, rest) = parse_syslog_priority(line);
    let mut msg = RawMessage::new(priority);
    msg.set("SYSLOG_FACILITY", &(priority >> 3).to_string());
    msg.set("PRIORITY", &(priority & 7).to_string());

    // RFC5424: <PRI>VERSION TIMESTAMP HOST APP PROCID MSGID SD MSG
    let parts: Vec<&str> = rest.splitn(8, ' ').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 8 && parts[0].bytes().all(|b| b.is_ascii_digit()) {
        msg.set("SYSLOG_TIMESTAMP", parts[1]);
        msg.set("_HOSTNAME", parts[2]); // 守护进程会重新设置受信任字段
        if !parts[3].is_empty() {
            msg.set("SYSLOG_IDENTIFIER", parts[3]);
        }
        if !parts[4].is_empty() {
            msg.set("SYSLOG_PID", parts[4]);
        }
        if !parts[5].is_empty() {
            msg.set("SYSLOG_MSGID", parts[5]);
        }
        msg.set("MESSAGE", parts[7]);
        return Some(msg);
    }

    // RFC3164: TIMESTAMP HOST TAG[PID]: MESSAGE
    if let Some(pos) = rest.find(": ") {
        let head = &rest[..pos];
        let body = &rest[pos + 2..];
        let tag = head.rsplit(' ').next().unwrap_or(head);
        let (tag, pid) = split_tag_pid(tag);
        if !tag.is_empty() {
            msg.set("SYSLOG_IDENTIFIER", tag);
        }
        if let Some(pid) = pid {
            msg.set("SYSLOG_PID", pid);
        }
        msg.set("MESSAGE", body);
        return Some(msg);
    }

    msg.set("MESSAGE", rest);
    Some(msg)
}

fn parse_syslog_priority(line: &str) -> (u8, &str) {
    if let Some(after) = line.strip_prefix('<') {
        if let Some(end) = after.find('>') {
            if let Ok(n) = after[..end].parse::<u8>() {
                return (n & 7, after[end + 1..].trim_start());
            }
        }
    }
    (6, line)
}

fn split_tag_pid(tag: &str) -> (&str, Option<&str>) {
    if let Some(open) = tag.rfind('[') {
        if tag.ends_with(']') {
            let pid = &tag[open + 1..tag.len() - 1];
            if pid.bytes().all(|b| b.is_ascii_digit()) {
                return (&tag[..open], Some(pid));
            }
        }
    }
    (tag, None)
}

/// 内核日志：`<priority>,<sequence>,<timestamp_us>,<flags>;message`
pub fn parse_kmsg(line: &str) -> Option<RawMessage> {
    let line = line.trim_end_matches(|c| c == '\r' || c == '\n');
    let (header, message) = line.split_once(';')?;
    let parts: Vec<&str> = header.split(',').collect();
    if parts.len() < 4 {
        return None;
    }
    let priority = parts[0].parse::<u8>().ok()?;
    if priority > 7 {
        return None;
    }
    let mut msg = RawMessage::new(priority);
    msg.set("PRIORITY", &priority.to_string());
    msg.set("SYSLOG_IDENTIFIER", "kernel");
    msg.set("SYSLOG_FACILITY", "0");
    msg.set("KMSG_SEQUENCE", parts[1]);
    msg.set("KMSG_TIMESTAMP_US", parts[2]);
    msg.set("KMSG_FLAGS", parts[3]);
    msg.set("MESSAGE", message);
    Some(msg)
}

/// 服务 stdout/stderr：默认 info；支持可选的 `<N>` 前缀。
pub fn parse_stdout(line: &str) -> RawMessage {
    let line = line.trim_end_matches(|c| c == '\r' || c == '\n');
    let (priority, body) = parse_syslog_priority(line);
    let mut msg = RawMessage::new(priority);
    msg.set("PRIORITY", &priority.to_string());
    msg.set("MESSAGE", body);
    msg
}

/// 移除客户端伪造的受信任字段，补充内核/凭据来源字段。
pub fn sanitize(
    msg: &mut RawMessage,
    cred: Cred,
    transport: &str,
    boot_id_hex: &str,
    machine_id_hex: &str,
    hostname: &str,
) {
    msg.remove_trusted();
    msg.set("_PID", &cred.pid.to_string());
    msg.set("_UID", &cred.uid.to_string());
    msg.set("_GID", &cred.gid.to_string());
    msg.set("_TRANSPORT", transport);
    msg.set("_BOOT_ID", boot_id_hex);
    msg.set("_MACHINE_ID", machine_id_hex);
    msg.set("_HOSTNAME", hostname);

    if cred.pid > 0 {
        if let Ok(comm) = fs::read_to_string(format!("/proc/{}/comm", cred.pid)) {
            msg.set("_COMM", comm.trim_end());
        }
        if let Ok(exe) = fs::read_link(format!("/proc/{}/exe", cred.pid)) {
            msg.set("_EXE", &exe.to_string_lossy());
        }
        if let Ok(cmdline) = fs::read(format!("/proc/{}/cmdline", cred.pid)) {
            let text = String::from_utf8_lossy(&cmdline).replace('\0', " ").trim().to_string();
            if !text.is_empty() {
                msg.set("_CMDLINE", &text);
            }
        }
    }

    if msg.get("MESSAGE").is_none() {
        msg.set("MESSAGE", "");
    }
    msg.set_priority_from_field();
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "localhost".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_entry() {
        let data = b"MESSAGE=hello\nPRIORITY=3\nSYSLOG_IDENTIFIER=demo\n";
        let msg = parse_native(data).unwrap();
        assert_eq!(msg.priority, 3);
        assert_eq!(msg.get("SYSLOG_IDENTIFIER"), Some("demo"));
        assert_eq!(msg.get("MESSAGE"), Some("hello"));
    }

    #[test]
    fn native_binary_value() {
        let mut data = b"MESSAGE\n".to_vec();
        data.extend_from_slice(&5u64.to_le_bytes());
        data.extend_from_slice(b"a\nb\nc");
        data.push(b'\n');
        let msg = parse_native(&data).unwrap();
        assert_eq!(msg.get("MESSAGE"), Some("a\nb\nc"));
    }

    #[test]
    fn syslog_rfc3164() {
        let msg = parse_syslog("<34>Nov 29 13:51:44 host sshd[123]: accepted").unwrap();
        assert_eq!(msg.priority, 2);
        assert_eq!(msg.get("SYSLOG_IDENTIFIER"), Some("sshd"));
        assert_eq!(msg.get("SYSLOG_PID"), Some("123"));
        assert_eq!(msg.get("MESSAGE"), Some("accepted"));
    }

    #[test]
    fn kmsg_and_stdout() {
        let msg = parse_kmsg("4,123,4567890,-;eth0: link up").unwrap();
        assert_eq!(msg.priority, 4);
        assert_eq!(msg.get("MESSAGE"), Some("eth0: link up"));
        let msg = parse_stdout("<3>boom");
        assert_eq!(msg.priority, 3);
        assert_eq!(msg.get("MESSAGE"), Some("boom"));
    }

    #[test]
    fn trusted_fields_removed() {
        let mut msg = RawMessage::new(6);
        msg.set("_PID", "999");
        msg.set("MESSAGE", "ok");
        sanitize(&mut msg, Cred { pid: 7, uid: 0, gid: 0 }, "native", "aa", "bb", "host");
        assert_eq!(msg.get("_PID"), Some("7"));
        assert_eq!(msg.get("MESSAGE"), Some("ok"));
    }
}
