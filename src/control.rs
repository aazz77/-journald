//! 控制运行中的 systemd-journald：优先走 varlink，失败时回退到发信号。

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const VARLINK: &str = "/run/systemd/journal/io.systemd.journal";

pub fn varlink_call(method: &str) -> io::Result<()> {
    let mut s = UnixStream::connect(VARLINK)?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    s.write_all(format!("{{\"method\":\"{}\",\"parameters\":{{}}}}", method).as_bytes())?;
    s.write_all(&[0])?;
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while s.read(&mut b)? == 1 {
        if b[0] == 0 {
            break;
        }
        buf.push(b[0]);
    }
    let reply = String::from_utf8_lossy(&buf);
    if reply.contains("\"error\"") {
        return Err(io::Error::other(reply.into_owned()));
    }
    Ok(())
}

/// 通过 /proc 查找 journald 进程（comm 被内核截断为 15 字符）。
pub fn find_journald_pid() -> Option<i32> {
    for e in fs::read_dir("/proc").ok()?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Ok(pid) = name.parse::<i32>() {
            if fs::read_to_string(format!("/proc/{}/comm", pid)).map_or(false, |c| c.trim() == "systemd-journal") {
                return Some(pid);
            }
        }
    }
    None
}

pub fn signal_journald(sig: i32) -> io::Result<()> {
    let pid = find_journald_pid().ok_or_else(|| io::Error::other("systemd-journald is not running"))?;
    crate::sys::send_signal(pid, sig)
}

pub fn rotate() -> io::Result<()> {
    varlink_call("io.systemd.Journal.Rotate").or_else(|_| signal_journald(12))
}

pub fn flush() -> io::Result<()> {
    let _ = fs::remove_file("/run/systemd/journal/flushed");
    if varlink_call("io.systemd.Journal.FlushToVar").is_err() {
        signal_journald(10)?;
        for _ in 0..100 {
            if std::path::Path::new("/run/systemd/journal/flushed").exists() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        return Err(io::Error::other("timed out waiting for the journal to be flushed"));
    }
    Ok(())
}

pub fn sync() -> io::Result<()> {
    varlink_call("io.systemd.Journal.Synchronize")
}
