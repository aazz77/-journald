//! 守护进程用到的 socket FFI：SCM_CREDENTIALS / SCM_RIGHTS 收发、sd_notify、信号。

use crate::meta::Cred;
use std::env;
use std::ffi::c_void;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixDatagram;

pub const AF_UNIX: u16 = 1;
const SOL_SOCKET: i32 = 1;
const SO_TYPE: i32 = 3;
const SO_RCVBUF: i32 = 8;
const SO_PASSCRED: i32 = 16;
const SO_PEERCRED: i32 = 17;
const SO_RCVBUFFORCE: i32 = 33;
const SCM_RIGHTS: i32 = 1;
const SCM_CREDENTIALS: i32 = 2;
const MSG_TRUNC: i32 = 0x20;
const MSG_CTRUNC: i32 = 0x8;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;

#[repr(C)]
struct Iovec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
struct Msghdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut Iovec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Cmsghdr {
    cmsg_len: usize,
    cmsg_level: i32,
    cmsg_type: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

#[repr(C)]
struct SockaddrUn {
    sun_family: u16,
    sun_path: [u8; 108],
}

extern "C" {
    fn recvmsg(fd: i32, msg: *mut Msghdr, flags: i32) -> isize;
    fn sendmsg(fd: i32, msg: *const Msghdr, flags: i32) -> isize;
    fn sendto(fd: i32, buf: *const c_void, len: usize, flags: i32, addr: *const c_void, addrlen: u32) -> isize;
    fn setsockopt(fd: i32, level: i32, name: i32, val: *const c_void, len: u32) -> i32;
    fn getsockopt(fd: i32, level: i32, name: i32, val: *mut c_void, len: *mut u32) -> i32;
    fn getsockname(fd: i32, addr: *mut c_void, len: *mut u32) -> i32;
    fn close(fd: i32) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
}

pub fn install_handler(sig: i32, handler: extern "C" fn(i32)) {
    unsafe { signal(sig, handler as usize) };
}

pub fn close_fd(fd: RawFd) {
    unsafe { close(fd) };
}

pub fn enable_passcred(fd: RawFd) -> io::Result<()> {
    let one: i32 = 1;
    let r = unsafe { setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &one as *const i32 as *const c_void, 4) };
    if r != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// 尽量放大接收缓冲区，防止日志突发时丢包。
pub fn grow_rcvbuf(fd: RawFd, bytes: i32) {
    unsafe {
        if setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &bytes as *const i32 as *const c_void, 4) != 0 {
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes as *const i32 as *const c_void, 4);
        }
    }
}

pub fn peer_cred(fd: RawFd) -> Cred {
    let mut raw = UCred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<UCred>() as u32;
    let r = unsafe { getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &mut raw as *mut UCred as *mut c_void, &mut len) };
    if r == 0 {
        Cred { pid: raw.pid as u32, uid: raw.uid, gid: raw.gid }
    } else {
        Cred::default()
    }
}

/// 返回 (绑定路径, SOCK_* 类型)。抽象地址以 '@' 开头。
pub fn socket_info(fd: RawFd) -> Option<(String, i32)> {
    let mut kind: i32 = 0;
    let mut klen = 4u32;
    if unsafe { getsockopt(fd, SOL_SOCKET, SO_TYPE, &mut kind as *mut i32 as *mut c_void, &mut klen) } != 0 {
        return None;
    }
    let mut addr = SockaddrUn { sun_family: 0, sun_path: [0; 108] };
    let mut alen = std::mem::size_of::<SockaddrUn>() as u32;
    if unsafe { getsockname(fd, &mut addr as *mut SockaddrUn as *mut c_void, &mut alen) } != 0 || addr.sun_family != AF_UNIX {
        return None;
    }
    let plen = (alen as usize).saturating_sub(2).min(108);
    let bytes = &addr.sun_path[..plen];
    if bytes.first() == Some(&0) {
        return Some((format!("@{}", String::from_utf8_lossy(&bytes[1..])), kind));
    }
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Some((String::from_utf8_lossy(&bytes[..end]).into_owned(), kind))
}

pub struct Received {
    pub data: Vec<u8>,
    pub fds: Vec<RawFd>,
    pub cred: Option<Cred>,
    pub truncated: bool,
}

pub fn recv_with_fds(fd: RawFd, buf: &mut [u8], max_fds: usize) -> io::Result<Received> {
    let mut control = [0u64; 128]; // 1 KiB，8 字节对齐
    let mut iov = Iovec { iov_base: buf.as_mut_ptr() as *mut c_void, iov_len: buf.len() };
    let mut msg = Msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr() as *mut c_void,
        msg_controllen: std::mem::size_of_val(&control),
        msg_flags: 0,
    };
    // MSG_CMSG_CLOEXEC = 0x40000000
    let n = unsafe { recvmsg(fd, &mut msg, 0x4000_0000) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut fds = Vec::new();
    let mut cred = None;
    unsafe {
        let base = control.as_ptr() as *const u8;
        let end = base.add(msg.msg_controllen.min(std::mem::size_of_val(&control)));
        let hs = std::mem::size_of::<Cmsghdr>();
        let mut p = base;
        while p.add(hs) <= end {
            let h = *(p as *const Cmsghdr);
            if h.cmsg_len < hs || p.add(h.cmsg_len) > end {
                break;
            }
            if h.cmsg_level == SOL_SOCKET {
                let data = p.add(hs);
                let dlen = h.cmsg_len - hs;
                match h.cmsg_type {
                    SCM_RIGHTS => {
                        for i in 0..dlen / 4 {
                            let fdv = *(data as *const RawFd).add(i);
                            if fds.len() < max_fds {
                                fds.push(fdv);
                            } else {
                                close(fdv);
                            }
                        }
                    }
                    SCM_CREDENTIALS if dlen >= std::mem::size_of::<UCred>() => {
                        let c = *(data as *const UCred);
                        cred = Some(Cred { pid: c.pid as u32, uid: c.uid, gid: c.gid });
                    }
                    _ => {}
                }
            }
            p = p.add((h.cmsg_len + 7) & !7);
        }
    }
    let truncated = msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC) != 0;
    Ok(Received { data: buf[..n as usize].to_vec(), fds, cred, truncated })
}

fn make_addr(path: &str) -> Option<(SockaddrUn, u32)> {
    let mut addr = SockaddrUn { sun_family: AF_UNIX, sun_path: [0; 108] };
    if let Some(abs) = path.strip_prefix('@') {
        let b = abs.as_bytes();
        if b.len() > 106 {
            return None;
        }
        addr.sun_path[1..1 + b.len()].copy_from_slice(b);
        Some((addr, (2 + 1 + b.len()) as u32))
    } else {
        let b = path.as_bytes();
        if b.len() > 107 {
            return None;
        }
        addr.sun_path[..b.len()].copy_from_slice(b);
        Some((addr, (2 + b.len() + 1) as u32))
    }
}

/// sd_notify：支持路径与抽象地址。无 NOTIFY_SOCKET 时静默成功。
pub fn notify(state: &str) -> io::Result<()> {
    let name = match env::var("NOTIFY_SOCKET") {
        Ok(n) => n,
        Err(_) => return Ok(()),
    };
    let sock = UnixDatagram::unbound()?;
    let (addr, len) = make_addr(&name).ok_or_else(|| io::Error::other("NOTIFY_SOCKET too long"))?;
    let n = unsafe {
        sendto(sock.as_raw_fd(), state.as_ptr() as *const c_void, state.len(), 0, &addr as *const SockaddrUn as *const c_void, len)
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// 向 `path` 发送数据报并附带 SCM_CREDENTIALS（用于转发给 rsyslog，保留原始发送者 pid）。
pub fn send_with_cred(sock: &UnixDatagram, path: &str, data: &[u8], cred: Cred) -> io::Result<()> {
    let (mut addr, alen) = make_addr(path).ok_or_else(|| io::Error::other("path too long"))?;
    let mut iov = Iovec { iov_base: data.as_ptr() as *mut c_void, iov_len: data.len() };
    let mut control = [0u64; 4];
    let hs = std::mem::size_of::<Cmsghdr>();
    let clen = hs + std::mem::size_of::<UCred>();
    unsafe {
        let h = control.as_mut_ptr() as *mut Cmsghdr;
        *h = Cmsghdr { cmsg_len: clen, cmsg_level: SOL_SOCKET, cmsg_type: SCM_CREDENTIALS };
        *((control.as_mut_ptr() as *mut u8).add(hs) as *mut UCred) = UCred { pid: cred.pid as i32, uid: cred.uid, gid: cred.gid };
    }
    let use_cred = cred.pid != 0;
    let msg = Msghdr {
        msg_name: &mut addr as *mut SockaddrUn as *mut c_void,
        msg_namelen: alen,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: if use_cred { control.as_mut_ptr() as *mut c_void } else { std::ptr::null_mut() },
        msg_controllen: if use_cred { (clen + 7) & !7 } else { 0 },
        msg_flags: 0,
    };
    let n = unsafe { sendmsg(sock.as_raw_fd(), &msg, 0x4000 /* MSG_NOSIGNAL */) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// systemd socket activation：返回继承的 fd（从 3 开始）。
pub fn listen_fds() -> Vec<RawFd> {
    let (pid, count) = match (env::var("LISTEN_PID"), env::var("LISTEN_FDS")) {
        (Ok(p), Ok(c)) => (p, c),
        _ => return Vec::new(),
    };
    if pid.parse::<u32>().ok() != Some(std::process::id()) {
        return Vec::new();
    }
    match count.parse::<usize>() {
        Ok(c) => (0..c).map(|i| (3 + i) as RawFd).collect(),
        Err(_) => Vec::new(),
    }
}
