//! 最小 libc FFI 封装（仅 Linux，64 位）。不依赖 libc crate，同时兼容 glibc 与 musl。

use std::ffi::{c_char, c_void, CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
pub struct Tm {
    pub tm_sec: i32,
    pub tm_min: i32,
    pub tm_hour: i32,
    pub tm_mday: i32,
    pub tm_mon: i32,
    pub tm_year: i32,
    pub tm_wday: i32,
    pub tm_yday: i32,
    pub tm_isdst: i32,
    pub tm_gmtoff: i64,
    pub tm_zone: *const c_char,
}

impl Tm {
    pub fn zeroed() -> Tm {
        Tm {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: -1,
            tm_gmtoff: 0,
            tm_zone: std::ptr::null(),
        }
    }
    pub fn zone(&self) -> String {
        if self.tm_zone.is_null() {
            return String::new();
        }
        unsafe { CStr::from_ptr(self.tm_zone) }.to_string_lossy().into_owned()
    }
}

extern "C" {
    fn clock_gettime(clk: i32, ts: *mut Timespec) -> i32;
    fn localtime_r(t: *const i64, tm: *mut Tm) -> *mut Tm;
    fn gmtime_r(t: *const i64, tm: *mut Tm) -> *mut Tm;
    fn mktime(tm: *mut Tm) -> i64;
    fn timegm(tm: *mut Tm) -> i64;
    fn isatty(fd: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn statvfs(path: *const c_char, buf: *mut u64) -> i32;
    fn getxattr(path: *const c_char, name: *const c_char, value: *mut c_void, size: usize) -> isize;
    fn chown(path: *const c_char, uid: u32, gid: u32) -> i32;
    fn fchown(fd: i32, uid: u32, gid: u32) -> i32;
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
    fn geteuid() -> u32;
    fn tzset();
}

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_BOOTTIME: i32 = 7;

fn clock(id: i32) -> u64 {
    let mut ts = Timespec::default();
    unsafe { clock_gettime(id, &mut ts) };
    (ts.tv_sec as u64) * 1_000_000 + (ts.tv_nsec as u64) / 1000
}

pub fn realtime_us() -> u64 {
    clock(CLOCK_REALTIME)
}
pub fn monotonic_us() -> u64 {
    clock(CLOCK_MONOTONIC)
}
pub fn boottime_us() -> u64 {
    clock(CLOCK_BOOTTIME)
}

pub fn init_tz() {
    unsafe { tzset() };
}

pub fn local_tm(sec: i64) -> Tm {
    let mut tm = Tm::zeroed();
    unsafe { localtime_r(&sec, &mut tm) };
    tm
}

pub fn utc_tm(sec: i64) -> Tm {
    let mut tm = Tm::zeroed();
    unsafe { gmtime_r(&sec, &mut tm) };
    tm
}

/// 把本地时间字段转成 epoch 秒；utc=true 时按 UTC 解释。
pub fn tm_to_epoch(mut tm: Tm, utc: bool) -> i64 {
    unsafe {
        if utc {
            timegm(&mut tm)
        } else {
            tm.tm_isdst = -1;
            mktime(&mut tm)
        }
    }
}

pub fn is_tty(fd: i32) -> bool {
    unsafe { isatty(fd) == 1 }
}

pub fn send_signal(pid: i32, sig: i32) -> io::Result<()> {
    if unsafe { kill(pid, sig) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn is_root() -> bool {
    unsafe { geteuid() == 0 }
}

pub fn euid() -> u32 {
    unsafe { geteuid() }
}

/// 返回 (文件系统总字节数, 非特权可用字节数)。
pub fn fs_space(path: &Path) -> Option<(u64, u64)> {
    let c = CString::new(path.as_os_str().to_string_lossy().as_bytes()).ok()?;
    let mut buf = [0u64; 32];
    if unsafe { statvfs(c.as_ptr(), buf.as_mut_ptr()) } != 0 {
        return None;
    }
    // f_bsize, f_frsize, f_blocks, f_bfree, f_bavail
    let frsize = buf[1].max(1);
    Some((buf[2].saturating_mul(frsize), buf[4].saturating_mul(frsize)))
}

pub fn get_xattr(path: &str, name: &str) -> Option<Vec<u8>> {
    let p = CString::new(path).ok()?;
    let n = CString::new(name).ok()?;
    let mut buf = vec![0u8; 256];
    let r = unsafe { getxattr(p.as_ptr(), n.as_ptr(), buf.as_mut_ptr() as *mut c_void, buf.len()) };
    if r < 0 {
        return None;
    }
    buf.truncate(r as usize);
    Some(buf)
}

pub fn chown_path(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let c = CString::new(path.as_os_str().to_string_lossy().as_bytes())
        .map_err(|_| io::Error::other("bad path"))?;
    if unsafe { chown(c.as_ptr(), uid, gid) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn fchown_file(f: &File, uid: u32, gid: u32) -> io::Result<()> {
    if unsafe { fchown(f.as_raw_fd(), uid, gid) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// 只读内存映射。
pub struct Mmap {
    ptr: *const u8,
    len: usize,
}

unsafe impl Send for Mmap {}
unsafe impl Sync for Mmap {}

impl Mmap {
    pub fn map(file: &File, len: usize) -> io::Result<Mmap> {
        if len == 0 {
            return Err(io::Error::other("empty file"));
        }
        // PROT_READ=1, MAP_SHARED=1
        let p = unsafe { mmap(std::ptr::null_mut(), len, 1, 1, file.as_raw_fd(), 0) };
        if p as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Mmap { ptr: p as *const u8, len })
    }
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for Mmap {
    fn drop(&mut self) {
        unsafe { munmap(self.ptr as *mut c_void, self.len) };
    }
}
