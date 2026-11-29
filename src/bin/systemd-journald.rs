//! systemd-journald —— 可直接替换原二进制的极简实现（仅 Linux）。
//!
//! 兼容点：
//!   - 接受 systemd socket activation 传来的 LISTEN_FDS（native datagram、
//!     stdout stream、/dev/log），不重复 bind
//!   - 向 NOTIFY_SOCKET 发送 READY=1，满足 Type=notify-reload
//!   - SIGHUP 时重新发送 READY=1
//!   - 手工启动时若无 LISTEN_FDS，仍可自行 bind 上述 socket

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("systemd-journald (minijournal) 仅支持 Linux");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("minijournal drop-in systemd-journald 0.2.0");
        return;
    }
    daemon::run();
}

#[cfg(target_os = "linux")]
mod daemon {
    use minijournal::journal::{Entry, JournalWriter, DEFAULT_MAX_FILE_SIZE};
    use minijournal::protocol::{self, Cred, RawMessage};
    use minijournal::util;
    use std::collections::HashMap;
    use std::env;
    use std::ffi::c_void;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::fs::{symlink, FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    const RUN_DIR: &str = "/run/systemd/journal";
    const NATIVE_SOCKET: &str = "/run/systemd/journal/socket";
    const DEVLOG_SOCKET: &str = "/run/systemd/journal/dev-log";
    const STDOUT_SOCKET: &str = "/run/systemd/journal/stdout";
    const SYSLOG_SOCKET: &str = "/run/systemd/journal/syslog";
    const DEV_LOG: &str = "/dev/log";

    const AF_UNIX: u16 = 1;
    const SOL_SOCKET: i32 = 1;
    const SO_TYPE: i32 = 3;
    const SO_PASSCRED: i32 = 16;
    const SO_PEERCRED: i32 = 17;
    const SCM_CREDENTIALS: i32 = 2;
    const SOCK_STREAM: i32 = 1;
    const SOCK_DGRAM: i32 = 2;
    const SIGHUP: i32 = 1;
    const SIGTERM: i32 = 15;
    const DEBUG_LOG: &str = "/run/log/journal/minijournal-debug.log";

    // ---- 最小 FFI ----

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
        fn sendto(
            fd: i32,
            buf: *const c_void,
            len: usize,
            flags: i32,
            addr: *const c_void,
            addrlen: u32,
        ) -> isize;
        fn setsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *const c_void,
            optlen: u32,
        ) -> i32;
        fn getsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *mut c_void,
            optlen: *mut u32,
        ) -> i32;
        fn getsockname(fd: i32, addr: *mut c_void, addrlen: *mut u32) -> i32;
        fn close(fd: i32) -> i32;
        fn signal(sig: i32, handler: usize) -> usize;
    }

    static RELOAD: AtomicBool = AtomicBool::new(false);
    static STOP: AtomicBool = AtomicBool::new(false);
    static NO_CRED_WARNED: AtomicBool = AtomicBool::new(false);

    extern "C" fn reload_handler(_: i32) {
        RELOAD.store(true, Ordering::SeqCst);
    }

    extern "C" fn stop_handler(_: i32) {
        STOP.store(true, Ordering::SeqCst);
    }

    fn trace(msg: &str) {
        let line = format!("{} {}\n", util::format_time(util::now_us()), msg);
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(DEBUG_LOG) {
            let _ = file.write_all(line.as_bytes());
        }
    }

    /// unit 里 StandardError=null，stderr 会被丢弃；同时写一份到诊断文件。
    fn diag(msg: &str) {
        eprintln!("systemd-journald: {}", msg);
        trace(msg);
    }

    /// sd_notify：支持 pathname 与 abstract 两种 NOTIFY_SOCKET。
    fn notify(status: &str) -> io::Result<()> {
        let name = match env::var("NOTIFY_SOCKET") {
            Ok(name) => name,
            Err(_) => return Ok(()), // 非 systemd 环境下静默跳过
        };
        let socket = UnixDatagram::unbound()?;
        let mut addr = SockaddrUn {
            sun_family: AF_UNIX,
            sun_path: [0; 108],
        };
        let addr_len = if let Some(abstract_name) = name.strip_prefix('@') {
            let bytes = abstract_name.as_bytes();
            if bytes.len() > 106 {
                return Err(io::Error::other("NOTIFY_SOCKET 名称过长"));
            }
            addr.sun_path[1..1 + bytes.len()].copy_from_slice(bytes);
            2 + 1 + bytes.len()
        } else {
            let bytes = name.as_bytes();
            if bytes.len() > 107 {
                return Err(io::Error::other("NOTIFY_SOCKET 路径过长"));
            }
            addr.sun_path[..bytes.len()].copy_from_slice(bytes);
            2 + bytes.len() + 1
        };
        let payload = status.as_bytes();
        let n = unsafe {
            sendto(
                socket.as_raw_fd(),
                payload.as_ptr() as *const c_void,
                payload.len(),
                0,
                &addr as *const SockaddrUn as *const c_void,
                addr_len as u32,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// 多次重发 READY=1，并在开启 watchdog 时定期 ping。
    fn notify_loop() {
        for delay in [0u64, 200, 1000, 3000, 10000] {
            if delay > 0 {
                thread::sleep(Duration::from_millis(delay));
            }
            match notify("READY=1\n") {
                Ok(()) => trace("READY=1 已发送"),
                Err(err) => trace(&format!("READY=1 发送失败: {}", err)),
            }
        }
        if let Some(usec) = env::var("WATCHDOG_USEC")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| *v > 0)
        {
            let period = Duration::from_micros(usec / 2);
            loop {
                thread::sleep(period);
                let _ = notify("WATCHDOG=1\n");
            }
        }
    }

    /// systemd 通过 LISTEN_PID/LISTEN_FDS 传递已绑定好的 fd（从 3 开始）。
    fn listen_fds() -> Vec<RawFd> {
        let (pid, count) = match (env::var("LISTEN_PID"), env::var("LISTEN_FDS")) {
            (Ok(p), Ok(c)) => (p, c),
            _ => return Vec::new(),
        };
        if pid.parse::<u32>().ok() != Some(std::process::id()) {
            return Vec::new();
        }
        let count = match count.parse::<usize>() {
            Ok(count) => count,
            Err(_) => return Vec::new(),
        };
        (0..count).map(|i| (3 + i) as RawFd).collect()
    }

    fn socket_info(fd: RawFd) -> Option<(String, i32)> {
        let mut kind: i32 = 0;
        let mut kind_len = std::mem::size_of::<i32>() as u32;
        if unsafe {
            getsockopt(
                fd,
                SOL_SOCKET,
                SO_TYPE,
                &mut kind as *mut i32 as *mut c_void,
                &mut kind_len,
            )
        } != 0
        {
            return None;
        }
        let mut addr = SockaddrUn {
            sun_family: 0,
            sun_path: [0; 108],
        };
        let mut addr_len = std::mem::size_of::<SockaddrUn>() as u32;
        if unsafe {
            getsockname(
                fd,
                &mut addr as *mut SockaddrUn as *mut c_void,
                &mut addr_len,
            )
        } != 0
            || addr.sun_family != AF_UNIX
        {
            return None;
        }
        if addr.sun_path[0] == 0 {
            let end = addr.sun_path[1..].iter().position(|&b| b == 0).map(|p| p + 1).unwrap_or(108);
            return Some((format!("@{}", String::from_utf8_lossy(&addr.sun_path[1..end])), kind));
        }
        let end = addr.sun_path.iter().position(|&b| b == 0).unwrap_or(108);
        Some((String::from_utf8_lossy(&addr.sun_path[..end]).into_owned(), kind))
    }

    fn enable_passcred(fd: RawFd) {
        let one: i32 = 1;
        let ret = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_PASSCRED,
                &one as *const i32 as *const c_void,
                std::mem::size_of::<i32>() as u32,
            )
        };
        if ret != 0 {
            diag(&format!("SO_PASSCRED 设置失败: {}", io::Error::last_os_error()));
        }
    }

    fn peer_cred_fd(fd: RawFd) -> Cred {
        let mut raw = UCred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<UCred>() as u32;
        let ret = unsafe {
            getsockopt(
                fd,
                SOL_SOCKET,
                SO_PEERCRED,
                &mut raw as *mut UCred as *mut c_void,
                &mut len,
            )
        };
        if ret == 0 && len as usize >= std::mem::size_of::<UCred>() {
            Cred {
                pid: raw.pid as u32,
                uid: raw.uid,
                gid: raw.gid,
            }
        } else {
            Cred::default()
        }
    }

    fn align_up(n: usize, align: usize) -> usize {
        (n + align - 1) & !(align - 1)
    }

    struct Received {
        data: Vec<u8>,
        fds: Vec<RawFd>,
        cred: Option<Cred>,
    }

    fn recv_with_fds(fd: RawFd, buf: &mut [u8], max_fds: usize) -> io::Result<Received> {
        // 控制缓冲区要同时容纳 SCM_CREDENTIALS 与 SCM_RIGHTS，留足余量避免 MSG_CTRUNC。
        let align = std::mem::align_of::<Cmsghdr>();
        let mut control = vec![0u8; 1024];
        let mut iov = Iovec {
            iov_base: buf.as_mut_ptr() as *mut c_void,
            iov_len: buf.len(),
        };
        let mut msg = Msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: control.as_mut_ptr() as *mut c_void,
            msg_controllen: control.len(),
            msg_flags: 0,
        };

        let n = unsafe { recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let len = n as usize;
        let mut fds = Vec::new();
        let mut cred = None;
        unsafe {
            let mut ptr = msg.msg_control as *const u8;
            let end = (msg.msg_control as *const u8).add(msg.msg_controllen);
            let header_size = std::mem::size_of::<Cmsghdr>();
            while ptr.add(header_size) <= end {
                let cmsg = ptr as *const Cmsghdr;
                let cmsg_len = (*cmsg).cmsg_len;
                if cmsg_len < header_size {
                    break;
                }
                if (*cmsg).cmsg_level == SOL_SOCKET {
                    let data_ptr = ptr.add(header_size);
                    match (*cmsg).cmsg_type {
                        1 => {
                            let count =
                                (cmsg_len - header_size) / std::mem::size_of::<RawFd>();
                            for i in 0..count.min(max_fds) {
                                fds.push(*(data_ptr as *const RawFd).add(i));
                            }
                        }
                        SCM_CREDENTIALS => {
                            if cmsg_len - header_size >= std::mem::size_of::<UCred>() {
                                let raw = *(data_ptr as *const UCred);
                                cred = Some(Cred {
                                    pid: raw.pid as u32,
                                    uid: raw.uid,
                                    gid: raw.gid,
                                });
                            }
                        }
                        _ => {}
                    }
                }
                let step = align_up(cmsg_len, align);
                if step == 0 {
                    break;
                }
                ptr = ptr.add(step);
            }
        }
        Ok(Received {
            data: buf[..len].to_vec(),
            fds,
            cred,
        })
    }

    // ---- 共享状态 ----

    struct Limiter {
        map: HashMap<u32, (Instant, u32)>,
        last_clean: Instant,
    }

    impl Limiter {
        fn new() -> Self {
            Limiter {
                map: HashMap::new(),
                last_clean: Instant::now(),
            }
        }

        fn allow(&mut self, pid: u32, now: Instant, max: u32) -> bool {
            if now.duration_since(self.last_clean).as_secs() > 60 {
                self.map.retain(|_, v| now.duration_since(v.0).as_secs() < 10);
                self.last_clean = now;
            }
            let slot = self.map.entry(pid).or_insert((now, 0));
            if now.duration_since(slot.0).as_secs() >= 1 {
                *slot = (now, 0);
            }
            if slot.1 >= max {
                false
            } else {
                slot.1 += 1;
                true
            }
        }
    }

    struct Shared {
        writer: Mutex<JournalWriter>,
        limiter: Mutex<Limiter>,
        boot_hex: String,
        machine_hex: String,
        hostname: String,
        verbose: bool,
    }

    fn ingest(shared: &Shared, mut msg: RawMessage, cred: Cred, transport: &str) {
        if !shared.limiter.lock().unwrap().allow(cred.pid, Instant::now(), 1000) {
            return;
        }
        protocol::sanitize(
            &mut msg,
            cred,
            transport,
            &shared.boot_hex,
            &shared.machine_hex,
            &shared.hostname,
        );
        let mut entry = Entry::new(msg.priority, cred.pid, cred.uid, cred.gid);
        entry.fields = msg.fields;
        if let Err(err) = shared.writer.lock().unwrap().write(&mut entry) {
            diag(&format!("写入失败: {}", err));
            return;
        }
        if shared.verbose {
            println!(
                "{} {:<7} [{}] {}",
                util::format_time(entry.realtime_us),
                util::prio_label(entry.priority),
                entry.tag(),
                entry.message()
            );
        }
    }

    // ---- socket 准备 ----

    fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }

    fn remove_stale(path: &str) {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_socket() || meta.file_type().is_symlink() {
                let _ = fs::remove_file(path);
            }
        }
    }

    fn bind_dgram(path: &str) -> io::Result<UnixDatagram> {
        remove_stale(path);
        let socket = UnixDatagram::bind(path)?;
        set_mode(Path::new(path), 0o666)?;
        enable_passcred(socket.as_raw_fd());
        Ok(socket)
    }

    fn writable(dir: &Path) -> bool {
        let probe = dir.join(".minijournal-probe");
        match OpenOptions::new().write(true).create(true).truncate(true).open(&probe) {
            Ok(_) => {
                let _ = fs::remove_file(probe);
                true
            }
            Err(_) => false,
        }
    }

    /// 绝不写进 /var/log/journal/<machine-id>/system.journal：那是原 journald 的
    /// 文件，写入自定义格式会让原进程判定为损坏并重命名，且原 journalctl 也读不了。
    fn choose_journal_dir(machine_hex: &str) -> PathBuf {
        let persistent = Path::new("/var/log/minijournal").join(machine_hex);
        if fs::create_dir_all(&persistent).is_ok() && writable(&persistent) {
            return persistent;
        }
        let volatile = Path::new("/run/log/minijournal").join(machine_hex);
        let _ = fs::create_dir_all(&volatile);
        volatile
    }

    // ---- 各接收循环 ----

    fn native_loop(socket: UnixDatagram, shared: Arc<Shared>) {
        let mut buf = vec![0u8; 128 * 1024];
        loop {
            match recv_with_fds(socket.as_raw_fd(), &mut buf, 2) {
                Ok(received) => {
                    let cred = received
                        .cred
                        .unwrap_or_else(|| peer_cred_fd(socket.as_raw_fd()));
                    let payload = if received.data.is_empty() && received.fds.len() == 1 {
                        let mut file = unsafe { File::from_raw_fd(received.fds[0]) };
                        let mut content = Vec::new();
                        if let Err(err) = file.read_to_end(&mut content) {
                            diag(&format!("读取 memfd 失败: {}", err));
                        }
                        content
                    } else {
                        for fd in received.fds {
                            drop(unsafe { File::from_raw_fd(fd) });
                        }
                        received.data
                    };
                    if payload.is_empty() {
                        continue;
                    }
                    if let Some(msg) = protocol::parse_native(&payload) {
                        ingest(&shared, msg, cred, "journal");
                    }
                }
                Err(err) => {
                    diag(&format!("native socket 接收错误: {}", err));
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    fn datagram_text_loop(socket: UnixDatagram, transport: &'static str, shared: Arc<Shared>) {
        let mut buf = vec![0u8; 128 * 1024];
        loop {
            match recv_with_fds(socket.as_raw_fd(), &mut buf, 2) {
                Ok(received) => {
                    for fd in received.fds {
                        drop(unsafe { File::from_raw_fd(fd) });
                    }
                    let cred = received.cred.unwrap_or_else(|| {
                        if !NO_CRED_WARNED.swap(true, Ordering::SeqCst) {
                            diag(&format!("{} 首条消息未携带 SCM_CREDENTIALS，发送者 PID 记为 0", transport));
                        }
                        Cred::default()
                    });
                    let text = String::from_utf8_lossy(&received.data);
                    for line in text.lines() {
                        if let Some(msg) = protocol::parse_syslog(line) {
                            ingest(&shared, msg, cred, transport);
                        }
                    }
                }
                Err(err) => {
                    diag(&format!("{} 接收错误: {}", transport, err));
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    fn stdout_stream_loop(stream: UnixStream, shared: Arc<Shared>) {
        let cred = peer_cred_fd(stream.as_raw_fd());
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => ingest(&shared, protocol::parse_stdout(&line), cred, "stdout"),
                Err(err) => {
                    diag(&format!("stdout 读取错误: {}", err));
                    break;
                }
            }
        }
    }

    fn stdout_listener_loop(listener: UnixListener, shared: Arc<Shared>) {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let shared = shared.clone();
                    thread::spawn(move || stdout_stream_loop(stream, shared));
                }
                Err(err) => {
                    diag(&format!("stdout accept 错误: {}", err));
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    fn kmsg_loop(shared: Arc<Shared>) {
        let file = match File::open("/dev/kmsg") {
            Ok(file) => file,
            Err(err) => {
                diag(&format!("无法打开 /dev/kmsg: {}（内核日志不可用）", err));
                return;
            }
        };
        for line in BufReader::new(file).lines() {
            match line {
                Ok(line) => {
                    if let Some(msg) = protocol::parse_kmsg(&line) {
                        ingest(&shared, msg, Cred::default(), "kernel");
                    }
                }
                Err(err) => {
                    diag(&format!("/dev/kmsg 读取错误: {}", err));
                    break;
                }
            }
        }
    }

    pub fn run() {
        unsafe {
            signal(SIGHUP, reload_handler as *const () as usize);
            signal(SIGTERM, stop_handler as *const () as usize);
        }
        let _ = fs::create_dir_all("/run/log/journal");
        trace("systemd-journald(minijournal) 启动");

        let machine_id = util::read_hex_id("/etc/machine-id");
        let boot_id = util::read_hex_id("/proc/sys/kernel/random/boot_id");
        let machine_hex = protocol::bytes_to_hex(&machine_id);
        let boot_hex = protocol::bytes_to_hex(&boot_id);
        let journal_dir = choose_journal_dir(&machine_hex);
        trace(&format!("machine_id={} boot_id={} journal_dir={}", machine_hex, boot_hex, journal_dir.display()));

        let writer = match JournalWriter::open(
            &journal_dir,
            "system",
            DEFAULT_MAX_FILE_SIZE,
            7,
            boot_id,
            machine_id,
        ) {
            Ok(writer) => writer,
            Err(err) => {
                diag(&format!("无法打开 journal 目录 {}: {}", journal_dir.display(), err));
                std::process::exit(1);
            }
        };

        let shared = Arc::new(Shared {
            writer: Mutex::new(writer),
            limiter: Mutex::new(Limiter::new()),
            boot_hex,
            machine_hex,
            hostname: protocol::hostname(),
            verbose: env::var("MINIJOURNALD_VERBOSE").is_ok(),
        });

        let _ = fs::create_dir_all(RUN_DIR);
        let _ = set_mode(Path::new(RUN_DIR), 0o755);

        // 1) 优先接管 systemd socket activation 传来的 fd
        let fds = listen_fds();
        trace(&format!("LISTEN_FDS 数量: {}, NOTIFY_SOCKET: {:?}", fds.len(), env::var("NOTIFY_SOCKET").ok()));
        thread::spawn(notify_loop);

        let mut native = None;
        let mut stdout_listener = None;
        let mut syslog_sockets = Vec::new();
        let mut extra_streams = Vec::new();

        for fd in fds {
            match socket_info(fd) {
                Some((ref path, SOCK_DGRAM)) if path == NATIVE_SOCKET => {
                    trace(&format!("接管 native socket fd={}", fd));
                    enable_passcred(fd);
                    native = Some(unsafe { UnixDatagram::from_raw_fd(fd) });
                }
                Some((ref path, SOCK_STREAM)) if path == STDOUT_SOCKET => {
                    trace(&format!("接管 stdout listener fd={}", fd));
                    stdout_listener = Some(unsafe { UnixListener::from_raw_fd(fd) });
                }
                Some((ref path, SOCK_DGRAM)) if path == DEV_LOG || path == DEVLOG_SOCKET => {
                    trace(&format!("接管 syslog socket fd={} path={}", fd, path));
                    enable_passcred(fd);
                    syslog_sockets.push(unsafe { UnixDatagram::from_raw_fd(fd) });
                }
                // fd store 保留的服务 stdout 连接：路径通常为空
                Some((ref path, SOCK_STREAM)) => {
                    trace(&format!("接管 fd store stdout 流 fd={} path={:?}", fd, path));
                    extra_streams.push(unsafe { UnixStream::from_raw_fd(fd) });
                }
                other => {
                    trace(&format!("关闭未识别的 activation fd={} info={:?}", fd, other));
                    unsafe { close(fd) };
                }
            }
        }

        // 2) 手工启动时补齐未通过 activation 提供的 socket
        if native.is_none() {
            match bind_dgram(NATIVE_SOCKET) {
                Ok(socket) => native = Some(socket),
                Err(err) => diag(&format!("无法绑定 native socket: {}", err)),
            }
        }
        if let Some(socket) = native {
            let shared = shared.clone();
            thread::spawn(move || native_loop(socket, shared));
        }

        if syslog_sockets.is_empty() {
            let mut paths = vec![DEVLOG_SOCKET];
            match symlink(DEVLOG_SOCKET, DEV_LOG) {
                Ok(()) => {}
                Err(err) => {
                    diag(&format!("无法创建 /dev/log 符号链接: {}", err));
                    paths.push(DEV_LOG);
                }
            }
            for path in paths {
                match bind_dgram(path) {
                    Ok(socket) => syslog_sockets.push(socket),
                    Err(err) => diag(&format!("无法绑定 {}: {}", path, err)),
                }
            }
        }
        for socket in syslog_sockets {
            let shared = shared.clone();
            thread::spawn(move || datagram_text_loop(socket, "syslog", shared));
        }

        if let Ok(socket) = bind_dgram(SYSLOG_SOCKET) {
            let shared = shared.clone();
            thread::spawn(move || datagram_text_loop(socket, "syslog-forward", shared));
        }

        if stdout_listener.is_none() {
            remove_stale(STDOUT_SOCKET);
            match UnixListener::bind(STDOUT_SOCKET) {
                Ok(listener) => {
                    let _ = set_mode(Path::new(STDOUT_SOCKET), 0o666);
                    stdout_listener = Some(listener);
                }
                Err(err) => diag(&format!("无法绑定 stdout socket: {}", err)),
            }
        }
        if let Some(listener) = stdout_listener {
            let shared = shared.clone();
            thread::spawn(move || stdout_listener_loop(listener, shared));
        }
        for stream in extra_streams {
            let shared = shared.clone();
            thread::spawn(move || stdout_stream_loop(stream, shared));
        }

        let kmsg_shared = shared.clone();
        thread::spawn(move || kmsg_loop(kmsg_shared));

        let sync_shared = shared.clone();
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(1));
            if let Err(err) = sync_shared.writer.lock().unwrap().sync() {
                diag(&format!("journal 同步失败: {}", err));
            }
        });

        let mut startup = RawMessage::new(6);
        startup.set("SYSLOG_IDENTIFIER", "systemd-journald");
        startup.set(
            "MESSAGE",
            &format!("minijournal 已启动，journal 目录: {}", journal_dir.display()),
        );
        ingest(
            &shared,
            startup,
            Cred {
                pid: std::process::id(),
                uid: 0,
                gid: 0,
            },
            "internal",
        );

        // Type=notify-reload 要求就绪信号（notify_loop 会重发）
        match notify("READY=1\n") {
            Ok(()) => trace("启动就绪信号已发送"),
            Err(err) => trace(&format!("启动就绪信号发送失败: {}", err)),
        }
        trace("所有日志源已启动，进入主循环");

        loop {
            if STOP.load(Ordering::SeqCst) {
                let _ = notify("STOPPING=1\n");
                trace("收到 SIGTERM，正常退出");
                break;
            }
            if RELOAD.swap(false, Ordering::SeqCst) {
                match notify("READY=1\n") {
                    Ok(()) => trace("reload 后重新就绪"),
                    Err(err) => trace(&format!("reload 就绪信号失败: {}", err)),
                }
            }
            thread::sleep(Duration::from_millis(200));
        }
    }
}
