//! minijournald —— 极简 journald 替代守护进程（仅 Linux）。
//!
//! 接管：
//!   /run/systemd/journal/socket   journal native 协议（含 memfd 大日志）
//!   /dev/log                      syslog RFC3164/5424
//!   /run/systemd/journal/stdout   服务 stdout/stderr 流
//!   /dev/kmsg                     内核日志

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("minijournald 仅支持 Linux");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    daemon::run();
}

#[cfg(target_os = "linux")]
mod daemon {
    use minijournal::journal::{Entry, JournalWriter, DEFAULT_MAX_FILE_SIZE};
    use minijournal::protocol::{self, Cred, RawMessage};
    use minijournal::util;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, BufRead, BufReader, Read};
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::fs::{symlink, FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixDatagram, UnixListener};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    const RUN_DIR: &str = "/run/systemd/journal";
    const NATIVE_SOCKET: &str = "/run/systemd/journal/socket";
    const DEVLOG_SOCKET: &str = "/run/systemd/journal/dev-log";
    const STDOUT_SOCKET: &str = "/run/systemd/journal/stdout";
    const SYSLOG_SOCKET: &str = "/run/systemd/journal/syslog";
    const DEV_LOG: &str = "/dev/log";

    // ---- recvmsg / SCM_RIGHTS 最小 FFI，用于接收 sd_journal_send 的 memfd ----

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

    extern "C" {
        fn recvmsg(fd: i32, msg: *mut Msghdr, flags: i32) -> isize;
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const c_void, optlen: u32) -> i32;
        fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut c_void, optlen: *mut u32) -> i32;
    }

    const SOL_SOCKET: i32 = 1;
    const SO_PASSCRED: i32 = 16;
    const SCM_CREDENTIALS: i32 = 2;
    const SO_PEERCRED: i32 = 17;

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
            eprintln!("minijournald: SO_PASSCRED 设置失败: {}", io::Error::last_os_error());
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
        let align = std::mem::align_of::<Cmsghdr>();
        let cmsg_size = std::mem::size_of::<Cmsghdr>() + max_fds * std::mem::size_of::<RawFd>();
        let mut control = vec![0u8; align_up(cmsg_size, align) * 2];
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
                        // SCM_RIGHTS = 1
                        1 => {
                            let count =
                                (cmsg_len - header_size) / std::mem::size_of::<RawFd>();
                            for i in 0..count {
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
            eprintln!("minijournald: 写入失败: {}", err);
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

    fn peer_cred(socket: &UnixDatagram) -> Cred {
        peer_cred_fd(socket.as_raw_fd())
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

    fn choose_journal_dir(machine_hex: &str) -> PathBuf {
        let persistent = Path::new("/var/log/journal").join(machine_hex);
        if fs::create_dir_all(&persistent).is_ok() && writable(&persistent) {
            return persistent;
        }
        let volatile = Path::new("/run/log/journal").join(machine_hex);
        let _ = fs::create_dir_all(&volatile);
        volatile
    }

    // ---- 各接收循环 ----

    fn native_loop(socket: UnixDatagram, shared: Arc<Shared>) {
        let mut buf = vec![0u8; 128 * 1024];
        loop {
            match recv_with_fds(socket.as_raw_fd(), &mut buf, 2) {
                Ok(received) => {
                    let cred = received.cred.unwrap_or_else(|| peer_cred(&socket));
                    let payload = if received.data.is_empty() && received.fds.len() == 1 {
                        // memfd：读取整个文件内容作为 native 协议负载
                        let mut file = unsafe { File::from_raw_fd(received.fds[0]) };
                        let mut content = Vec::new();
                        if let Err(err) = file.read_to_end(&mut content) {
                            eprintln!("minijournald: 读取 memfd 失败: {}", err);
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
                    eprintln!("minijournald: native socket 接收错误: {}", err);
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
                    let cred = received.cred.unwrap_or_default();
                    let text = String::from_utf8_lossy(&received.data);
                    for line in text.lines() {
                        if let Some(msg) = protocol::parse_syslog(line) {
                            ingest(&shared, msg, cred, transport);
                        }
                    }
                }
                Err(err) => {
                    eprintln!("minijournald: {} 接收错误: {}", transport, err);
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    fn stdout_loop(listener: UnixListener, shared: Arc<Shared>) {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let shared = shared.clone();
                    thread::spawn(move || {
                        let cred = peer_cred_fd(stream.as_raw_fd());
                        let mut reader = BufReader::new(stream);
                        let mut line = String::new();
                        loop {
                            line.clear();
                            match reader.read_line(&mut line) {
                                Ok(0) => break,
                                Ok(_) => {
                                    let msg = protocol::parse_stdout(&line);
                                    ingest(&shared, msg, cred, "stdout");
                                }
                                Err(err) => {
                                    eprintln!("minijournald: stdout 读取错误: {}", err);
                                    break;
                                }
                            }
                        }
                    });
                }
                Err(err) => {
                    eprintln!("minijournald: stdout accept 错误: {}", err);
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    fn kmsg_loop(shared: Arc<Shared>) {
        let file = match File::open("/dev/kmsg") {
            Ok(file) => file,
            Err(err) => {
                eprintln!("minijournald: 无法打开 /dev/kmsg: {}（内核日志不可用）", err);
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
                    eprintln!("minijournald: /dev/kmsg 读取错误: {}", err);
                    break;
                }
            }
        }
    }

    pub fn run() {
        let machine_id = util::read_hex_id("/etc/machine-id");
        let boot_id = util::read_hex_id("/proc/sys/kernel/random/boot_id");
        let machine_hex = protocol::bytes_to_hex(&machine_id);
        let boot_hex = protocol::bytes_to_hex(&boot_id);
        let journal_dir = choose_journal_dir(&machine_hex);

        let writer = JournalWriter::open(
            &journal_dir,
            "system",
            DEFAULT_MAX_FILE_SIZE,
            7,
            boot_id,
            machine_id,
        )
        .unwrap_or_else(|err| panic!("无法打开 journal 目录 {}: {}", journal_dir.display(), err));

        let shared = Arc::new(Shared {
            writer: Mutex::new(writer),
            limiter: Mutex::new(Limiter::new()),
            boot_hex,
            machine_hex,
            hostname: protocol::hostname(),
            verbose: std::env::var("MINIJOURNALD_VERBOSE").is_ok(),
        });

        let _ = fs::create_dir_all(RUN_DIR);
        let _ = set_mode(Path::new(RUN_DIR), 0o755);
        remove_stale(STDOUT_SOCKET);

        if let Ok(socket) = bind_dgram(NATIVE_SOCKET) {
            let shared = shared.clone();
            thread::spawn(move || native_loop(socket, shared));
        } else {
            eprintln!("minijournald: 无法绑定 native socket");
        }

        let mut devlog_paths = vec![DEVLOG_SOCKET];
        match symlink(DEVLOG_SOCKET, DEV_LOG) {
            Ok(()) => {}
            Err(err) => {
                eprintln!("minijournald: 无法创建 /dev/log 符号链接: {}", err);
                devlog_paths.push(DEV_LOG);
            }
        }
        for path in devlog_paths {
            match bind_dgram(path) {
                Ok(socket) => {
                    let shared = shared.clone();
                    thread::spawn(move || datagram_text_loop(socket, "syslog", shared));
                }
                Err(err) => eprintln!("minijournald: 无法绑定 {}: {}", path, err),
            }
        }

        if let Ok(socket) = bind_dgram(SYSLOG_SOCKET) {
            let shared = shared.clone();
            thread::spawn(move || datagram_text_loop(socket, "syslog-forward", shared));
        }

        match UnixListener::bind(STDOUT_SOCKET) {
            Ok(listener) => {
                let _ = set_mode(Path::new(STDOUT_SOCKET), 0o666);
                let shared = shared.clone();
                thread::spawn(move || stdout_loop(listener, shared));
            }
            Err(err) => eprintln!("minijournald: 无法绑定 stdout socket: {}", err),
        }

        let kmsg_shared = shared.clone();
        thread::spawn(move || kmsg_loop(kmsg_shared));

        let sync_shared = shared.clone();
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(1));
            if let Err(err) = sync_shared.writer.lock().unwrap().sync() {
                eprintln!("minijournald: journal 同步失败: {}", err);
            }
        });

        let mut startup = RawMessage::new(6);
        startup.set("SYSLOG_IDENTIFIER", "minijournald");
        startup.set(
            "MESSAGE",
            &format!("minijournald 已启动，journal 目录: {}", journal_dir.display()),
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

        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }
}
