//! systemd-journald —— 纯 Rust 实现，使用 systemd 原生 journal 文件格式。

#[cfg(target_os = "linux")]
fn main() {
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("systemd-journald (journald-rs {})", env!("CARGO_PKG_VERSION"));
        return;
    }
    journald::daemon::run();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("systemd-journald is only supported on Linux");
    std::process::exit(1);
}
