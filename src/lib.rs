//! minijournal: 极简 systemd-journald 替代实现的核心库。
//!
//! 仅依赖 Rust 标准库。守护进程与查询工具分别位于 src/bin/ 下。

pub mod journal;
pub mod protocol;
pub mod util;
