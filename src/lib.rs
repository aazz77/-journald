//! journald：纯 Rust 实现的 systemd-journald 与 journalctl，使用 systemd 原生 journal 文件格式。

pub mod config;
pub mod control;
pub mod daemon;
pub mod format;
pub mod journal;
pub mod meta;
pub mod output;
pub mod protocol;
pub mod reader;
pub mod siphash;
pub mod sock;
pub mod storage;
pub mod sys;
pub mod util;
pub mod vacuum;
pub mod verify;
pub mod writer;
