# journald

用 Rust 实现的 `systemd-journald` 与 `journalctl` 替代品,使用 **systemd 原生日志文件格式**(`LPKSHHRH`),
可与真实 systemd 工具互相读写。

## 功能
- 日志格式:KEYED_HASH(siphash24)、COMPACT、可读 LZ4/ZSTD/XZ 压缩对象、归档/轮转、seqnum 连续性
- 守护进程:native socket(SCM_CREDENTIALS/memfd)、/dev/log、stdout 流、/dev/kmsg、varlink(Rotate/Flush/Synchronize…)、
  信号(SIGHUP/USR1/USR2)、sd_notify、socket activation
- 存储:volatile/persistent/auto/none、SplitMode=uid、大小/时间/文件数 vacuum、flush 迁移、限速、转发(syslog/kmsg/console)
- journalctl:匹配/析取(`+`)、-u/-t/-k/-b、--since/--until、-g、游标、-f、-n/-r、
  输出模式(short*/verbose/export/json*/cat/with-unit)、-F/-N、--list-boots、--disk-usage、
  --vacuum-*、--verify、--header、--rotate/--flush/--sync、--new-id128、分页器

## 构建与安装
    cargo build --release
    install -m755 target/release/systemd-journald /usr/lib/systemd/systemd-journald
    install -m755 target/release/journalctl /usr/bin/journalctl
    cp dist/*.service dist/*.socket /etc/systemd/system/
    cp dist/journald.conf /etc/systemd/journald.conf
    systemctl daemon-reload && systemctl restart systemd-journald

## 测试
    cargo test

## 已知限制
- 未实现:fd-store、audit、wall、FSS(密封)、message catalog
- 文件头为 256 字节,真实 journalctl `--verify` 通过,但会提示 "rotate suggested"
- 吞吐约 9k msg/s;每个 socket 一个线程
- musl 静态构建未在本环境验证
