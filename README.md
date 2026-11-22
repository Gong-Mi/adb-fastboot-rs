# adb-fastboot-rs

100% 纯 Rust 实现的 Android Debug Bridge (ADB) 与 Fastboot 协议库及命令行工具套件。

针对 Termux / Android 原生环境与交叉编译场景设计，零 C/C++ FFI 依赖、零 `libusb` / `abseil` / `protobuf` C 库依赖，天然支持 64K 页大小与 Termux / Android 系统。

## 📦 Workspace 架构设计

```text
adb-fastboot-rs/
├── Cargo.toml
├── crates/
│   ├── adb-protocol/              # Pure Rust ADB Wire 协议编解码 crate
│   │   ├── src/header.rs          # 24-byte 消息头组包/解包、Magic 校验与 Checksum 算子
│   │   ├── src/shell_v2.rs        # Shell v2 多路复用帧解析 (stdout/stderr/exit_code)
│   │   ├── src/sync.rs            # 文件同步 SYNC 协议头与 STAT/SEND/RECV 结构体
│   │   └── src/constants.rs       # 协议 Command 标量常数定义
│   ├── fastboot-protocol/         # Pure Rust Fastboot 协议与 Sparse 图像解析 crate
│   │   ├── src/response.rs        # Status 响应解析器 (OKAY/FAIL/DATA/INFO)
│   │   └── src/sparse.rs          # Android Sparse Image (sparse_header_t/chunk_header_t)
│   └── adb-fastboot-cli/          # 统一二进制入口 CLI crate
│       ├── src/main_adb.rs        # adb-rs 命令行工具 (shell, push, pull, devices, reboot)
│       └── src/main_fastboot.rs   # fastboot-rs 命令行工具 (flash, erase, getvar, oem, reboot)
```

## 🚀 编译与构建

项目使用 Cargo Workspace 组织，要求 Rust 2021 edition 或更高版本。

```bash
# 编译 Debug 产物与运行测试
cargo test --lib

# 构建 Release 优化二进制产物
cargo build --release
```

编译产物位于 `target/release/`：
- `target/release/adb-rs`
- `target/release/fastboot-rs`

## 🛠️ 命令使用说明

### 1. `adb-rs` (ADB 命令行工具)

```bash
# 查看帮助与子命令
./adb-rs --help

# 列表展示已连接设备
./adb-rs devices

# 执行远程 Shell 命令 (支持 Shell v2 协议与 PTY 交互)
./adb-rs shell "id; getprop ro.build.fingerprint"

# 推送本地文件到设备端
./adb-rs push ./local_payload.so /data/local/tmp/preload.so

# 从设备端拉取文件
./adb-rs pull /sdcard/vk_debug.log ./vk_debug.log

# 重启设备到指定模式 (bootloader / recovery)
./adb-rs reboot bootloader
```

单文件 `push` / `pull` 支持显式 `-z zstd`，条件是目标同时支持 `sendrecv_v2`、
`sendrecv_v2_zstd`。`-z any` 按目标能力选 Zstd、不压缩 V2 或 V1；点名 `zstd` 不静默回退。
经支持 transport ID 能力查询的 ADB server 时，协商绑定选中的 transport ID，在原连接上打开 `sync:`；
选择失败或能力查询失败不会换设备。`-s HOST:PORT` 直连时，从同一连接的 CNXN 读取能力。

默认传输仍使用 V1。`-Z` / `-z none` 在支持 `sendrecv_v2` 的显式 TCP 直连上使用不压缩 V2，
经 server 时仍用 V1。目录推送保留 V1 路径，不接受 `-z zstd` / `-z any`。不支持 Brotli、LZ4，
也不发布全局 `sendrecv_v2` 能力。Zstd 在每个文件内使用一条流；失败的 V2 下载不替换本地文件。

### 2. `fastboot-rs` (Fastboot 命令行工具)

```bash
# 查看 Fastboot 帮助与子命令
./fastboot-rs --help

# 列表展示 Fastboot 模式下的设备
./fastboot-rs devices

# 查询 Bootloader 变量 (如 max-download-size, current-slot, unlocked)
./fastboot-rs getvar unlocked

# 刷写镜像到指定分区 (支持 Sparse 图像自动解析)
./fastboot-rs flash boot ./boot.img

# 擦除指定分区
./fastboot-rs erase userdata

# 发送自定义 OEM / Bootloader 解锁指令
./fastboot-rs oem unlock

# 重启设备
./fastboot-rs reboot
```

AOSP `format` 会先在主机生成 ext4/f2fs 文件系统镜像，再刷入设备。本项目当前的
`format [--partition-type TYPE] PARTITION` 只发送厂商扩展 `format:...`；不等同于
AOSP 主机格式化，也没有主机侧格式化回退。

## 🧪 单元测试

运行协议编解码与状态机逻辑测试：

```bash
cargo test --lib
```

测试覆盖范围：
- ADB 24-byte Header checksum/magic 验证与异常破坏侦测
- ADB Shell v2 多通道流 (`stdout`, `stderr`, `exit_code`, `winsize`) 编解码
- ADB SYNC 文件传输协议头解析
- Fastboot 响应状态机 (`OKAY`, `FAIL`, `DATA`, `INFO`)
- Android Sparse 镜像头结构体 (`SPARSE_HEADER_MAGIC`) 与 Chunk Header 解码

## 📄 License

MIT OR Apache-2.0
