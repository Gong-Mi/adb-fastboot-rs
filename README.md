# adb-fastboot-rs

> **项目状态：未完工（WIP）。** 目前只覆盖部分 ADB / Fastboot 工作流，不能作为 AOSP Platform-Tools 的完整替代。ADB 的完整设备/跨平台验收、Fastboot 的完整多槽/`super`/动态分区编排（已支持 `update`、`flashall` 与 `-w` 擦除）仍有缺口。现有回环和隔离 usbfs 验收不能代替真机、fastbootd 和跨平台验收。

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

默认传输仍使用 V1。`-Z` / `-z none` 在支持 `sendrecv_v2` 的显式 TCP 直连或经 server 上使用不压缩 V2。目录递归 `push` 同样支持 `-z zstd` / `-z any` / `-Z`（按文件逐个协商并走 V2/Zstd）。不支持 Brotli、LZ4，也不发布全局 `sendrecv_v2` 能力。Zstd 在每个文件内使用一条流；失败的 V2 下载不替换本地文件。

`install`、`install-multiple`、`install-multi-package`、`uninstall`、`logcat`、`bugreport`
和 `sync` 支持通过本地 ADB server 选设备。`-d` 请求 Server 选择 USB transport；
启用 `usb` 的 Rust Server 使用独占 usbfs URB owner 转发服务。每台设备同一时间只接受一个
服务；释放接口后，下一服务按原 transport ID 核对设备再握手，不支持 AOSP 式多路复用。
指定 `-s SERIAL` 时以串号为准；显式指定 server 后，`HOST:PORT` 也按 server 里的串号解析，
不会绕过它去直连。未指定 server 时保留 `-s HOST:PORT` 直连。能力查询和后续服务绑定同一
transport ID，拒绝选路、缺能力或中途失败时不换设备。
`logcat` / `bugreport` 当前要求 `shell_v2`；`bugreport` 仍是原有输出捕获，不是完整 `bugreportz`
流程。`sync` 同步目录内的普通文件，沿用 V1，不宣称递归 Sync v2 或符号链接支持。
Rust Server 的 TCP/TLS relay 独占设备连接的帧读写；当前每个服务重新连接设备，并在打开前
复核注册的 transport ID 和能力，不是跨服务持久复用同一个设备连接。`adb_server_duplex`
用真实 Rust CLI 和 Server 对接回环模拟 adbd，验证文件字节、安装会话、日志流和关闭语义。
`scripts/adb-usbfs-fixture/run_usb_server.py` 在 PRoot 隔离节点和用户态 URB 夹具中启动
真实 CLI 与 Server，覆盖 USB 选路、安装事务、SYNC 关闭、重复 claim 拒绝与旧 ID 失效。
这不是内核虚拟 USB、真实 USB、系统包管理器或实体设备验收。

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

# 刷写刷机包或 $ANDROID_PRODUCT_OUT 目录 (支持 -w / --wipe 擦除 userdata 及可选 metadata/cache)
./fastboot-rs -w update ./update.zip
./fastboot-rs -w flashall ./out/target/product/device

# 单独擦除用户数据 (userdata 及存在时的 metadata / cache)
./fastboot-rs -w

# 擦除指定分区
./fastboot-rs erase userdata

# 发送自定义 OEM / Bootloader 解锁指令
./fastboot-rs oem unlock

# 重启设备
./fastboot-rs reboot
```

`fastboot-rs format PARTITION` 在主机生成 ext4 或 F2FS 的 Android sparse 镜像，再刷入
选定的单个分区/槽；不会先发 `erase`。支持 `format[:TYPE[:SIZE]]`（SIZE 为十六进制
字节数）、`--partition-type` / `--partition-size`，以及 `--fs-options=casefold,projid,compress`
（`compress` 只支持 F2FS）。大小不得超过设备报告的容量，且必须按 4096 字节对齐。
不支持 `--slot=all/other`，暂不接入 `-w` 的多分区格式化流程。

仅 `format` 命令需要 Android 版文件系统生成工具：支持 `android_sparse` 的
`mke2fs.android` / `mke2fs`，或支持 `-S ... -g android` 的 `make_f2fs`。工具从二进制
所在目录和 PATH 的绝对目录中查找，也可用 `FASTBOOT_FS_TOOLS` 指定一个受信任的
绝对目录；普通 Linux `mke2fs` 没有 `android_sparse` 时不能替代。临时镜像保存在主机
私有目录；本版限制生成的 sparse 文件为 64 MiB（不是分区容量）。如设备只支持原来的
厂商 `format:...` 线协议，显式使用 `format-vendor`，不会自动回退。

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
