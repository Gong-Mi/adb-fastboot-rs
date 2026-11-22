# 二进制 oracle 差分夹具（scripts/binary-oracle）

给 `adb-fastboot-rs` 做逆向/移植时的**复用夹具**：一个假 ADB server、一个假
fastboot 设备、一个与协议无关的录包代理、一套命令矩阵和差异分类器。

它解决的是同一个问题：**怎么证明 Rust 实现的行为与真实实现一致**，而不是
"跑起来没报错"。

```
scripts/binary-oracle/
  framing.py              # 可插拔 codec（AdbSmartSocket / FastbootTcp）+ 逐帧 transcript
  variants.py             # 协议变体注册表：codec + transport + vocabulary + known/unknown
  server.py               # 假 ADB server（host 服务 / 设备服务 / sync / shell v2）
  fakefastbootd.py        # 假 fastboot 设备（分区、slot、AVB 场景、故障注入）
  record_proxy.py         # 协议无关录包代理（闭源参考件专用入口）
  run_matrix.py           # adb 命令矩阵 -> 一条 JSON/用例
  run_fb_matrix.py        # fastboot 命令矩阵 -> 一条 JSON/用例
  run_vendor_boot_parity.py # 在回环假设备上对比实际下载并写入的 vendor_boot 镜像
  run_format_parity.py      # 回环验证真实 ext4/F2FS 生成、刷写顺序与安全拒绝
  vendor_boot_repack_reference.cpp # 用 AOSP 原版重打包逻辑生成独立参考
  diff_report.py          # 两份 adb 结果差异表
  diff_fb.py              # 两份 fastboot 结果差异表（wire / side / state / rc 分类）
  examples/
    fastboot_one_case.py    # 不依赖任何 C 二进制的最小可跑用例（自带断言）
    fake_fastboot_client.py # 供 run_fb_matrix.py 使用的假客户端（只验夹具，不当 oracle）
```

纯标准库，无第三方依赖；`python3` 3.9+。不碰 `crates/`，不参与 `cargo build`。

---

## 1. 为什么用"第二份独立实现"当 oracle

自写 mock 有一个绕不过去的毛病：**mock 的期望值来自我读协议时的理解**。于是
一旦我理解错了，mock 和被测实现会一起错，测试全绿，缺陷照旧。这类夹具的
`OKAY` 只证明"两边符合我的想象"。

差分 oracle 把错误源挪到别处：

| | 自写 mock | 第二份独立实现（C 参考件） |
|---|---|---|
| 期望值来源 | 我对协议的理解 | 另一份能跑的实现 |
| 我理解错时 | mock 与被测一起错，全绿 | 两份实现在同一流量上分歧，红 |
| 新命令/未知字段 | 只能测我想到的 | 未知命令也会落到 transcript，暴露未知 |
| 覆盖边界 | 我写的分支 | 实现作者写过的分支 |

所以这里的定位是：**夹具负责"给同样的输入、记录同样的字节"，谁是正确答案
由两份实现互相当裁判**。夹具自己不充当局者，只保证两侧看到的是同一场戏。

这也是 `framing.py` 里 transcript 记 `sha256` 而不只记"文本"的原因：差异要能
定位到具体字节，而不是"输出不一样"。

### 已知的取舍（写在前面，免得被当成保证）

- `Codec.write_msg` 把**带长度前缀的整帧**记进 `tx`，`read_msg` 只记**剥掉前缀
  后的载荷**（前缀被 codec 消费掉了）。所以：设备方向的帧型有字节级证据，
  客户端请求方向的帧型靠"能解析"间接证明，不靠"记录到了前缀"。
  改这个语义会影响已有 `diff_*.py` 的 actor 约定，故保持原样。
- 夹具的"成功"以设备侧状态为准（`partitions.json` / `device.jsonl`），不以
  客户端的 `OKAY` 为准。

---

## 2. 两条运行路径

### A. 有源码、能编译：C 参考件 + 假设备

适用：AOSP `adb` / `fastboot`、任何能本地编译的上游或 fork。

```bash
# 一侧跑 C 二进制，一侧跑 Rust 二进制，输入完全一致
python3 scripts/binary-oracle/run_fb_matrix.py /path/to/c-fastboot   out/c.json
python3 scripts/binary-oracle/run_fb_matrix.py /path/to/fastboot-rs  out/r.json
python3 scripts/binary-oracle/diff_fb.py out/c.json out/r.json out/diff.md
```

`run_fb_matrix.py` 为每个设备用例启动独占的回环假设备，由监听端绑定
临时端口，始终给客户端传入 `-s tcp:127.0.0.1:PORT`。假设备完成并退出后才读取
FB01 双向记录、设备命令和分区状态；采集失败标为 `trace_error`。不要用该矩阵执行
`devices`：C 客户端的设备列表会扫描实际 USB，此用例不在清单中。adb 侧同理
（`run_matrix.py` + `server.py`，`ANDROID_ADB_SERVER_PORT` 指过去，`HOME` 隔离）。

**oracle 只认"独立实现"**。拿 Rust 实现去跑两次再比对是自证，不在本夹具的
主张范围内；`examples/fake_fastboot_client.py` 只用于验证夹具自身，README 与
PR 里都不把它当 oracle。

#### vendor_boot v3/v4 重打包

用 Android 17 `system/core`（`android-17.0.0_r1`）的原版
`fastboot/vendor_boot_img_utils.cpp` 编译参考程序。下面的 Termux 例子复用已构建的
android-tools 35.0.2 `libbase`/`liblog` 及头文件；`AOSP_CORE`、`TOOLS_VENDOR`、
`TOOLS_BUILD` 与 `OUT` 均由调用者设置成绝对路径，`OUT` 是新建的私有目录：

```sh
FB="$AOSP_CORE/fastboot"
V="$TOOLS_VENDOR"
LIBRARY_PATH="$PREFIX/lib:/system/lib64" clang++ -std=gnu++17 -O2 \
  -DFMT_HEADER_ONLY -D__TERMUX__ -I "$FB" \
  -isystem "$V/libbase/include" -isystem "$V/mkbootimg/include/bootimg" \
  -isystem "$V/avb" -isystem "$V/fmtlib/include" \
  scripts/binary-oracle/vendor_boot_repack_reference.cpp "$FB/vendor_boot_img_utils.cpp" \
  "$TOOLS_BUILD/liblibbase.a" "$TOOLS_BUILD/libliblog.a" -o "$OUT/vendor-boot-reference"

python3 -B scripts/binary-oracle/run_vendor_boot_parity.py /path/to/fastboot-rs \
  --reference "$OUT/vendor-boot-reference" --output "$OUT/cases"
```

参考程序只修改夹具传入的一次性镜像副本。用例要求先从约定槽位取回原镜像，再把重打包后的
完整镜像发给假设备，最后比较分区实际接收的全部字节。可选 `--c-fastboot` 另跑 35.0.2
CLI 的共同行为；它不支持替换 vendor_boot 的 DTB，所以 DTB 对拍使用 Android 17 C++ 原版。
测试保留帧、镜像、错误原因和哈希；不启动 fastbootd 或刷写物理设备。

Rust 路径只接收显式指定的普通文件，拒绝冲突槽位、不合法的片段布局、超出原容量、超过
`max-download-size` 和稀疏片段。不尝试自动切换槽位或模式，不重新签名；保留旧 AVB footer
的字节不等于修改后的镜像通过验证。

### B. 只有闭源件：录包当代替品

适用：Huawei `hadb`、厂商 `hdc`、只有 vendored `.so`/APK 的 daemon。

闭源件不能任意驱动，也就没有"同一输入跑两份"的条件；但**字节流本身**可以
当语料：

```bash
# 1) 让真实客户端连代理，代理转发给真实 daemon，逐块记录两个方向
python3 scripts/binary-oracle/record_proxy.py \
    --listen 7300 --upstream 127.0.0.1:7301 --out cap/hadb.jsonl

# 2) 客户端照常指向 127.0.0.1:7300（代理不负责拉起客户端）
# 3) 从 cap/hadb.jsonl 反推：握手、帧长、服务名表、能力字段
# 4) 把反推出的结构写成 codec + vocabulary，注册成变体，再用 A 路径做回归
```

`record_proxy.py` **不假设任何帧型**：按 `recv(65536)` 的原始分块记录
`{dir, t, len, hex, sha256}`（`c2s` / `s2c`）。分块边界是 TCP 的边界，不是
协议的边界——这一点必须在解读时自己重新对齐，代理不替你猜。

同一条路径也可以反向用来**验收夹具**：把代理插在"假设备"和客户端之间，
看夹具产生的字节流是否与真机抓到的语料同构。

---

## 3. 新增协议变体

一个变体 = **codec（帧型）+ transport（怎么把客户端指过来）+ vocabulary（能
懂的词表）**。三者都显式声明，未知项留空，让未知流量变成 FAIL/记录而不是静默
成功。

### 3.1 写 codec

`framing.py` 里继承 `Codec`，只需实现四个东西：

```python
class HadbRaw(Codec):
    name = "hadb"
    handshake_rx = None        # 对端先发的固定字节；没有就 None
    handshake_tx = None        # 自己回的字节
    client_speaks_first = False  # 谁先开口，是协议的一部分，别猜

    def read_msg(self):        # 返回一条消息的 payload，或 None 表示对端关闭
        ...
    def write_msg(self, payload):
        ...
```

规矩：

- **禁止把厂商帧型归一化成 AOSP 帧型**。`hadb` 若是二进制长度前缀，就写二进制
  codec；不要"反正内容一样"先塞进 `AdbSmartSocket`。帧型差异通常正是发现本身。
- 未知命令不要 `raise`：让它落进 transcript，后面的 `diff` 才有东西可看。
- 超长/畸形帧记 `protocol-error` 并断开，不要静默跳过（否则"没差异"是假的）。
- 有握手就先确认方向。`FastbootTcp` 就是反例受害者：客户端先发 `FB01`
  （`client_speaks_first = True`），设备侧是收后发；写反了两边互等，看起来像
  夹具坏了。

### 3.2 写 vocabulary

`vocabulary` 是"命令前缀 → 行为"的表，用于让夹具回答已知命令；**不在表里的
命令必须走 FAIL 分支并记录**，不能默认回 `OKAY`。

### 3.3 注册

```python
HADB = Variant(
    name="huawei-hadb",
    codec=None,                # 未抓包前保持 None：没有帧型就不许被 runner 驱动
    transport="raw-tcp",
    serial_form="-s {serial}",
    vocabulary={},             # 抓到之前故意为空
    known="Nothing verified. Name only.",
    unknown="framing（hex 长度 vs 二进制）、握手/鉴权、服务词表、能力名、"
            "是否复用 A_* 包类型、USB-only vs TCP。",
    capture_hint="先 record_proxy 抓一对客户端/daemon，再按 3.1 写 codec。",
)
```

`known` / `unknown` 两个字段是**证据分级**，必须保留并且诚实：`known` 只写
真验过的（抓包/源码/实测），`unknown` 写清还没验的。`codec=None` 是刻意的
fail-closed——它让 `huawei-hadb` 无法被"顺手"当成 AOSP adb 跑，避免假设变成
结论。`python3 variants.py` 会打印注册表，`<unconfirmed>` 就是提醒。

---

## 4. 怎么跑（都是实际执行过的命令）

前置：仓库内任意 cwd，脚本按 `__file__` 找同目录模块，不依赖 `$HOME` 或任何
外部绝对路径。生成物默认落到 `scripts/binary-oracle/work/`（已 gitignore），
可用 `BINARY_ORACLE_WORK=/some/tmp` 改道。

### 4.1 语法/帧型自检（无网络、无设备）

```bash
python3 -m py_compile scripts/binary-oracle/*.py scripts/binary-oracle/examples/*.py
python3 scripts/binary-oracle/framing.py
```

```
adb: 2 msgs round-tripped, framing bytes match on the wire
fastboot: 2 msgs round-tripped, framing bytes match on the wire
framing selftest OK
```

自检断言的是**字节**：`host:version` 在线上必须是
`30303063 686f73743a76657273696f6e`（ASCII `%04x` 前缀，不是二进制长度），
fastboot 必须是 `000000000000000e` + payload（8 字节大端）。

### 4.2 一个最小 fastboot 用例（不需要 C 二进制）

```bash
python3 scripts/binary-oracle/examples/fastboot_one_case.py
```

它自己起 `fakefastbootd.py`、自己当客户端，跑
`getvar:version → download → flash:boot`，然后**读设备侧状态**验收：

```
getvar:version -> b'OKAY0.4'
download:00000400 -> b'DATA00000400'
  payload  -> b'OKAY'
flash:boot -> b'OKAY'
device flash event: resolved=boot_a bytes=1024 sha256=785b0751fc2c53dc…
boot_a head: 000102030405060708090a0b0c0d0e0f (offset 0 matches payload)
PASS: split-flash landed byte-for-byte in boot_a
```

注意验收逻辑：`flash boot` 解析到 `boot_a`、落盘 1024 字节、`boot_a` 头部
16 字节等于载荷前 16 字节。客户端说 `OKAY` 不算通过。

### 4.3 矩阵 + 差异分类（用假客户端验证夹具本身）

```bash
W=$(mktemp -d)
BINARY_ORACLE_WORK=$W python3 scripts/binary-oracle/run_fb_matrix.py \
    scripts/binary-oracle/examples/fake_fastboot_client.py $W/c.json \
    getvar-version getvar-product flash-boot erase-boot
cp $W/c.json $W/r.json
python3 scripts/binary-oracle/diff_fb.py $W/c.json $W/r.json
```

```
# cases=4 identical=4 divergent=0
| case | diff | C fastboot | fastboot-rs |
|---|---|---|---|
```

空表是"同一份结果与自己比"，用来证明 diff 不虚报。**反向对照**（把一侧的
`flash:boot` 改成 `flash:boot_b`）后：

```
# cases=4 identical=3 divergent=1
| `flash-boot` | wire, side, state | download:00000400 / flash:boot | download:00000400 / flash:boot_b |
```

`diff_fb.py` 的分类含义：`wire`=设备侧命令序列不同，`side`=实际发生的写/擦
不同（分区名、解析后的 slot、字节数、sha256），`state`=最终分区状态不同，
`rc`/`stdout`/`stderr`=CLI 表现不同。这样"夹具没对齐"和"产品有缺陷"不会混成
一条"输出不一致"。

### 4.4 录包路径（闭源件/未知协议）

两个终端：

```bash
# T1：假设备（或真 daemon）在 7301；Termux 上 /tmp 不可写，走 TMPDIR
python3 scripts/binary-oracle/fakefastbootd.py 7301 "${TMPDIR:-/tmp}/fbdev" '{}'

# T2：代理监听 7300，转发到 7301
python3 scripts/binary-oracle/record_proxy.py \
    --listen 7300 --upstream 127.0.0.1:7301 --out "${TMPDIR:-/tmp}/cap.jsonl"

# T3：客户端指向代理
python3 scripts/binary-oracle/examples/fake_fastboot_client.py \
    -s tcp:127.0.0.1:7300 getvar product
```

`"${TMPDIR:-/tmp}/cap.jsonl"` 得到（实测）：

```
c2s 4  46423031
s2c 4  46423031
c2s 22 000000000000000e6765747661723a70726f64756374
s2c 24 00000000000000104f4b415966616b655f70726f6475...
```

即"握手 4 字节 → 8 字节大端帧长 → 载荷"，与 `framing.py` 里的 codec 一致；
`sha256` 用来跟别的语料做同构比对。

### 4.5 CI 自检（独立 workflow、非阻塞）

`.github/workflows/binary-oracle.yml` 在每次 push / PR 上跑一个只依赖 `python3`
的冒烟作业，防止夹具本身腐化（改坏了接口、示例却没被发现）：

```bash
# 1) 语法
python3 -m py_compile scripts/binary-oracle/*.py scripts/binary-oracle/examples/*.py
# 2) ADB/Fastboot 严格比较器正负控，含纯 Python 采集（不用 C/Rust 二进制）
python3 -B scripts/binary-oracle/test_diff_report.py -v
python3 -B scripts/binary-oracle/test_diff_fb.py -v
# 3) README 4.2 的例子（假设备 + python 客户端，不需要 C/Rust 二进制）
python3 scripts/binary-oracle/examples/fastboot_one_case.py
# 4) 断言输出含 PASS: —— 例子只在设备侧字节校验通过后才打印这行
```

约束（有意为之）：

- **独立 workflow，不进 required checks**。作业失败在 PR 的 check 列表里可见，
  但不挡合并；`ci.yml` 一行没动，现有 required check 语义不变。
- **不碰产品代码**，不编译任何 crate，不需要 Rust 工具链或系统依赖。
- 时间上限：作业 `timeout-minutes: 5`，每个实际步骤 `timeout 60` 秒
  （本地实测整条例子 ~0.2s）。
- 比较器、回环采集或示例的回归会红；真实 C/Rust 矩阵与录包路径仍不在 CI 里。

### 4.6 ADB 对拍记录验收（显式 opt-in）

不带 `--expect` 时 `diff_report.py` 仍是诊断报告，差异不会改变退出码。需要验收时，
先用已固定身份的两个客户端在隔离回环环境里分别采集具名场景；不要从结果交集反推用例清单：

```bash
python3 -B scripts/binary-oracle/diff_report.py c.json rust.json report.md \
    --expect devices=0 --expect pull=0
```

`--expect` 要求两侧各有且仅有指定用例，并核对参数、预期退出码、服务器用例的非空
请求记录、两侧的记录字节与输出文本。成功的 `pull` 还要求整文件 SHA-256 与夹具
载荷匹配（旧报告的 80 字节预览不能代替它，需重新采集）。严格模式不归一化
设备身份、服务串、文件 mode 或任意十六进制输出；已知架构差异先走诊断路径。

退出码：`0` = 指定记录通过，`1` = 记录完整但存在差异，`2` = 输入或证据不合格。
这个入口只验收记录，不会自行启动 C/Rust 客户端，也不认证当前系统的设备、USB 或真实 adbd。

### 4.7 Fastboot 对拍记录验收（显式 opt-in）

用两个已确认身份的客户端和同一份独立用例清单，分别采集回环记录。例如：

```bash
W=$(mktemp -d)
export BINARY_ORACLE_WORK="$W/cases"
python3 -B scripts/binary-oracle/run_fb_matrix.py "$C_FASTBOOT" "$W/c.json" \
    getvar-version getvar-unknown continue flashing-get-unlock-ability
python3 -B scripts/binary-oracle/run_fb_matrix.py "$RUST_FASTBOOT" "$W/r.json" \
    getvar-version getvar-unknown continue flashing-get-unlock-ability
python3 -B scripts/binary-oracle/diff_fb.py "$W/c.json" "$W/r.json" "$W/diff.md" \
    --expect getvar-version=0 --expect getvar-unknown=0 \
    --expect continue=0 --expect flashing-get-unlock-ability=0
```

严格模式要求两边各有且仅有具名用例、真实退出码、预期参数、完整连接/终态记录、
分区状态和成功 `fetch-boot-out` 的整文件 SHA-256（对照夹具原始镜像）。比较 FB01 消息
记录、写入事件、最终状态与 stdout/stderr；文本只遮蔽 Fastboot 的耗时字段，不遮蔽
分区/slot、长度、哈希或错误。`getvar-unknown` 预期在设备端收到 `FAIL`，但 CLI 仍退出
0，这是 AOSP 的约定。退出码 `0` = 匹配，`1` = 记录完整但不匹配，`2` = 用例或证据
不合格。仅输出不同也会返回 `1`，不会用相同的文件掩盖。`fetch-boot-out` 同时比较
命令、分区状态、整文件 SHA-256 和 AOSP 风格的进度（仅遮蔽耗时）。

旧报告可用无 `--expect` 的诊断模式查看，必须重新采集才能用严格模式。采集脚本的
退出 `0` 只表示写出了记录；不把夹具自检当成 C/Rust 对拍，也不把回环当成设备验证。

### 4.8 主机 format 的 C/Rust 对拍（显式 opt-in）

使用非 root 用户和固定的 C/Rust 二进制。`TOOLS` 提供 Android 版 `mke2fs.android`
及 `make_f2fs`；`MKE2FS_CONF` 是 C 参考版对应的 platform-tools 配置。脚本在新目录
复制一份 C 客户端及其伴随工具，两侧均只连接自己启动的 127.0.0.1 假设备：

```bash
python3 -B scripts/binary-oracle/run_format_parity.py \
    --rust "$RUST_FASTBOOT" --c "$C_FASTBOOT" --tools-dir "$TOOLS" \
    --mke2fs-conf "$MKE2FS_CONF" --simg2img "$SIMG2IMG" \
    --e2fsck "$E2FSCK" --fsck-f2fs "$FSCK_F2FS" --output "$NEW_OUTPUT"
```

验证实际下载包的目标槽、上限、顺序与完整 sparse span；用独立 `simg2img` 重建，并用
`e2fsck -fn` 或支持 `--dry-run --no-kernel-check` 的 `fsck.f2fs` 检查私有普通文件。
比较稳定的文件系统类型、容量、几何和特性，不要求随机 UUID、时间戳或 sparse 分段完全
一致。对于 casefold，某些 C 组合（两次 `-E`，mke2fs 只保留最后一项）丢掉 RAID 几何；
本测试独立核对 C 的 0/0 和 Rust 的 2/64，而不把 C 的丢参复制到 Rust。工具缺失、生成
失败、错误镜像、传输失败等负控查明确的停手位置；已成功发出的先前块不承诺回滚。

---

## 5. 证据边界

这套夹具能证明的：**在给定输入下，两份实现在字节层面/设备状态层面一致**。

它不能证明的：

- **不是真机**。分区表、slot、AVB 状态是模型；真实 bootloader 的拒绝理由、
  厂商扩展、super/动态分区行为、`is-logical` 语义都没有覆盖。
- **不覆盖驱动与 USB 层**。走的是 TCP 传输（AOSP 的 `FB01` / adb smart socket），
  usbfs 枚举、端点、bulk 时序完全在外面。
- **不覆盖时序与并发**。超时、重传、多连接竞争、半包、慢读只做了有限的故障
  注入（`fail_download` / `short_data` / `fail_after_download` / `fail_flash` /
  `strict_slots`），不是时序模型。
- **不覆盖断电/中断**。写到一半掉电、擦除中断、重启后 slot 元数据这类场景没有
  建模。
- **不覆盖鉴权**。adb key/AUTH 握手、`hadb` 可能的厂商鉴权都没实现。
- **transcript 是分块记录**（`record_proxy`）或按 codec 解析后的记录
  （`framing.Transcript`），两者都不等于链路层的完整复现。

一句话：夹具用来**把差异定到字节**，不用来宣布"这个实现是对的"。真机、驱动、
时序、断电这四类结论必须另有证据。

---

## 6. 未做项

- 只有**冒烟级** CI 覆盖（§4.5：语法、ADB 门禁自检、fastboot 假设备示例；独立
  workflow、非阻塞）。**真实 C/Rust 矩阵与录包路径不在 CI 里**：它们需要固定版本的
  外部客户端和隔离环境，或真实录包。
- `variants.py` 里只有 `aosp-adb-35`、`aosp-fastboot-35` 两个可驱动变体；
  `huawei-hadb` 是空壳占位，等真实录包。
- 没有 adb 的"半包/超时"故障注入（fastboot 侧已有一部分）。
- 没有把 `record_proxy` 的语料自动转成 codec 骨架（目前靠人工对齐分块）。
- 没有仓库内的大 JSON 语料：所有输入都由脚本按需生成，状态写到
  `BINARY_ORACLE_WORK` / `work/`。
