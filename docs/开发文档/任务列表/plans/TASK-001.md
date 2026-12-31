# TASK-001：ffos tshark 抓包分析应用（com.ffos.tshark）

更新日期：2026-12-31
状态：已完成

## 目标

把 ffos 应用模板改造成正式应用 `com.ffos.tshark`（显示名「tshark 抓包分析」）：

1. 在浏览器里完成**接口选择 → 抓包过滤 → 实时抓包 → 包列表/详情/统计 → 导出**；
2. 支持离线打开/分析已有 pcap/pcapng，更详细分析可导出供 Wireshark；
3. 控制采集缓冲与丢包：`dumpcap -B` 缓冲可配、退出时解析 dumpcap 汇总行展示 Received/Dropped（实现修正：`-S` 与 `-b` 互斥不可用，见详细设计）、环形文件限盘、服务端增量解析不阻塞采集。

## 已确认决策

| 日期 | 决策 | 依据 |
| --- | --- | --- |
| 2026-12-30 | 需求范围：抓包过滤、接口过滤、简单分析、导出给 Wireshark、实时抓包、缓存/丢包处理 | 用户原话 |
| 2026-12-30 | 应用标识 `com.ffos.tshark`、显示名「Tshark 抓包分析」、`go.mod` 模块 `example.com/ffos-tshark` | 用户任务登记选择 |
| 2026-12-30 | 随包分发 tshark+lib（不依赖目标板预装） | 用户任务登记选择 |
| 2026-12-30 | manifest `schemaVersion: 2` + `permissions: ["root"]`（实时抓包需要 raw socket） | 用户任务登记选择 |
| 2026-12-30 | 实时抓包用 `dumpcap -w` 环形文件 + 服务端增量解析（非 tshark 管道实流） | 用户任务登记选择 |
| 2026-12-30 | 分析深度：标准四件套（包列表、详情树、统计、导出）+ 捕获过滤/显示过滤 | 用户任务登记选择 |
| 2026-12-30 | 任务档位：full（REQ + 设计 + 用例 + 审核 + 计划） | 用户任务登记选择 |
| 2026-12-30 | 实测：tshark + 依赖库未压缩约 174 MiB（`libwireshark.so` 119 MB），ffos 包限 200 MiB（解压后总量与上传都限）；Ubuntu noble amd64 有包，arm64 ports 可达 | 本机实测 |
| 2026-12-30 | 实测：tshark 读截断文件返回退出码 2 `cut short`，但已完整包先输出；dumpcap `-S` 每秒输出 `Interface Received Dropped`；默认缓冲 2 MiB（后续实现修正：`-S` 与 `-b` 环形互斥，抓包改在退出时解析汇总行，不再传 `-S`） | 本机实测 |

## 范围

- 包含：manifest/Go 模块/Makefile/pack 脚本改造；随包 tshark 运行时的获取与打包（`scripts/fetch-tshark.sh`、`third_party/tshark/`、`bin/`、`lib/`、数据目录）；Go 服务（抓包会话、增量解析、过滤查询、统计、导出、运行时定位、API）；原生静态前端；文档（REQ、概要设计、模块设计、用例、测试设计、任务导航、计划、符号规则表）。
- 不包含：Wireshark 完整 GUI、远程抓包、TLS 解密、`app-key.json` 签发、本次真实 ffos 上板验证。

## 实施步骤

### M1 工程标识与打包骨架

- `manifest.json`：`schemaVersion: 2`、`id: com.ffos.tshark`、`name: Tshark 抓包分析`、`permissions: ["root"]`、description。
- `go.mod` 模块名 `example.com/ffos-tshark`；`Makefile` 的 `APP_ID`、构建目标；`scripts/pack-app.sh` 扩展白名单（随包 tshark 运行时 `bin/tshark`、`bin/dumpcap`、`bin/capinfos`、`bin/mergecap`、`lib/`、`share/wireshark/` 等）。
- `scripts/fetch-tshark.sh <arch>`：从 Ubuntu 源下载解包 tshark 及依赖文件到 `third_party/tshark/<arch>/`（amd64/arm64），对系统基础库（libc/libm/libstdc++/libgcc_s/libresolv）排除，记录校验；`Makefile` 增加 `fetch-tshark`/`build-linux-amd64`/`build-linux-arm64`/`pack-linux-*`。
- 验收：`ffos-app validate .`、`make pack` 产物白名单检查。

### M2 运行时定位与进程封装

- `server/runtime.go`：定位 `bin/tshark|dumpcap|capinfos|mergecap`、`lib/`、数据目录（`WIRESHARK_DATA_DIR`），设置子进程环境（`LD_LIBRARY_PATH`、`WIRESHARK_CONFIG_DIR` 指向数据目录）；缺失/不可执行返回明确错误并 `tsharkAvailable=false`；`version` 探测。
- `server/capture.go`：`Capture` 会话模型与 `dumpcap` 子进程启动/停止/超时；命令构造（`-i -f -s -p -B -b filesize: -b files: -w -a duration:/packets:`，**不传 `-S`**——`-S` 与 `-b` 环形互斥会报 `Ring buffer requested, but a capture isn't being done.`）；抓包结束时解析 stderr 汇总行 `Packets received/dropped on interface ...` 得到 Received/Dropped（`applySummaryLines`）；SIGTERM 停止并等待刷盘；采集目录 `$FFOS_APP_DATA_DIR/captures/<id>/`。
- 验收：TC-TSHARK-003/004/010/012/013/014。

### M3 增量解析、查询与导出

- `server/parser.go`：增量读取当前写入文件，`tshark -r <file> -Y "frame.number > <last>" -T fields -E separator=/t ...`（实际字段 `frame.number/frame.time_relative/_ws.col.Source/_ws.col.Destination/_ws.col.Protocol/_ws.col.Info/frame.len/frame.protocols`）；截断文件接受已输出完整包、忽略 `cut short`（退出码 2）；解析游标按文件 `fileStates`（`parsedCount`/`base`）与 `lastPacket`（接口 `parsedThroughPacket`）；内存环形缓存固定 5000 条（`maxInMemoryPackets`，不可配）与 500ms 轮询；多文件按 mtime 排序逐个读取。
- `server/query.go`：包列表分页 + 显示过滤器（`-Y`）查询；单包详情（`-V` 树、`-x` hex）；字段/协议索引缓存（`tshark -G fields`/`-G protocols`，延迟初始化、按关键词过滤）；统计（`conv,tcp|udp|ip|eth`、`endpoints,*`、`io,phs`、`io,stat`、`expert`）。
- `server/query.go`（`exportCapture`，原名 `export.go`）：导出 `pcapng`/`pcap`（`tshark -r ... -Y ... -w` / `-F pcap`，多文件用 `mergecap`），生成临时文件后下载响应。
- 验收：TC-TSHARK-005～009/011（自动化见 `server/server_test.go` 对应 `Test*`）。

### M4 HTTP API 与静态前端

- `server/main.go`/`server/api.go`：按详细设计「接口定义」实现全部路由与错误信封（`INVALID_REQUEST`/`INVALID_FILTER`/`UPSTREAM_ERROR`/`NOT_FOUND`）；Unix socket 权限 `0600`；默认端口 `18090`；SSE `/events` 推送抓包进度/统计/包游标。
- `ui/index.html`、`ui/app.js`、`ui/styles.css`：会话与抓包表单（接口下拉+过滤输入、BPF 过滤、snaplen、bufferMiB、环形配置、自动停止）、运行状态与 Received/Dropped 丢包提示、包列表（分页、显示过滤器）、包详情（树/hex）、统计页签（会话/端点/协议层级/IO/专家）、导出按钮、会话历史与离线文件打开；所有资源/API 相对路径；Host Bridge `v:1`。
- 验收：TC-TSHARK-015 与手工 `ffos-app dev` 冒烟。

### M5 测试、文档与收尾

- 单元/集成测试（Go 测试 `server/server_test.go`；`ui/app_test.mjs` 未创建，前端用 `node --check` 手工校验）；测试记录回填；`doc_lint.py`/`doc_symbols.py` 通过；任务导航状态更新；进度记忆同步。

## 风险与对策

| 风险 | 对策 |
| --- | --- |
| 随包 tshark+lib 解压后接近 200 MiB 上限 | 排除系统基础库；只带 tshark/dumpcap/capinfos/mergecap 所需库与必要数据目录；打包后实测 `du` 总量；必要时裁剪 data/插件 |
| arm64 运行时获取 | 从 Ubuntu ports 下载 arm64 同名包解包；`fetch-tshark.sh` 按架构参数化 |
| 实时抓包丢包 | `-B` 可配（默认 16 MiB）、抓包结束解析汇总行展示丢包、环形限盘、解析异步限流不阻塞 dumpcap（`-S` 与 `-b` 互斥不可用） |
| 截断文件解析失败 | 只接受已输出完整包并忽略 cut-short 退出码；按游标增量、失败重试 |
| 本机无真实 tshark/dumpcap 权限 | 测试用桩脚本覆盖命令构造/统计解析/截断处理；真实二进制冒烟在具备权限环境补验 |
| `app-key.json` 需重新签发 | 任务中记录需平台方按 `permissions: ["root"]` 重新签发，不自行伪造 |
