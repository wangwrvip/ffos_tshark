# REQ-001：ffos tshark 抓包分析应用（com.ffos.tshark）

| 属性 | 值 |
| --- | --- |
| 需求编号 | REQ-001 |
| 状态 | 已完成 |
| 涉及模块 | tshark（服务 + 前端 + 随包 tshark 运行时） |
| 关联任务 | TASK-001 |

## 背景

ffos 上需要一个在浏览器里就能用的网络抓包/分析工具：当前只有 tcpdump 类工具，缺少图形化的接口选择、抓包过滤、包列表浏览、简单统计与导出，用户在 ffos 桌面里定位网络问题不方便。ffos 应用模板还只是示例骨架（`com.example.app`），需要改造成正式应用 `com.ffos.tshark`。

用户确认（2026-12-30）：

- 不追求完整 Wireshark GUI 能力，界面相对简单：**抓包过滤、接口过滤、简单的包分析**；
- 需要**更详细分析时导出文件供 Wireshark 使用**；
- 需要**实时抓包**；
- 必须考虑**缓存与丢包问题**（此前 tcpdump 遇到过类似问题）。

## 目标

做成一个 ffos 服务应用 `com.ffos.tshark`（显示名「tshark 抓包分析」），提供：

1. **实时抓包**：选择接口（`dumpcap -D` 列表）、捕获过滤器（BPF，`-f`）、snaplen、混杂模式、自动停止条件；抓包期间实时展示包列表，停止后可保存/导出。
2. **缓存与丢包控制**：dumpcap 采集缓冲可配（`-B`，默认放大到 16 MiB 或可配）、抓包结束时解析 dumpcap stderr 汇总行（`Packets received/dropped on interface '<x>': R/D`）更新 Received/Dropped 并在界面显示；采集写盘用环形文件（`-b filesize/files`）限制磁盘占用（自动停止用 `-a duration/packets`）；解析在 Go 服务侧异步进行，增量读取已写入的完整包，不阻塞抓包进程。（`-S` 是 dumpcap 的 run_once 选项，与 `-b` 环形多文件互斥，抓包命令不得使用。）
3. **接口过滤与显示过滤**：接口列表过滤；显示过滤器（Wireshark 语法 `-Y`）对包列表与服务端检索生效；抓包过滤器（BPF `-f`）在采集时生效。
4. **简单分析**：包列表（时间/源/目的/协议/长度/摘要）、单包详情树（`-V`）、统计页（会话 `conv,*`、端点 `endpoints,*`、协议层级 `io,phs`、IO 速率 `io,stat`、专家信息 `expert`）、`-G fields/protocols` 提供过滤字段提示。
5. **导出**：把当前抓取或过滤后的结果导出 `.pcapng`/`.pcap`（由 tshark `-r ... -w` 写出，可选显示过滤；多文件先 `mergecap` 合并），供桌面 Wireshark 进一步分析。

## 范围

- 包含：
  - 改造模板为 `com.ffos.tshark`：`manifest.json`（`schemaVersion: 2`、`permissions: ["root"]`）、`go.mod`、`Makefile`、`scripts/pack-app.sh`；
  - 随包分发 tshark 运行时（`tshark`、`dumpcap`、`capinfos`、`mergecap` 等可执行文件与依赖库，排除目标系统基础库），支持 amd64/arm64 获取脚本；
  - Go 服务：抓包会话管理（启动/停止/状态/丢包统计）、文件管理与增量解析、过滤/统计/导出 API、静态页面服务；
  - 原生静态前端：接口/抓包过滤表单、实时包列表、详情树、统计页、导出/下载、会话列表；
  - 文档：REQ、概要设计、模块设计、测试用例、测试设计、任务导航与计划。
- 不包含：
  - 不实现 Wireshark 级完整 GUI（例如逐字段编辑、复杂着色规则、图形化流量图）；
  - 不做远程抓包/远程接口（rpcap）、不做整机端到端抓包内容修改；
  - 不做 TLS 解密（可后续扩展 `--export-tls-session-keys`，本期不做）；
  - 不自动申请/签发自 `app-key.json`（需平台方按 `permissions: ["root"]` 重新签发）；
  - 不承诺在本次任务中完成真实 ffos 设备安装验证（留待上板验证，记录到测试记录）。

## 验收标准

| 编号 | 验收项 | 判定方式 |
| --- | --- | --- |
| AC-1 | `manifest.json` 的 id 为 `com.ffos.tshark`、`schemaVersion: 2`、`permissions: ["root"]`、服务命令 `bin/server`；`make pack` 产物只含白名单文件（含随包 tshark 运行时） | `ffos-app validate .`、`make pack`、`tar -tzf` 检查 |
| AC-2 | 接口页能列出本机接口（读取 `dumpcap -D`），并支持接口名称过滤 | 本机运行后用 curl 调 API 检查返回 JSON |
| AC-3 | 开始实时抓包可带 BPF 捕获过滤（`-f`）、snaplen、混杂模式、自动停止条件；抓包中包列表通过 SSE/轮询持续增长；停止后会话状态为已停止且数据保留 | 本机以假/真实 dumpcap 冒烟脚本 + 手工接口测试 |
| AC-4 | 采集缓冲 `-B` 可配置、环形文件大小/数量可配置；抓包结束时解析 dumpcap 汇总行，界面显示采集统计（Received/Dropped）与丢包数；丢包数 > 0 时给出提示 | 单元测试 + API 返回 JSON 字段检查 |
| AC-5 | 包列表支持显示过滤器 `-Y` 服务端过滤、分页；单包详情可展协议层级树；字段提示来自 `-G fields/protocols` 缓存（`GET /api/fields`，前端显示过滤输入提供 `<datalist>` 与提示条，运行时不可用时降级隐藏） | 本机用样例 pcap + curl 检查接口 + 浏览器手工检查提示 |
| AC-6 | 统计页可返回会话、端点、协议层级、IO 速率和专家信息，展示在界面 | 本机样例 pcap API 检查 + 前端手工检查 |
| AC-7 | 导出接口可下载 `.pcapng`/`.pcap`（可带显示过滤），导出文件可被本机 tshark/capinfos 正常读取 | curl 下载后 `capinfos` 校验 |
| AC-8 | 解析截断文件（抓包进行中的环形文件）只读取完整包、不报致命错误；服务不因单文件损坏崩溃 | 单元测试（截断 pcap/pcapng 样例） |
| AC-9 | 随包 tshark 运行时缺失/不可执行时，服务返回明确错误（可离线分析/页面正常打开） | 单元测试 + 手工移除运行时检查 |
| AC-10 | 相关文档（概要设计、模块设计、测试用例、计划、任务导航）齐全，`doc_lint.py` 与 `doc_symbols.py` 通过 | 运行 doc-kit 检查 |

## 变更记录

| 日期 | 变更内容 | 原因 |
| --- | --- | --- |
| 2026-12-30 | 新建 REQ-001 | 用户提出做 tshark 应用并完成需求澄清 |
