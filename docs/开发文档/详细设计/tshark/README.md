# tshark 抓包分析应用模块详细设计

更新日期：2026-12-30

## 模块概述

本模块是 `com.ffos.tshark` 服务应用的主体：Go HTTP 服务（`server/`）+ 原生静态前端（`ui/`）+ 随包分发的 tshark 运行时（`bin/` 下 tshark/dumpcap/capinfos/mergecap 与 `lib/` 依赖库、数据目录）。用户在 ffos 桌面中打开 `/apps/com.ffos.tshark/`，完成**选择接口 → 设置抓包过滤 → 开始实时抓包 → 实时查看包列表/详情/统计 → 停止并导出**的流程，也可对采集文件做离线分析。

## 职责与边界

- 负责：抓包会话管理（启动/停止/状态/丢包统计）、采集环形文件管理、tshark 调用封装（字段提取、详情树、统计、导出）、增量解析与丢包规避、HTTP API 与静态前端、随包运行时定位。
- 不负责：修改内核网络栈或系统配置；替代 Wireshark 全功能；TLS 解密与远程抓包；`app-key.json` 签发。

## 接口定义

以下接口路径均相对应用根，经 ffos 网关挂在 `/apps/com.ffos.tshark/` 下（前端使用相对路径 `api/...`）。

```text
GET  /api/health
  参数：无
  返回：200 {"ok":true,"tsharkAvailable":bool,"version":string}
  错误码：无

GET  /api/interfaces
  参数：query `q`（可选，接口名/描述模糊过滤）
  返回：200 {"interfaces":[{"name":"enp2s0","desc":"...","loopback":false}]}
  错误码：UPSTREAM_ERROR（dumpcap 不可用）

GET  /api/fields?q=<关键词>&limit=<n>
  参数：q 字段/协议名关键词（可为空）；limit 默认 50
  返回：200 {"fields":["tcp.port",...],"protocols":["tcp",...]}
  错误码：UPSTREAM_ERROR

POST /api/captures
  参数 JSON：{"interface":"any","filter":"tcp port 80","snaplen":0,"promisc":false,
              "bufferMiB":16,"ringFilesizeMB":64,"ringFiles":4,"duration":0,"maxPackets":0}
  返回：201 {"captureId":"c-...","state":"running"}
  错误码：INVALID_REQUEST、CAPTURE_START_FAILED

GET  /api/captures
  返回：200 {"captures":[CaptureSummary...]}（含重启后扫描到的历史会话，history=true）
  错误码：无

GET  /api/captures/{id}
  返回：200 CaptureDetail（含 state、received、dropped、files、sizeBytes、startedAt、stoppedAt、filter）
  错误码：NOT_FOUND

POST /api/captures/{id}/stop
  返回：200 {"captureId":"...","state":"stopped"}
  错误码：NOT_FOUND、INVALID_REQUEST

DELETE /api/captures/{id}
  说明：删除会话并移除 captures/<id>/ 目录；运行中会话先停止 dumpcap 再删除；历史会话同样可删
  返回：204
  错误码：NOT_FOUND、UPSTREAM_ERROR（删除目录失败）

GET  /api/captures/{id}/packets?filter=<display>&offset=0&limit=200
  参数：filter 为显示过滤器（Wireshark 语法）；offset/limit 分页
  返回：200 {"total":N,"packets":[PacketRow...],"parsedThroughPacket":N}
  错误码：INVALID_FILTER、NOT_FOUND

GET  /api/captures/{id}/packets/{number}/detail
  返回：200 {"number":N,"tree":string,"hex":string}
  错误码：NOT_FOUND、UPSTREAM_ERROR

GET  /api/captures/{id}/stats?type=conv|endpoints|protocols|io|expert&filter=<display>
  返回：200 {"type":"...","text":"..."}
  错误码：INVALID_REQUEST、UPSTREAM_ERROR

GET  /api/captures/{id}/export?format=pcapng|pcap&filter=<display>
  返回：200 二进制附件（Content-Disposition）
  错误码：INVALID_FILTER、UPSTREAM_ERROR

GET  /api/captures/{id}/events
  返回：text/event-stream，事件 `progress`/`stats`（received/dropped/state）与 `packet` 增量（或推进号）；抓包结束事件 `stopped`
  错误码：NOT_FOUND
```

## 数据结构

- `CaptureConfig`：`interface`（必填，接口名或 `any`）、`filter`（BPF 捕获过滤，可为空）、`snaplen`（0=默认）、`promisc`（默认 false，`-p` 关闭混杂）、`bufferMiB`（`-B`，默认 16，范围 1..1024）、`ringFilesizeMB`（默认 64）、`ringFiles`（默认 4）、`duration`（秒，0=不限）、`maxPackets`（0=不限）。
- `Capture`：`id`、`config`、`state`（`running`/`stopped`/`failed`）、`dir`（`$FFOS_APP_DATA_DIR/captures/<id>/`）、`history`（重启后从 `captures/` 扫描到的历史会话，首次查看包列表时惰性解析）、`files`（当前采集文件列表，dumpcap 环形文件）、`received`、`dropped`（来自 dumpcap 退出汇总行 `Packets received/dropped on interface '<x>': R/D` 解析）、`parseOffset`（增量解析游标）、`startedAt`、`stoppedAt`。
- `CaptureSummary`：`id`、`title`（历史会话为「历史会话」）、`interface`、`filter`、`state`、`history`（历史会话为 true）、`received`、`dropped`、`packets`、`files`、`sizeBytes`、`startedAt`、`stoppedAt`、`error`、`config`、`parsedThroughPacket`。
- `PacketRow`：`number`、`time`、`src`、`dst`、`protocol`、`info`、`length`、`protocols`（来自 `tshark -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e _ws.col.Protocol -e _ws.col.Info -e frame.len -e frame.protocols`）。
- `PacketDetail`：`number`、`tree`（`tshark -V` 文本）或结构化 JSON、`hex`（`-x`）。
- `FieldIndex`：启动或首次请求时用 `tshark -G fields`/`-G protocols` 生成并缓存的字段/协议列表（启动缓存，不随请求重新生成）。
- `Runtime`：随包运行时路径解析：`bin/tshark`、`bin/dumpcap`、`bin/capinfos`、`bin/mergecap`、`lib/` 库目录（通过 `LD_LIBRARY_PATH` 或 RUNPATH 加载）、数据目录（`WIRESHARK_DATA_DIR` 指向随包数据）。

## 流程

1. **启动**：服务读取 `FFOS_APP_SOCKET`（Unix socket，`0600`）或 `127.0.0.1:$FFOS_APP_PORT`（默认 `18090`）；定位随包运行时；扫描 `$FFOS_APP_DATA_DIR/captures/` 下 `c-NNN` 目录登记为历史会话（状态 `stopped`、`history=true`、不还原接口/过滤/丢包统计，首次查看包列表时惰性解析），并将 `nextID` 推到现有最大编号（避免重启后新会话与遗留目录重号）；启动解析缓存。
2. **开始抓包**：
   - 校验配置（接口名、过滤语法可用 `dumpcap -d -f <filter>` 或 tshark 校验，失败返回 `INVALID_FILTER`）；
   - 生成采集目录 `captures/<id>/`，执行 `dumpcap -i <iface> [-f <filter>] [-s <snaplen>] [-p] -B <bufferMiB> -b filesize:<ringFilesizeMB*1024> -b files:<ringFiles> -w <dir>/capture.pcapng [-a duration:N|-a packets:N]`（**不要传 `-S`**：dumpcap 4.2.2 中 `-S` 是 run_once 选项，与 `-b` 环形多文件互斥，会报 `Ring buffer requested, but a capture isn't being done.` 并退出不抓包）；丢包统计在抓包结束时解析 dumpcap stderr 汇总行 `Packets received/dropped on interface '<x>': R/D`（见 `applySummaryLines`）；
   - 以子进程运行，记录 PID；并行启动增量解析器。
3. **实时解析与缓存**：
   - 解析器周期性检查当前写入的 pcapng（按 dumpcap 的环形文件名/大小与 mtime 判断），从 `parseOffset` 起或按 `-Y frame.number > <last>` 增量调用 tshark 读取**已完整写入**的包；
   - 当前文件末尾可能不完整：tshark 会返回退出码 2 并输出 `cut short`，服务接受已输出的完整包并忽略该警告，下次重试；
   - 解析结果写入内存（最近 N 条环形缓冲，默认 5000 条，可配）或 `$FFOS_APP_DATA_DIR` 下索引文件；响应中带 `parsedThroughPacket`，前端 SSE 或 1 秒轮询更新；
   - 显示过滤器在服务端调用 `tshark -Y <filter> -T fields ...` 查询；对已解析的最新文件用 `-Y frame.number > offset` 减少重复解码。
4. **统计**：按需对当前采集目录内（或过滤后）文件调用 `tshark -q -z conv,<proto>`/`endpoints,<proto>`/`io,phs`/`io,stat,<interval>`/`expert`，返回文本/JSON；界面展示。
5. **停止与释放**：收到 stop 或自动停止条件触发（`-a`）后，向 dumpcap 发送 SIGTERM，等待其刷盘退出；更新状态、做最后一次解析；保留文件供导出/下载。
6. **导出**：`tshark -r <files> [-Y <filter>] -w <out>.pcapng`（或 `mergecap -w` + `editcap` 转换 `.pcap`/`-F pcap`），流式下载；导出路径不阻塞抓包进程。
7. **删除**：`DELETE /api/captures/{id}` 对内存会话与历史会话都适用：先标记 `removing` 并停止运行中的 dumpcap（等待退出），再等后台解析循环结束（`parseDone`）与惰性解析释放（`parseMu`），最后删除 `captures/<id>/` 并从会话列表移除。抓包启动失败时清理本次新建的采集目录，避免残留空目录在下次启动被扫描成历史会话。

**丢包与缓存策略（必须遵守）**：
- 采集缓冲：`dumpcap -B` 默认 16 MiB（可配最大 1024 MiB），文档说明增大可减少丢包；
- 采集统计：抓包结束时从 dumpcap 汇总行解析 `Received`/`Dropped` 并展示；若 `Dropped > 0`，界面给出「存在丢包，可增大采集缓冲或缩小抓包过滤范围」提示（`-S` 与 `-b` 互斥，无法在抓包期间每秒取统计）；
- 磁盘环形：`-b filesize:<MB>` + `-b files:<N>`（默认 64MB × 4）限制落盘总量；写满后 dumpcap 自动覆盖最旧文件，界面提示最早数据可能已被覆盖；
- 解析不阻塞采集：解析器只读已完成的文件片段/已完整包，不在 dumpcap 写入路径上加锁；必要时通过 `-B` 缓冲与轮询间隔（默认 500ms）权衡；
- 解析缓存：字段/协议索引一次性生成并缓存；包列表以 `parseOffset` 增量追加，避免全文件重复解析；导出与统计按需调用，不常驻大内存；
- 单个采集会话解析线程/子进程需限流与超时，异常时标记 `failed` 但不影响其他会话与服务。

## 依赖

- 随包分发 `tshark`（含 `dumpcap`、`capinfos`、`mergecap` 所需文件）及依赖库（排除 `libc`/`libm`/`libstdc++`/`libgcc_s` 等系统基础库），并附 `WIRESHARK_DATA_DIR` 数据目录；来源为 Ubuntu noble（24.04）`tshark` 包，amd64/arm64 分开获取；`scripts/fetch-tshark.sh` 下载/校验/解包，`Makefile` 的 `build`/`pack` 复制到 `bin/` 与 `lib/`、`share/`；
- ffos 平台：`schemaVersion: 2` + `permissions: ["root"]`（抓包需要 raw socket；`app-key.json` 需按 root 权限由平台方重新签发）；
- 系统：Linux/bash、Go 1.22+（`CGO_ENABLED=0`）；本机无 `tshark` 时可在测试中使用桩/提取的二进制，运行时缺失返回明确错误（`tsharkAvailable:false`），页面仍可用但抓包/解析返回 `UPSTREAM_ERROR`。

## 测试要点

- 接口列表过滤、捕获过滤/显示过滤参数构造与错误处理；
- 抓包子进程启动/停止/超时；dumpcap 退出汇总行解析（Received/Dropped）；**不得**把 `-S` 传给带 `-b` 的抓包命令（互斥导致 `Ring buffer requested, but a capture isn't being done.`）；
- 截断 pcap/pcapng 增量解析（接受已完整包，忽略 cut-short 错误）；
- 字段/协议索引缓存、分页、显示过滤器查询；
- 统计类型/格式、导出文件可读性；
- 运行时缺失降级、采集目录清理与环形文件覆盖；
- 会话删除（`DELETE /api/captures/{id}`：内存会话/运行中会话/历史会话，目录被删除、不存在返回 404）、重启扫描历史会话与编号顺延、历史会话首次查询惰性解析；
- 前端相对路径与 SSE/轮询。

## 修改日志

| 日期 | 版本 | 说明 |
| --- | --- | --- |
| 2026-12-30 | 0.1.0 | 新建 tshark 模块设计 |
| 2026-12-30 | 0.1.0 | 按实现同步：`Runtime`（runtime.go）、`Capture`/`CaptureConfig`/`captureManager`（capture.go）、`parseFieldsLine` 增量解析（parser.go）、`fieldsIndex` 查询/统计/导出/导入（query.go）、`server` API（api.go）；接口补充 `POST /api/import`，`GET /api/captures/{id}/packets` 返回 `offset/limit/filter` 回显；统计 `conv/endpoints` 支持 `proto` 参数（默认 tcp）；实现细化：`_ws.col.*` 列伪字段、dumpcap 退出汇总行统计解析（`-S` 与 `-b` 互斥，修复抓包失败）、截断文件退出码 2 处理、内存环形缓存 5000 条、`-G fields` 列索引解析 |
| 2026-12-31 | 0.1.0 | TASK-002：`loadHistory` 启动扫描 `captures/c-NNN` 登记历史会话（`History`/`history` 字段、`nextID` 顺延）；`ensureHistoryParsed` 首次查看触发惰性解析；`remove` 打 `removing`、等 `parseDone`/`parseMu` 后删目录；`parseOnce` 加 `parseMu` 串行化；`start` 失败清理新建目录；前端新增「删除」按钮与删除确认弹窗 |
