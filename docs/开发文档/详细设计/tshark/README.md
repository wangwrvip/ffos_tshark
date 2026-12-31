# tshark 抓包分析应用模块详细设计

更新日期：2026-12-31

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
  返回：200 {"ok":true,"tsharkAvailable":bool,"version":string,"capinfosAvailable":bool}
  错误码：无

GET  /api/interfaces
  参数：query `q`（可选，接口名/描述大小写不敏感模糊过滤）
  返回：200 {"interfaces":[{"name":"enp2s0","desc":"...","loopback":false}]}（dumpcap -D -M 结果缓存 5 秒）
  错误码：UPSTREAM_ERROR（tshark/dumpcap 运行时不可用）

GET  /api/fields?q=<关键词>&limit=<n>
  参数：q 字段/协议名关键词（可为空，空则返回全部前 limit 项）；limit 默认 50（<=0 时按 50）
  返回：200 {"fields":["tcp.port",...],"protocols":["tcp",...]}（按关键词大小写不敏感匹配；索引首次请求时用
        tshark -G fields / -G protocols 生成并缓存，不随请求重建）
  运行时不可用：200 {"fields":[],"protocols":[],"warning":"tshark 运行时不可用"}（非错误信封，前端据此优雅降级）
  错误码：无（仅 HTTP 200）

POST /api/captures
  参数 JSON CaptureConfig：{"interface":"any","filter":"tcp port 80","snaplen":0,"promisc":false,
              "bufferMiB":16,"ringFilesizeMB":64,"ringFiles":4,"duration":0,"maxPackets":0}
  返回：201 {"captureId":"c-...","state":"running","capture":CaptureSummary}
  错误码：INVALID_REQUEST（参数校验失败/请求体非法）、INVALID_FILTER（BPF 捕获过滤非法）、
          UPSTREAM_ERROR（运行时不可用）、CAPTURE_START_FAILED（创建目录/启动 dumpcap 失败）

GET  /api/captures
  返回：200 {"captures":[CaptureSummary...]}（含重启后扫描到的历史会话，history=true）
  错误码：无

GET  /api/captures/{id}
  返回：200 CaptureSummary（含 id、title、interface、filter、state、history、received、dropped、
        packets、files、sizeBytes、startedAt、stoppedAt、error、config、parsedThroughPacket、ringOverwritten）
  错误码：NOT_FOUND

DELETE /api/captures/{id}
  说明：删除会话并移除 captures/<id>/ 目录；运行中会话先停止 dumpcap 并等待解析结束后再删；历史会话同样可删
  返回：204（无响应体）
  错误码：NOT_FOUND、UPSTREAM_ERROR（删除目录失败）

POST /api/captures/{id}/stop
  参数：无
  返回：200 {"captureId":"...","state":"stopped"}（已停止会话幂等返回 200）
  错误码：NOT_FOUND

GET  /api/captures/{id}/packets?filter=<display>&offset=0&limit=200
  参数：filter 为显示过滤器（Wireshark 语法，可空）；offset 默认 0（负数按 0）；
        limit 默认 200（<=0 或 >1000 时按 200）
  返回：200 {"total":N,"packets":[PacketRow...],"parsedThroughPacket":N,"offset":offset,"limit":limit,"filter":filter}
  错误码：INVALID_FILTER、NOT_FOUND

GET  /api/captures/{id}/packets/{number}/detail
  参数：number 为正整数帧号（非法返回 INVALID_REQUEST）
  返回：200 {"number":N,"tree":string,"hex":string}
  错误码：INVALID_REQUEST、NOT_FOUND、UPSTREAM_ERROR

GET  /api/captures/{id}/stats?type=conv|endpoints|protocols|io|expert&proto=tcp&filter=<display>
  参数：type 默认 conv；proto 仅 conv/endpoints 使用，默认 tcp，支持 tcp|udp|ip|eth|ipv6；
        filter 为显示过滤器（可空）
  返回：200 {"type":"...","text":"..."}（无采集文件时 text 为空串）
  错误码：INVALID_REQUEST（不支持的 type/proto）、INVALID_FILTER、UPSTREAM_ERROR

GET  /api/captures/{id}/export?format=pcapng|pcap&filter=<display>
  参数：format 默认 pcapng（非 pcapng/pcap 时按 pcapng）；filter 为显示过滤器（可空）
  返回：200 二进制附件（Content-Disposition: attachment，文件名 <id>-<时间>.<ext>）
  错误码：NOT_FOUND（无采集文件）、INVALID_FILTER、UPSTREAM_ERROR

GET  /api/captures/{id}/events
  返回：text/event-stream；事件 `stats`（data 为 CaptureSummary，首次连接立即推送一次，之后每 15 秒心跳或会话变化时推送）
        与 `stopped`（会话状态不再是 running 时推送后关闭连接）
  错误码：NOT_FOUND（连接建立后不再返回 HTTP 错误）

POST /api/import
  参数：multipart/form-data，文件字段名 `file`（上传最大 100 MiB；扩展名 .pcap/.pcapng/.cap）
  返回：201 {"captureId":"c-...","capture":CaptureSummary}（离线会话，状态 stopped，同步解析一次）
  错误码：INVALID_REQUEST（非 multipart/缺少 file/扩展名不支持/保存失败）、UPSTREAM_ERROR（运行时不可用或文件不可读）

静态资源
  GET /（或 /ui/...）：返回 ui/index.html 与 ui/ 下前端文件；剩余未知 /api/* 返回 NOT_FOUND 错误信封。
```

## 数据结构

- `CaptureConfig`（JSON 字段与 `server/capture.go` 一致）：`interface`（必填，接口名或 `any`，最长 64 且不含空白）、`filter`（BPF 捕获过滤，可空，最长 4096）、`snaplen`（0=默认，范围 0..262144）、`promisc`（默认 false，false 时传 `-p` 关闭混杂）、`bufferMiB`（`-B`，默认 16，范围 1..1024）、`ringFilesizeMB`（默认 64，范围 1..4096）、`ringFiles`（默认 4，范围 1..64）、`duration`（秒，0=不限，`-a duration:N`）、`maxPackets`（0=不限，`-a packets:N`）。超出范围的非法值由 `normalizeConfig` 返回 `INVALID_REQUEST`（默认值在 `<=0` 时自动补齐）。
- `Capture`（运行期结构，不持久化）：`ID`、`Config`、`State`（`running`/`stopped`/`failed`）、`Dir`（`$FFOS_APP_DATA_DIR/captures/<id>/`）、`History`（重启后从 `captures/` 扫描到的历史会话，首次查看包列表时惰性解析）、`Received`/`Dropped`（抓包结束时解析 dumpcap stderr 汇总行 `Packets received/dropped on interface '<x>': R/D` 得到）、`StartedAt`/`StoppedAt`、`fileStates map[string]*fileParseState`（每个采集文件的增量解析进度：`parsedCount`、`base`、`seenSize`）、`lastPacket`（已解析到的全局最后帧号，接口字段 `parsedThroughPacket`）、`packets []PacketRow`（内存环形缓存，上限 `maxInMemoryPackets=5000` 固定不可配）、`removing`、`historyParsed`、`stoppedCh`、`parseDone`、`statsCh` 等。`Capture` 不保存静态文件列表：每次通过 `captureFiles` 扫描 `capture*` 的 `.pcapng/.pcap` 文件。
- `CaptureSummary`（接口/列表快照）：`id`、`title`（历史会话为「历史会话」，其余为接口名）、`interface`、`filter`、`state`、`history`（历史会话为 true，JSON 省略 false）、`received`、`dropped`、`packets`（内存中的已解析包数）、`files`（当前目录内采集文件数）、`sizeBytes`（采集文件总字节数）、`startedAt`、`stoppedAt`、`error`、`config`、`parsedThroughPacket`、`ringOverwritten`（环形文件已发生覆盖的标记，见流程「丢包与缓存策略」）。
- `PacketRow`：`number`（全局帧号）、`time`（`frame.time_relative`）、`source`（`_ws.col.Source`）、`dest`（`_ws.col.Destination`）、`protocol`（`_ws.col.Protocol`）、`info`（`_ws.col.Info`）、`length`（`frame.len`）、`protocols`（`frame.protocols`）。对应 `tshark -r <file> -Y <filter> -T fields -E separator=/t -E quote=n -E header=n -e frame.number -e frame.time_relative -e _ws.col.Source -e _ws.col.Destination -e _ws.col.Protocol -e _ws.col.Info -e frame.len -e frame.protocols`（多文件逐文件解析并累加帧号）。
- `PacketDetail`：响应 JSON `{"number","tree","hex"}`；`tree` 为 `tshark -V` 文本，`hex` 为 `-x` 输出（`splitTreeAndHex` 按 4 位十六进制偏移行拆分）。
- `fieldsIndex`（`server/query.go`）：首次 `GET /api/fields` 请求时通过 `sync.Once` 调用 `tshark -G fields`/`-G protocols` 生成字段/协议列表并缓存在内存（延迟构建，启动时不生成，不随请求重建）。
- `Runtime`：随包运行时路径解析：`bin/tshark`、`bin/dumpcap`、`bin/capinfos`、`bin/mergecap`、`lib/` 库目录（通过 `LD_LIBRARY_PATH` 加载）、数据目录（`WIRESHARK_DATA_DIR` 指向随包数据）、`WIRESHARK_CONFIG_DIR`（`$FFOS_APP_CONFIG_DIR/wireshark`）与 `TMPDIR`。

## 流程

1. **启动**：服务读取 `FFOS_APP_SOCKET`（Unix socket，`0600`）或 `127.0.0.1:$FFOS_APP_PORT`（默认 `18090`）；定位随包运行时（缺失时 `tsharkAvailable=false`）；扫描 `$FFOS_APP_DATA_DIR/captures/` 下 `c-NNN` 目录登记为历史会话（状态 `stopped`、`history=true`、不还原接口/过滤/丢包统计，首次查看包列表时惰性解析），并将 `nextID` 推到现有最大编号（避免重启后新会话与遗留目录重号）；对 `dataDir`、`captures/`、`tmp/` 逐级补 x 位。字段/协议索引不在此阶段生成（首次请求 `/api/fields` 时惰性构建）。`tmp/` 仅在收到 SIGTERM/SIGINT 退出时清理（`cleanupTemp`）。
2. **开始抓包**：
   - 校验配置（接口名、过滤语法可用 `dumpcap -d -f <filter>` 或 tshark 校验，失败返回 `INVALID_FILTER`）；
   - 生成采集目录 `captures/<id>/`，执行 `dumpcap -i <iface> [-f <filter>] [-s <snaplen>] [-p] -B <bufferMiB> -b filesize:<ringFilesizeMB*1024> -b files:<ringFiles> -w <dir>/capture.pcapng [-a duration:N|-a packets:N]`（**不要传 `-S`**：dumpcap 4.2.2 中 `-S` 是 run_once 选项，与 `-b` 环形多文件互斥，会报 `Ring buffer requested, but a capture isn't being done.` 并退出不抓包）；丢包统计在抓包结束时解析 dumpcap stderr 汇总行 `Packets received/dropped on interface '<x>': R/D`（见 `applySummaryLines`）；
   - 以子进程运行，记录 PID；并行启动增量解析器。
3. **实时解析与缓存**：
   - 解析器每 500ms 检查采集目录内文件（按 mtime 排序），按每个文件的 `fileStates` 游标（`parsedCount`/`base`）以 `tshark -r <file> -Y "frame.number > <last>" -T fields ...` 增量读取**已完整写入**的包并追加全局帧号；
   - 当前文件末尾可能不完整：tshark 会返回退出码 2 并输出 `cut short`，服务接受已输出的完整包并忽略该警告，下次重试；
   - 解析结果写入内存环形缓冲（上限固定 5000 条，不可配；超过丢弃最旧），响应中带 `parsedThroughPacket`；前端以 700ms 轮询 `GET api/captures` 与 `GET api/captures/{id}/packets` 刷新（SSE `events` 仅推送 `stats`/`stopped`，前端未接入）；
   - 显示过滤器在服务端逐个采集文件调用 `tshark -r <file> -Y <filter> -T fields ...` 查询（未使用 `frame.number > offset` 前缀优化）；仅后台增量解析器使用 `frame.number > from` 游标。
4. **统计**：按需对当前采集目录内（或过滤后）文件调用 `tshark -q -z conv,<proto>`/`endpoints,<proto>`/`io,phs`/`io,stat,<interval>`/`expert`，返回文本/JSON；界面展示。
5. **停止与释放**：收到 stop 或自动停止条件触发（`-a`）后，向 dumpcap 发送 SIGTERM，等待其刷盘退出；更新状态、做最后一次解析；保留文件供导出/下载。
6. **导出**：多文件先用 `mergecap -w` 合并为临时 pcapng，再 `tshark -r <src> -w <out> [-F pcap] [-Y <filter>]` 生成临时导出文件，最后 `io.Copy` 下载响应（非流式，不使用 editcap；导出路径不阻塞抓包进程）。
7. **删除**：`DELETE /api/captures/{id}` 对内存会话与历史会话都适用：先标记 `removing` 并停止运行中的 dumpcap（等待退出），再等后台解析循环结束（`parseDone`）与惰性解析释放（`parseMu`），最后删除 `captures/<id>/` 并从会话列表移除。抓包启动失败时清理本次新建的采集目录，避免残留空目录在下次启动被扫描成历史会话。
8. **导入与历史会话**：`POST /api/import` 保存上传文件为离线会话（状态 `stopped`，`capture.pcap/.pcapng/.cap`）并同步解析一次；历史会话只保留目录与文件，首次查询包列表时调用 `ensureHistoryParsed`（`parseOnce`）惰性解析并缓存。

**丢包与缓存策略（必须遵守）**：
- 采集缓冲：`dumpcap -B` 默认 16 MiB（可配最大 1024 MiB），文档说明增大可减少丢包；
- 采集统计：抓包结束时从 dumpcap 汇总行解析 `Received`/`Dropped` 并展示；若 `Dropped > 0`，界面给出「存在丢包，可增大采集缓冲或缩小抓包过滤范围」提示（`-S` 与 `-b` 互斥，无法在抓包期间每秒取统计）；
- 磁盘环形：`-b filesize:<MB>` + `-b files:<N>`（默认 64MB × 4）限制落盘总量；写满后 dumpcap 删除最旧文件并以递增序号（`capture_00001_*.pcapng` 起）新建下一个。`ringOverwritten` 判据（`ringOverwritten(files, ringFiles)`）：文件序号最小值 > 1（最旧文件已被删除）或配置 `ringFiles>0` 且最大序号 > `ringFiles`（出现了第 N+1 个文件）；历史会话无配置时仅按序号最小值 > 1 判断；`capture.pcapng` 等无序号文件不误判。判为 true 时 `CaptureSummary.ringOverwritten=true` 下发，前端显示「环形文件已发生覆盖：最早数据可能已被覆盖」提示条；
- 解析不阻塞采集：解析器只读已完成的文件片段/已完整包，不在 dumpcap 写入路径上加锁；必要时通过 `-B` 缓冲与轮询间隔（默认 500ms）权衡；
- 解析缓存：`fieldsIndex` 首次请求时一次性生成并缓存；包列表按 `fileStates` 每文件游标增量追加，避免全文件重复解析；导出与统计按需调用，不常驻大内存；
- 单个采集会话解析线程/子进程需限流与超时，异常时标记 `failed` 但不影响其他会话与服务。

## 依赖

- 随包分发 `tshark`（含 `dumpcap`、`capinfos`、`mergecap` 所需文件）及依赖库（排除 `libc`/`libm`/`libstdc++`/`libgcc_s` 等系统基础库），并附 `WIRESHARK_DATA_DIR` 数据目录与 GPL 许可文件 `LICENSE.tshark`/`LICENSE.wireshark-common`；来源为 Ubuntu noble（24.04）`tshark` 包，amd64/arm64 分开获取；`scripts/fetch-tshark.sh` 下载/解包（并做存在性检查：4 个可执行文件、`share/wireshark` 与 `.ok` 标记，无哈希/签名校验），`Makefile` 的 `build`/`pack` 复制到 `bin/`、`lib/`、`share/` 与根目录许可文件，`scripts/pack-app.sh` 白名单包含许可文件；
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
- 环形覆盖判据（`ringOverwritten`：第 N+1 个文件/最旧文件被删判定，`capture.pcap` 不误判）与界面 `ringBanner` 提示；
- 前端字段提示（聚焦/输入防抖 150ms 调用 `GET api/fields?q=`，空输入 `limit=1000` 填充 `<datalist id="fieldSuggestions">`，有输入展示 `filterHints` 前 12 项并点击应用；200+warning 时隐藏提示并轻提示一次）与 Host Bridge 消息（`ffos:window.setTitle`/`ffos:notify`，`v:1` + `appId`，独立加载不发送）；
- 前端相对路径与 SSE/轮询。

## 修改日志

| 日期 | 版本 | 说明 |
| --- | --- | --- |
| 2026-12-30 | 0.1.0 | 新建 tshark 模块设计 |
| 2026-12-30 | 0.1.0 | 按实现同步：`Runtime`（runtime.go）、`Capture`/`CaptureConfig`/`captureManager`（capture.go）、`parseFieldsLine` 增量解析（parser.go）、`fieldsIndex` 查询/统计/导出/导入（query.go）、`server` API（api.go）；接口补充 `POST /api/import`，`GET /api/captures/{id}/packets` 返回 `offset/limit/filter` 回显；统计 `conv/endpoints` 支持 `proto` 参数（默认 tcp）；实现细化：`_ws.col.*` 列伪字段、dumpcap 退出汇总行统计解析（`-S` 与 `-b` 互斥，修复抓包失败）、截断文件退出码 2 处理、内存环形缓存 5000 条、`-G fields` 列索引解析 |
| 2026-12-31 | 0.1.0 | TASK-002：`loadHistory` 启动扫描 `captures/c-NNN` 登记历史会话（`History`/`history` 字段、`nextID` 顺延）；`ensureHistoryParsed` 首次查看触发惰性解析；`remove` 打 `removing`、等 `parseDone`/`parseMu` 后删目录；`parseOnce` 加 `parseMu` 串行化；`start` 失败清理新建目录；前端新增「删除」按钮与删除确认弹窗 |
| 2026-12-31 | 0.1.0 | 文档评审修复：接口定义/数据结构按实现重写（补 `POST /api/import`、`GET /api/captures/{id}` 返回 `CaptureSummary`、`fieldsIndex` 首次请求懒加载、`PacketRow` 字段 `source/dest`、SSE 仅 `stats/stopped`、各接口错误码/默认值）；环形覆盖判据 `ringOverwritten` 与前端 `ringBanner` 提示；前端字段提示（`api/fields` + `<datalist>`/提示条）；Host Bridge `ffos:window.setTitle`/`ffos:notify`；LICENSE 加入打包白名单 |
