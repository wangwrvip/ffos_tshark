<!-- doc-kit:claude begin -->
@AGENTS.md

> 上面一行把 `AGENTS.md` 的规则引进本文件；这个块由 doc-kit 维护，安装后不再改动。下面是这个项目自己的补充内容。
<!-- doc-kit:claude end -->

# ffos_tshark

本文件只放这个项目的补充内容。通用规则在 `AGENTS.md`，不要在这里重复。

## 构建与测试速查

- `make fetch-tshark`：下载并解包 Ubuntu noble 的 tshark 运行时（amd64/arm64）到 `third_party/tshark/v4.2.2/linux-<arch>/`
- `make build`：构建 `bin/server`，并复制 `bin/{tshark,dumpcap,capinfos,mergecap}`、`lib/`、`share/wireshark/`
- `make test`：`CGO_ENABLED=0 go test ./...`（桩脚本覆盖命令构造/统计解析/截断解析，不依赖真实 dumpcap 权限）
- `make pack`：先 `make build`，再调用 `scripts/pack-app.sh` 生成 `dist/com.ffos.tshark.opkg`（约 54 MB，解压约 181 MiB / 190 MB）
- `make build-linux-{amd64,arm64}` / `make pack-linux-{amd64,arm64}`：隔离目录跨架构构建/打包（`build/linux-<arch>/`、`dist/com.ffos.tshark-linux-<arch>.opkg`）
- `make clean`：清除 `bin`、`dist`、`lib`、`share`、`third_party`、`.tmp`（不含 `build/`，跨架构产物需手动清理）
- 文档自检：`python3 tools/doc_kit/doc_lint.py`；符号校验：`python3 tools/doc_kit/doc_symbols.py`

## 架构速览

`com.ffos.tshark`（显示名「Tshark 抓包分析」）：Go 标准库后端 + 原生静态前端 + 随包 tshark 运行时。

- 应用标识：`manifest.json` 的 `id` 为 `com.ffos.tshark`、`name` 为 `Tshark 抓包分析`、`version` 为 `0.1.0`、`schemaVersion: 2` + `permissions: ["root"]`；`go.mod` 模块 `example.com/ffos-tshark`；`Makefile` 的 `APP_ID` 为 `com.ffos.tshark`。
- `server/runtime.go`：`Runtime` 定位随包 `bin/{tshark,dumpcap,capinfos,mergecap}`、`lib/`（`LD_LIBRARY_PATH`）、`share/wireshark`（`WIRESHARK_DATA_DIR`）与 `WIRESHARK_CONFIG_DIR`；`Available()`/`Version()`/`runTshark()`/`validateDisplayFilter()`。
- `server/capture.go`：`captureManager` 管理会话；`Capture` 持有 `dumpcap` 子进程（`-i -f -s -p -B -b filesize -b files -w -a`，**不能传 `-S`**：`-S` 是 dumpcap 的 run_once 选项，与 `-b` 环形互斥，会报 `Ring buffer requested, but a capture isn't being done.` 并退出不抓包）、环形文件、退出时解析 stderr 汇总行 `Packets received/dropped on interface '<x>': R/D` 更新 `Received`/`Dropped`（`applySummaryLines`）、`stop`/`remove`；配置结构 `CaptureConfig`、包行 `PacketRow`。
- `server/capture.go` 历史会话与删除：`newCaptureManager` 调 `loadHistory` 扫描 `captures/c-NNN` 登记为历史会话（`History=true`、`history:true`、标题「历史会话」，`nextID` 顺延）；`ensureHistoryParsed`（`parser.go`）在历史会话首次查看包列表时惰性解析；`remove` 先打 `removing`、`stop`、等 `parseDone`/`parseMu` 再删目录；`parseOnce` 用 `parseMu` 串行化。
- `server/parser.go`：后台增量解析（500ms 周期 `tshark -r <file> -Y "frame.number > N" -T fields`），`parseFieldsLine` 解析 `_ws.col.Source/Destination/Protocol/Info`、`frame.len`、`frame.protocols`；截断文件忽略 `cut short`（退出码 2）只接受已完整包；内存环形缓存 5000 条。
- `server/query.go`：`fieldsIndex`（`tshark -G fields/protocols` 缓存）、包列表/显示过滤分页、单包详情（`-V -x`）、统计（`conv/endpoints/io,phs/io,stat/expert`）、导出（`-w`/`-F pcap`，多文件用 `mergecap`）、离线导入（`importFile`）。
- `server/api.go`：`server` 聚合运行时/会话/字段索引/SSE 订阅；路由 `/api/health`、`/api/interfaces`、`/api/fields`、`/api/captures`、`/api/captures/{id}/...`、`/api/import`；错误信封 `{"error":{"code","message"}}`；静态页 `ui/`。
- `server/main.go`：`main` 监听 `FFOS_APP_SOCKET`（`0600`）或 `127.0.0.1:$FFOS_APP_PORT`（`defaultPort` = 18090）；数据 `FFOS_APP_DATA_DIR`（`captures/<id>/`、`tmp/`）、配置 `FFOS_APP_CONFIG_DIR`；SIGTERM 时停止抓包并清理临时文件。
- `ui/index.html`、`ui/styles.css`、`ui/app.js`：Wireshark 式三段布局（顶栏 + 过滤条 + 包列表 + 下方协议树|十六进制）；抓包设置/统计/导出/删除确认弹窗；相对路径 API；700ms 轮询刷新；顶栏「删除」按钮（`deleteBtn` → `deleteOverlay`）调用 `DELETE api/captures/{id}`，会话下拉带「历史」标识；显示过滤输入防抖调用 `GET api/fields?q=`，空输入填充 `<datalist id="fieldSuggestions">`、有输入展示 `filterHints` 前 12 项（200+warning 时降级隐藏）；会话 `ringOverwritten=true` 时显示 `ringBanner` 覆盖提示；桌面宿主集成发送 Host Bridge `ffos:window.setTitle`/`ffos:notify`（`v:1` + `appId`，独立加载不发送）。
- `scripts/fetch-tshark.sh`：用项目内临时 apt 目录非 root 下载解包 Ubuntu noble `tshark` 及依赖 deb，按 `readelf` NEEDED 闭包复制非系统基础库；`scripts/pack-app.sh` 扩展白名单（`bin/{tshark,dumpcap,capinfos,mergecap}`、`lib/`、`share/wireshark/`、`LICENSE.tshark`、`LICENSE.wireshark-common`）；`scripts/pack-arch.sh` 跨架构暂存打包。
- 运行时体积：解压约 181 MiB / 190 MB（`libwireshark.so.17` 119.0 MiB / 124.8 MB、`libicudata.so.74` 29.4 MiB / 30.8 MB），打包 `.opkg` 约 54 MB；ffos 包限 200 MiB。

## 最容易违反的硬约束

- 服务只监听 `FFOS_APP_SOCKET`（Unix socket，权限 0600）或 `127.0.0.1:$FFOS_APP_PORT`，禁止绑定公网地址。
- 主进程只写 `FFOS_APP_DATA_DIR`/`FFOS_APP_CONFIG_DIR`；但 ffos 安装目录本身可能只读，抓包输出目录（dumpcap `-w`）需可写（当前用数据目录 `captures/<id>/`，不要写程序目录）。
- 页面与接口位于 `/apps/<id>/` 子路径下，前端资源与 API 请求必须使用相对路径（如 `./app.js`、`api/health`），不要以 `/` 开头。
- 不依赖 ffos 内部 Go 包；`go.mod` 只保留标准库（当前无第三方依赖）。
- 随包运行时定位：只信相对路径 `bin/`、`lib/`、`share/wireshark/`，子进程必须带 `LD_LIBRARY_PATH`、`WIRESHARK_DATA_DIR`、`WIRESHARK_CONFIG_DIR`；缺失时返回 `UPSTREAM_ERROR` 并 `tsharkAvailable:false`，不得崩溃。
- 实时抓包需 root（`manifest.json` 的 `schemaVersion: 2` + `permissions: ["root"]`）；`app-key.json` 需平台方按 `root` 权限签发；平台私钥不得提交仓库。
- `bin/server` 仍是占位脚本或缺少 `ui/index.html` 时打包脚本会拒绝打包；`pack-app.sh` 缺少随包运行时（`bin/tshark` 等）也会拒绝，打包前必须先 `make fetch-tshark && make build`。
- 采集丢包治理：`dumpcap -B` 默认 16 MiB、`-b filesize/files` 限盘、解析异步不阻塞采集；丢包统计在抓包结束时从 dumpcap 汇总行解析（`-S` 与 `-b` 互斥不可用于抓包），界面在停止后展示 Received/Dropped。
- 界面弹窗交互按用户确认：点「开始抓包」先弹抓包设置，确认后关闭弹窗开始抓包；`alert/confirm/prompt` 被宿主 sandbox 禁用，使用应用内自定义弹窗/Toast。
