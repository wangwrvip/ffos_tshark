# ffos_tshark

`com.ffos.tshark`（显示名「Tshark 抓包分析」）是 ffos 的网络抓包分析应用：

- Go 原生 HTTP 服务（`server/`）+ 原生 HTML/CSS/JS 界面（`ui/`，无需 node 构建链）；
- 随包分发 tshark 运行时（`tshark`、`dumpcap`、`capinfos`、`mergecap` + 依赖库 + `share/wireshark` 协议数据 + GPL 许可说明 `LICENSE.tshark`/`LICENSE.wireshark-common`，Linux amd64/arm64，Ubuntu noble 4.2.2），目标板无需预装 wireshark；
- 实时抓包：选择接口、BPF 捕获过滤、snaplen、混杂模式、自动停止条件；`dumpcap -w` 写 pcapng 环形文件，服务端异步增量解析，界面实时显示包列表；
- 缓存与丢包控制：采集缓冲 `-B`（默认 16 MiB，可配）、环形文件 `-b filesize/files` 限盘（覆盖发生时界面提示最早数据可能已被覆盖）、解析异步限流不阻塞 dumpcap；丢包统计在抓包结束时解析 dumpcap 汇总行（`-S` 与 `-b` 互斥，不能用于抓包）；
- 界面三段式（Wireshark 风格）：顶部工具栏 + 全宽包列表 + 下方左右分栏（协议树 `tshark -V` | 十六进制 `tshark -x`）；抓包设置/统计/导出用弹窗；
- 显示过滤 `-Y`（服务端 `tshark -Y` 精确过滤，前端过滤输入提供字段/协议提示）、单包详情、统计（会话/端点/协议层级/IO 速率/专家信息）、导出 `.pcapng`/`.pcap`（可选显示过滤）供桌面 Wireshark 深入分析、打开已有 pcap/pcapng 文件离线分析；
- 会话管理：顶栏「删除」按钮（应用内确认弹窗）删除当前会话及其 `captures/<id>/` 记录文件；服务启动时扫描 `captures/` 下遗留的 `c-NNN` 目录作为「历史会话」列出（首次查看时惰性解析），同样可查看与删除；新会话编号自动顺延不与历史目录重号；
- 实时抓包需要 root：`manifest.json` 为 `schemaVersion: 2` + `permissions: ["root"]`；`app-key.json` 由平台方按 root 权限签发。

## 目录结构

```text
.
├─ manifest.json           # 应用清单 schemaVersion 2（com.ffos.tshark / Tshark 抓包分析 / 0.1.0）
├─ icon.svg                # 应用图标
├─ app-key.json            # 平台方签发的公开授权文件（随包原样打入包根）
├─ LICENSE.tshark          # 构建产物：随包 GPL 许可说明（由 make build 从 third_party 复制）
├─ LICENSE.wireshark-common # 构建产物：随包 GPL 许可说明
├─ go.mod                  # module example.com/ffos-tshark（仅标准库）
├─ Makefile                # fetch-tshark / build / test / pack / clean 与跨架构目标
├─ server/                 # Go 服务：运行时定位、抓包会话、增量解析、查询/统计/导出、API、入口与测试
├─ ui/                     # 前端：index.html、styles.css、app.js
├─ scripts/
│  ├─ fetch-tshark.sh      # 下载并解包 Ubuntu noble 的 tshark 运行时（amd64/arm64）
│  ├─ pack-app.sh          # 打包 .opkg（运行时白名单 + 随包 tshark 运行时）
│  └─ pack-arch.sh         # 按架构暂存产物后打包，不覆盖本机构建
├─ third_party/tshark/...  # fetch-tshark 解包的运行时（构建输入，不入包、不入库）
├─ docs/开发文档/           # doc-kit 文档（需求/设计/用例/计划/测试记录/检查）
├─ dist/                   # .opkg 打包产物
├─ bin/                    # 本机构建产物 bin/{server,tshark,dumpcap,capinfos,mergecap}
├─ lib/                    # 本机构建产物：随包依赖库（170 MiB）
├─ share/wireshark/        # 本机构建产物：协议/字段/值表数据（约 3.2 MiB）
└─ .ffos-dev/              # 本地调试数据（默认）
```

## 构建、测试与打包

```bash
make fetch-tshark    # 下载并解包 tshark 运行时（amd64 + arm64）到 third_party/tshark/v4.2.2/linux-<arch>/
make test            # CGO_ENABLED=0 go test ./...（桩脚本覆盖命令构造/统计解析/截断解析，不依赖真实 dumpcap 权限）
make build           # 构建 bin/server，并复制运行时到 bin/、lib/、share/wireshark/
make pack            # make build 后生成 dist/com.ffos.tshark.opkg
make clean           # 删除 bin、dist、lib、share、third_party、.tmp（不含 build/）
ffos-app validate .  # 校验清单/界面/服务命令/app-key（通过则输出 校验通过：com.ffos.tshark@0.1.0（service））
```

### 跨架构构建与打包

```bash
make build-linux-amd64     # 输出 build/linux-amd64/{bin/{server,tshark,dumpcap,capinfos,mergecap},lib,share/wireshark}
make build-linux-arm64
make pack-linux-amd64      # 生成 dist/com.ffos.tshark-linux-amd64.opkg
make pack-linux-arm64      # 生成 dist/com.ffos.tshark-linux-arm64.opkg
```

打包产物约 54 MB（压缩后），解压后约 181 MiB（190 MB，低于 ffos 200 MiB 包限；`lib/` 170 MiB 主要是 `libwireshark.so.17` 119.0 MiB（124.8 MB）与 `libicudata.so.74` 29.4 MiB（30.8 MB），均为必要依赖）。系统基础库（glibc/libm/libstdc++/libgcc_s）由目标系统提供，不随包分发。

## 本地调试

```bash
ffos-app dev . --listen 127.0.0.1:18090
# 浏览器访问 http://127.0.0.1:18090/apps/com.ffos.tshark/
```

或直接运行：

```bash
FFOS_APP_DATA_DIR=/tmp/tshark/data FFOS_APP_CONFIG_DIR=/tmp/tshark/config \
  FFOS_APP_PORT=18190 ./bin/server
```

本机非 root 时 `dumpcap` 无法打开网卡抓包（会话标记 `failed` 并给出错误）；界面、离线导入/分析/统计/导出正常可用。ffos 中以 root 运行。

## 对接约定

- 服务只监听 `FFOS_APP_SOCKET`（Unix socket，权限 0600）或 `127.0.0.1:$FFOS_APP_PORT`，不绑定公网地址。
- 工作目录是应用安装目录（tshark 运行时按 `bin/`、`lib/`、`share/wireshark/` 相对路径定位，子进程通过 `LD_LIBRARY_PATH`、`WIRESHARK_DATA_DIR`、`WIRESHARK_CONFIG_DIR` 使用随包路径）。
- 应用数据写入 `FFOS_APP_DATA_DIR`（抓包文件在 `captures/<id>/`，临时导出在 `tmp/`），配置写入 `FFOS_APP_CONFIG_DIR`，不写程序目录。
- 前端资源与 API 使用相对路径（`./app.js`、`api/captures` 等），经 `/apps/com.ffos.tshark/` 子路径访问。

## 常见错误

| 现象 | 处理 |
| --- | --- |
| `make build` 提示缺少 `third_party/tshark/.../bin/tshark` | 先执行 `make fetch-tshark`（需要网络访问 Ubuntu 源/镜像） |
| 开始抓包返回 `CAPTURE_START_FAILED` 或状态 `failed` | 检查进程是否有 root/CAP_NET_RAW 权限；确认接口名存在 |
| `pack` 报缺少扩展运行时 | 先执行 `make fetch-tshark && make build` |
| 抓包有丢包（Received/Dropped 提示） | 增大采集缓冲 `-B`、缩小捕获过滤范围，或降低采集速率 |
| 显示过滤器返回 `INVALID_FILTER` | 检查 Wireshark 显示过滤语法（如 `tcp.port == 80`） |
| 运行时不可用（`tsharkAvailable:false`） | 确认安装包内含 `bin/tshark`、`bin/dumpcap`、`lib/`、`share/wireshark/` |
