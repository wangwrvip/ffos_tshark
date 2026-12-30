# tshark 测试用例

| 属性 | 值 |
| --- | --- |
| 模块 | tshark |
| 关联设计 | 详细设计/tshark/README.md |
| 更新日期 | 2026-12-30 |

## 用例清单

| 编号 | 关联需求 | 前置条件 | 步骤 | 预期 | 自动化 |
| --- | --- | --- | --- | --- | --- |
| TC-TSHARK-001 | REQ-001 | `manifest.json` 已改为 `com.ffos.tshark`、`schemaVersion: 2`、`permissions: ["root"]` | 1. 执行 `ffos-app validate .` 2. 执行 `make pack` 3. `tar -tzf` 查看包成员 | 校验通过；包内仅白名单（`manifest.json`、`icon.svg`、`ui/`、`bin/server`、随包 tshark 运行时）；返回 0 | `make test` 中的 manifest/pack 检查 + 手工 |
| TC-TSHARK-002 | REQ-001 | 服务可运行；本地模拟 `dumpcap -D` 输出 | 1. `GET api/interfaces?q=enp` | 返回 200 JSON，`interfaces` 只包含匹配接口；`q` 为空返回全部 | `server/tshark_test.go` 的接口过滤测试 |
| TC-TSHARK-003 | REQ-001 | 存在可用 dumpcap（或桩） | 1. `POST api/captures` 带 `interface=lo`、`filter=tcp port 80`、`bufferMiB=16`、`ringFilesizeMB=64`、`ringFiles=4` 2. `GET api/captures/{id}` 3. 阻塞后 `POST api/captures/{id}/stop` | 返回 201 与 running 状态；配置值写入调用参数；停止后状态 stopped、数据保留 | `server/capture_test.go`（桩进程） |
| TC-TSHARK-004 | REQ-001 | 桩 dumpcap 输出 `-S` 统计行 `lo 100 3` | 1. 抓包运行 2 秒 2. 请求 `GET api/captures/{id}` 或 `events` | 响应中 `received=100`、`dropped=3`；丢包 >0 时界面/响应标记提示 | `server/stats_parse_test.go` |
| TC-TSHARK-005 | REQ-001 | 样例 pcap/pcapng | 1. 配置显示过滤器 `tcp` 2. `GET api/captures/{id}/packets?filter=tcp&limit=10` | 只返回匹配包，分页正确，`total` 正确 | `server/query_test.go` |
| TC-TSHARK-006 | REQ-001 | 样例 pcap | 1. 请求单包详情 `GET api/captures/{id}/packets/1/detail` | 返回 200，`tree` 含协议层级文本，`hex` 含十六进制 | `server/detail_test.go` |
| TC-TSHARK-007 | REQ-001 | 样例 pcap | 1. `stats?type=conv`、`endpoints`、`protocols`、`io`、`expert` 分别请求 | 各返回 200，`text` 非空；不支持的 type 返回 `INVALID_REQUEST` | `server/stats_test.go` |
| TC-TSHARK-008 | REQ-001 | 样例 pcap | 1. `export?format=pcapng`（可带 filter）下载 2. 用 `capinfos`/tshark 读取导出文件 | 下载成功且为合法 pcapng；filter 生效；`pcap` 格式转换成功 | `server/export_test.go` + 手工 `capinfos` |
| TC-TSHARK-009 | REQ-001 | 截断的 pcap/pcapng（保留前若干完整包） | 1. 调用解析/增量读取 | 返回已完整包列表，不因 `cut short` 报致命错误；进程不崩溃 | `server/parse_test.go` |
| TC-TSHARK-010 | REQ-001 | 移除/破坏随包 tshark 运行时 | 1. `GET api/health` 2. 尝试开始抓包/查询 | `tsharkAvailable=false`；请求返回明确 `UPSTREAM_ERROR`；静态页面仍可打开 | `server/runtime_test.go` |
| TC-TSHARK-011 | REQ-001 | 抓包进行中且文件持续增长 | 1. 以 500ms 周期解析 2. 检查包列表追加 | 包按游标增量追加，不重复全文件重解析；解析期间抓包进程 `-S` 统计不受阻塞 | `server/incremental_test.go` |
| TC-TSHARK-012 | REQ-001 | 启动服务并注入 `FFOS_APP_SOCKET` | 1. 启动 2. 检查 socket 权限 3. `curl --unix-socket` 请求 `api/health` | 监听 Unix socket 权限 `0600`，接口可用，返回 JSON | 集成测试/手工 |
| TC-TSHARK-013 | REQ-001 | 配置非法（接口不存在、坏过滤） | 1. `POST api/captures` | 返回 400 `INVALID_REQUEST` 或 `CAPTURE_START_FAILED`，不残留目录/进程 | `server/capture_test.go` 边界用例 |
| TC-TSHARK-014 | REQ-001 | 采集目录写满环形上限 | 1. 配置小 `ringFilesizeMB`/`ringFiles` 抓包 2. 观察目录文件 | 旧文件被 dumpcap 覆盖，磁盘占用不超过上限；界面给出覆盖提示 | 手工/桩测试 |
| TC-TSHARK-015 | REQ-001 | 前端静态页面 | 1. 浏览器打开 `/apps/com.ffos.tshark/` 2. 检查资源与 API 路径 | 所有资源/API 为相对路径（无 `/` 开头）；Host Bridge `v:1` 消息正常 | `ui/app_test.mjs`（node）+ 手工 |
| TC-TSHARK-016 | REQ-001 | 文档与符号规则表已更新 | 1. 运行 `doc_lint.py` 2. 运行 `doc_symbols.py` | 0 error / 0 warning、符号全部 PASS | 命令 |

## 维护规则

- 每个模块一份，TC 编号在本文件内递增；跨模块用例放主模块并注明。
- 关联需求写 `REQ-xxx`；纯重构 / 杂务写 `—`。
- 「自动化」写具体测试文件与用例名，便于在用例执行记录里回填结果。
