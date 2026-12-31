# 测试记录

本目录记录测试过程与结果，按「过程、用例、问题、结论」分开保存，便于回溯与复现。

## 记录文件表

| 文件 | 说明 |
| --- | --- |
| [测试日志](测试日志.md) | 按时间顺序记录每次测试的操作与观察（核心记录）。 |
| [用例执行记录](用例执行记录.md) | 按用例编号记录执行矩阵与结论。 |
| [缺陷与异常](缺陷与异常.md) | 记录发现的问题：现象、复现、日志、定位与状态。 |
| [测试报告](测试报告.md) | 阶段性或总体测试报告与结论。 |

## 总体进展

| 阶段 | 范围 | 状态 | 备注 |
| --- | --- | --- | --- |
| 阶段 1（2026-12-30） | TASK-001 / REQ-001 AC-1～AC-10 | 本机通过，部分待补 | 16 用例：通过 12、部分 3（TC-003/014/015）、未测 1（TC-012）；遗留：真实 ffos 设备上板、实时抓包期间丢包统计不可得、浏览器交互自动化未跑通 |
| 阶段 2（2026-12-31） | TASK-002 删除/历史会话 | 本机通过 | 3 用例（TC-017～019）通过；遗留：前端浏览器交互自动化、未重新打包部署与上板 |
| 文档评审修复（2026-12-31） | 文档与实现对齐、环形覆盖提示、字段提示、Host Bridge、LICENSE 打包 | 本机通过 | 见 `记忆/进度记忆.md` 与详细设计修改日志；上板/浏览器交互仍待补 |

## 环境信息

- 主机与系统：Linux（Ubuntu noble 兼容环境，内核 6.8），bash；本机以非 root 运行（实时网卡抓包需 root/上板验证）。
- 构建与运行：Go 1.25.1（`go.mod` 声明 `go 1.22`），`CGO_ENABLED=0`；`make test` 用桩 `tshark`/`dumpcap`/`mergecap`，不依赖真实 dumpcap 权限。
- 随包运行时：Ubuntu noble `tshark` 4.2.2（`bin/tshark --version` → `TShark (Wireshark) 4.2.2`），amd64/arm64 两套 `third_party/tshark/v4.2.2/linux-<arch>/`。
- 前端：原生 HTML/CSS/JS 无构建链，`node --check ui/app.js` 校验语法；无 headless 浏览器自动化（环境受限）。

## 测试入口

- 单元/集成测试：`make test`（`CGO_ENABLED=0 go test ./...`，当前 13 个 `Test*` 全部位于 `server/server_test.go`）。
- 静态检查：`gofmt -l server`、`go vet ./server`、`node --check ui/app.js`。
- 文档检查：`python3 tools/doc_kit/doc_lint.py`、`python3 tools/doc_kit/doc_symbols.py`。
- 构建/打包：`make build`、`make pack`、`make build-linux-{amd64,arm64}`、`make pack-linux-{amd64,arm64}`、`ffos-app validate .`（本机未安装 `ffos-app` 时需在宿主环境补验）。
- 日志与结果：测试日志见 `测试日志.md`，用例矩阵见 `用例执行记录.md`，缺陷见 `缺陷与异常.md`，阶段结论见 `测试报告.md`。
