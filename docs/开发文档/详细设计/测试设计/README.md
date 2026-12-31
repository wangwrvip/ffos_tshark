# ffos_tshark 测试设计

更新日期：2026-12-31

## 分层与目录

测试分三层，各自有固定目录：

- 单元测试：`server/server_test.go`（当前单一测试文件，覆盖 HTTP 路由、命令构造、统计解析、截断解析、历史会话与删除；新增模块可按 `<文件>_test.go` 拆分并同步用例），白盒验证函数级行为（Go `testing`，仅标准库；桩脚本不依赖真实 dumpcap 权限）。
- 集成测试：本机真实 tshark 运行时的导入/查询/统计/导出冒烟（手工执行，结果记入测试记录）；HTTP 路由测试用 `httptest`（同 `server/server_test.go`）。
- 上板测试：真实 ffos 设备上安装 `.opkg`（amd64/arm64）后验证 root 权限实时抓包、丢包统计与界面操作。

## 编写顺序

先写单元测试锁定函数行为，再补集成测试覆盖模块协作，最后按风险排定上板测试；每层先写失败用例，再写实现。

## 模块索引

用例文档按模块一份，放在 `用例/<模块>.md`；表格里的「用例文档」列填这个路径。

| 模块 | 用例文档 | 状态 |
| --- | --- | --- |
| tshark | [用例/tshark.md](用例/tshark.md) | 已通过（本机）/ 待上板 |

新增模块时按下面的写法补一行：

```text
| <模块名> | [用例/<模块>.md](用例/tshark.md) | <状态> |
```

## 通过准则

- 单元与集成测试：`make test`（`CGO_ENABLED=0 go test ./...`）全部通过。
- 静态检查：`gofmt -l server` 无输出、`go vet ./server` 通过。
- 构建与打包：`make build`、`make pack`、`make build-linux-amd64/arm64`、`make pack-linux-amd64/arm64` 全部通过；`ffos-app validate .` 通过。
- 文档自检：`python3 tools/doc_kit/doc_lint.py` 与 `python3 tools/doc_kit/doc_symbols.py` 无 error。
- 出现失败时先确认是否预期失败并记录原因，不跳过断言。

## 执行入口

统一入口为 `make test`（Go 测试）；文档检查 `python3 tools/doc_kit/doc_lint.py`、`python3 tools/doc_kit/doc_symbols.py`；执行结果与失败日志记录到测试记录文档。
