<!-- doc-kit:claude begin -->
@AGENTS.md

> 上面一行把 `AGENTS.md` 的规则引进本文件；这个块由 doc-kit 维护，安装后不再改动。下面是这个项目自己的补充内容。
<!-- doc-kit:claude end -->

# ffos_tshark

本文件只放这个项目的补充内容。通用规则在 `AGENTS.md`，不要在这里重复。

## 构建与测试速查

- `make build`：构建 `bin/server`（`CGO_ENABLED=0 go build -trimpath -o bin/server ./server`）
- `make test`：`CGO_ENABLED=0 go test ./...`
- `make pack`：先 `make build`，再调用 `scripts/pack-app.sh` 生成 `dist/$(APP_ID).opkg`（`bin/server` 仍为占位脚本时拒绝打包）
- `make clean`：清除 `bin` 与 `dist`
- 文档自检：`python3 tools/doc_kit/doc_lint.py`；符号校验：`python3 tools/doc_kit/doc_symbols.py`

## 架构速览

当前为 ffos 独立应用模板骨架（尚未实现 ffos_tshark 业务）：Go 标准库后端 + 原生静态前端，无第三方依赖、无 Node 构建。

- 应用标识仍为模板占位：`manifest.json` 的 `id` 为 `com.example.app`、`name` 为 `Example App`、`version` 为 `0.1.0`；`go.mod` 模块名为 `example.com/myapp`；`Makefile` 的 `APP_ID` 为 `com.example.app`。
- `server/main.go`：`newHandler` 注册 `/api/hello` 返回收到的 ffos 身份头与路径，其余路径由 `ui/` 提供静态资源；`main` 监听 `FFOS_APP_SOCKET`（Unix socket）或 `127.0.0.1:$FFOS_APP_PORT`（默认端口 `defaultPort` = `18090`）。
- `ui/index.html`、`ui/app.js`：示例页面与 Host Bridge 消息（`ffos:context`、`ffos:window.setTitle`、`ffos:notify` 等）。
- `go.mod`、`Makefile`、`scripts/pack-app.sh`：独立 Go module、构建/测试/打包入口与 `.opkg` 白名单打包脚本。
- 实现 ffos_tshark 正式功能后，同步更新本速览与正式应用标识。

## 最容易违反的硬约束

- 服务只监听 `FFOS_APP_SOCKET`（Unix socket）或 `127.0.0.1:$FFOS_APP_PORT`，禁止绑定公网地址。
- 页面与接口位于 `/apps/<id>/` 子路径下，前端资源与 API 请求必须使用相对路径（如 `./app.js`、`api/hello`），不要以 `/` 开头。
- 工作目录按应用安装目录对待，读取前端文件用相对路径；应用数据写入 `FFOS_APP_DATA_DIR`，配置写入 `FFOS_APP_CONFIG_DIR`，不得写入程序目录。
- 不依赖 ffos 内部 Go 包；`go.mod` 只保留标准库（当前无第三方依赖）。
- 平台私钥绝不能提交到仓库或发给开发者；`app-key.json` 由平台方签发后放到工程根，缺失时仍可 `validate`/`pack`，但上传安装会返回 403 `APP_KEY_INVALID`。
- `bin/server` 仍是占位脚本或缺少 `ui/index.html` 时打包脚本会拒绝打包，打包前必须先 `make build`。
- Host Bridge 消息（`postMessage`）使用顶层字段 `type`/`v`/`appId`，`v: 1`。
