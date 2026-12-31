# CHANGELOG

本文件按版本倒序记录 ffos_tshark 的更新说明；版本号以 `manifest.json` 的 `version` 为准。

## 0.1.0 — 2026-12-30

- 初始化 ffos_tshark 应用工程（基于 ffos 独立应用模板）：Go 标准库服务、`Makefile` 构建/测试/打包入口、`scripts/pack-app.sh`，以及 doc-kit 开发文档体系。
- 完成 `com.ffos.tshark`「Tshark 抓包分析」：`manifest.json` 为 schemaVersion 2 + `permissions: ["root"]`；随包分发 tshark 4.2.2 运行时（amd64/arm64，`scripts/fetch-tshark.sh` 非 root 抽取）；Go 服务实现 dumpcap 环形文件实时抓包、增量解析、接口/显示过滤、单包详情（协议树 + 十六进制）、统计（会话/端点/协议/IO/专家信息）、导出（pcap/pcapng，供 Wireshark 深入分析）与离线导入。
- 会话管理：支持删除抓包会话（顶栏「删除」+ 应用内确认弹窗，`DELETE api/captures/{id}`，运行中会话先停止 dumpcap 再删目录）与启动扫描历史会话（`captures/c-NNN` 作为 `history:true` 列出、首次查看惰性解析、可删除，新会话编号顺延不重号）。
- 前端采用 Wireshark 式三段布局（包列表 + 协议树 | 十六进制），「开始抓包」先弹抓包设置弹窗；统计与导出为应用内自定义弹窗（不使用被 sandbox 禁用的 `alert/confirm/prompt`）。
- 修复：dumpcap `-S` 与 `-b` 环形文件互斥导致抓包失败（改为退出时解析 stderr 汇总行更新 Received/Dropped）；ffos 数据目录权限导致 dumpcap 写文件 EACCES（服务逐级补 x 位）。
- 增强：环形文件覆盖检测与界面提示（`ringOverwritten`/`ringBanner`）；显示过滤字段/协议提示（`GET api/fields` + `<datalist>`/提示条）；ffos Host Bridge 消息（`ffos:window.setTitle`/`ffos:notify`）；打包白名单加入 `LICENSE.tshark`/`LICENSE.wireshark-common`。
- 验证：`make test` 通过；真实 tshark 4.2.2 端到端（导入/过滤/详情/统计/导出）；`ffos-app validate .` 通过；`make pack`（54 MB，解压 182 MB）与 amd64/arm64 跨架构构建通过；arm64 经 qemu 冒烟；本机 ffos 部署实测 lo 接口 ICMP 实时抓包 14 包、Received=14/Dropped=0；`python3 tools/doc_kit/doc_lint.py` 0 error / 0 warning，`python3 tools/doc_kit/doc_symbols.py` 35 PASS。
