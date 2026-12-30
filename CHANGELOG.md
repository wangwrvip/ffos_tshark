# CHANGELOG

本文件按版本倒序记录 ffos_tshark 的更新说明；版本号以 `manifest.json` 的 `version` 为准。

## 0.1.0 — 2026-12-30

- 初始化 ffos_tshark 应用工程（基于 ffos 独立应用模板）：Go 标准库服务、示例前端页面、`Makefile` 构建/测试/打包入口与 `scripts/pack-app.sh`，以及 doc-kit 开发文档体系。
- 当前应用标识仍为模板占位（`com.example.app` / `Example App`），tshark 正式功能尚未实现。
- 验证：`make test` 通过；`python3 tools/doc_kit/doc_lint.py`、`python3 tools/doc_kit/doc_symbols.py` 通过。
