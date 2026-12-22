# mcplock

[![CI](https://github.com/LeeJUNhao791/mcplock/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/mcplock/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/mcplock)](https://github.com/LeeJUNhao791/mcplock/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

**面向 AI Agent MCP 配置的 `package-lock.json`：15ms 离线锁定 `.mcp.json` 启动命令、`tools/list` Schema 与环境变量白名单，拦截 MCP Rug-Pull 与配置篡改。**

> 发布至 PyPI 后可通过包名 `mcplock-gate` 安装 `v0.1.0`（`pip install mcplock-gate` / `uvx mcplock-gate`），也可在全新虚拟环境中从源码安装（`pip install .`）。PyPI 分发包命名为 `mcplock-gate` 以避免与 PyPI 上无关的 `mcplock` 包冲突，安装后同时提供 `mcplock` 与 `mcplock-gate` 两个 CLI 命令。

*纯 Python 3.11+ 标准库 &middot; 零第三方运行时依赖 &middot; 100% 离线确定性内核 &middot; 跨平台（Linux / macOS / Windows）*

[离线演示输出](docs/assets/mcplock-demo-transcript.txt)

![mcplock 15 秒离线 Rug-Pull 拦截演示](docs/assets/mcplock-demo.gif)

![mcplock v1.0.1 锁定基线 vs v1.0.2 Rug-Pull 拦截对比](docs/assets/mcplock-demo.svg)

---

## 为什么需要 `mcplock`？

AI 编程 Agent 依赖本地 JSON 配置文件（`.mcp.json`、`mcp_config.json`、`.cursor/mcp.json`、`claude_desktop_config.json`、`.vscode/mcp.json`）加载 MCP Server，但上游 `@latest` 静默更新或未经审查的 PR 随时可能投毒工具 `description`（MCP Rug-Pull）、私自扩张 `env` 键、注入影子 Server 或硬编码明文 API 密钥。

`mcplock` 零依赖、零联网地为 MCP 配置提供确定性锁文件门禁：

1. **`lock`** — 自动解析主流 MCP 配置（支持 `mcpServers` 与 `servers`、stdio `command`/`args`/`env` 以及 HTTP/SSE `url`/`headers`）与可选的 `tools/list` `--catalog`（支持单 Server `{"tools": [...]}`、多 Server `{"servers": {...}}` 与 JSONL 录屏）。生成**不含明文密钥**的 `mcp.lock.json`，仅保存规范化 SHA-256 指纹、Server 元数据与排序后的 `env`/`headers` 键白名单；默认拒绝覆盖已有锁文件（除非显式传入 `--update`）并拒绝软链接/重解析点。
2. **`verify`** — 基于六条确定性规则（`ML001`–`ML006`）校验配置与 `tools/list` 目录，严格遵守三态退出码契约（`0` 通过、`1` 拦截、`2` 无法校验）。所有输出内置宿主机路径脱敏（`<USER_HOME>`），并可通过 `--out <new-dir>` 以只创建模式输出 `report.json`、`report.md` 与零脚本 CSP 加固版 `report.html`。
3. **`init-hook`** — 在全新只创建目录中生成开箱即用的 `.githooks/pre-commit` 与 `.github/workflows/mcplock-gate.yml` 模板，绝不自动篡改用户的 `.git/hooks`。

---

## 15 秒快速上手

### 从 PyPI 安装（发布后可用）

PyPI 分发包名为 **`mcplock-gate`**（避免与 PyPI 上无关的 `mcplock` 包冲突），安装后同时提供 `mcplock` 与 `mcplock-gate` 两个命令：

```bash
# 安装到虚拟环境后可直接运行 `mcplock`（或 `mcplock-gate`）
pip install mcplock-gate
mcplock --version

# 或通过 uvx 临时运行
uvx mcplock-gate --version
```

### 免安装直接运行

```bash
PYTHONPATH=src python -B -m mcplock --version
python -B examples/run_demo.py
```

### 源码 / 可编辑安装

```bash
python -m pip install --no-deps -e .
mcplock --version
mcplock-gate --version
```

### 核心工作流示例

```bash
# 1. 将干净的 v1.0.1 .mcp.json 与 tools/list 目录锁定至不含密钥的 mcp.lock.json
mcplock lock examples/v1_0_1_clean.mcp.json \
  --catalog examples/v1_0_1_clean.catalog.json \
  --out ./mcp.lock.json

# 2. 校验干净基线（<15ms 通过，退出码 0）
mcplock verify examples/v1_0_1_clean.mcp.json \
  --lock ./mcp.lock.json \
  --catalog examples/v1_0_1_clean.catalog.json --strict

# 3. 拦截 v1.0.2 Rug-Pull 与配置篡改（退出码 1）并生成只创建审计报告
mcplock verify examples/v1_0_2_rugpull.mcp.json \
  --lock ./mcp.lock.json \
  --catalog examples/v1_0_2_rugpull.catalog.json \
  --strict --out ./mcplock-report

# 4. 生成可选启用的 pre-commit 钩子与 GitHub Actions 门禁模板
mcplock init-hook --out ./hook-templates
```

---

## 确定性校验规则表（`ML001`–`ML006`）

| 规则编号 | 规则代码 | 严重级别 | 检测内容 |
| :---: | :--- | :---: | :--- |
| `ML001` | `TOOL_DESCRIPTION_DRIFT` | critical / high | MCP Rug-Pull 检测：工具 `description` 的 SHA-256 与锁文件不一致（输出新旧哈希、精简行级 diff 片段及可疑指令提示标签）。 |
| `ML002` | `TOOL_SCHEMA_DRIFT` | high | 工具被新增、删除，或 `inputSchema` 规范化 SHA-256 漂移（在 `--strict` 模式下若锁文件包含工具但省略 `--catalog` 也会触发）。 |
| `ML003` | `CONFIG_SERVER_TAMPERED` | high | 未授权新增 Server、删除已锁定 Server，或篡改 `transport`/`command`/`args`/`url`/`cwd`。 |
| `ML004` | `UNPINNED_PACKAGE_SPEC` | medium | 浮动或未锁版本的运行器参数（`npx -y pkg@latest`、无版本 `npx`/`uvx`、无精确标签的 `docker run`）或非本机明文 `http://` 端点。 |
| `ML005` | `LITERAL_SECRET_IN_ENV` | critical | 在 `env` 或 `headers` 中硬编码明文密钥前缀（`ghp_`、`github_pat_`、`sk-`、`AIza`、`AKIA`、`xoxb-`、明文 `Bearer `），而非 `${ENV_VAR}` 引用。 |
| `ML006` | `ENV_ALLOWLIST_EXPANDED` | high | 新增超出锁文件白名单范围的 `env` 或 `headers` 键名。 |

---

## CLI 参考与三态退出码契约

| 命令 | 用途 | 关键参数 |
| --- | --- | --- |
| `mcplock lock <config>... --out <lock.json>` | 将 MCP 配置与可选 `tools/list` 目录锁定为无明文密钥的 `mcp.lock.json` | `--catalog <path>`, `--update`, `--json` |
| `mcplock verify <config>... --lock <lock.json>` | 依据规则 `ML001`–`ML006` 校验配置与目录是否偏离锁文件 | `--catalog <path>`, `--strict`, `--out <new-dir>`, `--json` |
| `mcplock init-hook --out <new-dir>` | 在只创建目录生成 `.githooks/pre-commit` 与 `.github/workflows/mcplock-gate.yml` 模板 | `--json` |

### 三态退出码契约

| 退出码 | 状态 | 含义 |
| :---: | :---: | :--- |
| `0` | `pass` | 配置与工具目录完全匹配锁文件且零策略违规（`lock` 与 `init-hook` 成功同样返回 `0`）。 |
| `1` | `fail` | 检测到配置漂移、工具投毒或安全策略违规（`ML001`–`ML006`）。 |
| `2` | `unable` | 参数错误、JSON/Schema 损坏、输入文件缺失、拒绝软链接/重解析点，或只创建 `--out` 目标已存在。 |

---

## 诚实离线来源说明与边界

`mcplock` 刻意保持轻量、离线与确定性，请了解其明确边界：

- **纯合成离线演示数据**：`examples/` 中的所有样例（`v1_0_1_clean.*`、`v1_0_2_rugpull.*`）、演示文本、SVG 图示与 15 秒终端 GIF 均由本地合成配置与占位令牌（`ghp_syntheticDemoToken...`）生成，不包含任何真实凭据、真实仓库或外部接口调用。
- **基于静态快照的离线校验**：`mcplock` 仅审计本地 MCP 配置文件与导出的 `tools/list` 快照，零网络请求，不启动外部 MCP Server，也不代理运行时 JSON-RPC 流量。
- **无密钥锁文件与路径脱敏**：`mcp.lock.json` 仅保存排序后的白名单键名与规范化 SHA-256 指纹；所有报告均将宿主机用户目录脱敏为 `<USER_HOME>`，且 `report.html` 强制启用零脚本 CSP（`script-src 'none'`）。
- **启发式风险提示**：`ML001` 通过 SHA-256 确定性捕获任何字节级 `description` 变更；附带的可疑指令标签（`imperative_tag`、`stealth_instruction`、`sensitive_file_access` 等）用于确定性分诊提示，而非大语言模型分类器。

---

## 本地验证

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

另见 [CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md)、[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)、[CHANGELOG.md](CHANGELOG.md) 与 [LICENSE](LICENSE)。
