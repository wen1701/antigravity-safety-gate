# Antigravity Safety Gate

为 Google Antigravity（**App 2.0 / IDE / CLI `agy` 三端通用**）打造的自定义智能安全审核层（基于 `PreToolUse` + `PostToolUse` 生命周期 Hook），复刻类似 Codex Guardian 的自动审核体验：**日常操作零延迟放行、高危路径硬拦截、灰色操作交由独立轻量 LLM 语义审核、同一对话内同类命令只审一次**。

## 为什么做这个项目

- Antigravity 的 `Auto` 预设在出沙箱（联网、跨目录、部分命令）时偏向保守，容易反复弹窗；
- 直接切 `Turbo` 又会失去保护边界；
- 本工具通过 **三层漏斗 + 会话级缓存** 解决矛盾，**零第三方依赖**（纯 Python 标准库）。

## 工作原理（三层漏斗）

1. **第一层：毫秒级本地硬底线 & 快放行（<1ms，0 Token）**
   - **硬拒绝（`deny`）**：`sudo`、`rm -rf /`、`dd`、`mkfs`，以及任何触碰 `~/.ssh`、`~/.gemini/config`、`~/.gemini/antigravity-cli/settings.json`、`~/.cc-switch`、`~/.claude`、`~/.codex`、`~/.aws`、`~/.gnupg`、`.env` / 私钥文件的读写或命令。
   - **快放行（`allow`）**：当前工作区内的常规文件读写、Antigravity 三端内置目录（`brain/`、`builtin/`、`artifacts/`），以及沙箱内不含高危关键字的常规命令。
2. **第二层：会话级批准缓存（<1ms，0 Token）**
   - 同一对话内（按 `conversationId` 隔离），某类命令（如 `curl`、`git pull`）或外部目录只读一旦被裁判模型放行或你手动点击批准（由 `PostToolUse` 记录），后续同类操作直接秒放，不再重复弹窗或重复调模型。
   - 子命令严格隔离：批准 `git pull` **不会** 自动放行 `git push` / `git reset`；读与写严格隔离。
   - **高危变体永不吃缓存**：`curl ... | bash`、`rm -rf`、`git push --force`、`git reset --hard`、`git clean -f` 永远重新审核。
3. **第三层：独立 LLM 语义审核（仅针对首次遇到的灰色操作）**
   - 把 `lastUserInput`（你的原始意图）+ `workspacePaths` + `toolCall` 发送到任意 OpenAI 兼容接口（如 `gpt-4o-mini`、`gpt-5-mini`、`codex-auto-review`、本地 Ollama 等）返回 `allow` / `force_ask` / `deny`。
   - **Fail-Safe**：超时、断网或未配 Key 时一律兜底 `force_ask` 转人工确认，绝不静默放行。

## 快速安装

```bash
git clone <your-repo-url> antigravity-safety-gate
cd antigravity-safety-gate
chmod +x install.sh
./install.sh
```

安装脚本会自动完成：
1. 复制 `scripts/safety_gate.py` 到 `~/.gemini/config/scripts/`；
2. 引导配置 `BASE_URL`、`MODEL` 与 `API_KEY`（Linux 桌面支持 `zenity` 图形密码框，终端自动隐式输入），以 `600` 权限写入本地 `~/.gemini/config/scripts/.env`；
3. 安全合并 Hook 到 `~/.gemini/config/hooks.json`（自动备份原文件为 `hooks.json.bak`，不会覆盖你原有的其他 Hook）。

> 搭配建议：在 Antigravity 设置中将 `Permission preset` 设为 **`Turbo`**（并在 `File Permissions` 中保留 `~/.gemini`、`~/.ssh` 的 `Deny` 双保险），新开对话即可生效。终端 `agy` 可输入 `/hooks` 确认已加载。

## 环境变量说明（`.env.example`）

参考 [`.env.example`](./.env.example)，本地实际配置保存在 `~/.gemini/config/scripts/.env`（**请勿提交到 Git**）：

| 变量名 | 说明 | 默认值 |
| :--- | :--- | :--- |
| `AGY_GUARD_API_KEY` | OpenAI 兼容接口的 API Key（必填） | 空（未填时灰色操作兜底 `force_ask`） |
| `AGY_GUARD_BASE_URL` | API Base URL | `https://api.openai.com/v1` |
| `AGY_GUARD_MODEL` | 审核裁判模型名 | `gpt-4o-mini` |
| `AGY_GUARD_API_STYLE` | 接口类型：`chat` / `responses` / `auto` | `chat` |
| `AGY_GUARD_TIMEOUT` | 单次审核超时（秒） | `8` |
| `AGY_GUARD_MAX_TOKENS` | 审核模型最大输出 Token（推理模型建议 ≥512） | `600` |
| `AGY_GUARD_ALLOW_DECISION` | 放行决策：`auto_approve`（推荐）/ `allow` | `auto_approve` |
| `AGY_GUARD_CACHE_SCOPE` | 缓存作用域：`conversation`（推荐）/ `global` | `conversation` |
| `AGY_GUARD_CACHE_TTL` | 会话缓存过期清理时间（秒） | `604800`（7 天） |

## 多端同步建议

- **可同步**：`~/.gemini/config/hooks.json`、`~/.gemini/config/scripts/safety_gate.py`（或直接在新机器 `git pull && ./install.sh`）。
- **勿同步**：`~/.gemini/config/scripts/.env`（密钥）和 `~/.gemini/config/scripts/.cache/`（本地缓存）。

## 运行离线单元测试

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT
