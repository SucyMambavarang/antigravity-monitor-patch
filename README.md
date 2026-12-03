# antigravity-monitor-patch

针对 Google Antigravity 后台静默风控评估器（`agy_tool_safety` / `sir_flash_lite` / `severe_internal_risks_agy`，参见社区讨论 GitHub Issue #1886）的等长二进制灭活补丁工具，支持 **Windows x64** 与 **macOS（Apple Silicon ARM64 / Intel x86_64 / Universal）**。

> [!WARNING]
> **风险提示与免责声明**
> - **违反服务条款（ToS）风险**：本工具会直接修改 Antigravity 客户端二进制文件（`language_server`），属于对闭源客户端的本地二进制 Patch，可能违反 Google / Antigravity 的服务条款，理论上存在触发账号风控或封禁的风险。
> - **安全防护降低**：禁用后台安全监控评估器后，客户端将不再对 Agent 的工具调用执行云端 LLM 风险拦截；请在可信的本地开发环境中使用，并自行对执行的命令与代码负责。
> - **版本更新覆盖**：Antigravity 客户端自动升级会覆盖 `language_server`，届时补丁将失效，需要重新执行 `apply`；若新版二进制结构发生重大变更，脚本会报错中止而不会破坏原文件。
> - **自担风险**：本项目仅用于技术原理研究与个人本地环境自测，使用前脚本会自动创建 `.bak-monitors-unpatched` 原始备份，支持一键回滚（`revert`）。

---

## 一、作用（解决什么问题）

在 Antigravity 部分版本中，客户端后端 `language_server` 在每次 Agent 调用工具前后，会在后台静默触发安全监控流水线：

1. 先运行本地启发式检查 `agy_tool_safety` 与轻量前置模型 `sir_flash_lite`。
2. 一旦初筛误报（例如上下文中出现 SSH、私钥、远程脚本、`git push`、配置修改等常规运维/开发内容）或遇到限流（HTTP 429），会升级调用重型复审模型 `severe_internal_risks_agy`，将**整条对话的完整上下文历史**全量送审。
3. 这类后台调用**不计入前端对话记录与用量面板**，但直接消耗账号的 5 小时 / 周配额；前端的“极速模式”仅关闭本地确认弹窗，无法关闭此层。

本工具用于在本地彻底禁用上述 3 个后台评估器的实例化与触发，避免隐形配额消耗与粘性轨迹误报。

---

## 二、实现原理

本工具采用**双层等长二进制补丁**方案（不改变 PE / Mach-O 文件大小，无需第三方 Python 依赖）：

### 1. 静态配置层（`MonitorsConfig` 原位等长覆写）
定位 `language_server` 二进制内嵌的 `# proto-message: MonitorsConfig` textproto 区块，将以下三个条目的 `enabled: true`（13 字节）原位等长替换为 `enabled:false`（13 字节）：
- `agy_tool_safety`
- `sir_flash_lite`
- `severe_internal_risks_agy`

### 2. 代码入口层（Go `.text` 动态符号短接，防云端热下发复活）
由于服务端仍可能通过 `sonar_monitors_config_textproto` 动态下发配置，脚本会解析 PE（Windows）或 Mach-O 64-bit（macOS）段表及 Go 1.20+ `gopclntab`，动态定位 `agent_monitoring/jetski` 包下的 3 个核心入口并写入归零返回桩：

| Go 符号 | x86_64 机器码桩 | ARM64 机器码桩 | 效果 |
| :--- | :--- | :--- | :--- |
| `jetski.getMonitorsConfig` | `31 c0 31 db 31 c9 c3` | `e0 03 1f aa e1 03 1f aa e2 03 1f aa c0 03 5f d6` | 直接返回空配置 / nil |
| `jetski.newToolEvaluatorsFromMonitorsConfig` | `31 c0 31 db 31 c9 31 ff 31 f6 c3` | `e0..e4 03 1f aa c0 03 5f d6` | 返回空工具评估器切片 |
| `jetski.newPostInvocationEvaluatorFromMonitorsConfig` | `31 c0 c3` | `e0 03 1f aa c0 03 5f d6` | 返回 nil 后置评估器 |

### 3. 平台适配细节
- **Windows**：自动探测 `%LOCALAPPDATA%\Programs\antigravity\resources\bin\language_server.exe`；若进程正在运行，通过 NTFS 原子重命名交换（`*.running-*.old`）完成热替换。
- **macOS**：自动探测 `/Applications/Antigravity.app`（及 `~/Applications/Antigravity.app`）下的 `language_server*`；支持单架构 ARM64 / x86_64 及 Universal Fat Mach-O；修改完成后自动执行 `codesign --force --sign -` 临时重签，避免 Apple Silicon 触发 `SIGKILL (Code Signature Invalid)`。

---

## 三、使用方法

前置要求：**Python 3.8+**（仅使用标准库，无需 `pip install`）。

### Windows (x64)

```powershell
# 查看当前状态
python patch_safety_monitors.py status

# 应用补丁（也可直接双击 install.bat）
python patch_safety_monitors.py apply

# 还原备份（也可直接双击 revert.bat）
python patch_safety_monitors.py revert
```

### macOS (Apple Silicon ARM64 / Intel x86_64)

```bash
# 查看当前状态
python3 patch_safety_monitors_macos.py status

# 应用补丁并自动 ad-hoc 重签（也可运行 install_mac.command）
python3 patch_safety_monitors_macos.py apply

# 还原备份（也可运行 revert_mac.command）
python3 patch_safety_monitors_macos.py revert
```

> **提示**：
> - 若 Antigravity 安装在非默认路径，可通过 `--exe <language_server 完整路径>` 手动指定。
> - 看到输出 JSON 中 `"allDisabled": true`（macOS 同时包含 `"codesign": "ok(adhoc)"`）后，**完全退出并重启 Antigravity** 即可生效。

---

## 四、文件清单

- `patch_safety_monitors.py` — Windows x64 补丁脚本
- `install.bat` / `revert.bat` — Windows 一键安装 / 还原脚本
- `patch_safety_monitors_macos.py` — macOS ARM64 / x86_64 通用补丁脚本
- `install_mac.command` / `revert_mac.command` — macOS 一键安装 / 还原脚本

## License

[MIT](./LICENSE)
