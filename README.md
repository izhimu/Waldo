<p align="center">
  <img src="assets/logo.svg" width="76" height="76" alt="Waldo Logo" />
</p>

# Waldo

[![最新正式版](https://img.shields.io/github/v/release/izhimu/Waldo?label=Release)](https://github.com/izhimu/Waldo/releases/latest)
[![发行附件总下载量](https://img.shields.io/github/downloads/izhimu/Waldo/total?label=Downloads)](https://github.com/izhimu/Waldo/releases)
[![构建与测试](https://img.shields.io/github/actions/workflow/status/izhimu/Waldo/ci.yml?label=CI)](https://github.com/izhimu/Waldo/actions/workflows/ci.yml)
[![支持 Linux、macOS 和 Windows](https://img.shields.io/badge/Platforms-Linux%20%7C%20macOS%20%7C%20Windows-455a64)](#安装与快速开始)
[![MIT License](https://img.shields.io/badge/License-MIT-2563eb)](LICENSE)

安全、合规、受控地将 **Gemini、ChatGPT、Claude、Muse** 等云端 AI 平台接入本地电脑，让远端模型在明确的工作区沙箱与权限边界内完成文件检索、精准编辑与受控命令执行。

Waldo 基于 **Rust** 与 **GPUI** 构建，通过 **单一可执行文件（原生桌面控制台 + 托盘常驻 + 无头服务端 + Stdio CLI）**，配合 **OAuth 2.1 + PKCE 本机实时批准**、**多工作区隔离**与 **脱敏 JSONL 审计日志**，实现零长效静态密钥的本地远程 MCP（Model Context Protocol）接入。

[0.2.6 更新日志](CHANGELOG.md) · [主要功能](#主要功能) · [系统架构](#系统架构) · [工具集设计](#工具集设计) · [安装与快速开始](#安装与快速开始) · [发行与软件升级](docs/release-updates.md) · [安全与合规边界](#安全与合规边界) · [从源码开发](#从源码开发) · [路线图](#路线图) · [赞助支持](#赞助支持)

> [!NOTE]
> Waldo 源自科幻经典中用于远程精密操控的机械手 *Waldo*。当前 `v0.2.6` 已完整实现 Streamable HTTP / Stdio 双传输（可分别独立开关）、内置 OAuth 2.1 + PKCE 授权网关、全网统一客户端与接入节点精细控制、请求速率限制、跨节点多工作区按客户端隔离、任务级 MCP 会话追踪与多代理并行协同（`start_task` / `finish_task` + `task_id`）、参考 `pi-agent` 的核心工具集、跨节点脱敏审计与自动轮转、自愈式点对点（P2P）端到端加密（E2EE）分布式网格、基于 `perch-ui` + GPUI (`0.3.0`) 的跨平台原生桌面控制台（Windows `Setup.exe` / `MSI` 安装版与便携版、macOS `DMG`、Linux 四种发行包）、无 GUI 纯服务端发行版，以及经 SHA-256 校验的本机与远程节点一键在线软件升级；高危操作交互式二次确认见[路线图](#路线图)。

![Waldo 桌面控制台总览](docs/screenshots/overview.png)

## 主要功能

- **零静态密钥的 OAuth 2.1 + PKCE 授权闸门**
  - 默认启用 **OAuth 2.1 + PKCE (`S256`) + 6 位一次性动态配对码 + 本机实时批准**，无需提前配置或记忆长效管理员口令，也不暴露个人订阅凭证。
  - 完整实现 RFC 9728（Protected Resource Metadata）、RFC 8414（Authorization Server Metadata）自动发现、RFC 8707 资源受众绑定与可选的 RFC 7591 动态客户端注册，支持签发、轮换与随时吊销短期 SHA-256 摘要令牌。
  - 同时兼容静态 Bearer Token（`WALDO_AUTH_TOKEN`）与纯本地 `Stdio` 模式，便于 CLI 脚本与桌面客户端直连。
- **多工作区沙箱、任务级会话隔离与多代理并行协同**
  - 通过 `[[workspaces]]` 与桌面端「工作区」视图管理多个本地根目录，每个工作区可独立配置权限预设（`read-only` / `workspace-write` / `full`）与 **Git 仓库写保护**（`require_git_repo_for_write`，默认硬性拦截 `.git` 内部钩子与元数据写入）。
  - 支持 `[client_workspaces]` 按 OAuth 客户端分配可访问的工作区子集；模型会话既可通过 `list_workspaces` 与 `select_workspace` 绑定会话工作区，也可通过 **`start_task` / `finish_task` + `task_id`** 按任务维度隔离上下文——支持单次调用批量拆分子任务（`subtasks`）、对探索/审查子任务实施单任务 `read_only` 动态降权、提供同工作区活跃任务与近期修改文件防撞车提示（`activePeerTasks`），并支持通过 `tools.task_tracking` 与 `tools.recommend_multi_agent` 按需开关多代理并行拆分提示词引导。
  - 内置规范化路径解析与符号链接逃逸拦截，默认自动屏蔽 `.env`、`.env.*`、`.ssh`、`.aws`、`.gnupg`、`*.pem`、`*.key`、`.git/**` 等高敏路径，并支持自定义 `denied_globs`。
- **参考 `pi-agent` 的极简高效工具集**
  - 按权限划分只读探索、文件修改与受控命令执行三组核心工具，内置统一输出截断保护（默认 `2000 行 / 50KB`），避免大文件或长日志撑爆云端模型上下文。
  - 原生复用 ripgrep 生态 crate（`ignore`、`grep-searcher`、`grep-regex`）实现尊重 `.gitignore` 的多线程无锁搜索；`write` / `edit` 采用同路径串行写入锁与 $O(1)$ 局部窗口 Unified Diff。
- **结构化脱敏审计与原生桌面控制台（Linux / macOS / Windows）**
  - 每次远端会话、任务父子调用链、工具执行、修改 Diff 与沙箱拦截均以 `0600` 私有权限记录为结构化 **JSONL 审计日志**（内置常见凭据自动脱敏与默认 16MB 自动轮转）。桌面端提供独立的 **「任务」** 一级视图，通过 `ManagementStateSync` 仅在任务生命周期变更时低开销实时同步全网对等节点的活跃任务快照，并与本机/远端历史审计记录自动融合，集中展示全网进行中任务数徽标、子代理层级树、只读边界与近期写入文件；同时在「活动记录」保留 **「流水 | 任务树」** 双视图实时检索与代码 Diff 审阅。
  - 桌面端基于 GPU 硬件加速的 **GPUI** 原生界面框架构建，支持高帧率丝滑动效与系统级 IME 输入，关闭主窗口后自动释放窗口资源并静默收起至系统托盘（Linux 采用纯 D-Bus `StatusNotifierItem`，无 GTK 依赖）。
  - 内置 10 款 WCAG 校验深浅主题（`Mod+D`）、简体中文 / English 双语实时切换（`Mod+L`）、全局命令面板（`Mod+K`）与 `Mod+1..6` / `Mod+,` 键盘导航，并支持 `WALDO_REDUCE_MOTION=1` 减弱动效。
  - 支持 **SHA-256 校验的跨平台本机与远程节点在线升级**（桌面端「设置 → 软件更新」、节点页「一键升级节点」及命令行 `waldo update` / `waldo node update`）：支持 Linux（`DEB` / `RPM` / `AppImage` / `tar.gz` / `headless.tar.gz`）、macOS（`Waldo.app` DMG / `headless.tar.gz`）与 Windows（便携 `ZIP` / `headless.zip` / `MSI`）应用内下载校验、`.previous` 备份原子替换与零停机握手重启，详见[发行与软件升级](docs/release-updates.md)。

### 界面预览

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/workspaces.png" alt="多工作区沙箱与按客户端隔离" />
      <br />
      <sub><b>多工作区沙箱与按客户端隔离</b>：为不同仓库独立配置读写边界、Git 护栏与 OAuth 客户端授权矩阵</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/audit-logs.png" alt="结构化审计与 Unified Diff 追溯" />
      <br />
      <sub><b>结构化审计与 Unified Diff 追溯</b>：实时检索调用耗时与护栏拦截，点击记录直接审阅代码修改 Diff</sub>
    </td>
  </tr>
</table>

<details>
<summary>查看「OAuth 2.1 本机配对气闸」与「浅色主题 · 访问与授权」界面预览（示例路径已脱敏）</summary>
<br />
<table>
  <tr>
    <td width="36%" align="center">
      <img src="docs/screenshots/pairing-airlock.png" alt="OAuth 2.1 本机实时配对气闸" />
      <br />
      <sub><b>本机实时配对气闸</b>：核对 6 位动态配对码后一键批准接入</sub>
    </td>
    <td width="64%" align="center">
      <img src="docs/screenshots/oauth-light.png" alt="浅色主题访问与授权管理" />
      <br />
      <sub><b>浅色主题 · 访问与授权</b>：管理 OAuth 2.1 客户端、发现端点与短期令牌吊销</sub>
    </td>
  </tr>
</table>
</details>

## 系统架构

```mermaid
flowchart LR
    Platform["远端 AI 平台\n(Gemini / ChatGPT / Claude / Muse)"]
    Tunnel["HTTPS 暴露层\n(Cloudflare Tunnel / Tailscale / 反向代理)"]
    Server["Waldo MCP 网关\n(Streamable HTTP + OAuth 2.1 / Stdio)"]
    Guard["安全与合规护栏\n(多工作区边界 · 敏感路径屏蔽 · 速率限制 · 脱敏审计)"]
    Tools["本地工具执行层\n(workspaces · read · ls · find · grep · write · edit · bash/powershell)"]

    Platform -- "MCP over HTTPS\n(OAuth 2.1 / Bearer)" --> Tunnel
    Tunnel --> Server
    Server --> Guard
    Guard --> Tools
```

Waldo 原生支持两种传输模式：
1. **Remote HTTP 模式（默认）**：监听本地回环（默认 `127.0.0.1:8787`），通过 `/mcp` 提供 MCP Streamable HTTP（兼容 `2025-06-18` / `2025-03-26`）与 `/health` 健康检查，配合 Cloudflare Tunnel、Tailscale Funnel 或反向代理安全暴露给云端 AI 平台。
2. **Stdio 模式**：通过 `waldo serve --transport stdio` 供本地桌面端或 CLI MCP 客户端直接拉起。

## 工具集设计

工具语义与输出保护参考 `pi-agent` 经过实战验证的工具体系，除工作区发现工具外，其余工具均按工作区的 `mode` 与 `[tools].enabled` 自动启用或禁用：

| 分组 | 工具名 | 功能说明 | 安全边界与输出保护 |
| --- | --- | --- | --- |
| **工作区发现** | `list_nodes` / `list_workspaces` / `select_workspace` | 列出当前客户端已授权节点与工作区，并绑定会话默认工作区 | 按 `[client_workspaces]` 过滤授权列表；支持单次调用通过 `node` 与 `workspace` 参数显式指定目标。 |
| **任务与多代理** | `start_task` / `finish_task` | 注册绑定 `(node, workspace)` 的任务作用域（支持 `subtasks` 批量拆分并行子代理任务）并闭合记录结项摘要 | 受 `tools.task_tracking`（`off` / `optional` / `mutations` / `required`）控制；支持单任务 `read_only` 动态降权、跨工作区漂移拦截（`TASK_WORKSPACE_MISMATCH`）与同工作区活跃任务防撞车提示。 |
| **只读探索** | `read` | 分页读取文本文件（1-indexed `offset` / `limit`）并支持常见图片返回 | 头部截断：最多 2000 行或 50KB；敏感路径强制拒绝。 |
| **只读探索** | `ls` | 列出目录内容（按字母排序，目录带 `/` 后缀，包含隐藏文件） | 最多 500 条或 50KB，自动遵循工作区路径沙箱。 |
| **只读探索** | `find` | 按 glob 模式查找文件，默认尊重 `.gitignore` | 多线程遍历后按字典序确定性截取，最多 1000 条或 50KB。 |
| **只读探索** | `grep` | 按正则或字面量检索文件内容，支持上下文行与文件过滤 | 基于 `grep-searcher` 无锁汇聚，最多 100 条匹配或 50KB，单行超 500 字符截断。 |
| **文件修改** | `write` | 创建新文件或完整覆写文件，自动创建缺失的父目录 | 需开启 `workspace-write` / `full`；支持 Git 仓库写保护、`.git` 内部硬拦截与同路径串行队列锁。 |
| **文件修改** | `edit` | 精准文本替换，支持单次提交多个互不重叠修改并返回 Unified Diff | 基于原文件一次性匹配，要求 `oldText` 唯一且不重叠；受同路径串行锁保护。 |
| **命令执行** | `bash` / `powershell` | 在 Linux / macOS 执行 `bash -c`，或在 Windows 执行 `powershell`（UTF-8） | 仅 `full` 模式开启；自动剥离宿主敏感环境变量并过滤高危命令，尾部截断（2000 行 / 50KB），完整输出以 `0600` 落盘供 `read` 查阅，超时强杀进程树。 |

<details>
<summary>权限预设与默认启用工具对照</summary>

| 权限预设 (`mode`) | 默认启用工具 | 适用场景 |
| --- | --- | --- |
| `read-only`（默认） | `list_nodes`, `list_workspaces`, `select_workspace`, `start_task`*, `finish_task`*, `read`, `ls`, `find`, `grep` | 安全浏览、代码审计、多子代理并行只读检索（零本地修改风险；`*` 当 `task_tracking = "off"` 时自动隐藏） |
| `workspace-write` | 只读工具 + `write`, `edit` | 受控代码修改（配合 `require_git_repo_for_write = true` 可随时 `git diff` / 回滚） |
| `full` | 读写工具 + `bash`（Windows 为 `powershell`） | 需远端协助运行编译、测试等本地命令的工作区 |

</details>

## 安装与快速开始

### 1. 下载或安装

前往 [GitHub Releases](https://github.com/izhimu/Waldo/releases) 下载与操作系统和 CPU 架构匹配的发行包（或按[从源码开发](#从源码开发)自行编译）：

| 平台与架构 | 发行包与启动方式 |
| --- | --- |
| **Windows x64**（桌面完整版） | 提供 **`waldo-*-windows-x86_64-Setup.exe`**（推荐向导安装版）、**`waldo-*-windows-x86_64.msi`**（企业级 MSI 安装包，自动创建开始菜单与桌面快捷方式并写入系统 `PATH`）以及免安装便携包 **`waldo-*-windows-x86_64.zip`**（静态链接 MSVC 运行时，开箱即用）。 |
| **macOS**（Apple Silicon / Intel 桌面完整版） | 分别下载 `waldo-*-macos-aarch64.dmg` 或 `waldo-*-macos-x86_64.dmg`，将 `Waldo.app` 拖入「应用程序」；CLI 路径为 `/Applications/Waldo.app/Contents/MacOS/waldo`。 |
| **Linux**（`x86_64` / `ARM64` 桌面完整版） | 提供 **DEB**（`waldo_*_amd64.deb` / `arm64.deb`）、**RPM**（`waldo-*-linux-*.rpm`）、**AppImage**（`waldo-*-linux-*.AppImage`，可执行 `--install-desktop` 注册菜单快捷方式）与便携 **`tar.gz`** 四种包，均支持应用内及 `waldo update` 在线升级。 |
| **无 GUI 纯服务端版（Headless）** | 提供 `waldo-*-linux-{x86_64,aarch64}-headless.tar.gz`、`waldo-*-macos-{aarch64,x86_64}-headless.tar.gz` 与 `waldo-*-windows-x86_64-headless.zip`，**零 X11 / Wayland / Fontconfig / 图形库动态链接依赖**，专为远程云服务器、容器与分布式工作节点设计（支持 `waldo update` 无头原地升级）。 |

#### 无 GUI 版（Headless 纯服务端 / 工作节点）命令行快速安装

在无图形界面的远程 Linux 服务器、macOS 主机（如 Mac mini 节点）、Docker 容器或 Windows Server 上，可直接通过一行在线脚本安装经 SHA-256 校验的零图形依赖预编译 `-headless` 二进制：

```sh
# 1. Linux / macOS 在线一键安装无 GUI 版（自动识别系统与 x86_64/arm64 架构、校验 SHA-256，普通用户默认安装至 ~/.local/bin，root 默认 /usr/local/bin）
curl -fsSL https://raw.githubusercontent.com/izhimu/Waldo/main/scripts/install-headless.sh | sh

# 可选参数：指定安装目录、从源码编译安装，或将已安装的无 GUI 版原地切换为 GUI 桌面完整版
curl -fsSL https://raw.githubusercontent.com/izhimu/Waldo/main/scripts/install-headless.sh | sh -s -- --dir /usr/local/bin
curl -fsSL https://raw.githubusercontent.com/izhimu/Waldo/main/scripts/install-headless.sh | sh -s -- --from-source
curl -fsSL https://raw.githubusercontent.com/izhimu/Waldo/main/scripts/install-headless.sh | sh -s -- --gui

# Linux systemd 服务：安装至 /usr/local/bin，并启用、立即启动服务
# 服务跟随安装进程的当前用户；root/sudo 安装时使用 root 及 ~/.config/waldo/waldo.toml
# 重复执行会升级程序、保留当前用户的配置与凭证并重启服务
curl -fsSL https://raw.githubusercontent.com/izhimu/Waldo/main/scripts/install-headless.sh | sudo sh -s -- --systemd
```

`--systemd` 生成的服务名为 `waldo.service`，运行账号为安装进程的当前用户。root 安装时配置为 `/root/.config/waldo/waldo.toml`，默认工作区为 `/root/.local/share/waldo/workspace`；因此直接以 root 执行 `waldo node join` 会与后台服务共用配置。可通过 `systemctl status waldo`、`journalctl -u waldo -f` 查看状态与日志，通过 `curl -fsS http://127.0.0.1:8787/health` 执行健康检查。手动配置与完整管理命令见 [Linux systemd 部署](docs/linux-systemd.md)。

```powershell
# 2. Windows (PowerShell) 一键下载安装最新预编译无 GUI 版（原生命令行子系统，安装至 ~\.local\bin\waldo.exe）
$Tag = ((Invoke-RestMethod "https://api.github.com/repos/izhimu/Waldo/releases/latest").tag_name)
$Ver = $Tag.TrimStart('v')
$Dir = "$HOME\.local\bin"; New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$Zip = "$env:TEMP\waldo-headless.zip"; $Tmp = "$env:TEMP\waldo-headless"
Invoke-WebRequest -Uri "https://github.com/izhimu/Waldo/releases/download/$Tag/waldo-$Ver-windows-x86_64-headless.zip" -OutFile $Zip
Expand-Archive -LiteralPath $Zip -DestinationPath $Tmp -Force
Move-Item -Force "$Tmp\waldo.exe" "$Dir\waldo.exe"
Remove-Item -Recurse -Force $Zip, $Tmp
& "$Dir\waldo.exe" --version
```

```sh
# 3. 通过 Cargo 从源码安装无 GUI 版（无需安装任何 X11 / Wayland / Fontconfig / Windows SDK fxc.exe 图形依赖）
cargo install --git https://github.com/izhimu/Waldo --no-default-features

# 无 GUI 模式常用启动、对等节点（Peer Node）特性开关、远程管理与在线自升级命令：
waldo serve                                    # 启动无头对等节点（默认启用 Streamable HTTP MCP + 管理节点）
waldo serve --no-local-workspaces --no-management --cluster-bind 10.0.0.1:18787  # 纯 MCP 汇聚网关（隐藏本机文件、管理面委托给远程桌面端、双端口物理隔离）
waldo serve --no-mcp --no-management --no-accept-workers  # 纯出站工作节点（0 监听端口，仅通过加密反向隧道向上游提供工作区）
waldo node invite --pre-approve                           # 签发一次性对等节点邀请链接
waldo node join "waldo://join/<ticket>"        # 通过出站 E2EE 反向隧道接入远程对等节点（支持穿透任意 NAT/VPN/公网）
waldo node pending                             # 查看本机及所有受管远程 Hub 上待核验的 6 位 SAS 节点配对请求
waldo node approve <SAS> --hub vps-mcp --ceiling workspace-write  # 跨节点远程批准新工作节点接入指定 Hub
waldo oauth pending                            # 查看本机及所有受管远程 Hub 上待批准的 MCP OAuth 2.1 授权请求（含 6 位配对码）
waldo oauth approve <CODE> --hub vps-mcp       # 核对 6 位配对码后跨节点远程批准 MCP OAuth 2.1 客户端接入
waldo update --yes                             # 校验 GitHub SHA-256 摘要并原地升级无 GUI 可执行文件
waldo update --gui --yes                       # （Linux 便携版）保留全部配置，一键原地从无 GUI 版切换为桌面 GUI 完整版
```

> [!NOTE]
> **GUI 桌面版与无 GUI 版双向无缝兼容**：
> - **直接安装 GUI 桌面版**：单一可执行文件已**默认内置全部无头命令**（`waldo serve`、`waldo node ...`、`waldo check`、`waldo update`）；执行无头子命令时不会初始化任何图形窗口，即使通过 SSH 无显示环境登录也可安全运行。
> - **先装无 GUI 版，后续再装 GUI 版**：所有配置（`waldo.toml` 工作区）、`secrets.json`（OAuth 令牌与已配对的 `Ed25519` 工作节点）100% 原地复用无需重配。你既可通过 `waldo update --gui` / 在线脚本 `--gui` 原地升级为桌面版，也可直接安装系统 `DEB` / `RPM` / `AppImage` 或 macOS `Waldo.app`（即使 `$PATH` 中仍保留旧的 `~/.local/bin/waldo` 无头程序，运行 `waldo` 或 `waldo gui` 时也会自动检测并转发启动已安装的桌面端）。

### 2. 启动桌面控制台并暴露 HTTPS 隧道

首次直接运行 `waldo` 时，会在系统用户目录自动完成配置与零静态密钥 OAuth 2.1 初始化，并打开 6 页签原生桌面控制台（**概览 / 工作区 / 节点 / 活动记录 / 访问与授权 / 设置**）：

```sh
# 启动原生桌面控制台（默认监听 127.0.0.1:8787）
waldo

# 在另一个终端使用 Cloudflare Tunnel（或 Tailscale / 反向代理）暴露 HTTPS
cloudflared tunnel --url http://127.0.0.1:8787
```

> [!TIP]
> 无桌面环境（如远程 Linux 服务器 / 容器）可运行 `waldo serve` 启动无头服务端，收到授权请求时终端会直接打印一次性 6 位动态配对码。

### 3. 在远端 AI 平台完成 OAuth 2.1 配对

1. 在远端 AI 平台（Gemini / ChatGPT / Claude / Muse 等）的「连接到自定义 MCP 服务器」弹窗中填入：
   - **MCP 服务器网址**：`https://<你的隧道域名>/mcp`
   - **OAuth 客户端 ID**：可在 Waldo「访问与授权」中新建或复制客户端 ID（默认纯 PKCE `S256` 免密钥；若平台表单强制要求 Client Secret，可按需生成）。
2. 发起连接后，浏览器授权页会展示本次会话专属的 **6 位动态配对码**（如 `K7M-9P2`）。
3. 本地 Waldo 桌面端自动从托盘唤起并置顶弹出**独立本机批准页**，集中展示客户端标识、回调来源、授权工作区与有效权限；核对配对码一致后点击**「确认配对码并批准」**，浏览器无需输入任何口令即可自动完成跳转并签发短期令牌。

<details>
<summary>跨平台持久化目录、CLI 自检与静态 Bearer / Stdio 用法</summary>

#### 用户目录持久化位置

| 操作系统 | 配置与自动凭证目录（`waldo.toml` / `secrets.json` / `ui.json`） | 审计日志目录（`audit.jsonl`） |
| --- | --- | --- |
| **Linux** | `~/.config/waldo/`（遵循 `$XDG_CONFIG_HOME`） | `~/.local/share/waldo/`（遵循 `$XDG_DATA_HOME`） |
| **macOS** | `~/Library/Application Support/waldo/` | `~/Library/Application Support/waldo/` |
| **Windows** | `%APPDATA%\waldo\` | `%LOCALAPPDATA%\waldo\` |

#### 常用 CLI 子命令

```sh
waldo init                     # 在用户配置目录生成 0600 私有权限的示例 waldo.toml（支持 -o/--output 与 --force）
waldo check                    # 校验配置文件、工作区沙箱边界、启用工具与 OAuth/鉴权就绪状态
waldo update                   # 查询 GitHub Releases 并经 SHA-256 校验在线升级（支持 --check 与 -y/--yes）
waldo gui                      # 显式启动原生桌面控制台（支持 --bind / --mode / --root 覆盖）
waldo serve                    # 启动无头 MCP 服务端（支持 --http-mcp/--no-http-mcp 与 --stdio-mcp/--no-stdio-mcp 独立开关）
waldo stdio                    # 以本地 Stdio 模式供 IDE / CLI 客户端直接拉起（等价于 waldo serve --transport stdio，可与桌面端并行运行）
```

#### 多工作区与按客户端隔离示例（`waldo.toml`）

```toml
[[workspaces]]
id = "waldo"
alias = "Waldo"
path = "/path/to/Waldo"
mode = "workspace-write"
require_git_repo_for_write = true

[[workspaces]]
id = "notes"
alias = "Notes"
path = "/path/to/Notes"
mode = "read-only"

[client_workspaces]
waldo-gemini = ["waldo", "intranet-srv/notes"]
waldo-chatgpt = ["notes"]

[client_mcp_nodes]
waldo-gemini = ["vps-mcp", "linux-workstation"]

[tools]
# 任务级会话跟踪策略: "off" | "optional" (默认) | "mutations" | "required"
task_tracking = "optional"
# 是否在 MCP 握手 instructions 与工作区发现响应中推荐上游 Agent 拆分子任务并使用多代理并行调用
recommend_multi_agent = true
# 未显式调用 finish_task 时的最大空闲保留秒数（超时自动归档）
task_idle_ttl_secs = 1800
```

完整配置说明见 [waldo.example.toml](waldo.example.toml)。如仅用于本地脚本直连，也可在「设置」或配置文件中使用环境变量 `WALDO_AUTH_TOKEN` 启用静态 Bearer Token。

</details>

<details>
<summary>对等节点（Peer Node）特性开关与多机异构组网（公网 VPS + 内网工作节点 + 桌面端远程管理）</summary>

Waldo 采用统一的**对等节点（Peer Node）架构**：每个实例本质对等（均可持有本地工作区并主动向外建立加密反向隧道），各项能力可独立开关，且**不绑定任何特定 VPN SDK**（原生兼容公网 `wss://`、局域网、WireGuard、Tailscale、ZeroTier 或企业专线）：

- **HTTP / Stdio 独立 MCP 开关（`server.mcp_http_enabled` / `server.mcp_stdio_enabled`）**：将远端 Streamable HTTP（`/mcp`）与本地 `stdio`（`waldo stdio` / `waldo serve --transport stdio`）拆分为两个完全独立的开关（兼容旧版 `mcp_enabled` 自动迁移）。关闭 HTTP MCP 后 `/mcp` 立即下线，但不影响本机 Stdio 客户端与节点互联；关闭 Stdio MCP 后立即拒绝本机 Stdio 调用，不影响远端 HTTP/OAuth 服务。`waldo stdio` 在桌面端或后台守护进程运行时会自动通过回环安全复用已建立的节点网格隧道与实时审计日志，无锁冲突与端口冲突。
- **本机目录共享（`server.expose_local_workspaces`）**：独立控制本机工作区是否提供给 MCP 客户端和已配对节点；设为 `false` 可让公网 VPS 纯做路由汇聚而不暴露宿主机目录。
- **对等网络管理（`cluster.management_enabled`）**：每个节点独立启用网络管理职能，任意方向的已配对隧道都可双向下发 **6 位 SAS 接入审批、MCP OAuth 2.1 客户端新建 / 删除、一次性配对码授权审批及令牌吊销**，并可远程设置 MCP、目录共享、审批管理和局域网发现，或创建远程工作区。管理命令使用 `Ed25519` 签名并经端到端加密传输；节点可以互相管理整个网络，不要求上级网关或特定连接方向。
- **物理分端口与标准 CIDR 白名单**：通过 `cluster.cluster_bind` 可将 `/cluster/*` 节点互联端点从公网 MCP 端口剥离至内网/虚拟网卡 IP，并配合 `cluster.cluster_allow_cidrs` 实施标准 IPv4/IPv6 网段过滤。

#### 典型三节点配置与配对流程

1. **公网 VPS（无头版：纯 HTTP MCP 汇聚网关，0 本机工作区，双端口物理隔离）**
   ```toml
   [server]
   mcp_http_enabled = true
   mcp_stdio_enabled = false            # 公网汇聚节点可按需关闭本机 Stdio 入口
   bind = "127.0.0.1:8787"              # 由反向代理/HTTPS 暴露 /mcp 与 /oauth/*
   expose_local_workspaces = false      # 隐藏 VPS 宿主机文件系统

   [oauth]
   enabled = true
   public_url = "https://mcp.example.com"

   [cluster]
   enabled = true
   node_id = "vps-mcp"
   node_alias = "Public-VPS-MCP"
   management_enabled = true            # 启用本节点的对等网络管理职能
   accept_workers = true
   lan_discovery = false
   cluster_bind = "10.10.0.1:18787"     # 仅在内网/VPN 网卡监听 /cluster/tunnel（或用公网 wss://）
   cluster_allow_cidrs = ["10.10.0.0/16", "100.64.0.0/10"]
   ```
   启动 `waldo serve` 后，在 VPS 终端签发一次性对等节点邀请码：
   ```sh
   waldo node invite --pre-approve --url ws://10.10.0.1:18787/cluster/tunnel
   ```
2. **个人笔记本电脑（GUI 桌面版：提供本地工作区 + 对等网络管理）**
   打开桌面端 **「节点」** 页签，启用网络管理职能，粘贴上述 `waldo://join/...` 邀请链接连接 VPS。两端完成配对后，任意一方都可以沿现有隧道管理另一方；笔记本可远程设置 VPS 的 MCP、目录共享、审批管理与局域网发现，并创建远程工作区。OAuth 客户端与访问策略在 **「访问与授权」** 单一列表中全网统一管理：新建或删除客户端（含原配置文件中的 `oauth.client_id`）、勾选跨节点 **「工作区授权」**（`<node>/<workspace>`）以及限定允许接入的 **「接入节点」**（`[client_mcp_nodes]`）都会自动同步到全网所有节点（后上线或重连的节点也会自动对齐客户端与策略），而实际签发的 Access / Refresh Token 仅保存在完成授权的各个 MCP 节点本地 `secrets.json` 中，绝不跨网传输。
3. **内网服务器（无头版：0 监听端口的纯出站工作节点）**
   在 `waldo.toml` 配置好代码工作区后，无需开放任何入站端口：
   ```sh
   waldo node join "waldo://join/<笔记本端为VPS生成的邀请码>"
   waldo serve --no-mcp --no-management --no-accept-workers
   ```

</details>

## 安全与合规边界

Waldo 严格定位于**个人或团队授权环境下的合规本地辅助工具**，使用时请遵守以下边界：

1. **仅走官方 MCP 接入**：只通过各平台官方提供的自定义远程 MCP、官方 API 或官方 CLI 接入，不逆向网页接口、不提取或封装个人订阅 OAuth 凭证。
2. **最小权限原则**：默认以 `read-only` 模式运行；开放写入权限时建议保留 `require_git_repo_for_write = true`，确保每次修改均可审阅和回滚。
3. **敏感数据防护**：将私有代码库暴露给云端模型前，请确认远端平台已启用不用于模型训练的隐私/企业保护，并善用 `denied_globs` 阻断密钥与凭据外泄。
4. **公网暴露禁令**：`allow_unauthenticated = true` 仅限本机 `127.0.0.1` 调试，严禁在公网隧道或非受信任网络中开启无鉴权模式。

## 从源码开发

### 运行桌面端与无头服务端

```sh
# 1. 运行带有原生桌面控制台的完整版（Linux 需预先安装 X11/Wayland 开发头文件）
cargo run

# 2. 仅运行或编译无头 CLI / HTTP 服务端（零 GUI 依赖）
cargo run --no-default-features -- serve
cargo build --release --no-default-features
```

> Linux 编译 GUI 版本需要：`pkg-config`、`libfontconfig1-dev`、`libxkbcommon-dev`、`libxkbcommon-x11-dev`、`libwayland-dev`、`libxcb1-dev`、`libx11-dev`；Windows 编译需要安装包含 `fxc.exe` 的 Windows 10/11 SDK。

### 运行测试与静态检查

```sh
cargo test
cargo clippy --all-targets
cargo check --no-default-features
```

### 构建跨平台发行包

仓库内置与 GitHub Actions 发布流水线一致的本地打包脚本（详见 [release.yml](.github/workflows/release.yml) 与 [ci.yml](.github/workflows/ci.yml)）：

- **macOS**：运行 `./packaging/macos/bundle-macos.sh`（可选传入目标三元组如 `aarch64-apple-darwin`），生成带 Retina `AppIcon.icns` 与本地 ad-hoc 签名的 `target/macos/Waldo.app`；运行 `./packaging/macos/package-macos-headless.sh` 生成无 GUI 的 `waldo-*-macos-*-headless.tar.gz`。
- **Windows**：在 PowerShell 中运行 `.\packaging\windows\package-windows.ps1`（需安装 WiX Toolset v4，或传入 `-SkipInstaller` 仅构建 ZIP；传入 `-Headless` 可构建零图形依赖的原生命令行版 `waldo-*-windows-x86_64-headless.zip`），在 `target/dist/` 生成 `MSI`、`Setup.exe` 与便携 `ZIP`。
- **Linux**：运行 `./packaging/linux/package-linux.sh`（支持默认 `tar.gz` 以及 `--deb`、`--rpm`、`--appimage`、`--headless` 参数），在 `target/dist/` 生成对应发行包；推送 `vMAJOR.MINOR.PATCH` 标签会触发 GitHub Actions 自动构建、验证并发布全部 18 个跨平台（桌面端 + Windows 安装包 + 无 GUI 版）发行附件（详见[发行与软件升级](docs/release-updates.md)）。

<details>
<summary>核心技术栈</summary>

- **语言与异步运行时**：Rust (2024 edition) + `tokio`
- **HTTP 与 MCP 协议**：`axum` + `tower-http` + 自研轻量 MCP JSON-RPC 2.0 分发层（Streamable HTTP + Stdio）
- **文件检索与 Diff**：`ignore`、`globset`、`grep-searcher`、`grep-regex`、`similar`
- **桌面 GUI 与系统托盘**：`gpui`（GPU 硬件加速原生 UI）+ `tray-icon`（Linux `ksni` / Windows / macOS 原生托盘）
- **配置与可观测性**：`serde`、`toml`、`clap`、`tracing`

</details>

## 路线图

- [x] 工程脚手架与安全内核（路径沙箱、敏感路径屏蔽、串行写入锁、输出截断）
- [x] 只读探索工具集（`read`、`ls`、`find`、`grep`）与完整单元测试
- [x] 写入与受控执行工具集（`write`、`edit` Unified Diff、`bash` / `powershell` 超时清理）
- [x] Streamable HTTP / Stdio 传输层与内置 OAuth 2.1 + PKCE（RFC 9728 / 8414 / 7591 / 8707）
- [x] 多工作区隔离（`[[workspaces]]` / `[client_workspaces]`）、JSONL 审计日志与端到端集成测试
- [x] 跨平台 GPUI 原生桌面控制台（中英文双语、深浅主题、命令面板、系统托盘与独立配对批准页）
- [x] HTTP / OAuth 请求速率限制（Rate Limit）、审计日志凭据脱敏与文件自动轮转
- [ ] 高危操作桌面端交互式二次确认
- [ ] 主流远端 AI 平台（Gemini / ChatGPT / Claude / Muse）分步接入指南与界面截图文档

## 参与贡献

欢迎通过 [GitHub Issues](https://github.com/izhimu/Waldo/issues) 提交建议、反馈适配问题或参与开发。提交 Issue 时请附上操作系统、运行模式（GUI / `serve` / `stdio`）与复现步骤；**分享配置文件或 `audit.jsonl` 审计日志前请务必先脱敏**。

姊妹项目：[Quaker](https://github.com/izhimu/Quaker) —— 基于 Rust 构建的多仓库 Java / Rust / 前端项目集中启动与日志运行工作台。

## 赞助支持

Waldo 永久免费且开源。如果它帮你安全、省心地打通了云端 AI 与本地代码库之间的最后一公里，欢迎请作者喝杯咖啡：

| 微信赞赏 | 支付宝 |
| :---: | :---: |
| <img src="assets/sponsor-wx.png" width="160" alt="微信赞赏码" /> | <img src="assets/sponsor-alipay.png" width="160" alt="支付宝收款码" /> |
| 微信扫码 | 支付宝扫码 |

海外及信用卡用户可前往爱发电支持：

[![爱发电](https://img.shields.io/badge/爱发电-支持作者-946ce6)](https://afdian.com/a/izhimu)
<!-- SPONSORS:START -->
还没有赞助者，来当第一个
<!-- SPONSORS:END -->

## License

本项目采用 [MIT License](LICENSE) 开源。
