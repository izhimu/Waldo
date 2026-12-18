# 发行与软件升级

Waldo 的正式版本发布在 [izhimu/Waldo GitHub Releases](https://github.com/izhimu/Waldo/releases)。Linux `x86_64` 与 `aarch64` 各提供 **DEB、RPM、AppImage、桌面便携 `tar.gz` 以及零图形库依赖的无 GUI `headless.tar.gz`** 五种发行包；macOS 提供 Apple Silicon（`aarch64`）与 Intel（`x86_64`）的桌面 DMG 与无 GUI `headless.tar.gz`；Windows x64 提供 **`Setup.exe` 安装向导、`MSI` 安装包、桌面便携 ZIP 与无 GUI `headless.zip`**。

## 发布流程

1. 在准备发行的提交中，将 `Cargo.toml` 的 `[package].version` 更新为 `MAJOR.MINOR.PATCH`。在 [CHANGELOG.md](../CHANGELOG.md) 中以二级标题 `## MAJOR.MINOR.PATCH` 记录版本变更说明后一并提交。
2. 在该提交上创建并推送同版本的 `vMAJOR.MINOR.PATCH` 标签。GitHub Actions 发布流水线（[`.github/workflows/release.yml`](../.github/workflows/release.yml)）会校验清单与可执行文件的 `--version` 输出，在 Linux 构建并验证五种发行包（含 Ubuntu 安装 DEB、Fedora 容器安装 RPM、AppImage `--install-desktop`、无 GUI 二进制 `ldd` 零图形库链接校验与升级器单元测试），在 macOS 挂载校验 DMG 与无 GUI 压缩包，在 Windows 基于 WiX Toolset v4 构建并静默安装/卸载实测 `MSI` 与 `Setup.exe`，同时校验桌面与无 GUI 便携 ZIP。
3. 所有平台校验通过后，自动上传全部 **18 个官方发行附件**（GitHub 自动生成附件的 `sha256:` 摘要），提取 `CHANGELOG.md` 中对应版本正文作为发行说明并公开发布。

本机按平台可运行：
- Linux：`./packaging/linux/package-linux.sh [--deb|--rpm|--appimage|--headless] [vMAJOR.MINOR.PATCH]` 与 `./packaging/linux/verify-packages.sh vMAJOR.MINOR.PATCH`
- macOS：`./packaging/macos/bundle-macos.sh` 与 `./packaging/macos/package-macos-headless.sh [vMAJOR.MINOR.PATCH]`
- Windows：`.\packaging\windows\package-windows.ps1 [-Tag vMAJOR.MINOR.PATCH] [-SkipInstaller] [-Headless]`

## 桌面端在线升级

- **版本查询与严格校验**：点击「设置 → 软件更新 → 检查更新」（或通过 `Mod+K` 命令面板执行检查，以及默认开启的启动后后台自动静默检查）时，客户端仅允许受限 HTTPS 重定向白名单访问 `GET /repos/izhimu/Waldo/releases/latest`，使用 SemVer 比较正式稳定标签与自身版本，并核对当前系统、CPU 架构及安装形态对应的附件大小与 GitHub `sha256:` 摘要。
- **提醒、顶栏徽标与忽略版本**：后台检测到新版本时，会在顶栏与「设置」导航项展示版本提示徽标，并在非设置页顶部展示升级横幅（支持一键**下载并安装**、**忽略此版本**或**稍后提醒**；已忽略版本持久化于 `ui.json`，可在设置页随时恢复提醒）。
- **Linux 四种发行包应用内升级**：
  - **便携 `.tar.gz`（`WALDO_RELEASE_BUILD=1`）**：流式下载并实时校验字节数与 SHA-256，支持中途取消；仅从压缩包提取指定路径的普通 `waldo` 可执行文件至同文件系统的临时目录，运行 `--version` 自检通过后，利用硬链接将当前版本备份为 `waldo.previous` 并原子替换，同时通过文件锁防止多实例并发自更新。
  - **AppImage（`WALDO_RELEASE_BUILD=appimage`）**：从原始 `.AppImage` 启动时自动定位外层镜像路径，下载校验并在同目录运行新版 `--version` 验证通过后，将旧镜像保留为 `.AppImage.previous` 并原子替换外层 AppImage。
  - **DEB / RPM（`WALDO_RELEASE_BUILD=deb|rpm`）**：核对 `/usr/bin/waldo` 的已安装包归属与下载包的包名、版本、架构一致后，通过系统 `pkexec`（polkit）调用 `apt-get --only-upgrade` 或 `dnf upgrade` 完成系统级升级并再次验证版本。
- **无端口冲突的握手重启（`--after-update`）**：点击「立即重启」后，旧进程通过 `UnixStream` 套接字对拉起新版 `waldo --after-update`；新版先确认动态链接与进程启动正常，随后旧桌面端保存状态、优雅关闭本地 HTTP MCP 监听端口与系统托盘并退出，内核关闭握手流后新版进程立即无缝接管端口并打开主窗口。
- **macOS 与 Windows 应用内在线升级**：
  - **macOS（`Waldo.app` DMG 与 `headless.tar.gz`）**：流式下载校验 SHA-256 后静默挂载只读 DMG，执行 `plutil -lint`、`codesign --verify --strict` 与 `--version` 校验，原子替换 `Waldo.app`（`/Applications` 需要管理员权限时自动拉起 `osascript` 授权并在失败时自动回滚），通过 `UnixStream` 握手重启。
  - **Windows（便携 `ZIP`、`headless.zip` 与 `MSI`）**：内置原生 ZIP 中央目录与 CRC-32 校验提取 `waldo.exe`，将运行中进程原子重命名为 `waldo.exe.previous` 并就地替换后通过 `--after-update-pid` 无缝接管；`MSI` 安装版（通过 `msi.dll` 组件标识自动识别）校验 Compound Document 魔数与 SHA-256 后拉起 `msiexec.exe` 完成升级重启。
- **跨节点远程一键升级（`waldo node update <node>`）**：管理节点可通过端到端加密管理隧道向任意已配对在线节点下发 `Ed25519` 签名的 `UpdateNode` 指令，自动完成无人值守预检、GitHub Releases SHA-256 校验下载、原子替换与 `systemd` / 守护进程平滑重启。

## 无头服务端命令行在线升级（`waldo update`）

在无桌面环境的远程 Linux 服务器上运行 `waldo serve` 时，可直接使用同一套安全校验内核在终端完成在线检查与升级：

```sh
# 仅检查是否有新正式版（不修改本地文件）
waldo update --check

# 交互式确认下载、校验 SHA-256 并原地升级
waldo update

# 非交互脚本 / 自动化环境确认升级
waldo update --yes
```

升级完成后重启正在运行的 `waldo serve` 服务即可切换至新版本。

## 失败保护与快速回滚

下载中断、大小不符、SHA-256 不匹配或新版 `--version` 运行校验失败时，原可执行文件保持完好不受影响。对于 Linux `.tar.gz` 与 `AppImage` 安装，如需手动回滚到上一版本，只需退出 Waldo 后在安装目录将 `waldo.previous`（或 `*.AppImage.previous`）重命名回原文件名即可：

```sh
mv -- waldo.previous waldo
```

用户配置（`waldo.toml`）、OAuth 短期令牌摘要（`secrets.json`）、界面偏好（`ui.json`）与审计日志（`audit.jsonl`）均保存在独立的系统用户目录，升级或回滚不会影响现有工作区与授权配置。
