# Linux 使用 systemd 启动 Waldo Headless

可以创建一个系统级 `systemd` 服务，让 Linux 开机自动运行 `waldo serve`，并在异常退出后自动重启。

## 使用安装脚本（推荐）

以 root 执行在线安装脚本并传入 `--systemd`：

```bash
curl -fsSL https://raw.githubusercontent.com/izhimu/Waldo/main/scripts/install-headless.sh | sudo sh -s -- --systemd
```

该命令会：

- 将无头版程序安装到 `/usr/local/bin/waldo`。
- 让 `waldo.service` 跟随安装进程的当前用户，并从系统账号信息解析该用户的 home 目录。
- 首次运行时在该用户的 `~/.config/waldo/waldo.toml` 生成配置，默认工作区为 `~/.local/share/waldo/workspace`；已有配置和凭证会直接复用。
- 创建并启用 `/etc/systemd/system/waldo.service`，然后立即启动服务。
- 重复执行时升级程序、保留已有配置与凭证，并重启服务。

例如通过 root 或 `sudo` 安装后，服务以 `root` 运行，配置路径为 `/root/.config/waldo/waldo.toml`。直接执行 `waldo node join`、`waldo node list` 等命令会与后台服务使用同一份配置。

安装后检查服务：

```bash
systemctl status waldo --no-pager
journalctl -u waldo -f
curl -fsS http://127.0.0.1:8787/health
```

需要暴露实际项目时，编辑当前用户的 `~/.config/waldo/waldo.toml` 中的 `[[workspaces]]`，确保服务用户具有相应目录权限，然后运行：

```bash
sudo systemctl restart waldo
```

## 手动配置（专用 waldo 账号）

如果希望限制服务权限，仍可手动使用专用系统账号 `waldo`。以下步骤将配置、凭证和工作目录统一位于 `/var/lib/waldo`。程序路径统一为 `/usr/local/bin/waldo`；如果实际路径不同，可通过 `command -v waldo` 确认并替换下文路径。使用这种方式时，执行 `waldo node join` 也需要传入 `--config /var/lib/waldo/.config/waldo/waldo.toml`，并以 `waldo` 用户运行。

### 1. 创建专用系统账号

```bash
sudo useradd --system --user-group \
  --home-dir /var/lib/waldo \
  --shell /usr/sbin/nologin \
  waldo

sudo install -d -o waldo -g waldo -m 700 /var/lib/waldo
sudo install -d -o waldo -g waldo -m 700 /var/lib/waldo/workspace
```

如果系统中已经存在 `waldo` 账号，跳过 `useradd` 命令。

### 2. 准备配置

以 `waldo` 用户生成配置：

```bash
sudo -u waldo env HOME=/var/lib/waldo \
  /usr/local/bin/waldo init \
  --output /var/lib/waldo/.config/waldo/waldo.toml
```

编辑 `/var/lib/waldo/.config/waldo/waldo.toml`，至少确认以下配置：

```toml
[server]
transport = "http"
bind = "127.0.0.1:8787"

[[workspaces]]
id = "workspace"
path = "/var/lib/waldo/workspace"
mode = "workspace-write"
```

将 `path` 替换为实际需要暴露的工作区绝对路径，并确保 `waldo` 用户对该目录具有相应的读写权限。

检查配置：

```bash
sudo -u waldo env HOME=/var/lib/waldo \
  /usr/local/bin/waldo check \
  --config /var/lib/waldo/.config/waldo/waldo.toml
```

### 3. 创建 systemd 服务

执行以下命令创建 `/etc/systemd/system/waldo.service`：

```bash
sudo tee /etc/systemd/system/waldo.service >/dev/null <<'EOF'
[Unit]
Description=Waldo Headless MCP Server
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=waldo
Group=waldo
WorkingDirectory=/var/lib/waldo
Environment=HOME=/var/lib/waldo
Environment=XDG_CONFIG_HOME=/var/lib/waldo/.config
Environment=XDG_DATA_HOME=/var/lib/waldo/.local/share
Environment=RUST_LOG=info
ExecStart=/usr/local/bin/waldo serve --config /var/lib/waldo/.config/waldo/waldo.toml --transport http
Restart=on-failure
RestartSec=5
KillSignal=SIGINT
TimeoutStopSec=30
UMask=0077
StateDirectory=waldo
StateDirectoryMode=0700
NoNewPrivileges=true
PrivateTmp=true
StandardOutput=journal
StandardError=journal
SyslogIdentifier=waldo

[Install]
WantedBy=multi-user.target
EOF
```

`StateDirectory=waldo` 会让 systemd 自动维护 `/var/lib/waldo` 的属主和权限。显式指定的 `--config` 对应 `serve` 支持的配置参数（见 `src/main.rs` 中的 `Commands::Serve`）；`KillSignal=SIGINT` 用于触发项目现有的优雅退出处理（见 `src/mcp/http.rs` 中的 `shutdown_signal`）。

### 4. 启动并设置开机自启

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now waldo
```

查看服务状态：

```bash
systemctl status waldo --no-pager
```

实时查看日志：

```bash
journalctl -u waldo -f
```

执行健康检查：

```bash
curl -fsS http://127.0.0.1:8787/health
```

### 5. 日常管理

修改配置后重启服务：

```bash
sudo systemctl restart waldo
```

停止服务：

```bash
sudo systemctl stop waldo
```

取消开机自启：

```bash
sudo systemctl disable waldo
```

修改服务文件后重新加载并重启：

```bash
sudo systemctl daemon-reload
sudo systemctl restart waldo
```

## 环境变量与目录权限

如果通过 `WALDO_AUTH_TOKEN`、`WALDO_OAUTH_CLIENT_SECRET` 等环境变量提供凭证，需要在服务中增加 `Environment=` 或权限为 `0600` 的 `EnvironmentFile=`，因为 systemd 不会继承当前终端的环境变量。

Waldo 会将自动生成的凭证保存在配置文件旁的 `secrets.json` 中，因此 `/var/lib/waldo/.config/waldo` 必须允许 `waldo` 用户写入。上述初始化和目录权限命令已满足这一要求。
