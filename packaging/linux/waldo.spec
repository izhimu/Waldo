Name: waldo
Version: %{waldo_version}
Release: 1
Summary: Secure remote-to-local AI MCP gateway and OAuth 2.1 desktop console
License: MIT
URL: https://github.com/izhimu/Waldo
Source0: waldo.tar.gz
Requires: /usr/bin/pkexec, /usr/bin/dnf, ca-certificates, fontconfig, hicolor-icon-theme

%description
Waldo connects cloud AI platforms (Gemini, ChatGPT, Claude, Muse) to local
project workspaces with OAuth 2.1 + PKCE local approval, per-workspace
sandboxing, and redacted JSONL audit logging.

%install
mkdir -p "%{buildroot}"
tar -xzf "%{SOURCE0}" -C "%{buildroot}"

%files
/usr/bin/waldo
/usr/share/applications/io.waldo.mcp.desktop
/usr/share/icons/hicolor/scalable/apps/io.waldo.mcp.svg
/usr/share/icons/hicolor/256x256/apps/io.waldo.mcp.png
/usr/share/doc/waldo
/usr/share/waldo
