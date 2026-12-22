//! Compile-time-exhaustive internationalization (`i18n`) system for Waldo (`zh-CN` & `en-US`).
//!
//! All static UI copy lives in `I18n` (`const ZH_CN` and `const EN_US`), guaranteeing zero missing
//! keys at compile time and zero allocation / lookup cost at 120fps render time. Dynamic sentences
//! with pluralization or word-order differences are exposed as typed methods on [`Language`].

use crate::config::{SecurityMode, TaskTrackingMode};
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};

/// Supported UI languages, persisted in `<config_dir>/ui.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Language {
    #[default]
    #[serde(rename = "zh-CN", alias = "zh", alias = "zh_CN", alias = "zh-Hans")]
    ZhCn,
    #[serde(rename = "en-US", alias = "en", alias = "en_US")]
    EnUs,
}

impl Language {
    pub const ALL: [Language; 2] = [Language::ZhCn, Language::EnUs];

    /// BCP-47 language tag (`"zh-CN"` or `"en-US"`).
    #[inline]
    pub const fn code(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::EnUs => "en-US",
        }
    }

    /// Native human-readable name shown in Settings (`"简体中文"` / `"English"`).
    #[inline]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::ZhCn => "简体中文",
            Self::EnUs => "English",
        }
    }

    /// Compact top-bar badge indicating the active language (`"中"` / `"EN"`).
    #[inline]
    pub const fn topbar_badge(self) -> &'static str {
        match self {
            Self::ZhCn => "中",
            Self::EnUs => "EN",
        }
    }

    /// Zero-based index into `Language::ALL` for segmented pill tracks.
    #[inline]
    pub const fn index(self) -> usize {
        match self {
            Self::ZhCn => 0,
            Self::EnUs => 1,
        }
    }

    /// Cycles between Simplified Chinese and English.
    #[inline]
    pub const fn toggle(self) -> Self {
        match self {
            Self::ZhCn => Self::EnUs,
            Self::EnUs => Self::ZhCn,
        }
    }

    /// Parses a language tag or `Accept-Language` header (e.g. `"en-US,en;q=0.9"` -> `EnUs`).
    pub fn from_tag(tag: &str) -> Option<Self> {
        let primary = tag
            .split([',', ';'])
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if primary.starts_with("en") {
            Some(Self::EnUs)
        } else if primary.starts_with("zh") {
            Some(Self::ZhCn)
        } else {
            None
        }
    }

    /// Detects preferred language from `WALDO_LANG` / `LC_ALL` / `LANG`, falling back to `ZhCn`.
    pub fn detect_env() -> Self {
        for key in ["WALDO_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(key)
                && let Some(lang) = Self::from_tag(&val)
            {
                return lang;
            }
        }
        Self::ZhCn
    }

    /// Returns the static string catalog for this language at zero runtime cost.
    #[inline]
    pub const fn tr(self) -> &'static I18n {
        match self {
            Self::ZhCn => &ZH_CN,
            Self::EnUs => &EN_US,
        }
    }

    // =========================================================================
    // Typed Dynamic Formatters (Natural Grammar & Pluralization)
    // =========================================================================

    pub const fn mode_short(self, mode: SecurityMode) -> &'static str {
        match (self, mode) {
            (Self::ZhCn, SecurityMode::ReadOnly) => "仅只读",
            (Self::ZhCn, SecurityMode::WorkspaceWrite) => "工作区读写",
            (Self::ZhCn, SecurityMode::Full) => "完全控制",
            (Self::EnUs, SecurityMode::ReadOnly) => "Read-Only",
            (Self::EnUs, SecurityMode::WorkspaceWrite) => "Workspace Write",
            (Self::EnUs, SecurityMode::Full) => "Full Access",
        }
    }

    pub const fn task_tracking_desc(self, mode: TaskTrackingMode) -> &'static str {
        match (self, mode) {
            (Self::ZhCn, TaskTrackingMode::Off) => "不启用任务分组，所有工具调用按单条记录展示。",
            (Self::ZhCn, TaskTrackingMode::Optional) => {
                "默认推荐：简单查询可直接执行，复杂任务与多子任务可自动归组追踪。"
            }
            (Self::ZhCn, TaskTrackingMode::Mutations) => {
                "浏览文件无需建单，修改文件或执行命令前必须先创建任务。"
            }
            (Self::ZhCn, TaskTrackingMode::Required) => {
                "所有文件访问与命令执行都必须关联到具体任务。"
            }
            (Self::EnUs, TaskTrackingMode::Off) => {
                "Turns off task grouping; all tool calls run individually."
            }
            (Self::EnUs, TaskTrackingMode::Optional) => {
                "Recommended: quick reads run directly, while multi-step work groups under tasks."
            }
            (Self::EnUs, TaskTrackingMode::Mutations) => {
                "Browsing runs freely; editing files or running commands requires an active task."
            }
            (Self::EnUs, TaskTrackingMode::Required) => {
                "Requires every file and command call to belong to an active task."
            }
        }
    }

    pub fn fmt_task_group_stats(
        self,
        calls: usize,
        mutations: usize,
        blocked: usize,
        total_ms: u128,
    ) -> String {
        match self {
            Self::ZhCn => {
                let mut parts = vec![format!("{calls} 次调用")];
                if mutations > 0 {
                    parts.push(format!("{mutations} 次写入"));
                }
                if blocked > 0 {
                    parts.push(format!("{blocked} 次异常"));
                }
                parts.push(format!("{total_ms} ms"));
                parts.join(" · ")
            }
            Self::EnUs => {
                let call_word = if calls == 1 { "call" } else { "calls" };
                let mut parts = vec![format!("{calls} {call_word}")];
                if mutations > 0 {
                    let mut_word = if mutations == 1 { "edit" } else { "edits" };
                    parts.push(format!("{mutations} {mut_word}"));
                }
                if blocked > 0 {
                    parts.push(format!("{blocked} blocked"));
                }
                parts.push(format!("{total_ms} ms"));
                parts.join(" · ")
            }
        }
    }

    pub fn fmt_tasks_cleared_toast(self, count: usize) -> String {
        match self {
            Self::ZhCn => {
                if count > 0 {
                    format!("已清理 {count} 条已结束的任务记录")
                } else {
                    "当前没有可清理的已结束任务记录".to_string()
                }
            }
            Self::EnUs => {
                if count > 0 {
                    format!("Cleared {count} finished task record(s)")
                } else {
                    "No finished task records to clear".to_string()
                }
            }
        }
    }

    pub fn fmt_task_removed_toast(self, count: usize) -> String {
        match self {
            Self::ZhCn => {
                if count > 1 {
                    format!("已删除任务及其子任务（共 {count} 条）")
                } else {
                    "已删除该任务记录".to_string()
                }
            }
            Self::EnUs => {
                if count > 1 {
                    format!("Deleted task and subtasks ({count} records)")
                } else {
                    "Deleted task record".to_string()
                }
            }
        }
    }

    pub fn fmt_task_subtasks_badge(self, count: usize) -> String {
        match self {
            Self::ZhCn => format!("{count} 个子任务"),
            Self::EnUs => {
                if count == 1 {
                    "1 subtask".to_string()
                } else {
                    format!("{count} subtasks")
                }
            }
        }
    }

    pub fn fmt_task_subtask_progress(self, done: usize, total: usize) -> String {
        match self {
            Self::ZhCn => format!("{done}/{total} 子任务"),
            Self::EnUs => format!("{done}/{total} subtasks"),
        }
    }

    pub fn fmt_task_list_count(self, count: usize) -> String {
        match self {
            Self::ZhCn => format!("任务列表（{count}）"),
            Self::EnUs => format!("Tasks ({count})"),
        }
    }

    pub fn fmt_task_root_logs_toggle(self, count: usize, open: bool) -> String {
        match (self, open) {
            (Self::ZhCn, true) => format!("收起主任务底层调用记录（{count}）"),
            (Self::ZhCn, false) => format!("主任务底层工具调用记录（{count}）"),
            (Self::EnUs, true) => format!("Hide parent tool calls ({count})"),
            (Self::EnUs, false) => format!("Parent task tool calls ({count})"),
        }
    }

    pub fn fmt_task_stuck_idle_notice(self, idle_mins: u64) -> String {
        match self {
            Self::ZhCn => {
                format!("已闲置 {idle_mins} 分钟无响应，可能是客户端强行停止后未正常收尾。")
            }
            Self::EnUs => {
                format!(
                    "Idle for {idle_mins}m with no response; the client may have stopped abruptly."
                )
            }
        }
    }

    pub const fn mode_compact(self, mode: SecurityMode) -> &'static str {
        match (self, mode) {
            (Self::ZhCn, SecurityMode::ReadOnly) => "只读",
            (Self::ZhCn, SecurityMode::WorkspaceWrite) => "读写",
            (Self::ZhCn, SecurityMode::Full) => "完全",
            (Self::EnUs, SecurityMode::ReadOnly) => "Read",
            (Self::EnUs, SecurityMode::WorkspaceWrite) => "Write",
            (Self::EnUs, SecurityMode::Full) => "Full",
        }
    }

    pub const fn mode_wide_subtitle(self, mode: SecurityMode) -> &'static str {
        match (self, mode) {
            (Self::ZhCn, SecurityMode::ReadOnly) => {
                "AI 仅可读取与检索指定项目，无法修改任何文件或执行命令。"
            }
            (Self::ZhCn, SecurityMode::WorkspaceWrite) => {
                "AI 可修改指定项目，但不能执行 Shell 命令。"
            }
            (Self::ZhCn, SecurityMode::Full) => {
                "AI 可修改指定项目，并在沙箱护栏内执行受控 Shell 命令。"
            }
            (Self::EnUs, SecurityMode::ReadOnly) => {
                "AI can read and search authorized workspaces, without modifying files or running commands."
            }
            (Self::EnUs, SecurityMode::WorkspaceWrite) => {
                "AI can create and edit files inside authorized workspaces, while shell execution stays blocked."
            }
            (Self::EnUs, SecurityMode::Full) => {
                "AI can edit files and execute guarded shell commands inside authorized workspaces."
            }
        }
    }

    pub const fn mode_guardrail_line(self, mode: SecurityMode) -> &'static str {
        match (self, mode) {
            (Self::ZhCn, SecurityMode::ReadOnly) => "禁止写入与 bash · 屏蔽密钥与敏感路径",
            (Self::ZhCn, SecurityMode::WorkspaceWrite) => "禁止 bash · 屏蔽密钥与敏感路径",
            (Self::ZhCn, SecurityMode::Full) => "已开放受控 bash · 持续屏蔽密钥与高危指令",
            (Self::EnUs, SecurityMode::ReadOnly) => {
                "File writes & bash disabled · secrets & sensitive paths masked"
            }
            (Self::EnUs, SecurityMode::WorkspaceWrite) => {
                "Shell disabled · secrets & sensitive paths masked"
            }
            (Self::EnUs, SecurityMode::Full) => {
                "Guarded bash enabled · secrets & destructive commands blocked"
            }
        }
    }

    pub fn fmt_workspace_scope_guardrail(
        self,
        workspace_label: &str,
        mode: SecurityMode,
        require_git_for_write: bool,
    ) -> String {
        if require_git_for_write && mode != SecurityMode::ReadOnly {
            match self {
                Self::ZhCn => format!("限定 {workspace_label} · 仅允许 Git 仓库内写入"),
                Self::EnUs => {
                    format!("Restricted to {workspace_label} · writes require Git repo")
                }
            }
        } else {
            match self {
                Self::ZhCn => format!("限定授权工作区（{workspace_label}）内访问"),
                Self::EnUs => format!("Restricted to authorized workspace ({workspace_label})"),
            }
        }
    }

    pub fn bind_scope(self, bind: &str) -> String {
        let trimmed = bind.trim();
        let is_loopback = trimmed.starts_with("127.0.0.1:")
            || trimmed.starts_with("localhost:")
            || trimmed.starts_with("[::1]:");
        match (self, is_loopback) {
            (Self::ZhCn, true) => "仅监听本机回环地址".to_string(),
            (Self::ZhCn, false) => format!("监听 {trimmed}"),
            (Self::EnUs, true) => "Loopback interface only".to_string(),
            (Self::EnUs, false) => format!("Listening on {trimmed}"),
        }
    }

    pub fn fmt_top_bind_status(self, bind: &str, is_error: bool) -> String {
        match (self, is_error) {
            (Self::ZhCn, true) => format!("{bind} · 需配置"),
            (Self::ZhCn, false) => format!("{bind} · 已暂停"),
            (Self::EnUs, true) => format!("{bind} · Setup Required"),
            (Self::EnUs, false) => format!("{bind} · Paused"),
        }
    }

    pub fn fmt_duration(self, secs: u64) -> String {
        match self {
            Self::ZhCn => {
                if secs < 60 {
                    format!("{secs} 秒")
                } else if secs < 3600 {
                    format!("{} 分钟", secs / 60)
                } else if secs < 86_400 {
                    format!("{} 小时 {} 分", secs / 3600, (secs % 3600) / 60)
                } else {
                    format!("{} 天 {} 小时", secs / 86_400, (secs % 86_400) / 3600)
                }
            }
            Self::EnUs => {
                if secs < 60 {
                    format!("{secs}s")
                } else if secs < 3600 {
                    format!("{}m", secs / 60)
                } else if secs < 86_400 {
                    format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
                } else {
                    format!("{}d {}h", secs / 86_400, (secs % 86_400) / 3600)
                }
            }
        }
    }

    pub fn fmt_compact_relative_time(
        self,
        parsed_utc: Option<DateTime<Utc>>,
        fallback_raw: &str,
        now_utc: DateTime<Utc>,
    ) -> String {
        let Some(parsed) = parsed_utc else {
            return fallback_raw.chars().take(8).collect();
        };
        let delta = now_utc.signed_duration_since(parsed).num_seconds();
        match self {
            Self::ZhCn => {
                if delta < 45 {
                    "刚刚".to_string()
                } else if delta < 3600 {
                    format!("{} 分钟", (delta / 60).max(1))
                } else if delta < 86_400 {
                    format!("{} 小时", delta / 3600)
                } else {
                    parsed.with_timezone(&Local).format("%m-%d").to_string()
                }
            }
            Self::EnUs => {
                if delta < 45 {
                    "just now".to_string()
                } else if delta < 3600 {
                    format!("{}m ago", (delta / 60).max(1))
                } else if delta < 86_400 {
                    format!("{}h ago", delta / 3600)
                } else {
                    parsed.with_timezone(&Local).format("%b %d").to_string()
                }
            }
        }
    }

    pub fn fmt_log_detail_description(
        self,
        duration_ms: u128,
        client_display: Option<&str>,
        session_id: &str,
    ) -> String {
        let sess = Some(session_id).filter(|s| !s.trim().is_empty() && *s != "-");
        self.fmt_log_detail_node_description(duration_ms, None, client_display, sess)
    }

    pub fn fmt_log_detail_node_description(
        self,
        duration_ms: u128,
        node_display: Option<&str>,
        client_display: Option<&str>,
        session_id: Option<&str>,
    ) -> String {
        match self {
            Self::ZhCn => {
                let n = node_display
                    .filter(|s| !s.trim().is_empty())
                    .map(|name| format!("{name} · "))
                    .unwrap_or_default();
                let c = client_display
                    .map(|name| format!(" · {name}"))
                    .unwrap_or_default();
                let s = session_id
                    .filter(|id| !id.trim().is_empty() && *id != "-")
                    .map(|id| format!(" · 会话 {id}"))
                    .unwrap_or_default();
                format!("{n}耗时 {duration_ms} ms{c}{s}")
            }
            Self::EnUs => {
                let n = node_display
                    .filter(|s| !s.trim().is_empty())
                    .map(|name| format!("{name} · "))
                    .unwrap_or_default();
                let c = client_display
                    .map(|name| format!(" · {name}"))
                    .unwrap_or_default();
                let s = session_id
                    .filter(|id| !id.trim().is_empty() && *id != "-")
                    .map(|id| format!(" · Session {id}"))
                    .unwrap_or_default();
                format!("{n}{duration_ms} ms{c}{s}")
            }
        }
    }

    pub fn fmt_oauth_not_ready_error(self, warn: Option<&str>) -> String {
        match (self, warn) {
            (Self::ZhCn, Some(w)) => {
                format!("OAuth 凭据未就绪（{w}）：可前往访问与授权页直接启用并启动")
            }
            (Self::ZhCn, None) => {
                "未配置鉴权凭据：请前往访问与授权页启用本机批准服务，或配置 WALDO_AUTH_TOKEN"
                    .to_string()
            }
            (Self::EnUs, Some(w)) => {
                format!("OAuth credentials not ready ({w}): enable Local Approval under Access & OAuth")
            }
            (Self::EnUs, None) => {
                "Authentication not configured: enable Local Approval under Access & OAuth or set WALDO_AUTH_TOKEN"
                    .to_string()
            }
        }
    }

    pub fn fmt_airlock_headline(self, brand_name: &str) -> (String, &'static str) {
        match self {
            Self::ZhCn => (format!("{brand_name} 请求连接"), "这台电脑"),
            Self::EnUs => (format!("{brand_name} wants to access"), "this computer"),
        }
    }

    pub fn fmt_airlock_countdown(self, remaining_secs: u64) -> String {
        match self {
            Self::ZhCn => format!("请求将在 {remaining_secs} 秒后自动失效"),
            Self::EnUs => format!("Request expires automatically in {remaining_secs}s"),
        }
    }

    pub fn fmt_pending_banner_title(self, brand: &str) -> String {
        match self {
            Self::ZhCn => format!("{brand} 正在请求接入"),
            Self::EnUs => format!("{brand} is requesting access"),
        }
    }

    pub fn fmt_pending_banner_wide_suffix(self, mode_label: &str, remaining_secs: u64) -> String {
        match self {
            Self::ZhCn => format!("  ·  {mode_label}  ·  剩余 {remaining_secs} 秒"),
            Self::EnUs => format!("  ·  {mode_label}  ·  {remaining_secs}s left"),
        }
    }

    pub fn fmt_pending_banner_compact_meta(self, code: &str, remaining_secs: u64) -> String {
        match self {
            Self::ZhCn => format!("配对码 {code} · 剩余 {remaining_secs} 秒"),
            Self::EnUs => format!("Code {code} · {remaining_secs}s left"),
        }
    }

    pub fn fmt_theme_tooltip(self, mod_prefix: &str) -> String {
        match self {
            Self::ZhCn => format!("切换浅色 / 深色外观 ({mod_prefix}D)"),
            Self::EnUs => format!("Toggle Light / Dark theme ({mod_prefix}D)"),
        }
    }

    pub fn fmt_language_tooltip(self, mod_prefix: &str) -> String {
        match self {
            Self::ZhCn => format!("切换界面语言：简体中文 / English ({mod_prefix}L)"),
            Self::EnUs => format!("Switch language: English / 简体中文 ({mod_prefix}L)"),
        }
    }

    pub fn fmt_logs_page_subtitle(self, total: usize, blocked: usize) -> String {
        match self {
            Self::ZhCn => {
                format!(
                    "共 {total} 条调用记录 · 安全护栏拦截 {blocked} 次 · 点击行查看 Unified Diff"
                )
            }
            Self::EnUs => {
                format!(
                    "{total} tool calls · {blocked} blocked by guardrails · click a row for Unified Diff"
                )
            }
        }
    }

    pub fn fmt_compact_logs_counts(self, total: usize, blocked: usize) -> String {
        match self {
            Self::ZhCn => format!("共 {total} 条 · 拦截 {blocked} 条"),
            Self::EnUs => format!("{total} total · {blocked} blocked"),
        }
    }

    pub fn fmt_hero_uptime_scope(self, secs: u64, bind: &str) -> String {
        let up = self.fmt_duration(secs);
        let scope = self.bind_scope(bind);
        match self {
            Self::ZhCn => format!("已安全运行 {up}  ·  {scope}"),
            Self::EnUs => format!("Up for {up}  ·  {scope}"),
        }
    }

    pub fn fmt_compact_running_pill(self, secs: u64) -> String {
        let up = self.fmt_duration(secs);
        match self {
            Self::ZhCn => format!("运行中  ·  {up}"),
            Self::EnUs => format!("Running  ·  {up}"),
        }
    }

    pub fn fmt_compact_clients_summary(self, connected: usize) -> String {
        match self {
            Self::ZhCn => {
                format!("当前有 {connected} 个客户端连接，所有操作仅限定在授权工作区。")
            }
            Self::EnUs => {
                if connected == 1 {
                    "1 client connected. All operations are sandboxed to authorized workspaces."
                        .to_string()
                } else {
                    format!(
                        "{connected} clients connected. All operations are sandboxed to authorized workspaces."
                    )
                }
            }
        }
    }

    pub fn fmt_mode_switched_toast(self, mode: SecurityMode) -> String {
        let label = self.mode_short(mode);
        match self {
            Self::ZhCn => format!("权限边界已切换为：{label}"),
            Self::EnUs => format!("Security boundary switched to: {label}"),
        }
    }

    pub fn fmt_all_clients_link(self, total: usize) -> String {
        match self {
            Self::ZhCn => {
                if total > 0 {
                    format!("全部 {total} 个 →")
                } else {
                    "授权管理 →".to_string()
                }
            }
            Self::EnUs => {
                if total > 0 {
                    format!("All {total} →")
                } else {
                    "Manage OAuth →".to_string()
                }
            }
        }
    }

    pub fn fmt_overview_client_token_line(
        self,
        active: usize,
        refresh: usize,
        first_remaining_secs: Option<u64>,
    ) -> String {
        if let Some(secs) = first_remaining_secs {
            let rem = self.fmt_duration(secs);
            match self {
                Self::ZhCn => format!("{active} 个活跃令牌 · {rem}后到期"),
                Self::EnUs => format!("{active} active · expires in {rem}"),
            }
        } else if refresh > 0 {
            match self {
                Self::ZhCn => format!("{refresh} 个续期令牌 · 待刷新会话"),
                Self::EnUs => format!("{refresh} refresh token(s) · idle session"),
            }
        } else {
            self.tr().client_no_active_tokens.to_string()
        }
    }

    pub fn fmt_oauth_client_token_line(
        self,
        active: usize,
        refresh: usize,
        first_remaining_secs: Option<u64>,
    ) -> String {
        if let Some(secs) = first_remaining_secs {
            let rem = self.fmt_duration(secs);
            match self {
                Self::ZhCn => {
                    format!("{active} 个活跃令牌 · {refresh} 个续期令牌 · {rem}后到期")
                }
                Self::EnUs => {
                    format!("{active} active · {refresh} refresh · expires in {rem}")
                }
            }
        } else if refresh > 0 {
            match self {
                Self::ZhCn => format!("无活跃 Access · {refresh} 个 Refresh 续期令牌"),
                Self::EnUs => format!("No active access token · {refresh} refresh token(s)"),
            }
        } else {
            self.tr().oauth_client_waiting.to_string()
        }
    }

    pub fn fmt_registered_clients_heading(self, count: usize) -> String {
        match self {
            Self::ZhCn => format!("已注册客户端 ({count})"),
            Self::EnUs => format!("Registered Clients ({count})"),
        }
    }

    pub fn fmt_synced_logs_toast(self, count: usize) -> String {
        match self {
            Self::ZhCn => format!("已同步 {count} 条审计日志"),
            Self::EnUs => format!("Synced {count} audit log entries"),
        }
    }

    pub fn fmt_revoked_client_toast(self, client_id: &str) -> String {
        match self {
            Self::ZhCn => format!("已吊销 {client_id} 的活跃令牌"),
            Self::EnUs => format!("Revoked active tokens for {client_id}"),
        }
    }

    pub fn fmt_revoked_all_toast(self, count: usize) -> String {
        match self {
            Self::ZhCn => format!("已吊销 {count} 个令牌"),
            Self::EnUs => format!("Revoked {count} token(s)"),
        }
    }

    pub fn fmt_remove_client_title(self, label: &str) -> String {
        match self {
            Self::ZhCn => format!("移除客户端 {label}？"),
            Self::EnUs => format!("Remove client {label}?"),
        }
    }

    pub fn fmt_removed_client_toast(self, cid: &str) -> String {
        match self {
            Self::ZhCn => format!("已移除客户端 {cid}"),
            Self::EnUs => format!("Removed client {cid}"),
        }
    }

    pub fn fmt_search_in_logs(self, query: &str) -> String {
        match self {
            Self::ZhCn => format!("在活动记录中检索 \"{query}\""),
            Self::EnUs => format!("Search Activity Logs for \"{query}\""),
        }
    }

    pub fn fmt_audit_ok_ms(self, duration_ms: u128) -> String {
        match self {
            Self::ZhCn => format!("成功 · {duration_ms}ms"),
            Self::EnUs => format!("OK · {duration_ms}ms"),
        }
    }

    pub fn fmt_workspaces_page_subtitle(self, count: usize) -> String {
        match self {
            Self::ZhCn => format!(
                "已配置 {count} 个独立工作区 · 支持独立别名、安全边界与客户端隔离分配（即时生效）"
            ),
            Self::EnUs => format!(
                "{count} isolated workspace(s) · per-workspace aliases, security boundaries & client assignments"
            ),
        }
    }

    pub fn fmt_overview_multi_workspace_scope(self, count: usize, summary: &str) -> String {
        match self {
            Self::ZhCn => format!("已隔离 {count} 个工作区（{summary}）"),
            Self::EnUs => format!("{count} isolated workspaces ({summary})"),
        }
    }

    pub fn fmt_ws_added_toast(self, alias: &str) -> String {
        match self {
            Self::ZhCn => format!("已添加工作区「{alias}」"),
            Self::EnUs => format!("Added workspace \"{alias}\""),
        }
    }

    pub fn fmt_ws_updated_toast(self, alias: &str) -> String {
        match self {
            Self::ZhCn => format!("已更新工作区「{alias}」"),
            Self::EnUs => format!("Updated workspace \"{alias}\""),
        }
    }

    pub fn fmt_ws_remove_title(self, alias: &str) -> String {
        match self {
            Self::ZhCn => format!("移除工作区「{alias}」？"),
            Self::EnUs => format!("Remove workspace \"{alias}\"?"),
        }
    }

    pub fn fmt_remote_ws_remove_title(self, node_alias: &str, ws_alias: &str) -> String {
        match self {
            Self::ZhCn => format!("移除节点「{node_alias}」的工作区「{ws_alias}」？"),
            Self::EnUs => format!("Remove workspace \"{ws_alias}\" on \"{node_alias}\"?"),
        }
    }

    pub fn fmt_node_alias_updated_toast(self, alias: &str) -> String {
        match self {
            Self::ZhCn => format!("节点名称已更新为「{alias}」"),
            Self::EnUs => format!("Updated node name to \"{alias}\""),
        }
    }

    pub fn fmt_ws_removed_toast(self, alias: &str) -> String {
        match self {
            Self::ZhCn => format!("已移除工作区「{alias}」"),
            Self::EnUs => format!("Removed workspace \"{alias}\""),
        }
    }

    pub fn fmt_client_ws_updated_toast(self, client_label: &str) -> String {
        match self {
            Self::ZhCn => format!("已更新 {client_label} 的工作区授权范围"),
            Self::EnUs => format!("Updated workspace access for {client_label}"),
        }
    }

    pub fn fmt_client_nodes_updated_toast(self, client_label: &str) -> String {
        match self {
            Self::ZhCn => format!("已更新 {client_label} 的允许接入 MCP 节点"),
            Self::EnUs => format!("Updated allowed MCP nodes for {client_label}"),
        }
    }

    pub fn fmt_mesh_oauth_client_token_line(
        self,
        active_access: usize,
        active_refresh: usize,
        token_nodes: &[String],
    ) -> String {
        if active_access == 0 && active_refresh == 0 {
            return match self {
                Self::ZhCn => "当前无活跃令牌 · 授权后保存在对应接入节点".to_string(),
                Self::EnUs => "No active tokens · tokens stay saved on each MCP node".to_string(),
            };
        }
        let nodes_part = if token_nodes.is_empty() {
            String::new()
        } else {
            let joined = token_nodes.join(", ");
            match self {
                Self::ZhCn => format!(" · 保存在: {joined}"),
                Self::EnUs => format!(" · stored on: {joined}"),
            }
        };
        match self {
            Self::ZhCn => {
                format!("{active_access} 个访问令牌 · {active_refresh} 个刷新令牌{nodes_part}")
            }
            Self::EnUs => {
                format!("{active_access} access · {active_refresh} refresh{nodes_part}")
            }
        }
    }

    pub fn fmt_alias_auto_placeholder(self, auto_alias: &str) -> String {
        match self {
            Self::ZhCn => format!("默认取目录名：{auto_alias}"),
            Self::EnUs => format!("Defaults to folder name: {auto_alias}"),
        }
    }

    pub fn fmt_update_asset_unavailable(self, version: &str) -> String {
        match self {
            Self::ZhCn => format!("已发布 v{version}，请前往 GitHub Releases 下载适用的发行包。"),
            Self::EnUs => format!(
                "Waldo v{version} is available; please download the package for your platform from GitHub Releases."
            ),
        }
    }

    pub fn fmt_update_received_unknown_total(self, bytes_str: &str) -> String {
        match self {
            Self::ZhCn => format!("已接收 {bytes_str}（总大小未知）"),
            Self::EnUs => format!("Received {bytes_str} (total size unknown)"),
        }
    }

    pub fn fmt_update_available_in_app(self, version: &str) -> String {
        match self {
            Self::ZhCn => {
                format!(
                    "发现新版本 v{version}，确认后将在应用内直接下载、校验 SHA-256 并完成安装。"
                )
            }
            Self::EnUs => format!(
                "Waldo v{version} is available and can be downloaded, SHA-256 verified, and installed directly in-app."
            ),
        }
    }

    pub fn fmt_update_ready_to_restart(self, version: &str) -> String {
        match self {
            Self::ZhCn => format!(
                "已完成 Waldo v{version} 的安装与版本验证。点击「立即重启」即可无感切换至新版网关。"
            ),
            Self::EnUs => format!(
                "Waldo v{version} has been installed and verified. Click \"Restart Now\" to switch to the updated gateway."
            ),
        }
    }

    pub fn fmt_update_skipped_version_label(self, version: &str) -> String {
        match self {
            Self::ZhCn => format!("已忽略版本 v{version}"),
            Self::EnUs => format!("Skipped version v{version}"),
        }
    }

    pub fn fmt_update_top_badge_available(self, version: &str) -> String {
        match self {
            Self::ZhCn => format!("新版本 v{version}"),
            Self::EnUs => format!("Update v{version}"),
        }
    }

    pub fn fmt_update_top_badge_ready(self, version: &str) -> String {
        match self {
            Self::ZhCn => format!("重启至 v{version}"),
            Self::EnUs => format!("Restart v{version}"),
        }
    }

    pub fn fmt_update_top_badge_progress(self, percent: Option<u8>, installing: bool) -> String {
        match (self, installing, percent) {
            (Self::ZhCn, true, _) => "正在安装…".to_string(),
            (Self::ZhCn, false, Some(pct)) => format!("更新 {pct}%"),
            (Self::ZhCn, false, None) => "正在下载…".to_string(),
            (Self::EnUs, true, _) => "Installing…".to_string(),
            (Self::EnUs, false, Some(pct)) => format!("Updating {pct}%"),
            (Self::EnUs, false, None) => "Downloading…".to_string(),
        }
    }

    pub fn fmt_update_banner_title(self, version: &str, ready_to_restart: bool) -> String {
        match (self, ready_to_restart) {
            (Self::ZhCn, true) => format!("Waldo v{version} 已安装就绪"),
            (Self::ZhCn, false) => format!("发现新版本 Waldo v{version}"),
            (Self::EnUs, true) => format!("Waldo v{version} is ready"),
            (Self::EnUs, false) => format!("New version Waldo v{version} available"),
        }
    }

    pub fn fmt_update_banner_detail(
        self,
        current_version: &str,
        target_version: &str,
        ready_to_restart: bool,
        can_install_in_app: bool,
    ) -> String {
        match (self, ready_to_restart, can_install_in_app) {
            (Self::ZhCn, true, _) => {
                format!("新版本已通过 SHA-256 与运行校验，立即重启即可切换至 v{target_version}。")
            }
            (Self::ZhCn, false, true) => {
                format!("当前运行 v{current_version}，支持在应用内一键下载、校验并完成升级。")
            }
            (Self::ZhCn, false, false) => format!(
                "当前运行 v{current_version}，请前往 GitHub Releases 下载对应平台的安装包。"
            ),
            (Self::EnUs, true, _) => format!(
                "SHA-256 and executable checks passed. Restart now to switch to v{target_version}."
            ),
            (Self::EnUs, false, true) => format!(
                "Currently running v{current_version}. Download, verify, and install directly in-app."
            ),
            (Self::EnUs, false, false) => format!(
                "Currently running v{current_version}. Download the latest package from GitHub Releases."
            ),
        }
    }

    pub fn fmt_toast_update_found(self, version: &str, can_install_in_app: bool) -> String {
        match (self, can_install_in_app) {
            (Self::ZhCn, true) => {
                format!("发现新版本 Waldo v{version}，可在「设置 → 软件更新」中下载安装")
            }
            (Self::ZhCn, false) => {
                format!("发现新版本 Waldo v{version}，请前往 GitHub Releases 下载更新")
            }
            (Self::EnUs, true) => {
                format!("Waldo v{version} is available under Settings → Software Updates")
            }
            (Self::EnUs, false) => {
                format!("Waldo v{version} is available on GitHub Releases")
            }
        }
    }

    pub fn fmt_toast_update_ready(self, version: &str) -> String {
        match self {
            Self::ZhCn => format!("Waldo v{version} 已安装就绪，重启桌面即可生效"),
            Self::EnUs => format!("Waldo v{version} installed; restart to apply"),
        }
    }

    pub fn fmt_toast_skipped_missing_workspaces(self, count: usize) -> String {
        match self {
            Self::ZhCn => {
                format!("已自动跳过 {count} 个不存在的历史工作区目录，可在「工作区」页重新添加")
            }
            Self::EnUs => format!(
                "Skipped {count} missing workspace director{}; re-add in Workspaces if needed",
                if count == 1 { "y" } else { "ies" }
            ),
        }
    }

    pub fn fmt_win_startup_panic_body(
        self,
        app_version: &str,
        msg: &str,
        log_path: &std::path::Path,
    ) -> String {
        match self {
            Self::ZhCn => format!(
                "Waldo v{app_version} 桌面端遇到未预期错误而退出：\n\n{msg}\n\n诊断日志已写入：\n{}",
                log_path.display()
            ),
            Self::EnUs => format!(
                "Waldo v{app_version} Desktop exited due to an unexpected panic:\n\n{msg}\n\nDiagnostic log saved to:\n{}",
                log_path.display()
            ),
        }
    }

    pub fn fmt_win_startup_error_body(
        self,
        app_version: &str,
        details: &str,
        log_path: &std::path::Path,
    ) -> String {
        match self {
            Self::ZhCn => format!(
                "Waldo v{app_version} 启动失败：\n\n{details}\n\n详细日志已写入：\n{}",
                log_path.display()
            ),
            Self::EnUs => format!(
                "Waldo v{app_version} failed to start:\n\n{details}\n\nDiagnostic log saved to:\n{}",
                log_path.display()
            ),
        }
    }

    pub fn fmt_upstream_connected(self, assigned_node_id: &str, rtt_ms: Option<u64>) -> String {
        match (self, rtt_ms) {
            (Self::ZhCn, Some(rtt)) => format!("已连接 ({assigned_node_id}) · {rtt}ms"),
            (Self::ZhCn, None) => format!("已连接 ({assigned_node_id})"),
            (Self::EnUs, Some(rtt)) => format!("Connected ({assigned_node_id}) · {rtt}ms"),
            (Self::EnUs, None) => format!("Connected ({assigned_node_id})"),
        }
    }

    pub fn fmt_upstream_waiting_sas(self, sas_code: &str) -> String {
        match self {
            Self::ZhCn => format!("待核对配对码 {sas_code}"),
            Self::EnUs => format!("Verify code {sas_code}"),
        }
    }

    pub fn fmt_node_ws_count(self, ws_count: usize) -> String {
        match self {
            Self::ZhCn => format!("{ws_count} 个工作区"),
            Self::EnUs => {
                if ws_count == 1 {
                    "1 workspace".to_string()
                } else {
                    format!("{ws_count} workspaces")
                }
            }
        }
    }

    pub fn fmt_node_host_meta(
        self,
        os: &str,
        arch: &str,
        ws_count: usize,
        exposed: bool,
    ) -> String {
        match (self, exposed) {
            (Self::ZhCn, true) => format!("{os}/{arch} · {ws_count} 个工作区"),
            (Self::ZhCn, false) => format!("{os}/{arch} · 本机目录未共享"),
            (Self::EnUs, true) => {
                if ws_count == 1 {
                    format!("{os}/{arch} · 1 workspace")
                } else {
                    format!("{os}/{arch} · {ws_count} workspaces")
                }
            }
            (Self::EnUs, false) => format!("{os}/{arch} · local folders hidden"),
        }
    }

    pub fn fmt_node_ws_toggle(self, ws_count: usize, expanded: bool) -> String {
        if expanded {
            return match self {
                Self::ZhCn => "收起".to_string(),
                Self::EnUs => "Hide".to_string(),
            };
        }
        match self {
            Self::ZhCn => format!("{ws_count} 个工作区"),
            Self::EnUs => {
                if ws_count == 1 {
                    "1 Workspace".to_string()
                } else {
                    format!("{ws_count} Workspaces")
                }
            }
        }
    }

    pub fn fmt_node_upgrade_badge(self, from_ver: &str, to_ver: &str) -> String {
        let from_clean = from_ver.trim().trim_start_matches('v');
        let to_clean = to_ver.trim().trim_start_matches('v');
        format!("v{from_clean} → v{to_clean}")
    }

    pub fn fmt_toast_node_upgrading(self, alias: &str, to_ver: &str) -> String {
        let to_clean = to_ver.trim().trim_start_matches('v');
        match self {
            Self::ZhCn => format!("正在通过加密隧道远程升级节点 {alias} 至 v{to_clean}…"),
            Self::EnUs => format!("Upgrading peer '{alias}' to v{to_clean} over E2EE tunnel…"),
        }
    }

    pub fn fmt_toast_node_upgraded(self, alias: &str, detail: &str) -> String {
        match self {
            Self::ZhCn => format!("节点 {alias}：{detail}"),
            Self::EnUs => format!("Peer '{alias}': {detail}"),
        }
    }

    pub fn fmt_toast_node_upgrade_legacy(self, alias: &str, ver: &str) -> String {
        let clean = ver.trim().trim_start_matches('v');
        match self {
            Self::ZhCn => format!(
                "节点 {alias} 当前为 v{clean}（早于 v0.2.6），请先在该主机执行一次 `waldo update --yes` 升级后即可支持远程一键升级"
            ),
            Self::EnUs => format!(
                "Peer '{alias}' is on v{clean} (< v0.2.6); run `waldo update --yes` once on that host to enable remote one-click upgrades"
            ),
        }
    }

    pub fn fmt_logs_empty_peer_legacy(self, alias: &str, ver: &str) -> String {
        let clean = ver.trim().trim_start_matches('v');
        match self {
            Self::ZhCn => format!(
                "节点 {alias}（v{clean}）早于 v0.2.6，升级至新版后即可直接拉取其远端本地审计日志"
            ),
            Self::EnUs => format!(
                "Peer '{alias}' (v{clean}) predates v0.2.6; upgrade it to pull its remote local audit logs"
            ),
        }
    }
}

/// Static compile-time-verified translation catalog for Waldo Desktop.
pub struct I18n {
    // Window controls & system tray
    pub win_minimize: &'static str,
    pub win_maximize: &'static str,
    pub win_restore: &'static str,
    pub win_close: &'static str,
    pub tray_show: &'static str,
    pub tray_quit: &'static str,
    pub tray_tooltip: &'static str,
    pub win_instance_running_title: &'static str,
    pub win_instance_running_body: &'static str,
    pub win_startup_panic_title: &'static str,
    pub win_startup_error_title: &'static str,

    // Navigation & Page Headers
    pub nav_overview: &'static str,
    pub nav_workspaces: &'static str,
    pub nav_logs: &'static str,
    pub nav_logs_short: &'static str,
    pub nav_oauth: &'static str,
    pub nav_oauth_short: &'static str,
    pub nav_settings: &'static str,
    pub header_overview_sub: &'static str,
    pub header_oauth_sub: &'static str,
    pub header_settings_sub: &'static str,

    // Workspaces Menu & Modals
    pub ws_compact_sub: &'static str,
    pub btn_quick_browse_ws: &'static str,
    pub btn_new_workspace: &'static str,
    pub btn_edit_workspace: &'static str,
    pub tip_delete_workspace: &'static str,
    pub tip_keep_last_workspace: &'static str,
    pub ws_git_guard_on: &'static str,
    pub ws_git_guard_off: &'static str,
    pub ws_clients_label: &'static str,
    pub ws_clients_all_authenticated: &'static str,
    pub ws_all_chip: &'static str,
    pub oauth_client_workspaces_label: &'static str,
    pub oauth_client_mcp_nodes_label: &'static str,
    pub nodes_all_chip: &'static str,
    pub toast_keep_at_least_one_ws_for_client: &'static str,
    pub toast_keep_at_least_one_node_for_client: &'static str,
    pub modal_add_ws_title: &'static str,
    pub modal_edit_ws_title: &'static str,
    pub modal_ws_sub: &'static str,
    pub modal_ws_path_label: &'static str,
    pub modal_ws_path_placeholder: &'static str,
    pub modal_ws_alias_label: &'static str,
    pub modal_ws_alias_hint: &'static str,
    pub modal_ws_mode_label: &'static str,
    pub btn_save_workspace: &'static str,
    pub btn_create_workspace: &'static str,
    pub dialog_remove_ws_desc: &'static str,
    pub err_ws_path_empty: &'static str,
    pub err_ws_path_duplicate: &'static str,

    // Sidebar & Top Chrome
    pub sidebar_running: &'static str,
    pub sidebar_stdio_ready: &'static str,
    pub sidebar_peer_running: &'static str,
    pub sidebar_needs_setup: &'static str,
    pub sidebar_paused: &'static str,
    pub top_search_placeholder: &'static str,

    // Focused OAuth Pairing Airlock & Global Pending Banner
    pub airlock_later: &'static str,
    pub airlock_eyebrow: &'static str,
    pub airlock_guidance: &'static str,
    pub airlock_code_title: &'static str,
    pub airlock_code_warning: &'static str,
    pub airlock_meta_client: &'static str,
    pub airlock_meta_callback: &'static str,
    pub airlock_meta_permission: &'static str,
    pub airlock_meta_tools: &'static str,
    pub airlock_no_tools: &'static str,
    pub airlock_reject: &'static str,
    pub airlock_approve: &'static str,
    pub airlock_full_mode_notice: &'static str,
    pub airlock_safe_notice: &'static str,
    pub toast_oauth_rejected: &'static str,
    pub toast_oauth_approved: &'static str,
    pub banner_verify_code_prefix: &'static str,
    pub banner_verify_and_approve: &'static str,

    // Wide Overview Dashboard
    pub hero_ready_title: &'static str,
    pub hero_peer_ready_title: &'static str,
    pub hero_paused_title: &'static str,
    pub hero_peer_paused_title: &'static str,
    pub hero_setup_title: &'static str,
    pub hero_paused_sub: &'static str,
    pub hero_setup_sub: &'static str,
    pub btn_pause_server: &'static str,
    pub btn_start_server: &'static str,
    pub btn_enable_local_approval_cta: &'static str,
    pub btn_copy_endpoint: &'static str,
    pub btn_copy_short: &'static str,
    pub btn_copied: &'static str,
    pub metric_active_sessions: &'static str,
    pub metric_today_calls: &'static str,
    pub metric_active_tokens: &'static str,
    pub metric_guardrail_blocks: &'static str,
    pub toast_server_paused: &'static str,
    pub toast_server_started: &'static str,
    pub toast_endpoint_copied: &'static str,

    // Security Boundary & Confirm Full Control Dialog
    pub card_security_boundary: &'static str,
    pub link_manage_workspaces: &'static str,
    pub dialog_full_ctrl_title: &'static str,
    pub dialog_full_ctrl_desc: &'static str,
    pub dialog_full_ctrl_cancel: &'static str,
    pub dialog_full_ctrl_confirm: &'static str,

    // Connected Clients & Realtime Activity Cards
    pub card_connected_clients: &'static str,
    pub oauth_not_enabled_title: &'static str,
    pub oauth_not_enabled_desc: &'static str,
    pub no_clients_title: &'static str,
    pub no_clients_desc: &'static str,
    pub client_no_active_tokens: &'static str,
    pub status_connected: &'static str,
    pub status_idle: &'static str,
    pub card_realtime_activity: &'static str,
    pub link_view_full_audit: &'static str,
    pub empty_realtime_title: &'static str,
    pub empty_realtime_desc: &'static str,

    // Compact Status Home
    pub compact_eyebrow: &'static str,
    pub compact_headline_ready_1: &'static str,
    pub compact_headline_paused_1: &'static str,
    pub compact_headline_2: &'static str,
    pub compact_pill_peer_running: &'static str,
    pub compact_pill_paused: &'static str,
    pub compact_pill_setup: &'static str,
    pub compact_tip_pause: &'static str,
    pub compact_tip_start: &'static str,
    pub compact_hero_ready: &'static str,
    pub compact_hero_peer_ready: &'static str,
    pub compact_hero_paused: &'static str,
    pub compact_endpoint_label: &'static str,
    pub compact_security_title: &'static str,
    pub compact_view_sandbox_rules: &'static str,
    pub compact_security_sub: &'static str,
    pub compact_mode_ro_desc: &'static str,
    pub compact_mode_rw_desc: &'static str,
    pub compact_mode_full_desc: &'static str,
    pub compact_recent_activity: &'static str,
    pub compact_all_logs: &'static str,
    pub compact_empty_logs_title: &'static str,
    pub compact_empty_logs_desc: &'static str,

    // Activity Logs View, Audit Table & Detail Modal
    pub btn_refresh: &'static str,
    pub logs_search_wide_placeholder: &'static str,
    pub logs_search_compact_placeholder: &'static str,
    pub logs_empty_filtered: &'static str,
    pub filter_all: &'static str,
    pub filter_mutations: &'static str,
    pub filter_blocked: &'static str,
    pub toast_syncing_logs: &'static str,
    pub log_default_blocked_reason: &'static str,
    pub log_blocked_banner_title: &'static str,
    pub log_diff_heading: &'static str,
    pub log_args_heading: &'static str,
    pub btn_copy_json: &'static str,
    pub btn_close: &'static str,
    pub toast_copied_log_json: &'static str,
    pub tbl_col_tool: &'static str,
    pub tbl_col_target: &'static str,
    pub tbl_col_client: &'static str,
    pub tbl_col_result: &'static str,
    pub tbl_col_time: &'static str,
    pub status_denied: &'static str,
    pub status_error: &'static str,
    pub status_error_short: &'static str,

    // Access & OAuth 2.1 View + Modals
    pub oauth_compact_sub: &'static str,
    pub btn_new_client: &'static str,
    pub legacy_static_warning: &'static str,
    pub btn_clear_static_secrets: &'static str,
    pub toast_cleared_static_secrets: &'static str,
    pub btn_revoke_all_tokens: &'static str,
    pub oauth_empty_clients: &'static str,
    pub badge_dynamic_client: &'static str,
    pub badge_pkce_client: &'static str,
    pub badge_secret_client: &'static str,
    pub oauth_client_waiting: &'static str,
    pub btn_revoke_token: &'static str,
    pub tip_delete_client: &'static str,
    pub enable_oauth_title: &'static str,
    pub enable_oauth_desc: &'static str,
    pub enable_oauth_cid_label: &'static str,
    pub enable_oauth_cid_placeholder: &'static str,
    pub oauth_secret_toggle_title: &'static str,
    pub oauth_secret_toggle_badge: &'static str,
    pub oauth_secret_toggle_desc: &'static str,
    pub tip_regenerate_secret: &'static str,
    pub toast_regenerated_client_secret: &'static str,
    pub toast_copied_client_secret: &'static str,
    pub btn_enable_oauth_and_start: &'static str,
    pub toast_oauth_enabled_started: &'static str,
    pub modal_new_client_title: &'static str,
    pub modal_new_client_sub: &'static str,
    pub modal_new_client_presets_label: &'static str,
    pub modal_new_client_placeholder: &'static str,
    pub modal_generated_secret_label: &'static str,
    pub btn_cancel: &'static str,
    pub btn_create_and_copy_secret: &'static str,
    pub btn_create_pkce_client: &'static str,
    pub toast_created_with_secret: &'static str,
    pub toast_created_pkce_client: &'static str,
    pub dialog_revoke_all_title: &'static str,
    pub dialog_revoke_all_desc: &'static str,
    pub dialog_revoke_all_confirm: &'static str,
    pub dialog_remove_client_fallback: &'static str,
    pub dialog_remove_client_desc: &'static str,
    pub btn_remove: &'static str,

    // Settings View
    pub settings_compact_sub: &'static str,
    pub settings_appearance_card: &'static str,
    pub settings_language_label: &'static str,
    pub settings_language_hint: &'static str,
    pub toast_language_switched: &'static str,
    pub settings_window_blur_title: &'static str,
    pub settings_window_blur_badge: &'static str,
    pub settings_window_blur_desc: &'static str,
    pub settings_window_blur_fallback_badge: &'static str,
    pub settings_window_blur_fallback_desc: &'static str,
    pub toast_window_blur_unsupported: &'static str,
    pub settings_server_card: &'static str,
    pub settings_mcp_http_title: &'static str,
    pub settings_mcp_http_badge: &'static str,
    pub settings_mcp_http_desc: &'static str,
    pub settings_mcp_stdio_title: &'static str,
    pub settings_mcp_stdio_badge: &'static str,
    pub settings_mcp_stdio_desc: &'static str,
    pub settings_bind_label: &'static str,
    pub settings_bind_placeholder: &'static str,
    pub settings_bearer_label: &'static str,
    pub settings_bearer_placeholder: &'static str,
    pub toast_copied_bearer: &'static str,
    pub btn_clear_disable: &'static str,
    pub btn_generate: &'static str,
    pub settings_env_token_override: &'static str,
    pub settings_allow_unauth_title: &'static str,
    pub settings_allow_unauth_badge: &'static str,
    pub settings_allow_unauth_desc: &'static str,
    pub btn_save_restart_server: &'static str,
    pub toast_saved_server_settings: &'static str,
    pub settings_security_card: &'static str,
    pub settings_roots_label: &'static str,
    pub tip_remove_workspace: &'static str,
    pub settings_add_root_placeholder: &'static str,
    pub btn_add: &'static str,
    pub btn_browse: &'static str,
    pub dialog_pick_workspace_title: &'static str,
    pub settings_require_git_title: &'static str,
    pub settings_require_git_badge: &'static str,
    pub settings_require_git_desc: &'static str,
    pub btn_save_security_policy: &'static str,
    pub toast_saved_security_policy: &'static str,
    pub err_invalid_bind_format: &'static str,
    pub err_empty_bearer_without_oauth: &'static str,
    pub err_empty_allowed_roots: &'static str,

    // Command Palette (Mod+K)
    pub palette_title: &'static str,
    pub palette_placeholder: &'static str,
    pub cmd_goto_overview: &'static str,
    pub cmd_goto_workspaces: &'static str,
    pub cmd_goto_logs: &'static str,
    pub cmd_goto_oauth: &'static str,
    pub cmd_goto_settings: &'static str,
    pub cmd_pause_server: &'static str,
    pub cmd_start_server: &'static str,
    pub cmd_copy_endpoint: &'static str,
    pub cmd_mode_readonly: &'static str,
    pub cmd_mode_workspace_write: &'static str,
    pub cmd_toggle_theme: &'static str,
    pub cmd_toggle_language: &'static str,
    pub cmd_check_updates: &'static str,

    // Software Updates (Settings, Top Chrome, Banner & Notes)
    pub settings_updates_card: &'static str,
    pub settings_updates_sub: &'static str,
    pub update_current_version_label: &'static str,
    pub update_target_version_label: &'static str,
    pub update_badge_available: &'static str,
    pub update_badge_ready: &'static str,
    pub update_badge_failed: &'static str,
    pub update_checking_status: &'static str,
    pub update_stage_downloading: &'static str,
    pub update_stage_cancelling: &'static str,
    pub update_stage_verifying: &'static str,
    pub update_stage_installing: &'static str,
    pub update_progress_waiting: &'static str,
    pub update_btn_check: &'static str,
    pub update_btn_checking: &'static str,
    pub update_btn_retry: &'static str,
    pub update_btn_install: &'static str,
    pub update_btn_cancel_download: &'static str,
    pub update_btn_cancelling: &'static str,
    pub update_btn_restart_now: &'static str,
    pub update_btn_restarting: &'static str,
    pub update_btn_retry_restart: &'static str,
    pub update_btn_open_releases: &'static str,
    pub update_btn_skip_version: &'static str,
    pub update_btn_later: &'static str,
    pub update_btn_restore_reminder: &'static str,
    pub update_auto_check_title: &'static str,
    pub update_auto_check_badge: &'static str,
    pub update_auto_check_desc: &'static str,
    pub update_skipped_version_desc: &'static str,
    pub update_note_up_to_date: &'static str,
    pub update_note_no_release: &'static str,
    pub update_note_manual_required: &'static str,
    pub update_note_download_cancelled: &'static str,
    pub update_note_cancelling: &'static str,
    pub update_note_windows_hint: &'static str,
    pub update_note_macos_hint: &'static str,
    pub update_restart_failed_fallback: &'static str,
    pub update_failed_fallback: &'static str,

    // Worker Nodes & Distributed Cluster Mesh
    pub nav_nodes: &'static str,
    pub nav_nodes_short: &'static str,
    pub header_nodes_sub: &'static str,
    pub cmd_goto_nodes: &'static str,
    pub close_prompt_title: &'static str,
    pub close_prompt_body_tray: &'static str,
    pub close_prompt_body_no_tray: &'static str,
    pub close_prompt_remember: &'static str,
    pub close_prompt_quit: &'static str,
    pub close_prompt_hide_tray: &'static str,
    pub close_prompt_minimize: &'static str,
    pub close_action_ask: &'static str,
    pub close_action_tray: &'static str,
    pub close_action_quit: &'static str,
    pub settings_close_action_label: &'static str,
    pub settings_close_action_hint: &'static str,
    pub nodes_fp_copy_tip: &'static str,
    pub nodes_fp_copied_toast: &'static str,
    pub nodes_btn_invite: &'static str,
    pub nodes_btn_join_upstream: &'static str,
    pub nodes_kpi_workers: &'static str,
    pub nodes_kpi_upstreams: &'static str,
    pub nodes_kpi_local_ws: &'static str,
    pub nodes_kpi_hidden: &'static str,
    pub nodes_cap_label: &'static str,
    pub nodes_cap_mcp_http: &'static str,
    pub nodes_cap_mcp_stdio: &'static str,
    pub nodes_cap_mcp_tip: &'static str,
    pub nodes_cap_mcp_http_tip: &'static str,
    pub nodes_cap_mcp_stdio_tip: &'static str,
    pub nodes_peer_cap_mcp_http: &'static str,
    pub nodes_peer_cap_mcp_stdio: &'static str,
    pub overview_chip_mcp_http: &'static str,
    pub overview_chip_mcp_stdio: &'static str,
    pub overview_stdio_only_sub: &'static str,
    pub btn_copy_stdio_cmd: &'static str,
    pub nodes_feat_local_ws_chip: &'static str,
    pub nodes_feat_local_ws_tip: &'static str,
    pub nodes_cap_mgmt: &'static str,
    pub nodes_cap_mgmt_tip: &'static str,
    pub nodes_cap_lan: &'static str,
    pub nodes_cap_lan_tip: &'static str,
    pub nodes_tab_workers: &'static str,
    pub nodes_mesh_relay_badge: &'static str,
    pub nodes_tab_lan: &'static str,
    pub nodes_airlock_banner_title: &'static str,
    pub nodes_airlock_modal_title: &'static str,
    pub nodes_airlock_sas_hint: &'static str,
    pub nodes_airlock_ceiling_label: &'static str,
    pub nodes_btn_verify_approve: &'static str,
    pub nodes_btn_reject_pair: &'static str,
    pub nodes_toast_paired: &'static str,
    pub nodes_toast_rejected: &'static str,
    pub nodes_invite_modal_title: &'static str,
    pub nodes_invite_modal_sub: &'static str,
    pub nodes_invite_grant_mgmt_chip: &'static str,
    pub nodes_invite_copy_btn: &'static str,
    pub nodes_invite_copied_toast: &'static str,
    pub nodes_join_modal_title: &'static str,
    pub nodes_join_modal_sub: &'static str,
    pub nodes_join_uri_label: &'static str,
    pub nodes_join_uri_placeholder: &'static str,
    pub nodes_join_alias_label: &'static str,
    pub nodes_join_alias_placeholder: &'static str,
    pub nodes_join_expose_label: &'static str,
    pub nodes_join_submit_btn: &'static str,
    pub nodes_err_join_uri_empty: &'static str,
    pub nodes_err_expose_empty: &'static str,
    pub nodes_toast_upstream_added: &'static str,
    pub nodes_toast_upstream_removed: &'static str,
    pub nodes_empty_workers_title: &'static str,
    pub nodes_empty_workers_sub: &'static str,
    pub nodes_local_badge: &'static str,
    pub nodes_online_badge: &'static str,
    pub nodes_offline_badge: &'static str,
    pub nodes_ceiling_tip: &'static str,
    pub nodes_btn_revoke: &'static str,
    pub nodes_tip_revoke_worker: &'static str,
    pub nodes_revoke_alert_title: &'static str,
    pub nodes_revoke_alert_desc: &'static str,
    pub nodes_toast_revoked: &'static str,
    pub nodes_toast_ceiling_updated: &'static str,
    pub nodes_lan_disabled_title: &'static str,
    pub nodes_lan_desc: &'static str,
    pub nodes_lan_btn_enable: &'static str,
    pub nodes_lan_active_hint: &'static str,
    pub nodes_lan_empty: &'static str,
    pub nodes_lan_btn_scan: &'static str,
    pub nodes_lan_btn_pair: &'static str,
    pub nodes_lan_toast_knocked: &'static str,
    pub nodes_lan_knock_banner_title: &'static str,
    pub nodes_lan_knock_accept_btn: &'static str,
    pub nodes_lan_knock_dismiss_btn: &'static str,
    pub nodes_toast_knock_accepted: &'static str,
    pub nodes_toast_knock_dismissed: &'static str,
    pub nodes_upstreams_empty_title: &'static str,
    pub nodes_upstreams_empty_sub: &'static str,
    pub nodes_btn_disconnect_upstream: &'static str,
    pub nodes_upstream_connecting: &'static str,
    pub nodes_upstream_disabled: &'static str,
    pub nodes_manager_role_chip: &'static str,
    pub nodes_manager_role_tip: &'static str,
    pub nodes_remote_oauth_banner_title: &'static str,
    pub nodes_remote_airlock_banner_title: &'static str,
    pub nodes_btn_approve_oauth: &'static str,
    pub nodes_btn_approve_rw: &'static str,
    pub nodes_btn_approve_ro: &'static str,
    pub nodes_hub_section_title: &'static str,
    pub nodes_hub_btn_mint_invite: &'static str,
    pub nodes_hub_peers_label: &'static str,
    pub nodes_hub_oauth_clients_label: &'static str,
    pub nodes_hub_btn_revoke_tokens: &'static str,
    pub nodes_toast_remote_action_sent: &'static str,
    pub nodes_toast_remote_invite_copied: &'static str,
    pub nodes_tip_edit_alias: &'static str,
    pub nodes_alias_modal_local_title: &'static str,
    pub nodes_alias_modal_peer_title: &'static str,
    pub nodes_alias_modal_local_sub: &'static str,
    pub nodes_alias_modal_peer_sub: &'static str,
    pub nodes_alias_input_label: &'static str,
    pub nodes_alias_input_placeholder: &'static str,
    pub nodes_alias_save_btn: &'static str,
    pub err_node_alias_empty: &'static str,
    pub err_node_alias_invalid: &'static str,
    pub nodes_btn_upgrade: &'static str,
    pub nodes_btn_upgrading: &'static str,
    pub nodes_btn_restarting: &'static str,
    pub nodes_tip_upgrade_available: &'static str,
    pub logs_scope_all_nodes: &'static str,
    pub logs_scope_local_node: &'static str,
    pub logs_syncing_remote_badge: &'static str,
    pub logs_empty_peer_offline: &'static str,
    pub palette_cat_navigate: &'static str,
    pub palette_cat_action: &'static str,
    pub palette_cat_workspace: &'static str,
    pub palette_cat_node: &'static str,
    pub palette_cat_logs: &'static str,
    pub palette_empty: &'static str,
    pub palette_footer_nav: &'static str,
    pub palette_footer_run: &'static str,
    pub palette_footer_dismiss: &'static str,
    pub palette_footer_brand: &'static str,
    pub cmd_detail_overview: &'static str,
    pub cmd_detail_workspaces: &'static str,
    pub cmd_detail_nodes: &'static str,
    pub cmd_detail_logs: &'static str,
    pub cmd_detail_oauth: &'static str,
    pub cmd_detail_settings: &'static str,
    pub cmd_detail_toggle_server: &'static str,
    pub cmd_detail_copy_endpoint: &'static str,
    pub cmd_detail_mode_readonly: &'static str,
    pub cmd_detail_mode_write: &'static str,
    pub cmd_detail_toggle_theme: &'static str,
    pub cmd_detail_toggle_lang: &'static str,
    pub cmd_detail_check_updates: &'static str,
    pub cmd_detail_search_logs: &'static str,
    pub settings_task_section: &'static str,
    pub settings_task_mode_label: &'static str,
    pub settings_task_mode_off: &'static str,
    pub settings_task_mode_optional: &'static str,
    pub settings_task_mode_mutations: &'static str,
    pub settings_task_mode_required: &'static str,
    pub settings_multi_agent_title: &'static str,
    pub settings_multi_agent_badge: &'static str,
    pub settings_multi_agent_desc: &'static str,
    pub toast_task_settings_updated: &'static str,
    pub logs_view_stream: &'static str,
    pub logs_view_tasks: &'static str,
    pub logs_tasks_empty: &'static str,
    pub logs_untracked_group_title: &'static str,
    pub task_status_active: &'static str,
    pub task_status_completed: &'static str,
    pub task_status_failed: &'static str,
    pub task_status_cancelled: &'static str,
    pub task_status_expired: &'static str,
    pub nav_tasks: &'static str,
    pub nav_tasks_short: &'static str,
    pub cmd_goto_tasks: &'static str,
    pub cmd_detail_tasks: &'static str,
    pub palette_cat_task: &'static str,
    pub tasks_kpi_active: &'static str,
    pub tasks_kpi_subtasks: &'static str,
    pub tasks_kpi_completed: &'static str,
    pub tasks_kpi_issues: &'static str,
    pub tasks_policy_chip_multi_agent: &'static str,
    pub tasks_search_placeholder: &'static str,
    pub tasks_filter_all: &'static str,
    pub tasks_filter_active: &'static str,
    pub tasks_filter_completed: &'static str,
    pub tasks_filter_issues: &'static str,
    pub tasks_btn_clear_finished: &'static str,
    pub tasks_btn_expand_all: &'static str,
    pub tasks_btn_collapse_all: &'static str,
    pub tasks_tip_delete: &'static str,
    pub tasks_tip_copy_id: &'static str,
    pub tasks_toast_copied_id: &'static str,
    pub tasks_badge_readonly: &'static str,
    pub tasks_badge_live: &'static str,
    pub tasks_touched_files_label: &'static str,
    pub tasks_empty_title: &'static str,
    pub tasks_empty_sub: &'static str,
    pub tasks_disabled_title: &'static str,
    pub tasks_disabled_sub: &'static str,
    pub tasks_btn_enable_optional: &'static str,
    pub tasks_master_hint_select: &'static str,
    pub tasks_btn_delete_record: &'static str,
    pub tasks_btn_remove_stuck: &'static str,
    pub tasks_badge_stuck_short: &'static str,
    pub tasks_kpi_calls: &'static str,
    pub tasks_kpi_writes: &'static str,
    pub tasks_kpi_blocked: &'static str,
    pub tasks_kpi_elapsed: &'static str,
    pub tasks_section_subtasks: &'static str,
    pub tasks_client_prefix: &'static str,
    pub tasks_no_calls_yet: &'static str,
}

pub const ZH_CN: I18n = I18n {
    win_minimize: "最小化",
    win_maximize: "最大化",
    win_restore: "向下还原",
    win_close: "关闭",
    tray_show: "显示主窗口",
    tray_quit: "退出 Waldo",
    tray_tooltip: "Waldo MCP 服务",
    win_instance_running_title: "Waldo 已在后台运行",
    win_instance_running_body: "检测到另一个 Waldo 实例正在后台占用配置锁，且未能直接唤醒窗口。\n\n是否结束旧后台进程并打开当前 Waldo 窗口？",
    win_startup_panic_title: "Waldo 启动异常",
    win_startup_error_title: "Waldo 无法打开",

    nav_overview: "概览",
    nav_workspaces: "工作区",
    nav_logs: "活动记录",
    nav_logs_short: "记录",
    nav_oauth: "访问与授权",
    nav_oauth_short: "授权",
    nav_settings: "设置",
    header_overview_sub: "本地服务与远端 AI 的安全连接",
    header_oauth_sub: "OAuth 2.1 + PKCE 短期令牌、客户端接入与工作区授权管理",
    header_settings_sub: "界面语言、HTTP 监听地址与静态兼容凭证配置",

    ws_compact_sub: "按项目配置别名、独立安全边界与客户端访问范围",
    btn_quick_browse_ws: "浏览添加…",
    btn_new_workspace: "新建工作区",
    btn_edit_workspace: "编辑",
    tip_delete_workspace: "移除该工作区",
    tip_keep_last_workspace: "每个节点至少需保留 1 个工作区",
    ws_git_guard_on: "Git 仓库保护",
    ws_git_guard_off: "不限 Git",
    ws_clients_label: "可访问客户端",
    ws_clients_all_authenticated: "所有已认证客户端均可访问（注册多个客户端后可在此按需隔离）",
    ws_all_chip: "全部工作区",
    oauth_client_workspaces_label: "工作区授权",
    oauth_client_mcp_nodes_label: "接入节点",
    nodes_all_chip: "全部节点",
    toast_keep_at_least_one_ws_for_client: "每个客户端至少需保留 1 个可访问工作区",
    toast_keep_at_least_one_node_for_client: "每个客户端至少需保留 1 个可接入的 MCP 节点",
    modal_add_ws_title: "新建工作区",
    modal_edit_ws_title: "编辑工作区",
    modal_ws_sub: "每个工作区拥有独立的目录沙箱与安全边界；未填写别名时默认取最后一级文件夹名。",
    modal_ws_path_label: "工作区根目录",
    modal_ws_path_placeholder: "输入本地项目路径，或点击右侧浏览选择…",
    modal_ws_alias_label: "工作区别名 (Alias)",
    modal_ws_alias_hint: "AI 与审计日志中的友好显示名",
    modal_ws_mode_label: "该工作区的安全边界",
    btn_save_workspace: "保存修改",
    btn_create_workspace: "添加工作区",
    dialog_remove_ws_desc: "移除后远端 AI 将无法再访问该目录（不会删除磁盘上的任何本地文件）。",
    err_ws_path_empty: "请选择或输入有效的工作区目录路径",
    err_ws_path_duplicate: "该目录已存在于工作区列表中",

    sidebar_running: "服务运行中",
    sidebar_stdio_ready: "Stdio 就绪",
    sidebar_peer_running: "节点互联中",
    sidebar_needs_setup: "服务需配置",
    sidebar_paused: "服务已暂停",
    top_search_placeholder: "搜索…",

    airlock_later: "稍后处理",
    airlock_eyebrow: "本机批准接入",
    airlock_guidance: "请确认浏览器中的配对码完全一致。批准后仅签发短期令牌，可随时吊销。",
    airlock_code_title: "浏览器配对码",
    airlock_code_warning: "不要批准来源不明或配对码不符的请求",
    airlock_meta_client: "客户端",
    airlock_meta_callback: "回调地址",
    airlock_meta_permission: "本次权限",
    airlock_meta_tools: "可执行工具",
    airlock_no_tools: "无已启用工具",
    airlock_reject: "拒绝",
    airlock_approve: "确认配对码并批准",
    airlock_full_mode_notice: "当前为完全控制模式（已开放受控 Shell），敏感文件仍受保护",
    airlock_safe_notice: "批准不会开放 Shell 或敏感文件访问",
    toast_oauth_rejected: "已拒绝该接入请求，浏览器将自动返回",
    toast_oauth_approved: "已在本机批准接入，浏览器正在完成授权跳转",
    banner_verify_code_prefix: "核对配对码 ",
    banner_verify_and_approve: "核对并批准",

    hero_ready_title: "本地 MCP 服务已就绪",
    hero_peer_ready_title: "节点互联服务已就绪",
    hero_paused_title: "本地 MCP 服务已暂停",
    hero_peer_paused_title: "节点互联服务已暂停",
    hero_setup_title: "本地 MCP 服务待配置",
    hero_paused_sub: "远端 AI 工具接入已临时挂起，点击右侧按钮即可立即恢复监听",
    hero_setup_sub: "请完成下方鉴权或监听地址设置后启动服务",
    btn_pause_server: "暂停服务",
    btn_start_server: "启动服务",
    btn_enable_local_approval_cta: "启用本机批准 →",
    btn_copy_endpoint: "复制接入地址",
    btn_copy_short: "复制",
    btn_copied: "已复制",
    metric_active_sessions: "活跃会话",
    metric_today_calls: "今日工具调用",
    metric_active_tokens: "有效 OAuth 令牌",
    metric_guardrail_blocks: "安全护栏拦截",
    toast_server_paused: "MCP 服务已暂停",
    toast_server_started: "MCP 服务已启动",
    toast_endpoint_copied: "已复制接入地址",

    card_security_boundary: "当前安全边界",
    link_manage_workspaces: "管理工作区 →",
    dialog_full_ctrl_title: "开放完全控制？",
    dialog_full_ctrl_desc: "远端 AI 将可在授权工作区执行受控 Shell 命令。命令黑名单、超时强杀和敏感路径屏蔽仍然生效，但误操作风险会显著增加。",
    dialog_full_ctrl_cancel: "保持当前权限",
    dialog_full_ctrl_confirm: "确认开放完全控制",

    card_connected_clients: "已连接客户端",
    oauth_not_enabled_title: "OAuth 2.1 尚未启用",
    oauth_not_enabled_desc: "启用本机批准后，已授权的远端 AI 客户端与令牌有效期会显示在这里。",
    no_clients_title: "暂无已注册客户端",
    no_clients_desc: "远端 AI 首次发起连接并经本机批准后将自动列在此处。",
    client_no_active_tokens: "暂无活跃令牌 · 等待客户端接入",
    status_connected: "已连接",
    status_idle: "待接入",
    card_realtime_activity: "实时活动",
    link_view_full_audit: "查看完整审计 →",
    empty_realtime_title: "暂无实时工具调用",
    empty_realtime_desc: "远端 AI 发起文件读取、检索或编辑后，调用轨迹会实时显示在这里。",

    compact_eyebrow: "本地服务",
    compact_headline_ready_1: "连接已就绪，",
    compact_headline_paused_1: "本地服务已暂停，",
    compact_headline_2: "权限仍在你的掌控中。",
    compact_pill_peer_running: "节点互联中  ·  点击暂停服务",
    compact_pill_paused: "已暂停  ·  点击启动服务",
    compact_pill_setup: "待配置  ·  点击重试启动",
    compact_tip_pause: "点击暂停本地 MCP 服务",
    compact_tip_start: "点击启动本地 MCP 服务",
    compact_hero_ready: "远端 AI 可以安全接入",
    compact_hero_peer_ready: "工作区与节点互联运行中",
    compact_hero_paused: "远端 AI 接入已暂时关闭",
    compact_endpoint_label: "MCP 接入地址",
    compact_security_title: "安全权限",
    compact_view_sandbox_rules: "查看沙箱规则",
    compact_security_sub: "选择远端 AI 对这台电脑的访问边界",
    compact_mode_ro_desc: "探索文件，不做任何修改",
    compact_mode_rw_desc: "允许编辑 Git 项目 · 禁止执行命令",
    compact_mode_full_desc: "开放受控 Shell · 谨慎使用",
    compact_recent_activity: "最近活动",
    compact_all_logs: "全部记录",
    compact_empty_logs_title: "暂无调用记录",
    compact_empty_logs_desc: "远端 AI 调用本地工具后，最近记录会显示在这里。",

    btn_refresh: "刷新",
    logs_search_wide_placeholder: "搜索工具名、文件路径、客户端或错误信息…",
    logs_search_compact_placeholder: "搜索文件名、命令或工具…",
    logs_empty_filtered: "没有符合条件的调用记录",
    filter_all: "全部",
    filter_mutations: "文件修改",
    filter_blocked: "已拦截",
    toast_syncing_logs: "正在后台同步审计日志…",
    log_default_blocked_reason: "该工具调用已被安全策略拦截或返回执行错误",
    log_blocked_banner_title: "已被安全护栏拦截 / 执行异常",
    log_diff_heading: "修改对比",
    log_args_heading: "传入参数",
    btn_copy_json: "复制 JSON",
    btn_close: "关闭",
    toast_copied_log_json: "已复制调用记录 JSON",
    tbl_col_tool: "工具",
    tbl_col_target: "目标",
    tbl_col_client: "客户端",
    tbl_col_result: "结果",
    tbl_col_time: "时间",
    status_denied: "已拦截",
    status_error: "执行异常",
    status_error_short: "异常",

    oauth_compact_sub: "全网统一客户端治理、跨节点工作区授权与接入节点控制",
    btn_new_client: "新建客户端",
    legacy_static_warning: "检测到旧版长效静态密钥（Bearer / 固定口令），建议清除以全面切换为本机实时批准",
    btn_clear_static_secrets: "清除静态密钥",
    toast_cleared_static_secrets: "已清除长效静态密钥，当前仅通过本机批准签发短期 OAuth 令牌",
    btn_revoke_all_tokens: "吊销全部令牌",
    oauth_empty_clients: "暂未注册任何 OAuth 客户端",
    badge_dynamic_client: "动态注册",
    badge_pkce_client: "PKCE 客户端",
    badge_secret_client: "密钥客户端",
    oauth_client_waiting: "当前无活跃令牌 · 等待客户端发起授权",
    btn_revoke_token: "吊销令牌",
    tip_delete_client: "删除客户端",
    enable_oauth_title: "启用 OAuth 2.1 本机批准授权",
    enable_oauth_desc: "无需设置长效管理员口令；远端 AI 发起连接时直接在 Waldo 桌面端核对配对码一键批准。",
    enable_oauth_cid_label: "初始 Client ID（可选，留空可稍后在列表新建）",
    enable_oauth_cid_placeholder: "例如: waldo-gemini",
    oauth_secret_toggle_title: "附带兼容 Client Secret",
    oauth_secret_toggle_badge: "推荐关闭 · 纯 PKCE",
    oauth_secret_toggle_desc: "主流 AI 平台均支持免密钥 PKCE + 本机批准；仅当接入表单强制要求填写密钥时开启。",
    tip_regenerate_secret: "重新生成随机密钥",
    toast_regenerated_client_secret: "已重新生成 Client Secret",
    toast_copied_client_secret: "已复制 Client Secret",
    btn_enable_oauth_and_start: "启用本机批准并启动服务",
    toast_oauth_enabled_started: "OAuth 2.1 本机批准已启用并启动服务",
    modal_new_client_title: "新建 OAuth 客户端",
    modal_new_client_sub: "预注册云端 AI 客户端标识，首次连接时在桌面端核对配对码即可完成授权。",
    modal_new_client_presets_label: "快捷填入",
    modal_new_client_placeholder: "输入客户端标识，例如 waldo-chatgpt",
    modal_generated_secret_label: "自动生成的 Client Secret",
    btn_cancel: "取消",
    btn_create_and_copy_secret: "创建并复制密钥",
    btn_create_pkce_client: "创建免密钥客户端",
    toast_created_with_secret: "已创建客户端并复制密钥",
    toast_created_pkce_client: "已创建 PKCE 免密钥客户端并复制 Client ID",
    dialog_revoke_all_title: "吊销全部活跃令牌？",
    dialog_revoke_all_desc: "所有已授权客户端将被迫下线，需重新完成 OAuth 授权。",
    dialog_revoke_all_confirm: "吊销全部",
    dialog_remove_client_fallback: "该客户端",
    dialog_remove_client_desc: "该客户端及其所有关联令牌将立即失效。",
    btn_remove: "移除",

    settings_compact_sub: "外观主题、监听地址与静态兼容凭证，保存后即时生效",
    settings_appearance_card: "界面语言与窗口偏好",
    settings_language_label: "显示语言 (Language)",
    settings_language_hint: "切换后立即生效并自动保存至本机界面配置",
    toast_language_switched: "界面语言已切换为：简体中文",
    settings_window_blur_title: "背景高斯模糊",
    settings_window_blur_badge: "毛玻璃合成",
    settings_window_blur_desc: "启用系统级窗口半透明毛玻璃背景效果。",
    settings_window_blur_fallback_badge: "当前桌面不支持 · 已使用纯色背景",
    settings_window_blur_fallback_desc: "当前桌面环境未启用窗口模糊效果，已自动使用纯色背景以确保文字清晰可读。",
    toast_window_blur_unsupported: "当前桌面未启用窗口模糊效果，已保持纯色背景",
    settings_server_card: "监听地址与备用密钥",
    settings_mcp_http_title: "远程网络接入 (HTTP)",
    settings_mcp_http_badge: "HTTP",
    settings_mcp_http_desc: "允许云端或远程 AI 客户端通过网络连接到本机；关闭后仅停止网络接入，不影响节点互联与本地命令行连接。",
    settings_mcp_stdio_title: "本机工具直连 (Stdio)",
    settings_mcp_stdio_badge: "本机",
    settings_mcp_stdio_desc: "允许本机编辑器与命令行 AI 工具直接通过 waldo stdio 连接使用。",
    settings_bind_label: "HTTP 监听地址",
    settings_bind_placeholder: "127.0.0.1:8787 或局域网/内网 IP:8787",
    settings_bearer_label: "备用固定密钥（默认留空关闭，推荐使用本机配对码授权）",
    settings_bearer_placeholder: "未启用固定密钥（仅脚本直连时按需生成）",
    toast_copied_bearer: "已复制备用密钥",
    btn_clear_disable: "清空关闭",
    btn_generate: "生成",
    settings_env_token_override: "已检测到环境变量 WALDO_AUTH_TOKEN，优先使用该配置",
    settings_allow_unauth_title: "免验证访问",
    settings_allow_unauth_badge: "仅限本地调试",
    settings_allow_unauth_desc: "无需授权即可调用工具；仅限本机离线调试，请勿在局域网或公网开启。",
    btn_save_restart_server: "保存并重启服务",
    toast_saved_server_settings: "监听与凭证设置已保存并生效",
    settings_security_card: "工作区沙箱与安全护栏",
    settings_roots_label: "允许访问的工作区目录",
    tip_remove_workspace: "移除该工作区目录",
    settings_add_root_placeholder: "输入工作区目录路径…",
    btn_add: "添加",
    btn_browse: "浏览…",
    dialog_pick_workspace_title: "选择工作区根目录",
    settings_require_git_title: "写入与编辑要求位于 Git 仓库内",
    settings_require_git_badge: "安全护栏",
    settings_require_git_desc: "防止远端 AI 在未纳入版本控制的目录中误改或覆盖文件，便于随时通过 Git 回滚。",
    btn_save_security_policy: "保存安全策略",
    toast_saved_security_policy: "工作区与安全护栏已热更新并保存",
    err_invalid_bind_format: "监听地址格式需为 host:port（例如 127.0.0.1:8787）",
    err_empty_bearer_without_oauth: "未启用 OAuth 且关闭无鉴权调试时，静态 Bearer Token 不能为空",
    err_empty_allowed_roots: "至少需要保留一个允许访问的工作区目录",

    palette_title: "搜索或执行命令",
    palette_placeholder: "输入命令名称，或按关键字搜索调用日志…",
    cmd_goto_overview: "前往：概览",
    cmd_goto_workspaces: "前往：工作区",
    cmd_goto_logs: "前往：活动记录",
    cmd_goto_oauth: "前往：访问与授权",
    cmd_goto_settings: "前往：设置",
    cmd_pause_server: "服务：暂停本地 MCP 服务",
    cmd_start_server: "服务：启动本地 MCP 服务",
    cmd_copy_endpoint: "复制：远程 MCP 接入地址",
    cmd_mode_readonly: "权限：切换为 仅只读",
    cmd_mode_workspace_write: "权限：切换为 工作区读写",
    cmd_toggle_theme: "外观：切换深色 / 浅色主题",
    cmd_toggle_language: "语言：切换为 English",
    cmd_check_updates: "更新：检查 GitHub Releases 最新版本",

    settings_updates_card: "软件更新",
    settings_updates_sub: "从 GitHub Releases 获取经 SHA-256 校验的正式发行版本。",
    update_current_version_label: "当前运行版本",
    update_target_version_label: "最新目标版本",
    update_badge_available: "发现新版本",
    update_badge_ready: "待重启生效",
    update_badge_failed: "更新失败",
    update_checking_status: "正在从 GitHub Releases 检查最新正式版本…",
    update_stage_downloading: "正在下载官方发行包…",
    update_stage_cancelling: "正在取消下载…",
    update_stage_verifying: "正在校验文件大小与 SHA-256 摘要…",
    update_stage_installing: "正在原子安装并验证新版 Waldo，请保持窗口打开…",
    update_progress_waiting: "等待响应数据…",
    update_btn_check: "检查更新",
    update_btn_checking: "正在检查…",
    update_btn_retry: "重试",
    update_btn_install: "下载并安装",
    update_btn_cancel_download: "取消下载",
    update_btn_cancelling: "正在取消…",
    update_btn_restart_now: "立即重启",
    update_btn_restarting: "正在重启…",
    update_btn_retry_restart: "重试重启",
    update_btn_open_releases: "查看 GitHub 发行版",
    update_btn_skip_version: "忽略此版本",
    update_btn_later: "稍后",
    update_btn_restore_reminder: "恢复提醒",
    update_auto_check_title: "自动检查软件更新",
    update_auto_check_badge: "推荐",
    update_auto_check_desc: "启动桌面控制台及长时间运行时，后台静默检查 GitHub Releases 并在发现新版本时提示。",
    update_skipped_version_desc: "后台自动检查将跳过该版本的横幅与顶栏提醒，直至发布更高版本。",
    update_note_up_to_date: "当前已是最新正式版本。",
    update_note_no_release: "暂无正式发行版。",
    update_note_manual_required: "当前安装需前往 GitHub Releases 手动下载升级。",
    update_note_download_cancelled: "下载已取消，可随时重新下载并安装。",
    update_note_cancelling: "正在取消下载…",
    update_note_windows_hint: "发现新版本后，可在 GitHub Releases 下载与当前安装方式对应的 Setup.exe、MSI 或便携 ZIP。",
    update_note_macos_hint: "发现新版本后，可下载对应架构的 DMG，退出 Waldo 后替换应用。",
    update_restart_failed_fallback: "启动新版 Waldo 失败，请点击重试或手动重启应用。",
    update_failed_fallback: "检查或安装更新失败，请稍后重试。",

    nav_nodes: "节点",
    nav_nodes_short: "节点",
    header_nodes_sub: "对等网状互联、节点能力治理与统一工作区调度",
    cmd_goto_nodes: "前往「节点」",
    close_prompt_title: "关闭 Waldo",
    close_prompt_body_tray: "收起后 Waldo 将常驻系统托盘，MCP 服务与节点连接继续运行，方便随时恢复窗口。",
    close_prompt_body_no_tray: "当前桌面未检测到系统托盘，可选择最小化窗口或直接退出 Waldo。",
    close_prompt_remember: "记住我的选择",
    close_prompt_quit: "退出 Waldo",
    close_prompt_hide_tray: "收起到托盘",
    close_prompt_minimize: "最小化窗口",
    close_action_ask: "每次询问",
    close_action_tray: "收起到托盘",
    close_action_quit: "直接退出",
    settings_close_action_label: "关闭主窗口时",
    settings_close_action_hint: "点击窗口关闭按钮时的默认行为，收起到托盘后后台 MCP 服务继续运行。",
    nodes_fp_copy_tip: "点击复制本机设备指纹",
    nodes_fp_copied_toast: "已复制本机设备指纹",
    nodes_btn_invite: "邀请节点",
    nodes_btn_join_upstream: "连接节点",
    nodes_kpi_workers: "对等节点",
    nodes_kpi_upstreams: "网络工作区",
    nodes_kpi_local_ws: "本机工作区",
    nodes_kpi_hidden: "未共享",
    nodes_cap_label: "本机能力",
    nodes_cap_mcp_http: "MCP 服务 (HTTP)",
    nodes_cap_mcp_stdio: "MCP 服务 (Stdio)",
    nodes_cap_mcp_tip: "向 AI 客户端提供跨节点工作区工具入口",
    nodes_cap_mcp_http_tip: "提供远端 Streamable HTTP (/mcp) 与 OAuth 2.1 接入入口",
    nodes_cap_mcp_stdio_tip: "允许本机客户端通过 waldo stdio / --transport stdio 直连",
    nodes_peer_cap_mcp_http: "MCP (HTTP)",
    nodes_peer_cap_mcp_stdio: "MCP (Stdio)",
    overview_chip_mcp_http: "HTTP MCP",
    overview_chip_mcp_stdio: "Stdio MCP",
    overview_stdio_only_sub: "仅启用本机 Stdio MCP 入口（HTTP /mcp 已关闭）",
    btn_copy_stdio_cmd: "复制命令",
    nodes_feat_local_ws_chip: "共享本机目录",
    nodes_feat_local_ws_tip: "关闭后隐藏本机目录，仅转发已连接的对等节点工作区",
    nodes_cap_mgmt: "审批管理",
    nodes_cap_mgmt_tip: "在此集中审批配对与 OAuth 请求，并管理对等节点能力",
    nodes_cap_lan: "局域网发现",
    nodes_cap_lan_tip: "仅广播节点名与短指纹，不暴露任何本地目录路径",
    nodes_tab_workers: "对等节点",
    nodes_mesh_relay_badge: "网格路由",
    nodes_tab_lan: "局域网",
    nodes_airlock_banner_title: "新节点请求配对",
    nodes_airlock_modal_title: "核对 6 位配对码",
    nodes_airlock_sas_hint: "请确认两端显示的 6 位数字完全一致",
    nodes_airlock_ceiling_label: "允许该节点的最大访问权限",
    nodes_btn_verify_approve: "核对准入",
    nodes_btn_reject_pair: "拒绝",
    nodes_toast_paired: "对等节点已配对并加入网格",
    nodes_toast_rejected: "已拒绝该配对请求",
    nodes_invite_modal_title: "邀请对等节点",
    nodes_invite_modal_sub: "在另一台 Waldo 点击「连接节点」粘贴下方单次链接（5 分钟内有效）。",
    nodes_invite_grant_mgmt_chip: "同时授予管理权限（可代为审批节点与 OAuth）",
    nodes_invite_copy_btn: "复制邀请链接",
    nodes_invite_copied_toast: "邀请链接已复制",
    nodes_join_modal_title: "连接对等节点",
    nodes_join_modal_sub: "建立双向加密连接加入对等网格；本机目录是否共享由「共享本机目录」能力开关统一控制。",
    nodes_join_uri_label: "邀请链接",
    nodes_join_uri_placeholder: "粘贴对方生成的 waldo://join/... 链接",
    nodes_join_alias_label: "节点备注（可选）",
    nodes_join_alias_placeholder: "留空则使用对方节点名称",
    nodes_join_expose_label: "共享的本机工作区",
    nodes_join_submit_btn: "连接并配对",
    nodes_err_join_uri_empty: "请粘贴有效的 waldo://join/... 邀请链接",
    nodes_err_expose_empty: "请至少勾选 1 个共享的本机工作区",
    nodes_toast_upstream_added: "已发起连接，请核对两端 6 位配对码",
    nodes_toast_upstream_removed: "已断开对等连接",
    nodes_empty_workers_title: "暂无对等节点",
    nodes_empty_workers_sub: "邀请其他 Waldo 节点、粘贴对端邀请链接，或扫描局域网设备组建对等网格。",
    nodes_local_badge: "本机",
    nodes_online_badge: "在线",
    nodes_offline_badge: "离线",
    nodes_ceiling_tip: "该对等节点允许被调用的最高权限上限",
    nodes_btn_revoke: "移除节点",
    nodes_tip_revoke_worker: "断开并移除该对等节点",
    nodes_revoke_alert_title: "移除该对等节点？",
    nodes_revoke_alert_desc: "移除后将立即断开双向加密连接并取消配对信任，需要重新配对才能再次互联。",
    nodes_toast_revoked: "已断开并移除该对等节点",
    nodes_toast_ceiling_updated: "已更新对等节点权限上限",
    nodes_lan_disabled_title: "局域网发现未开启",
    nodes_lan_desc: "开启后自动发现同一网络下的 Waldo 设备，仅广播节点名称与短指纹，不暴露任何本地路径。",
    nodes_lan_btn_enable: "开启局域网发现",
    nodes_lan_active_hint: "正在监听同一局域网内的 Waldo 设备（不广播本地路径）",
    nodes_lan_empty: "暂未发现附近可配对的 Waldo 设备",
    nodes_lan_btn_scan: "扫描局域网",
    nodes_lan_btn_pair: "配对",
    nodes_lan_toast_knocked: "已发送配对邀请，待对方确认后核对 6 位配对码",
    nodes_lan_knock_banner_title: "收到局域网配对邀请",
    nodes_lan_knock_accept_btn: "接受并核对",
    nodes_lan_knock_dismiss_btn: "忽略",
    nodes_toast_knock_accepted: "正在连接，请核对两端 6 位配对码",
    nodes_toast_knock_dismissed: "已忽略配对邀请",
    nodes_upstreams_empty_title: "暂无主动对等连接",
    nodes_upstreams_empty_sub: "粘贴另一台 Waldo 的邀请链接，建立双向加密连接并共享所选本机工作区。",
    nodes_btn_disconnect_upstream: "断开",
    nodes_upstream_connecting: "正在连接…",
    nodes_upstream_disabled: "已停用",
    nodes_manager_role_chip: "管理",
    nodes_manager_role_tip: "允许该节点远程审批配对与 OAuth 请求",
    nodes_remote_oauth_banner_title: "远端 OAuth 授权请求",
    nodes_remote_airlock_banner_title: "远端节点配对请求",
    nodes_btn_approve_oauth: "批准",
    nodes_btn_approve_rw: "读写准入",
    nodes_btn_approve_ro: "只读准入",
    nodes_hub_section_title: "节点",
    nodes_hub_btn_mint_invite: "复制邀请码",
    nodes_hub_peers_label: "节点目录",
    nodes_hub_oauth_clients_label: "OAuth 客户端",
    nodes_hub_btn_revoke_tokens: "吊销令牌",
    nodes_toast_remote_action_sent: "已下发远程管理操作",
    nodes_toast_remote_invite_copied: "已复制对等节点邀请链接",
    nodes_tip_edit_alias: "编辑节点名称",
    nodes_alias_modal_local_title: "编辑本机节点名称",
    nodes_alias_modal_peer_title: "编辑节点名称",
    nodes_alias_modal_local_sub: "更新本机在对等网格、局域网发现与 AI 客户端节点路由中的显示名称。",
    nodes_alias_modal_peer_sub: "更新该对等节点的显示名称；若已开启审批管理且节点在线，将同步更新对端节点名称。",
    nodes_alias_input_label: "节点名称",
    nodes_alias_input_placeholder: "例如：MacBook-Pro、223-bot、Ubuntu-Studio",
    nodes_alias_save_btn: "保存名称",
    err_node_alias_empty: "节点名称不能为空",
    err_node_alias_invalid: "节点名称不能超过 64 个字符，不能包含 / 或 \\，且不能使用保留名 local / self",
    nodes_btn_upgrade: "一键升级",
    nodes_btn_upgrading: "升级中…",
    nodes_btn_restarting: "重启重连中…",
    nodes_tip_upgrade_available: "该对等节点落后于最新 Waldo 版本，点击通过加密隧道一键校验升级并自动重启服务",
    logs_scope_all_nodes: "全部节点",
    logs_scope_local_node: "本机",
    logs_syncing_remote_badge: "正在拉取远端审计…",
    logs_empty_peer_offline: "该对等节点当前离线，重连后即可拉取其远端审计日志",
    palette_cat_navigate: "导航",
    palette_cat_action: "快捷操作",
    palette_cat_workspace: "工作区",
    palette_cat_node: "节点",
    palette_cat_logs: "审计检索",
    palette_empty: "未找到匹配的命令、工作区或节点",
    palette_footer_nav: "选择",
    palette_footer_run: "执行",
    palette_footer_dismiss: "关闭",
    palette_footer_brand: "Waldo 快捷命令",
    cmd_detail_overview: "本地服务状态、接入端点与核心运行指标",
    cmd_detail_workspaces: "管理本地与网格项目工作区及独立权限边界",
    cmd_detail_nodes: "查看对等网状节点、局域网发现与一键升级",
    cmd_detail_logs: "检索跨节点 AI 工具调用审计与护栏拦截记录",
    cmd_detail_oauth: "管理 OAuth 2.1 客户端、短期令牌与授权范围",
    cmd_detail_settings: "主题外观、监听地址、静态凭证与软件更新",
    cmd_detail_toggle_server: "切换本地 Streamable HTTP MCP 监听状态",
    cmd_detail_copy_endpoint: "复制当前 MCP 接入地址至系统剪贴板",
    cmd_detail_mode_readonly: "禁止写入与命令执行，仅开放安全读取检索",
    cmd_detail_mode_write: "开放受控文件编辑，继续屏蔽 Shell 命令",
    cmd_detail_toggle_theme: "在当前深色与浅色主题配对间即时切换",
    cmd_detail_toggle_lang: "在简体中文与 English 界面语言间即时切换",
    cmd_detail_check_updates: "打开软件更新页并检查 GitHub Releases 最新发行版",
    cmd_detail_search_logs: "跳转到活动记录并按此关键字过滤审计日志",
    settings_task_section: "任务追踪与多任务协作",
    settings_task_mode_label: "任务追踪方式",
    settings_task_mode_off: "关闭",
    settings_task_mode_optional: "按需启用",
    settings_task_mode_mutations: "修改时必选",
    settings_task_mode_required: "始终必选",
    settings_multi_agent_title: "引导 AI 拆分子任务并行处理",
    settings_multi_agent_badge: "推荐",
    settings_multi_agent_desc: "遇到复杂工作时，建议 AI 自动拆分为多个互不干扰的子任务并行完成。",
    toast_task_settings_updated: "已更新任务追踪设置",
    logs_view_stream: "列表",
    logs_view_tasks: "按任务",
    logs_tasks_empty: "暂无任务记录",
    logs_untracked_group_title: "未归入任务的调用",
    task_status_active: "进行中",
    task_status_completed: "已完成",
    task_status_failed: "失败",
    task_status_cancelled: "已取消",
    task_status_expired: "已超时",
    nav_tasks: "任务",
    nav_tasks_short: "任务",
    cmd_goto_tasks: "前往：任务",
    cmd_detail_tasks: "查看正在进行与已完成的 AI 任务",
    palette_cat_task: "任务",
    tasks_kpi_active: "进行中",
    tasks_kpi_subtasks: "子任务",
    tasks_kpi_completed: "已完成",
    tasks_kpi_issues: "失败 / 已取消",
    tasks_policy_chip_multi_agent: "多任务引导",
    tasks_search_placeholder: "搜索任务名称、工作区或文件…",
    tasks_filter_all: "全部",
    tasks_filter_active: "进行中",
    tasks_filter_completed: "已完成",
    tasks_filter_issues: "失败/取消",
    tasks_btn_clear_finished: "清理已完成",
    tasks_btn_expand_all: "展开全部",
    tasks_btn_collapse_all: "收起全部",
    tasks_tip_delete: "删除该任务记录",
    tasks_tip_copy_id: "点击复制任务编号",
    tasks_toast_copied_id: "已复制任务编号",
    tasks_badge_readonly: "只读",
    tasks_badge_live: "运行中",
    tasks_touched_files_label: "修改文件",
    tasks_empty_title: "暂无任务记录",
    tasks_empty_sub: "没有符合条件的任务记录",
    tasks_disabled_title: "任务追踪已关闭",
    tasks_disabled_sub: "开启后，AI 执行的多步任务与子任务将在这里集中展示。",
    tasks_btn_enable_optional: "开启任务追踪",
    tasks_master_hint_select: "点击切换详情",
    tasks_btn_delete_record: "删除记录",
    tasks_btn_remove_stuck: "立即移除残留",
    tasks_badge_stuck_short: "残留",
    tasks_kpi_calls: "工具调用",
    tasks_kpi_writes: "文件写入",
    tasks_kpi_blocked: "安全拦截",
    tasks_kpi_elapsed: "执行耗时",
    tasks_section_subtasks: "并行子任务步骤",
    tasks_client_prefix: "客户端：",
    tasks_no_calls_yet: "暂无工具调用明细",
};

pub const EN_US: I18n = I18n {
    win_minimize: "Minimize",
    win_maximize: "Maximize",
    win_restore: "Restore Down",
    win_close: "Close",
    tray_show: "Show Waldo",
    tray_quit: "Quit Waldo",
    tray_tooltip: "Waldo MCP Server",
    win_instance_running_title: "Waldo Is Already Running",
    win_instance_running_body: "Another Waldo background process is holding the configuration lock and could not be woken directly.\n\nStop the existing process and open this Waldo window now?",
    win_startup_panic_title: "Waldo Startup Error",
    win_startup_error_title: "Waldo Could Not Open",

    nav_overview: "Overview",
    nav_workspaces: "Workspaces",
    nav_logs: "Activity",
    nav_logs_short: "Logs",
    nav_oauth: "Access & OAuth",
    nav_oauth_short: "Access",
    nav_settings: "Settings",
    header_overview_sub: "Secure local MCP gateway & remote AI bridge",
    header_oauth_sub: "OAuth 2.1 + PKCE short-lived tokens, cloud clients & workspace scoping",
    header_settings_sub: "Interface language, HTTP bind address & compatibility credentials",

    ws_compact_sub: "Per-project aliases, isolated security boundaries & client scoping",
    btn_quick_browse_ws: "Browse & Add…",
    btn_new_workspace: "New Workspace",
    btn_edit_workspace: "Edit",
    tip_delete_workspace: "Remove workspace",
    tip_keep_last_workspace: "Each node must keep at least 1 workspace",
    ws_git_guard_on: "Git Guard",
    ws_git_guard_off: "No Git Check",
    ws_clients_label: "Allowed Clients",
    ws_clients_all_authenticated: "Open to all authenticated clients (register clients to scope individually)",
    ws_all_chip: "All Workspaces",
    oauth_client_workspaces_label: "Workspaces",
    oauth_client_mcp_nodes_label: "MCP Nodes",
    nodes_all_chip: "All Nodes",
    toast_keep_at_least_one_ws_for_client: "Each client must retain access to at least 1 workspace",
    toast_keep_at_least_one_node_for_client: "Each client must retain access to at least 1 MCP node",
    modal_add_ws_title: "New Workspace",
    modal_edit_ws_title: "Edit Workspace",
    modal_ws_sub: "Each workspace enforces its own sandbox directory and security boundary. Alias defaults to the last folder name when left blank.",
    modal_ws_path_label: "Workspace Root Folder",
    modal_ws_path_placeholder: "Enter local project path or click Browse…",
    modal_ws_alias_label: "Workspace Alias",
    modal_ws_alias_hint: "Friendly name shown to AI & audit logs",
    modal_ws_mode_label: "Workspace Security Boundary",
    btn_save_workspace: "Save Changes",
    btn_create_workspace: "Add Workspace",
    dialog_remove_ws_desc: "Remote AI clients will lose access to this folder immediately (no local files on disk are touched).",
    err_ws_path_empty: "Please select or enter a valid workspace folder path",
    err_ws_path_duplicate: "This directory is already configured as a workspace",

    sidebar_running: "Gateway Running",
    sidebar_stdio_ready: "Stdio Ready",
    sidebar_peer_running: "Peer Node Active",
    sidebar_needs_setup: "Setup Required",
    sidebar_paused: "Gateway Paused",
    top_search_placeholder: "Search…",

    airlock_later: "Later",
    airlock_eyebrow: "LOCAL DEVICE APPROVAL",
    airlock_guidance: "Verify that the pairing code matches your browser. Approving issues a short-lived token revocable anytime.",
    airlock_code_title: "Browser Pairing Code",
    airlock_code_warning: "Never approve unexpected requests or mismatched pairing codes",
    airlock_meta_client: "Client",
    airlock_meta_callback: "Callback Host",
    airlock_meta_permission: "Permission",
    airlock_meta_tools: "Enabled Tools",
    airlock_no_tools: "No tools enabled",
    airlock_reject: "Reject",
    airlock_approve: "Verify Code & Approve",
    airlock_full_mode_notice: "Full Access mode active (guarded shell enabled); sensitive files stay protected",
    airlock_safe_notice: "Approving does not grant shell execution or sensitive file access",
    toast_oauth_rejected: "Access request rejected; browser will return automatically",
    toast_oauth_approved: "Access approved locally; completing browser redirect",
    banner_verify_code_prefix: "Pairing code ",
    banner_verify_and_approve: "Review & Approve",

    hero_ready_title: "Local MCP Gateway Ready",
    hero_peer_ready_title: "Peer Node Service Ready",
    hero_paused_title: "Local MCP Gateway Paused",
    hero_peer_paused_title: "Peer Node Service Paused",
    hero_setup_title: "Local MCP Gateway Needs Setup",
    hero_paused_sub: "Remote AI tool access is suspended. Click Start Gateway on the right to resume listening.",
    hero_setup_sub: "Complete authentication or bind address setup below to start the gateway.",
    btn_pause_server: "Pause Gateway",
    btn_start_server: "Start Gateway",
    btn_enable_local_approval_cta: "Enable Local Approval →",
    btn_copy_endpoint: "Copy Endpoint",
    btn_copy_short: "Copy",
    btn_copied: "Copied",
    metric_active_sessions: "Active Sessions",
    metric_today_calls: "Calls Today",
    metric_active_tokens: "Active OAuth Tokens",
    metric_guardrail_blocks: "Guardrail Blocks",
    toast_server_paused: "MCP gateway paused",
    toast_server_started: "MCP gateway started",
    toast_endpoint_copied: "MCP endpoint URL copied",

    card_security_boundary: "Security Boundary",
    link_manage_workspaces: "Workspaces →",
    dialog_full_ctrl_title: "Enable Full Access?",
    dialog_full_ctrl_desc: "Remote AI clients will be able to run guarded shell commands inside authorized workspaces. Command denylists, timeouts, and secret file masking remain active, but operational risk increases.",
    dialog_full_ctrl_cancel: "Keep Current Mode",
    dialog_full_ctrl_confirm: "Enable Full Access",

    card_connected_clients: "Connected Clients",
    oauth_not_enabled_title: "OAuth 2.1 Not Enabled",
    oauth_not_enabled_desc: "Enable Local Approval to inspect authorized remote AI clients and token lifetimes here.",
    no_clients_title: "No Registered Clients",
    no_clients_desc: "Remote AI clients appear here automatically once approved on this device.",
    client_no_active_tokens: "No active tokens · awaiting client connection",
    status_connected: "Connected",
    status_idle: "Standby",
    card_realtime_activity: "Live Activity",
    link_view_full_audit: "Full Audit Log →",
    empty_realtime_title: "No Tool Calls Yet",
    empty_realtime_desc: "Live file reads, searches, and edits triggered by remote AI clients will stream here.",

    compact_eyebrow: "Local Gateway",
    compact_headline_ready_1: "Gateway ready,",
    compact_headline_paused_1: "Gateway paused,",
    compact_headline_2: "permissions stay in your hands.",
    compact_pill_peer_running: "Peer Node  ·  Click to pause",
    compact_pill_paused: "Paused  ·  Click to start",
    compact_pill_setup: "Setup required  ·  Click to retry",
    compact_tip_pause: "Click to pause local MCP gateway",
    compact_tip_start: "Click to start local MCP gateway",
    compact_hero_ready: "Remote AI can connect safely",
    compact_hero_peer_ready: "Workspaces & peer mesh active",
    compact_hero_paused: "Remote AI access is suspended",
    compact_endpoint_label: "MCP Endpoint URL",
    compact_security_title: "Security Permissions",
    compact_view_sandbox_rules: "Sandbox Rules",
    compact_security_sub: "Choose the access boundary granted to remote AI on this computer",
    compact_mode_ro_desc: "Explore & search files without any modifications",
    compact_mode_rw_desc: "Edit Git repositories · shell commands blocked",
    compact_mode_full_desc: "Guarded shell enabled · use with care",
    compact_recent_activity: "Recent Activity",
    compact_all_logs: "View All",
    compact_empty_logs_title: "No Activity Yet",
    compact_empty_logs_desc: "Recent tool calls from remote AI clients will appear here.",

    btn_refresh: "Refresh",
    logs_search_wide_placeholder: "Search tool name, file path, client, or error message…",
    logs_search_compact_placeholder: "Search file, command, or tool…",
    logs_empty_filtered: "No matching audit records found",
    filter_all: "All",
    filter_mutations: "Mutations",
    filter_blocked: "Blocked",
    toast_syncing_logs: "Syncing audit logs in background…",
    log_default_blocked_reason: "Tool call was blocked by security guardrails or returned an execution error",
    log_blocked_banner_title: "Blocked by Security Guardrail / Execution Error",
    log_diff_heading: "Changes",
    log_args_heading: "Arguments",
    btn_copy_json: "Copy JSON",
    btn_close: "Close",
    toast_copied_log_json: "Copied audit record JSON",
    tbl_col_tool: "Tool",
    tbl_col_target: "Target",
    tbl_col_client: "Client",
    tbl_col_result: "Result",
    tbl_col_time: "Time",
    status_denied: "Blocked",
    status_error: "Error",
    status_error_short: "Error",

    oauth_compact_sub: "Mesh-wide client control, cross-node workspace scopes & MCP entry nodes",
    btn_new_client: "New Client",
    legacy_static_warning: "Legacy long-lived static secrets detected. Clear them to rely exclusively on real-time local approval.",
    btn_clear_static_secrets: "Clear Static Secrets",
    toast_cleared_static_secrets: "Cleared static secrets; issuing short-lived OAuth tokens only",
    btn_revoke_all_tokens: "Revoke All Tokens",
    oauth_empty_clients: "No OAuth clients registered yet",
    badge_dynamic_client: "Dynamic",
    badge_pkce_client: "PKCE Client",
    badge_secret_client: "Client Secret",
    oauth_client_waiting: "No active tokens · waiting for authorization",
    btn_revoke_token: "Revoke",
    tip_delete_client: "Delete client",
    enable_oauth_title: "Enable OAuth 2.1 Local Device Approval",
    enable_oauth_desc: "Zero static admin passwords — verify a one-time pairing code right in Waldo Desktop whenever a remote AI connects.",
    enable_oauth_cid_label: "Initial Client ID (optional — you can add clients later)",
    enable_oauth_cid_placeholder: "e.g. waldo-gemini",
    oauth_secret_toggle_title: "Include Compatibility Client Secret",
    oauth_secret_toggle_badge: "PKCE Recommended",
    oauth_secret_toggle_desc: "Most AI platforms support secretless PKCE + local approval; enable only when a secret field is required.",
    tip_regenerate_secret: "Regenerate random secret",
    toast_regenerated_client_secret: "Regenerated Client Secret",
    toast_copied_client_secret: "Copied Client Secret",
    btn_enable_oauth_and_start: "Enable Local Approval & Start Gateway",
    toast_oauth_enabled_started: "OAuth 2.1 Local Approval enabled and gateway started",
    modal_new_client_title: "New OAuth Client",
    modal_new_client_sub: "Pre-register a cloud AI client identifier; first-time connections are approved locally via pairing code.",
    modal_new_client_presets_label: "Presets",
    modal_new_client_placeholder: "Enter client identifier, e.g. waldo-chatgpt",
    modal_generated_secret_label: "Auto-generated Client Secret",
    btn_cancel: "Cancel",
    btn_create_and_copy_secret: "Create & Copy Secret",
    btn_create_pkce_client: "Create PKCE Client",
    toast_created_with_secret: "Created client and copied Client Secret",
    toast_created_pkce_client: "Created PKCE client and copied Client ID",
    dialog_revoke_all_title: "Revoke All Active Tokens?",
    dialog_revoke_all_desc: "All connected AI clients will be signed out immediately and must re-authorize.",
    dialog_revoke_all_confirm: "Revoke All",
    dialog_remove_client_fallback: "this client",
    dialog_remove_client_desc: "This client and all of its issued tokens will be invalidated immediately.",
    btn_remove: "Remove",

    settings_compact_sub: "Themes, language, bind address & credentials — applied immediately on save",
    settings_appearance_card: "Language & Window Preferences",
    settings_language_label: "Interface Language",
    settings_language_hint: "Applied immediately and persisted to local UI preferences",
    toast_language_switched: "Interface language switched to English",
    settings_window_blur_title: "Background Gaussian Blur",
    settings_window_blur_badge: "Frosted Glass",
    settings_window_blur_desc: "Enable translucent frosted-glass window background.",
    settings_window_blur_fallback_badge: "Unavailable · Solid Background",
    settings_window_blur_fallback_desc: "Window blur is not enabled on your current desktop, so Waldo uses a solid background to keep text clear.",
    toast_window_blur_unsupported: "Window blur is unavailable on this desktop; keeping solid background",
    settings_server_card: "Listen Address & Fallback Token",
    settings_mcp_http_title: "Remote Network Access (HTTP)",
    settings_mcp_http_badge: "HTTP",
    settings_mcp_http_desc: "Allow cloud or remote AI clients to connect over HTTP; turning off stops HTTP access without affecting peer links or local CLI access.",
    settings_mcp_stdio_title: "Local Tool Access (Stdio)",
    settings_mcp_stdio_badge: "Local",
    settings_mcp_stdio_desc: "Allow local editors and CLI AI tools to connect directly via waldo stdio.",
    settings_bind_label: "HTTP Listen Address",
    settings_bind_placeholder: "127.0.0.1:8787 or LAN/VPN IP:8787",
    settings_bearer_label: "Fallback Static Token (leave empty to disable; local pairing approval recommended)",
    settings_bearer_placeholder: "Static token disabled (generate only for direct scripts)",
    toast_copied_bearer: "Copied fallback token",
    btn_clear_disable: "Clear",
    btn_generate: "Generate",
    settings_env_token_override: "WALDO_AUTH_TOKEN environment variable detected and active",
    settings_allow_unauth_title: "Unauthenticated Access",
    settings_allow_unauth_badge: "Local Debug Only",
    settings_allow_unauth_desc: "Allow tool calls without authentication; use only for local offline testing.",
    btn_save_restart_server: "Save & Restart",
    toast_saved_server_settings: "Network & credential settings saved",
    settings_security_card: "Workspace Sandbox & Guardrails",
    settings_roots_label: "Allowed Workspace Folders",
    tip_remove_workspace: "Remove workspace root",
    settings_add_root_placeholder: "Enter workspace folder path…",
    btn_add: "Add",
    btn_browse: "Browse…",
    dialog_pick_workspace_title: "Select Workspace Root Folder",
    settings_require_git_title: "Require Git Repository for Writes & Edits",
    settings_require_git_badge: "Guardrail",
    settings_require_git_desc: "Prevents remote AI from modifying untracked directories so every edit stays auditable and reversible via Git.",
    btn_save_security_policy: "Save Security Policy",
    toast_saved_security_policy: "Workspace roots & security guardrails hot-reloaded and saved",
    err_invalid_bind_format: "Bind address must be in host:port format (e.g. 127.0.0.1:8787)",
    err_empty_bearer_without_oauth: "Static Bearer Token cannot be empty when OAuth and unauthenticated mode are both disabled",
    err_empty_allowed_roots: "At least one authorized workspace directory is required",

    palette_title: "Search or Run Command",
    palette_placeholder: "Type a command name, or search tool audit logs by keyword…",
    cmd_goto_overview: "Go to: Overview",
    cmd_goto_workspaces: "Go to: Workspaces",
    cmd_goto_logs: "Go to: Activity Logs",
    cmd_goto_oauth: "Go to: Access & OAuth",
    cmd_goto_settings: "Go to: Settings",
    cmd_pause_server: "Gateway: Pause Local MCP Server",
    cmd_start_server: "Gateway: Start Local MCP Server",
    cmd_copy_endpoint: "Copy: Remote MCP Endpoint URL",
    cmd_mode_readonly: "Security: Switch to Read-Only",
    cmd_mode_workspace_write: "Security: Switch to Workspace Write",
    cmd_toggle_theme: "Appearance: Toggle Dark / Light Theme",
    cmd_toggle_language: "Language: 切换为 简体中文",
    cmd_check_updates: "Updates: Check GitHub Releases for New Version",

    settings_updates_card: "Software Updates",
    settings_updates_sub: "Fetch SHA-256 verified stable releases from GitHub Releases.",
    update_current_version_label: "Current Version",
    update_target_version_label: "Target Version",
    update_badge_available: "Update Available",
    update_badge_ready: "Ready to Restart",
    update_badge_failed: "Update Failed",
    update_checking_status: "Checking GitHub Releases for the latest stable version…",
    update_stage_downloading: "Downloading official release package…",
    update_stage_cancelling: "Cancelling download…",
    update_stage_verifying: "Verifying file size and SHA-256 digest…",
    update_stage_installing: "Atomically installing and verifying new Waldo binary; keep Waldo open…",
    update_progress_waiting: "Waiting for response stream…",
    update_btn_check: "Check for Updates",
    update_btn_checking: "Checking…",
    update_btn_retry: "Retry",
    update_btn_install: "Download & Install",
    update_btn_cancel_download: "Cancel Download",
    update_btn_cancelling: "Cancelling…",
    update_btn_restart_now: "Restart Now",
    update_btn_restarting: "Restarting…",
    update_btn_retry_restart: "Retry Restart",
    update_btn_open_releases: "View GitHub Releases",
    update_btn_skip_version: "Skip Version",
    update_btn_later: "Later",
    update_btn_restore_reminder: "Restore Alert",
    update_auto_check_title: "Automatically Check for Updates",
    update_auto_check_badge: "Recommended",
    update_auto_check_desc: "Silently check GitHub Releases on launch and every 12 hours, notifying you when a new version is published.",
    update_skipped_version_desc: "Background checks will suppress topbar and banner alerts for this version until a newer release arrives.",
    update_note_up_to_date: "You are running the latest stable version.",
    update_note_no_release: "No stable release published yet.",
    update_note_manual_required: "This installation requires a manual upgrade via GitHub Releases.",
    update_note_download_cancelled: "Download cancelled. You can install again anytime.",
    update_note_cancelling: "Cancelling download…",
    update_note_windows_hint: "When an update is available, download the matching Setup.exe, MSI, or portable ZIP from GitHub Releases.",
    update_note_macos_hint: "When an update is available, download the matching DMG from GitHub Releases and replace Waldo.app after quitting.",
    update_restart_failed_fallback: "Failed to launch the updated Waldo process; click retry or restart manually.",
    update_failed_fallback: "Failed to check or install updates; please try again.",

    nav_nodes: "Nodes",
    nav_nodes_short: "Nodes",
    header_nodes_sub: "Symmetric peer mesh, node capabilities & unified workspace routing",
    cmd_goto_nodes: "Go to Nodes",
    close_prompt_title: "Close Waldo",
    close_prompt_body_tray: "Hide Waldo to the system tray while MCP services keep running, or quit completely.",
    close_prompt_body_no_tray: "No system tray host detected. You can minimize the window or quit Waldo.",
    close_prompt_remember: "Remember my choice",
    close_prompt_quit: "Quit Waldo",
    close_prompt_hide_tray: "Hide to Tray",
    close_prompt_minimize: "Minimize",
    close_action_ask: "Ask",
    close_action_tray: "Hide to Tray",
    close_action_quit: "Quit",
    settings_close_action_label: "On Window Close",
    settings_close_action_hint: "Default action when closing the main window; background MCP services stay active in the tray.",
    nodes_fp_copy_tip: "Click to copy local device fingerprint",
    nodes_fp_copied_toast: "Copied local device fingerprint",
    nodes_btn_invite: "Invite Node",
    nodes_btn_join_upstream: "Connect Peer",
    nodes_kpi_workers: "Peer Nodes",
    nodes_kpi_upstreams: "Mesh Workspaces",
    nodes_kpi_local_ws: "Local Workspaces",
    nodes_kpi_hidden: "Hidden",
    nodes_cap_label: "Capabilities",
    nodes_cap_mcp_http: "MCP Server (HTTP)",
    nodes_cap_mcp_stdio: "MCP Server (Stdio)",
    nodes_cap_mcp_tip: "Serve aggregated multi-node workspace tools to AI clients",
    nodes_cap_mcp_http_tip: "Serve remote Streamable HTTP (/mcp) and OAuth 2.1 endpoints",
    nodes_cap_mcp_stdio_tip: "Allow local clients to connect via waldo stdio / --transport stdio",
    nodes_peer_cap_mcp_http: "MCP (HTTP)",
    nodes_peer_cap_mcp_stdio: "MCP (Stdio)",
    overview_chip_mcp_http: "HTTP MCP",
    overview_chip_mcp_stdio: "Stdio MCP",
    overview_stdio_only_sub: "Local Stdio MCP active (HTTP /mcp disabled)",
    btn_copy_stdio_cmd: "Copy Cmd",
    nodes_feat_local_ws_chip: "Share Local Folders",
    nodes_feat_local_ws_tip: "Turn off to hide local folders and route only to paired peer nodes",
    nodes_cap_mgmt: "Approvals",
    nodes_cap_mgmt_tip: "Approve pairing & OAuth requests and manage peer node capabilities",
    nodes_cap_lan: "LAN Discovery",
    nodes_cap_lan_tip: "Broadcasts alias & short fingerprint only — never local folder paths",
    nodes_tab_workers: "Peer Nodes",
    nodes_mesh_relay_badge: "Mesh Relay",
    nodes_tab_lan: "LAN",
    nodes_airlock_banner_title: "Node Pairing Request",
    nodes_airlock_modal_title: "Verify 6-Digit Pairing Code",
    nodes_airlock_sas_hint: "Confirm this 6-digit code matches the other device",
    nodes_airlock_ceiling_label: "Maximum Access Level",
    nodes_btn_verify_approve: "Verify & Approve",
    nodes_btn_reject_pair: "Reject",
    nodes_toast_paired: "Peer node verified and joined the mesh",
    nodes_toast_rejected: "Rejected node pairing request",
    nodes_invite_modal_title: "Invite Peer Node",
    nodes_invite_modal_sub: "Paste this single-use link under 'Connect Peer' on another Waldo (valid for 5 minutes).",
    nodes_invite_grant_mgmt_chip: "Grant Manager Role (delegate node & OAuth approvals)",
    nodes_invite_copy_btn: "Copy Invite Link",
    nodes_invite_copied_toast: "Copied invite link",
    nodes_join_modal_title: "Connect Peer Node",
    nodes_join_modal_sub: "Establishes a bidirectional encrypted peer link; local folder sharing follows your 'Share Local Folders' toggle.",
    nodes_join_uri_label: "Invite Link",
    nodes_join_uri_placeholder: "Paste waldo://join/... link from the peer node",
    nodes_join_alias_label: "Peer Alias (Optional)",
    nodes_join_alias_placeholder: "Leave blank to use the peer's node name",
    nodes_join_expose_label: "Shared Local Workspaces",
    nodes_join_submit_btn: "Connect & Pair",
    nodes_err_join_uri_empty: "Please enter a valid waldo://join/... invite link",
    nodes_err_expose_empty: "Select at least 1 local workspace to share",
    nodes_toast_upstream_added: "Connecting — verify the 6-digit pairing code on both devices",
    nodes_toast_upstream_removed: "Disconnected peer",
    nodes_empty_workers_title: "No Peer Nodes Yet",
    nodes_empty_workers_sub: "Invite another Waldo node, paste a peer invite link, or scan your local network to build a mesh.",
    nodes_local_badge: "Local",
    nodes_online_badge: "Online",
    nodes_offline_badge: "Offline",
    nodes_ceiling_tip: "Maximum permission ceiling allowed for this peer node",
    nodes_btn_revoke: "Remove Node",
    nodes_tip_revoke_worker: "Disconnect and remove peer node",
    nodes_revoke_alert_title: "Remove Peer Node?",
    nodes_revoke_alert_desc: "Disconnects the bidirectional encrypted peer link and clears pairing trust immediately. Re-pairing will be required to reconnect.",
    nodes_toast_revoked: "Disconnected and removed peer node",
    nodes_toast_ceiling_updated: "Updated peer permission ceiling",
    nodes_lan_disabled_title: "LAN Discovery Off",
    nodes_lan_desc: "Discover Waldo devices on the same network. Broadcasts node name and short fingerprint only — never folder paths.",
    nodes_lan_btn_enable: "Enable LAN Discovery",
    nodes_lan_active_hint: "Listening for Waldo devices on your local network (zero path disclosure)",
    nodes_lan_empty: "No unpaired Waldo devices found nearby yet",
    nodes_lan_btn_scan: "Scan LAN",
    nodes_lan_btn_pair: "Pair",
    nodes_lan_toast_knocked: "Sent pairing invite — verify the 6-digit code once accepted",
    nodes_lan_knock_banner_title: "LAN Pairing Invitation",
    nodes_lan_knock_accept_btn: "Accept & Verify",
    nodes_lan_knock_dismiss_btn: "Ignore",
    nodes_toast_knock_accepted: "Connecting — verify the 6-digit pairing code",
    nodes_toast_knock_dismissed: "Ignored LAN pairing invitation",
    nodes_upstreams_empty_title: "No Outbound Peer Links",
    nodes_upstreams_empty_sub: "Paste an invite link from another Waldo to establish an encrypted peer connection and share selected local workspaces.",
    nodes_btn_disconnect_upstream: "Disconnect",
    nodes_upstream_connecting: "Connecting…",
    nodes_upstream_disabled: "Disabled",
    nodes_manager_role_chip: "Manager",
    nodes_manager_role_tip: "Allow this node to approve pairing & OAuth requests remotely",
    nodes_remote_oauth_banner_title: "Remote OAuth Request",
    nodes_remote_airlock_banner_title: "Remote Pairing Request",
    nodes_btn_approve_oauth: "Approve",
    nodes_btn_approve_rw: "Approve Write",
    nodes_btn_approve_ro: "Approve Read",
    nodes_hub_section_title: "Node",
    nodes_hub_btn_mint_invite: "Copy Invite",
    nodes_hub_peers_label: "Peers",
    nodes_hub_oauth_clients_label: "OAuth Clients",
    nodes_hub_btn_revoke_tokens: "Revoke Tokens",
    nodes_toast_remote_action_sent: "Applied remote management action",
    nodes_toast_remote_invite_copied: "Copied remote Hub invite link",
    nodes_tip_edit_alias: "Edit node name",
    nodes_alias_modal_local_title: "Edit Local Node Name",
    nodes_alias_modal_peer_title: "Edit Node Name",
    nodes_alias_modal_local_sub: "Updates this host's display name across the peer mesh, LAN discovery, and AI MCP node routing.",
    nodes_alias_modal_peer_sub: "Updates this peer's display name, and syncs to the remote node when online with Approvals enabled.",
    nodes_alias_input_label: "Node Name",
    nodes_alias_input_placeholder: "e.g. MacBook-Pro, 223-bot, Ubuntu-Studio",
    nodes_alias_save_btn: "Save Name",
    err_node_alias_empty: "Node name cannot be empty",
    err_node_alias_invalid: "Node name must be <= 64 chars, cannot contain / or \\, and cannot be 'local' or 'self'",
    nodes_btn_upgrade: "Upgrade",
    nodes_btn_upgrading: "Upgrading…",
    nodes_btn_restarting: "Restarting…",
    nodes_tip_upgrade_available: "Peer node is behind the latest Waldo version; click to verify SHA-256, upgrade, and restart over E2EE tunnel",
    logs_scope_all_nodes: "All Nodes",
    logs_scope_local_node: "Local",
    logs_syncing_remote_badge: "Syncing peers…",
    logs_empty_peer_offline: "This peer node is currently offline; reconnect to pull its remote audit logs",
    palette_cat_navigate: "Navigate",
    palette_cat_action: "Action",
    palette_cat_workspace: "Workspace",
    palette_cat_node: "Node",
    palette_cat_logs: "Log Search",
    palette_empty: "No matching commands, workspaces, or nodes",
    palette_footer_nav: "Navigate",
    palette_footer_run: "Run",
    palette_footer_dismiss: "Dismiss",
    palette_footer_brand: "Waldo Quick Command",
    cmd_detail_overview: "Gateway status, endpoint URL, and live runtime metrics",
    cmd_detail_workspaces: "Manage local and mesh workspaces with isolated permissions",
    cmd_detail_nodes: "Manage peer mesh nodes, LAN discovery, and 1-click upgrades",
    cmd_detail_logs: "Inspect cross-node AI tool audit and guardrail logs",
    cmd_detail_oauth: "Manage OAuth 2.1 clients, tokens, and workspace scopes",
    cmd_detail_settings: "Appearance, HTTP bind address, credentials, and updates",
    cmd_detail_toggle_server: "Start or pause the local Streamable HTTP MCP listener",
    cmd_detail_copy_endpoint: "Copy the active MCP endpoint URL to clipboard",
    cmd_detail_mode_readonly: "Block file writes and shell execution across default policy",
    cmd_detail_mode_write: "Allow file edits inside workspaces while keeping shell blocked",
    cmd_detail_toggle_theme: "Switch immediately between paired dark and light themes",
    cmd_detail_toggle_lang: "Switch interface language between Chinese and English",
    cmd_detail_check_updates: "Open Updates settings and check GitHub Releases",
    cmd_detail_search_logs: "Jump to Activity Logs filtered by this keyword",
    settings_task_section: "Task Tracking & Subtasks",
    settings_task_mode_label: "Tracking Mode",
    settings_task_mode_off: "Off",
    settings_task_mode_optional: "Optional",
    settings_task_mode_mutations: "Edits Only",
    settings_task_mode_required: "Required",
    settings_multi_agent_title: "Encourage Parallel Subtasks",
    settings_multi_agent_badge: "Recommended",
    settings_multi_agent_desc: "Suggest breaking complex requests into isolated parallel subtasks when supported by the AI client.",
    toast_task_settings_updated: "Updated task tracking settings",
    logs_view_stream: "List",
    logs_view_tasks: "By Task",
    logs_tasks_empty: "No tasks yet",
    logs_untracked_group_title: "Ungrouped Calls",
    task_status_active: "Active",
    task_status_completed: "Done",
    task_status_failed: "Failed",
    task_status_cancelled: "Cancelled",
    task_status_expired: "Expired",
    nav_tasks: "Tasks",
    nav_tasks_short: "Tasks",
    cmd_goto_tasks: "Go to: Tasks",
    cmd_detail_tasks: "View active and completed AI tasks",
    palette_cat_task: "Task",
    tasks_kpi_active: "Active",
    tasks_kpi_subtasks: "Subtasks",
    tasks_kpi_completed: "Completed",
    tasks_kpi_issues: "Failed / Cancelled",
    tasks_policy_chip_multi_agent: "Subtask Hint",
    tasks_search_placeholder: "Search task name, workspace, or file…",
    tasks_filter_all: "All",
    tasks_filter_active: "Active",
    tasks_filter_completed: "Done",
    tasks_filter_issues: "Failed",
    tasks_btn_clear_finished: "Clear Finished",
    tasks_btn_expand_all: "Expand All",
    tasks_btn_collapse_all: "Collapse All",
    tasks_tip_delete: "Delete task record",
    tasks_tip_copy_id: "Copy task ID",
    tasks_toast_copied_id: "Copied task ID",
    tasks_badge_readonly: "Read-Only",
    tasks_badge_live: "Live",
    tasks_touched_files_label: "Modified",
    tasks_empty_title: "No tasks yet",
    tasks_empty_sub: "No matching tasks found",
    tasks_disabled_title: "Task Tracking Is Off",
    tasks_disabled_sub: "Turn on task tracking to group multi-step AI work and subtasks here.",
    tasks_btn_enable_optional: "Enable Task Tracking",
    tasks_master_hint_select: "Click to inspect",
    tasks_btn_delete_record: "Delete",
    tasks_btn_remove_stuck: "Remove Stale Task",
    tasks_badge_stuck_short: "Stale",
    tasks_kpi_calls: "Tool Calls",
    tasks_kpi_writes: "File Writes",
    tasks_kpi_blocked: "Blocked",
    tasks_kpi_elapsed: "Duration",
    tasks_section_subtasks: "Subtask Steps",
    tasks_client_prefix: "Client: ",
    tasks_no_calls_yet: "No tool calls recorded yet",
};

#[cfg(test)]
mod tests {
    use super::*;

    fn contains_cjk(s: &str) -> bool {
        s.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
    }

    #[test]
    fn language_tags_and_serde_roundtrip_cleanly() {
        assert_eq!(Language::from_tag("en-US,en;q=0.9"), Some(Language::EnUs));
        assert_eq!(Language::from_tag("zh-CN"), Some(Language::ZhCn));
        assert_eq!(Language::from_tag("fr-FR"), None);

        let json_en = serde_json::to_string(&Language::EnUs).unwrap();
        assert_eq!(json_en, "\"en-US\"");
        let parsed: Language = serde_json::from_str("\"en\"").unwrap();
        assert_eq!(parsed, Language::EnUs);
        assert_eq!(parsed.toggle(), Language::ZhCn);
    }

    #[test]
    fn english_catalog_and_dynamic_formatters_contain_zero_untranslated_cjk() {
        let en = Language::EnUs;
        let t = en.tr();
        let fields = [
            t.win_minimize,
            t.win_maximize,
            t.win_restore,
            t.win_close,
            t.tray_show,
            t.tray_quit,
            t.tray_tooltip,
            t.win_instance_running_title,
            t.win_instance_running_body,
            t.win_startup_panic_title,
            t.win_startup_error_title,
            t.nav_overview,
            t.nav_workspaces,
            t.nav_logs,
            t.nav_logs_short,
            t.nav_oauth,
            t.nav_oauth_short,
            t.nav_settings,
            t.header_overview_sub,
            t.header_oauth_sub,
            t.header_settings_sub,
            t.ws_compact_sub,
            t.btn_quick_browse_ws,
            t.btn_new_workspace,
            t.btn_edit_workspace,
            t.tip_delete_workspace,
            t.tip_keep_last_workspace,
            t.ws_git_guard_on,
            t.ws_git_guard_off,
            t.ws_clients_label,
            t.ws_clients_all_authenticated,
            t.ws_all_chip,
            t.oauth_client_workspaces_label,
            t.oauth_client_mcp_nodes_label,
            t.nodes_all_chip,
            t.toast_keep_at_least_one_ws_for_client,
            t.toast_keep_at_least_one_node_for_client,
            t.modal_add_ws_title,
            t.modal_edit_ws_title,
            t.modal_ws_sub,
            t.modal_ws_path_label,
            t.modal_ws_path_placeholder,
            t.modal_ws_alias_label,
            t.modal_ws_alias_hint,
            t.modal_ws_mode_label,
            t.btn_save_workspace,
            t.btn_create_workspace,
            t.dialog_remove_ws_desc,
            t.err_ws_path_empty,
            t.err_ws_path_duplicate,
            t.sidebar_running,
            t.sidebar_stdio_ready,
            t.sidebar_peer_running,
            t.sidebar_needs_setup,
            t.sidebar_paused,
            t.top_search_placeholder,
            t.airlock_later,
            t.airlock_eyebrow,
            t.airlock_guidance,
            t.airlock_code_title,
            t.airlock_code_warning,
            t.airlock_meta_client,
            t.airlock_meta_callback,
            t.airlock_meta_permission,
            t.airlock_meta_tools,
            t.airlock_no_tools,
            t.airlock_reject,
            t.airlock_approve,
            t.airlock_full_mode_notice,
            t.airlock_safe_notice,
            t.toast_oauth_rejected,
            t.toast_oauth_approved,
            t.banner_verify_code_prefix,
            t.banner_verify_and_approve,
            t.hero_ready_title,
            t.hero_peer_ready_title,
            t.hero_paused_title,
            t.hero_peer_paused_title,
            t.hero_setup_title,
            t.hero_paused_sub,
            t.hero_setup_sub,
            t.btn_pause_server,
            t.btn_start_server,
            t.btn_enable_local_approval_cta,
            t.btn_copy_endpoint,
            t.btn_copy_short,
            t.btn_copied,
            t.metric_active_sessions,
            t.metric_today_calls,
            t.metric_active_tokens,
            t.metric_guardrail_blocks,
            t.toast_server_paused,
            t.toast_server_started,
            t.toast_endpoint_copied,
            t.card_security_boundary,
            t.link_manage_workspaces,
            t.dialog_full_ctrl_title,
            t.dialog_full_ctrl_desc,
            t.dialog_full_ctrl_cancel,
            t.dialog_full_ctrl_confirm,
            t.card_connected_clients,
            t.oauth_not_enabled_title,
            t.oauth_not_enabled_desc,
            t.no_clients_title,
            t.no_clients_desc,
            t.client_no_active_tokens,
            t.status_connected,
            t.status_idle,
            t.card_realtime_activity,
            t.link_view_full_audit,
            t.empty_realtime_title,
            t.empty_realtime_desc,
            t.compact_eyebrow,
            t.compact_headline_ready_1,
            t.compact_headline_paused_1,
            t.compact_headline_2,
            t.compact_pill_peer_running,
            t.compact_pill_paused,
            t.compact_pill_setup,
            t.compact_tip_pause,
            t.compact_tip_start,
            t.compact_hero_ready,
            t.compact_hero_peer_ready,
            t.compact_hero_paused,
            t.compact_endpoint_label,
            t.compact_security_title,
            t.compact_view_sandbox_rules,
            t.compact_security_sub,
            t.compact_mode_ro_desc,
            t.compact_mode_rw_desc,
            t.compact_mode_full_desc,
            t.compact_recent_activity,
            t.compact_all_logs,
            t.compact_empty_logs_title,
            t.compact_empty_logs_desc,
            t.btn_refresh,
            t.logs_search_wide_placeholder,
            t.logs_search_compact_placeholder,
            t.logs_empty_filtered,
            t.filter_all,
            t.filter_mutations,
            t.filter_blocked,
            t.toast_syncing_logs,
            t.log_default_blocked_reason,
            t.log_blocked_banner_title,
            t.log_diff_heading,
            t.log_args_heading,
            t.btn_copy_json,
            t.btn_close,
            t.toast_copied_log_json,
            t.tbl_col_tool,
            t.tbl_col_target,
            t.tbl_col_client,
            t.tbl_col_result,
            t.tbl_col_time,
            t.status_denied,
            t.status_error,
            t.status_error_short,
            t.oauth_compact_sub,
            t.btn_new_client,
            t.legacy_static_warning,
            t.btn_clear_static_secrets,
            t.toast_cleared_static_secrets,
            t.btn_revoke_all_tokens,
            t.oauth_empty_clients,
            t.badge_dynamic_client,
            t.badge_pkce_client,
            t.badge_secret_client,
            t.oauth_client_waiting,
            t.btn_revoke_token,
            t.tip_delete_client,
            t.enable_oauth_title,
            t.enable_oauth_desc,
            t.enable_oauth_cid_label,
            t.enable_oauth_cid_placeholder,
            t.oauth_secret_toggle_title,
            t.oauth_secret_toggle_badge,
            t.oauth_secret_toggle_desc,
            t.tip_regenerate_secret,
            t.toast_regenerated_client_secret,
            t.toast_copied_client_secret,
            t.btn_enable_oauth_and_start,
            t.toast_oauth_enabled_started,
            t.modal_new_client_title,
            t.modal_new_client_sub,
            t.modal_new_client_presets_label,
            t.modal_new_client_placeholder,
            t.modal_generated_secret_label,
            t.btn_cancel,
            t.btn_create_and_copy_secret,
            t.btn_create_pkce_client,
            t.toast_created_with_secret,
            t.toast_created_pkce_client,
            t.dialog_revoke_all_title,
            t.dialog_revoke_all_desc,
            t.dialog_revoke_all_confirm,
            t.dialog_remove_client_fallback,
            t.dialog_remove_client_desc,
            t.btn_remove,
            t.settings_compact_sub,
            t.settings_appearance_card,
            t.settings_language_label,
            t.settings_language_hint,
            t.toast_language_switched,
            t.settings_window_blur_title,
            t.settings_window_blur_badge,
            t.settings_window_blur_desc,
            t.settings_window_blur_fallback_badge,
            t.settings_window_blur_fallback_desc,
            t.toast_window_blur_unsupported,
            t.settings_server_card,
            t.settings_mcp_http_title,
            t.settings_mcp_http_badge,
            t.settings_mcp_http_desc,
            t.settings_mcp_stdio_title,
            t.settings_mcp_stdio_badge,
            t.settings_mcp_stdio_desc,
            t.settings_bind_label,
            t.settings_bind_placeholder,
            t.settings_bearer_label,
            t.settings_bearer_placeholder,
            t.toast_copied_bearer,
            t.btn_clear_disable,
            t.btn_generate,
            t.settings_env_token_override,
            t.settings_allow_unauth_title,
            t.settings_allow_unauth_badge,
            t.settings_allow_unauth_desc,
            t.btn_save_restart_server,
            t.toast_saved_server_settings,
            t.settings_security_card,
            t.settings_roots_label,
            t.tip_remove_workspace,
            t.settings_add_root_placeholder,
            t.btn_add,
            t.btn_browse,
            t.dialog_pick_workspace_title,
            t.settings_require_git_title,
            t.settings_require_git_badge,
            t.settings_require_git_desc,
            t.btn_save_security_policy,
            t.toast_saved_security_policy,
            t.err_invalid_bind_format,
            t.err_empty_bearer_without_oauth,
            t.err_empty_allowed_roots,
            t.palette_title,
            t.palette_placeholder,
            t.cmd_goto_overview,
            t.cmd_goto_workspaces,
            t.cmd_goto_logs,
            t.cmd_goto_oauth,
            t.cmd_goto_settings,
            t.cmd_pause_server,
            t.cmd_start_server,
            t.cmd_copy_endpoint,
            t.cmd_mode_readonly,
            t.cmd_mode_workspace_write,
            t.cmd_toggle_theme,
            t.cmd_check_updates,
            t.settings_updates_card,
            t.settings_updates_sub,
            t.update_current_version_label,
            t.update_target_version_label,
            t.update_badge_available,
            t.update_badge_ready,
            t.update_badge_failed,
            t.update_checking_status,
            t.update_stage_downloading,
            t.update_stage_cancelling,
            t.update_stage_verifying,
            t.update_stage_installing,
            t.update_progress_waiting,
            t.update_btn_check,
            t.update_btn_checking,
            t.update_btn_retry,
            t.update_btn_install,
            t.update_btn_cancel_download,
            t.update_btn_cancelling,
            t.update_btn_restart_now,
            t.update_btn_restarting,
            t.update_btn_retry_restart,
            t.update_btn_open_releases,
            t.update_btn_skip_version,
            t.update_btn_later,
            t.update_btn_restore_reminder,
            t.update_auto_check_title,
            t.update_auto_check_badge,
            t.update_auto_check_desc,
            t.update_skipped_version_desc,
            t.update_note_up_to_date,
            t.update_note_no_release,
            t.update_note_manual_required,
            t.update_note_download_cancelled,
            t.update_note_cancelling,
            t.update_note_windows_hint,
            t.update_note_macos_hint,
            t.update_restart_failed_fallback,
            t.update_failed_fallback,
            t.nav_nodes,
            t.nav_nodes_short,
            t.header_nodes_sub,
            t.cmd_goto_nodes,
            t.close_prompt_title,
            t.close_prompt_body_tray,
            t.close_prompt_body_no_tray,
            t.close_prompt_remember,
            t.close_prompt_quit,
            t.close_prompt_hide_tray,
            t.close_prompt_minimize,
            t.close_action_ask,
            t.close_action_tray,
            t.close_action_quit,
            t.settings_close_action_label,
            t.settings_close_action_hint,
            t.nodes_fp_copy_tip,
            t.nodes_fp_copied_toast,
            t.nodes_btn_invite,
            t.nodes_btn_join_upstream,
            t.nodes_kpi_workers,
            t.nodes_kpi_upstreams,
            t.nodes_kpi_local_ws,
            t.nodes_kpi_hidden,
            t.nodes_cap_label,
            t.nodes_cap_mcp_http,
            t.nodes_cap_mcp_stdio,
            t.nodes_cap_mcp_tip,
            t.nodes_cap_mcp_http_tip,
            t.nodes_cap_mcp_stdio_tip,
            t.nodes_peer_cap_mcp_http,
            t.nodes_peer_cap_mcp_stdio,
            t.overview_chip_mcp_http,
            t.overview_chip_mcp_stdio,
            t.overview_stdio_only_sub,
            t.btn_copy_stdio_cmd,
            t.nodes_feat_local_ws_chip,
            t.nodes_feat_local_ws_tip,
            t.nodes_cap_mgmt,
            t.nodes_cap_mgmt_tip,
            t.nodes_cap_lan,
            t.nodes_cap_lan_tip,
            t.nodes_tab_workers,
            t.nodes_mesh_relay_badge,
            t.nodes_tab_lan,
            t.nodes_airlock_banner_title,
            t.nodes_airlock_modal_title,
            t.nodes_airlock_sas_hint,
            t.nodes_airlock_ceiling_label,
            t.nodes_btn_verify_approve,
            t.nodes_btn_reject_pair,
            t.nodes_toast_paired,
            t.nodes_toast_rejected,
            t.nodes_invite_modal_title,
            t.nodes_invite_modal_sub,
            t.nodes_invite_grant_mgmt_chip,
            t.nodes_invite_copy_btn,
            t.nodes_invite_copied_toast,
            t.nodes_join_modal_title,
            t.nodes_join_modal_sub,
            t.nodes_join_uri_label,
            t.nodes_join_uri_placeholder,
            t.nodes_join_alias_label,
            t.nodes_join_alias_placeholder,
            t.nodes_join_expose_label,
            t.nodes_join_submit_btn,
            t.nodes_err_join_uri_empty,
            t.nodes_err_expose_empty,
            t.nodes_toast_upstream_added,
            t.nodes_toast_upstream_removed,
            t.nodes_empty_workers_title,
            t.nodes_empty_workers_sub,
            t.nodes_local_badge,
            t.nodes_online_badge,
            t.nodes_offline_badge,
            t.nodes_ceiling_tip,
            t.nodes_btn_revoke,
            t.nodes_tip_revoke_worker,
            t.nodes_revoke_alert_title,
            t.nodes_revoke_alert_desc,
            t.nodes_toast_revoked,
            t.nodes_toast_ceiling_updated,
            t.nodes_lan_disabled_title,
            t.nodes_lan_desc,
            t.nodes_lan_btn_enable,
            t.nodes_lan_active_hint,
            t.nodes_lan_empty,
            t.nodes_lan_btn_scan,
            t.nodes_lan_btn_pair,
            t.nodes_lan_toast_knocked,
            t.nodes_lan_knock_banner_title,
            t.nodes_lan_knock_accept_btn,
            t.nodes_lan_knock_dismiss_btn,
            t.nodes_toast_knock_accepted,
            t.nodes_toast_knock_dismissed,
            t.nodes_upstreams_empty_title,
            t.nodes_upstreams_empty_sub,
            t.nodes_btn_disconnect_upstream,
            t.nodes_upstream_connecting,
            t.nodes_upstream_disabled,
            t.nodes_manager_role_chip,
            t.nodes_manager_role_tip,
            t.nodes_remote_oauth_banner_title,
            t.nodes_remote_airlock_banner_title,
            t.nodes_btn_approve_oauth,
            t.nodes_btn_approve_rw,
            t.nodes_btn_approve_ro,
            t.nodes_hub_section_title,
            t.nodes_hub_btn_mint_invite,
            t.nodes_hub_peers_label,
            t.nodes_hub_oauth_clients_label,
            t.nodes_hub_btn_revoke_tokens,
            t.nodes_toast_remote_action_sent,
            t.nodes_toast_remote_invite_copied,
            t.nodes_tip_edit_alias,
            t.nodes_alias_modal_local_title,
            t.nodes_alias_modal_peer_title,
            t.nodes_alias_modal_local_sub,
            t.nodes_alias_modal_peer_sub,
            t.nodes_alias_input_label,
            t.nodes_alias_input_placeholder,
            t.nodes_alias_save_btn,
            t.err_node_alias_empty,
            t.err_node_alias_invalid,
            t.nodes_btn_upgrade,
            t.nodes_btn_upgrading,
            t.nodes_btn_restarting,
            t.nodes_tip_upgrade_available,
            t.logs_scope_all_nodes,
            t.logs_scope_local_node,
            t.logs_syncing_remote_badge,
            t.logs_empty_peer_offline,
            t.palette_cat_navigate,
            t.palette_cat_action,
            t.palette_cat_workspace,
            t.palette_cat_node,
            t.palette_cat_logs,
            t.palette_empty,
            t.palette_footer_nav,
            t.palette_footer_run,
            t.palette_footer_dismiss,
            t.palette_footer_brand,
            t.cmd_detail_overview,
            t.cmd_detail_workspaces,
            t.cmd_detail_nodes,
            t.cmd_detail_logs,
            t.cmd_detail_oauth,
            t.cmd_detail_settings,
            t.cmd_detail_toggle_server,
            t.cmd_detail_copy_endpoint,
            t.cmd_detail_mode_readonly,
            t.cmd_detail_mode_write,
            t.cmd_detail_toggle_theme,
            t.cmd_detail_toggle_lang,
            t.cmd_detail_check_updates,
            t.cmd_detail_search_logs,
            t.settings_task_section,
            t.settings_task_mode_label,
            t.settings_task_mode_off,
            t.settings_task_mode_optional,
            t.settings_task_mode_mutations,
            t.settings_task_mode_required,
            t.settings_multi_agent_title,
            t.settings_multi_agent_badge,
            t.settings_multi_agent_desc,
            t.toast_task_settings_updated,
            t.logs_view_stream,
            t.logs_view_tasks,
            t.logs_tasks_empty,
            t.logs_untracked_group_title,
            t.task_status_active,
            t.task_status_completed,
            t.task_status_failed,
            t.task_status_cancelled,
            t.task_status_expired,
            t.nav_tasks,
            t.nav_tasks_short,
            t.cmd_goto_tasks,
            t.cmd_detail_tasks,
            t.palette_cat_task,
            t.tasks_kpi_active,
            t.tasks_kpi_subtasks,
            t.tasks_kpi_completed,
            t.tasks_kpi_issues,
            t.tasks_policy_chip_multi_agent,
            t.tasks_search_placeholder,
            t.tasks_filter_all,
            t.tasks_filter_active,
            t.tasks_filter_completed,
            t.tasks_filter_issues,
            t.tasks_btn_clear_finished,
            t.tasks_btn_expand_all,
            t.tasks_btn_collapse_all,
            t.tasks_tip_delete,
            t.tasks_tip_copy_id,
            t.tasks_toast_copied_id,
            t.tasks_badge_readonly,
            t.tasks_badge_live,
            t.tasks_touched_files_label,
            t.tasks_empty_title,
            t.tasks_empty_sub,
            t.tasks_disabled_title,
            t.tasks_disabled_sub,
            t.tasks_btn_enable_optional,
            t.tasks_master_hint_select,
            t.tasks_btn_delete_record,
            t.tasks_btn_remove_stuck,
            t.tasks_badge_stuck_short,
            t.tasks_kpi_calls,
            t.tasks_kpi_writes,
            t.tasks_kpi_blocked,
            t.tasks_kpi_elapsed,
            t.tasks_section_subtasks,
            t.tasks_client_prefix,
            t.tasks_no_calls_yet,
        ];
        for s in fields {
            assert!(!s.is_empty());
            assert!(
                !contains_cjk(s),
                "EN_US field still contains untranslated CJK: {s}"
            );
        }

        assert!(!contains_cjk(&en.fmt_duration(3725)));
        assert!(!contains_cjk(
            &en.fmt_hero_uptime_scope(90, "127.0.0.1:8787")
        ));
        assert!(!contains_cjk(&en.fmt_audit_ok_ms(4)));
        assert!(!contains_cjk(
            en.task_tracking_desc(TaskTrackingMode::Required)
        ));
        assert!(!contains_cjk(&en.fmt_task_group_stats(3, 1, 0, 42)));
        assert!(!contains_cjk(&en.fmt_tasks_cleared_toast(3)));
        assert!(!contains_cjk(&en.fmt_task_removed_toast(2)));
        assert!(!contains_cjk(&en.fmt_task_subtasks_badge(2)));
        assert!(!contains_cjk(&en.fmt_task_subtask_progress(1, 3)));
        assert!(!contains_cjk(&en.fmt_task_list_count(5)));
        assert!(!contains_cjk(&en.fmt_task_root_logs_toggle(2, false)));
        assert!(!contains_cjk(&en.fmt_task_stuck_idle_notice(12)));
        assert!(!contains_cjk(&en.fmt_workspace_scope_guardrail(
            "~/Code/Waldo",
            SecurityMode::WorkspaceWrite,
            true
        )));
        assert!(!contains_cjk(en.mode_guardrail_line(SecurityMode::Full)));
        assert!(!contains_cjk(en.mode_compact(SecurityMode::WorkspaceWrite)));
        assert!(!contains_cjk(&en.fmt_update_asset_unavailable("0.2.0")));
        assert!(!contains_cjk(&en.fmt_update_available_in_app("0.2.0")));
        assert!(!contains_cjk(&en.fmt_update_ready_to_restart("0.2.0")));
        assert!(!contains_cjk(&en.fmt_update_banner_title("0.2.0", false)));
        assert!(!contains_cjk(
            &en.fmt_update_banner_detail("0.1.1", "0.2.0", false, true)
        ));
        assert!(!contains_cjk(
            &en.fmt_upstream_connected("macbook", Some(4))
        ));
        assert!(!contains_cjk(&en.fmt_upstream_waiting_sas("482 · 910")));
        assert!(!contains_cjk(
            &en.fmt_node_host_meta("linux", "x86_64", 2, true)
        ));
        assert!(!contains_cjk(
            &en.fmt_node_host_meta("linux", "x86_64", 2, false)
        ));
        assert!(!contains_cjk(&en.fmt_node_ws_toggle(2, false)));
        assert!(!contains_cjk(&en.fmt_node_ws_toggle(2, true)));
        assert!(!contains_cjk(
            &en.fmt_remote_ws_remove_title("223-bot", "bot-work")
        ));
        assert!(!contains_cjk(&en.fmt_node_alias_updated_toast("Studio-PC")));
        assert!(!contains_cjk(&en.fmt_node_upgrade_badge("0.2.2", "0.2.6")));
        assert!(!contains_cjk(
            &en.fmt_toast_node_upgrading("223-bot", "0.2.6")
        ));
        assert!(!contains_cjk(&en.fmt_toast_node_upgraded("223-bot", "ok")));
        assert!(!contains_cjk(
            &en.fmt_toast_node_upgrade_legacy("223-bot", "0.2.2")
        ));
        assert!(!contains_cjk(
            &en.fmt_logs_empty_peer_legacy("223-bot", "0.2.2")
        ));
        assert!(!contains_cjk(&en.fmt_log_detail_node_description(
            12,
            Some("223-bot"),
            Some("Claude"),
            Some("sess-1")
        )));
        assert!(!contains_cjk(&en.fmt_toast_skipped_missing_workspaces(2)));
        assert!(!contains_cjk(&en.fmt_win_startup_panic_body(
            "0.2.0",
            "boom",
            std::path::Path::new("startup-error.log")
        )));
        assert!(!contains_cjk(&en.fmt_win_startup_error_body(
            "0.2.0",
            "failed",
            std::path::Path::new("startup-error.log")
        )));
    }
}
