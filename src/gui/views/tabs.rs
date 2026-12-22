//! Tab 2 (Workspaces), Tab 3 (Activity Logs), Tab 4 (Access & OAuth 2.1),
//! Tab 5 (Settings & Software Updates), Audit Table/Row renderers, and all 8 Modals/Alert Dialogs.

use crate::config::{SecurityMode, TaskTrackingMode, generate_random_secret};
use crate::gui::assets::{IconName, svg_icon};
use crate::gui::components::{
    ButtonSize, ButtonVariant, SettingsWorkbenchFooter, ToggleBadgeTone, apply_stateful_corners,
    inline_kpi_item, inline_kpi_numeral, key_hint, render_access_toggle_chip,
    render_alert_dialog_overlay, render_animated_progress_bar, render_hero_surface_with_glow,
    render_modal_overlay, render_pill_item, render_progress_bar, render_sliding_pill_group,
    render_status_dot, render_toggle_option_card, render_waldo_logo, settings_kv_row,
    settings_nav_item, settings_page_header, settings_section_card, surface_card,
    theme_swatch_card, waldo_button, waldo_button_with_spinner,
};
use crate::gui::views::WaldoGuiView;
use crate::gui::{
    ActiveDialog, AuditNodeScope, CachedLogItem, CloseAction, LogFilter, LogViewMode, NavTab,
    NewClientForm, ServerStatus, SettingsTab, SettingsThemeFilter, TaskStatusFilter, Theme,
    WaldoTheme, WorkspaceEditorForm, client_monogram_char, format_client_display_name,
    mod_shortcut_prefix, shorten_home_path, theme_color,
};
use crate::i18n::Language;
use crate::oauth::OAuthService;
use crate::tools::tasks::TaskStatus;
use crate::update::{
    UpdateBadgeState, UpdatePhase, UpdateStatusNote, describe_download_progress, open_releases_page,
};
use chrono::{DateTime, Utc};
use gpui::{
    AnyElement, ClipboardItem, Context, Corners, ElementId, FontWeight, MouseButton, Pixels,
    SharedString, TextAlign, Window, div, prelude::*, px,
};
use perch_ui::{
    Color, ThemeDescriptor,
    motion::{
        DURATION_FAST, animated_enter, animated_presence_with_cx, ease_out_cubic,
        env_reduce_motion, is_reduced, lerp_px, set_reduced, with_focus_visible,
    },
    ui_length,
};
use similar::ChangeTag;
use std::time::Duration;

#[derive(Clone, Debug)]
pub(crate) enum WaldoPaletteAction {
    SwitchTab(NavTab),
    OpenSettings,
    ToggleServer { is_running: bool },
    CopyEndpoint,
    SetSecurityMode(SecurityMode),
    ToggleTheme,
    ToggleLanguage,
    CheckUpdates,
    JumpWorkspace,
    JumpNode(String),
    JumpTask(String),
    SearchLogs(String),
}

#[derive(Clone, Debug)]
pub(crate) struct WaldoPaletteEntry {
    pub id: String,
    pub label: String,
    pub category: &'static str,
    pub detail: String,
    pub shortcut: Option<String>,
    pub icon: IconName,
    pub action: WaldoPaletteAction,
}

impl WaldoGuiView {
    // =========================================================================
    // View 2: Ergonomic Multi-Workspace & Client Isolation Control Center
    // =========================================================================

    pub(crate) fn render_workspaces_view(
        &mut self,
        layout: crate::gui::shell::Viewport,
        t: &Theme,
        wide: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (lang, workspaces_snapshot, registered_clients) = {
            let mut g = self.app.lock().expect("app lock");
            g.config.ensure_workspaces_populated();
            let clients = g.unified_registered_client_ids();
            (g.language, g.config.workspaces.clone(), clients)
        };

        let tr = lang.tr();
        let radius = if wide { 15.0 } else { 20.0 };
        let can_delete_ws = workspaces_snapshot.len() > 1;

        let action_buttons = div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .child(waldo_button(
                "ws-quick-browse-btn",
                t,
                tr.btn_quick_browse_ws,
                ButtonVariant::Outline,
                ButtonSize::Small,
                Some(IconName::FolderOpen),
                false,
                false,
                None,
                cx.listener(|this, _, _, cx| {
                    this.prompt_workspace_directories(false, cx);
                }),
            ))
            .child(waldo_button(
                "ws-new-modal-btn",
                t,
                tr.btn_new_workspace,
                ButtonVariant::Primary,
                ButtonSize::Small,
                Some(IconName::FolderPlus),
                false,
                false,
                None,
                cx.listener(move |this, _, window, cx| {
                    {
                        let mut g = this.app.lock().expect("app lock");
                        g.workspace_form = WorkspaceEditorForm::default();
                        g.workspace_remote_hub = None;
                        g.open_dialog(ActiveDialog::WorkspaceEditor);
                    }
                    this.sync_inputs_from_app(wide, cx);
                    this.ws_path_input
                        .update(cx, |inp, cx| inp.focus(window, cx));
                    cx.notify();
                }),
            ));

        let top_bar: AnyElement = if !wide {
            div()
                .w_full()
                .gap(px(10.0))
                .flex()
                .flex_col()
                .child(
                    div()
                        .w_full()
                        .gap(px(3.0))
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(18.0))
                                .font_weight(FontWeight::BOLD)
                                .text_color(t.text.to_hsla())
                                .child(tr.nav_workspaces),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(t.muted.to_hsla())
                                .child(tr.ws_compact_sub),
                        ),
                )
                .child(div().w_full().flex().justify_end().child(action_buttons))
                .into_any_element()
        } else {
            div()
                .w_full()
                .flex()
                .justify_end()
                .child(action_buttons)
                .into_any_element()
        };

        let cards: Vec<AnyElement> = workspaces_snapshot
            .into_iter()
            .enumerate()
            .map(|(ws_idx, ws)| {
                let (badge_bg, badge_border, badge_fg, mode_icon) = match ws.mode {
                    SecurityMode::ReadOnly => (
                        theme_color(t, Color::hex(0xedf0ea), Color::hex(0x1f2931)),
                        theme_color(t, Color::hex(0xd3dad0), Color::hex(0x2e3c46)),
                        t.muted,
                        IconName::Lock,
                    ),
                    SecurityMode::WorkspaceWrite => (
                        theme_color(t, Color::hex(0xdcead9), Color::hex(0x1c362e)),
                        theme_color(t, Color::hex(0xb3ccb0), Color::hex(0x31584b)),
                        theme_color(t, Color::hex(0x275434), Color::hex(0x7be0bb)),
                        IconName::Edit,
                    ),
                    SecurityMode::Full => (
                        theme_color(t, Color::hex(0xf8ecda), Color::hex(0x342719)),
                        theme_color(t, Color::hex(0xe2c391), Color::hex(0x5a4329)),
                        t.warning,
                        IconName::Terminal,
                    ),
                };
                let git_on = ws.require_git_repo_for_write;
                let (git_bg, git_border, git_fg, git_label) = if git_on {
                    (
                        theme_color(t, Color::hex(0xe4efe1), Color::hex(0x1b332c)),
                        theme_color(t, Color::hex(0xbad1b7), Color::hex(0x2f5448)),
                        theme_color(t, Color::hex(0x285634), Color::hex(0x7be0bb)),
                        tr.ws_git_guard_on,
                    )
                } else {
                    (t.secondary, t.border, t.muted, tr.ws_git_guard_off)
                };
                let shortened_path = shorten_home_path(&ws.path);
                let ws_for_edit = ws.clone();
                let ws_id_for_del = ws.id.clone();

                let client_chips: Vec<AnyElement> = if registered_clients.is_empty() {
                    vec![
                        div()
                            .text_size(px(11.5))
                            .text_color(t.muted.to_hsla())
                            .child(tr.ws_clients_all_authenticated)
                            .into_any_element(),
                    ]
                } else {
                    registered_clients
                        .iter()
                        .enumerate()
                        .map(|(c_idx, cid)| {
                            let allowed = self
                                .app
                                .lock()
                                .expect("app lock")
                                .is_client_allowed_on_qualified_ws(cid, "local", &ws.id);
                            let cid_click = cid.clone();
                            let ws_id_click = ws.id.clone();
                            render_access_toggle_chip(
                                t,
                                ("ws-client-chip", ws_idx * 100 + c_idx),
                                cid.clone(),
                                allowed,
                                cx.listener(move |this, _, _, cx| {
                                    let mut g = this.app.lock().expect("app lock");
                                    match g.toggle_client_workspace_access(&cid_click, &ws_id_click)
                                    {
                                        Ok(()) => {
                                            let msg =
                                                g.language.fmt_client_ws_updated_toast(&cid_click);
                                            g.show_toast(msg);
                                        }
                                        Err(()) => {
                                            let msg = g
                                                .language
                                                .tr()
                                                .toast_keep_at_least_one_ws_for_client;
                                            g.show_toast(msg);
                                        }
                                    }
                                    drop(g);
                                    cx.notify();
                                }),
                            )
                            .into_any_element()
                        })
                        .collect()
                };

                surface_card(
                    t,
                    radius,
                    t.border,
                    div()
                        .w_full()
                        .px(px(20.0))
                        .py(px(16.0))
                        .gap(px(13.0))
                        .flex()
                        .flex_col()
                        // Zone 1: Identity Header
                        .child(
                            div()
                                .w_full()
                                .flex()
                                .justify_between()
                                .items_start()
                                .gap(px(12.0))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .items_center()
                                        .gap(px(12.0))
                                        .child(
                                            div()
                                                .w(px(40.0))
                                                .h(px(40.0))
                                                .flex_none()
                                                .rounded(px(11.0))
                                                .bg(badge_bg)
                                                .border_1()
                                                .border_color(badge_border.to_hsla())
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .child(svg_icon(
                                                    IconName::FolderOpen,
                                                    18.0,
                                                    badge_fg,
                                                )),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .flex_col()
                                                .gap(px(4.0))
                                                .child(
                                                    div()
                                                        .flex()
                                                        .items_center()
                                                        .gap(px(7.0))
                                                        .flex_wrap()
                                                        .child(
                                                            div()
                                                                .text_size(px(15.0))
                                                                .font_weight(FontWeight::BOLD)
                                                                .text_color(t.text.to_hsla())
                                                                .child(ws.alias.clone()),
                                                        )
                                                        .child(
                                                            div()
                                                                .px(px(7.0))
                                                                .py(px(2.0))
                                                                .gap(px(4.0))
                                                                .rounded(px(6.0))
                                                                .bg(badge_bg)
                                                                .border_1()
                                                                .border_color(
                                                                    badge_border.to_hsla(),
                                                                )
                                                                .flex()
                                                                .items_center()
                                                                .child(svg_icon(
                                                                    mode_icon, 11.0, badge_fg,
                                                                ))
                                                                .child(
                                                                    div()
                                                                        .text_size(px(11.0))
                                                                        .font_weight(
                                                                            FontWeight::MEDIUM,
                                                                        )
                                                                        .text_color(
                                                                            badge_fg.to_hsla(),
                                                                        )
                                                                        .child(
                                                                            lang.mode_short(
                                                                                ws.mode,
                                                                            ),
                                                                        ),
                                                                ),
                                                        )
                                                        .child(
                                                            div()
                                                                .px(px(7.0))
                                                                .py(px(2.0))
                                                                .gap(px(4.0))
                                                                .rounded(px(6.0))
                                                                .bg(git_bg)
                                                                .border_1()
                                                                .border_color(git_border.to_hsla())
                                                                .flex()
                                                                .items_center()
                                                                .child(svg_icon(
                                                                    if git_on {
                                                                        IconName::ShieldCheck
                                                                    } else {
                                                                        IconName::Shield
                                                                    },
                                                                    11.5,
                                                                    git_fg,
                                                                ))
                                                                .child(
                                                                    div()
                                                                        .text_size(px(11.0))
                                                                        .font_weight(
                                                                            FontWeight::MEDIUM,
                                                                        )
                                                                        .text_color(
                                                                            git_fg.to_hsla(),
                                                                        )
                                                                        .child(git_label),
                                                                ),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .font_family("monospace")
                                                        .text_size(px(12.0))
                                                        .text_color(t.muted.to_hsla())
                                                        .truncate()
                                                        .child(shortened_path),
                                                ),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0))
                                        .child(waldo_button(
                                            ("ws-edit-btn", ws_idx),
                                            t,
                                            tr.btn_edit_workspace,
                                            ButtonVariant::Outline,
                                            ButtonSize::Small,
                                            Some(IconName::Edit),
                                            false,
                                            false,
                                            None,
                                            cx.listener(move |this, _, window, cx| {
                                                {
                                                    let mut g = this.app.lock().expect("app lock");
                                                    g.workspace_form =
                                                        WorkspaceEditorForm::from_profile(
                                                            &ws_for_edit,
                                                        );
                                                    g.workspace_remote_hub = None;
                                                    g.open_dialog(ActiveDialog::WorkspaceEditor);
                                                }
                                                this.sync_inputs_from_app(wide, cx);
                                                this.ws_path_input
                                                    .update(cx, |inp, cx| inp.focus(window, cx));
                                                cx.notify();
                                            }),
                                        ))
                                        .when(can_delete_ws, |row| {
                                            row.child(waldo_button(
                                                ("ws-del-btn", ws_idx),
                                                t,
                                                tr.tip_delete_workspace,
                                                ButtonVariant::Ghost,
                                                ButtonSize::Small,
                                                Some(IconName::Trash),
                                                true,
                                                false,
                                                Some(tr.tip_delete_workspace.into()),
                                                cx.listener(move |this, _, _, cx| {
                                                    let mut g = this.app.lock().expect("app lock");
                                                    g.pending_remove_workspace_remote = None;
                                                    g.pending_remove_workspace =
                                                        Some(ws_id_for_del.clone());
                                                    g.open_dialog(
                                                        ActiveDialog::WorkspaceRemoveConfirm,
                                                    );
                                                    drop(g);
                                                    cx.notify();
                                                }),
                                            ))
                                        }),
                                ),
                        )
                        // Zone 2: Per-Client Access Matrix Chips
                        .child(div().w_full().h(px(1.0)).bg(t.border.alpha(0.75)))
                        .child(
                            div()
                                .w_full()
                                .gap(px(8.0))
                                .flex()
                                .items_center()
                                .flex_wrap()
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(t.muted.to_hsla())
                                        .child(tr.ws_clients_label),
                                )
                                .children(client_chips),
                        ),
                )
                .into_any_element()
            })
            .collect();

        div()
            .w_full()
            .gap(px(14.0))
            .flex()
            .flex_col()
            .child(top_bar)
            .map(|col| {
                if !wide {
                    return col.children(cards);
                }
                let cols = layout.workspace_columns(cards.len());
                let mut cards = cards.into_iter();
                let mut col = col;
                while cards.len() > 0 {
                    let slots = crate::gui::shell::empty_slots(cols, cards.len().min(cols));
                    let row = div()
                        .w_full()
                        .flex()
                        .gap(ui_length(14.))
                        .children(
                            cards
                                .by_ref()
                                .take(cols)
                                .map(|card| div().flex_1().min_w_0().child(card)),
                        )
                        .children((0..slots).map(|_| div().flex_1().min_w_0()));
                    col = col.child(row);
                }
                col
            })
    }

    // =========================================================================
    // View 3A: Dedicated Task Management Center (Master-Detail Workbench · Scheme A)
    // =========================================================================

    pub(crate) fn render_tasks_view(
        &mut self,
        layout: crate::gui::shell::Viewport,
        t: &Theme,
        pulse: Option<f32>,
        wide: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        struct ManagedTaskNode {
            task_id: String,
            parent_task_id: Option<String>,
            title: String,
            status_slug: String,
            cascaded_finish: bool,
            summary: Option<String>,
            node_id: String,
            node_alias: String,
            workspace_alias: String,
            subpath: Option<String>,
            read_only: bool,
            client_label: Option<String>,
            recent_touched_files: Vec<String>,
            latest_clock: SharedString,
            latest_utc: Option<DateTime<Utc>>,
            earliest_utc: Option<DateTime<Utc>>,
            spawn_index: Option<usize>,
            calls: usize,
            mutations: usize,
            blocked: usize,
            total_ms: u128,
            first_seen_order: usize,
            rows: Vec<(usize, std::sync::Arc<CachedLogItem>, String)>,
            child_ids: Vec<String>,
        }

        let (
            lang,
            task_tracking_mode,
            task_status_filter,
            task_node_scope,
            task_search_raw,
            selected_task_id,
            expanded_detail_logs,
            dismissed_task_ids,
            syncing_remote,
            local_node_id,
            local_node_alias,
            peer_scopes,
            remote_hub_snapshots,
            live_tasks,
            all_log_rows,
        ) = {
            let mut g = self.app.lock().expect("app lock");
            g.maybe_auto_sync_remote_logs();
            let live = g.registry.tasks_snapshot();
            let rows: Vec<_> = g
                .logs
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    let cl = g.resolve_log_client_label(item);
                    (idx, std::sync::Arc::clone(item), cl)
                })
                .collect();

            let mut peers: Vec<(String, String, bool)> = g
                .cluster_snapshot
                .peers
                .iter()
                .map(|p| (p.node_id.clone(), p.alias.clone(), p.online))
                .collect();
            for rec in &live {
                if !rec.coordinate.node_id.eq_ignore_ascii_case("local")
                    && !peers
                        .iter()
                        .any(|(nid, _, _)| nid.eq_ignore_ascii_case(&rec.coordinate.node_id))
                {
                    peers.push((
                        rec.coordinate.node_id.clone(),
                        rec.node_alias.clone(),
                        false,
                    ));
                }
            }
            for hub in &g.cluster_snapshot.peer_hub_snapshots {
                if !hub
                    .hub_node_id
                    .eq_ignore_ascii_case(&g.config.cluster.node_id)
                    && !peers
                        .iter()
                        .any(|(nid, _, _)| nid.eq_ignore_ascii_case(&hub.hub_node_id))
                {
                    peers.push((hub.hub_node_id.clone(), hub.hub_alias.clone(), false));
                }
            }
            for (_, item, _) in &rows {
                if !item.effective_node_id.eq_ignore_ascii_case("local")
                    && !peers
                        .iter()
                        .any(|(nid, _, _)| nid.eq_ignore_ascii_case(&item.effective_node_id))
                {
                    peers.push((
                        item.effective_node_id.clone(),
                        item.effective_node_id.clone(),
                        false,
                    ));
                }
            }

            (
                g.language,
                g.config.tools.task_tracking,
                g.task_status_filter,
                g.task_node_scope.clone(),
                g.task_search.trim().to_lowercase(),
                g.selected_task_id.clone(),
                g.expanded_task_detail_logs.clone(),
                g.dismissed_task_ids.clone(),
                g.remote_logs_syncing,
                g.config.cluster.node_id.clone(),
                g.config.cluster.node_alias.clone(),
                peers,
                g.cluster_snapshot.peer_hub_snapshots.clone(),
                live,
                rows,
            )
        };

        let tr = lang.tr();
        let peer_alias_lookup = |nid: &str| -> String {
            if nid.eq_ignore_ascii_case("local") {
                if local_node_alias.trim().is_empty() {
                    tr.logs_scope_local_node.to_string()
                } else {
                    local_node_alias.trim().to_string()
                }
            } else {
                peer_scopes
                    .iter()
                    .find(|(id, _, _)| id.eq_ignore_ascii_case(nid))
                    .map(|(_, alias, _)| alias.clone())
                    .unwrap_or_else(|| nid.to_string())
            }
        };

        // 1. Merge local live TaskRegistry + real-time synced peer `tracked_tasks` + historical audit logs
        let mut nodes: std::collections::HashMap<String, ManagedTaskNode> =
            std::collections::HashMap::with_capacity(live_tasks.len() + 48);
        let mut next_seed_order = 0usize;

        for rec in &live_tasks {
            if dismissed_task_ids.contains(&rec.task_id) {
                continue;
            }
            let clock_str = rec
                .last_active_wall_utc
                .with_timezone(&chrono::Local)
                .format("%H:%M:%S")
                .to_string();
            let client_lbl = rec
                .client_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(format_client_display_name)
                .or_else(|| {
                    rec.session_id
                        .as_deref()
                        .is_some_and(|s| s == "stdio" || s.starts_with("stdio:"))
                        .then(|| "Stdio".to_string())
                });
            nodes.insert(
                rec.task_id.clone(),
                ManagedTaskNode {
                    task_id: rec.task_id.clone(),
                    parent_task_id: rec.parent_task_id.clone(),
                    title: rec.title.clone(),
                    status_slug: rec.status.slug().to_string(),
                    cascaded_finish: false,
                    summary: rec.summary.clone(),
                    node_id: rec.coordinate.node_id.clone(),
                    node_alias: if rec.node_alias.trim().is_empty() {
                        peer_alias_lookup(&rec.coordinate.node_id)
                    } else {
                        rec.node_alias.clone()
                    },
                    workspace_alias: rec.workspace_alias.clone(),
                    subpath: rec.subpath.clone(),
                    read_only: rec.read_only,
                    client_label: client_lbl,
                    recent_touched_files: rec.recent_touched_files.clone(),
                    latest_clock: SharedString::from(clock_str),
                    latest_utc: Some(rec.last_active_wall_utc),
                    earliest_utc: Some(rec.created_wall_utc),
                    spawn_index: None,
                    calls: 0,
                    mutations: 0,
                    blocked: 0,
                    total_ms: 0,
                    first_seen_order: next_seed_order,
                    rows: Vec::new(),
                    child_ids: Vec::new(),
                },
            );
            next_seed_order += 1;
        }

        // Merge real-time `ManagementStateSync` task DTOs pushed from online peer nodes
        for hub in &remote_hub_snapshots {
            if hub.hub_node_id.eq_ignore_ascii_case(&local_node_id) {
                continue;
            }
            for dto in &hub.tracked_tasks {
                if dismissed_task_ids.contains(&dto.task_id) || nodes.contains_key(&dto.task_id) {
                    continue;
                }
                let eff_nid = if dto.target_node_id.eq_ignore_ascii_case(&local_node_id)
                    || dto.target_node_id.eq_ignore_ascii_case("local")
                {
                    if dto.target_node_id.eq_ignore_ascii_case("local") {
                        hub.hub_node_id.clone()
                    } else {
                        "local".to_string()
                    }
                } else if dto.target_node_id.trim().is_empty() {
                    hub.hub_node_id.clone()
                } else {
                    dto.target_node_id.clone()
                };
                let eff_nalias = if !dto.target_node_alias.trim().is_empty() {
                    dto.target_node_alias.clone()
                } else if !hub.hub_alias.trim().is_empty()
                    && eff_nid.eq_ignore_ascii_case(&hub.hub_node_id)
                {
                    hub.hub_alias.clone()
                } else {
                    peer_alias_lookup(&eff_nid)
                };
                let created_utc =
                    chrono::DateTime::<Utc>::from_timestamp(dto.created_epoch_secs, 0);
                let clock_str = created_utc
                    .map(|dt| {
                        dt.with_timezone(&chrono::Local)
                            .format("%H:%M:%S")
                            .to_string()
                    })
                    .unwrap_or_else(|| "--:--:--".to_string());
                let client_lbl = dto
                    .client_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(format_client_display_name);

                nodes.insert(
                    dto.task_id.clone(),
                    ManagedTaskNode {
                        task_id: dto.task_id.clone(),
                        parent_task_id: dto.parent_task_id.clone(),
                        title: dto.title.clone(),
                        status_slug: dto.status.slug().to_string(),
                        cascaded_finish: false,
                        summary: dto.summary.clone(),
                        node_id: eff_nid,
                        node_alias: eff_nalias,
                        workspace_alias: dto.workspace_alias.clone(),
                        subpath: dto.subpath.clone(),
                        read_only: dto.read_only,
                        client_label: client_lbl,
                        recent_touched_files: Vec::new(),
                        latest_clock: SharedString::from(clock_str),
                        latest_utc: created_utc,
                        earliest_utc: created_utc,
                        spawn_index: None,
                        calls: 0,
                        mutations: 0,
                        blocked: 0,
                        total_ms: 0,
                        first_seen_order: next_seed_order,
                        rows: Vec::new(),
                        child_ids: Vec::new(),
                    },
                );
                next_seed_order += 1;
            }
        }

        let mut order_offset = next_seed_order;
        for (row_order, (log_idx, item, client_label)) in all_log_rows.iter().enumerate() {
            let tid_opt = item
                .entry
                .task_id
                .as_deref()
                .or_else(|| item.entry.arguments.get("task_id").and_then(|v| v.as_str()))
                .or_else(|| item.entry.arguments.get("taskId").and_then(|v| v.as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let Some(tid) = tid_opt else {
                continue;
            };
            if dismissed_task_ids.contains(tid) {
                continue;
            }
            order_offset = order_offset.max(next_seed_order);
            let ws_arg = item
                .entry
                .arguments
                .get("workspace")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|raw| {
                    raw.rsplit_once('/')
                        .map(|(_, w)| w.trim())
                        .unwrap_or(raw)
                        .to_string()
                });
            let sub_arg = item
                .entry
                .arguments
                .get("subpath")
                .or_else(|| item.entry.arguments.get("subPath"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let ro_arg = item
                .entry
                .arguments
                .get("read_only")
                .or_else(|| item.entry.arguments.get("readOnly"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let node_entry = nodes
                .entry(tid.to_string())
                .or_insert_with(|| ManagedTaskNode {
                    task_id: tid.to_string(),
                    parent_task_id: item.entry.parent_task_id.clone(),
                    title: item
                        .entry
                        .task_title
                        .clone()
                        .unwrap_or_else(|| tid.to_string()),
                    status_slug: "active".to_string(),
                    cascaded_finish: false,
                    summary: None,
                    node_id: item.effective_node_id.clone(),
                    node_alias: peer_alias_lookup(&item.effective_node_id),
                    workspace_alias: ws_arg.clone().unwrap_or_default(),
                    subpath: sub_arg.clone(),
                    read_only: ro_arg,
                    client_label: Some(client_label.clone()),
                    recent_touched_files: Vec::new(),
                    latest_clock: item.clock_time.clone(),
                    latest_utc: item.parsed_utc,
                    earliest_utc: item.parsed_utc,
                    spawn_index: None,
                    calls: 0,
                    mutations: 0,
                    blocked: 0,
                    total_ms: 0,
                    first_seen_order: order_offset + row_order,
                    rows: Vec::new(),
                    child_ids: Vec::new(),
                });

            if node_entry.parent_task_id.is_none() && item.entry.parent_task_id.is_some() {
                node_entry.parent_task_id = item.entry.parent_task_id.clone();
            }
            if (node_entry.title == node_entry.task_id || node_entry.title.is_empty())
                && let Some(ref title) = item.entry.task_title
                && !title.trim().is_empty()
            {
                node_entry.title = title.clone();
            }
            if node_entry.workspace_alias.is_empty()
                && let Some(ws_name) = ws_arg
            {
                node_entry.workspace_alias = ws_name;
            }
            if node_entry.subpath.is_none()
                && let Some(sp_name) = sub_arg
            {
                node_entry.subpath = Some(sp_name);
            }
            if node_entry.client_label.is_none() && !client_label.is_empty() {
                node_entry.client_label = Some(client_label.clone());
            }
            if ro_arg && !node_entry.read_only {
                node_entry.read_only = true;
            }
            if let Some(ts) = item.parsed_utc {
                if node_entry.latest_utc.is_none_or(|cur| ts > cur) {
                    node_entry.latest_utc = Some(ts);
                    node_entry.latest_clock = item.clock_time.clone();
                }
                if node_entry.earliest_utc.is_none_or(|cur| ts < cur) {
                    node_entry.earliest_utc = Some(ts);
                }
            }
            if item.is_mutation
                && let Some(path_str) = item
                    .entry
                    .arguments
                    .get("path")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                && !node_entry
                    .recent_touched_files
                    .iter()
                    .any(|p| p == path_str)
                && node_entry.recent_touched_files.len() < 8
            {
                node_entry.recent_touched_files.push(path_str.to_string());
            }

            if item.entry.tool == "finish_task" && !item.is_blocked {
                let st = item
                    .entry
                    .arguments
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("completed")
                    .to_ascii_lowercase();
                if node_entry.status_slug == "active" {
                    node_entry.status_slug = st;
                }
                if item
                    .entry
                    .arguments
                    .get("cascade")
                    .and_then(|v| v.as_bool())
                    == Some(true)
                {
                    node_entry.cascaded_finish = true;
                }
                if node_entry.summary.is_none()
                    && let Some(sum) = item.entry.arguments.get("summary").and_then(|v| v.as_str())
                    && !sum.trim().is_empty()
                {
                    node_entry.summary = Some(sum.trim().to_string());
                }
            }

            node_entry.calls += 1;
            if item.is_mutation {
                node_entry.mutations += 1;
            }
            if item.is_blocked {
                node_entry.blocked += 1;
            }
            node_entry.total_ms = node_entry.total_ms.saturating_add(item.entry.duration_ms);
            node_entry
                .rows
                .push((*log_idx, std::sync::Arc::clone(item), client_label.clone()));

            // Pre-seed batch `spawned_subtasks` from historical `start_task` logs when evicted from memory
            if item.entry.tool == "start_task"
                && !item.is_blocked
                && let Some(spawned) = item
                    .entry
                    .arguments
                    .get("spawned_subtasks")
                    .and_then(|v| v.as_array())
            {
                let parent_id_owned = tid.to_string();
                let parent_clock = item.clock_time.clone();
                let parent_utc = item.parsed_utc;
                let parent_nid = item.effective_node_id.clone();
                let parent_nalias = peer_alias_lookup(&parent_nid);
                let parent_ws = node_entry.workspace_alias.clone();
                let parent_client = node_entry.client_label.clone();

                for (sub_idx, sub_val) in spawned.iter().enumerate() {
                    let Some(sub_tid) = sub_val
                        .get("task_id")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    if dismissed_task_ids.contains(sub_tid) {
                        continue;
                    }
                    let sub_title = sub_val
                        .get("title")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(sub_tid);
                    let sub_subpath = sub_val
                        .get("subpath")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from);
                    let sub_entry =
                        nodes
                            .entry(sub_tid.to_string())
                            .or_insert_with(|| ManagedTaskNode {
                                task_id: sub_tid.to_string(),
                                parent_task_id: Some(parent_id_owned.clone()),
                                title: sub_title.to_string(),
                                status_slug: "active".to_string(),
                                cascaded_finish: false,
                                summary: None,
                                node_id: parent_nid.clone(),
                                node_alias: parent_nalias.clone(),
                                workspace_alias: parent_ws.clone(),
                                subpath: sub_subpath.clone(),
                                read_only: false,
                                client_label: parent_client.clone(),
                                recent_touched_files: Vec::new(),
                                latest_clock: parent_clock.clone(),
                                latest_utc: parent_utc,
                                earliest_utc: parent_utc,
                                spawn_index: Some(sub_idx),
                                calls: 0,
                                mutations: 0,
                                blocked: 0,
                                total_ms: 0,
                                first_seen_order: order_offset + row_order,
                                rows: Vec::new(),
                                child_ids: Vec::new(),
                            });
                    if sub_entry.parent_task_id.is_none() {
                        sub_entry.parent_task_id = Some(parent_id_owned.clone());
                    }
                    if sub_entry.spawn_index.is_none() {
                        sub_entry.spawn_index = Some(sub_idx);
                    }
                    if sub_entry.title == sub_entry.task_id {
                        sub_entry.title = sub_title.to_string();
                    }
                }
            }
        }

        // For live tasks whose rows might have been rotated out of logs, preserve `rec.call_count` floor
        for rec in &live_tasks {
            if let Some(n) = nodes.get_mut(&rec.task_id) {
                n.calls = n.calls.max(rec.call_count as usize);
            }
        }

        // 2. Link parent <-> child hierarchy and propagate `finish_task(cascade: true)` transitively
        struct ChildLinkSeed {
            cid: String,
            pid: String,
            order_idx: usize,
            clock: SharedString,
            utc_opt: Option<DateTime<Utc>>,
            nid: String,
            nalias: String,
        }

        let child_links: Vec<ChildLinkSeed> = nodes
            .values()
            .filter_map(|n| {
                n.parent_task_id.as_ref().map(|pid| ChildLinkSeed {
                    cid: n.task_id.clone(),
                    pid: pid.clone(),
                    order_idx: n.first_seen_order,
                    clock: n.latest_clock.clone(),
                    utc_opt: n.latest_utc,
                    nid: n.node_id.clone(),
                    nalias: n.node_alias.clone(),
                })
            })
            .collect();

        for link in child_links {
            if link.cid == link.pid || dismissed_task_ids.contains(&link.pid) {
                continue;
            }
            let parent = nodes
                .entry(link.pid.clone())
                .or_insert_with(|| ManagedTaskNode {
                    task_id: link.pid.clone(),
                    parent_task_id: None,
                    title: link.pid.clone(),
                    status_slug: "active".to_string(),
                    cascaded_finish: false,
                    summary: None,
                    node_id: link.nid,
                    node_alias: link.nalias,
                    workspace_alias: String::new(),
                    subpath: None,
                    read_only: false,
                    client_label: None,
                    recent_touched_files: Vec::new(),
                    latest_clock: link.clock,
                    latest_utc: link.utc_opt,
                    earliest_utc: link.utc_opt,
                    spawn_index: None,
                    calls: 0,
                    mutations: 0,
                    blocked: 0,
                    total_ms: 0,
                    first_seen_order: link.order_idx,
                    rows: Vec::new(),
                    child_ids: Vec::new(),
                });
            if link.order_idx < parent.first_seen_order {
                parent.first_seen_order = link.order_idx;
            }
            if !parent.child_ids.contains(&link.cid) {
                parent.child_ids.push(link.cid);
            }
        }

        let mut cascade_queue: std::collections::VecDeque<(String, String)> = nodes
            .values()
            .filter(|n| n.cascaded_finish && n.status_slug != "active")
            .map(|n| (n.task_id.clone(), n.status_slug.clone()))
            .collect();
        let mut cascade_visited: std::collections::HashSet<String> =
            cascade_queue.iter().map(|(id, _)| id.clone()).collect();
        while let Some((cur_id, inherited_status)) = cascade_queue.pop_front() {
            let children = nodes
                .get(&cur_id)
                .map(|n| n.child_ids.clone())
                .unwrap_or_default();
            for cid in children {
                if let Some(child) = nodes.get_mut(&cid) {
                    let next_status = if child.status_slug == "active" {
                        child.status_slug = inherited_status.clone();
                        inherited_status.clone()
                    } else {
                        child.status_slug.clone()
                    };
                    if cascade_visited.insert(cid.clone()) {
                        cascade_queue.push_back((cid, next_status));
                    }
                }
            }
        }

        // 3. Filter matching tasks (pulling ancestors/descendants so root tasks carry complete subtask trees)
        let now_utc = Utc::now();
        let idle_mins_for = |n: &ManagedTaskNode| -> Option<u64> {
            if n.status_slug != "active" {
                return None;
            }
            let last_ts = n.latest_utc.or(n.earliest_utc)?;
            let mins = (now_utc - last_ts).num_minutes();
            (mins >= 10).then_some(mins as u64)
        };

        let matches_predicates = |n: &ManagedTaskNode| -> bool {
            if !task_node_scope.matches(&n.node_id) {
                return false;
            }
            let is_stale_active = idle_mins_for(n).is_some();
            let status_ok = match task_status_filter {
                TaskStatusFilter::All => true,
                TaskStatusFilter::Active => n.status_slug == "active",
                TaskStatusFilter::Completed => n.status_slug == "completed",
                TaskStatusFilter::Issues => {
                    is_stale_active
                        || matches!(
                            n.status_slug.as_str(),
                            "failed" | "cancelled" | "canceled" | "expired"
                        )
                }
            };
            if !status_ok {
                return false;
            }
            if task_search_raw.is_empty() {
                return true;
            }
            n.task_id.to_lowercase().contains(&task_search_raw)
                || n.title.to_lowercase().contains(&task_search_raw)
                || n.workspace_alias.to_lowercase().contains(&task_search_raw)
                || n.subpath
                    .as_deref()
                    .is_some_and(|sp| sp.to_lowercase().contains(&task_search_raw))
                || n.node_alias.to_lowercase().contains(&task_search_raw)
                || n.client_label
                    .as_deref()
                    .is_some_and(|c| c.to_lowercase().contains(&task_search_raw))
                || n.summary
                    .as_deref()
                    .is_some_and(|s| s.to_lowercase().contains(&task_search_raw))
                || n.recent_touched_files
                    .iter()
                    .any(|f| f.to_lowercase().contains(&task_search_raw))
        };

        let direct_matches: std::collections::HashSet<String> = nodes
            .values()
            .filter(|n| matches_predicates(n))
            .map(|n| n.task_id.clone())
            .collect();

        let mut visible_ids = direct_matches.clone();
        // Pull ancestors of matching subtasks so tree context is preserved
        for mid in &direct_matches {
            let mut cur_parent = nodes.get(mid).and_then(|n| n.parent_task_id.clone());
            let mut hops = 0usize;
            while let Some(pid) = cur_parent {
                if hops > 16 || !nodes.contains_key(&pid) {
                    break;
                }
                visible_ids.insert(pid.clone());
                cur_parent = nodes.get(&pid).and_then(|p| p.parent_task_id.clone());
                hops += 1;
            }
        }
        // Always include descendants of visible root tasks so the right detail workbench shows all subtasks
        {
            let mut desc_queue: std::collections::VecDeque<String> =
                visible_ids.iter().cloned().collect();
            while let Some(cur) = desc_queue.pop_front() {
                if let Some(n) = nodes.get(&cur) {
                    for cid in &n.child_ids {
                        if visible_ids.insert(cid.clone()) {
                            desc_queue.push_back(cid.clone());
                        }
                    }
                }
            }
        }

        let first_seen_map: std::collections::HashMap<String, usize> = nodes
            .iter()
            .map(|(k, n)| (k.clone(), n.first_seen_order))
            .collect();
        let child_sort_meta: std::collections::HashMap<
            String,
            (Option<usize>, Option<DateTime<Utc>>),
        > = nodes
            .iter()
            .map(|(k, n)| (k.clone(), (n.spawn_index, n.earliest_utc)))
            .collect();
        for n in nodes.values_mut() {
            n.child_ids.sort_by(|a, b| {
                let (sa, ea) = child_sort_meta.get(a).copied().unwrap_or((None, None));
                let (sb, eb) = child_sort_meta.get(b).copied().unwrap_or((None, None));
                match (sa, sb) {
                    (Some(ia), Some(ib)) => ia.cmp(&ib),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                }
                .then_with(|| match (ea, eb) {
                    (Some(ta), Some(tb)) => ta.cmp(&tb),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                })
                .then_with(|| a.cmp(b))
            });
        }

        let mut root_ids: Vec<String> = visible_ids
            .iter()
            .filter(|id| {
                nodes.get(*id).is_some_and(|n| {
                    n.parent_task_id
                        .as_ref()
                        .is_none_or(|pid| pid == &n.task_id || !visible_ids.contains(pid))
                })
            })
            .cloned()
            .collect();
        root_ids.sort_by(|a, b| {
            let aa = nodes.get(a).is_some_and(|n| n.status_slug == "active");
            let ab = nodes.get(b).is_some_and(|n| n.status_slug == "active");
            ab.cmp(&aa)
                .then_with(|| {
                    let ua = nodes.get(a).and_then(|x| x.latest_utc);
                    let ub = nodes.get(b).and_then(|x| x.latest_utc);
                    ub.cmp(&ua)
                })
                .then_with(|| {
                    first_seen_map
                        .get(a)
                        .copied()
                        .unwrap_or(usize::MAX)
                        .cmp(&first_seen_map.get(b).copied().unwrap_or(usize::MAX))
                })
                .then_with(|| a.cmp(b))
        });

        let finished_task_ids: Vec<String> = {
            let mut ids: Vec<String> = nodes
                .values()
                .filter(|n| {
                    if n.status_slug == "active" {
                        return false;
                    }
                    // Only clear terminal tasks whose parent isn't still active, or subtasks whose parent is also terminal
                    n.parent_task_id
                        .as_ref()
                        .and_then(|pid| nodes.get(pid))
                        .is_none_or(|p| p.status_slug != "active")
                })
                .map(|n| n.task_id.clone())
                .collect();
            ids.sort();
            ids
        };

        // 4. Toolbar: Search + Status Filter Pills + Expand/Collapse + Clear Finished + Refresh
        let radius = if wide { 15.0 } else { 18.0 };
        let status_filter_idx = match task_status_filter {
            TaskStatusFilter::All => 0,
            TaskStatusFilter::Active => 1,
            TaskStatusFilter::Completed => 2,
            TaskStatusFilter::Issues => 3,
        };
        let status_filter_pills = [
            ("tsk_flt_all", tr.tasks_filter_all, TaskStatusFilter::All),
            (
                "tsk_flt_act",
                tr.tasks_filter_active,
                TaskStatusFilter::Active,
            ),
            (
                "tsk_flt_done",
                tr.tasks_filter_completed,
                TaskStatusFilter::Completed,
            ),
            (
                "tsk_flt_err",
                tr.tasks_filter_issues,
                TaskStatusFilter::Issues,
            ),
        ]
        .into_iter()
        .map(|(id, label, flt)| {
            render_pill_item(
                t,
                id,
                label,
                task_status_filter == flt,
                None,
                9.0,
                6.0,
                12.0,
                cx.listener(move |this, _, _, cx| {
                    this.app.lock().expect("app lock").task_status_filter = flt;
                    cx.notify();
                }),
            )
        })
        .collect();
        let status_pills_track = render_sliding_pill_group(
            t,
            "tasks_status_filter_slot",
            status_filter_idx,
            status_filter_pills,
        );

        let toolbar_btn_size = if wide {
            ButtonSize::Normal
        } else {
            ButtonSize::Small
        };

        let clear_finished_btn = (!finished_task_ids.is_empty()).then(|| {
            let ids_to_clear = finished_task_ids.clone();
            waldo_button(
                "tasks-clear-finished-btn",
                t,
                tr.tasks_btn_clear_finished,
                ButtonVariant::Outline,
                toolbar_btn_size,
                Some(IconName::Trash),
                false,
                false,
                None,
                cx.listener(move |this, _, _, cx| {
                    this.app
                        .lock()
                        .expect("app lock")
                        .clear_finished_tasks_from_gui(ids_to_clear.clone());
                    cx.notify();
                }),
            )
        });

        let refresh_btn = waldo_button_with_spinner(
            "tasks-refresh-btn",
            t,
            tr.btn_refresh,
            ButtonVariant::Outline,
            toolbar_btn_size,
            Some(IconName::Refresh),
            syncing_remote,
            false,
            syncing_remote,
            syncing_remote.then(|| tr.logs_syncing_remote_badge.into()),
            cx.listener(|this, _, _, cx| {
                let mut g = this.app.lock().expect("app lock");
                let lang = g.language;
                match g.request_log_reload() {
                    Some(count) => g.show_toast(lang.fmt_synced_logs_toast(count)),
                    None => g.show_toast(lang.tr().toast_syncing_logs),
                }
                drop(g);
                cx.notify();
            }),
        );

        let toolbar: AnyElement = if wide {
            div()
                .w_full()
                .gap(px(10.0))
                .flex()
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(self.task_search_input.clone()),
                )
                .child(div().w(px(272.0)).flex_none().child(status_pills_track))
                .when_some(clear_finished_btn, |row, btn| row.child(btn))
                .child(refresh_btn)
                .into_any_element()
        } else {
            div()
                .w_full()
                .gap(px(10.0))
                .flex()
                .flex_col()
                .child(self.task_search_input.clone())
                .child(status_pills_track)
                .child(
                    div()
                        .w_full()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_end()
                        .gap(px(8.0))
                        .when_some(clear_finished_btn, |row, btn| row.child(btn))
                        .child(refresh_btn),
                )
                .into_any_element()
        };

        let node_scope_bar: Option<AnyElement> = (!peer_scopes.is_empty()).then(|| {
            let local_chip_label = if local_node_alias.trim().is_empty() {
                tr.logs_scope_local_node.to_string()
            } else {
                format!("{} ({})", tr.logs_scope_local_node, local_node_alias.trim())
            };
            let mk_scope_chip = |chip_id: ElementId,
                                 label: String,
                                 active: bool,
                                 online_dot: Option<bool>,
                                 target_scope: AuditNodeScope,
                                 cx: &mut Context<Self>|
             -> AnyElement {
                let bg = if active { t.selection } else { t.panel };
                let bd = if active { t.accent } else { t.border };
                let fg = if active { t.accent } else { t.muted };
                div()
                    .id(chip_id)
                    .px(px(10.0))
                    .py(px(5.0))
                    .rounded(px(8.0))
                    .bg(bg)
                    .border_1()
                    .border_color(bd.to_hsla())
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let mut g = this.app.lock().expect("app lock");
                        g.task_node_scope = target_scope.clone();
                        if !matches!(g.task_node_scope, AuditNodeScope::Local) {
                            g.maybe_auto_sync_remote_logs();
                        }
                        drop(g);
                        cx.notify();
                    }))
                    .when_some(online_dot, |row, is_online| {
                        row.child(render_status_dot(
                            if is_online { t.success } else { t.muted },
                            None,
                            is_online,
                        ))
                    })
                    .child(
                        div()
                            .text_size(px(12.0))
                            .font_weight(if active {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::MEDIUM
                            })
                            .text_color(fg.to_hsla())
                            .child(label),
                    )
                    .into_any_element()
            };

            let mut chips: Vec<AnyElement> = Vec::with_capacity(peer_scopes.len() + 2);
            chips.push(mk_scope_chip(
                "tasks-node-scope-all".into(),
                tr.logs_scope_all_nodes.to_string(),
                task_node_scope == AuditNodeScope::All,
                None,
                AuditNodeScope::All,
                cx,
            ));
            chips.push(mk_scope_chip(
                "tasks-node-scope-local".into(),
                local_chip_label,
                task_node_scope == AuditNodeScope::Local,
                Some(true),
                AuditNodeScope::Local,
                cx,
            ));
            for (idx, (p_nid, p_alias, p_online)) in peer_scopes.into_iter().enumerate() {
                let is_active = matches!(
                    &task_node_scope,
                    AuditNodeScope::Peer(cur) if cur.eq_ignore_ascii_case(&p_nid)
                );
                chips.push(mk_scope_chip(
                    ("tasks-node-scope-peer", idx).into(),
                    p_alias,
                    is_active,
                    Some(p_online),
                    AuditNodeScope::Peer(p_nid),
                    cx,
                ));
            }

            div()
                .w_full()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(7.0))
                .children(chips)
                .into_any_element()
        });

        // 7. Clean minimal empty state (1-line message, matching Activity Logs) or Disabled CTA
        if visible_ids.is_empty() {
            let show_disabled_cta = !task_tracking_mode.is_enabled() && nodes.is_empty();
            let is_filtered = !task_search_raw.is_empty()
                || task_status_filter != TaskStatusFilter::All
                || task_node_scope != AuditNodeScope::All;
            let empty_card = if show_disabled_cta {
                surface_card(
                    t,
                    radius,
                    t.border,
                    div()
                        .w_full()
                        .py(px(40.0))
                        .px(px(28.0))
                        .gap(px(8.0))
                        .flex()
                        .flex_col()
                        .items_center()
                        .child(
                            div()
                                .text_size(px(14.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(t.text.to_hsla())
                                .child(tr.tasks_disabled_title),
                        )
                        .child(
                            div()
                                .max_w(px(420.0))
                                .text_align(TextAlign::Center)
                                .text_size(px(12.5))
                                .text_color(t.muted.to_hsla())
                                .child(tr.tasks_disabled_sub),
                        )
                        .child(div().pt(px(4.0)).child(waldo_button(
                            "tasks-enable-optional-cta",
                            t,
                            tr.tasks_btn_enable_optional,
                            ButtonVariant::Primary,
                            ButtonSize::Small,
                            Some(IconName::Check),
                            false,
                            false,
                            None,
                            cx.listener(|this, _, _, cx| {
                                this.app
                                    .lock()
                                    .expect("app lock")
                                    .set_task_tracking_mode(TaskTrackingMode::Optional);
                                cx.notify();
                            }),
                        ))),
                )
            } else {
                let empty_text = if is_filtered {
                    tr.tasks_empty_sub
                } else {
                    tr.tasks_empty_title
                };
                surface_card(
                    t,
                    radius,
                    t.border,
                    div()
                        .w_full()
                        .py(px(40.0))
                        .px(px(20.0))
                        .flex()
                        .justify_center()
                        .child(
                            div()
                                .text_size(px(13.0))
                                .text_color(t.muted.to_hsla())
                                .child(empty_text),
                        ),
                )
            };

            return div()
                .w_full()
                .gap(px(14.0))
                .flex()
                .flex_col()
                .child(toolbar)
                .when_some(node_scope_bar, |col, bar| col.child(bar))
                .child(empty_card);
        }

        // 8. Master-Detail Workbench (Scheme A · Perch Suite §7.2 Master-Detail Studio Pattern)
        let collect_subtree_ids = |start_id: &str| -> Vec<String> {
            let mut out = Vec::new();
            let mut seen = std::collections::HashSet::new();
            let mut queue = std::collections::VecDeque::new();
            if seen.insert(start_id.to_string()) {
                queue.push_back(start_id.to_string());
            }
            while let Some(cur) = queue.pop_front() {
                out.push(cur.clone());
                if let Some(n) = nodes.get(&cur) {
                    for cid in &n.child_ids {
                        if seen.insert(cid.clone()) {
                            queue.push_back(cid.clone());
                        }
                    }
                }
            }
            out
        };

        // Ensure cyclic / parentless edge cases still appear as selectable roots
        if root_ids.is_empty() {
            let mut fallback_roots: Vec<String> = visible_ids.iter().cloned().collect();
            fallback_roots.sort_by(|a, b| {
                first_seen_map
                    .get(a)
                    .copied()
                    .unwrap_or(usize::MAX)
                    .cmp(&first_seen_map.get(b).copied().unwrap_or(usize::MAX))
                    .then_with(|| a.cmp(b))
            });
            if let Some(first) = fallback_roots.first() {
                root_ids.push(first.clone());
            }
        }

        // Resolve currently selected root task (resolving upward if `selected_task_id` points to a subtask)
        let resolve_root_for = |tid: &str| -> Option<String> {
            if root_ids.iter().any(|r| r == tid) {
                return Some(tid.to_string());
            }
            let mut cur = nodes.get(tid)?.parent_task_id.clone();
            let mut hops = 0usize;
            while let Some(pid) = cur {
                if root_ids.iter().any(|r| r == &pid) {
                    return Some(pid);
                }
                if hops > 16 {
                    break;
                }
                cur = nodes.get(&pid).and_then(|n| n.parent_task_id.clone());
                hops += 1;
            }
            None
        };

        let active_root_id: String = selected_task_id
            .as_deref()
            .and_then(resolve_root_for)
            .unwrap_or_else(|| root_ids[0].clone());

        let format_elapsed_ms = |ms: u128| -> String {
            if ms < 1_000 {
                format!("{ms} ms")
            } else if ms < 60_000 {
                format!("{:.1}s", (ms as f64) / 1000.0)
            } else {
                let secs = ms / 1_000;
                format!("{}m {}s", secs / 60, secs % 60)
            }
        };

        let hover_row_bg = theme_color(
            t,
            Color::hex(0x09090b).alpha(0.03),
            Color::hex(0xffffff).alpha(0.035),
        );

        // 8A. Left Master List (Strictly 2-line root items, zero jagged nested indentation)
        let mut master_rows: Vec<AnyElement> = Vec::with_capacity(root_ids.len());
        for rid in &root_ids {
            let Some(rnode) = nodes.get(rid) else {
                continue;
            };
            let is_selected = rid == &active_root_id;
            let subtree_ids = collect_subtree_ids(&rnode.task_id);
            let stale_mins = idle_mins_for(rnode);
            let is_live_active = rnode.status_slug == "active" && stale_mins.is_none();

            let dot_color = if stale_mins.is_some() {
                t.warning
            } else {
                match rnode.status_slug.as_str() {
                    "completed" => t.success,
                    "failed" => t.danger,
                    "cancelled" | "canceled" => t.warning,
                    "expired" => t.muted,
                    _ => t.accent,
                }
            };

            let base_scope_label = match (
                rnode.node_alias.trim().is_empty(),
                rnode.workspace_alias.trim().is_empty(),
            ) {
                (false, false) => format!("{}/{}", rnode.node_alias, rnode.workspace_alias),
                (false, true) => rnode.node_alias.clone(),
                (true, false) => rnode.workspace_alias.clone(),
                (true, true) => String::new(),
            };
            let scope_label = match rnode.subpath.as_deref() {
                Some(sp) if !base_scope_label.is_empty() => format!("{base_scope_label}:{sp}"),
                Some(sp) => sp.to_string(),
                None => base_scope_label,
            };
            let mut sub_line_parts: Vec<String> = Vec::with_capacity(2);
            if !scope_label.is_empty() {
                sub_line_parts.push(scope_label);
            }
            if let Some(ref cl) = rnode.client_label
                && !cl.is_empty()
            {
                sub_line_parts.push(cl.clone());
            }
            let sub_line_left = if sub_line_parts.is_empty() {
                lang.fmt_task_group_stats(rnode.calls, rnode.mutations, 0, rnode.total_ms)
            } else {
                sub_line_parts.join(" · ")
            };

            let direct_children: Vec<&ManagedTaskNode> = rnode
                .child_ids
                .iter()
                .filter_map(|cid| nodes.get(cid))
                .collect();
            let total_subs = direct_children.len();
            let done_subs = direct_children
                .iter()
                .filter(|c| c.status_slug != "active")
                .count();

            let row_bg = if is_selected {
                t.selection
            } else {
                Color::TRANSPARENT
            };
            let row_bd = if is_selected {
                t.accent.alpha(0.38)
            } else {
                Color::TRANSPARENT
            };
            let rid_for_select = rnode.task_id.clone();
            let del_id = SharedString::from(format!("tasks-master-del-{}", rnode.task_id));

            master_rows.push(
                div()
                    .id(SharedString::from(format!(
                        "tasks-master-row-{}",
                        rnode.task_id
                    )))
                    .w_full()
                    .px(ui_length(12.0))
                    .py(ui_length(10.0))
                    .rounded(ui_length(11.0))
                    .bg(row_bg)
                    .border_1()
                    .border_color(row_bd.to_hsla())
                    .cursor_pointer()
                    .when(!is_selected, |d| d.hover(move |s| s.bg(hover_row_bg)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.app
                            .lock()
                            .expect("app lock")
                            .select_managed_task(&rid_for_select);
                        cx.notify();
                    }))
                    .flex()
                    .flex_col()
                    .gap(ui_length(4.5))
                    // Line 1: Status dot + Human title + Quick delete button
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(ui_length(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .gap(ui_length(8.0))
                                    .child(render_status_dot(dot_color, pulse, is_live_active))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_size(ui_length(13.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.text.to_hsla())
                                            .truncate()
                                            .child(rnode.title.clone()),
                                    ),
                            )
                            .child(waldo_button(
                                del_id,
                                t,
                                tr.tasks_tip_delete,
                                ButtonVariant::Ghost,
                                ButtonSize::Small,
                                Some(IconName::Trash),
                                true,
                                false,
                                Some(tr.tasks_tip_delete.into()),
                                cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.app
                                        .lock()
                                        .expect("app lock")
                                        .delete_task_records_from_gui(subtree_ids.clone());
                                    cx.notify();
                                }),
                            )),
                    )
                    // Line 2: Scope · Client + Right progress/stale badge & timestamp
                    .child(
                        div()
                            .w_full()
                            .pl(ui_length(16.0))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(ui_length(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(ui_length(11.5))
                                    .text_color(t.muted.to_hsla())
                                    .truncate()
                                    .child(sub_line_left),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .flex()
                                    .items_center()
                                    .gap(ui_length(6.0))
                                    .when(stale_mins.is_some(), |row| {
                                        row.child(
                                            div()
                                                .px(ui_length(5.5))
                                                .py(ui_length(1.0))
                                                .rounded(ui_length(5.0))
                                                .bg(t.warning.alpha(0.15))
                                                .text_size(ui_length(10.5))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(t.warning.to_hsla())
                                                .child(tr.tasks_badge_stuck_short),
                                        )
                                    })
                                    .when(stale_mins.is_none() && total_subs > 0, |row| {
                                        row.child(
                                            div()
                                                .px(ui_length(5.5))
                                                .py(ui_length(1.0))
                                                .rounded(ui_length(5.0))
                                                .bg(t.panel)
                                                .border_1()
                                                .border_color(t.border_subtle.to_hsla())
                                                .font_family("monospace")
                                                .text_size(ui_length(10.5))
                                                .text_color(t.muted.to_hsla())
                                                .child(format!("{done_subs}/{total_subs}")),
                                        )
                                    })
                                    .child(
                                        div()
                                            .font_family("monospace")
                                            .text_size(ui_length(11.0))
                                            .text_color(t.subtle_text.to_hsla())
                                            .child(rnode.latest_clock.clone()),
                                    ),
                            ),
                    )
                    .into_any_element(),
            );
        }

        let master_card = surface_card(
            t,
            radius,
            t.border,
            div()
                .w_full()
                .p(ui_length(10.0))
                .gap(ui_length(4.0))
                .flex()
                .flex_col()
                .child(
                    div()
                        .w_full()
                        .px(ui_length(8.0))
                        .py(ui_length(4.0))
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(ui_length(11.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(t.subtle_text.to_hsla())
                                .child(lang.fmt_task_list_count(root_ids.len())),
                        )
                        .child(
                            div()
                                .text_size(ui_length(11.0))
                                .text_color(t.subtle_text.to_hsla())
                                .child(tr.tasks_master_hint_select),
                        ),
                )
                .children(master_rows),
        );

        // 8B. Right Detail Workbench (Aggregated KPIs, Ordered Subtasks, Touched Files & Progressive Logs)
        let render_compact_log_well =
            |log_rows: &[(usize, std::sync::Arc<CachedLogItem>, String)],
             well_key: &str,
             cx: &mut Context<Self>|
             -> AnyElement {
                if log_rows.is_empty() {
                    return div()
                        .w_full()
                        .px(ui_length(14.0))
                        .py(ui_length(10.0))
                        .rounded(ui_length(10.0))
                        .bg(t.console_bg)
                        .border_1()
                        .border_color(t.border_subtle.to_hsla())
                        .text_size(ui_length(12.0))
                        .text_color(t.subtle_text.to_hsla())
                        .child(tr.tasks_no_calls_yet)
                        .into_any_element();
                }

                let tool_fg = theme_color(t, Color::hex(0x2f5e3e), Color::hex(0x6ed7b0));
                let items: Vec<AnyElement> = log_rows
                    .iter()
                    .enumerate()
                    .map(|(r_idx, (log_idx, item, _))| {
                        let item_for_click = std::sync::Arc::clone(item);
                        let (res_txt, res_fg) = if item.is_blocked {
                            if item.entry.status == "denied" {
                                (tr.status_denied.to_string(), t.warning)
                            } else {
                                (tr.status_error.to_string(), t.danger)
                            }
                        } else {
                            (format!("{} ms", item.entry.duration_ms), t.muted)
                        };

                        div()
                            .id(SharedString::from(format!(
                                "task-wb-log-{well_key}-{log_idx}"
                            )))
                            .w_full()
                            .px(ui_length(13.0))
                            .py(ui_length(8.0))
                            .when(r_idx > 0, |d| {
                                d.border_t_1().border_color(t.border_subtle.to_hsla())
                            })
                            .gap(ui_length(10.0))
                            .flex()
                            .items_center()
                            .cursor_pointer()
                            .hover(move |s| s.bg(hover_row_bg))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let mut g = this.app.lock().expect("app lock");
                                g.inspect_log_entry(&item_for_click.entry);
                                g.open_dialog(ActiveDialog::LogDetail);
                                drop(g);
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .w(ui_length(82.0))
                                    .flex_none()
                                    .font_family("monospace")
                                    .text_size(ui_length(12.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(tool_fg.to_hsla())
                                    .truncate()
                                    .child(item.tool_label.clone()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .font_family("monospace")
                                    .text_size(ui_length(12.0))
                                    .text_color(t.text.alpha(0.92).to_hsla())
                                    .truncate()
                                    .child(item.table_target.clone()),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .font_family("monospace")
                                    .text_size(ui_length(11.5))
                                    .text_color(res_fg.to_hsla())
                                    .child(res_txt),
                            )
                            .child(
                                div()
                                    .w(ui_length(62.0))
                                    .flex_none()
                                    .text_align(TextAlign::Right)
                                    .font_family("monospace")
                                    .text_size(ui_length(11.0))
                                    .text_color(t.subtle_text.to_hsla())
                                    .child(item.clock_time.clone()),
                            )
                            .into_any_element()
                    })
                    .collect();

                div()
                    .w_full()
                    .rounded(ui_length(10.0))
                    .bg(t.console_bg)
                    .border_1()
                    .border_color(t.border_subtle.to_hsla())
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .children(items)
                    .into_any_element()
            };

        let detail_card: AnyElement = if let Some(sel_root) = nodes.get(&active_root_id) {
            let subtree_ids = collect_subtree_ids(&sel_root.task_id);
            let mut agg_calls = 0usize;
            let mut agg_mutations = 0usize;
            let mut agg_blocked = 0usize;
            let mut agg_ms = 0u128;
            let mut agg_files: Vec<String> = Vec::new();
            for sid in &subtree_ids {
                if let Some(sn) = nodes.get(sid) {
                    agg_calls += sn.calls;
                    agg_mutations += sn.mutations;
                    agg_blocked += sn.blocked;
                    agg_ms = agg_ms.saturating_add(sn.total_ms);
                    for fp in &sn.recent_touched_files {
                        if !agg_files.iter().any(|existing| existing == fp) && agg_files.len() < 12
                        {
                            agg_files.push(fp.clone());
                        }
                    }
                }
            }

            let stale_mins = idle_mins_for(sel_root);
            let is_live_active = sel_root.status_slug == "active" && stale_mins.is_none();
            let (status_label, status_fg, status_bg) = match sel_root.status_slug.as_str() {
                "completed" => (tr.task_status_completed, t.success, t.success.alpha(0.14)),
                "failed" => (tr.task_status_failed, t.danger, t.danger.alpha(0.14)),
                "cancelled" | "canceled" => {
                    (tr.task_status_cancelled, t.warning, t.warning.alpha(0.14))
                }
                "expired" => (tr.task_status_expired, t.muted, t.border.alpha(0.45)),
                _ if stale_mins.is_some() => {
                    (tr.tasks_badge_stuck_short, t.warning, t.warning.alpha(0.15))
                }
                _ => (tr.task_status_active, t.accent, t.accent.alpha(0.14)),
            };

            let base_scope_badge = match (
                sel_root.node_alias.trim().is_empty(),
                sel_root.workspace_alias.trim().is_empty(),
            ) {
                (false, false) => format!("{} / {}", sel_root.node_alias, sel_root.workspace_alias),
                (false, true) => sel_root.node_alias.clone(),
                (true, false) => sel_root.workspace_alias.clone(),
                (true, true) => String::new(),
            };
            let scope_badge = match sel_root.subpath.as_deref() {
                Some(sp) if !base_scope_badge.is_empty() => format!("{base_scope_badge} · {sp}/"),
                Some(sp) => format!("{sp}/"),
                None => base_scope_badge,
            };

            // Flatten descendants in deterministic DFS order under `sel_root`
            let mut ordered_descendants: Vec<(String, usize)> = Vec::new();
            {
                let mut stack: Vec<(String, usize)> = sel_root
                    .child_ids
                    .iter()
                    .rev()
                    .map(|cid| (cid.clone(), 0usize))
                    .collect();
                let mut visited = std::collections::HashSet::new();
                visited.insert(sel_root.task_id.clone());
                while let Some((cid, depth)) = stack.pop() {
                    if !visited.insert(cid.clone()) {
                        continue;
                    }
                    if let Some(cn) = nodes.get(&cid) {
                        ordered_descendants.push((cid.clone(), depth));
                        for grand in cn.child_ids.iter().rev() {
                            if !visited.contains(grand) {
                                stack.push((grand.clone(), depth + 1));
                            }
                        }
                    }
                }
            }

            let total_subs = ordered_descendants.len();
            let done_subs = ordered_descendants
                .iter()
                .filter(|(cid, _)| nodes.get(cid).is_some_and(|n| n.status_slug != "active"))
                .count();

            // Stale / Force-stopped warning banner
            let stale_banner = stale_mins.map(|mins| {
                let ids_for_stale_del = subtree_ids.clone();
                div()
                    .w_full()
                    .px(ui_length(14.0))
                    .py(ui_length(10.0))
                    .rounded(ui_length(10.0))
                    .bg(t.warning.alpha(0.11))
                    .border_1()
                    .border_color(t.warning.alpha(0.32).to_hsla())
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(ui_length(12.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .gap(ui_length(8.5))
                            .child(svg_icon(IconName::Warning, 15.0, t.warning))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(ui_length(12.0))
                                    .text_color(t.warning.to_hsla())
                                    .child(lang.fmt_task_stuck_idle_notice(mins)),
                            ),
                    )
                    .child(waldo_button(
                        "tasks-detail-remove-stale-btn",
                        t,
                        tr.tasks_btn_remove_stuck,
                        ButtonVariant::Danger,
                        ButtonSize::Small,
                        Some(IconName::Trash),
                        false,
                        false,
                        None,
                        cx.listener(move |this, _, _, cx| {
                            this.app
                                .lock()
                                .expect("app lock")
                                .delete_task_records_from_gui(ids_for_stale_del.clone());
                            cx.notify();
                        }),
                    ))
                    .into_any_element()
            });

            // Header: Status capsule + Scope chip + Client + Title + Delete button
            let ids_for_hdr_del = subtree_ids.clone();
            let detail_header = div()
                .w_full()
                .flex()
                .items_start()
                .justify_between()
                .gap(ui_length(12.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(ui_length(7.0))
                        .child(
                            div()
                                .w_full()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap(ui_length(8.0))
                                .child(
                                    div()
                                        .px(ui_length(9.0))
                                        .py(ui_length(2.5))
                                        .rounded(px(999.0))
                                        .bg(status_bg)
                                        .flex()
                                        .items_center()
                                        .gap(ui_length(6.0))
                                        .child(render_status_dot(status_fg, pulse, is_live_active))
                                        .child(
                                            div()
                                                .text_size(ui_length(11.5))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(status_fg.to_hsla())
                                                .child(status_label),
                                        ),
                                )
                                .when(!scope_badge.is_empty(), |row| {
                                    row.child(
                                        div()
                                            .px(ui_length(8.0))
                                            .py(ui_length(2.0))
                                            .rounded(ui_length(6.0))
                                            .bg(t.panel)
                                            .border_1()
                                            .border_color(t.border_subtle.to_hsla())
                                            .font_family("monospace")
                                            .text_size(ui_length(11.5))
                                            .text_color(t.muted.to_hsla())
                                            .child(scope_badge),
                                    )
                                })
                                .when(sel_root.read_only, |row| {
                                    row.child(
                                        div()
                                            .px(ui_length(7.0))
                                            .py(ui_length(2.0))
                                            .rounded(ui_length(6.0))
                                            .bg(t.warning.alpha(0.13))
                                            .text_size(ui_length(11.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(t.warning.to_hsla())
                                            .child(tr.tasks_badge_readonly),
                                    )
                                })
                                .when_some(
                                    sel_root.client_label.clone().filter(|s| !s.is_empty()),
                                    |row, cl| {
                                        row.child(
                                            div()
                                                .text_size(ui_length(12.0))
                                                .text_color(t.muted.to_hsla())
                                                .child(format!("{}{cl}", tr.tasks_client_prefix)),
                                        )
                                    },
                                ),
                        )
                        .child(
                            div()
                                .w_full()
                                .text_size(ui_length(16.0))
                                .font_weight(FontWeight::BOLD)
                                .text_color(t.text.to_hsla())
                                .child(sel_root.title.clone()),
                        ),
                )
                .child(waldo_button(
                    "tasks-detail-delete-btn",
                    t,
                    tr.tasks_btn_delete_record,
                    ButtonVariant::Outline,
                    ButtonSize::Small,
                    Some(IconName::Trash),
                    false,
                    false,
                    Some(tr.tasks_tip_delete.into()),
                    cx.listener(move |this, _, _, cx| {
                        this.app
                            .lock()
                            .expect("app lock")
                            .delete_task_records_from_gui(ids_for_hdr_del.clone());
                        cx.notify();
                    }),
                ));

            // Optical bottom-aligned KPI strip (§3.3)
            let kpi_divider = || div().w(px(1.0)).h(ui_length(18.0)).flex_none().bg(t.border);
            let blocked_color = if agg_blocked > 0 { t.warning } else { t.text };
            let kpi_strip = div()
                .w_full()
                .px(ui_length(16.0))
                .py(ui_length(12.0))
                .rounded(ui_length(11.0))
                .bg(t.panel)
                .border_1()
                .border_color(t.border_subtle.to_hsla())
                .flex()
                .flex_wrap()
                .items_center()
                .gap(ui_length(20.0))
                .child(inline_kpi_item(
                    t,
                    inline_kpi_numeral(agg_calls.to_string(), t.text),
                    tr.tasks_kpi_calls,
                ))
                .child(kpi_divider())
                .child(inline_kpi_item(
                    t,
                    inline_kpi_numeral(agg_mutations.to_string(), t.text),
                    tr.tasks_kpi_writes,
                ))
                .child(kpi_divider())
                .child(inline_kpi_item(
                    t,
                    inline_kpi_numeral(agg_blocked.to_string(), blocked_color),
                    tr.tasks_kpi_blocked,
                ))
                .child(kpi_divider())
                .child(inline_kpi_item(
                    t,
                    inline_kpi_numeral(format_elapsed_ms(agg_ms), t.text),
                    tr.tasks_kpi_elapsed,
                ));

            // Subtask Steps Matrix (Deterministic order, expandable tool-call well per subtask)
            let subtasks_section: Option<AnyElement> = (total_subs > 0).then(|| {
                let ratio = (done_subs as f32) / (total_subs.max(1) as f32);
                let mut sub_cards: Vec<AnyElement> = Vec::with_capacity(total_subs);

                for (step_idx, (cid, depth)) in ordered_descendants.iter().enumerate() {
                    let Some(sub_node) = nodes.get(cid) else {
                        continue;
                    };
                    let sub_open = expanded_detail_logs.contains(cid);
                    let (sub_lbl, sub_fg) = match sub_node.status_slug.as_str() {
                        "completed" => (tr.task_status_completed, t.success),
                        "failed" => (tr.task_status_failed, t.danger),
                        "cancelled" | "canceled" => (tr.task_status_cancelled, t.warning),
                        "expired" => (tr.task_status_expired, t.muted),
                        _ => (tr.task_status_active, t.accent),
                    };
                    let cid_for_toggle = cid.clone();
                    let sub_del_ids = collect_subtree_ids(cid);
                    let sub_del_btn_id =
                        SharedString::from(format!("tasks-sub-del-{}", sub_node.task_id));
                    let extra_indent = ((*depth).min(3) as f32) * 16.0;

                    let mut sub_card = div()
                        .w_full()
                        .ml(ui_length(extra_indent))
                        .rounded(ui_length(11.0))
                        .bg(t.panel)
                        .border_1()
                        .border_color(t.border_subtle.to_hsla())
                        .overflow_hidden()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .id(SharedString::from(format!(
                                    "tasks-sub-hdr-{}",
                                    sub_node.task_id
                                )))
                                .w_full()
                                .px(ui_length(13.0))
                                .py(ui_length(10.0))
                                .gap(ui_length(10.0))
                                .flex()
                                .items_center()
                                .justify_between()
                                .cursor_pointer()
                                .hover(move |s| s.bg(hover_row_bg))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.app
                                        .lock()
                                        .expect("app lock")
                                        .toggle_task_detail_log_expanded(&cid_for_toggle);
                                    cx.notify();
                                }))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .items_center()
                                        .gap(ui_length(10.0))
                                        .child(
                                            div()
                                                .w(ui_length(22.0))
                                                .h(ui_length(22.0))
                                                .rounded(ui_length(6.0))
                                                .bg(t.surface)
                                                .border_1()
                                                .border_color(t.border.to_hsla())
                                                .flex_none()
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .font_family("monospace")
                                                .text_size(ui_length(11.0))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(t.muted.to_hsla())
                                                .child((step_idx + 1).to_string()),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .flex_col()
                                                .gap(ui_length(2.5))
                                                .child(
                                                    div()
                                                        .w_full()
                                                        .flex()
                                                        .items_center()
                                                        .gap(ui_length(7.0))
                                                        .child(
                                                            div()
                                                                .min_w_0()
                                                                .text_size(ui_length(12.5))
                                                                .font_weight(FontWeight::MEDIUM)
                                                                .text_color(t.text.to_hsla())
                                                                .truncate()
                                                                .child(sub_node.title.clone()),
                                                        )
                                                        .when(sub_node.read_only, |r| {
                                                            r.child(
                                                                div()
                                                                    .px(ui_length(5.5))
                                                                    .py(ui_length(1.0))
                                                                    .rounded(ui_length(5.0))
                                                                    .bg(t.surface)
                                                                    .text_size(ui_length(10.5))
                                                                    .text_color(t.muted.to_hsla())
                                                                    .flex_none()
                                                                    .child(tr.tasks_badge_readonly),
                                                            )
                                                        }),
                                                )
                                                .when_some(
                                                    sub_node.summary.clone(),
                                                    |col, sum_txt| {
                                                        col.child(
                                                            div()
                                                                .w_full()
                                                                .text_size(ui_length(11.5))
                                                                .text_color(t.muted.to_hsla())
                                                                .truncate()
                                                                .child(sum_txt),
                                                        )
                                                    },
                                                ),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .gap(ui_length(8.0))
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(ui_length(11.5))
                                                .text_color(t.subtle_text.to_hsla())
                                                .child(format!(
                                                    "{} · {}",
                                                    sub_node.calls,
                                                    format_elapsed_ms(sub_node.total_ms)
                                                )),
                                        )
                                        .child(
                                            div()
                                                .px(ui_length(8.0))
                                                .py(ui_length(2.0))
                                                .rounded(px(999.0))
                                                .bg(t.surface)
                                                .flex()
                                                .items_center()
                                                .gap(ui_length(5.0))
                                                .child(
                                                    div()
                                                        .w(ui_length(6.0))
                                                        .h(ui_length(6.0))
                                                        .rounded_full()
                                                        .bg(sub_fg),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(ui_length(11.0))
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(sub_fg.to_hsla())
                                                        .child(sub_lbl),
                                                ),
                                        )
                                        .child(waldo_button(
                                            sub_del_btn_id,
                                            t,
                                            tr.tasks_tip_delete,
                                            ButtonVariant::Ghost,
                                            ButtonSize::Small,
                                            Some(IconName::Trash),
                                            true,
                                            false,
                                            Some(tr.tasks_tip_delete.into()),
                                            cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.app
                                                    .lock()
                                                    .expect("app lock")
                                                    .delete_task_records_from_gui(
                                                        sub_del_ids.clone(),
                                                    );
                                                cx.notify();
                                            }),
                                        ))
                                        .child(svg_icon(
                                            if sub_open {
                                                IconName::ChevronDown
                                            } else {
                                                IconName::ChevronRight
                                            },
                                            13.5,
                                            t.muted,
                                        )),
                                ),
                        );

                    if sub_open {
                        sub_card = sub_card.child(
                            div()
                                .w_full()
                                .px(ui_length(11.0))
                                .pb(ui_length(11.0))
                                .child(render_compact_log_well(&sub_node.rows, cid, cx)),
                        );
                    }

                    sub_cards.push(sub_card.into_any_element());
                }

                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(ui_length(9.0))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(ui_length(12.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(ui_length(8.0))
                                    .child(
                                        div()
                                            .text_size(ui_length(12.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.text.to_hsla())
                                            .child(tr.tasks_section_subtasks),
                                    )
                                    .child(
                                        div()
                                            .font_family("monospace")
                                            .text_size(ui_length(11.5))
                                            .text_color(t.muted.to_hsla())
                                            .child(
                                                lang.fmt_task_subtask_progress(
                                                    done_subs, total_subs,
                                                ),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .w(ui_length(116.0))
                                    .flex_none()
                                    .child(render_progress_bar(t.panel, t.accent, ratio)),
                            ),
                    )
                    .children(sub_cards)
                    .into_any_element()
            });

            // Modified Files Section
            let files_section: Option<AnyElement> = (!agg_files.is_empty()).then(|| {
                let chips: Vec<AnyElement> = agg_files
                    .iter()
                    .map(|fp| {
                        div()
                            .px(ui_length(8.5))
                            .py(ui_length(3.5))
                            .rounded(ui_length(6.0))
                            .bg(t.console_bg)
                            .border_1()
                            .border_color(t.border_subtle.to_hsla())
                            .font_family("monospace")
                            .text_size(ui_length(11.5))
                            .text_color(t.secondary_foreground.to_hsla())
                            .child(fp.clone())
                            .into_any_element()
                    })
                    .collect();

                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(ui_length(7.0))
                    .child(
                        div()
                            .text_size(ui_length(12.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.muted.to_hsla())
                            .child(format!(
                                "{} ({})",
                                tr.tasks_touched_files_label,
                                agg_files.len()
                            )),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .gap(ui_length(6.0))
                            .children(chips),
                    )
                    .into_any_element()
            });

            // L3 Progressive Disclosure: Parent / Standalone Task Tool Calls
            let root_log_key = format!("root:{}", sel_root.task_id);
            let root_logs_open = total_subs == 0
                && !expanded_detail_logs.contains(&format!("closed_root:{}", sel_root.task_id))
                || (total_subs > 0 && expanded_detail_logs.contains(&root_log_key));
            let toggle_key_for_click = if total_subs == 0 {
                format!("closed_root:{}", sel_root.task_id)
            } else {
                root_log_key.clone()
            };

            let root_logs_section = div()
                .w_full()
                .flex()
                .flex_col()
                .gap(ui_length(8.0))
                .child(
                    div()
                        .id(SharedString::from(format!(
                            "tasks-root-logs-toggle-{}",
                            sel_root.task_id
                        )))
                        .w_full()
                        .px(ui_length(13.0))
                        .py(ui_length(9.0))
                        .rounded(ui_length(9.0))
                        .bg(t.console_bg)
                        .border_1()
                        .border_color(t.border_subtle.to_hsla())
                        .cursor_pointer()
                        .hover(move |s| s.bg(hover_row_bg))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.app
                                .lock()
                                .expect("app lock")
                                .toggle_task_detail_log_expanded(&toggle_key_for_click);
                            cx.notify();
                        }))
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(ui_length(8.0))
                                .child(svg_icon(IconName::Terminal, 13.5, t.muted))
                                .child(
                                    div()
                                        .text_size(ui_length(12.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(t.muted.to_hsla())
                                        .child(lang.fmt_task_root_logs_toggle(
                                            sel_root.rows.len(),
                                            root_logs_open,
                                        )),
                                ),
                        )
                        .child(svg_icon(
                            if root_logs_open {
                                IconName::ChevronDown
                            } else {
                                IconName::ChevronRight
                            },
                            13.5,
                            t.muted,
                        )),
                )
                .when(root_logs_open, |col| {
                    col.child(render_compact_log_well(
                        &sel_root.rows,
                        &sel_root.task_id,
                        cx,
                    ))
                });

            surface_card(
                t,
                radius,
                t.border,
                div()
                    .w_full()
                    .p(ui_length(20.0))
                    .gap(ui_length(16.0))
                    .flex()
                    .flex_col()
                    .when_some(stale_banner, |col, b| col.child(b))
                    .child(detail_header)
                    .when_some(sel_root.summary.clone(), |col, sum| {
                        col.child(
                            div()
                                .w_full()
                                .text_size(ui_length(12.5))
                                .line_height(ui_length(18.5))
                                .text_color(t.muted.to_hsla())
                                .child(sum),
                        )
                    })
                    .child(kpi_strip)
                    .when_some(subtasks_section, |col, s| col.child(s))
                    .when_some(files_section, |col, f| col.child(f))
                    .child(root_logs_section),
            )
            .into_any_element()
        } else {
            div().into_any_element()
        };

        let workbench_layout: AnyElement = if wide {
            div()
                .w_full()
                .gap(ui_length(14.0))
                .flex()
                .items_start()
                .child(
                    div()
                        .w(ui_length(layout.task_width()))
                        .flex_none()
                        .child(master_card),
                )
                .child(div().flex_1().min_w_0().child(detail_card))
                .into_any_element()
        } else {
            div()
                .w_full()
                .gap(ui_length(14.0))
                .flex()
                .flex_col()
                .child(master_card)
                .child(detail_card)
                .into_any_element()
        };

        div()
            .w_full()
            .gap(px(14.0))
            .flex()
            .flex_col()
            .child(toolbar)
            .when_some(node_scope_bar, |col, bar| col.child(bar))
            .child(workbench_layout)
    }

    // =========================================================================
    // View 3: Activity Logs — Adaptive 5-Column Table (Wide) / Badge Stream (Compact)
    // =========================================================================

    pub(crate) fn render_logs_view(
        &mut self,
        t: &Theme,
        wide: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (
            lang,
            total,
            blocked,
            log_filter,
            log_view_mode,
            expanded_task_ids,
            log_task_expand_touched,
            log_node_scope,
            syncing_remote,
            local_node_alias,
            peer_scopes,
            empty_message,
            visible_rows,
        ) = {
            let mut g = self.app.lock().expect("app lock");
            g.maybe_auto_sync_remote_logs();
            let (scoped_total, scoped_blocked) = g.scoped_log_counts();
            let indices = g.filtered_log_indices();
            let rows: Vec<_> = indices
                .iter()
                .filter_map(|&idx| {
                    let item = g.logs.get(idx)?.clone();
                    let client_label = g.resolve_log_client_label(&item);
                    Some((idx, item, client_label))
                })
                .collect();

            let mut peers: Vec<(String, String, bool, String)> = g
                .cluster_snapshot
                .peers
                .iter()
                .map(|p| {
                    (
                        p.node_id.clone(),
                        p.alias.clone(),
                        p.online,
                        p.version.clone(),
                    )
                })
                .collect();
            for item in &g.logs {
                if !item.effective_node_id.eq_ignore_ascii_case("local")
                    && !peers
                        .iter()
                        .any(|(nid, _, _, _)| nid.eq_ignore_ascii_case(&item.effective_node_id))
                {
                    peers.push((
                        item.effective_node_id.clone(),
                        item.effective_node_id.clone(),
                        false,
                        String::new(),
                    ));
                }
            }

            let empty_msg = if rows.is_empty()
                && g.log_search.trim().is_empty()
                && g.log_filter == LogFilter::All
                && let crate::gui::AuditNodeScope::Peer(ref selected_nid) = g.log_node_scope
                && let Some((_, p_alias, p_online, p_ver)) = peers
                    .iter()
                    .find(|(nid, _, _, _)| nid.eq_ignore_ascii_case(selected_nid))
            {
                if g.legacy_audit_peers
                    .iter()
                    .any(|legacy| legacy.eq_ignore_ascii_case(selected_nid))
                {
                    g.language.fmt_logs_empty_peer_legacy(p_alias, p_ver)
                } else if !*p_online {
                    g.language.tr().logs_empty_peer_offline.to_string()
                } else {
                    g.language.tr().logs_empty_filtered.to_string()
                }
            } else {
                g.language.tr().logs_empty_filtered.to_string()
            };

            (
                g.language,
                scoped_total,
                scoped_blocked,
                g.log_filter,
                g.log_view_mode,
                g.expanded_task_ids.clone(),
                g.log_task_expand_touched,
                g.log_node_scope.clone(),
                g.remote_logs_syncing,
                g.config.cluster.node_alias.clone(),
                peers,
                empty_msg,
                rows,
            )
        };

        let tr = lang.tr();
        let now_utc = Utc::now();

        let view_mode_pills = self.render_log_view_mode_pills(t, log_view_mode, lang, cx);
        let filter_pills = self.render_log_filter_pills(t, log_filter, lang, cx);
        let refresh_btn = waldo_button_with_spinner(
            "logs-refresh-btn",
            t,
            tr.btn_refresh,
            ButtonVariant::Outline,
            if wide {
                ButtonSize::Normal
            } else {
                ButtonSize::Small
            },
            Some(IconName::Refresh),
            syncing_remote,
            false,
            syncing_remote,
            syncing_remote.then(|| tr.logs_syncing_remote_badge.into()),
            cx.listener(|this, _, _, cx| {
                let mut g = this.app.lock().expect("app lock");
                let lang = g.language;
                match g.request_log_reload() {
                    Some(count) => g.show_toast(lang.fmt_synced_logs_toast(count)),
                    None => g.show_toast(lang.tr().toast_syncing_logs),
                }
                drop(g);
                cx.notify();
            }),
        );

        let node_scope_bar: Option<AnyElement> = (!peer_scopes.is_empty()).then(|| {
            let local_chip_label = if local_node_alias.trim().is_empty() {
                tr.logs_scope_local_node.to_string()
            } else {
                format!("{} ({})", tr.logs_scope_local_node, local_node_alias.trim())
            };
            let mk_scope_chip = |chip_id: ElementId,
                                 label: String,
                                 active: bool,
                                 online_dot: Option<bool>,
                                 target_scope: crate::gui::AuditNodeScope,
                                 cx: &mut Context<Self>|
             -> AnyElement {
                let bg = if active { t.selection } else { t.panel };
                let bd = if active { t.accent } else { t.border };
                let fg = if active { t.accent } else { t.muted };
                div()
                    .id(chip_id)
                    .px(px(10.0))
                    .py(px(5.0))
                    .rounded(px(8.0))
                    .bg(bg)
                    .border_1()
                    .border_color(bd.to_hsla())
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let mut g = this.app.lock().expect("app lock");
                        g.log_node_scope = target_scope.clone();
                        if !matches!(g.log_node_scope, crate::gui::AuditNodeScope::Local) {
                            g.maybe_auto_sync_remote_logs();
                        }
                        drop(g);
                        cx.notify();
                    }))
                    .when_some(online_dot, |row, is_online| {
                        row.child(render_status_dot(
                            if is_online { t.success } else { t.muted },
                            None,
                            is_online,
                        ))
                    })
                    .child(
                        div()
                            .text_size(px(12.0))
                            .font_weight(if active {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::MEDIUM
                            })
                            .text_color(fg.to_hsla())
                            .child(label),
                    )
                    .into_any_element()
            };

            let mut chips: Vec<AnyElement> = Vec::with_capacity(peer_scopes.len() + 2);
            chips.push(mk_scope_chip(
                "logs-node-scope-all".into(),
                tr.logs_scope_all_nodes.to_string(),
                log_node_scope == crate::gui::AuditNodeScope::All,
                None,
                crate::gui::AuditNodeScope::All,
                cx,
            ));
            chips.push(mk_scope_chip(
                "logs-node-scope-local".into(),
                local_chip_label,
                log_node_scope == crate::gui::AuditNodeScope::Local,
                Some(true),
                crate::gui::AuditNodeScope::Local,
                cx,
            ));
            for (idx, (p_nid, p_alias, p_online, _)) in peer_scopes.into_iter().enumerate() {
                let is_active = matches!(
                    &log_node_scope,
                    crate::gui::AuditNodeScope::Peer(cur) if cur.eq_ignore_ascii_case(&p_nid)
                );
                chips.push(mk_scope_chip(
                    ("logs-node-scope-peer", idx).into(),
                    p_alias,
                    is_active,
                    Some(p_online),
                    crate::gui::AuditNodeScope::Peer(p_nid),
                    cx,
                ));
            }

            div()
                .w_full()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(7.0))
                .children(chips)
                .into_any_element()
        });

        let log_task_group_keys: Vec<String> = if log_view_mode == LogViewMode::Tasks {
            let mut set = std::collections::HashSet::new();
            let mut has_untracked = false;
            for (_, item, _) in &visible_rows {
                let tid_opt = item
                    .entry
                    .task_id
                    .as_deref()
                    .or_else(|| item.entry.arguments.get("task_id").and_then(|v| v.as_str()))
                    .or_else(|| item.entry.arguments.get("taskId").and_then(|v| v.as_str()))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(tid) = tid_opt {
                    set.insert(tid.to_string());
                    if let Some(ref pid) = item.entry.parent_task_id
                        && !pid.trim().is_empty()
                    {
                        set.insert(pid.trim().to_string());
                    }
                    if item.entry.tool == "start_task"
                        && !item.is_blocked
                        && let Some(spawned) = item
                            .entry
                            .arguments
                            .get("spawned_subtasks")
                            .and_then(|v| v.as_array())
                    {
                        for sub_val in spawned {
                            if let Some(sub_tid) = sub_val
                                .get("task_id")
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                set.insert(sub_tid.to_string());
                            }
                        }
                    }
                } else {
                    has_untracked = true;
                }
            }
            if !set.is_empty() && has_untracked {
                set.insert("__untracked__".to_string());
            }
            let mut v: Vec<String> = set.into_iter().collect();
            v.sort();
            v
        } else {
            Vec::new()
        };

        let log_expand_toggle_btn = (!log_task_group_keys.is_empty()).then(|| {
            let all_exp = log_task_group_keys
                .iter()
                .all(|k| expanded_task_ids.contains(k));
            let keys_for_click = log_task_group_keys.clone();
            waldo_button(
                "logs-tasks-expand-toggle-btn",
                t,
                if all_exp {
                    tr.tasks_btn_collapse_all
                } else {
                    tr.tasks_btn_expand_all
                },
                ButtonVariant::Outline,
                if wide {
                    ButtonSize::Normal
                } else {
                    ButtonSize::Small
                },
                Some(if all_exp {
                    IconName::CollapseAll
                } else {
                    IconName::ExpandAll
                }),
                false,
                false,
                None,
                cx.listener(move |this, _, _, cx| {
                    let mut g = this.app.lock().expect("app lock");
                    g.log_task_expand_touched = true;
                    if all_exp {
                        for k in &keys_for_click {
                            g.expanded_task_ids.remove(k);
                        }
                    } else {
                        for k in &keys_for_click {
                            g.expanded_task_ids.insert(k.clone());
                        }
                    }
                    drop(g);
                    cx.notify();
                }),
            )
        });

        let toolbar: AnyElement = if wide {
            div()
                .w_full()
                .gap(px(10.0))
                .flex()
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(self.log_search_input.clone()),
                )
                .child(div().w(px(144.0)).flex_none().child(view_mode_pills))
                .child(div().w(px(248.0)).flex_none().child(filter_pills))
                .when_some(log_expand_toggle_btn, |row, btn| row.child(btn))
                .child(refresh_btn)
                .into_any_element()
        } else {
            div()
                .w_full()
                .gap(px(12.0))
                .flex()
                .flex_col()
                .child(
                    div()
                        .w_full()
                        .flex()
                        .justify_between()
                        .items_center()
                        .gap(px(12.0))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(3.0))
                                .child(
                                    div()
                                        .text_size(px(18.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(t.text.to_hsla())
                                        .child(tr.nav_logs),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(t.muted.to_hsla())
                                        .child(lang.fmt_compact_logs_counts(total, blocked)),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .when_some(log_expand_toggle_btn, |row, btn| row.child(btn))
                                .child(refresh_btn),
                        ),
                )
                .child(self.log_search_input.clone())
                .child(
                    div()
                        .w_full()
                        .gap(px(8.0))
                        .flex()
                        .items_center()
                        .child(div().w(px(136.0)).flex_none().child(view_mode_pills))
                        .child(div().flex_1().min_w_0().child(filter_pills)),
                )
                .into_any_element()
        };

        if log_view_mode == LogViewMode::Tasks {
            let tasks_card = self.render_audit_tasks_tree_card(
                t,
                &visible_rows,
                &expanded_task_ids,
                log_task_expand_touched,
                lang,
                wide,
                cx,
            );
            return div()
                .w_full()
                .gap(px(14.0))
                .flex()
                .flex_col()
                .child(toolbar)
                .when_some(node_scope_bar, |col, bar| col.child(bar))
                .child(tasks_card);
        }

        let table_body: AnyElement = if visible_rows.is_empty() {
            div()
                .w_full()
                .py(px(40.0))
                .px(px(20.0))
                .flex()
                .justify_center()
                .child(
                    div()
                        .text_size(px(13.0))
                        .text_color(t.muted.to_hsla())
                        .child(empty_message),
                )
                .into_any_element()
        } else if wide {
            let row_count = visible_rows.len();
            div()
                .w_full()
                .flex()
                .flex_col()
                .children(visible_rows.into_iter().enumerate().flat_map(
                    |(row_pos, (log_idx, item, client_label))| {
                        let mut els: Vec<AnyElement> = Vec::with_capacity(2);
                        if row_pos > 0 {
                            els.push(
                                div()
                                    .w_full()
                                    .px(px(22.0))
                                    .child(div().w_full().h(px(1.0)).bg(t.border))
                                    .into_any_element(),
                            );
                        }
                        let bottom_r = (row_pos + 1 == row_count).then_some(14.0);
                        els.push(self.render_audit_table_row(
                            t,
                            ("logs-tbl-row", log_idx),
                            &item,
                            &client_label,
                            lang,
                            bottom_r,
                            cx,
                        ));
                        els
                    },
                ))
                .into_any_element()
        } else {
            div()
                .w_full()
                .p(px(12.0))
                .gap(px(4.0))
                .flex()
                .flex_col()
                .children(visible_rows.into_iter().map(|(log_idx, item, _)| {
                    self.render_compact_activity_row(
                        t,
                        ("logs-compact-row", log_idx),
                        &item,
                        now_utc,
                        lang,
                        cx,
                    )
                }))
                .into_any_element()
        };

        div()
            .w_full()
            .gap(px(14.0))
            .flex()
            .flex_col()
            .child(toolbar)
            .when_some(node_scope_bar, |col, bar| col.child(bar))
            .child(surface_card(
                t,
                if wide { 15.0 } else { 20.0 },
                t.border,
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .when(wide, |d| d.child(self.render_audit_table_header(t, lang)))
                    .child(table_body),
            ))
    }

    fn render_log_view_mode_pills(
        &self,
        t: &Theme,
        current: LogViewMode,
        lang: Language,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let tr = lang.tr();
        let mode_idx = match current {
            LogViewMode::Stream => 0,
            LogViewMode::Tasks => 1,
        };
        let items = [
            ("log_view_stream", tr.logs_view_stream, LogViewMode::Stream),
            ("log_view_tasks", tr.logs_view_tasks, LogViewMode::Tasks),
        ]
        .into_iter()
        .map(|(id, label, vm)| {
            render_pill_item(
                t,
                id,
                label,
                current == vm,
                None,
                10.0,
                6.0,
                12.5,
                cx.listener(move |this, _, _, cx| {
                    this.app.lock().expect("app lock").log_view_mode = vm;
                    cx.notify();
                }),
            )
        })
        .collect();
        render_sliding_pill_group(t, "log_view_mode_slot", mode_idx, items)
    }

    #[allow(clippy::too_many_arguments)]
    fn render_audit_tasks_tree_card(
        &self,
        t: &Theme,
        visible_rows: &[(usize, std::sync::Arc<CachedLogItem>, String)],
        expanded_task_ids: &std::collections::HashSet<String>,
        log_task_expand_touched: bool,
        lang: Language,
        wide: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        struct TaskBucket {
            task_id: String,
            parent_task_id: Option<String>,
            title: String,
            status_slug: String,
            cascaded_finish: bool,
            summary: Option<String>,
            latest_clock: SharedString,
            earliest_utc: Option<DateTime<Utc>>,
            earliest_order: usize,
            spawn_index: Option<usize>,
            calls: usize,
            mutations: usize,
            blocked: usize,
            total_ms: u128,
            first_seen_order: usize,
            rows: Vec<(usize, std::sync::Arc<CachedLogItem>, String)>,
            child_ids: Vec<String>,
        }

        let tr = lang.tr();
        let mut buckets: std::collections::HashMap<String, TaskBucket> =
            std::collections::HashMap::new();
        let mut untracked_rows: Vec<(usize, std::sync::Arc<CachedLogItem>, String)> = Vec::new();

        for (order_idx, (log_idx, item, client_label)) in visible_rows.iter().enumerate() {
            let tid_opt = item
                .entry
                .task_id
                .as_deref()
                .or_else(|| item.entry.arguments.get("task_id").and_then(|v| v.as_str()))
                .or_else(|| item.entry.arguments.get("taskId").and_then(|v| v.as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let Some(tid) = tid_opt else {
                untracked_rows.push((*log_idx, std::sync::Arc::clone(item), client_label.clone()));
                continue;
            };

            let bucket = buckets
                .entry(tid.to_string())
                .or_insert_with(|| TaskBucket {
                    task_id: tid.to_string(),
                    parent_task_id: item.entry.parent_task_id.clone(),
                    title: item
                        .entry
                        .task_title
                        .clone()
                        .unwrap_or_else(|| tid.to_string()),
                    status_slug: "active".to_string(),
                    cascaded_finish: false,
                    summary: None,
                    latest_clock: item.clock_time.clone(),
                    earliest_utc: item.parsed_utc,
                    earliest_order: order_idx,
                    spawn_index: None,
                    calls: 0,
                    mutations: 0,
                    blocked: 0,
                    total_ms: 0,
                    first_seen_order: order_idx,
                    rows: Vec::new(),
                    child_ids: Vec::new(),
                });

            if order_idx > bucket.earliest_order {
                bucket.earliest_order = order_idx;
            }
            if let Some(ts) = item.parsed_utc
                && bucket.earliest_utc.is_none_or(|cur| ts < cur)
            {
                bucket.earliest_utc = Some(ts);
            }

            if bucket.parent_task_id.is_none() && item.entry.parent_task_id.is_some() {
                bucket.parent_task_id = item.entry.parent_task_id.clone();
            }
            if (bucket.title == bucket.task_id || bucket.title.is_empty())
                && let Some(ref title) = item.entry.task_title
                && !title.trim().is_empty()
            {
                bucket.title = title.clone();
            }
            if item.entry.tool == "finish_task"
                && !item.is_blocked
                && bucket.status_slug == "active"
            {
                let st = item
                    .entry
                    .arguments
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("completed");
                bucket.status_slug = st.to_ascii_lowercase();
                if item
                    .entry
                    .arguments
                    .get("cascade")
                    .and_then(|v| v.as_bool())
                    == Some(true)
                {
                    bucket.cascaded_finish = true;
                }
                if bucket.summary.is_none()
                    && let Some(sum) = item.entry.arguments.get("summary").and_then(|v| v.as_str())
                    && !sum.trim().is_empty()
                {
                    bucket.summary = Some(sum.trim().to_string());
                }
            }

            bucket.calls += 1;
            if item.is_mutation {
                bucket.mutations += 1;
            }
            if item.is_blocked {
                bucket.blocked += 1;
            }
            bucket.total_ms = bucket.total_ms.saturating_add(item.entry.duration_ms);
            bucket
                .rows
                .push((*log_idx, std::sync::Arc::clone(item), client_label.clone()));

            // Pre-seed batch `spawned_subtasks` emitted by `start_task` so dispatched subagent subtasks
            // appear immediately under their parent task even before their first tool call arrives.
            if item.entry.tool == "start_task"
                && !item.is_blocked
                && let Some(spawned) = item
                    .entry
                    .arguments
                    .get("spawned_subtasks")
                    .and_then(|v| v.as_array())
            {
                let parent_id_owned = tid.to_string();
                let parent_clock = item.clock_time.clone();
                let parent_utc = item.parsed_utc;
                for (sub_idx, sub_val) in spawned.iter().enumerate() {
                    let Some(sub_tid) = sub_val
                        .get("task_id")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    let sub_title = sub_val
                        .get("title")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(sub_tid);
                    let sub_bucket =
                        buckets
                            .entry(sub_tid.to_string())
                            .or_insert_with(|| TaskBucket {
                                task_id: sub_tid.to_string(),
                                parent_task_id: Some(parent_id_owned.clone()),
                                title: sub_title.to_string(),
                                status_slug: "active".to_string(),
                                cascaded_finish: false,
                                summary: None,
                                latest_clock: parent_clock.clone(),
                                earliest_utc: parent_utc,
                                earliest_order: order_idx,
                                spawn_index: Some(sub_idx),
                                calls: 0,
                                mutations: 0,
                                blocked: 0,
                                total_ms: 0,
                                first_seen_order: order_idx,
                                rows: Vec::new(),
                                child_ids: Vec::new(),
                            });
                    if sub_bucket.parent_task_id.is_none() {
                        sub_bucket.parent_task_id = Some(parent_id_owned.clone());
                    }
                    if sub_bucket.spawn_index.is_none() {
                        sub_bucket.spawn_index = Some(sub_idx);
                    }
                    if sub_bucket.title == sub_bucket.task_id {
                        sub_bucket.title = sub_title.to_string();
                    }
                }
            }
        }

        if buckets.is_empty() {
            return surface_card(
                t,
                if wide { 15.0 } else { 20.0 },
                t.border,
                div()
                    .w_full()
                    .py(px(40.0))
                    .px(px(24.0))
                    .flex()
                    .justify_center()
                    .child(
                        div()
                            .text_size(px(13.0))
                            .text_color(t.muted.to_hsla())
                            .child(tr.logs_tasks_empty),
                    ),
            )
            .into_any_element();
        }

        // Link child subtasks to parent tasks when parent exists in `buckets`; synthesize placeholder parent if only children exist in current filter window.
        struct BucketChildLink {
            cid: String,
            pid: String,
            order_idx: usize,
            early_ord: usize,
            early_utc: Option<DateTime<Utc>>,
            clock: SharedString,
        }

        let child_to_parent: Vec<BucketChildLink> = buckets
            .values()
            .filter_map(|b| {
                b.parent_task_id.as_ref().map(|pid| BucketChildLink {
                    cid: b.task_id.clone(),
                    pid: pid.clone(),
                    order_idx: b.first_seen_order,
                    early_ord: b.earliest_order,
                    early_utc: b.earliest_utc,
                    clock: b.latest_clock.clone(),
                })
            })
            .collect();

        for link in child_to_parent {
            if link.cid == link.pid {
                continue;
            }
            let parent = buckets
                .entry(link.pid.clone())
                .or_insert_with(|| TaskBucket {
                    task_id: link.pid.clone(),
                    parent_task_id: None,
                    title: link.pid.clone(),
                    status_slug: "active".to_string(),
                    cascaded_finish: false,
                    summary: None,
                    latest_clock: link.clock,
                    earliest_utc: link.early_utc,
                    earliest_order: link.early_ord,
                    spawn_index: None,
                    calls: 0,
                    mutations: 0,
                    blocked: 0,
                    total_ms: 0,
                    first_seen_order: link.order_idx,
                    rows: Vec::new(),
                    child_ids: Vec::new(),
                });
            if link.order_idx < parent.first_seen_order {
                parent.first_seen_order = link.order_idx;
            }
            if link.early_ord > parent.earliest_order {
                parent.earliest_order = link.early_ord;
            }
            if !parent.child_ids.contains(&link.cid) {
                parent.child_ids.push(link.cid);
            }
        }

        // Propagate terminal status transitively to all still-active descendants when an ancestor ran `finish_task(cascade: true)`
        let mut cascade_queue: std::collections::VecDeque<(String, String)> = buckets
            .values()
            .filter(|b| b.cascaded_finish && b.status_slug != "active")
            .map(|b| (b.task_id.clone(), b.status_slug.clone()))
            .collect();
        let mut cascade_visited: std::collections::HashSet<String> =
            cascade_queue.iter().map(|(id, _)| id.clone()).collect();
        while let Some((cur_id, inherited_status)) = cascade_queue.pop_front() {
            let children = buckets
                .get(&cur_id)
                .map(|b| b.child_ids.clone())
                .unwrap_or_default();
            for cid in children {
                if let Some(child) = buckets.get_mut(&cid) {
                    let next_status = if child.status_slug == "active" {
                        child.status_slug = inherited_status.clone();
                        inherited_status.clone()
                    } else {
                        child.status_slug.clone()
                    };
                    if cascade_visited.insert(cid.clone()) {
                        cascade_queue.push_back((cid, next_status));
                    }
                }
            }
        }

        #[derive(Clone, Copy)]
        struct BucketSortKey {
            spawn_index: Option<usize>,
            earliest_utc: Option<DateTime<Utc>>,
            earliest_order: usize,
        }

        let first_seen_map: std::collections::HashMap<String, usize> = buckets
            .iter()
            .map(|(k, c)| (k.clone(), c.first_seen_order))
            .collect();
        let child_sort_meta: std::collections::HashMap<String, BucketSortKey> = buckets
            .iter()
            .map(|(k, c)| {
                (
                    k.clone(),
                    BucketSortKey {
                        spawn_index: c.spawn_index,
                        earliest_utc: c.earliest_utc,
                        earliest_order: c.earliest_order,
                    },
                )
            })
            .collect();
        for b in buckets.values_mut() {
            b.child_ids.sort_by(|a, b| {
                let ka = child_sort_meta.get(a).copied().unwrap_or(BucketSortKey {
                    spawn_index: None,
                    earliest_utc: None,
                    earliest_order: 0,
                });
                let kb = child_sort_meta.get(b).copied().unwrap_or(BucketSortKey {
                    spawn_index: None,
                    earliest_utc: None,
                    earliest_order: 0,
                });
                match (ka.spawn_index, kb.spawn_index) {
                    (Some(ia), Some(ib)) => ia.cmp(&ib),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                }
                .then_with(|| match (ka.earliest_utc, kb.earliest_utc) {
                    (Some(ta), Some(tb)) => ta.cmp(&tb),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                })
                // `visible_rows` is ordered newest-first, so larger `earliest_order` means an older first call.
                .then_with(|| kb.earliest_order.cmp(&ka.earliest_order))
                .then_with(|| a.cmp(b))
            });
        }

        let mut root_ids: Vec<String> = buckets
            .values()
            .filter(|b| {
                b.parent_task_id
                    .as_ref()
                    .is_none_or(|pid| pid == &b.task_id || !buckets.contains_key(pid))
            })
            .map(|b| b.task_id.clone())
            .collect();
        root_ids.sort_by(|a, b| {
            let oa = buckets
                .get(a)
                .map(|x| x.first_seen_order)
                .unwrap_or(usize::MAX);
            let ob = buckets
                .get(b)
                .map(|x| x.first_seen_order)
                .unwrap_or(usize::MAX);
            oa.cmp(&ob).then_with(|| a.cmp(b))
        });

        // Iterative depth-first tree plan supporting arbitrary subtask nesting depth with cycle protection
        let mut rendered_ids: std::collections::HashSet<String> =
            std::collections::HashSet::with_capacity(buckets.len());
        let mut render_plan: Vec<(String, usize, bool, bool)> = Vec::with_capacity(buckets.len());

        let mut all_ids_ordered: Vec<String> = buckets.keys().cloned().collect();
        all_ids_ordered.sort_by(|a, b| {
            first_seen_map
                .get(a)
                .copied()
                .unwrap_or(usize::MAX)
                .cmp(&first_seen_map.get(b).copied().unwrap_or(usize::MAX))
                .then_with(|| a.cmp(b))
        });
        let mut seed_queue: Vec<(String, bool)> = root_ids
            .iter()
            .enumerate()
            .map(|(i, id)| (id.clone(), i == 0))
            .collect();
        for fallback_id in all_ids_ordered {
            seed_queue.push((fallback_id, false));
        }

        for (seed_id, is_first_root) in seed_queue {
            if rendered_ids.contains(&seed_id) {
                continue;
            }
            let add_top_divider = !render_plan.is_empty();
            let mut first_emitted = false;
            let mut stack: Vec<(String, usize, bool)> = vec![(seed_id, 0usize, is_first_root)];
            while let Some((cur_id, depth, on_first_spine)) = stack.pop() {
                if !rendered_ids.insert(cur_id.clone()) {
                    continue;
                }
                let Some(cur_bucket) = buckets.get(&cur_id) else {
                    continue;
                };
                let divider = !first_emitted && add_top_divider;
                first_emitted = true;
                let auto_expand = on_first_spine && cur_bucket.child_ids.is_empty();
                render_plan.push((cur_id, depth, auto_expand, divider));
                for (child_idx, cid) in cur_bucket.child_ids.iter().enumerate().rev() {
                    if !rendered_ids.contains(cid) {
                        stack.push((cid.clone(), depth + 1, on_first_spine && child_idx == 0));
                    }
                }
            }
        }

        let auto_expanded_default_id: Option<String> = render_plan
            .iter()
            .find(|(_, _, auto_exp, _)| *auto_exp)
            .map(|(id, _, _, _)| id.clone());

        let render_bucket_block = |bucket: &TaskBucket,
                                   indent_px: f32,
                                   auto_expand_default: bool,
                                   auto_def_id: Option<String>,
                                   cx: &mut Context<Self>|
         -> AnyElement {
            let key = bucket.task_id.clone();
            let is_expanded = if !log_task_expand_touched && expanded_task_ids.is_empty() {
                auto_expand_default
            } else {
                expanded_task_ids.contains(&key)
            };
            let (status_label, status_fg, status_bg) = match bucket.status_slug.as_str() {
                "completed" => (tr.task_status_completed, t.success, t.success.alpha(0.14)),
                "failed" => (tr.task_status_failed, t.danger, t.danger.alpha(0.14)),
                "cancelled" | "canceled" => {
                    (tr.task_status_cancelled, t.warning, t.warning.alpha(0.14))
                }
                _ => (tr.task_status_active, t.accent, t.accent.alpha(0.14)),
            };
            let stats_str = lang.fmt_task_group_stats(
                bucket.calls,
                bucket.mutations,
                bucket.blocked,
                bucket.total_ms,
            );
            let hover_bg = theme_color(
                t,
                Color::hex(0x09090b).alpha(0.03),
                Color::hex(0xffffff).alpha(0.035),
            );
            let chevron = if is_expanded { "▾" } else { "▸" };
            let key_for_click = key.clone();

            let header = div()
                .id(SharedString::from(format!("task-grp-hdr-{key}")))
                .w_full()
                .pl(px(20.0 + indent_px))
                .pr(px(22.0))
                .py(px(11.0))
                .gap(px(10.0))
                .flex()
                .items_center()
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.app
                        .lock()
                        .expect("app lock")
                        .toggle_log_task_group_expanded(&key_for_click, auto_def_id.as_deref());
                    cx.notify();
                }))
                .child(
                    div()
                        .w(px(14.0))
                        .flex_none()
                        .text_size(px(12.0))
                        .text_color(t.muted.to_hsla())
                        .child(chevron),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.text.to_hsla())
                        .truncate()
                        .child(bucket.title.clone()),
                )
                .child(
                    div()
                        .px(px(8.0))
                        .py(px(2.0))
                        .rounded(px(999.0))
                        .bg(status_bg)
                        .text_size(px(11.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(status_fg.to_hsla())
                        .flex_none()
                        .child(status_label),
                )
                .when(wide, |row| {
                    row.child(
                        div()
                            .text_size(px(12.0))
                            .text_color(t.muted.to_hsla())
                            .flex_none()
                            .child(stats_str),
                    )
                })
                .child(
                    div()
                        .w(px(74.0))
                        .flex_none()
                        .text_align(TextAlign::Right)
                        .font_family("monospace")
                        .text_size(px(12.0))
                        .text_color(t.muted.to_hsla())
                        .child(bucket.latest_clock.clone()),
                );

            let mut block = div().w_full().flex().flex_col().child(header);
            if let Some(ref sum) = bucket.summary {
                block = block.child(
                    div()
                        .w_full()
                        .pl(px(44.0 + indent_px))
                        .pr(px(22.0))
                        .pb(px(8.0))
                        .text_size(px(12.0))
                        .text_color(t.muted.to_hsla())
                        .child(sum.clone()),
                );
            }
            if is_expanded && !bucket.rows.is_empty() {
                let row_bg = theme_color(
                    t,
                    Color::hex(0x09090b).alpha(0.018),
                    Color::hex(0xffffff).alpha(0.02),
                );
                block = block.child(
                    div()
                        .w_full()
                        .pl(px(18.0 + indent_px))
                        .bg(row_bg)
                        .flex()
                        .flex_col()
                        .children(bucket.rows.iter().map(|(log_idx, item, client_label)| {
                            self.render_audit_table_row_with_task_badge(
                                t,
                                ("task-tree-call", *log_idx),
                                item,
                                client_label,
                                lang,
                                None,
                                false,
                                cx,
                            )
                        })),
                );
            }
            block.into_any_element()
        };

        let mut group_elements: Vec<AnyElement> = Vec::with_capacity(render_plan.len() * 2 + 2);
        for (id, depth, auto_expand, divider) in render_plan {
            let Some(cur_bucket) = buckets.get(&id) else {
                continue;
            };
            if divider {
                group_elements.push(
                    div()
                        .w_full()
                        .px(px(22.0))
                        .child(div().w_full().h(px(1.0)).bg(t.border))
                        .into_any_element(),
                );
            }
            let indent = (depth.min(4) as f32) * 20.0;
            group_elements.push(render_bucket_block(
                cur_bucket,
                indent,
                auto_expand,
                auto_expanded_default_id.clone(),
                cx,
            ));
        }

        if !untracked_rows.is_empty() {
            let untrk_key = "__untracked__";
            let is_exp = expanded_task_ids.contains(untrk_key);
            let untrk_chevron = if is_exp { "▾" } else { "▸" };
            let auto_def_untrk = auto_expanded_default_id.clone();
            let untrk_stats = lang.fmt_task_group_stats(
                untracked_rows.len(),
                untracked_rows
                    .iter()
                    .filter(|(_, i, _)| i.is_mutation)
                    .count(),
                untracked_rows
                    .iter()
                    .filter(|(_, i, _)| i.is_blocked)
                    .count(),
                untracked_rows
                    .iter()
                    .map(|(_, i, _)| i.entry.duration_ms)
                    .sum(),
            );
            group_elements.push(
                div()
                    .w_full()
                    .px(px(22.0))
                    .child(div().w_full().h(px(1.0)).bg(t.border))
                    .into_any_element(),
            );
            group_elements.push(
                div()
                    .id("task-grp-untracked")
                    .w_full()
                    .px(px(20.0))
                    .py(px(11.0))
                    .gap(px(10.0))
                    .flex()
                    .items_center()
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.app
                            .lock()
                            .expect("app lock")
                            .toggle_log_task_group_expanded(
                                "__untracked__",
                                auto_def_untrk.as_deref(),
                            );
                        cx.notify();
                    }))
                    .child(
                        div()
                            .w(px(14.0))
                            .flex_none()
                            .text_size(px(12.0))
                            .text_color(t.muted.to_hsla())
                            .child(untrk_chevron),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.muted.to_hsla())
                            .child(tr.logs_untracked_group_title),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(t.muted.to_hsla())
                            .child(untrk_stats),
                    )
                    .into_any_element(),
            );
            if is_exp {
                for (log_idx, item, client_label) in &untracked_rows {
                    group_elements.push(self.render_audit_table_row(
                        t,
                        ("task-untrk-call", *log_idx),
                        item,
                        client_label,
                        lang,
                        None,
                        cx,
                    ));
                }
            }
        }

        surface_card(
            t,
            if wide { 15.0 } else { 20.0 },
            t.border,
            div().w_full().flex().flex_col().children(group_elements),
        )
        .into_any_element()
    }

    fn render_log_filter_pills(
        &self,
        t: &Theme,
        current: LogFilter,
        lang: Language,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let tr = lang.tr();
        let filter_idx = match current {
            LogFilter::All => 0,
            LogFilter::Mutations => 1,
            LogFilter::Blocked => 2,
        };
        let items = [
            ("flt_all", tr.filter_all, LogFilter::All),
            ("flt_mutations", tr.filter_mutations, LogFilter::Mutations),
            ("flt_blocked", tr.filter_blocked, LogFilter::Blocked),
        ]
        .into_iter()
        .map(|(id, label, flt)| {
            render_pill_item(
                t,
                id,
                label,
                current == flt,
                None,
                10.0,
                6.0,
                12.5,
                cx.listener(move |this, _, _, cx| {
                    this.app.lock().expect("app lock").log_filter = flt;
                    cx.notify();
                }),
            )
        })
        .collect();
        render_sliding_pill_group(t, "log_filter_slot", filter_idx, items)
    }

    pub(crate) fn render_audit_table_header(&self, t: &Theme, lang: Language) -> impl IntoElement {
        let tr = lang.tr();
        let header_fg = theme_color(t, Color::hex(0x748175), Color::hex(0x6d7f89));
        div()
            .w_full()
            .flex()
            .flex_col()
            .child(
                div()
                    .w_full()
                    .px(px(22.0))
                    .py(px(8.0))
                    .gap(px(12.0))
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .w(px(92.0))
                            .flex_none()
                            .text_size(px(11.5))
                            .text_color(header_fg.to_hsla())
                            .child(tr.tbl_col_tool),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(11.5))
                            .text_color(header_fg.to_hsla())
                            .child(tr.tbl_col_target),
                    )
                    .child(
                        div()
                            .w(px(108.0))
                            .flex_none()
                            .text_size(px(11.5))
                            .text_color(header_fg.to_hsla())
                            .child(tr.tbl_col_client),
                    )
                    .child(
                        div()
                            .w(px(124.0))
                            .flex_none()
                            .text_size(px(11.5))
                            .text_color(header_fg.to_hsla())
                            .child(tr.tbl_col_result),
                    )
                    .child(
                        div()
                            .w(px(78.0))
                            .flex_none()
                            .text_align(TextAlign::Right)
                            .text_size(px(11.5))
                            .text_color(header_fg.to_hsla())
                            .child(tr.tbl_col_time),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .px(px(22.0))
                    .child(div().w_full().h(px(1.0)).bg(t.border)),
            )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn render_audit_table_row(
        &self,
        t: &Theme,
        id: impl Into<ElementId>,
        item: &std::sync::Arc<CachedLogItem>,
        client_label: &str,
        lang: Language,
        bottom_radius: Option<f32>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        self.render_audit_table_row_with_task_badge(
            t,
            id,
            item,
            client_label,
            lang,
            bottom_radius,
            true,
            cx,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn render_audit_table_row_with_task_badge(
        &self,
        t: &Theme,
        id: impl Into<ElementId>,
        item: &std::sync::Arc<CachedLogItem>,
        client_label: &str,
        lang: Language,
        bottom_radius: Option<f32>,
        show_task_badge: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let tr = lang.tr();
        let item_for_click = std::sync::Arc::clone(item);
        let hover_bg = theme_color(
            t,
            Color::hex(0x09090b).alpha(0.03),
            Color::hex(0xffffff).alpha(0.035),
        );
        let press_bg = theme_color(
            t,
            Color::hex(0x09090b).alpha(0.055),
            Color::hex(0xffffff).alpha(0.065),
        );
        let tool_color = theme_color(t, Color::hex(0x2f5e3e), Color::hex(0x6ed7b0));

        let (result_text, result_color, result_weight) = if item.is_blocked {
            if item.entry.status == "denied" {
                (tr.status_denied.to_string(), t.warning, FontWeight::MEDIUM)
            } else {
                (tr.status_error.to_string(), t.danger, FontWeight::MEDIUM)
            }
        } else {
            (
                lang.fmt_audit_ok_ms(item.entry.duration_ms),
                theme_color(t, Color::hex(0x37453a), Color::hex(0xc6d3da)),
                FontWeight::NORMAL,
            )
        };

        div()
            .id(id)
            .w_full()
            .px(px(22.0))
            .py(px(12.0))
            .gap(px(12.0))
            .when_some(bottom_radius, |d, r| d.rounded_b(px(r)))
            .flex()
            .items_center()
            .cursor_pointer()
            .hover(move |s| s.bg(hover_bg))
            .active(move |s| s.bg(press_bg))
            .on_click(cx.listener(move |this, _, _, cx| {
                let mut g = this.app.lock().expect("app lock");
                g.inspect_log_entry(&item_for_click.entry);
                g.open_dialog(ActiveDialog::LogDetail);
                drop(g);
                cx.notify();
            }))
            .child(
                div()
                    .w(px(92.0))
                    .flex_none()
                    .font_family("monospace")
                    .text_size(px(12.5))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(tool_color.to_hsla())
                    .truncate()
                    .child(item.tool_label.clone()),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .gap(px(8.0))
                    .flex()
                    .items_center()
                    .when_some(
                        item.task_badge.clone().filter(|_| show_task_badge),
                        |row, badge| {
                            row.child(
                                div()
                                    .max_w(px(140.0))
                                    .px(px(6.5))
                                    .py(px(1.5))
                                    .rounded(px(5.0))
                                    .bg(t.selection)
                                    .text_size(px(11.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.accent.to_hsla())
                                    .flex_none()
                                    .truncate()
                                    .child(badge),
                            )
                        },
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family("monospace")
                            .text_size(px(12.5))
                            .text_color(t.text.to_hsla())
                            .truncate()
                            .child(item.table_target.clone()),
                    ),
            )
            .child(
                div()
                    .w(px(108.0))
                    .flex_none()
                    .text_size(px(12.5))
                    .text_color(t.muted.to_hsla())
                    .truncate()
                    .child(client_label.to_string()),
            )
            .child(
                div()
                    .w(px(124.0))
                    .flex_none()
                    .text_size(px(12.5))
                    .font_weight(result_weight)
                    .text_color(result_color.to_hsla())
                    .truncate()
                    .child(result_text),
            )
            .child(
                div()
                    .w(px(78.0))
                    .flex_none()
                    .text_align(TextAlign::Right)
                    .font_family("monospace")
                    .text_size(px(12.0))
                    .text_color(t.muted.to_hsla())
                    .child(item.clock_time.clone()),
            )
            .into_any_element()
    }

    pub(crate) fn render_compact_activity_row(
        &self,
        t: &Theme,
        id: impl Into<ElementId>,
        item: &std::sync::Arc<CachedLogItem>,
        now_utc: DateTime<Utc>,
        lang: Language,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        self.render_compact_activity_row_with_task_badge(t, id, item, now_utc, lang, true, cx)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn render_compact_activity_row_with_task_badge(
        &self,
        t: &Theme,
        id: impl Into<ElementId>,
        item: &std::sync::Arc<CachedLogItem>,
        now_utc: DateTime<Utc>,
        lang: Language,
        show_task_badge: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let tr = lang.tr();
        let item_for_click = std::sync::Arc::clone(item);
        let hover_bg = theme_color(
            t,
            Color::hex(0x09090b).alpha(0.03),
            Color::hex(0xffffff).alpha(0.04),
        );
        let press_bg = theme_color(
            t,
            Color::hex(0x09090b).alpha(0.055),
            Color::hex(0xffffff).alpha(0.07),
        );
        let (badge_bg, icon_name, icon_color) = if item.is_blocked {
            (
                theme_color(t, Color::hex(0xf6ebde), Color::hex(0x36281b)),
                IconName::Shield,
                t.warning,
            )
        } else {
            let icon = match item.entry.tool.as_str() {
                "bash" | "powershell" => IconName::Terminal,
                "grep" | "find" => IconName::Search,
                "ls" => IconName::Folder,
                _ => IconName::FileText,
            };
            (
                theme_color(t, Color::hex(0xecefe7), Color::hex(0x202b32)),
                icon,
                t.muted,
            )
        };
        let row_title: gpui::SharedString = if item.is_blocked {
            let status_word = if item.entry.status == "denied" {
                tr.status_denied
            } else {
                tr.status_error_short
            };
            format!("{}  ·  {status_word}", item.entry.tool).into()
        } else {
            item.tool_label.clone()
        };
        let rel_time =
            lang.fmt_compact_relative_time(item.parsed_utc, &item.entry.timestamp, now_utc);

        div()
            .id(id)
            .w_full()
            .px(px(8.0))
            .py(px(9.0))
            .gap(px(12.0))
            .rounded(px(12.0))
            .flex()
            .justify_between()
            .items_center()
            .cursor_pointer()
            .hover(move |s| s.bg(hover_bg))
            .active(move |s| s.bg(press_bg))
            .on_click(cx.listener(move |this, _, _, cx| {
                let mut g = this.app.lock().expect("app lock");
                g.inspect_log_entry(&item_for_click.entry);
                g.open_dialog(ActiveDialog::LogDetail);
                drop(g);
                cx.notify();
            }))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .gap(px(12.0))
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .w(px(36.0))
                            .h(px(36.0))
                            .flex_none()
                            .rounded(px(11.0))
                            .bg(badge_bg)
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(svg_icon(icon_name, 16.0, icon_color)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .gap(px(3.0))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .gap(px(6.0))
                                    .flex()
                                    .items_center()
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.text.to_hsla())
                                            .child(row_title),
                                    )
                                    .when_some(
                                        item.task_badge.clone().filter(|_| show_task_badge),
                                        |row, badge| {
                                            row.child(
                                                div()
                                                    .max_w(px(120.0))
                                                    .px(px(5.5))
                                                    .py(px(1.0))
                                                    .rounded(px(5.0))
                                                    .bg(t.selection)
                                                    .text_size(px(10.5))
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(t.accent.to_hsla())
                                                    .flex_none()
                                                    .truncate()
                                                    .child(badge),
                                            )
                                        },
                                    ),
                            )
                            .child(
                                div()
                                    .font_family("monospace")
                                    .text_size(px(12.0))
                                    .text_color(t.muted.to_hsla())
                                    .truncate()
                                    .child(item.target.clone()),
                            ),
                    ),
            )
            .child(
                div()
                    .flex_none()
                    .text_size(px(12.0))
                    .text_color(t.muted.to_hsla())
                    .child(rel_time),
            )
            .into_any_element()
    }

    // =========================================================================
    // View 4: Access & OAuth 2.1 — Monogram Avatars & Short-Lived Token Control
    // =========================================================================

    pub(crate) fn render_oauth_view(
        &mut self,
        t: &Theme,
        wide: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (
            lang,
            local_node_id,
            local_node_alias,
            local_oauth_enabled,
            local_mcp_enabled,
            any_peer_oauth_enabled,
            has_legacy_static,
            unified_clients,
            mesh_nodes,
            mesh_workspaces,
            client_workspaces,
            client_mcp_nodes,
        ) = {
            let mut g = self.app.lock().expect("app lock");
            g.config.ensure_workspaces_populated();
            g.maybe_tick_pending_oauth_snapshot_internal();
            let peer_oauth = g
                .cluster_snapshot
                .peer_hub_snapshots
                .iter()
                .any(|h| h.oauth_enabled);
            (
                g.language,
                g.config.cluster.node_id.clone(),
                g.config.cluster.node_alias.clone(),
                g.oauth.is_some(),
                g.config.server.mcp_http_enabled,
                peer_oauth,
                g.has_legacy_static_secrets(),
                g.unified_oauth_clients(),
                g.mesh_mcp_node_entries(),
                g.mesh_workspace_entries(),
                g.config.client_workspaces.clone(),
                g.config.client_mcp_nodes.clone(),
            )
        };
        let tr = lang.tr();
        let is_dark = t.is_dark();
        let avatar_bg = if is_dark {
            Color::hex(0x212b33)
        } else {
            Color::hex(0xecefe7)
        };
        let avatar_border = if is_dark {
            Color::hex(0x2e3b45)
        } else {
            Color::hex(0xd6ded1)
        };
        let link_color = if is_dark {
            Color::hex(0x6ed7b0)
        } else {
            Color::hex(0x315f3e)
        };

        let mesh_oauth_ready =
            local_oauth_enabled || any_peer_oauth_enabled || !unified_clients.is_empty();

        let top_bar: Option<AnyElement> = if !wide {
            Some(
                div()
                    .w_full()
                    .flex()
                    .justify_between()
                    .items_center()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .text_size(px(18.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text.to_hsla())
                                    .child(tr.nav_oauth),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.oauth_compact_sub),
                            ),
                    )
                    .when(mesh_oauth_ready, |row| {
                        row.child(waldo_button(
                            "oauth-new-client-compact",
                            t,
                            tr.btn_new_client,
                            ButtonVariant::Primary,
                            ButtonSize::Small,
                            Some(IconName::Plus),
                            false,
                            false,
                            None,
                            cx.listener(move |this, _, window, cx| {
                                {
                                    let mut g = this.app.lock().expect("app lock");
                                    g.new_client_form = NewClientForm::default();
                                    g.open_dialog(ActiveDialog::OAuthNewClient);
                                }
                                this.sync_inputs_from_app(wide, cx);
                                this.new_client_cid_input
                                    .update(cx, |inp, cx| inp.focus(window, cx));
                                cx.notify();
                            }),
                        ))
                    })
                    .into_any_element(),
            )
        } else if mesh_oauth_ready {
            Some(
                div()
                    .w_full()
                    .flex()
                    .justify_end()
                    .child(waldo_button(
                        "oauth-new-client-wide",
                        t,
                        tr.btn_new_client,
                        ButtonVariant::Primary,
                        ButtonSize::Small,
                        Some(IconName::Plus),
                        false,
                        false,
                        None,
                        cx.listener(move |this, _, window, cx| {
                            {
                                let mut g = this.app.lock().expect("app lock");
                                g.new_client_form = NewClientForm::default();
                                g.open_dialog(ActiveDialog::OAuthNewClient);
                            }
                            this.sync_inputs_from_app(wide, cx);
                            this.new_client_cid_input
                                .update(cx, |inp, cx| inp.focus(window, cx));
                            cx.notify();
                        }),
                    ))
                    .into_any_element(),
            )
        } else {
            None
        };

        if !mesh_oauth_ready {
            return div()
                .w_full()
                .gap(px(16.0))
                .flex()
                .flex_col()
                .when_some(top_bar, |d, b| d.child(b))
                .child(self.render_enable_oauth_card(t, wide, cx));
        }

        let total_tokens: usize = unified_clients
            .iter()
            .map(|c| c.active_access_tokens + c.active_refresh_tokens)
            .sum();
        let multi_node_mesh = mesh_nodes.len() > 1;
        let show_node_chips = multi_node_mesh || !client_mcp_nodes.is_empty();
        let show_ws_chips = mesh_workspaces.len() > 1 || multi_node_mesh;

        let clients_body: AnyElement = if unified_clients.is_empty() {
            div()
                .w_full()
                .py(px(32.0))
                .flex()
                .justify_center()
                .child(
                    div()
                        .text_size(px(13.0))
                        .text_color(t.muted.to_hsla())
                        .child(tr.oauth_empty_clients),
                )
                .into_any_element()
        } else {
            div()
                .w_full()
                .flex()
                .flex_col()
                .children(
                    unified_clients
                        .iter()
                        .enumerate()
                        .flat_map(|(idx, client)| {
                            let mut els: Vec<AnyElement> = Vec::with_capacity(2);
                            if idx > 0 {
                                els.push(
                                    div()
                                        .w_full()
                                        .px(px(20.0))
                                        .child(div().w_full().h(px(1.0)).bg(t.border))
                                        .into_any_element(),
                                );
                            }

                            let active_count = client.active_access_tokens;
                            let refresh_count = client.active_refresh_tokens;
                            let has_any_token = active_count > 0 || refresh_count > 0;
                            let monogram = client_monogram_char(&client.client_id);
                            let status_line = lang.fmt_mesh_oauth_client_token_line(
                                active_count,
                                refresh_count,
                                &client.token_holder_nodes,
                            );
                            let badge_label = if client.is_dynamic {
                                tr.badge_dynamic_client
                            } else if client.has_secret {
                                tr.badge_secret_client
                            } else {
                                tr.badge_pkce_client
                            };
                            let cid_copy = client.client_id.clone();
                            let cid_revoke = client.client_id.clone();
                            let cid_remove = client.client_id.clone();

                            let node_chips_row: Option<AnyElement> = show_node_chips.then(|| {
                                let explicit_nodes = client_mcp_nodes
                                    .get(&client.client_id)
                                    .filter(|v| !v.is_empty());
                                let all_nodes_unrestricted = explicit_nodes.is_none();
                                let cid_all_nodes = client.client_id.clone();

                                let individual_node_chips: Vec<AnyElement> = mesh_nodes
                                    .iter()
                                    .enumerate()
                                    .map(|(n_idx, node)| {
                                        let node_allowed = explicit_nodes.is_none_or(|rules| {
                                            crate::config::client_rules_allow_mcp_node(
                                                rules,
                                                node.is_local,
                                                &local_node_id,
                                                &local_node_alias,
                                                &node.node_id,
                                                &node.alias,
                                            )
                                        });
                                        let cid_t = client.client_id.clone();
                                        let nid_t = node.node_id.clone();
                                        let chip_label = if node.is_local {
                                            format!("{} ({})", node.alias, tr.nodes_local_badge)
                                        } else {
                                            node.alias.clone()
                                        };
                                        render_access_toggle_chip(
                                            t,
                                            ("oauth-mcp-node-chip", idx * 100 + n_idx),
                                            chip_label,
                                            node_allowed,
                                            cx.listener(move |this, _, _, cx| {
                                                let mut g = this.app.lock().expect("app lock");
                                                match g
                                                    .toggle_client_mcp_node_access(&cid_t, &nid_t)
                                                {
                                                    Ok(()) => {
                                                        let msg = g
                                                            .language
                                                            .fmt_client_nodes_updated_toast(&cid_t);
                                                        g.show_toast(msg);
                                                    }
                                                    Err(()) => {
                                                        let msg = g
                                                    .language
                                                    .tr()
                                                    .toast_keep_at_least_one_node_for_client;
                                                        g.show_toast(msg);
                                                    }
                                                }
                                                drop(g);
                                                cx.notify();
                                            }),
                                        )
                                        .into_any_element()
                                    })
                                    .collect();

                                div()
                                    .w_full()
                                    .pl(px(50.0))
                                    .gap(px(6.0))
                                    .flex()
                                    .items_center()
                                    .flex_wrap()
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(t.muted.to_hsla())
                                            .child(format!("{}:", tr.oauth_client_mcp_nodes_label)),
                                    )
                                    .child(render_access_toggle_chip(
                                        t,
                                        ("oauth-nodes-all", idx),
                                        tr.nodes_all_chip,
                                        all_nodes_unrestricted,
                                        cx.listener(move |this, _, _, cx| {
                                            if all_nodes_unrestricted {
                                                return;
                                            }
                                            let mut g = this.app.lock().expect("app lock");
                                            if g.grant_all_mcp_nodes_to_client(&cid_all_nodes) {
                                                let msg = g
                                                    .language
                                                    .fmt_client_nodes_updated_toast(&cid_all_nodes);
                                                g.show_toast(msg);
                                            }
                                            drop(g);
                                            cx.notify();
                                        }),
                                    ))
                                    .children(individual_node_chips)
                                    .into_any_element()
                            });

                            let ws_chips_row: Option<AnyElement> = (show_ws_chips
                                && !mesh_workspaces.is_empty())
                            .then(|| {
                                let explicit_list = client_workspaces
                                    .get(&client.client_id)
                                    .filter(|v| !v.is_empty());
                                let all_unrestricted = explicit_list.is_none();
                                let cid_all = client.client_id.clone();

                                let individual_chips: Vec<AnyElement> = mesh_workspaces
                                    .iter()
                                    .enumerate()
                                    .map(|(w_idx, mws)| {
                                        let is_local_ws = mws.node_id.eq_ignore_ascii_case("local")
                                            || (!local_node_id.is_empty()
                                                && mws
                                                    .node_id
                                                    .eq_ignore_ascii_case(&local_node_id));
                                        let ws_allowed = explicit_list.is_none_or(|rules| {
                                            crate::config::client_rules_allow_workspace(
                                                rules,
                                                is_local_ws,
                                                &local_node_id,
                                                &local_node_alias,
                                                &mws.node_id,
                                                &mws.node_alias,
                                                &mws.ws_id,
                                                &mws.ws_alias,
                                            )
                                        });
                                        let cid_t = client.client_id.clone();
                                        let nid_t = mws.node_id.clone();
                                        let ws_id_t = mws.ws_id.clone();
                                        let label = if multi_node_mesh {
                                            format!("{} / {}", mws.node_alias, mws.ws_alias)
                                        } else {
                                            mws.ws_alias.clone()
                                        };
                                        render_access_toggle_chip(
                                            t,
                                            ("oauth-ws-chip", idx * 200 + w_idx),
                                            label,
                                            ws_allowed,
                                            cx.listener(move |this, _, _, cx| {
                                                let mut g = this.app.lock().expect("app lock");
                                                match g.toggle_client_qualified_workspace_access(
                                                    &cid_t, &nid_t, &ws_id_t,
                                                ) {
                                                    Ok(()) => {
                                                        let msg = g
                                                            .language
                                                            .fmt_client_ws_updated_toast(&cid_t);
                                                        g.show_toast(msg);
                                                    }
                                                    Err(()) => {
                                                        let msg = g
                                                            .language
                                                            .tr()
                                                            .toast_keep_at_least_one_ws_for_client;
                                                        g.show_toast(msg);
                                                    }
                                                }
                                                drop(g);
                                                cx.notify();
                                            }),
                                        )
                                        .into_any_element()
                                    })
                                    .collect();

                                div()
                                    .w_full()
                                    .pl(px(50.0))
                                    .gap(px(6.0))
                                    .flex()
                                    .items_center()
                                    .flex_wrap()
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(t.muted.to_hsla())
                                            .child(format!(
                                                "{}:",
                                                tr.oauth_client_workspaces_label
                                            )),
                                    )
                                    .child(render_access_toggle_chip(
                                        t,
                                        ("oauth-ws-all", idx),
                                        tr.ws_all_chip,
                                        all_unrestricted,
                                        cx.listener(move |this, _, _, cx| {
                                            if all_unrestricted {
                                                return;
                                            }
                                            let mut g = this.app.lock().expect("app lock");
                                            if g.grant_all_workspaces_to_client(&cid_all) {
                                                let msg = g
                                                    .language
                                                    .fmt_client_ws_updated_toast(&cid_all);
                                                g.show_toast(msg);
                                            }
                                            drop(g);
                                            cx.notify();
                                        }),
                                    ))
                                    .children(individual_chips)
                                    .into_any_element()
                            });

                            els.push(
                        div()
                            .w_full()
                            .px(px(20.0))
                            .py(px(15.0))
                            .gap(px(10.0))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .w_full()
                                    .gap(px(14.0))
                                    .flex()
                                    .justify_between()
                                    .items_center()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .gap(px(12.0))
                                            .flex()
                                            .items_center()
                                            .child(
                                                div()
                                                    .w(px(38.0))
                                                    .h(px(38.0))
                                                    .flex_none()
                                                    .rounded(px(10.0))
                                                    .bg(avatar_bg)
                                                    .border_1()
                                                    .border_color(avatar_border.to_hsla())
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .text_size(px(14.0))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(t.text.to_hsla())
                                                    .child(monogram),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .gap(px(4.0))
                                                    .flex()
                                                    .flex_col()
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap(px(8.0))
                                                            .flex_wrap()
                                                            .child(
                                                                div()
                                                                    .text_size(px(14.0))
                                                                    .font_weight(
                                                                        FontWeight::SEMIBOLD,
                                                                    )
                                                                    .text_color(t.text.to_hsla())
                                                                    .child(
                                                                        client.client_id.clone(),
                                                                    ),
                                                            )
                                                            .child(
                                                                div()
                                                                    .px(px(7.0))
                                                                    .py(px(2.0))
                                                                    .rounded(px(6.0))
                                                                    .bg(t.secondary)
                                                                    .text_size(px(10.5))
                                                                    .text_color(t.muted.to_hsla())
                                                                    .child(badge_label),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(12.0))
                                                            .text_color(t.muted.to_hsla())
                                                            .child(status_line),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_none()
                                            .flex()
                                            .items_center()
                                            .justify_end()
                                            .gap(px(8.0))
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(6.0))
                                                    .child(
                                                        div()
                                                            .w(px(6.0))
                                                            .h(px(6.0))
                                                            .rounded_full()
                                                            .bg(if active_count > 0 {
                                                                t.success
                                                            } else {
                                                                t.muted
                                                            }),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(12.0))
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(
                                                                if active_count > 0 {
                                                                    link_color
                                                                } else {
                                                                    t.muted
                                                                }
                                                                .to_hsla(),
                                                            )
                                                            .child(if active_count > 0 {
                                                                tr.status_connected
                                                            } else {
                                                                tr.status_idle
                                                            }),
                                                    ),
                                            )
                                            .child(waldo_button(
                                                ("oauth-copy-client", idx),
                                                t,
                                                tr.btn_copy_short,
                                                ButtonVariant::Outline,
                                                ButtonSize::Small,
                                                Some(IconName::Copy),
                                                true,
                                                false,
                                                Some(tr.btn_copy_short.into()),
                                                cx.listener(move |this, _, _, cx| {
                                                    cx.write_to_clipboard(
                                                        ClipboardItem::new_string(cid_copy.clone()),
                                                    );
                                                    let mut g =
                                                        this.app.lock().expect("app lock");
                                                    let msg = g.language.tr().btn_copied;
                                                    g.show_toast(msg);
                                                    drop(g);
                                                    cx.notify();
                                                }),
                                            ))
                                            .when(has_any_token, |row| {
                                                row.child(waldo_button(
                                                    ("oauth-revoke-client", idx),
                                                    t,
                                                    tr.btn_revoke_token,
                                                    ButtonVariant::Outline,
                                                    ButtonSize::Small,
                                                    None,
                                                    false,
                                                    false,
                                                    None,
                                                    cx.listener(move |this, _, _, cx| {
                                                        let mut g =
                                                            this.app.lock().expect("app lock");
                                                        g.revoke_mesh_oauth_client_tokens(
                                                            &cid_revoke,
                                                        );
                                                        let msg = g
                                                            .language
                                                            .fmt_revoked_client_toast(&cid_revoke);
                                                        g.show_toast(msg);
                                                        drop(g);
                                                        cx.notify();
                                                    }),
                                                ))
                                            })
                                            .child(waldo_button(
                                                ("oauth-delete-client", idx),
                                                t,
                                                tr.tip_delete_client,
                                                ButtonVariant::Ghost,
                                                ButtonSize::Small,
                                                Some(IconName::Trash),
                                                true,
                                                false,
                                                Some(tr.tip_delete_client.into()),
                                                cx.listener(move |this, _, _, cx| {
                                                    let mut g = this.app.lock().expect("app lock");
                                                    g.pending_remove_client =
                                                        Some(cid_remove.clone());
                                                    g.open_dialog(ActiveDialog::OAuthRemoveClient);
                                                    drop(g);
                                                    cx.notify();
                                                }),
                                            )),
                                    ),
                            )
                            .when_some(node_chips_row, |col, chips| col.child(chips))
                            .when_some(ws_chips_row, |col, chips| col.child(chips))
                            .into_any_element(),
                    );
                            els
                        }),
                )
                .into_any_element()
        };

        div()
            .w_full()
            .gap(px(16.0))
            .flex()
            .flex_col()
            .when_some(top_bar, |d, b| d.child(b))
            .when(has_legacy_static, |col| {
                col.child(
                    div()
                        .w_full()
                        .px(px(14.0))
                        .py(px(10.0))
                        .gap(px(10.0))
                        .rounded(px(12.0))
                        .bg(t.warning.alpha(0.11))
                        .border_1()
                        .border_color(t.warning.alpha(0.28).to_hsla())
                        .flex()
                        .justify_between()
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(12.0))
                                .text_color(t.warning.to_hsla())
                                .child(tr.legacy_static_warning),
                        )
                        .child(waldo_button(
                            "clear-legacy-static-btn",
                            t,
                            tr.btn_clear_static_secrets,
                            ButtonVariant::Outline,
                            ButtonSize::Small,
                            None,
                            false,
                            false,
                            None,
                            cx.listener(move |this, _, _, cx| {
                                {
                                    let mut g = this.app.lock().expect("app lock");
                                    g.clear_legacy_static_secrets();
                                    let msg = g.language.tr().toast_cleared_static_secrets;
                                    g.show_toast(msg);
                                }
                                this.sync_inputs_from_app(wide, cx);
                                cx.notify();
                            }),
                        )),
                )
            })
            .child(surface_card(
                t,
                if wide { 15.0 } else { 20.0 },
                t.border,
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .w_full()
                            .px(px(20.0))
                            .py(px(14.0))
                            .flex()
                            .justify_between()
                            .items_center()
                            .child(
                                div()
                                    .text_size(px(14.5))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text.to_hsla())
                                    .child(
                                        lang.fmt_registered_clients_heading(unified_clients.len()),
                                    ),
                            )
                            .when(total_tokens > 0, |row| {
                                row.child(waldo_button(
                                    "oauth-revoke-all-btn",
                                    t,
                                    tr.btn_revoke_all_tokens,
                                    ButtonVariant::Ghost,
                                    ButtonSize::Small,
                                    None,
                                    false,
                                    false,
                                    None,
                                    cx.listener(|this, _, _, cx| {
                                        this.app
                                            .lock()
                                            .expect("app lock")
                                            .open_dialog(ActiveDialog::OAuthRevokeAll);
                                        cx.notify();
                                    }),
                                ))
                            }),
                    )
                    .child(div().w_full().h(px(1.0)).bg(t.border))
                    .child(clients_body),
            ))
            .when(!local_oauth_enabled && local_mcp_enabled, |col| {
                col.child(self.render_enable_oauth_card(t, wide, cx))
            })
    }

    fn render_enable_oauth_card(
        &mut self,
        t: &Theme,
        wide: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (lang, warn, use_secret, secret_val, err_msg) = {
            let g = self.app.lock().expect("app lock");
            (
                g.language,
                g.oauth_init_warning.clone(),
                g.enable_oauth_form.use_client_secret,
                g.enable_oauth_form.client_secret.clone(),
                g.enable_oauth_form.error.clone(),
            )
        };
        let tr = lang.tr();

        let expanded_secret = div()
            .w_full()
            .gap(px(6.0))
            .flex()
            .flex_col()
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(t.muted.to_hsla())
                    .child(tr.modal_generated_secret_label),
            )
            .child(
                div()
                    .w_full()
                    .gap(px(6.0))
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(self.enable_oauth_secret_input.clone()),
                    )
                    .child(waldo_button(
                        "enable-oauth-regen-sec",
                        t,
                        tr.tip_regenerate_secret,
                        ButtonVariant::Outline,
                        ButtonSize::Small,
                        Some(IconName::Refresh),
                        true,
                        false,
                        Some(tr.tip_regenerate_secret.into()),
                        cx.listener(move |this, _, _, cx| {
                            let new_sec = OAuthService::generate_secret();
                            {
                                let mut g = this.app.lock().expect("app lock");
                                g.enable_oauth_form.client_secret = new_sec;
                                let msg = g.language.tr().toast_regenerated_client_secret;
                                g.show_toast(msg);
                            }
                            this.sync_inputs_from_app(wide, cx);
                            cx.notify();
                        }),
                    ))
                    .child(waldo_button(
                        "enable-oauth-copy-sec",
                        t,
                        tr.btn_copy_short,
                        ButtonVariant::Outline,
                        ButtonSize::Small,
                        Some(IconName::Copy),
                        false,
                        false,
                        None,
                        cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(secret_val.clone()));
                            let mut g = this.app.lock().expect("app lock");
                            let msg = g.language.tr().toast_copied_client_secret;
                            g.show_toast(msg);
                            drop(g);
                            cx.notify();
                        }),
                    )),
            )
            .into_any_element();

        let hero_body = div()
            .w_full()
            .px(px(22.0))
            .py(px(20.0))
            .gap(px(14.0))
            .flex()
            .flex_col()
            .child(
                div()
                    .w_full()
                    .gap(px(12.0))
                    .flex()
                    .items_center()
                    .child(render_waldo_logo(42.0))
                    .child(
                        div()
                            .flex_1()
                            .gap(px(3.0))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(17.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text.to_hsla())
                                    .child(tr.enable_oauth_title),
                            )
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.enable_oauth_desc),
                            ),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .gap(px(6.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(t.muted.to_hsla())
                            .child(tr.enable_oauth_cid_label),
                    )
                    .child(self.enable_oauth_cid_input.clone()),
            )
            .child(render_toggle_option_card(
                t,
                "enable_oauth_secret_card",
                use_secret,
                tr.oauth_secret_toggle_title,
                Some((tr.oauth_secret_toggle_badge, ToggleBadgeTone::Success)),
                tr.oauth_secret_toggle_desc,
                Some(expanded_secret),
                cx.listener(|this, _, _, cx| {
                    let mut g = this.app.lock().expect("app lock");
                    g.enable_oauth_form.use_client_secret = !g.enable_oauth_form.use_client_secret;
                    drop(g);
                    cx.notify();
                }),
            ))
            .when_some(err_msg, |col, err| {
                col.child(
                    div()
                        .text_size(px(12.5))
                        .text_color(t.danger.to_hsla())
                        .child(err),
                )
            })
            .child(div().w_full().flex().justify_end().child(waldo_button(
                "btn-enable-oauth-and-start",
                t,
                tr.btn_enable_oauth_and_start,
                ButtonVariant::Primary,
                ButtonSize::Normal,
                None,
                false,
                false,
                None,
                cx.listener(move |this, _, _, cx| {
                    {
                        let mut g = this.app.lock().expect("app lock");
                        g.enable_oauth_from_form();
                        let msg = g.language.tr().toast_oauth_enabled_started;
                        g.show_toast(msg);
                    }
                    this.sync_inputs_from_app(wide, cx);
                    cx.notify();
                }),
            )));

        div()
            .w_full()
            .gap(px(14.0))
            .flex()
            .flex_col()
            .when_some(warn, |col, w| {
                col.child(
                    div()
                        .w_full()
                        .px(px(14.0))
                        .py(px(10.0))
                        .rounded(px(12.0))
                        .bg(t.warning.alpha(0.12))
                        .border_1()
                        .border_color(t.warning.alpha(0.28).to_hsla())
                        .text_size(px(12.5))
                        .text_color(t.warning.to_hsla())
                        .child(w),
                )
            })
            .child(render_hero_surface_with_glow(
                t, None, true, 18.0, hero_body,
            ))
    }

    // =========================================================================
    // Unified Master-Detail Settings Workbench (`920x640px`, Quaker-Standard)
    // =========================================================================

    fn render_settings_appearance_pane(
        &mut self,
        layout: crate::gui::shell::Viewport,
        t: &Theme,
        wide: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let (
            lang,
            active_theme,
            theme_filter,
            window_blur_pref,
            compositor_blur_supported,
            reduce_motion_pref,
            close_action_pref,
        ) = {
            let g = self.app.lock().expect("app lock");
            (
                g.language,
                g.theme,
                g.theme_filter,
                g.ui_state.window_blur,
                g.compositor_supports_window_blur(),
                g.ui_state.reduce_motion,
                g.ui_state.close_action,
            )
        };
        let tr = lang.tr();
        let zh = lang == Language::ZhCn;
        let forced_reduce_motion = env_reduce_motion();
        let mod_prefix = mod_shortcut_prefix();

        // 1. Theme filter segmented bar (`全部 | 深色 | 浅色`)
        let filter_items = SettingsThemeFilter::ALL
            .into_iter()
            .map(|item| {
                let pill_id = match item {
                    SettingsThemeFilter::All => "waldo-theme-filter-all",
                    SettingsThemeFilter::Dark => "waldo-theme-filter-dark",
                    SettingsThemeFilter::Light => "waldo-theme-filter-light",
                };
                render_pill_item(
                    t,
                    pill_id,
                    item.label(lang),
                    theme_filter == item,
                    None,
                    10.0,
                    4.0,
                    12.0,
                    cx.listener(move |this, _, _, cx| {
                        this.app.lock().expect("app lock").theme_filter = item;
                        cx.notify();
                    }),
                )
            })
            .collect();
        let filter_bar = render_sliding_pill_group(
            t,
            "waldo-theme-filter-slot",
            theme_filter.index(),
            filter_items,
        );

        let filtered_themes: Vec<WaldoTheme> = WaldoTheme::ALL
            .into_iter()
            .filter(|cand| theme_filter.matches(*cand))
            .collect();

        let mut theme_grid = div().w_full().flex().flex_col().gap(ui_length(10.0));
        let cols = layout.theme_columns();
        for pair in filtered_themes.chunks(cols) {
            let mut row = div().w_full().flex().gap(ui_length(10.0));
            for &cand in pair {
                let swatch_p = cand.palette();
                let default_badge = (cand == WaldoTheme::Dark).then(|| {
                    if zh {
                        "默认".into()
                    } else {
                        "Default".into()
                    }
                });
                row = row.child(theme_swatch_card(
                    t,
                    ("waldo-theme-swatch", cand as usize),
                    &swatch_p,
                    cand.display_name(lang),
                    cand.display_subtitle(lang),
                    default_badge,
                    cand == active_theme,
                    cx.listener(move |this, _, _, cx| {
                        this.apply_theme(cand, cx);
                    }),
                ));
            }
            for _ in 0..crate::gui::shell::empty_slots(cols, pair.len()) {
                row = row.child(div().flex_1().min_w_0());
            }
            theme_grid = theme_grid.child(row);
        }

        let current_theme_summary = if zh {
            format!(
                "当前主题：{}（{}）",
                active_theme.display_name(lang),
                active_theme.display_subtitle(lang)
            )
        } else {
            format!(
                "Active theme: {} ({})",
                active_theme.display_name(lang),
                active_theme.display_subtitle(lang)
            )
        };

        // 2. Language segmented bar
        let lang_items = vec![
            render_pill_item(
                t,
                "lang_zh_cn",
                Language::ZhCn.display_name(),
                lang == Language::ZhCn,
                None,
                11.0,
                5.0,
                12.5,
                cx.listener(move |this, _, _, cx| {
                    this.switch_language(Language::ZhCn, wide, cx);
                }),
            ),
            render_pill_item(
                t,
                "lang_en_us",
                Language::EnUs.display_name(),
                lang == Language::EnUs,
                None,
                11.0,
                5.0,
                12.5,
                cx.listener(move |this, _, _, cx| {
                    this.switch_language(Language::EnUs, wide, cx);
                }),
            ),
        ];

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(ui_length(20.0))
            .child(settings_page_header(
                t,
                if zh { "外观与交互" } else { "Appearance & Interaction" },
                if zh {
                    "管理界面主题、显示语言、窗口背景模糊、界面动效与键盘快捷键。"
                } else {
                    "Manage workbench themes, display language, backdrop blur, motion, and keyboard shortcuts."
                },
                None,
            ))
            // Card 1: 10-Theme Swatch Matrix
            .child(
                settings_section_card(t, if zh { "界面主题" } else { "Interface Theme" })
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(ui_length(12.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(ui_length(12.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(if zh {
                                        "提供 10 套工作台主题，默认采用翡翠深色 / 森林浅色（Emerald & Forest）配方，切换后立即生效。"
                                    } else {
                                        "10 workbench themes led by Waldo Emerald Dark & Forest Light, applied immediately on click."
                                    }),
                            )
                            .child(filter_bar),
                    )
                    .child(theme_grid)
                    .child(div().w_full().h(px(1.0)).bg(t.border_subtle))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(ui_length(12.0))
                            .child(
                                div()
                                    .text_size(ui_length(12.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(current_theme_summary),
                            )
                            .child(waldo_button(
                                "waldo-reset-default-theme",
                                t,
                                if zh { "恢复默认主题" } else { "Reset to Default" },
                                ButtonVariant::Outline,
                                ButtonSize::Small,
                                None,
                                false,
                                active_theme == WaldoTheme::Dark,
                                None,
                                cx.listener(|this, _, _, cx| {
                                    this.apply_theme(WaldoTheme::Dark, cx);
                                }),
                            )),
                    ),
            )
            // Card 2: Language, Window Blur & Motion
            .child(
                settings_section_card(t, tr.settings_appearance_card)
                    .child(
                        div()
                            .w_full()
                            .py(ui_length(2.0))
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(ui_length(14.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .gap(ui_length(3.0))
                                    .child(
                                        div()
                                            .text_size(ui_length(13.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(t.text.to_hsla())
                                            .child(tr.settings_language_label),
                                    )
                                    .child(
                                        div()
                                            .text_size(ui_length(11.8))
                                            .text_color(t.muted.to_hsla())
                                            .child(tr.settings_language_hint),
                                    ),
                            )
                            .child(render_sliding_pill_group(
                                t,
                                "settings_lang_slot",
                                lang.index(),
                                lang_items,
                            )),
                    )
                    .child(div().w_full().h(px(1.0)).bg(t.border_subtle))
                    .child(render_toggle_option_card(
                        t,
                        "settings_window_blur_card",
                        window_blur_pref && compositor_blur_supported,
                        tr.settings_window_blur_title,
                        Some(if compositor_blur_supported {
                            (tr.settings_window_blur_badge, ToggleBadgeTone::Success)
                        } else {
                            (
                                tr.settings_window_blur_fallback_badge,
                                ToggleBadgeTone::Amber,
                            )
                        }),
                        if compositor_blur_supported {
                            tr.settings_window_blur_desc
                        } else {
                            tr.settings_window_blur_fallback_desc
                        },
                        None,
                        cx.listener(move |this, _, _, cx| {
                            let supported = crate::gui::refresh_compositor_window_blur_support();
                            let mut g = this.app.lock().expect("app lock");
                            if supported {
                                let next = if compositor_blur_supported {
                                    !g.ui_state.window_blur
                                } else {
                                    true
                                };
                                g.set_window_blur(next);
                            } else {
                                let msg = g.language.tr().toast_window_blur_unsupported;
                                g.show_toast(msg);
                            }
                            drop(g);
                            cx.notify();
                        }),
                    ))
                    .child(render_toggle_option_card(
                        t,
                        "settings_reduce_motion_card",
                        forced_reduce_motion || reduce_motion_pref,
                        if zh { "减弱界面动画" } else { "Reduce Interface Motion" },
                        forced_reduce_motion.then_some((
                            if zh { "环境变量强制生效" } else { "Env Override" },
                            ToggleBadgeTone::Amber,
                        )),
                        if zh {
                            "关闭连续脉冲与滑动过渡，界面状态切换即时响应。"
                        } else {
                            "Disable continuous ambient pulses and gliding transitions for instant state switches."
                        },
                        None,
                        cx.listener(move |this, _, _, cx| {
                            if forced_reduce_motion {
                                return;
                            }
                            let next = {
                                let mut g = this.app.lock().expect("app lock");
                                let next = !g.ui_state.reduce_motion;
                                g.set_reduce_motion(next);
                                next
                            };
                            set_reduced(cx, next);
                            cx.notify();
                        }),
                    ))
                    .child(div().w_full().h(px(1.0)).bg(t.border_subtle))
                    .child(
                        div()
                            .w_full()
                            .py(ui_length(2.0))
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(ui_length(14.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .gap(ui_length(3.0))
                                    .child(
                                        div()
                                            .text_size(ui_length(13.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(t.text.to_hsla())
                                            .child(tr.settings_close_action_label),
                                    )
                                    .child(
                                        div()
                                            .text_size(ui_length(11.8))
                                            .text_color(t.muted.to_hsla())
                                            .child(tr.settings_close_action_hint),
                                    ),
                            )
                            .child(render_sliding_pill_group(
                                t,
                                "waldo-close-action-slot",
                                close_action_pref.index(),
                                CloseAction::ALL
                                    .into_iter()
                                    .map(|act| {
                                        let pill_id = match act {
                                            CloseAction::Ask => "waldo-close-action-ask",
                                            CloseAction::MinimizeToTray => {
                                                "waldo-close-action-tray"
                                            }
                                            CloseAction::Quit => "waldo-close-action-quit",
                                        };
                                        render_pill_item(
                                            t,
                                            pill_id,
                                            act.label(lang),
                                            close_action_pref == act,
                                            None,
                                            10.0,
                                            4.5,
                                            12.0,
                                            cx.listener(move |this, _, _, cx| {
                                                this.app
                                                    .lock()
                                                    .expect("app lock")
                                                    .set_close_action(act);
                                                cx.notify();
                                            }),
                                        )
                                    })
                                    .collect(),
                            )),
                    ),
            )
            // Card 3: Keyboard Navigation Reference
            .child(
                settings_section_card(t, if zh { "键盘导航参考" } else { "Keyboard Shortcuts" })
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .gap_x(ui_length(22.0))
                            .gap_y(ui_length(10.0))
                            .child(key_hint(
                                t,
                                format!("{mod_prefix},"),
                                if zh { "打开或关闭软件设置" } else { "Toggle Preferences" },
                            ))
                            .child(key_hint(
                                t,
                                format!("{mod_prefix}K"),
                                if zh { "打开全局命令面板" } else { "Command Palette" },
                            ))
                            .child(key_hint(
                                t,
                                format!("{mod_prefix}1..6"),
                                if zh { "切换主导航视图" } else { "Switch Views" },
                            ))
                            .child(key_hint(
                                t,
                                format!("{mod_prefix}D"),
                                if zh { "切换深浅色主题" } else { "Toggle Theme Mode" },
                            ))
                            .child(key_hint(
                                t,
                                "/",
                                if zh { "聚焦任务或日志搜索" } else { "Focus Task / Log Search" },
                            ))
                            .child(key_hint(
                                t,
                                "Esc",
                                if zh { "关闭弹窗或清空筛选" } else { "Close Modal / Clear" },
                            )),
                    ),
            )
    }

    fn render_settings_server_pane(
        &mut self,
        t: &Theme,
        wide: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let (
            lang,
            mcp_http_enabled,
            mcp_stdio_enabled,
            task_tracking_mode,
            recommend_multi_agent,
            auth_token_env,
            bearer_val,
            allow_unauth,
            server_error,
        ) = {
            let g = self.app.lock().expect("app lock");
            (
                g.language,
                g.config.server.mcp_http_enabled,
                g.config.server.mcp_stdio_enabled,
                g.config.tools.task_tracking,
                g.config.tools.recommend_multi_agent,
                g.config.server.auth_token_env.clone(),
                g.settings_draft.auth_token.clone(),
                g.settings_draft.allow_unauthenticated,
                g.settings_draft.server_error.clone(),
            )
        };
        let tr = lang.tr();
        let zh = lang == Language::ZhCn;
        let task_mode_pills = [
            (
                "st_task_off",
                tr.settings_task_mode_off,
                TaskTrackingMode::Off,
            ),
            (
                "st_task_opt",
                tr.settings_task_mode_optional,
                TaskTrackingMode::Optional,
            ),
            (
                "st_task_mut",
                tr.settings_task_mode_mutations,
                TaskTrackingMode::Mutations,
            ),
            (
                "st_task_req",
                tr.settings_task_mode_required,
                TaskTrackingMode::Required,
            ),
        ]
        .into_iter()
        .map(|(id, label, mode)| {
            render_pill_item(
                t,
                id,
                label,
                task_tracking_mode == mode,
                None,
                10.0,
                6.0,
                12.5,
                cx.listener(move |this, _, _, cx| {
                    this.app
                        .lock()
                        .expect("app lock")
                        .set_task_tracking_mode(mode);
                    cx.notify();
                }),
            )
        })
        .collect();
        let task_mode_track = render_sliding_pill_group(
            t,
            "settings_task_tracking_slot",
            task_tracking_mode.index(),
            task_mode_pills,
        );
        let env_token_override = std::env::var(&auth_token_env)
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
        let has_bearer = !bearer_val.is_empty();
        let bearer_for_copy = bearer_val;

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(ui_length(20.0))
            .child(settings_page_header(
                t,
                if zh {
                    "服务与接入设置"
                } else {
                    "Access & Credentials"
                },
                if zh {
                    "管理远程网络与本机连接方式、任务追踪及备用访问密钥。"
                } else {
                    "Manage remote and local connection modes, task tracking, and fallback credentials."
                },
                None,
            ))
            .child(
                settings_section_card(t, if zh { "MCP 传输通道" } else { "MCP Transports" })
                    .child(render_toggle_option_card(
                        t,
                        "settings_mcp_http_card",
                        mcp_http_enabled,
                        tr.settings_mcp_http_title,
                        Some((tr.settings_mcp_http_badge, ToggleBadgeTone::Success)),
                        tr.settings_mcp_http_desc,
                        None,
                        cx.listener(|this, _, _, cx| {
                            this.app.lock().expect("app lock").toggle_mcp_http_feature();
                            cx.notify();
                        }),
                    ))
                    .child(render_toggle_option_card(
                        t,
                        "settings_mcp_stdio_card",
                        mcp_stdio_enabled,
                        tr.settings_mcp_stdio_title,
                        Some((tr.settings_mcp_stdio_badge, ToggleBadgeTone::Success)),
                        tr.settings_mcp_stdio_desc,
                        None,
                        cx.listener(|this, _, _, cx| {
                            this.app
                                .lock()
                                .expect("app lock")
                                .toggle_mcp_stdio_feature();
                            cx.notify();
                        }),
                    )),
            )
            .child(
                settings_section_card(t, tr.settings_task_section)
                    .child(
                        div()
                            .w_full()
                            .gap(ui_length(6.0))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(ui_length(12.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.settings_task_mode_label),
                            )
                            .child(task_mode_track)
                            .child(
                                div()
                                    .text_size(ui_length(12.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(lang.task_tracking_desc(task_tracking_mode)),
                            ),
                    )
                    .when(task_tracking_mode.is_enabled(), |card| {
                        card.child(render_toggle_option_card(
                            t,
                            "settings_recommend_multi_agent_card",
                            recommend_multi_agent,
                            tr.settings_multi_agent_title,
                            Some((tr.settings_multi_agent_badge, ToggleBadgeTone::Success)),
                            tr.settings_multi_agent_desc,
                            None,
                            cx.listener(|this, _, _, cx| {
                                this.app
                                    .lock()
                                    .expect("app lock")
                                    .toggle_recommend_multi_agent();
                                cx.notify();
                            }),
                        ))
                    }),
            )
            .child(
                settings_section_card(t, tr.settings_server_card)
                    .child(
                        div()
                            .w_full()
                            .gap(ui_length(5.0))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(ui_length(12.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.settings_bind_label),
                            )
                            .child(self.settings_bind_input.clone()),
                    )
                    .child(
                        div()
                            .w_full()
                            .gap(ui_length(5.0))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(ui_length(12.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.settings_bearer_label),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .gap(ui_length(6.0))
                                    .flex()
                                    .items_center()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .child(self.settings_bearer_input.clone()),
                                    )
                                    .when(has_bearer, |row| {
                                        row.child(waldo_button(
                                            "settings-copy-bearer",
                                            t,
                                            tr.btn_copy_short,
                                            ButtonVariant::Outline,
                                            ButtonSize::Small,
                                            Some(IconName::Copy),
                                            false,
                                            false,
                                            None,
                                            cx.listener(move |this, _, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    bearer_for_copy.clone(),
                                                ));
                                                let mut g = this.app.lock().expect("app lock");
                                                let msg = g.language.tr().toast_copied_bearer;
                                                g.show_toast(msg);
                                                drop(g);
                                                cx.notify();
                                            }),
                                        ))
                                        .child(
                                            waldo_button(
                                                "settings-clear-bearer",
                                                t,
                                                tr.btn_clear_disable,
                                                ButtonVariant::Outline,
                                                ButtonSize::Small,
                                                None,
                                                false,
                                                false,
                                                None,
                                                cx.listener(move |this, _, _, cx| {
                                                    this.app
                                                        .lock()
                                                        .expect("app lock")
                                                        .settings_draft
                                                        .auth_token
                                                        .clear();
                                                    this.sync_inputs_from_app(wide, cx);
                                                    cx.notify();
                                                }),
                                            ),
                                        )
                                    })
                                    .when(!has_bearer, |row| {
                                        row.child(waldo_button(
                                            "settings-gen-bearer",
                                            t,
                                            tr.btn_generate,
                                            ButtonVariant::Outline,
                                            ButtonSize::Small,
                                            None,
                                            false,
                                            false,
                                            None,
                                            cx.listener(move |this, _, _, cx| {
                                                this.app
                                                    .lock()
                                                    .expect("app lock")
                                                    .settings_draft
                                                    .auth_token =
                                                    format!("waldo_{}", generate_random_secret(24));
                                                this.sync_inputs_from_app(wide, cx);
                                                cx.notify();
                                            }),
                                        ))
                                    }),
                            )
                            .when(env_token_override, |col| {
                                col.child(
                                    div()
                                        .text_size(ui_length(11.5))
                                        .text_color(t.warning.to_hsla())
                                        .child(tr.settings_env_token_override),
                                )
                            }),
                    )
                    .child(render_toggle_option_card(
                        t,
                        "settings_allow_unauth_card",
                        allow_unauth,
                        tr.settings_allow_unauth_title,
                        Some((tr.settings_allow_unauth_badge, ToggleBadgeTone::Amber)),
                        tr.settings_allow_unauth_desc,
                        None,
                        cx.listener(|this, _, _, cx| {
                            let mut g = this.app.lock().expect("app lock");
                            g.settings_draft.allow_unauthenticated =
                                !g.settings_draft.allow_unauthenticated;
                            drop(g);
                            cx.notify();
                        }),
                    ))
                    .when_some(server_error, |col, err| {
                        col.child(
                            div()
                                .w_full()
                                .px(ui_length(12.0))
                                .py(ui_length(9.0))
                                .rounded(ui_length(9.0))
                                .bg(t.danger.alpha(0.10))
                                .border_1()
                                .border_color(t.danger.alpha(0.32).to_hsla())
                                .text_size(ui_length(12.0))
                                .text_color(t.danger.to_hsla())
                                .child(err),
                        )
                    })
                    .child(div().w_full().flex().justify_end().child(waldo_button(
                        "settings-save-restart-btn",
                        t,
                        tr.btn_save_restart_server,
                        ButtonVariant::Primary,
                        ButtonSize::Small,
                        None,
                        false,
                        false,
                        None,
                        cx.listener(|this, _, _, cx| {
                            let mut g = this.app.lock().expect("app lock");
                            match g.apply_server_settings() {
                                Ok(()) => {
                                    g.settings_draft.server_error = None;
                                    let msg = g.language.tr().toast_saved_server_settings;
                                    g.show_toast(msg);
                                }
                                Err(err) => g.settings_draft.server_error = Some(err),
                            }
                            drop(g);
                            cx.notify();
                        }),
                    ))),
            )
    }

    fn render_settings_diagnostics_pane(&self, t: &Theme, cx: &mut Context<Self>) -> gpui::Div {
        let (
            lang,
            server_status,
            bind,
            node_alias,
            node_id,
            ws_count,
            peer_total,
            peer_online,
            oauth_clients,
            cfg_path,
            ui_path,
            audit_path,
        ) = {
            let g = self.app.lock().expect("app lock");
            let total_peers = g.cluster_snapshot.peers.len();
            let online_peers = g.cluster_snapshot.peers.iter().filter(|p| p.online).count();
            let oauth_cnt = g.oauth_snapshot.as_ref().map_or(0, |s| s.clients.len());
            (
                g.language,
                g.server_status.clone(),
                g.config.server.bind.clone(),
                g.config.cluster.node_alias.clone(),
                g.config.cluster.node_id.clone(),
                g.config.workspaces.len(),
                total_peers,
                online_peers,
                oauth_cnt,
                g.config_path.clone(),
                g.ui_state_path.clone(),
                g.config.audit.log_file.clone(),
            )
        };
        let tr = lang.tr();
        let zh = lang == Language::ZhCn;

        let status_label = match server_status {
            ServerStatus::Running { .. } => {
                if zh {
                    format!("运行中 ({bind})")
                } else {
                    format!("Running ({bind})")
                }
            }
            ServerStatus::Stopped => {
                if zh {
                    "已暂停".to_string()
                } else {
                    "Paused".to_string()
                }
            }
            ServerStatus::Error(ref e) => {
                if zh {
                    format!("异常：{e}")
                } else {
                    format!("Error: {e}")
                }
            }
        };

        let endpoint_url = format!("http://{bind}/mcp");
        let endpoint_copy = endpoint_url.clone();
        let copy_endpoint_btn = waldo_button(
            "diag-copy-endpoint",
            t,
            tr.btn_copy_short,
            ButtonVariant::Outline,
            ButtonSize::Small,
            Some(IconName::Copy),
            false,
            false,
            None,
            cx.listener(move |this, _, _, cx| {
                this.trigger_copy_endpoint(endpoint_copy.clone(), cx);
            }),
        )
        .into_any_element();

        let make_path_copy =
            |btn_id: &'static str, raw_opt: Option<String>, cx: &mut Context<Self>| {
                raw_opt.map(|raw| {
                    waldo_button(
                        btn_id,
                        t,
                        tr.btn_copy_short,
                        ButtonVariant::Outline,
                        ButtonSize::Small,
                        Some(IconName::Copy),
                        false,
                        false,
                        None,
                        cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(raw.clone()));
                            let mut g = this.app.lock().expect("app lock");
                            let msg = if g.language == Language::ZhCn {
                                "路径已复制到剪贴板"
                            } else {
                                "Path copied to clipboard"
                            };
                            g.show_toast(msg);
                            drop(g);
                            cx.notify();
                        }),
                    )
                    .into_any_element()
                })
            };

        let cfg_display = cfg_path
            .as_deref()
            .map(shorten_home_path)
            .unwrap_or_else(|| if zh { "内存态运行" } else { "In-memory" }.to_string());
        let ui_display = ui_path
            .as_deref()
            .map(shorten_home_path)
            .unwrap_or_else(|| if zh { "未落盘" } else { "Not persisted" }.to_string());
        let audit_display = audit_path
            .as_deref()
            .map(shorten_home_path)
            .unwrap_or_else(|| {
                if zh {
                    "仅内存环形缓冲"
                } else {
                    "In-memory ring buffer"
                }
                .to_string()
            });

        let cfg_copy_btn = make_path_copy(
            "diag-copy-cfg",
            cfg_path.as_ref().map(|p| p.display().to_string()),
            cx,
        );
        let ui_copy_btn = make_path_copy(
            "diag-copy-ui",
            ui_path.as_ref().map(|p| p.display().to_string()),
            cx,
        );
        let audit_copy_btn = make_path_copy(
            "diag-copy-audit",
            audit_path.as_ref().map(|p| p.display().to_string()),
            cx,
        );

        let cluster_summary = if zh {
            format!("{ws_count} 个工作区 · {peer_online}/{peer_total} 个节点在线")
        } else {
            format!("{ws_count} workspaces · {peer_online}/{peer_total} peers online")
        };

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(ui_length(20.0))
            .child(settings_page_header(
                t,
                if zh {
                    "运行状态与路径诊断"
                } else {
                    "Runtime & Path Diagnostics"
                },
                if zh {
                    "检视本机节点身份、远程 MCP 接入端点及本地配置文件与审计日志存储位置。"
                } else {
                    "Inspect local node identity, remote MCP endpoint URL, and configuration & audit log paths."
                },
                None,
            ))
            .child(
                settings_section_card(t, if zh { "服务与节点概览" } else { "Service & Node Summary" })
                    .child(settings_kv_row(
                        t,
                        if zh { "本地监听状态" } else { "Listener Status" },
                        status_label,
                        false,
                        None,
                    ))
                    .child(div().w_full().h(px(1.0)).bg(t.border_subtle))
                    .child(settings_kv_row(
                        t,
                        if zh { "HTTP MCP 接入端点" } else { "HTTP MCP Endpoint" },
                        endpoint_url,
                        true,
                        Some(copy_endpoint_btn),
                    ))
                    .child(div().w_full().h(px(1.0)).bg(t.border_subtle))
                    .child(settings_kv_row(
                        t,
                        if zh { "本机节点别名" } else { "Local Node Alias" },
                        format!("{node_alias} ({node_id})"),
                        true,
                        None,
                    ))
                    .child(div().w_full().h(px(1.0)).bg(t.border_subtle))
                    .child(settings_kv_row(
                        t,
                        if zh { "工作区与节点规模" } else { "Workspaces & Mesh Peers" },
                        cluster_summary,
                        false,
                        None,
                    ))
                    .child(div().w_full().h(px(1.0)).bg(t.border_subtle))
                    .child(settings_kv_row(
                        t,
                        if zh { "已授权 OAuth 客户端" } else { "Authorized OAuth Clients" },
                        oauth_clients.to_string(),
                        true,
                        None,
                    )),
            )
            .child(
                settings_section_card(
                    t,
                    if zh {
                        "本地配置与数据路径"
                    } else {
                        "Configuration & Data Paths"
                    },
                )
                .child(settings_kv_row(
                    t,
                    if zh { "主配置文件" } else { "Config File" },
                    cfg_display,
                    true,
                    cfg_copy_btn,
                ))
                .child(div().w_full().h(px(1.0)).bg(t.border_subtle))
                .child(settings_kv_row(
                    t,
                    if zh { "界面偏好文件" } else { "UI Preferences" },
                    ui_display,
                    true,
                    ui_copy_btn,
                ))
                .child(div().w_full().h(px(1.0)).bg(t.border_subtle))
                .child(settings_kv_row(
                    t,
                    if zh { "审计日志文件" } else { "Audit Log File" },
                    audit_display,
                    true,
                    audit_copy_btn,
                )),
            )
    }

    fn render_settings_updates_pane(&self, t: &Theme, cx: &mut Context<Self>) -> gpui::Div {
        let (lang, snap, phase, in_flight, restarting, auto_check, skipped_ver) = {
            let g = self.app.lock().expect("app lock");
            (
                g.language,
                g.update_ui.snapshot.clone(),
                g.effective_update_phase(),
                g.update_ui.in_flight.is_some(),
                g.update_ui.restarting,
                g.ui_state.auto_check_updates,
                g.ui_state.skipped_update_version.clone(),
            )
        };
        let tr = lang.tr();
        let zh = lang == Language::ZhCn;

        let header_badge = match (&snap, phase) {
            (Some(_), Some(UpdatePhase::ReadyToRestart)) => Some((
                tr.update_badge_ready,
                theme_color(t, Color::hex(0xd8ecd7), Color::hex(0x1b3b30)),
                theme_color(t, Color::hex(0x1e502b), Color::hex(0x88e8c3)),
            )),
            (Some(s), Some(UpdatePhase::Available))
                if s.supported || s.target_version.is_some() =>
            {
                Some((
                    tr.update_badge_available,
                    theme_color(t, Color::hex(0xf6ead3), Color::hex(0x312618)),
                    theme_color(t, Color::hex(0x895313), Color::hex(0xebb057)),
                ))
            }
            (Some(s), Some(UpdatePhase::Idle)) if s.target_version.is_some() => Some((
                tr.update_badge_available,
                theme_color(t, Color::hex(0xf6ead3), Color::hex(0x312618)),
                theme_color(t, Color::hex(0x895313), Color::hex(0xebb057)),
            )),
            (Some(_), Some(UpdatePhase::Failed)) => {
                Some((tr.update_badge_failed, t.danger.alpha(0.14), t.danger))
            }
            _ => None,
        }
        .map(|(chip_label, chip_bg, chip_fg)| {
            div()
                .px(ui_length(9.0))
                .py(ui_length(3.0))
                .rounded(ui_length(6.0))
                .bg(chip_bg)
                .text_size(ui_length(11.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(chip_fg.to_hsla())
                .child(chip_label)
                .into_any_element()
        });

        let info_bg = theme_color(t, Color::hex(0xf4f6f0), Color::hex(0x141c22));
        let info_border = theme_color(t, Color::hex(0xdce2d6), t.border);
        let current_ver = snap
            .as_ref()
            .map(|s| s.current_version.clone())
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
        let target_ver_opt = snap
            .as_ref()
            .and_then(|s| s.target_version.as_deref())
            .map(String::from);

        let phase_feedback_and_actions: AnyElement = match (&snap, phase) {
            (None, _) => div()
                .w_full()
                .flex()
                .gap(ui_length(8.0))
                .child(waldo_button(
                    "upd-open-releases-init",
                    t,
                    tr.update_btn_open_releases,
                    ButtonVariant::Outline,
                    ButtonSize::Small,
                    None,
                    false,
                    false,
                    None,
                    |_, _, _| {
                        let _ = open_releases_page();
                    },
                ))
                .into_any_element(),
            (Some(s), Some(ph)) => {
                let cancelling = matches!(s.note, Some(UpdateStatusNote::CancellingDownload));
                let feedback_el: Option<AnyElement> = match ph {
                    UpdatePhase::Idle => s.localized_message(lang).map(|msg| {
                        let fg = if !s.supported && s.target_version.is_none() {
                            t.muted
                        } else {
                            t.text.alpha(0.88)
                        };
                        div()
                            .text_size(ui_length(12.0))
                            .text_color(fg.to_hsla())
                            .child(msg)
                            .into_any_element()
                    }),
                    UpdatePhase::Checking => Some(
                        div()
                            .text_size(ui_length(12.0))
                            .text_color(t.muted.to_hsla())
                            .child(tr.update_checking_status)
                            .into_any_element(),
                    ),
                    UpdatePhase::Available => {
                        let (msg, fg) = if s.supported {
                            (
                                s.localized_message(lang).unwrap_or_else(|| {
                                    lang.fmt_update_available_in_app(
                                        s.target_version.as_deref().unwrap_or_default(),
                                    )
                                }),
                                t.text,
                            )
                        } else {
                            (
                                s.localized_message(lang)
                                    .unwrap_or_else(|| tr.update_note_manual_required.to_string()),
                                t.muted,
                            )
                        };
                        Some(
                            div()
                                .text_size(ui_length(12.0))
                                .text_color(fg.to_hsla())
                                .child(msg)
                                .into_any_element(),
                        )
                    }
                    UpdatePhase::Downloading | UpdatePhase::Verifying | UpdatePhase::Installing => {
                        let stage = match ph {
                            UpdatePhase::Downloading if cancelling => tr.update_stage_cancelling,
                            UpdatePhase::Downloading => tr.update_stage_downloading,
                            UpdatePhase::Verifying => tr.update_stage_verifying,
                            _ => tr.update_stage_installing,
                        };
                        let progress =
                            describe_download_progress(s.downloaded_bytes, s.total_bytes, lang);
                        let track_bg = theme_color(t, Color::hex(0xe2e7dc), Color::hex(0x202b33));
                        let bar_fg = if ph == UpdatePhase::Installing {
                            t.success
                        } else {
                            t.accent
                        };
                        let ratio = progress.ratio.unwrap_or(0.0).clamp(0.0, 1.0);

                        Some(
                            div()
                                .w_full()
                                .px(ui_length(14.0))
                                .py(ui_length(12.0))
                                .gap(ui_length(9.0))
                                .rounded(ui_length(11.0))
                                .bg(info_bg)
                                .border_1()
                                .border_color(info_border.to_hsla())
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .w_full()
                                        .flex()
                                        .justify_between()
                                        .items_center()
                                        .gap(ui_length(10.0))
                                        .child(
                                            div()
                                                .text_size(ui_length(12.0))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(t.text.to_hsla())
                                                .child(stage),
                                        )
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(ui_length(11.5))
                                                .text_color(t.muted.to_hsla())
                                                .child(progress.label),
                                        ),
                                )
                                .child(render_animated_progress_bar(
                                    "settings-upd-progress-bar",
                                    track_bg,
                                    bar_fg,
                                    ratio,
                                ))
                                .into_any_element(),
                        )
                    }
                    UpdatePhase::ReadyToRestart => {
                        let (msg, notice_bg, notice_border, notice_fg) = if s.retryable {
                            (
                                s.localized_message(lang).unwrap_or_else(|| {
                                    tr.update_restart_failed_fallback.to_string()
                                }),
                                t.danger.alpha(0.10),
                                t.danger.alpha(0.32),
                                t.danger,
                            )
                        } else {
                            (
                                lang.fmt_update_ready_to_restart(
                                    s.target_version.as_deref().unwrap_or(""),
                                ),
                                theme_color(t, Color::hex(0xe8f3e7), Color::hex(0x182e26)),
                                theme_color(t, Color::hex(0xa5c8a6), Color::hex(0x2f5a4b)),
                                theme_color(t, Color::hex(0x1f4d2b), Color::hex(0x9ee8cb)),
                            )
                        };
                        Some(
                            div()
                                .w_full()
                                .px(ui_length(13.0))
                                .py(ui_length(10.0))
                                .rounded(ui_length(10.0))
                                .bg(notice_bg)
                                .border_1()
                                .border_color(notice_border.to_hsla())
                                .text_size(ui_length(12.0))
                                .text_color(notice_fg.to_hsla())
                                .child(msg)
                                .into_any_element(),
                        )
                    }
                    UpdatePhase::Failed => {
                        let msg = s
                            .localized_message(lang)
                            .unwrap_or_else(|| tr.update_failed_fallback.to_string());
                        Some(
                            div()
                                .w_full()
                                .px(ui_length(13.0))
                                .py(ui_length(10.0))
                                .rounded(ui_length(10.0))
                                .bg(t.danger.alpha(0.10))
                                .border_1()
                                .border_color(t.danger.alpha(0.32).to_hsla())
                                .text_size(ui_length(12.0))
                                .text_color(t.danger.to_hsla())
                                .child(msg)
                                .into_any_element(),
                        )
                    }
                };

                let actions_el: Option<AnyElement> = match ph {
                    UpdatePhase::Idle
                    | UpdatePhase::Checking
                    | UpdatePhase::Available
                    | UpdatePhase::Failed => {
                        let checking = ph == UpdatePhase::Checking;
                        let can_check =
                            !in_flight && !restarting && (ph != UpdatePhase::Failed || s.retryable);
                        let check_label = if ph == UpdatePhase::Failed && s.retryable {
                            tr.update_btn_retry
                        } else {
                            tr.update_btn_check
                        };
                        let release_primary =
                            !s.supported && s.target_version.is_some() && !checking;
                        Some(
                            div()
                                .w_full()
                                .flex()
                                .items_center()
                                .gap(ui_length(8.0))
                                .flex_wrap()
                                .child(waldo_button_with_spinner(
                                    "upd-check-btn",
                                    t,
                                    check_label,
                                    ButtonVariant::Outline,
                                    ButtonSize::Small,
                                    Some(IconName::Refresh),
                                    checking,
                                    false,
                                    !can_check,
                                    checking.then(|| tr.update_btn_checking.into()),
                                    cx.listener(|this, _, _, cx| {
                                        this.app
                                            .lock()
                                            .expect("app lock")
                                            .start_update_check(false);
                                        cx.notify();
                                    }),
                                ))
                                .when(ph == UpdatePhase::Available && s.supported, |row| {
                                    row.child(waldo_button(
                                        "upd-install-btn",
                                        t,
                                        tr.update_btn_install,
                                        ButtonVariant::Primary,
                                        ButtonSize::Small,
                                        None,
                                        false,
                                        in_flight || restarting,
                                        None,
                                        cx.listener(|this, _, _, cx| {
                                            this.app
                                                .lock()
                                                .expect("app lock")
                                                .start_update_install();
                                            cx.notify();
                                        }),
                                    ))
                                })
                                .child(waldo_button(
                                    "upd-open-releases-btn",
                                    t,
                                    tr.update_btn_open_releases,
                                    if release_primary {
                                        ButtonVariant::Primary
                                    } else {
                                        ButtonVariant::Outline
                                    },
                                    ButtonSize::Small,
                                    None,
                                    false,
                                    false,
                                    None,
                                    |_, _, _| {
                                        let _ = open_releases_page();
                                    },
                                ))
                                .into_any_element(),
                        )
                    }
                    UpdatePhase::Downloading => {
                        let cancel_label = if cancelling {
                            tr.update_btn_cancelling
                        } else {
                            tr.update_btn_cancel_download
                        };
                        Some(
                            div()
                                .w_full()
                                .flex()
                                .items_center()
                                .gap(ui_length(8.0))
                                .child(waldo_button(
                                    "upd-cancel-btn",
                                    t,
                                    cancel_label,
                                    ButtonVariant::Outline,
                                    ButtonSize::Small,
                                    None,
                                    false,
                                    cancelling,
                                    None,
                                    cx.listener(|this, _, _, cx| {
                                        this.app.lock().expect("app lock").cancel_update_install();
                                        cx.notify();
                                    }),
                                ))
                                .into_any_element(),
                        )
                    }
                    UpdatePhase::Verifying | UpdatePhase::Installing => None,
                    UpdatePhase::ReadyToRestart => {
                        let restart_label = if s.retryable {
                            tr.update_btn_retry_restart
                        } else {
                            tr.update_btn_restart_now
                        };
                        Some(
                            div()
                                .w_full()
                                .flex()
                                .items_center()
                                .gap(ui_length(8.0))
                                .child(waldo_button_with_spinner(
                                    "upd-restart-btn",
                                    t,
                                    restart_label,
                                    ButtonVariant::Primary,
                                    ButtonSize::Small,
                                    Some(IconName::Refresh),
                                    restarting,
                                    false,
                                    restarting,
                                    restarting.then(|| tr.update_btn_restarting.into()),
                                    cx.listener(|this, _, _, cx| {
                                        this.app.lock().expect("app lock").start_update_restart();
                                        cx.notify();
                                    }),
                                ))
                                .into_any_element(),
                        )
                    }
                };

                div()
                    .w_full()
                    .gap(ui_length(12.0))
                    .flex()
                    .flex_col()
                    .when_some(feedback_el, |d, el| d.child(el))
                    .when_some(actions_el, |d, el| d.child(el))
                    .into_any_element()
            }
            _ => div().into_any_element(),
        };

        let mut version_card = settings_section_card(
            t,
            if zh {
                "版本信息"
            } else {
                "Version Information"
            },
        )
        .child(settings_kv_row(
            t,
            tr.update_current_version_label,
            format!("Waldo v{current_ver}"),
            true,
            None,
        ));
        if let Some(target_ver) = target_ver_opt {
            version_card = version_card
                .child(div().w_full().h(px(1.0)).bg(t.border_subtle))
                .child(settings_kv_row(
                    t,
                    tr.update_target_version_label,
                    format!("Waldo v{target_ver}"),
                    true,
                    None,
                ));
        }
        version_card = version_card
            .child(div().w_full().h(px(1.0)).bg(t.border_subtle))
            .child(phase_feedback_and_actions);

        let mut policy_card =
            settings_section_card(t, if zh { "更新策略" } else { "Update Policy" }).child(
                render_toggle_option_card(
                    t,
                    "settings_auto_check_updates_card",
                    auto_check,
                    tr.update_auto_check_title,
                    Some((tr.update_auto_check_badge, ToggleBadgeTone::Success)),
                    tr.update_auto_check_desc,
                    None,
                    cx.listener(|this, _, _, cx| {
                        let mut g = this.app.lock().expect("app lock");
                        let next = !g.ui_state.auto_check_updates;
                        g.set_auto_check_updates(next);
                        drop(g);
                        cx.notify();
                    }),
                ),
            );
        if let Some(skipped) = skipped_ver {
            policy_card = policy_card.child(
                div()
                    .w_full()
                    .px(ui_length(14.0))
                    .py(ui_length(11.0))
                    .gap(ui_length(12.0))
                    .rounded(ui_length(11.0))
                    .bg(info_bg)
                    .border_1()
                    .border_color(info_border.to_hsla())
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .gap(ui_length(3.0))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(ui_length(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.text.to_hsla())
                                    .child(lang.fmt_update_skipped_version_label(&skipped)),
                            )
                            .child(
                                div()
                                    .text_size(ui_length(11.5))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.update_skipped_version_desc),
                            ),
                    )
                    .child(waldo_button(
                        "upd-restore-skipped-btn",
                        t,
                        tr.update_btn_restore_reminder,
                        ButtonVariant::Outline,
                        ButtonSize::Small,
                        None,
                        false,
                        false,
                        None,
                        cx.listener(|this, _, _, cx| {
                            let mut g = this.app.lock().expect("app lock");
                            g.ui_state.skipped_update_version = None;
                            g.flush_ui_state();
                            drop(g);
                            cx.notify();
                        }),
                    )),
            );
        }

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(ui_length(20.0))
            .child(settings_page_header(
                t,
                tr.settings_updates_card,
                tr.settings_updates_sub,
                header_badge,
            ))
            .child(version_card)
            .child(policy_card)
    }

    // =========================================================================
    // All 8 Modals & Danger Alert Dialogs
    // =========================================================================

    pub(crate) fn render_active_modal_layer(
        &mut self,
        layout: crate::gui::shell::Viewport,
        t: &Theme,
        wide: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let active_dialog = {
            let g = self.app.lock().expect("app lock");
            if let Some(dlg) = g.active_dialog {
                self.last_modal_dialog = Some(dlg);
                match dlg {
                    ActiveDialog::OAuthRemoveClient => {
                        if let Some(ref cid) = g.pending_remove_client {
                            self.last_modal_target_label = cid.clone();
                        }
                    }
                    ActiveDialog::WorkspaceRemoveConfirm => {
                        if let Some(ref rem) = g.pending_remove_workspace_remote {
                            self.last_modal_target_label =
                                format!("{}\0{}", rem.node_alias, rem.ws_alias);
                        } else if let Some(alias) = g
                            .pending_remove_workspace
                            .as_deref()
                            .and_then(|id| g.config.workspaces.iter().find(|w| w.id == id))
                            .map(|w| w.alias.clone())
                        {
                            self.last_modal_target_label = alias;
                        }
                    }
                    _ => {}
                }
            }
            g.active_dialog
        };

        let Some(dialog_to_render) = active_dialog.or(self.last_modal_dialog) else {
            return div().into_any_element();
        };

        let is_open = active_dialog.is_some();
        let theme_copy = *t;
        let view_entity = cx.entity();

        animated_presence_with_cx(
            "waldo-modal-layer-presence",
            is_open,
            DURATION_FAST,
            Duration::from_millis(120),
            move |progress, interactive, _window, cx| {
                view_entity.update(cx, |this, cx| {
                    this.dispatch_modal_dialog(
                        layout,
                        &theme_copy,
                        wide,
                        dialog_to_render,
                        progress,
                        interactive,
                        scrim_corners,
                        cx,
                    )
                })
            },
        )
        .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_modal_dialog(
        &mut self,
        layout: crate::gui::shell::Viewport,
        t: &Theme,
        wide: bool,
        dialog: ActiveDialog,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match dialog {
            ActiveDialog::Settings => self.render_settings_modal(
                layout,
                t,
                wide,
                progress,
                interactive,
                scrim_corners,
                cx,
            ),
            ActiveDialog::LogDetail => {
                self.render_log_detail_modal(t, progress, interactive, scrim_corners, cx)
            }
            ActiveDialog::CommandPalette => {
                self.render_command_palette_modal(t, wide, progress, interactive, scrim_corners, cx)
            }
            ActiveDialog::ClosePrompt => {
                self.render_close_prompt_modal(t, progress, interactive, scrim_corners, cx)
            }
            ActiveDialog::OAuthNewClient => self.render_oauth_new_client_modal(
                t,
                wide,
                progress,
                interactive,
                scrim_corners,
                cx,
            ),
            ActiveDialog::WorkspaceEditor => self.render_workspace_editor_modal(
                t,
                wide,
                progress,
                interactive,
                scrim_corners,
                cx,
            ),
            ActiveDialog::ConfirmFullControl => {
                self.render_full_control_alert(t, progress, interactive, scrim_corners, cx)
            }
            ActiveDialog::OAuthRevokeAll => {
                self.render_oauth_revoke_all_alert(t, progress, interactive, scrim_corners, cx)
            }
            ActiveDialog::OAuthRemoveClient => {
                self.render_oauth_remove_client_alert(t, progress, interactive, scrim_corners, cx)
            }
            ActiveDialog::WorkspaceRemoveConfirm => {
                self.render_workspace_remove_alert(t, progress, interactive, scrim_corners, cx)
            }
            ActiveDialog::NodeInvite => {
                self.render_node_invite_modal(t, wide, progress, interactive, scrim_corners, cx)
            }
            ActiveDialog::NodeJoinUpstream => self.render_node_join_upstream_modal(
                t,
                wide,
                progress,
                interactive,
                scrim_corners,
                cx,
            ),
            ActiveDialog::NodeAirlock => {
                self.render_node_airlock_modal(t, wide, progress, interactive, scrim_corners, cx)
            }
            ActiveDialog::NodeRevokeConfirm => {
                self.render_node_revoke_alert(t, progress, interactive, scrim_corners, cx)
            }
            ActiveDialog::NodeAliasEditor => {
                self.render_node_alias_modal(t, wide, progress, interactive, scrim_corners, cx)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_settings_modal(
        &mut self,
        layout: crate::gui::shell::Viewport,
        t: &Theme,
        wide: bool,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (lang, settings_tab, posture, ws_count, update_badge) = {
            let g = self.app.lock().expect("app lock");
            (
                g.language,
                g.settings_tab,
                g.service_posture(),
                g.config.workspaces.len(),
                g.header_update_badge(),
            )
        };
        let tr = lang.tr();
        let zh = lang == Language::ZhCn;
        let reduced = is_reduced(cx);

        let update_nav_dot = match update_badge {
            Some(UpdateBadgeState::ReadyToRestart { .. }) => Some(t.success_bright),
            Some(UpdateBadgeState::Available { .. } | UpdateBadgeState::InProgress { .. }) => {
                Some(t.accent)
            }
            None => None,
        };

        let nav_specs: [(SettingsTab, IconName, &'static str, Option<Color>); 4] = [
            (
                SettingsTab::Appearance,
                IconName::Layers,
                if zh { "外观与交互" } else { "Appearance" },
                None,
            ),
            (
                SettingsTab::ServerAuth,
                IconName::Sliders,
                if zh {
                    "服务与凭证"
                } else {
                    "Server & Auth"
                },
                None,
            ),
            (
                SettingsTab::Diagnostics,
                IconName::Activity,
                if zh { "运行与诊断" } else { "Diagnostics" },
                None,
            ),
            (
                SettingsTab::Updates,
                IconName::Refresh,
                if zh { "软件更新" } else { "Updates" },
                update_nav_dot,
            ),
        ];

        let nav_items: Vec<AnyElement> = nav_specs
            .into_iter()
            .map(|(tab, icon, label, dot)| {
                settings_nav_item(
                    t,
                    ("waldo-settings-tab", tab.index()),
                    icon,
                    label,
                    tab == settings_tab,
                    dot,
                    cx.listener(move |this, _, _, cx| {
                        if !interactive {
                            return;
                        }
                        {
                            let mut g = this.app.lock().expect("app lock");
                            g.settings_tab = tab;
                            if tab == SettingsTab::Updates && g.update_ui.snapshot.is_none() {
                                g.start_update_check(true);
                            }
                        }
                        cx.notify();
                    }),
                )
            })
            .collect();

        let (status_color, status_pulse, status_text) = match posture {
            crate::gui::NodeServicePosture::HttpMcpRunning => (
                t.success_bright,
                (!reduced).then_some(0.65),
                if zh {
                    "服务运行中"
                } else {
                    "Server Running"
                },
            ),
            crate::gui::NodeServicePosture::StdioReady => {
                (t.success_bright, None, tr.sidebar_stdio_ready)
            }
            crate::gui::NodeServicePosture::PeerNodeActive => (
                t.success_bright,
                (!reduced).then_some(0.65),
                tr.sidebar_peer_running,
            ),
            crate::gui::NodeServicePosture::Error => (
                t.danger,
                None,
                if zh { "监听异常" } else { "Listener Error" },
            ),
            crate::gui::NodeServicePosture::Paused => (
                t.muted,
                None,
                if zh {
                    "服务已暂停"
                } else {
                    "Server Paused"
                },
            ),
        };

        let rail_footer = SettingsWorkbenchFooter {
            status_color,
            status_pulse,
            status_text: status_text.into(),
            summary_text: if zh {
                format!("{ws_count} 个工作区").into()
            } else {
                format!("{ws_count} workspaces").into()
            },
            version_text: format!("Waldo v{}", env!("CARGO_PKG_VERSION")).into(),
        };

        let raw_pane = match settings_tab {
            SettingsTab::Appearance => self.render_settings_appearance_pane(layout, t, wide, cx),
            SettingsTab::ServerAuth => self.render_settings_server_pane(t, wide, cx),
            SettingsTab::Diagnostics => self.render_settings_diagnostics_pane(t, cx),
            SettingsTab::Updates => self.render_settings_updates_pane(t, cx),
        };
        let pane_slot = std::rc::Rc::new(std::cell::RefCell::new(Some(raw_pane)));
        let animated_pane = animated_enter(
            ("waldo-settings-pane-enter", settings_tab.index()),
            DURATION_FAST,
            ease_out_cubic,
            move |delta| {
                let inner = pane_slot.borrow_mut().take().unwrap_or_else(div);
                div()
                    .w_full()
                    .opacity(delta)
                    .mt(lerp_px(4.0, 0.0, delta))
                    .child(inner)
                    .into_any_element()
            },
        );

        let (width, height) = layout.settings_size();
        super::workbench::settings_workbench_modal_sized(
            t,
            "modal-settings",
            if zh { "软件设置" } else { "Preferences" },
            if zh {
                "外观主题、MCP 监听凭证、路径诊断与软件更新"
            } else {
                "Workbench themes, MCP listener & credentials, diagnostics, and software updates"
            },
            "PREFERENCES",
            settings_tab.index(),
            nav_items,
            rail_footer,
            animated_pane,
            None,
            progress,
            interactive,
            scrim_corners,
            width,
            height,
            cx.listener(|this, _, window, cx| {
                this.app
                    .lock()
                    .expect("app lock")
                    .close_dialog(ActiveDialog::Settings);
                window.focus(&this.root_focus, cx);
                cx.notify();
            }),
        )
        .into_any_element()
    }

    fn render_log_detail_modal(
        &self,
        t: &Theme,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (lang, cached_opt) = {
            let g = self.app.lock().expect("app lock");
            (g.language, g.inspected_log.clone())
        };
        let Some(cached) = cached_opt else {
            return div().into_any_element();
        };
        let tr = lang.tr();
        let diff_h = ((cached.diff_lines.len() as i32) * 20 + 24).clamp(64, 176) as f32;
        let json_h = (cached.json_lines * 19 + 24).clamp(72, 184) as f32;
        let full_json = serde_json::to_string_pretty(&cached.entry).unwrap_or_default();

        let body = div()
            .w_full()
            .gap(px(14.0))
            .flex()
            .flex_col()
            .child(
                div()
                    .text_size(px(12.5))
                    .text_color(t.muted.to_hsla())
                    .child(cached.description),
            )
            .when_some(cached.task_lineage, |col, lineage| {
                col.child(
                    div()
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(8.0))
                        .bg(t.selection)
                        .font_family("monospace")
                        .text_size(px(12.0))
                        .text_color(t.accent.to_hsla())
                        .child(lineage),
                )
            })
            .child(
                div()
                    .font_family("monospace")
                    .text_size(px(13.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.text.to_hsla())
                    .child(cached.target),
            )
            .when(cached.is_blocked, |col| {
                col.child(
                    div()
                        .w_full()
                        .p(px(12.0))
                        .gap(px(4.0))
                        .rounded(px(10.0))
                        .bg(t.warning.alpha(0.13))
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(t.warning.to_hsla())
                                .child(tr.log_blocked_banner_title),
                        )
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(t.warning.to_hsla())
                                .child(cached.error_reason),
                        ),
                )
            })
            .when(!cached.diff_lines.is_empty(), |col| {
                col.child(
                    div()
                        .w_full()
                        .gap(px(6.0))
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(t.muted.to_hsla())
                                .child(tr.log_diff_heading),
                        )
                        .child(
                            div()
                                .id("log-detail-diff-scroll")
                                .w_full()
                                .h(px(diff_h))
                                .p(px(12.0))
                                .gap(px(3.0))
                                .rounded(px(10.0))
                                .bg(t.background)
                                .border_1()
                                .border_color(t.border.to_hsla())
                                .overflow_y_scroll()
                                .flex()
                                .flex_col()
                                .children(cached.diff_lines.into_iter().map(|(tag, line)| {
                                    let c = match tag {
                                        ChangeTag::Insert => t.success,
                                        ChangeTag::Delete => t.danger,
                                        ChangeTag::Equal => t.muted,
                                    };
                                    div()
                                        .font_family("monospace")
                                        .text_size(px(12.0))
                                        .text_color(c.to_hsla())
                                        .child(line)
                                })),
                        ),
                )
            })
            .child(
                div()
                    .w_full()
                    .gap(px(6.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.muted.to_hsla())
                            .child(tr.log_args_heading),
                    )
                    .child(
                        div()
                            .id("log-detail-json-scroll")
                            .w_full()
                            .h(px(json_h))
                            .p(px(12.0))
                            .rounded(px(10.0))
                            .bg(t.background)
                            .border_1()
                            .border_color(t.border.to_hsla())
                            .overflow_y_scroll()
                            .font_family("monospace")
                            .text_size(px(12.0))
                            .line_height(px(18.0))
                            .text_color(t.muted.to_hsla())
                            .child(cached.pretty_args),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .pt(px(4.0))
                    .gap(px(8.0))
                    .flex()
                    .justify_end()
                    .child(waldo_button(
                        "log-detail-copy-json",
                        t,
                        tr.btn_copy_json,
                        ButtonVariant::Outline,
                        ButtonSize::Small,
                        Some(IconName::Copy),
                        false,
                        false,
                        None,
                        cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(full_json.clone()));
                            let mut g = this.app.lock().expect("app lock");
                            let msg = g.language.tr().toast_copied_log_json;
                            g.show_toast(msg);
                            drop(g);
                            cx.notify();
                        }),
                    ))
                    .child(waldo_button(
                        "log-detail-close-btn",
                        t,
                        tr.btn_close,
                        ButtonVariant::Primary,
                        ButtonSize::Small,
                        None,
                        false,
                        false,
                        None,
                        cx.listener(|this, _, window, cx| {
                            this.app
                                .lock()
                                .expect("app lock")
                                .close_dialog(ActiveDialog::LogDetail);
                            window.focus(&this.root_focus, cx);
                            cx.notify();
                        }),
                    )),
            );

        render_modal_overlay(
            t,
            "modal-log-detail",
            cached.title,
            body,
            progress,
            interactive,
            scrim_corners,
            cx.listener(|this, _, window, cx| {
                this.app
                    .lock()
                    .expect("app lock")
                    .close_dialog(ActiveDialog::LogDetail);
                window.focus(&this.root_focus, cx);
                cx.notify();
            }),
        )
        .into_any_element()
    }

    pub(crate) fn collect_command_palette_entries(&self) -> Vec<WaldoPaletteEntry> {
        let (
            lang,
            is_running,
            is_dark,
            theme_name,
            endpoint,
            raw_query,
            local_node_id,
            dismissed_task_ids,
            workspaces,
            peers,
            remote_hubs,
            live_tasks,
        ) = {
            let mut g = self.app.lock().expect("app lock");
            g.config.ensure_workspaces_populated();
            (
                g.language,
                matches!(g.server_status, ServerStatus::Running { .. }),
                g.is_dark,
                g.theme.display_name(g.language),
                g.mcp_endpoint_url(),
                g.command_query.trim().to_string(),
                g.config.cluster.node_id.clone(),
                g.dismissed_task_ids.clone(),
                g.config.workspaces.clone(),
                g.cluster_snapshot.peers.clone(),
                g.cluster_snapshot.peer_hub_snapshots.clone(),
                g.registry.tasks_snapshot(),
            )
        };
        let tr = lang.tr();
        let zh = lang == Language::ZhCn;
        let mod_p = mod_shortcut_prefix();
        let q = raw_query.to_lowercase();

        let cat_nav = if zh { "导航" } else { "Navigate" };
        let cat_action = if zh { "快捷操作" } else { "Action" };
        let cat_workspace = if zh { "工作区" } else { "Workspace" };
        let cat_node = if zh { "节点" } else { "Node" };
        let cat_logs = if zh { "日志检索" } else { "Log Search" };

        let mut all: Vec<WaldoPaletteEntry> = Vec::with_capacity(24);

        if !raw_query.is_empty() {
            all.push(WaldoPaletteEntry {
                id: "cmd-search-in-logs".into(),
                label: lang.fmt_search_in_logs(&raw_query),
                category: cat_logs,
                detail: if zh {
                    "跳转到活动记录并按该关键字过滤工具调用日志".into()
                } else {
                    "Jump to Activity Logs and filter tool audit records by keyword".into()
                },
                shortcut: Some("Enter".into()),
                icon: IconName::Search,
                action: WaldoPaletteAction::SearchLogs(raw_query.clone()),
            });
        }

        all.extend([
            WaldoPaletteEntry {
                id: "nav-overview".into(),
                label: tr.cmd_goto_overview.into(),
                category: cat_nav,
                detail: if zh {
                    "本地 MCP 服务状态、接入地址与安全权限概览".into()
                } else {
                    "Local MCP gateway health, endpoint URL, and permission overview".into()
                },
                shortcut: Some(format!("{mod_p}1")),
                icon: IconName::Home,
                action: WaldoPaletteAction::SwitchTab(NavTab::Status),
            },
            WaldoPaletteEntry {
                id: "nav-workspaces".into(),
                label: tr.cmd_goto_workspaces.into(),
                category: cat_nav,
                detail: if zh {
                    "管理授权项目目录与独立读写安全边界".into()
                } else {
                    "Manage authorized project roots and per-workspace guardrails".into()
                },
                shortcut: Some(format!("{mod_p}2")),
                icon: IconName::Folders,
                action: WaldoPaletteAction::SwitchTab(NavTab::Workspaces),
            },
            WaldoPaletteEntry {
                id: "nav-nodes".into(),
                label: tr.cmd_goto_nodes.into(),
                category: cat_nav,
                detail: if zh {
                    "管理对等工作节点、远程工作区与 6 位 SAS 配对".into()
                } else {
                    "Manage peer worker nodes, remote workspaces, and SAS pairing".into()
                },
                shortcut: Some(format!("{mod_p}3")),
                icon: IconName::Flow,
                action: WaldoPaletteAction::SwitchTab(NavTab::Nodes),
            },
            WaldoPaletteEntry {
                id: "nav-tasks".into(),
                label: tr.cmd_goto_tasks.into(),
                category: cat_nav,
                detail: tr.cmd_detail_tasks.into(),
                shortcut: Some(format!("{mod_p}4")),
                icon: IconName::Layers,
                action: WaldoPaletteAction::SwitchTab(NavTab::Tasks),
            },
            WaldoPaletteEntry {
                id: "nav-logs".into(),
                label: tr.cmd_goto_logs.into(),
                category: cat_nav,
                detail: if zh {
                    "查看本机与跨节点 MCP 工具调用审计日志".into()
                } else {
                    "Inspect local and cross-node MCP tool audit logs".into()
                },
                shortcut: Some(format!("{mod_p}5")),
                icon: IconName::List,
                action: WaldoPaletteAction::SwitchTab(NavTab::Logs),
            },
            WaldoPaletteEntry {
                id: "nav-oauth".into(),
                label: tr.cmd_goto_oauth.into(),
                category: cat_nav,
                detail: if zh {
                    "管理 OAuth 2.1 客户端、访问令牌与配对审批".into()
                } else {
                    "Manage OAuth 2.1 clients, active tokens, and pairing approvals".into()
                },
                shortcut: Some(format!("{mod_p}6")),
                icon: IconName::Key,
                action: WaldoPaletteAction::SwitchTab(NavTab::OAuth),
            },
            WaldoPaletteEntry {
                id: "nav-settings".into(),
                label: tr.cmd_goto_settings.into(),
                category: cat_nav,
                detail: if zh {
                    "主题外观、服务监听、鉴权凭证与软件更新".into()
                } else {
                    "Appearance themes, server bind, authentication, and updates".into()
                },
                shortcut: Some(format!("{mod_p},")),
                icon: IconName::Settings,
                action: WaldoPaletteAction::OpenSettings,
            },
            WaldoPaletteEntry {
                id: "cmd-toggle-server".into(),
                label: (if is_running {
                    tr.cmd_pause_server
                } else {
                    tr.cmd_start_server
                })
                .into(),
                category: cat_action,
                detail: endpoint.clone(),
                shortcut: None,
                icon: if is_running {
                    IconName::Pause
                } else {
                    IconName::Play
                },
                action: WaldoPaletteAction::ToggleServer { is_running },
            },
            WaldoPaletteEntry {
                id: "cmd-copy-endpoint".into(),
                label: tr.cmd_copy_endpoint.into(),
                category: cat_action,
                detail: endpoint,
                shortcut: None,
                icon: IconName::Copy,
                action: WaldoPaletteAction::CopyEndpoint,
            },
            WaldoPaletteEntry {
                id: "cmd-mode-ro".into(),
                label: tr.cmd_mode_readonly.into(),
                category: cat_action,
                detail: lang.mode_guardrail_line(SecurityMode::ReadOnly).into(),
                shortcut: None,
                icon: IconName::Lock,
                action: WaldoPaletteAction::SetSecurityMode(SecurityMode::ReadOnly),
            },
            WaldoPaletteEntry {
                id: "cmd-mode-rw".into(),
                label: tr.cmd_mode_workspace_write.into(),
                category: cat_action,
                detail: lang
                    .mode_guardrail_line(SecurityMode::WorkspaceWrite)
                    .into(),
                shortcut: None,
                icon: IconName::ShieldCheck,
                action: WaldoPaletteAction::SetSecurityMode(SecurityMode::WorkspaceWrite),
            },
            WaldoPaletteEntry {
                id: "cmd-toggle-theme".into(),
                label: tr.cmd_toggle_theme.into(),
                category: cat_action,
                detail: theme_name.into(),
                shortcut: Some(format!("{mod_p}D")),
                icon: if is_dark {
                    IconName::Sun
                } else {
                    IconName::Moon
                },
                action: WaldoPaletteAction::ToggleTheme,
            },
            WaldoPaletteEntry {
                id: "cmd-toggle-lang".into(),
                label: tr.cmd_toggle_language.into(),
                category: cat_action,
                detail: lang.display_name().into(),
                shortcut: Some(format!("{mod_p}L")),
                icon: IconName::Globe,
                action: WaldoPaletteAction::ToggleLanguage,
            },
            WaldoPaletteEntry {
                id: "cmd-check-updates".into(),
                label: tr.cmd_check_updates.into(),
                category: cat_action,
                detail: if zh {
                    "打开软件更新页并检查 GitHub Releases 最新版本".into()
                } else {
                    "Open Software Updates and check GitHub Releases".into()
                },
                shortcut: None,
                icon: IconName::Refresh,
                action: WaldoPaletteAction::CheckUpdates,
            },
        ]);

        for ws in workspaces {
            all.push(WaldoPaletteEntry {
                id: format!("ws-{}", ws.id),
                label: ws.alias.clone(),
                category: cat_workspace,
                detail: format!(
                    "{} · {}",
                    lang.mode_short(ws.mode),
                    shorten_home_path(&ws.path)
                ),
                shortcut: None,
                icon: IconName::Folders,
                action: WaldoPaletteAction::JumpWorkspace,
            });
        }

        for peer in peers {
            let state_lbl = if peer.online {
                if zh { "在线" } else { "Online" }
            } else if zh {
                "离线"
            } else {
                "Offline"
            };
            all.push(WaldoPaletteEntry {
                id: format!("peer-{}", peer.node_id),
                label: peer.alias.clone(),
                category: cat_node,
                detail: if zh {
                    format!("{state_lbl} · {} 个远程工作区", peer.workspaces.len())
                } else {
                    format!(
                        "{state_lbl} · {} remote workspace(s)",
                        peer.workspaces.len()
                    )
                },
                shortcut: None,
                icon: IconName::Flow,
                action: WaldoPaletteAction::JumpNode(peer.node_id),
            });
        }

        let mut seen_palette_tids = std::collections::HashSet::new();
        for tsk in live_tasks
            .into_iter()
            .filter(|t| !dismissed_task_ids.contains(&t.task_id))
            .take(12)
        {
            seen_palette_tids.insert(tsk.task_id.clone());
            let st_lbl = match tsk.status {
                TaskStatus::Active => tr.task_status_active,
                TaskStatus::Completed => tr.task_status_completed,
                TaskStatus::Failed => tr.task_status_failed,
                TaskStatus::Cancelled => tr.task_status_cancelled,
                TaskStatus::Expired => tr.task_status_expired,
            };
            all.push(WaldoPaletteEntry {
                id: format!("task-{}", tsk.task_id),
                label: tsk.title,
                category: tr.palette_cat_task,
                detail: format!("{st_lbl} · {}/{}", tsk.node_alias, tsk.workspace_alias),
                shortcut: None,
                icon: IconName::Layers,
                action: WaldoPaletteAction::JumpTask(tsk.task_id),
            });
        }
        for hub in remote_hubs {
            if hub.hub_node_id.eq_ignore_ascii_case(&local_node_id) {
                continue;
            }
            for dto in hub
                .tracked_tasks
                .into_iter()
                .filter(|d| !dismissed_task_ids.contains(&d.task_id))
                .take(8)
            {
                if !seen_palette_tids.insert(dto.task_id.clone()) {
                    continue;
                }
                let st_lbl = match dto.status {
                    TaskStatus::Active => tr.task_status_active,
                    TaskStatus::Completed => tr.task_status_completed,
                    TaskStatus::Failed => tr.task_status_failed,
                    TaskStatus::Cancelled => tr.task_status_cancelled,
                    TaskStatus::Expired => tr.task_status_expired,
                };
                let n_alias = if !dto.target_node_alias.is_empty() {
                    dto.target_node_alias
                } else {
                    hub.hub_alias.clone()
                };
                all.push(WaldoPaletteEntry {
                    id: format!("task-{}", dto.task_id),
                    label: dto.title,
                    category: tr.palette_cat_task,
                    detail: format!("{st_lbl} · {}/{}", n_alias, dto.workspace_alias),
                    shortcut: None,
                    icon: IconName::Layers,
                    action: WaldoPaletteAction::JumpTask(dto.task_id),
                });
            }
        }

        if q.is_empty() {
            return all.into_iter().take(18).collect();
        }

        all.into_iter()
            .filter(|e| {
                matches!(e.action, WaldoPaletteAction::SearchLogs(_))
                    || e.label.to_lowercase().contains(&q)
                    || e.detail.to_lowercase().contains(&q)
                    || e.category.to_lowercase().contains(&q)
            })
            .take(18)
            .collect()
    }

    pub(crate) fn execute_command_palette_action(
        &mut self,
        action: WaldoPaletteAction,
        wide: bool,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let mut sync_needed = false;
        let mut do_toggle_theme = false;
        let mut do_toggle_lang = false;
        let mut copy_ep: Option<String> = None;
        {
            let mut g = self.app.lock().expect("app lock");
            let tr = g.language.tr();
            match action {
                WaldoPaletteAction::SwitchTab(tab) => {
                    g.active_tab = tab;
                }
                WaldoPaletteAction::OpenSettings => {
                    g.open_settings_dialog();
                    sync_needed = true;
                }
                WaldoPaletteAction::ToggleServer { is_running } => {
                    if is_running {
                        g.stop_server();
                        g.show_toast(tr.toast_server_paused);
                    } else {
                        g.start_server();
                        g.show_toast(tr.toast_server_started);
                    }
                }
                WaldoPaletteAction::CopyEndpoint => {
                    copy_ep = Some(g.mcp_endpoint_url());
                }
                WaldoPaletteAction::SetSecurityMode(mode) => {
                    g.apply_security_mode(mode);
                    let msg = g.language.fmt_mode_switched_toast(mode);
                    g.show_toast(msg);
                }
                WaldoPaletteAction::ToggleTheme => {
                    do_toggle_theme = true;
                }
                WaldoPaletteAction::ToggleLanguage => {
                    do_toggle_lang = true;
                }
                WaldoPaletteAction::CheckUpdates => {
                    g.open_settings_tab(SettingsTab::Updates);
                    g.start_update_check(false);
                    sync_needed = true;
                }
                WaldoPaletteAction::JumpWorkspace => {
                    g.active_tab = NavTab::Workspaces;
                }
                WaldoPaletteAction::JumpNode(node_id) => {
                    g.active_tab = NavTab::Nodes;
                    g.nodes_subtab = crate::gui::NodesSubTab::Peers;
                    g.expanded_worker_nodes.insert(node_id);
                }
                WaldoPaletteAction::JumpTask(task_id) => {
                    g.active_tab = NavTab::Tasks;
                    g.task_status_filter = TaskStatusFilter::All;
                    g.task_node_scope = AuditNodeScope::All;
                    g.task_search.clear();
                    g.select_managed_task(&task_id);
                    g.expanded_task_detail_logs.insert(task_id);
                    sync_needed = true;
                }
                WaldoPaletteAction::SearchLogs(query) => {
                    g.log_search = query;
                    g.active_tab = NavTab::Logs;
                    sync_needed = true;
                }
            }
            g.command_query.clear();
            g.command_selected_index = 0;
            g.close_dialog(ActiveDialog::CommandPalette);
        }
        if let Some(ep) = copy_ep {
            self.trigger_copy_endpoint(ep, cx);
        }
        if do_toggle_theme {
            self.toggle_appearance(cx);
        }
        if do_toggle_lang {
            self.toggle_language(wide, cx);
        } else if sync_needed {
            self.sync_inputs_from_app(wide, cx);
        }
        if let Some(win) = window {
            win.focus(&self.root_focus, cx);
        }
        cx.notify();
    }

    pub(crate) fn execute_selected_command_palette_entry(
        &mut self,
        wide: bool,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let entries = self.collect_command_palette_entries();
        if entries.is_empty() {
            return;
        }
        let sel_idx = {
            let g = self.app.lock().expect("app lock");
            g.command_selected_index.min(entries.len() - 1)
        };
        let action = entries[sel_idx].action.clone();
        self.execute_command_palette_action(action, wide, window, cx);
    }

    fn render_command_palette_modal(
        &self,
        t: &Theme,
        wide: bool,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (lang, raw_sel_idx) = {
            let g = self.app.lock().expect("app lock");
            (g.language, g.command_selected_index)
        };
        let tr = lang.tr();
        let prog = progress.clamp(0.0, 1.0);
        let scrim_c = t.scrim.alpha(t.scrim.a * prog);
        let entries = self.collect_command_palette_entries();
        let sel_idx = if entries.is_empty() {
            0
        } else {
            raw_sel_idx.min(entries.len() - 1)
        };

        let rows: Vec<AnyElement> = entries
            .into_iter()
            .enumerate()
            .map(|(idx, entry)| {
                let is_sel = idx == sel_idx;
                let row_bg = if is_sel {
                    t.selection
                } else {
                    Color::TRANSPARENT
                };
                let hover_bg = if is_sel { t.selection } else { t.hover };
                let icon_c = if is_sel { t.accent } else { t.muted };
                let border_c = if is_sel {
                    t.accent.alpha(0.45)
                } else {
                    Color::TRANSPARENT
                };
                let action = entry.action.clone();

                div()
                    .id(SharedString::from(format!(
                        "waldo-cmd-pal-row-{}",
                        entry.id
                    )))
                    .w_full()
                    .px(ui_length(12.0))
                    .py(ui_length(8.5))
                    .rounded(ui_length(9.0))
                    .border_1()
                    .border_color(border_c.to_hsla())
                    .bg(row_bg)
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover_bg))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.execute_command_palette_action(action.clone(), wide, Some(window), cx);
                    }))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(ui_length(10.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .gap(ui_length(10.0))
                            .child(svg_icon(entry.icon, 15.0, icon_c))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .gap(ui_length(1.5))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(ui_length(7.0))
                                            .child(
                                                div()
                                                    .text_size(ui_length(13.0))
                                                    .font_weight(if is_sel {
                                                        FontWeight::SEMIBOLD
                                                    } else {
                                                        FontWeight::MEDIUM
                                                    })
                                                    .text_color(t.text.to_hsla())
                                                    .truncate()
                                                    .child(entry.label),
                                            )
                                            .child(
                                                div()
                                                    .flex_none()
                                                    .px(ui_length(6.0))
                                                    .py(ui_length(1.0))
                                                    .rounded(ui_length(4.5))
                                                    .bg(t.secondary)
                                                    .text_size(ui_length(10.2))
                                                    .text_color(t.subtle_text.to_hsla())
                                                    .child(entry.category),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_size(ui_length(11.3))
                                            .text_color(t.muted.to_hsla())
                                            .truncate()
                                            .child(entry.detail),
                                    ),
                            ),
                    )
                    .when_some(entry.shortcut, |row, sc| {
                        row.child(
                            div()
                                .flex_none()
                                .px(ui_length(7.0))
                                .py(ui_length(2.5))
                                .rounded(ui_length(5.5))
                                .bg(t.panel)
                                .border_1()
                                .border_color(t.border_subtle.to_hsla())
                                .font_family("monospace")
                                .text_size(ui_length(10.8))
                                .text_color(t.muted.to_hsla())
                                .child(sc),
                        )
                    })
                    .into_any_element()
            })
            .collect();

        apply_stateful_corners(div().id("waldo-command-palette-scrim"), scrim_corners)
            .absolute()
            .inset_0()
            .pt(ui_length(72.0))
            .px(ui_length(20.0))
            .pb(ui_length(20.0))
            .bg(scrim_c)
            .when(interactive, |d| {
                d.occlude().on_click(cx.listener(|this, _, window, cx| {
                    this.app
                        .lock()
                        .expect("app lock")
                        .close_dialog(ActiveDialog::CommandPalette);
                    window.focus(&this.root_focus, cx);
                    cx.notify();
                }))
            })
            .flex()
            .items_start()
            .justify_center()
            .child(
                div()
                    .id("waldo-command-palette-card")
                    .relative()
                    .top(ui_length((1.0 - prog) * 8.0))
                    .opacity(prog)
                    .w(ui_length(580.0))
                    .max_w_full()
                    .rounded(ui_length(t.radius_lg))
                    .bg(t.surface)
                    .border_1()
                    .border_color(t.border_strong.to_hsla())
                    .shadow_xl()
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .when(interactive, |d| {
                        d.on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .on_click(|_, _, cx| {
                            cx.stop_propagation();
                        })
                    })
                    .child(
                        div()
                            .w_full()
                            .p(ui_length(12.0))
                            .border_b_1()
                            .border_color(t.border_subtle.to_hsla())
                            .child(self.command_query_input.clone()),
                    )
                    .child(
                        div()
                            .id("waldo-command-palette-list")
                            .w_full()
                            .max_h(ui_length(348.0))
                            .overflow_y_scroll()
                            .px(ui_length(8.0))
                            .pt(ui_length(8.0))
                            .pb(ui_length(10.0))
                            .flex()
                            .flex_col()
                            .gap(ui_length(3.0))
                            .child(if rows.is_empty() {
                                div()
                                    .py(ui_length(28.0))
                                    .flex()
                                    .justify_center()
                                    .text_size(ui_length(12.2))
                                    .text_color(t.subtle_text.to_hsla())
                                    .child(tr.palette_empty)
                                    .into_any_element()
                            } else {
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_col()
                                    .gap(ui_length(3.0))
                                    .children(rows)
                                    .into_any_element()
                            }),
                    )
                    .child(
                        div()
                            .w_full()
                            .px(ui_length(14.0))
                            .py(ui_length(8.0))
                            .bg(t.panel)
                            .border_t_1()
                            .border_color(t.border_subtle.to_hsla())
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(ui_length(12.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(ui_length(14.0))
                                    .child(key_hint(t, "↑↓", tr.palette_footer_nav))
                                    .child(key_hint(t, "Enter", tr.palette_footer_run))
                                    .child(key_hint(t, "Esc", tr.palette_footer_dismiss)),
                            )
                            .child(
                                div()
                                    .text_size(ui_length(11.0))
                                    .text_color(t.subtle_text.to_hsla())
                                    .child(tr.palette_footer_brand),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn render_close_prompt_modal(
        &self,
        t: &Theme,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (lang, remember_choice) = {
            let g = self.app.lock().expect("app lock");
            (g.language, g.close_remember_choice)
        };
        let tr = lang.tr();
        let tray_supported = self.tray_available;
        let prog = progress.clamp(0.0, 1.0);
        let scrim_c = t.scrim.alpha(t.scrim.a * prog);
        let body_text = if tray_supported {
            tr.close_prompt_body_tray
        } else {
            tr.close_prompt_body_no_tray
        };
        let tray_btn_label = if tray_supported {
            tr.close_prompt_hide_tray
        } else {
            tr.close_prompt_minimize
        };

        let p = *t;
        let remember_label = tr.close_prompt_remember;
        let on_toggle_remember = cx.listener(|this, _, _, cx| {
            let mut g = this.app.lock().expect("app lock");
            g.close_remember_choice = !g.close_remember_choice;
            drop(g);
            cx.notify();
        });
        let checkbox = with_focus_visible(move |show_focus| {
            div()
                .id("waldo-remember-close-choice")
                .flex()
                .items_center()
                .gap(ui_length(8.0))
                .px(ui_length(4.0))
                .py(ui_length(4.0))
                .rounded(ui_length(p.radius_sm))
                .border_1()
                .border_color(Color::TRANSPARENT.to_hsla())
                .text_size(ui_length(12.0))
                .text_color(p.text.to_hsla())
                .when(interactive, |row| {
                    row.tab_index(0)
                        .when(show_focus, |row| {
                            row.focus(move |style| style.border_color(p.accent.to_hsla()))
                        })
                        .cursor_pointer()
                        .hover(move |style| style.bg(p.hover))
                        .on_click(on_toggle_remember)
                })
                .child(
                    div()
                        .w(ui_length(15.0))
                        .h(ui_length(15.0))
                        .flex_none()
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(ui_length(4.0))
                        .border_1()
                        .border_color(if remember_choice {
                            p.accent.to_hsla()
                        } else {
                            p.border_strong.to_hsla()
                        })
                        .when(remember_choice, |box_el| {
                            box_el
                                .bg(p.accent)
                                .child(svg_icon(IconName::Check, 10.5, p.on_accent))
                        }),
                )
                .child(remember_label)
                .into_any_element()
        });

        apply_stateful_corners(
            div().id("waldo-close-prompt-backdrop").absolute().inset_0(),
            scrim_corners,
        )
        .p(ui_length(20.0))
        .bg(scrim_c)
        .flex()
        .items_center()
        .justify_center()
        .when(interactive, |backdrop| {
            backdrop
                .occlude()
                .on_click(cx.listener(|this, _, window, cx| {
                    this.app
                        .lock()
                        .expect("app lock")
                        .close_dialog(ActiveDialog::ClosePrompt);
                    window.focus(&this.root_focus, cx);
                    cx.notify();
                }))
        })
        .child(
            div()
                .id("waldo-close-prompt-card")
                .tab_group()
                .tab_stop(false)
                .opacity(prog)
                .mt(lerp_px(10.0, 0.0, prog))
                .when(interactive, |card| {
                    card.on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .on_click(|_, _, cx| {
                        cx.stop_propagation();
                    })
                })
                .w(ui_length(440.0))
                .max_w_full()
                .px(ui_length(22.0))
                .py(ui_length(18.0))
                .rounded(ui_length(t.radius_lg))
                .border_1()
                .border_color(t.border_strong.to_hsla())
                .bg(t.surface)
                .shadow_xl()
                .flex()
                .flex_col()
                .gap(ui_length(14.0))
                .child(
                    div()
                        .text_size(ui_length(15.5))
                        .font_weight(FontWeight::BOLD)
                        .text_color(t.text.to_hsla())
                        .child(tr.close_prompt_title),
                )
                .child(
                    div()
                        .text_size(ui_length(12.5))
                        .text_color(t.muted.to_hsla())
                        .child(body_text),
                )
                .child(div().flex().child(checkbox))
                .child(
                    div()
                        .w_full()
                        .flex()
                        .items_center()
                        .justify_end()
                        .gap(ui_length(8.0))
                        .pt(ui_length(2.0))
                        .child(waldo_button(
                            "waldo-close-cancel",
                            t,
                            tr.btn_cancel,
                            ButtonVariant::Ghost,
                            ButtonSize::Small,
                            None,
                            false,
                            !interactive,
                            None,
                            cx.listener(|this, _, window, cx| {
                                this.app
                                    .lock()
                                    .expect("app lock")
                                    .close_dialog(ActiveDialog::ClosePrompt);
                                window.focus(&this.root_focus, cx);
                                cx.notify();
                            }),
                        ))
                        .child(waldo_button(
                            "waldo-close-quit",
                            t,
                            tr.close_prompt_quit,
                            ButtonVariant::Outline,
                            ButtonSize::Small,
                            None,
                            false,
                            !interactive,
                            None,
                            cx.listener(|this, _, window, cx| {
                                {
                                    let mut g = this.app.lock().expect("app lock");
                                    let remember = g.close_remember_choice;
                                    g.close_dialog(ActiveDialog::ClosePrompt);
                                    if remember {
                                        g.set_close_action(CloseAction::Quit);
                                    }
                                }
                                this.trigger_process_quit(window, cx);
                            }),
                        ))
                        .child(waldo_button(
                            "waldo-close-hide-tray",
                            t,
                            tray_btn_label,
                            ButtonVariant::Primary,
                            ButtonSize::Small,
                            None,
                            false,
                            !interactive,
                            None,
                            cx.listener(|this, _, window, cx| {
                                {
                                    let mut g = this.app.lock().expect("app lock");
                                    let remember = g.close_remember_choice;
                                    g.close_dialog(ActiveDialog::ClosePrompt);
                                    if remember {
                                        g.set_close_action(CloseAction::MinimizeToTray);
                                    }
                                }
                                this.hide_window_or_minimize(window, cx);
                            }),
                        )),
                ),
        )
        .into_any_element()
    }

    fn render_oauth_new_client_modal(
        &self,
        t: &Theme,
        wide: bool,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (lang, cid_val, use_secret, sec_val, err_opt) = {
            let g = self.app.lock().expect("app lock");
            (
                g.language,
                g.new_client_form.client_id.clone(),
                g.new_client_form.use_client_secret,
                g.new_client_form.client_secret.clone(),
                g.new_client_form.error.clone(),
            )
        };
        let tr = lang.tr();
        let modal_title = tr.modal_new_client_title.to_string();
        let sec_for_copy = sec_val.clone();

        let preset_chips: Vec<AnyElement> = [
            ("gemini", "waldo-gemini"),
            ("chatgpt", "waldo-chatgpt"),
            ("claude", "waldo-claude"),
        ]
        .into_iter()
        .map(|(short, preset_id)| {
            let is_preset = cid_val.trim() == preset_id;
            let chip_bg = if is_preset {
                theme_color(t, Color::hex(0xdcead9), Color::hex(0x1f3a32))
            } else {
                theme_color(t, Color::hex(0xecefe7), Color::hex(0x1c252c))
            };
            let chip_border = if is_preset {
                theme_color(t, Color::hex(0xaac5a8), Color::hex(0x365b4e))
            } else {
                t.border
            };
            let chip_fg = if is_preset {
                theme_color(t, Color::hex(0x254f30), Color::hex(0x88e4c1))
            } else {
                t.muted
            };
            let hov = chip_bg.mix(t.text, 0.06);
            let act = chip_bg.mix(t.text, 0.12);

            div()
                .id((ElementId::from("preset-chip"), short))
                .px(px(7.0))
                .py(px(2.0))
                .rounded(px(6.0))
                .bg(chip_bg)
                .border_1()
                .border_color(chip_border.to_hsla())
                .cursor_pointer()
                .hover(move |s| s.bg(hov))
                .active(move |s| s.bg(act))
                .on_click(cx.listener(move |this, _, _, cx| {
                    {
                        let mut g = this.app.lock().expect("app lock");
                        g.new_client_form.client_id = preset_id.to_string();
                        g.new_client_form.error = None;
                    }
                    this.sync_inputs_from_app(wide, cx);
                    cx.notify();
                }))
                .font_family("monospace")
                .text_size(px(10.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(chip_fg.to_hsla())
                .child(short)
                .into_any_element()
        })
        .collect();

        let expanded_sec = div()
            .w_full()
            .gap(px(6.0))
            .flex()
            .flex_col()
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(t.muted.to_hsla())
                    .child(tr.modal_generated_secret_label),
            )
            .child(
                div()
                    .w_full()
                    .gap(px(6.0))
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(self.new_client_secret_input.clone()),
                    )
                    .child(waldo_button(
                        "modal-nc-regen-sec",
                        t,
                        tr.tip_regenerate_secret,
                        ButtonVariant::Outline,
                        ButtonSize::Small,
                        Some(IconName::Refresh),
                        true,
                        false,
                        Some(tr.tip_regenerate_secret.into()),
                        cx.listener(move |this, _, _, cx| {
                            let next_sec = OAuthService::generate_secret();
                            {
                                let mut g = this.app.lock().expect("app lock");
                                g.new_client_form.client_secret = next_sec;
                                let msg = g.language.tr().toast_regenerated_client_secret;
                                g.show_toast(msg);
                            }
                            this.sync_inputs_from_app(wide, cx);
                            cx.notify();
                        }),
                    ))
                    .child(waldo_button(
                        "modal-nc-copy-sec",
                        t,
                        tr.btn_copy_short,
                        ButtonVariant::Outline,
                        ButtonSize::Small,
                        Some(IconName::Copy),
                        false,
                        false,
                        None,
                        cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(sec_for_copy.clone()));
                            let mut g = this.app.lock().expect("app lock");
                            let msg = g.language.tr().toast_copied_client_secret;
                            g.show_toast(msg);
                            drop(g);
                            cx.notify();
                        }),
                    )),
            )
            .into_any_element();

        let cta_label = if use_secret {
            tr.btn_create_and_copy_secret
        } else {
            tr.btn_create_pkce_client
        };

        let body = div()
            .w_full()
            .gap(px(15.0))
            .flex()
            .flex_col()
            .child(
                div()
                    .text_size(px(12.5))
                    .line_height(px(18.0))
                    .text_color(t.muted.to_hsla())
                    .child(tr.modal_new_client_sub),
            )
            .child(
                div()
                    .w_full()
                    .gap(px(7.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .justify_between()
                            .items_center()
                            .gap(px(8.0))
                            .flex_wrap()
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.text.to_hsla())
                                    .child("Client ID"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(t.muted.to_hsla())
                                            .child(tr.modal_new_client_presets_label),
                                    )
                                    .children(preset_chips),
                            ),
                    )
                    .child(self.new_client_cid_input.clone()),
            )
            .child(render_toggle_option_card(
                t,
                "modal_new_client_secret_card",
                use_secret,
                tr.oauth_secret_toggle_title,
                Some((tr.oauth_secret_toggle_badge, ToggleBadgeTone::Success)),
                tr.oauth_secret_toggle_desc,
                Some(expanded_sec),
                cx.listener(|this, _, _, cx| {
                    let mut g = this.app.lock().expect("app lock");
                    g.new_client_form.use_client_secret = !g.new_client_form.use_client_secret;
                    drop(g);
                    cx.notify();
                }),
            ))
            .when_some(err_opt, |col, err| {
                col.child(
                    div()
                        .w_full()
                        .px(px(12.0))
                        .py(px(9.0))
                        .gap(px(8.0))
                        .rounded(px(9.0))
                        .bg(t.danger.alpha(0.11))
                        .border_1()
                        .border_color(t.danger.alpha(0.28).to_hsla())
                        .flex()
                        .items_start()
                        .child(div().flex_none().pt(px(1.5)).child(svg_icon(
                            IconName::Warning,
                            14.0,
                            t.danger,
                        )))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(12.0))
                                .line_height(px(17.0))
                                .text_color(t.danger.to_hsla())
                                .child(err),
                        ),
                )
            })
            .child(div().w_full().h(px(1.0)).bg(t.border))
            .child(
                div()
                    .w_full()
                    .flex()
                    .justify_end()
                    .gap(px(8.0))
                    .child(waldo_button(
                        "modal-nc-cancel",
                        t,
                        tr.btn_cancel,
                        ButtonVariant::Outline,
                        ButtonSize::Normal,
                        None,
                        false,
                        false,
                        None,
                        cx.listener(|this, _, window, cx| {
                            this.app
                                .lock()
                                .expect("app lock")
                                .close_dialog(ActiveDialog::OAuthNewClient);
                            window.focus(&this.root_focus, cx);
                            cx.notify();
                        }),
                    ))
                    .child(waldo_button(
                        "modal-nc-submit",
                        t,
                        cta_label,
                        ButtonVariant::Primary,
                        ButtonSize::Normal,
                        None,
                        false,
                        false,
                        None,
                        cx.listener(|this, _, window, cx| {
                            let mut copied_val: Option<String> = None;
                            {
                                let mut g = this.app.lock().expect("app lock");
                                let secret_opt = if g.new_client_form.use_client_secret {
                                    let s = g.new_client_form.client_secret.trim().to_string();
                                    (!s.is_empty()).then_some(s)
                                } else {
                                    None
                                };
                                let cid_entered = g.new_client_form.client_id.clone();
                                let with_secret = secret_opt.is_some();
                                match g.register_mesh_oauth_client(cid_entered, secret_opt) {
                                    Ok(clipboard_str) => {
                                        let tr = g.language.tr();
                                        copied_val = Some(clipboard_str);
                                        g.show_toast(if with_secret {
                                            tr.toast_created_with_secret
                                        } else {
                                            tr.toast_created_pkce_client
                                        });
                                        g.close_dialog(ActiveDialog::OAuthNewClient);
                                    }
                                    Err(err) => g.new_client_form.error = Some(err),
                                }
                            }
                            if let Some(val) = copied_val {
                                cx.write_to_clipboard(ClipboardItem::new_string(val));
                                window.focus(&this.root_focus, cx);
                            }
                            cx.notify();
                        }),
                    )),
            );

        render_modal_overlay(
            t,
            "modal-oauth-new-client",
            modal_title,
            body,
            progress,
            interactive,
            scrim_corners,
            cx.listener(|this, _, window, cx| {
                this.app
                    .lock()
                    .expect("app lock")
                    .close_dialog(ActiveDialog::OAuthNewClient);
                window.focus(&this.root_focus, cx);
                cx.notify();
            }),
        )
        .into_any_element()
    }

    fn render_workspace_editor_modal(
        &self,
        t: &Theme,
        _wide: bool,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (lang, is_editing, form_mode, require_git, err_opt, remote_hub_alias) = {
            let g = self.app.lock().expect("app lock");
            (
                g.language,
                g.workspace_form.editing_id.is_some(),
                g.workspace_form.mode,
                g.workspace_form.require_git_repo_for_write,
                g.workspace_form.error.clone(),
                g.workspace_remote_hub.as_ref().map(|hub| hub.alias.clone()),
            )
        };
        let tr = lang.tr();
        let modal_title = if is_editing {
            tr.modal_edit_ws_title.to_string()
        } else if let Some(alias) = remote_hub_alias.as_ref() {
            format!("{} · {alias}", tr.modal_add_ws_title)
        } else {
            tr.modal_add_ws_title.to_string()
        };
        let mode_idx = match form_mode {
            SecurityMode::ReadOnly => 0,
            SecurityMode::WorkspaceWrite => 1,
            SecurityMode::Full => 2,
        };
        let mode_items = [
            ("modal_ws_ro", SecurityMode::ReadOnly),
            ("modal_ws_rw", SecurityMode::WorkspaceWrite),
            ("modal_ws_full", SecurityMode::Full),
        ]
        .into_iter()
        .map(|(id, m)| {
            render_pill_item(
                t,
                id,
                lang.mode_short(m),
                form_mode == m,
                None,
                10.0,
                8.0,
                12.5,
                cx.listener(move |this, _, _, cx| {
                    this.app.lock().expect("app lock").workspace_form.mode = m;
                    cx.notify();
                }),
            )
        })
        .collect();

        let save_label = if is_editing {
            tr.btn_save_workspace
        } else {
            tr.btn_create_workspace
        };

        let body = div()
            .w_full()
            .gap(px(14.0))
            .flex()
            .flex_col()
            .child(
                div()
                    .text_size(px(12.5))
                    .line_height(px(18.0))
                    .text_color(t.muted.to_hsla())
                    .child(tr.modal_ws_sub),
            )
            // 1. Directory Path + Browse
            .child(
                div()
                    .w_full()
                    .gap(px(6.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.text.to_hsla())
                            .child(tr.modal_ws_path_label),
                    )
                    .child(
                        div()
                            .w_full()
                            .gap(px(8.0))
                            .flex()
                            .items_center()
                            .child(div().flex_1().min_w_0().child(self.ws_path_input.clone()))
                            .when(remote_hub_alias.is_none(), |row| {
                                row.child(waldo_button(
                                    "modal-ws-browse-btn",
                                    t,
                                    tr.btn_browse,
                                    ButtonVariant::Outline,
                                    ButtonSize::Normal,
                                    Some(IconName::FolderOpen),
                                    false,
                                    false,
                                    None,
                                    cx.listener(|this, _, _, cx| {
                                        this.prompt_workspace_directories(true, cx);
                                    }),
                                ))
                            }),
                    ),
            )
            // 2. Human-Friendly Alias
            .child(
                div()
                    .w_full()
                    .gap(px(6.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .justify_between()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.text.to_hsla())
                                    .child(tr.modal_ws_alias_label),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.modal_ws_alias_hint),
                            ),
                    )
                    .child(self.ws_alias_input.clone()),
            )
            // 3. Per-Workspace Security Boundary
            .child(
                div()
                    .w_full()
                    .gap(px(6.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.text.to_hsla())
                            .child(tr.modal_ws_mode_label),
                    )
                    .child(render_sliding_pill_group(
                        t,
                        "modal_ws_mode_slot",
                        mode_idx,
                        mode_items,
                    ))
                    .when(form_mode == SecurityMode::Full, |col| {
                        col.child(
                            div()
                                .w_full()
                                .px(px(12.0))
                                .py(px(9.0))
                                .gap(px(8.0))
                                .rounded(px(9.0))
                                .bg(t.warning.alpha(0.11))
                                .border_1()
                                .border_color(t.warning.alpha(0.28).to_hsla())
                                .flex()
                                .items_start()
                                .child(div().flex_none().pt(px(2.0)).child(svg_icon(
                                    IconName::Warning,
                                    13.5,
                                    t.warning,
                                )))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(px(11.5))
                                        .line_height(px(17.0))
                                        .text_color(t.warning.to_hsla())
                                        .child(tr.dialog_full_ctrl_desc),
                                ),
                        )
                    }),
            )
            // 4. Git Write Guardrail
            .child(render_toggle_option_card(
                t,
                "modal_ws_git_guard",
                require_git,
                tr.settings_require_git_title,
                Some((tr.settings_require_git_badge, ToggleBadgeTone::Success)),
                tr.settings_require_git_desc,
                None,
                cx.listener(|this, _, _, cx| {
                    let mut g = this.app.lock().expect("app lock");
                    g.workspace_form.require_git_repo_for_write =
                        !g.workspace_form.require_git_repo_for_write;
                    drop(g);
                    cx.notify();
                }),
            ))
            .when_some(err_opt, |col, err| {
                col.child(
                    div()
                        .w_full()
                        .px(px(12.0))
                        .py(px(9.0))
                        .gap(px(8.0))
                        .rounded(px(9.0))
                        .bg(t.danger.alpha(0.11))
                        .border_1()
                        .border_color(t.danger.alpha(0.28).to_hsla())
                        .flex()
                        .items_start()
                        .child(div().flex_none().pt(px(1.5)).child(svg_icon(
                            IconName::Warning,
                            14.0,
                            t.danger,
                        )))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(12.0))
                                .line_height(px(17.0))
                                .text_color(t.danger.to_hsla())
                                .child(err),
                        ),
                )
            })
            .child(div().w_full().h(px(1.0)).bg(t.border))
            .child(
                div()
                    .w_full()
                    .flex()
                    .justify_end()
                    .gap(px(8.0))
                    .child(waldo_button(
                        "modal-ws-cancel",
                        t,
                        tr.btn_cancel,
                        ButtonVariant::Outline,
                        ButtonSize::Normal,
                        None,
                        false,
                        false,
                        None,
                        cx.listener(|this, _, window, cx| {
                            this.app
                                .lock()
                                .expect("app lock")
                                .close_dialog(ActiveDialog::WorkspaceEditor);
                            window.focus(&this.root_focus, cx);
                            cx.notify();
                        }),
                    ))
                    .child(waldo_button(
                        "modal-ws-submit",
                        t,
                        save_label,
                        ButtonVariant::Primary,
                        ButtonSize::Normal,
                        None,
                        false,
                        false,
                        None,
                        cx.listener(|this, _, window, cx| {
                            let mut saved = false;
                            {
                                let mut g = this.app.lock().expect("app lock");
                                match g.add_or_update_workspace_from_form() {
                                    Ok((alias, edited)) => {
                                        let msg = if edited {
                                            g.language.fmt_ws_updated_toast(&alias)
                                        } else {
                                            g.language.fmt_ws_added_toast(&alias)
                                        };
                                        g.show_toast(msg);
                                        g.close_dialog(ActiveDialog::WorkspaceEditor);
                                        saved = true;
                                    }
                                    Err(err) => g.workspace_form.error = Some(err),
                                }
                            }
                            if saved {
                                window.focus(&this.root_focus, cx);
                            }
                            cx.notify();
                        }),
                    )),
            );

        render_modal_overlay(
            t,
            "modal-workspace-editor",
            modal_title,
            body,
            progress,
            interactive,
            scrim_corners,
            cx.listener(|this, _, window, cx| {
                this.app
                    .lock()
                    .expect("app lock")
                    .close_dialog(ActiveDialog::WorkspaceEditor);
                window.focus(&this.root_focus, cx);
                cx.notify();
            }),
        )
        .into_any_element()
    }

    fn render_full_control_alert(
        &self,
        t: &Theme,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.app.lock().expect("app lock").language;
        let tr = lang.tr();
        render_alert_dialog_overlay(
            t,
            "alert-confirm-full-control",
            tr.dialog_full_ctrl_title,
            tr.dialog_full_ctrl_desc,
            tr.dialog_full_ctrl_cancel,
            tr.dialog_full_ctrl_confirm,
            true,
            progress,
            interactive,
            scrim_corners,
            cx.listener(|this, _, window, cx| {
                this.app
                    .lock()
                    .expect("app lock")
                    .close_dialog(ActiveDialog::ConfirmFullControl);
                window.focus(&this.root_focus, cx);
                cx.notify();
            }),
            cx.listener(|this, _, window, cx| {
                {
                    let mut g = this.app.lock().expect("app lock");
                    g.apply_security_mode(SecurityMode::Full);
                    let msg = g.language.fmt_mode_switched_toast(SecurityMode::Full);
                    g.show_toast(msg);
                    g.close_dialog(ActiveDialog::ConfirmFullControl);
                }
                window.focus(&this.root_focus, cx);
                cx.notify();
            }),
        )
        .into_any_element()
    }

    fn render_oauth_revoke_all_alert(
        &self,
        t: &Theme,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.app.lock().expect("app lock").language;
        let tr = lang.tr();
        render_alert_dialog_overlay(
            t,
            "alert-oauth-revoke-all",
            tr.dialog_revoke_all_title,
            tr.dialog_revoke_all_desc,
            tr.btn_cancel,
            tr.dialog_revoke_all_confirm,
            true,
            progress,
            interactive,
            scrim_corners,
            cx.listener(|this, _, window, cx| {
                this.app
                    .lock()
                    .expect("app lock")
                    .close_dialog(ActiveDialog::OAuthRevokeAll);
                window.focus(&this.root_focus, cx);
                cx.notify();
            }),
            cx.listener(|this, _, window, cx| {
                {
                    let mut g = this.app.lock().expect("app lock");
                    let count = g.revoke_all_mesh_oauth_tokens();
                    let msg = g.language.fmt_revoked_all_toast(count);
                    g.show_toast(msg);
                    g.close_dialog(ActiveDialog::OAuthRevokeAll);
                }
                window.focus(&this.root_focus, cx);
                cx.notify();
            }),
        )
        .into_any_element()
    }

    fn render_oauth_remove_client_alert(
        &self,
        t: &Theme,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (lang, label) = {
            let g = self.app.lock().expect("app lock");
            let fallback = if self.last_modal_target_label.is_empty() {
                g.language.tr().dialog_remove_client_fallback
            } else {
                self.last_modal_target_label.as_str()
            };
            let lbl = g
                .pending_remove_client
                .as_deref()
                .unwrap_or(fallback)
                .to_string();
            (g.language, lbl)
        };
        let tr = lang.tr();
        render_alert_dialog_overlay(
            t,
            "alert-oauth-remove-client",
            lang.fmt_remove_client_title(&label),
            tr.dialog_remove_client_desc,
            tr.btn_cancel,
            tr.btn_remove,
            true,
            progress,
            interactive,
            scrim_corners,
            cx.listener(|this, _, window, cx| {
                let mut g = this.app.lock().expect("app lock");
                g.pending_remove_client = None;
                g.close_dialog(ActiveDialog::OAuthRemoveClient);
                drop(g);
                window.focus(&this.root_focus, cx);
                cx.notify();
            }),
            cx.listener(|this, _, window, cx| {
                {
                    let mut g = this.app.lock().expect("app lock");
                    if let Some(cid) = g.pending_remove_client.take()
                        && g.remove_oauth_client_and_persist(&cid)
                    {
                        g.refresh_oauth_snapshot();
                        let msg = g.language.fmt_removed_client_toast(&cid);
                        g.show_toast(msg);
                    }
                    g.close_dialog(ActiveDialog::OAuthRemoveClient);
                }
                window.focus(&this.root_focus, cx);
                cx.notify();
            }),
        )
        .into_any_element()
    }

    fn render_workspace_remove_alert(
        &self,
        t: &Theme,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (lang, dialog_title) = {
            let g = self.app.lock().expect("app lock");
            let lang = g.language;
            let title = if let Some(ref rem) = g.pending_remove_workspace_remote {
                lang.fmt_remote_ws_remove_title(&rem.node_alias, &rem.ws_alias)
            } else if let Some(alias) = g
                .pending_remove_workspace
                .as_deref()
                .and_then(|id| g.config.workspaces.iter().find(|w| w.id == id))
                .map(|w| w.alias.as_str())
            {
                lang.fmt_ws_remove_title(alias)
            } else if let Some((node_lbl, ws_lbl)) = self.last_modal_target_label.split_once('\0') {
                lang.fmt_remote_ws_remove_title(node_lbl, ws_lbl)
            } else {
                let fallback = if self.last_modal_target_label.is_empty() {
                    "workspace"
                } else {
                    self.last_modal_target_label.as_str()
                };
                lang.fmt_ws_remove_title(fallback)
            };
            (lang, title)
        };
        let tr = lang.tr();
        render_alert_dialog_overlay(
            t,
            "alert-workspace-remove",
            dialog_title,
            tr.dialog_remove_ws_desc,
            tr.btn_cancel,
            tr.btn_remove,
            true,
            progress,
            interactive,
            scrim_corners,
            cx.listener(|this, _, window, cx| {
                let mut g = this.app.lock().expect("app lock");
                g.close_dialog(ActiveDialog::WorkspaceRemoveConfirm);
                drop(g);
                window.focus(&this.root_focus, cx);
                cx.notify();
            }),
            cx.listener(|this, _, window, cx| {
                {
                    let mut g = this.app.lock().expect("app lock");
                    if let Some(rem) = g.pending_remove_workspace_remote.take() {
                        let removed_alias = rem.ws_alias.clone();
                        g.remove_remote_workspace_and_dispatch(rem);
                        let msg = g.language.fmt_ws_removed_toast(&removed_alias);
                        g.show_toast(msg);
                    } else if let Some(ws_id) = g.pending_remove_workspace.take()
                        && let Some(removed_alias) = g.remove_workspace_and_persist(&ws_id)
                    {
                        let msg = g.language.fmt_ws_removed_toast(&removed_alias);
                        g.show_toast(msg);
                    }
                    g.close_dialog(ActiveDialog::WorkspaceRemoveConfirm);
                }
                window.focus(&this.root_focus, cx);
                cx.notify();
            }),
        )
        .into_any_element()
    }
}
