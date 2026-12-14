//! Tab 2 (Workspaces), Tab 3 (Activity Logs), Tab 4 (Access & OAuth 2.1),
//! Tab 5 (Settings & Software Updates), Audit Table/Row renderers, and all 8 Modals/Alert Dialogs.

use crate::config::{SecurityMode, generate_random_secret};
use crate::gui::components::{
    ButtonSize, ButtonVariant, ToggleBadgeTone, render_access_toggle_chip,
    render_alert_dialog_overlay, render_animated_progress_bar, render_hero_surface_with_glow,
    render_modal_overlay, render_pill_item, render_sliding_pill_group, render_toggle_option_card,
    render_waldo_logo, surface_card, waldo_button, waldo_button_with_spinner,
};
use crate::gui::assets::{IconName, svg_icon};
use crate::gui::views::WaldoGuiView;
use crate::gui::{
    ActiveDialog, CachedLogItem, LogFilter, NavTab, NewClientForm, ServerStatus, Theme,
    WorkspaceEditorForm, client_monogram_char, mod_shortcut_prefix, shorten_home_path, theme_color,
};
use crate::i18n::Language;
use crate::oauth::OAuthService;
use crate::update::{
    UpdatePhase, UpdateStatusNote, describe_download_progress, open_releases_page,
};
use chrono::{DateTime, Utc};
use gpui::{
    AnyElement, ClipboardItem, Context, Corners, ElementId, FontWeight, Pixels, TextAlign, div,
    prelude::*, px,
};
use perch_ui::{
    Color,
    motion::{DURATION_FAST, animated_presence_with_cx},
};
use similar::ChangeTag;
use std::time::Duration;

impl WaldoGuiView {
    // =========================================================================
    // View 2: Ergonomic Multi-Workspace & Client Isolation Control Center
    // =========================================================================

    pub(crate) fn render_workspaces_view(
        &mut self,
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
                    this.ws_path_input.read(cx).focus(window);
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
                                                                .px(px(6.0))
                                                                .py(px(1.0))
                                                                .rounded(px(5.0))
                                                                .bg(t.secondary)
                                                                .font_family("monospace")
                                                                .text_size(px(10.5))
                                                                .text_color(t.muted.to_hsla())
                                                                .child(format!("#{}", ws.id)),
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
                                                this.ws_path_input.read(cx).focus(window);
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
            .children(cards)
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
        let (lang, total, blocked, log_filter, visible_rows) = {
            let mut g = self.app.lock().expect("app lock");
            let indices = g.filtered_log_indices();
            let rows: Vec<_> = indices
                .iter()
                .filter_map(|&idx| {
                    let item = g.logs.get(idx)?.clone();
                    let client_label = g.resolve_log_client_label(&item);
                    Some((idx, item, client_label))
                })
                .collect();
            (
                g.language,
                g.logs.len(),
                g.blocked_log_count,
                g.log_filter,
                rows,
            )
        };

        let tr = lang.tr();
        let now_utc = Utc::now();

        let filter_pills = self.render_log_filter_pills(t, log_filter, lang, cx);
        let refresh_btn = waldo_button(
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
            false,
            false,
            None,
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
                        .child(self.log_search_input.clone()),
                )
                .child(div().w(px(260.0)).flex_none().child(filter_pills))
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
                        .child(refresh_btn),
                )
                .child(self.log_search_input.clone())
                .child(filter_pills)
                .into_any_element()
        };

        let table_body: AnyElement = if visible_rows.is_empty() {
            div()
                .w_full()
                .py(px(40.0))
                .flex()
                .justify_center()
                .child(
                    div()
                        .text_size(px(13.0))
                        .text_color(t.muted.to_hsla())
                        .child(tr.logs_empty_filtered),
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
                    .font_family("monospace")
                    .text_size(px(12.5))
                    .text_color(t.text.to_hsla())
                    .truncate()
                    .child(item.table_target.clone()),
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
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.text.to_hsla())
                                    .child(row_title),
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
                                this.new_client_cid_input.read(cx).focus(window);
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
                            this.new_client_cid_input.read(cx).focus(window);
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
    // View 5: Settings — Language, Network Bind & Software Updates
    // =========================================================================

    pub(crate) fn render_settings_view(
        &mut self,
        t: &Theme,
        wide: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (
            lang,
            window_blur_pref,
            compositor_blur_supported,
            mcp_http_enabled,
            mcp_stdio_enabled,
            auth_token_env,
            bearer_val,
            allow_unauth,
            server_error,
        ) = {
            let g = self.app.lock().expect("app lock");
            (
                g.language,
                g.ui_state.window_blur,
                g.compositor_supports_window_blur(),
                g.config.server.mcp_http_enabled,
                g.config.server.mcp_stdio_enabled,
                g.config.server.auth_token_env.clone(),
                g.settings_draft.auth_token.clone(),
                g.settings_draft.allow_unauthenticated,
                g.settings_draft.server_error.clone(),
            )
        };
        let tr = lang.tr();
        let radius = if wide { 15.0 } else { 20.0 };
        let env_token_override = std::env::var(&auth_token_env)
            .ok()
            .is_some_and(|v| !v.trim().is_empty());

        let lang_items = vec![
            render_pill_item(
                t,
                "lang_zh_cn",
                Language::ZhCn.display_name(),
                lang == Language::ZhCn,
                None,
                12.0,
                8.0,
                13.0,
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
                12.0,
                8.0,
                13.0,
                cx.listener(move |this, _, _, cx| {
                    this.switch_language(Language::EnUs, wide, cx);
                }),
            ),
        ];

        let has_bearer = !bearer_val.is_empty();
        let bearer_for_copy = bearer_val;

        div()
            .w_full()
            .gap(px(16.0))
            .flex()
            .flex_col()
            .when(!wide, |col| {
                col.child(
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
                                .child(tr.nav_settings),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(t.muted.to_hsla())
                                .child(tr.settings_compact_sub),
                        ),
                )
            })
            // 1. Language & Interface [ui] Card
            .child(surface_card(
                t,
                radius,
                t.border,
                div()
                    .w_full()
                    .px(px(20.0))
                    .py(px(18.0))
                    .gap(px(12.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_size(px(14.5))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.text.to_hsla())
                            .child(tr.settings_appearance_card),
                    )
                    .child(
                        div()
                            .w_full()
                            .gap(px(6.0))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.settings_language_label),
                            )
                            .child(render_sliding_pill_group(
                                t,
                                "settings_lang_slot",
                                lang.index(),
                                lang_items,
                            ))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.settings_language_hint),
                            ),
                    )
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
                    )),
            ))
            // 2. Network Bind & Static Credentials [server] Card
            .child(surface_card(
                t,
                radius,
                t.border,
                div()
                    .w_full()
                    .px(px(20.0))
                    .py(px(18.0))
                    .gap(px(13.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_size(px(14.5))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.text.to_hsla())
                            .child(tr.settings_server_card),
                    )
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
                    ))
                    .child(
                        div()
                            .w_full()
                            .gap(px(5.0))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.settings_bind_label),
                            )
                            .child(self.settings_bind_input.clone()),
                    )
                    .child(
                        div()
                            .w_full()
                            .gap(px(5.0))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.settings_bearer_label),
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
                                        .text_size(px(11.0))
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
                                .text_size(px(12.0))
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
            ))
            // 3. Software Updates Card
            .child(self.render_settings_updates_card(t, radius, cx))
    }

    fn render_settings_updates_card(
        &self,
        t: &Theme,
        radius: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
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

        let status_chip = match (&snap, phase) {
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
        };

        let info_bg = theme_color(t, Color::hex(0xf4f6f0), Color::hex(0x141c22));
        let info_border = theme_color(t, Color::hex(0xdce2d6), t.border);
        let current_ver = snap
            .as_ref()
            .map(|s| s.current_version.clone())
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
        let channel_text = match &snap {
            Some(s) => s.install_format.map(|f| f.label()).unwrap_or_else(|| {
                if cfg!(target_os = "macos") {
                    tr.update_channel_macos_dmg
                } else if cfg!(windows) {
                    tr.update_channel_windows_zip
                } else {
                    tr.update_channel_source_build
                }
            }),
            None => tr.update_detecting_install,
        };
        let target_ver_opt = snap
            .as_ref()
            .and_then(|s| s.target_version.as_deref())
            .map(String::from);

        let phase_feedback_and_actions: AnyElement = match (&snap, phase) {
            (None, _) => div()
                .w_full()
                .gap(px(10.0))
                .flex()
                .flex_col()
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(t.muted.to_hsla())
                        .child(tr.update_detecting_install),
                )
                .child(div().w_full().flex().gap(px(8.0)).child(waldo_button(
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
                )))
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
                            .text_size(px(12.0))
                            .text_color(fg.to_hsla())
                            .child(msg)
                            .into_any_element()
                    }),
                    UpdatePhase::Checking => Some(
                        div()
                            .text_size(px(12.0))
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
                                .text_size(px(12.0))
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
                                .px(px(14.0))
                                .py(px(12.0))
                                .gap(px(9.0))
                                .rounded(px(11.0))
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
                                        .gap(px(10.0))
                                        .child(
                                            div()
                                                .text_size(px(12.0))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(t.text.to_hsla())
                                                .child(stage),
                                        )
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(px(11.5))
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
                                .px(px(13.0))
                                .py(px(10.0))
                                .rounded(px(10.0))
                                .bg(notice_bg)
                                .border_1()
                                .border_color(notice_border.to_hsla())
                                .text_size(px(12.0))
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
                                .px(px(13.0))
                                .py(px(10.0))
                                .rounded(px(10.0))
                                .bg(t.danger.alpha(0.10))
                                .border_1()
                                .border_color(t.danger.alpha(0.32).to_hsla())
                                .text_size(px(12.0))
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
                        let check_label = if checking {
                            tr.update_btn_checking
                        } else if ph == UpdatePhase::Failed && s.retryable {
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
                                .gap(px(8.0))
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
                                    None,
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
                                .gap(px(8.0))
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
                        let restart_label = if restarting {
                            tr.update_btn_restarting
                        } else if s.retryable {
                            tr.update_btn_retry_restart
                        } else {
                            tr.update_btn_restart_now
                        };
                        Some(
                            div()
                                .w_full()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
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
                                    None,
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
                    .gap(px(12.0))
                    .flex()
                    .flex_col()
                    .when_some(feedback_el, |d, el| d.child(el))
                    .when_some(actions_el, |d, el| d.child(el))
                    .into_any_element()
            }
            _ => div().into_any_element(),
        };

        surface_card(
            t,
            radius,
            t.border,
            div()
                .w_full()
                .px(px(20.0))
                .py(px(18.0))
                .gap(px(14.0))
                .flex()
                .flex_col()
                // Header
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
                                        .text_size(px(14.5))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(t.text.to_hsla())
                                        .child(tr.settings_updates_card),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(t.muted.to_hsla())
                                        .child(tr.settings_updates_sub),
                                ),
                        )
                        .when_some(status_chip, |row, (chip_label, chip_bg, chip_fg)| {
                            row.child(
                                div()
                                    .px(px(9.0))
                                    .py(px(3.0))
                                    .rounded(px(6.0))
                                    .bg(chip_bg)
                                    .text_size(px(11.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(chip_fg.to_hsla())
                                    .child(chip_label),
                            )
                        }),
                )
                // Version & Channel Summary Box
                .child(
                    div()
                        .w_full()
                        .px(px(14.0))
                        .py(px(11.0))
                        .gap(px(8.0))
                        .rounded(px(11.0))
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
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(t.muted.to_hsla())
                                        .child(tr.update_current_version_label),
                                )
                                .child(
                                    div()
                                        .font_family("monospace")
                                        .text_size(px(12.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(t.text.to_hsla())
                                        .child(format!("Waldo v{current_ver}")),
                                ),
                        )
                        .child(
                            div()
                                .w_full()
                                .flex()
                                .justify_between()
                                .items_center()
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(t.muted.to_hsla())
                                        .child(tr.update_channel_label),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(t.text.alpha(0.88).to_hsla())
                                        .child(channel_text),
                                ),
                        )
                        .when_some(target_ver_opt, |box_el, target_ver| {
                            box_el
                                .child(div().w_full().h(px(1.0)).bg(info_border.alpha(0.7)))
                                .child(
                                    div()
                                        .w_full()
                                        .flex()
                                        .justify_between()
                                        .items_center()
                                        .child(
                                            div()
                                                .text_size(px(12.0))
                                                .text_color(t.muted.to_hsla())
                                                .child(tr.update_target_version_label),
                                        )
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(px(12.5))
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(t.accent.to_hsla())
                                                .child(format!("Waldo v{target_ver}")),
                                        ),
                                )
                        }),
                )
                .child(phase_feedback_and_actions)
                .child(render_toggle_option_card(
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
                ))
                .when_some(skipped_ver, |col, skipped| {
                    col.child(
                        div()
                            .w_full()
                            .px(px(14.0))
                            .py(px(11.0))
                            .gap(px(12.0))
                            .rounded(px(11.0))
                            .bg(info_bg)
                            .border_1()
                            .border_color(info_border.to_hsla())
                            .flex()
                            .justify_between()
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .gap(px(3.0))
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.text.to_hsla())
                                            .child(lang.fmt_update_skipped_version_label(&skipped)),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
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
                    )
                }),
        )
    }

    // =========================================================================
    // All 8 Modals & Danger Alert Dialogs
    // =========================================================================

    pub(crate) fn render_active_modal_layer(
        &mut self,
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
        &self,
        t: &Theme,
        wide: bool,
        dialog: ActiveDialog,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match dialog {
            ActiveDialog::LogDetail => {
                self.render_log_detail_modal(t, progress, interactive, scrim_corners, cx)
            }
            ActiveDialog::CommandPalette => {
                self.render_command_palette_modal(t, wide, progress, interactive, scrim_corners, cx)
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
                            window.focus(&this.root_focus);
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
                window.focus(&this.root_focus);
                cx.notify();
            }),
        )
        .into_any_element()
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
        let (lang, is_running, endpoint, raw_query) = {
            let g = self.app.lock().expect("app lock");
            (
                g.language,
                matches!(g.server_status, ServerStatus::Running { .. }),
                g.mcp_endpoint_url(),
                g.command_query.trim().to_string(),
            )
        };
        let tr = lang.tr();
        let q = raw_query.to_lowercase();
        let hover_bg = if t.is_dark() {
            Color::hex(0xffffff).alpha(0.06)
        } else {
            Color::hex(0x09090b).alpha(0.05)
        };
        let press_bg = if t.is_dark() {
            Color::hex(0xffffff).alpha(0.10)
        } else {
            Color::hex(0x09090b).alpha(0.085)
        };

        let commands: [(&str, &str, IconName, u8); 13] = [
            (tr.cmd_goto_overview, "1", IconName::Home, 1),
            (tr.cmd_goto_workspaces, "2", IconName::Folders, 2),
            (tr.cmd_goto_nodes, "3", IconName::Flow, 13),
            (tr.cmd_goto_logs, "4", IconName::List, 3),
            (tr.cmd_goto_oauth, "5", IconName::Key, 4),
            (tr.cmd_goto_settings, "6", IconName::Settings, 5),
            (
                if is_running {
                    tr.cmd_pause_server
                } else {
                    tr.cmd_start_server
                },
                "",
                if is_running {
                    IconName::Pause
                } else {
                    IconName::Play
                },
                6,
            ),
            (tr.cmd_copy_endpoint, "", IconName::Copy, 7),
            (tr.cmd_mode_readonly, "", IconName::Lock, 8),
            (tr.cmd_mode_workspace_write, "", IconName::ShieldCheck, 9),
            (tr.cmd_toggle_theme, "D", IconName::Moon, 10),
            (tr.cmd_toggle_language, "L", IconName::Globe, 11),
            (tr.cmd_check_updates, "", IconName::Refresh, 12),
        ];

        let query_for_logs = raw_query.clone();
        let cmd_rows: Vec<AnyElement> = commands
            .into_iter()
            .filter(|(label, _, _, _)| q.is_empty() || label.to_lowercase().contains(&q))
            .map(|(label, key_hint, icon, code)| {
                let ep = endpoint.clone();
                div()
                    .id(("cmd-row", code as usize))
                    .w_full()
                    .px(px(12.0))
                    .py(px(8.0))
                    .gap(px(10.0))
                    .rounded(px(8.0))
                    .flex()
                    .justify_between()
                    .items_center()
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover_bg))
                    .active(move |s| s.bg(press_bg))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        let mut sync_needed = false;
                        let mut do_toggle_theme = false;
                        let mut do_toggle_lang = false;
                        let mut do_copy_ep = false;
                        {
                            let mut g = this.app.lock().expect("app lock");
                            let tr = g.language.tr();
                            match code {
                                1 => g.active_tab = NavTab::Status,
                                2 => g.active_tab = NavTab::Workspaces,
                                13 => g.active_tab = NavTab::Nodes,
                                3 => g.active_tab = NavTab::Logs,
                                4 => g.active_tab = NavTab::OAuth,
                                5 => {
                                    g.sync_settings_draft();
                                    g.active_tab = NavTab::Settings;
                                    sync_needed = true;
                                }
                                6 => {
                                    if is_running {
                                        g.stop_server();
                                        g.show_toast(tr.toast_server_paused);
                                    } else {
                                        g.start_server();
                                        g.show_toast(tr.toast_server_started);
                                    }
                                }
                                7 => do_copy_ep = true,
                                8 => {
                                    g.apply_security_mode(SecurityMode::ReadOnly);
                                    let msg =
                                        g.language.fmt_mode_switched_toast(SecurityMode::ReadOnly);
                                    g.show_toast(msg);
                                }
                                9 => {
                                    g.apply_security_mode(SecurityMode::WorkspaceWrite);
                                    let msg = g
                                        .language
                                        .fmt_mode_switched_toast(SecurityMode::WorkspaceWrite);
                                    g.show_toast(msg);
                                }
                                10 => do_toggle_theme = true,
                                11 => do_toggle_lang = true,
                                12 => {
                                    g.sync_settings_draft();
                                    g.active_tab = NavTab::Settings;
                                    g.start_update_check(false);
                                    sync_needed = true;
                                }
                                _ => {}
                            }
                            g.close_dialog(ActiveDialog::CommandPalette);
                        }
                        if do_copy_ep {
                            this.trigger_copy_endpoint(ep.clone(), cx);
                        }
                        if do_toggle_theme {
                            this.toggle_appearance(cx);
                        }
                        if do_toggle_lang {
                            this.toggle_language(wide, cx);
                        } else if sync_needed {
                            this.sync_inputs_from_app(wide, cx);
                        }
                        window.focus(&this.root_focus);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(9.0))
                            .child(svg_icon(icon, 15.0, t.muted))
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(t.text.to_hsla())
                                    .child(label),
                            ),
                    )
                    .when(!key_hint.is_empty(), |row| {
                        row.child(
                            div()
                                .font_family("monospace")
                                .text_size(px(11.0))
                                .text_color(t.muted.to_hsla())
                                .child(format!("{}{key_hint}", mod_shortcut_prefix())),
                        )
                    })
                    .into_any_element()
            })
            .collect();

        let body = div()
            .w_full()
            .gap(px(12.0))
            .flex()
            .flex_col()
            .child(self.command_query_input.clone())
            .when(!q.is_empty(), |col| {
                col.child(
                    div()
                        .id("cmd-search-in-logs")
                        .w_full()
                        .px(px(12.0))
                        .py(px(9.0))
                        .gap(px(10.0))
                        .rounded(px(9.0))
                        .bg(t.accent.alpha(0.12))
                        .border_1()
                        .border_color(t.accent.alpha(0.30).to_hsla())
                        .flex()
                        .justify_between()
                        .items_center()
                        .cursor_pointer()
                        .hover(|s| s.bg(t.accent.alpha(0.18)))
                        .active(|s| s.bg(t.accent.alpha(0.25)))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            {
                                let mut g = this.app.lock().expect("app lock");
                                g.log_search = query_for_logs.clone();
                                g.active_tab = NavTab::Logs;
                                g.close_dialog(ActiveDialog::CommandPalette);
                            }
                            this.sync_inputs_from_app(wide, cx);
                            window.focus(&this.root_focus);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .child(svg_icon(IconName::Search, 14.0, t.accent))
                                .child(
                                    div()
                                        .text_size(px(13.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(t.text.to_hsla())
                                        .child(lang.fmt_search_in_logs(&raw_query)),
                                ),
                        )
                        .child(svg_icon(IconName::ArrowRight, 14.0, t.accent)),
                )
            })
            .child(
                div()
                    .id("cmd-palette-list")
                    .max_h(px(360.0))
                    .overflow_y_scroll()
                    .w_full()
                    .gap(px(2.0))
                    .flex()
                    .flex_col()
                    .children(cmd_rows),
            );

        render_modal_overlay(
            t,
            "modal-command-palette",
            tr.palette_title,
            body,
            progress,
            interactive,
            scrim_corners,
            cx.listener(|this, _, window, cx| {
                this.app
                    .lock()
                    .expect("app lock")
                    .close_dialog(ActiveDialog::CommandPalette);
                window.focus(&this.root_focus);
                cx.notify();
            }),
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
                        .child(
                            div()
                                .flex_none()
                                .pt(px(1.5))
                                .child(svg_icon(IconName::Warning, 14.0, t.danger)),
                        )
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
                            window.focus(&this.root_focus);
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
                                window.focus(&this.root_focus);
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
                window.focus(&this.root_focus);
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
                                .child(
                                    div()
                                        .flex_none()
                                        .pt(px(2.0))
                                        .child(svg_icon(IconName::Warning, 13.5, t.warning)),
                                )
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
                        .child(
                            div()
                                .flex_none()
                                .pt(px(1.5))
                                .child(svg_icon(IconName::Warning, 14.0, t.danger)),
                        )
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
                            window.focus(&this.root_focus);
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
                                window.focus(&this.root_focus);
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
                window.focus(&this.root_focus);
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
                window.focus(&this.root_focus);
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
                window.focus(&this.root_focus);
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
                window.focus(&this.root_focus);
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
                window.focus(&this.root_focus);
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
                window.focus(&this.root_focus);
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
                window.focus(&this.root_focus);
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
                window.focus(&this.root_focus);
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
                window.focus(&this.root_focus);
                cx.notify();
            }),
        )
        .into_any_element()
    }
}
