//! Tab 3 (Worker Nodes & Distributed Mesh), 6-digit SAS Node Pairing Airlock Modal,
//! Enrollment Invite Ticket Modal, Join Upstream Gateway Modal, and Node Revoke Alert Dialog.

use crate::cluster::{UpstreamPhase, protocol::RemoteAdminAction};
use crate::config::{SecurityMode, TransportMode};
use crate::gui::components::{
    ButtonSize, ButtonVariant, ToggleBadgeTone, render_access_toggle_chip,
    render_alert_dialog_overlay, render_hero_surface_with_glow, render_modal_overlay,
    render_status_dot, render_toggle_option_card, surface_card, waldo_button,
};
use crate::gui::icons::{IconName, svg_icon};
use crate::gui::views::WaldoGuiView;
use crate::gui::{ActiveDialog, JoinUpstreamForm, Theme, shorten_home_path, theme_color};
use gpui::{
    AnyElement, ClipboardItem, Corners, FontWeight, Pixels, div, prelude::*, px,
};
use perch_ui::Color;
use std::path::Path;

impl WaldoGuiView {
    pub(crate) fn render_nodes_view(
        &mut self,
        t: &Theme,
        wide: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (
            lang,
            snap,
            local_workspaces,
            registered_clients,
            local_pending_oauth,
            transport_mode,
            expanded_set,
            is_dark,
        ) = {
            let mut g = self.app.lock().expect("app lock");
            g.config.ensure_workspaces_populated();
            let clients: Vec<String> = g
                .oauth_snapshot
                .as_ref()
                .map(|s| s.clients.iter().map(|c| c.client_id.clone()).collect())
                .unwrap_or_default();
            let pending_oauth = g
                .oauth_snapshot
                .as_ref()
                .map(|s| s.pending_consents.clone())
                .unwrap_or_default();
            (
                g.language,
                g.cluster_snapshot.clone(),
                g.config.workspaces.clone(),
                clients,
                pending_oauth,
                g.config.server.transport,
                g.expanded_worker_nodes.clone(),
                g.is_dark,
            )
        };

        let tr = lang.tr();
        let radius = if wide { 15.0 } else { 20.0 };
        let tunnel_url = self
            .app
            .lock()
            .expect("app lock")
            .cluster
            .default_gateway_tunnel_url();

        // 1. Optional Pending SAS Airlock Alert Banner
        let airlock_banner: Option<AnyElement> = snap.pending_airlocks.first().map(|pending| {
            let pid = pending.pairing_id.clone();
            let pid_reject = pending.pairing_id.clone();
            let sas = pending.sas_code.clone();
            let alias = pending.alias.clone();
            let fp = pending.pubkey_fp.clone();
            let addr = pending.remote_addr.clone();
            let warn_bg = theme_color(t, Color::hex(0xf8ecda), Color::hex(0x302418));
            let warn_bd = theme_color(t, Color::hex(0xe2c391), Color::hex(0x5a4329));

            surface_card(
                t,
                radius,
                warn_bd,
                div()
                    .w_full()
                    .bg(warn_bg)
                    .rounded(px(radius))
                    .px(px(18.0))
                    .py(px(14.0))
                    .gap(px(12.0))
                    .flex()
                    .flex_wrap()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(240.0))
                            .flex()
                            .items_center()
                            .gap(px(12.0))
                            .child(svg_icon(IconName::Shield, 20.0, t.warning))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(8.0))
                                            .flex_wrap()
                                            .child(
                                                div()
                                                    .text_size(px(13.5))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(t.text.to_hsla())
                                                    .child(tr.nodes_airlock_banner_title),
                                            )
                                            .child(
                                                div()
                                                    .px(px(8.0))
                                                    .py(px(2.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.surface)
                                                    .font_family("monospace")
                                                    .text_size(px(11.5))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(t.warning.to_hsla())
                                                    .child(format!("SAS {sas}")),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .font_family("monospace")
                                            .text_size(px(11.5))
                                            .text_color(t.muted.to_hsla())
                                            .child(format!("{alias} ({addr}) · {fp}")),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(waldo_button(
                                "nodes-banner-open-airlock",
                                t,
                                tr.nodes_btn_verify_approve,
                                ButtonVariant::Primary,
                                ButtonSize::Small,
                                Some(IconName::ShieldCheck),
                                false,
                                false,
                                None,
                                cx.listener(move |this, _, _, cx| {
                                    let mut g = this.app.lock().expect("app lock");
                                    g.inspecting_airlock_id = Some(pid.clone());
                                    g.open_dialog(ActiveDialog::NodeAirlock);
                                    drop(g);
                                    cx.notify();
                                }),
                            ))
                            .child(waldo_button(
                                "nodes-banner-reject-airlock",
                                t,
                                tr.nodes_btn_reject_pair,
                                ButtonVariant::Danger,
                                ButtonSize::Small,
                                None,
                                false,
                                false,
                                None,
                                cx.listener(move |this, _, _, cx| {
                                    let mut g = this.app.lock().expect("app lock");
                                    g.reject_node_airlock(&pid_reject);
                                    let msg = g.language.tr().nodes_toast_rejected;
                                    g.show_toast(msg);
                                    drop(g);
                                    cx.notify();
                                }),
                            )),
                    ),
            )
            .into_any_element()
        });

        // 1b. Optional Incoming LAN Knock Confirmation Banner (requires explicit local approval!)
        let lan_knock_banner: Option<AnyElement> = snap.pending_lan_knocks.first().map(|knock| {
            let kid_accept = knock.knock_id.clone();
            let kid_dismiss = knock.knock_id.clone();
            let gw_alias = knock.gateway_alias.clone();
            let sender_ip = knock.sender_ip.clone();
            let fp = knock.gw_pubkey_fp.clone();
            let info_bg = theme_color(t, Color::hex(0xeaf2fe), Color::hex(0x182538));
            let info_bd = theme_color(t, Color::hex(0x9ec0f8), Color::hex(0x2d4a73));

            surface_card(
                t,
                radius,
                info_bd,
                div()
                    .w_full()
                    .bg(info_bg)
                    .rounded(px(radius))
                    .px(px(18.0))
                    .py(px(14.0))
                    .gap(px(12.0))
                    .flex()
                    .flex_wrap()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(240.0))
                            .flex()
                            .items_center()
                            .gap(px(12.0))
                            .child(svg_icon(IconName::Link, 19.0, t.accent))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.0))
                                    .child(
                                        div()
                                            .text_size(px(13.5))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text.to_hsla())
                                            .child(tr.nodes_lan_knock_banner_title),
                                    )
                                    .child(
                                        div()
                                            .font_family("monospace")
                                            .text_size(px(11.5))
                                            .text_color(t.muted.to_hsla())
                                            .child(format!("{gw_alias} ({sender_ip}) · {fp}")),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(waldo_button(
                                "nodes-banner-accept-lan-knock",
                                t,
                                tr.nodes_lan_knock_accept_btn,
                                ButtonVariant::Primary,
                                ButtonSize::Small,
                                Some(IconName::ShieldCheck),
                                false,
                                false,
                                None,
                                cx.listener(move |this, _, _, cx| {
                                    let mut g = this.app.lock().expect("app lock");
                                    match g.accept_pending_lan_knock(&kid_accept) {
                                        Ok(_) => {
                                            let msg = g.language.tr().nodes_toast_knock_accepted;
                                            g.show_toast(msg);
                                        }
                                        Err(err) => g.show_toast(err),
                                    }
                                    drop(g);
                                    cx.notify();
                                }),
                            ))
                            .child(waldo_button(
                                "nodes-banner-dismiss-lan-knock",
                                t,
                                tr.nodes_lan_knock_dismiss_btn,
                                ButtonVariant::Outline,
                                ButtonSize::Small,
                                None,
                                false,
                                false,
                                None,
                                cx.listener(move |this, _, _, cx| {
                                    let mut g = this.app.lock().expect("app lock");
                                    g.dismiss_pending_lan_knock(&kid_dismiss);
                                    let msg = g.language.tr().nodes_toast_knock_dismissed;
                                    g.show_toast(msg);
                                    drop(g);
                                    cx.notify();
                                }),
                            )),
                    ),
            )
            .into_any_element()
        });

        // 2. Cluster Identity & Gateway Posture Hero Card
        let fp_for_copy = snap.local_pubkey_fp.clone();
        let hero_card = render_hero_surface_with_glow(
            t,
            None,
            is_dark,
            radius + 1.0,
            div()
                .w_full()
                .px(px(20.0))
                .py(px(18.0))
                .gap(px(14.0))
                .flex()
                .flex_col()
                .child(
                    div()
                        .w_full()
                        .flex()
                        .flex_wrap()
                        .justify_between()
                        .items_start()
                        .gap(px(12.0))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(240.0))
                                .flex()
                                .flex_col()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .flex_wrap()
                                        .child(
                                            div()
                                                .px(px(9.0))
                                                .py(px(2.5))
                                                .rounded(px(999.0))
                                                .bg(t.selection)
                                                .text_size(px(11.0))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(t.accent.to_hsla())
                                                .child(tr.nodes_role_badge),
                                        )
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(px(11.5))
                                                .text_color(t.muted.to_hsla())
                                                .child(format!(
                                                    "node: \"local\" ({})",
                                                    snap.local_node_alias
                                                )),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_size(px(17.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(t.text.to_hsla())
                                        .child(tr.nodes_hero_title),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(12.0))
                                        .flex_wrap()
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(px(11.5))
                                                .text_color(t.muted.to_hsla())
                                                .child(tunnel_url),
                                        )
                                        .child(
                                            div()
                                                .id("nodes-copy-local-fp")
                                                .cursor_pointer()
                                                .flex()
                                                .items_center()
                                                .gap(px(5.0))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    cx.write_to_clipboard(
                                                        ClipboardItem::new_string(
                                                            fp_for_copy.clone(),
                                                        ),
                                                    );
                                                    let mut g = this.app.lock().expect("app lock");
                                                    let msg = g.language.tr().nodes_fp_copied_toast;
                                                    g.show_toast(msg);
                                                    drop(g);
                                                    cx.notify();
                                                }))
                                                .child(
                                                    div()
                                                        .font_family("monospace")
                                                        .text_size(px(11.5))
                                                        .text_color(t.accent.to_hsla())
                                                        .child(snap.local_pubkey_fp.clone()),
                                                )
                                                .child(svg_icon(IconName::Copy, 12.0, t.accent)),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .flex_wrap()
                                .child(waldo_button(
                                    "nodes-open-join-modal-btn",
                                    t,
                                    tr.nodes_btn_join_upstream,
                                    ButtonVariant::Outline,
                                    ButtonSize::Small,
                                    Some(IconName::Link),
                                    false,
                                    false,
                                    None,
                                    cx.listener(move |this, _, window, cx| {
                                        {
                                            let mut g = this.app.lock().expect("app lock");
                                            g.join_upstream_form =
                                                JoinUpstreamForm::with_all_local_workspaces(
                                                    &g.config,
                                                );
                                            g.open_dialog(ActiveDialog::NodeJoinUpstream);
                                        }
                                        this.sync_inputs_from_app(wide, cx);
                                        this.join_uri_input.read(cx).focus(window);
                                        cx.notify();
                                    }),
                                ))
                                .child(waldo_button(
                                    "nodes-mint-mgmt-invite-btn",
                                    t,
                                    tr.nodes_invite_grant_mgmt_btn,
                                    ButtonVariant::Outline,
                                    ButtonSize::Small,
                                    Some(IconName::ShieldCheck),
                                    false,
                                    false,
                                    None,
                                    cx.listener(|this, _, _, cx| {
                                        this.app
                                            .lock()
                                            .expect("app lock")
                                            .mint_node_invite_with_role_and_open(true);
                                        cx.notify();
                                    }),
                                ))
                                .child(waldo_button(
                                    "nodes-mint-invite-btn",
                                    t,
                                    tr.nodes_btn_invite,
                                    ButtonVariant::Primary,
                                    ButtonSize::Small,
                                    Some(IconName::Plus),
                                    false,
                                    false,
                                    None,
                                    cx.listener(|this, _, _, cx| {
                                        this.app
                                            .lock()
                                            .expect("app lock")
                                            .mint_node_invite_with_role_and_open(false);
                                        cx.notify();
                                    }),
                                )),
                        ),
                ),
        );

        // 3. Local Node Card + Managed Remote Worker Node Cards
        let local_expanded = expanded_set.contains("local");
        let local_ws_rows: Vec<AnyElement> = local_workspaces
            .iter()
            .enumerate()
            .map(|(idx, ws)| {
                self.render_qualified_workspace_subrow(
                    t,
                    ("local-node-ws", idx),
                    "local",
                    &ws.id,
                    &ws.alias,
                    &shorten_home_path(&ws.path),
                    ws.mode,
                    &registered_clients,
                    cx,
                )
            })
            .collect();

        let local_card = surface_card(
            t,
            radius,
            t.border,
            div()
                .w_full()
                .px(px(18.0))
                .py(px(15.0))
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
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .items_center()
                                .gap(px(11.0))
                                .child(
                                    div()
                                        .w(px(38.0))
                                        .h(px(38.0))
                                        .rounded(px(10.0))
                                        .bg(t.selection)
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .child(svg_icon(IconName::Cpu, 18.0, t.accent)),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(3.0))
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(7.0))
                                                .flex_wrap()
                                                .child(
                                                    div()
                                                        .text_size(px(14.5))
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(t.text.to_hsla())
                                                        .child(snap.local_node_alias.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .px(px(7.0))
                                                        .py(px(1.5))
                                                        .rounded(px(6.0))
                                                        .bg(t.selection)
                                                        .text_size(px(10.5))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(t.accent.to_hsla())
                                                        .child(tr.nodes_local_badge),
                                                )
                                                .child(render_status_dot(t.success, None, true)),
                                        )
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(px(11.0))
                                                .text_color(t.muted.to_hsla())
                                                .child(format!(
                                                    "node=\"local\" · {}/{} · {} workspaces",
                                                    std::env::consts::OS,
                                                    std::env::consts::ARCH,
                                                    local_workspaces.len()
                                                )),
                                        ),
                                ),
                        )
                        .child(waldo_button(
                            "toggle-expand-local-node",
                            t,
                            if local_expanded {
                                tr.nav_workspaces
                            } else {
                                tr.ws_all_chip
                            },
                            ButtonVariant::Outline,
                            ButtonSize::Small,
                            Some(if local_expanded {
                                IconName::ChevronDown
                            } else {
                                IconName::ChevronRight
                            }),
                            false,
                            false,
                            None,
                            cx.listener(|this, _, _, cx| {
                                let mut g = this.app.lock().expect("app lock");
                                if !g.expanded_worker_nodes.remove("local") {
                                    g.expanded_worker_nodes.insert("local".to_string());
                                }
                                drop(g);
                                cx.notify();
                            }),
                        )),
                )
                .when(local_expanded, |col| {
                    col.child(
                        div()
                            .w_full()
                            .pt(px(10.0))
                            .border_t_1()
                            .border_color(t.border_subtle.to_hsla())
                            .gap(px(8.0))
                            .flex()
                            .flex_col()
                            .children(local_ws_rows),
                    )
                }),
        )
        .into_any_element();

        let mut worker_cards: Vec<AnyElement> = Vec::with_capacity(snap.workers.len() + 2);
        worker_cards.push(local_card);

        if snap.workers.is_empty() {
            worker_cards.push(
                surface_card(
                    t,
                    radius,
                    t.border,
                    div()
                        .w_full()
                        .px(px(18.0))
                        .py(px(16.0))
                        .text_size(px(12.5))
                        .text_color(t.muted.to_hsla())
                        .child(tr.nodes_empty_workers),
                )
                .into_any_element(),
            );
        } else {
            for (w_idx, worker) in snap.workers.iter().enumerate() {
                let is_expanded = expanded_set.contains(&worker.node_id);
                let nid = worker.node_id.clone();
                let nid_expand = worker.node_id.clone();
                let nid_revoke = worker.node_id.clone();
                let status_color = if worker.online { t.success } else { t.danger };
                let status_text = match (worker.online, worker.rtt_ms) {
                    (true, Some(rtt)) => format!("{} · {}ms", tr.nodes_online_badge, rtt),
                    (true, None) => tr.nodes_online_badge.to_string(),
                    (false, _) => tr.nodes_offline_badge.to_string(),
                };

                let ceiling_chips: Vec<AnyElement> = [
                    SecurityMode::ReadOnly,
                    SecurityMode::WorkspaceWrite,
                    SecurityMode::Full,
                ]
                .into_iter()
                .enumerate()
                .map(|(m_idx, mode)| {
                    let active = worker.max_ceiling == mode;
                    let nid_c = nid.clone();
                    let bg = if active { t.selection } else { t.panel };
                    let bd = if active { t.accent } else { t.border };
                    let fg = if active { t.accent } else { t.muted };
                    div()
                        .id(("worker-ceiling-chip", w_idx * 10 + m_idx))
                        .px(px(8.0))
                        .py(px(3.0))
                        .rounded(px(6.0))
                        .bg(bg)
                        .border_1()
                        .border_color(bd.to_hsla())
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let mut g = this.app.lock().expect("app lock");
                            g.set_worker_node_ceiling(&nid_c, mode);
                            let msg = g.language.tr().nodes_toast_ceiling_updated;
                            g.show_toast(msg);
                            drop(g);
                            cx.notify();
                        }))
                        .text_size(px(11.0))
                        .font_weight(if active {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        })
                        .text_color(fg.to_hsla())
                        .child(lang.mode_short(mode))
                        .into_any_element()
                })
                .collect();

                let ws_rows: Vec<AnyElement> = worker
                    .workspaces
                    .iter()
                    .enumerate()
                    .map(|(r_idx, rws)| {
                        let eff_mode = rws.mode.min(worker.max_ceiling);
                        let display_path = shorten_home_path(Path::new(&rws.path));
                        self.render_qualified_workspace_subrow(
                            t,
                            ("remote-node-ws", w_idx * 100 + r_idx),
                            &worker.node_id,
                            &rws.id,
                            &rws.alias,
                            &display_path,
                            eff_mode,
                            &registered_clients,
                            cx,
                        )
                    })
                    .collect();

                worker_cards.push(
                    surface_card(
                        t,
                        radius,
                        t.border,
                        div()
                            .w_full()
                            .px(px(18.0))
                            .py(px(15.0))
                            .gap(px(12.0))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_wrap()
                                    .justify_between()
                                    .items_center()
                                    .gap(px(12.0))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(220.0))
                                            .flex()
                                            .items_center()
                                            .gap(px(11.0))
                                            .child(
                                                div()
                                                    .w(px(38.0))
                                                    .h(px(38.0))
                                                    .rounded(px(10.0))
                                                    .bg(t.secondary)
                                                    .border_1()
                                                    .border_color(t.border.to_hsla())
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .child(svg_icon(
                                                        IconName::Flow,
                                                        17.0,
                                                        status_color,
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(3.0))
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap(px(7.0))
                                                            .flex_wrap()
                                                            .child(
                                                                div()
                                                                    .text_size(px(14.5))
                                                                    .font_weight(FontWeight::BOLD)
                                                                    .text_color(t.text.to_hsla())
                                                                    .child(worker.alias.clone()),
                                                            )
                                                            .child(render_status_dot(
                                                                status_color,
                                                                None,
                                                                worker.online,
                                                            ))
                                                            .child(
                                                                div()
                                                                    .font_family("monospace")
                                                                    .text_size(px(11.0))
                                                                    .text_color(
                                                                        status_color.to_hsla(),
                                                                    )
                                                                    .child(status_text),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .font_family("monospace")
                                                            .text_size(px(11.0))
                                                            .text_color(t.muted.to_hsla())
                                                            .child(format!(
                                                                "node=\"{}\" · {}/{} · {}",
                                                                worker.node_id,
                                                                worker.os,
                                                                worker.arch,
                                                                worker.pubkey_fp
                                                            )),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .flex_wrap()
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(t.muted.to_hsla())
                                                    .child(format!("{}:", tr.nodes_ceiling_label)),
                                            )
                                            .children(ceiling_chips)
                                            .child(render_access_toggle_chip(
                                                t,
                                                ("worker-manager-chip", w_idx),
                                                tr.nodes_manager_role_chip.to_string(),
                                                worker.is_manager,
                                                cx.listener({
                                                    let nid_m = nid.clone();
                                                    move |this, _, _, cx| {
                                                        this.app
                                                            .lock()
                                                            .expect("app lock")
                                                            .toggle_worker_manager_role(&nid_m);
                                                        cx.notify();
                                                    }
                                                }),
                                            ))
                                            .child(waldo_button(
                                                ("worker-expand-btn", w_idx),
                                                t,
                                                format!("{}", worker.workspaces.len()),
                                                ButtonVariant::Outline,
                                                ButtonSize::Small,
                                                Some(if is_expanded {
                                                    IconName::ChevronDown
                                                } else {
                                                    IconName::ChevronRight
                                                }),
                                                false,
                                                false,
                                                None,
                                                cx.listener(move |this, _, _, cx| {
                                                    let mut g = this.app.lock().expect("app lock");
                                                    if !g.expanded_worker_nodes.remove(&nid_expand)
                                                    {
                                                        g.expanded_worker_nodes
                                                            .insert(nid_expand.clone());
                                                    }
                                                    drop(g);
                                                    cx.notify();
                                                }),
                                            ))
                                            .child(waldo_button(
                                                ("worker-revoke-btn", w_idx),
                                                t,
                                                tr.nodes_btn_revoke,
                                                ButtonVariant::Danger,
                                                ButtonSize::Small,
                                                Some(IconName::Trash),
                                                false,
                                                false,
                                                None,
                                                cx.listener(move |this, _, _, cx| {
                                                    let mut g = this.app.lock().expect("app lock");
                                                    g.pending_revoke_node_id =
                                                        Some(nid_revoke.clone());
                                                    g.open_dialog(ActiveDialog::NodeRevokeConfirm);
                                                    drop(g);
                                                    cx.notify();
                                                }),
                                            )),
                                    ),
                            )
                            .when(is_expanded && !ws_rows.is_empty(), |col| {
                                col.child(
                                    div()
                                        .w_full()
                                        .pt(px(10.0))
                                        .border_t_1()
                                        .border_color(t.border_subtle.to_hsla())
                                        .gap(px(8.0))
                                        .flex()
                                        .flex_col()
                                        .children(ws_rows),
                                )
                            }),
                    )
                    .into_any_element(),
                );
            }
        }

        // 4. Zero-Config LAN Discovery Section
        let lan_body: AnyElement = {
            let peer_rows: Vec<AnyElement> = if snap.lan_peers.is_empty() {
                vec![
                    div()
                        .w_full()
                        .py(px(6.0))
                        .flex()
                        .justify_between()
                        .items_center()
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(t.muted.to_hsla())
                                .child(tr.nodes_lan_empty),
                        )
                        .child(waldo_button(
                            "nodes-lan-scan-btn",
                            t,
                            tr.nodes_lan_btn_scan,
                            ButtonVariant::Outline,
                            ButtonSize::Small,
                            Some(IconName::Refresh),
                            false,
                            false,
                            None,
                            cx.listener(|this, _, _, cx| {
                                this.app.lock().expect("app lock").cluster.probe_lan_peers();
                                cx.notify();
                            }),
                        ))
                        .into_any_element(),
                ]
            } else {
                snap.lan_peers
                    .iter()
                    .enumerate()
                    .map(|(p_idx, peer)| {
                        let pubkey_for_knock = peer.pubkey_b64.clone();
                        div()
                            .w_full()
                            .p(px(11.0))
                            .rounded(px(10.0))
                            .bg(t.background)
                            .border_1()
                            .border_color(t.border_subtle.to_hsla())
                            .flex()
                            .flex_wrap()
                            .justify_between()
                            .items_center()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text.to_hsla())
                                            .child(format!(
                                                "{} ({})",
                                                peer.alias,
                                                peer.endpoint_host_port()
                                            )),
                                    )
                                    .child(
                                        div()
                                            .font_family("monospace")
                                            .text_size(px(11.0))
                                            .text_color(t.muted.to_hsla())
                                            .child(format!(
                                                "{}/{} · {}",
                                                peer.os, peer.arch, peer.pubkey_fp
                                            )),
                                    ),
                            )
                            .child(waldo_button(
                                ("lan-peer-knock-btn", p_idx),
                                t,
                                tr.nodes_lan_btn_pair,
                                ButtonVariant::Primary,
                                ButtonSize::Small,
                                Some(IconName::Link),
                                false,
                                false,
                                None,
                                cx.listener(move |this, _, _, cx| {
                                    this.app
                                        .lock()
                                        .expect("app lock")
                                        .initiate_lan_peer_knock(pubkey_for_knock.clone());
                                    cx.notify();
                                }),
                            ))
                            .into_any_element()
                    })
                    .collect()
            };

            div()
                .w_full()
                .pt(px(6.0))
                .gap(px(8.0))
                .flex()
                .flex_col()
                .children(peer_rows)
                .into_any_element()
        };

        let lan_card = render_toggle_option_card(
            t,
            "nodes-lan-discovery-toggle",
            snap.lan_discovery,
            tr.nodes_lan_title,
            Some((tr.nodes_lan_badge, ToggleBadgeTone::Accent)),
            tr.nodes_lan_desc,
            snap.lan_discovery.then_some(lan_body),
            cx.listener(|this, _, _, cx| {
                this.app.lock().expect("app lock").toggle_lan_discovery();
                cx.notify();
            }),
        );

        // 5. Upstream Gateways Card (Symmetric Worker Role)
        let upstream_rows: Vec<AnyElement> = if snap.upstreams.is_empty() {
            vec![
                div()
                    .text_size(px(12.0))
                    .text_color(t.muted.to_hsla())
                    .child(tr.nodes_upstreams_empty)
                    .into_any_element(),
            ]
        } else {
            snap.upstreams
                .iter()
                .enumerate()
                .map(|(u_idx, up)| {
                    let up_id = up.id.clone();
                    let (phase_color, phase_text) = match &up.phase {
                        UpstreamPhase::Connected {
                            assigned_node_id,
                            is_manager,
                            ..
                        } => {
                            let base = lang.fmt_upstream_connected(assigned_node_id, up.rtt_ms);
                            let full = if *is_manager {
                                format!("{base} · [{}]", tr.nodes_manager_role_chip)
                            } else {
                                base
                            };
                            (t.success, full)
                        }
                        UpstreamPhase::WaitingSasApproval { sas_code } => {
                            (t.warning, lang.fmt_upstream_waiting_sas(sas_code))
                        }
                        UpstreamPhase::Connecting => {
                            (t.muted, tr.nodes_upstream_connecting.to_string())
                        }
                        UpstreamPhase::Disconnected { error } => (t.danger, error.clone()),
                        UpstreamPhase::Disabled => {
                            (t.muted, tr.nodes_upstream_disabled.to_string())
                        }
                    };

                    div()
                        .w_full()
                        .p(px(12.0))
                        .rounded(px(10.0))
                        .bg(t.background)
                        .border_1()
                        .border_color(t.border_subtle.to_hsla())
                        .flex()
                        .flex_wrap()
                        .justify_between()
                        .items_center()
                        .gap(px(10.0))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(220.0))
                                .flex()
                                .flex_col()
                                .gap(px(3.0))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .flex_wrap()
                                        .child(render_status_dot(phase_color, None, true))
                                        .child(
                                            div()
                                                .text_size(px(13.5))
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(t.text.to_hsla())
                                                .child(up.alias.clone()),
                                        )
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(px(11.5))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(phase_color.to_hsla())
                                                .child(phase_text),
                                        ),
                                )
                                .child(
                                    div()
                                        .font_family("monospace")
                                        .text_size(px(11.0))
                                        .text_color(t.muted.to_hsla())
                                        .child(format!("{} · {}", up.url, up.gateway_pubkey_fp)),
                                ),
                        )
                        .child(waldo_button(
                            ("upstream-disconnect-btn", u_idx),
                            t,
                            tr.nodes_btn_disconnect_upstream,
                            ButtonVariant::Danger,
                            ButtonSize::Small,
                            None,
                            false,
                            false,
                            None,
                            cx.listener(move |this, _, _, cx| {
                                let mut g = this.app.lock().expect("app lock");
                                g.disconnect_upstream_and_persist(&up_id);
                                let msg = g.language.tr().nodes_toast_upstream_removed;
                                g.show_toast(msg);
                                drop(g);
                                cx.notify();
                            }),
                        ))
                        .into_any_element()
                })
                .collect()
        };

        let upstreams_card = surface_card(
            t,
            radius,
            t.border,
            div()
                .w_full()
                .px(px(18.0))
                .py(px(15.0))
                .gap(px(10.0))
                .flex()
                .flex_col()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .child(
                            div()
                                .text_size(px(14.0))
                                .font_weight(FontWeight::BOLD)
                                .text_color(t.text.to_hsla())
                                .child(tr.nodes_upstreams_title),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(t.muted.to_hsla())
                                .child(tr.nodes_upstreams_desc),
                        ),
                )
                .children(upstream_rows),
        );

        // 2b. Peer Node Capabilities (MCP Server + Management Node Toggles)
        let mcp_extra: Option<AnyElement> = snap.mcp_enabled.then(|| {
            let transport_str = match transport_mode {
                TransportMode::Http => "HTTP /mcp",
                TransportMode::Stdio => "Stdio",
            };
            div()
                .w_full()
                .pt(px(6.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .flex_wrap()
                .child(
                    div()
                        .px(px(8.0))
                        .py(px(3.0))
                        .rounded(px(6.0))
                        .bg(t.secondary)
                        .font_family("monospace")
                        .text_size(px(11.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.accent.to_hsla())
                        .child(transport_str),
                )
                .child(render_access_toggle_chip(
                    t,
                    "nodes-expose-local-ws-chip",
                    tr.nodes_feat_local_ws_chip.to_string(),
                    snap.expose_local_workspaces,
                    cx.listener(|this, _, _, cx| {
                        this.app
                            .lock()
                            .expect("app lock")
                            .toggle_expose_local_workspaces();
                        cx.notify();
                    }),
                ))
                .into_any_element()
        });

        let mcp_feature_card = render_toggle_option_card(
            t,
            "nodes-mcp-feature-toggle",
            snap.mcp_enabled,
            tr.nodes_feat_mcp_title,
            Some((tr.nodes_feat_mcp_badge, ToggleBadgeTone::Accent)),
            tr.nodes_feat_mcp_desc,
            mcp_extra,
            cx.listener(|this, _, _, cx| {
                this.app
                    .lock()
                    .expect("app lock")
                    .toggle_mcp_server_feature();
                cx.notify();
            }),
        );

        let mgmt_feature_card = render_toggle_option_card(
            t,
            "nodes-mgmt-feature-toggle",
            snap.management_enabled,
            tr.nodes_feat_mgmt_title,
            Some((tr.nodes_feat_mgmt_badge, ToggleBadgeTone::Accent)),
            tr.nodes_feat_mgmt_desc,
            None,
            cx.listener(|this, _, _, cx| {
                this.app
                    .lock()
                    .expect("app lock")
                    .toggle_management_feature();
                cx.notify();
            }),
        );

        // 2c. Unified Approval Banners (Local + Remote Hub Pending OAuth 2.1 & Node Airlocks)
        let mut remote_approval_banners: Vec<AnyElement> = Vec::new();
        if snap.management_enabled {
            let warn_bg = theme_color(t, Color::hex(0xf8ecda), Color::hex(0x302418));
            let warn_bd = theme_color(t, Color::hex(0xe2c391), Color::hex(0x5a4329));

            for (lo_idx, pending) in local_pending_oauth.iter().enumerate() {
                let nonce_ok = pending.nonce.clone();
                let nonce_rej = pending.nonce.clone();
                let client_disp = pending
                    .client_name
                    .as_deref()
                    .map(|n| format!("{n} ({})", pending.client_id))
                    .unwrap_or_else(|| pending.client_id.clone());
                remote_approval_banners.push(
                    surface_card(
                        t,
                        radius,
                        warn_bd,
                        div()
                            .w_full()
                            .bg(warn_bg)
                            .rounded(px(radius))
                            .px(px(18.0))
                            .py(px(13.0))
                            .gap(px(10.0))
                            .flex()
                            .flex_wrap()
                            .justify_between()
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(240.0))
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(8.0))
                                            .flex_wrap()
                                            .child(
                                                div()
                                                    .text_size(px(13.5))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(t.text.to_hsla())
                                                    .child(format!(
                                                        "{} [local]",
                                                        tr.nodes_remote_oauth_banner_title
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .px(px(8.0))
                                                    .py(px(2.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.surface)
                                                    .font_family("monospace")
                                                    .text_size(px(11.5))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(t.warning.to_hsla())
                                                    .child(pending.pairing_code.clone()),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .font_family("monospace")
                                            .text_size(px(11.5))
                                            .text_color(t.muted.to_hsla())
                                            .child(format!(
                                                "{client_disp} -> {} ({}s)",
                                                pending.redirect_uri, pending.remaining_secs
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(waldo_button(
                                        ("local-oauth-approve-btn", lo_idx),
                                        t,
                                        tr.nodes_btn_approve_oauth,
                                        ButtonVariant::Primary,
                                        ButtonSize::Small,
                                        Some(IconName::ShieldCheck),
                                        false,
                                        false,
                                        None,
                                        cx.listener(move |this, _, _, cx| {
                                            let mut g = this.app.lock().expect("app lock");
                                            if let Some(ref svc) = g.oauth
                                                && svc.approve_pending_consent(&nonce_ok)
                                            {
                                                g.refresh_oauth_snapshot();
                                                let msg = g.language.tr().toast_oauth_approved;
                                                g.show_toast(msg);
                                            }
                                            drop(g);
                                            cx.notify();
                                        }),
                                    ))
                                    .child(waldo_button(
                                        ("local-oauth-reject-btn", lo_idx),
                                        t,
                                        tr.airlock_reject,
                                        ButtonVariant::Danger,
                                        ButtonSize::Small,
                                        None,
                                        false,
                                        false,
                                        None,
                                        cx.listener(move |this, _, _, cx| {
                                            let mut g = this.app.lock().expect("app lock");
                                            if let Some(ref svc) = g.oauth
                                                && svc.reject_pending_consent(&nonce_rej)
                                            {
                                                g.refresh_oauth_snapshot();
                                                let msg = g.language.tr().toast_oauth_rejected;
                                                g.show_toast(msg);
                                            }
                                            drop(g);
                                            cx.notify();
                                        }),
                                    )),
                            ),
                    )
                    .into_any_element(),
                );
            }

            for (h_idx, hub) in snap.managed_hubs.iter().enumerate() {
                for (po_idx, po) in hub.pending_oauth_consents.iter().enumerate() {
                    let up_ok = hub.upstream_id.clone();
                    let up_rej = hub.upstream_id.clone();
                    let nonce_ok = po.nonce.clone();
                    let nonce_rej = po.nonce.clone();
                    let client_disp = po
                        .client_name
                        .as_deref()
                        .map(|n| format!("{n} ({})", po.client_id))
                        .unwrap_or_else(|| po.client_id.clone());

                    remote_approval_banners.push(
                        surface_card(
                            t,
                            radius,
                            warn_bd,
                            div()
                                .w_full()
                                .bg(warn_bg)
                                .rounded(px(radius))
                                .px(px(18.0))
                                .py(px(13.0))
                                .gap(px(10.0))
                                .flex()
                                .flex_wrap()
                                .justify_between()
                                .items_center()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(240.0))
                                        .flex()
                                        .flex_col()
                                        .gap(px(3.0))
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(8.0))
                                                .flex_wrap()
                                                .child(
                                                    div()
                                                        .text_size(px(13.5))
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(t.text.to_hsla())
                                                        .child(format!(
                                                            "{} [{}]",
                                                            tr.nodes_remote_oauth_banner_title,
                                                            hub.hub_alias
                                                        )),
                                                )
                                                .child(
                                                    div()
                                                        .px(px(8.0))
                                                        .py(px(2.0))
                                                        .rounded(px(6.0))
                                                        .bg(t.surface)
                                                        .font_family("monospace")
                                                        .text_size(px(11.5))
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(t.warning.to_hsla())
                                                        .child(po.pairing_code.clone()),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(px(11.5))
                                                .text_color(t.muted.to_hsla())
                                                .child(format!(
                                                    "{client_disp} -> {} ({}s)",
                                                    po.redirect_uri, po.remaining_secs
                                                )),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .child(waldo_button(
                                            ("rem-oauth-ok", h_idx * 32 + po_idx),
                                            t,
                                            tr.nodes_btn_approve_oauth,
                                            ButtonVariant::Primary,
                                            ButtonSize::Small,
                                            Some(IconName::ShieldCheck),
                                            false,
                                            false,
                                            None,
                                            cx.listener(move |this, _, _, cx| {
                                                this.app
                                                    .lock()
                                                    .expect("app lock")
                                                    .dispatch_remote_hub_action(
                                                        up_ok.clone(),
                                                        RemoteAdminAction::ApproveOAuthConsent {
                                                            target: nonce_ok.clone(),
                                                        },
                                                    );
                                                cx.notify();
                                            }),
                                        ))
                                        .child(waldo_button(
                                            ("rem-oauth-rej", h_idx * 32 + po_idx),
                                            t,
                                            tr.airlock_reject,
                                            ButtonVariant::Danger,
                                            ButtonSize::Small,
                                            None,
                                            false,
                                            false,
                                            None,
                                            cx.listener(move |this, _, _, cx| {
                                                this.app
                                                    .lock()
                                                    .expect("app lock")
                                                    .dispatch_remote_hub_action(
                                                        up_rej.clone(),
                                                        RemoteAdminAction::RejectOAuthConsent {
                                                            target: nonce_rej.clone(),
                                                        },
                                                    );
                                                cx.notify();
                                            }),
                                        )),
                                ),
                        )
                        .into_any_element(),
                    );
                }

                for (pa_idx, pa) in hub.pending_airlocks.iter().enumerate() {
                    let up_rw = hub.upstream_id.clone();
                    let up_ro = hub.upstream_id.clone();
                    let up_rej = hub.upstream_id.clone();
                    let pid_rw = pa.pairing_id.clone();
                    let pid_ro = pa.pairing_id.clone();
                    let pid_rej = pa.pairing_id.clone();
                    let gm = pa.grant_management_requested;

                    remote_approval_banners.push(
                        surface_card(
                            t,
                            radius,
                            warn_bd,
                            div()
                                .w_full()
                                .bg(warn_bg)
                                .rounded(px(radius))
                                .px(px(18.0))
                                .py(px(13.0))
                                .gap(px(10.0))
                                .flex()
                                .flex_wrap()
                                .justify_between()
                                .items_center()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(240.0))
                                        .flex()
                                        .flex_col()
                                        .gap(px(3.0))
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(8.0))
                                                .flex_wrap()
                                                .child(
                                                    div()
                                                        .text_size(px(13.5))
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(t.text.to_hsla())
                                                        .child(format!(
                                                            "{} [{}]",
                                                            tr.nodes_remote_airlock_banner_title,
                                                            hub.hub_alias
                                                        )),
                                                )
                                                .child(
                                                    div()
                                                        .px(px(8.0))
                                                        .py(px(2.0))
                                                        .rounded(px(6.0))
                                                        .bg(t.surface)
                                                        .font_family("monospace")
                                                        .text_size(px(11.5))
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(t.warning.to_hsla())
                                                        .child(format!("SAS {}", pa.sas_code)),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(px(11.5))
                                                .text_color(t.muted.to_hsla())
                                                .child(format!(
                                                    "{} ({}/{}) · {} · {} ({}s)",
                                                    pa.alias,
                                                    pa.os,
                                                    pa.arch,
                                                    pa.remote_addr,
                                                    pa.pubkey_fp,
                                                    pa.remaining_secs
                                                )),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .flex_wrap()
                                        .child(waldo_button(
                                            ("rem-air-rw", h_idx * 32 + pa_idx),
                                            t,
                                            tr.nodes_btn_approve_rw,
                                            ButtonVariant::Primary,
                                            ButtonSize::Small,
                                            Some(IconName::ShieldCheck),
                                            false,
                                            false,
                                            None,
                                            cx.listener(move |this, _, _, cx| {
                                                this.app
                                                    .lock()
                                                    .expect("app lock")
                                                    .dispatch_remote_hub_action(
                                                        up_rw.clone(),
                                                        RemoteAdminAction::ApproveNodeAirlock {
                                                            target: pid_rw.clone(),
                                                            max_ceiling:
                                                                SecurityMode::WorkspaceWrite,
                                                            grant_management: gm,
                                                        },
                                                    );
                                                cx.notify();
                                            }),
                                        ))
                                        .child(waldo_button(
                                            ("rem-air-ro", h_idx * 32 + pa_idx),
                                            t,
                                            tr.nodes_btn_approve_ro,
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
                                                    .dispatch_remote_hub_action(
                                                        up_ro.clone(),
                                                        RemoteAdminAction::ApproveNodeAirlock {
                                                            target: pid_ro.clone(),
                                                            max_ceiling: SecurityMode::ReadOnly,
                                                            grant_management: gm,
                                                        },
                                                    );
                                                cx.notify();
                                            }),
                                        ))
                                        .child(waldo_button(
                                            ("rem-air-rej", h_idx * 32 + pa_idx),
                                            t,
                                            tr.nodes_btn_reject_pair,
                                            ButtonVariant::Danger,
                                            ButtonSize::Small,
                                            None,
                                            false,
                                            false,
                                            None,
                                            cx.listener(move |this, _, _, cx| {
                                                this.app
                                                    .lock()
                                                    .expect("app lock")
                                                    .dispatch_remote_hub_action(
                                                        up_rej.clone(),
                                                        RemoteAdminAction::RejectNodeAirlock {
                                                            target: pid_rej.clone(),
                                                        },
                                                    );
                                                cx.notify();
                                            }),
                                        )),
                                ),
                        )
                        .into_any_element(),
                    );
                }
            }
        }

        // 2d. Managed Remote Hubs (Synchronized Peer Directory & OAuth Sessions)
        let managed_hub_cards: Vec<AnyElement> = snap
            .managed_hubs
            .iter()
            .enumerate()
            .map(|(h_idx, hub)| {
                let up_mint = hub.upstream_id.clone();

                let peer_rows: Vec<AnyElement> = hub
                    .peers
                    .iter()
                    .enumerate()
                    .map(|(p_idx, peer)| {
                        let p_color = if peer.online { t.success } else { t.danger };
                        let rtt_str = peer
                            .rtt_ms
                            .map(|ms| format!(" · {ms}ms"))
                            .unwrap_or_default();
                        let ws_summary = if peer.workspaces.is_empty() {
                            "-".to_string()
                        } else {
                            peer.workspaces
                                .iter()
                                .map(|w| w.alias.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        };

                        let mode_chips: Vec<AnyElement> = [
                            SecurityMode::ReadOnly,
                            SecurityMode::WorkspaceWrite,
                            SecurityMode::Full,
                        ]
                        .into_iter()
                        .enumerate()
                        .map(|(m_i, m)| {
                            let active = peer.max_ceiling == m;
                            let up_c = hub.upstream_id.clone();
                            let nid_c = peer.node_id.clone();
                            div()
                                .id(("hub-peer-ceil", h_idx * 200 + p_idx * 10 + m_i))
                                .px(px(7.0))
                                .py(px(2.5))
                                .rounded(px(6.0))
                                .bg(if active { t.selection } else { t.panel })
                                .border_1()
                                .border_color(
                                    (if active { t.accent } else { t.border }).to_hsla(),
                                )
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.app
                                        .lock()
                                        .expect("app lock")
                                        .dispatch_remote_hub_action(
                                            up_c.clone(),
                                            RemoteAdminAction::SetWorkerCeiling {
                                                node_id: nid_c.clone(),
                                                max_ceiling: m,
                                            },
                                        );
                                    cx.notify();
                                }))
                                .text_size(px(10.5))
                                .text_color((if active { t.accent } else { t.muted }).to_hsla())
                                .child(lang.mode_short(m))
                                .into_any_element()
                        })
                        .collect();

                        let is_self = peer.pubkey_fp == snap.local_pubkey_fp;
                        let up_rev = hub.upstream_id.clone();
                        let nid_rev = peer.node_id.clone();

                        div()
                            .w_full()
                            .p(px(10.0))
                            .rounded(px(9.0))
                            .bg(t.background)
                            .border_1()
                            .border_color(t.border_subtle.to_hsla())
                            .flex()
                            .flex_wrap()
                            .justify_between()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(200.0))
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(7.0))
                                            .flex_wrap()
                                            .child(render_status_dot(p_color, None, peer.online))
                                            .child(
                                                div()
                                                    .text_size(px(13.0))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(t.text.to_hsla())
                                                    .child(format!(
                                                        "{}{}",
                                                        peer.alias,
                                                        if peer.is_manager {
                                                            format!(
                                                                " [{}]",
                                                                tr.nodes_manager_role_chip
                                                            )
                                                        } else {
                                                            String::new()
                                                        }
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .font_family("monospace")
                                                    .text_size(px(11.0))
                                                    .text_color(p_color.to_hsla())
                                                    .child(format!(
                                                        "{}{rtt_str}",
                                                        if peer.online {
                                                            tr.nodes_online_badge
                                                        } else {
                                                            tr.nodes_offline_badge
                                                        }
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .font_family("monospace")
                                            .text_size(px(10.5))
                                            .text_color(t.muted.to_hsla())
                                            .child(format!(
                                                "node=\"{}\" · {}/{} · ws: [{ws_summary}]",
                                                peer.node_id, peer.os, peer.arch
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(5.0))
                                    .flex_wrap()
                                    .children(mode_chips)
                                    .when(!is_self, |row| {
                                        row.child(waldo_button(
                                            ("hub-peer-revoke", h_idx * 100 + p_idx),
                                            t,
                                            tr.nodes_btn_revoke,
                                            ButtonVariant::Danger,
                                            ButtonSize::Small,
                                            None,
                                            false,
                                            false,
                                            None,
                                            cx.listener(move |this, _, _, cx| {
                                                this.app
                                                    .lock()
                                                    .expect("app lock")
                                                    .dispatch_remote_hub_action(
                                                        up_rev.clone(),
                                                        RemoteAdminAction::RevokeWorker {
                                                            node_id: nid_rev.clone(),
                                                        },
                                                    );
                                                cx.notify();
                                            }),
                                        ))
                                    }),
                            )
                            .into_any_element()
                    })
                    .collect();

                let oauth_rows: Vec<AnyElement> = hub
                    .oauth_clients
                    .iter()
                    .enumerate()
                    .map(|(c_idx, oc)| {
                        let up_oc = hub.upstream_id.clone();
                        let cid_oc = oc.client_id.clone();
                        let disp = oc
                            .client_name
                            .as_deref()
                            .map(|n| format!("{n} ({})", oc.client_id))
                            .unwrap_or_else(|| oc.client_id.clone());
                        let total_toks = oc.active_access_tokens + oc.active_refresh_tokens;

                        div()
                            .w_full()
                            .px(px(10.0))
                            .py(px(7.0))
                            .rounded(px(8.0))
                            .bg(t.background)
                            .border_1()
                            .border_color(t.border_subtle.to_hsla())
                            .flex()
                            .flex_wrap()
                            .justify_between()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .font_family("monospace")
                                    .text_size(px(11.5))
                                    .text_color(t.text.to_hsla())
                                    .child(format!(
                                        "{disp} · access={} refresh={}",
                                        oc.active_access_tokens, oc.active_refresh_tokens
                                    )),
                            )
                            .when(total_toks > 0, |row| {
                                row.child(waldo_button(
                                    ("hub-oauth-rev", h_idx * 100 + c_idx),
                                    t,
                                    tr.nodes_hub_btn_revoke_tokens,
                                    ButtonVariant::Danger,
                                    ButtonSize::Small,
                                    None,
                                    false,
                                    false,
                                    None,
                                    cx.listener(move |this, _, _, cx| {
                                        this.app
                                            .lock()
                                            .expect("app lock")
                                            .dispatch_remote_hub_action(
                                                up_oc.clone(),
                                                RemoteAdminAction::RevokeOAuthClientTokens {
                                                    client_id: cid_oc.clone(),
                                                },
                                            );
                                        cx.notify();
                                    }),
                                ))
                            })
                            .into_any_element()
                    })
                    .collect();

                surface_card(
                    t,
                    radius,
                    t.accent,
                    div()
                        .w_full()
                        .px(px(18.0))
                        .py(px(15.0))
                        .gap(px(10.0))
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .w_full()
                                .flex()
                                .flex_wrap()
                                .justify_between()
                                .items_center()
                                .gap(px(10.0))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.0))
                                        .child(
                                            div()
                                                .text_size(px(14.0))
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(t.text.to_hsla())
                                                .child(format!(
                                                    "{} · {}",
                                                    tr.nodes_hub_section_title, hub.hub_alias
                                                )),
                                        )
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(px(11.0))
                                                .text_color(t.muted.to_hsla())
                                                .child(format!(
                                                    "MCP={} · OAuth={} · {}",
                                                    hub.mcp_enabled,
                                                    hub.oauth_enabled,
                                                    hub.hub_pubkey_fp
                                                )),
                                        ),
                                )
                                .child(waldo_button(
                                    ("hub-mint-inv-btn", h_idx),
                                    t,
                                    tr.nodes_hub_btn_mint_invite,
                                    ButtonVariant::Primary,
                                    ButtonSize::Small,
                                    Some(IconName::Copy),
                                    false,
                                    false,
                                    None,
                                    cx.listener(move |this, _, _, cx| {
                                        this.app
                                            .lock()
                                            .expect("app lock")
                                            .dispatch_remote_hub_action(
                                                up_mint.clone(),
                                                RemoteAdminAction::MintEnrollmentTicket {
                                                    ttl_secs: 300,
                                                    grant_management: false,
                                                },
                                            );
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(t.muted.to_hsla())
                                .child(format!("{} ({})", tr.nodes_hub_peers_label, peer_rows.len())),
                        )
                        .children(peer_rows)
                        .when(!oauth_rows.is_empty(), |col| {
                            col.child(
                                div()
                                    .pt(px(6.0))
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.muted.to_hsla())
                                    .child(format!(
                                        "{} ({})",
                                        tr.nodes_hub_oauth_clients_label,
                                        oauth_rows.len()
                                    )),
                            )
                            .children(oauth_rows)
                        }),
                )
                .into_any_element()
            })
            .collect();

        div()
            .w_full()
            .gap(px(14.0))
            .flex()
            .flex_col()
            .when_some(airlock_banner, |col, b| col.child(b))
            .when_some(lan_knock_banner, |col, b| col.child(b))
            .children(remote_approval_banners)
            .child(hero_card)
            .child(mcp_feature_card)
            .child(mgmt_feature_card)
            .children(managed_hub_cards)
            .children(worker_cards)
            .child(lan_card)
            .child(upstreams_card)
    }

    #[allow(clippy::too_many_arguments)]
    fn render_qualified_workspace_subrow(
        &self,
        t: &Theme,
        base_id: (&'static str, usize),
        node_id: &str,
        ws_id: &str,
        ws_alias: &str,
        display_path: &str,
        mode: SecurityMode,
        registered_clients: &[String],
        cx: &mut gpui::Context<Self>,
    ) -> AnyElement {
        let lang = self.app.lock().expect("app lock").language;
        let mode_fg = match mode {
            SecurityMode::ReadOnly => t.muted,
            SecurityMode::WorkspaceWrite => t.accent,
            SecurityMode::Full => t.warning,
        };

        let client_chips: Vec<AnyElement> = registered_clients
            .iter()
            .enumerate()
            .map(|(c_idx, cid)| {
                let allowed = self
                    .app
                    .lock()
                    .expect("app lock")
                    .is_client_allowed_on_qualified_ws(cid, node_id, ws_id);
                let cid_click = cid.clone();
                let nid_click = node_id.to_string();
                let wid_click = ws_id.to_string();
                render_access_toggle_chip(
                    t,
                    (base_id.0, base_id.1 * 50 + c_idx),
                    cid.clone(),
                    allowed,
                    cx.listener(move |this, _, _, cx| {
                        let mut g = this.app.lock().expect("app lock");
                        match g.toggle_client_qualified_workspace_access(
                            &cid_click,
                            &nid_click,
                            &wid_click,
                        ) {
                            Ok(()) => {
                                let msg = g.language.fmt_client_ws_updated_toast(&cid_click);
                                g.show_toast(msg);
                            }
                            Err(()) => {
                                let msg = g.language.tr().toast_keep_at_least_one_ws_for_client;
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
            .px(px(12.0))
            .py(px(9.0))
            .rounded(px(10.0))
            .bg(t.background)
            .border_1()
            .border_color(t.border_subtle.to_hsla())
            .flex()
            .flex_wrap()
            .justify_between()
            .items_center()
            .gap(px(10.0))
            .child(
                div()
                    .flex_1()
                    .min_w(px(200.0))
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(7.0))
                            .flex_wrap()
                            .child(
                                div()
                                    .px(px(7.0))
                                    .py(px(1.5))
                                    .rounded(px(5.0))
                                    .bg(t.secondary)
                                    .font_family("monospace")
                                    .text_size(px(11.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.accent.to_hsla())
                                    .child(format!("{node_id}/{ws_id}")),
                            )
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.text.to_hsla())
                                    .child(ws_alias.to_string()),
                            )
                            .child(
                                div()
                                    .font_family("monospace")
                                    .text_size(px(11.0))
                                    .text_color(mode_fg.to_hsla())
                                    .child(lang.mode_short(mode)),
                            ),
                    )
                    .child(
                        div()
                            .font_family("monospace")
                            .text_size(px(11.0))
                            .text_color(t.muted.to_hsla())
                            .child(display_path.to_string()),
                    ),
            )
            .when(!client_chips.is_empty(), |row| {
                row.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .flex_wrap()
                        .children(client_chips),
                )
            })
            .into_any_element()
    }

    // =========================================================================
    // Modal 1: Single-Use Enrollment Invite Ticket Modal
    // =========================================================================

    pub(crate) fn render_node_invite_modal(
        &self,
        t: &Theme,
        _wide: bool,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut gpui::Context<Self>,
    ) -> AnyElement {
        let (lang, invite_opt) = {
            let g = self.app.lock().expect("app lock");
            (g.language, g.cluster_snapshot.active_invite.clone())
        };
        let tr = lang.tr();
        let join_uri = invite_opt
            .as_ref()
            .map(|i| i.join_uri.clone())
            .unwrap_or_default();
        let rem_secs = invite_opt.as_ref().map(|i| i.remaining_secs).unwrap_or(0);
        let is_mgmt_invite = invite_opt.as_ref().is_some_and(|i| i.grant_management);
        let fp = invite_opt
            .as_ref()
            .map(|i| {
                if is_mgmt_invite {
                    format!("{} · [{}]", i.pubkey_fp, tr.nodes_manager_role_chip)
                } else {
                    i.pubkey_fp.clone()
                }
            })
            .unwrap_or_default();
        let uri_for_copy = join_uri.clone();

        let body = div()
            .w_full()
            .gap(px(14.0))
            .flex()
            .flex_col()
            .child(
                div()
                    .text_size(px(12.5))
                    .text_color(t.muted.to_hsla())
                    .child(tr.nodes_invite_modal_sub),
            )
            .child(
                div()
                    .w_full()
                    .p(px(12.0))
                    .rounded(px(11.0))
                    .bg(t.background)
                    .border_1()
                    .border_color(t.border.to_hsla())
                    .gap(px(8.0))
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
                                    .font_family("monospace")
                                    .text_size(px(11.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(fp),
                            )
                            .child(
                                div()
                                    .font_family("monospace")
                                    .text_size(px(11.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.warning.to_hsla())
                                    .child(lang.fmt_duration(rem_secs)),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .p(px(9.0))
                            .rounded(px(8.0))
                            .bg(t.panel)
                            .font_family("monospace")
                            .text_size(px(11.0))
                            .text_color(t.accent.to_hsla())
                            .child(join_uri),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .justify_end()
                    .gap(px(8.0))
                    .child(waldo_button(
                        "node-invite-copy-btn",
                        t,
                        tr.nodes_invite_copy_btn,
                        ButtonVariant::Primary,
                        ButtonSize::Normal,
                        Some(IconName::Copy),
                        false,
                        false,
                        None,
                        cx.listener(move |this, _, window, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(uri_for_copy.clone()));
                            let mut g = this.app.lock().expect("app lock");
                            let msg = g.language.tr().nodes_invite_copied_toast;
                            g.show_toast(msg);
                            drop(g);
                            window.focus(&this.root_focus);
                            cx.notify();
                        }),
                    )),
            );

        render_modal_overlay(
            t,
            "modal-node-invite",
            tr.nodes_invite_modal_title,
            body,
            progress,
            interactive,
            scrim_corners,
            cx.listener(|this, _, window, cx| {
                this.app
                    .lock()
                    .expect("app lock")
                    .close_dialog(ActiveDialog::NodeInvite);
                window.focus(&this.root_focus);
                cx.notify();
            }),
        )
        .into_any_element()
    }

    // =========================================================================
    // Modal 2: Join Upstream Gateway Modal
    // =========================================================================

    pub(crate) fn render_node_join_upstream_modal(
        &self,
        t: &Theme,
        _wide: bool,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut gpui::Context<Self>,
    ) -> AnyElement {
        let (lang, workspaces, selected_ws, err_opt) = {
            let mut g = self.app.lock().expect("app lock");
            g.config.ensure_workspaces_populated();
            (
                g.language,
                g.config.workspaces.clone(),
                g.join_upstream_form.expose_workspaces.clone(),
                g.join_upstream_form.error.clone(),
            )
        };
        let tr = lang.tr();

        let ws_chips: Vec<AnyElement> = workspaces
            .iter()
            .enumerate()
            .map(|(idx, ws)| {
                let checked = selected_ws.iter().any(|x| x == &ws.id);
                let wid = ws.id.clone();
                render_access_toggle_chip(
                    t,
                    ("join-expose-ws-chip", idx),
                    ws.alias.clone(),
                    checked,
                    cx.listener(move |this, _, _, cx| {
                        let mut g = this.app.lock().expect("app lock");
                        if let Some(pos) = g
                            .join_upstream_form
                            .expose_workspaces
                            .iter()
                            .position(|x| x == &wid)
                        {
                            g.join_upstream_form.expose_workspaces.remove(pos);
                        } else {
                            g.join_upstream_form.expose_workspaces.push(wid.clone());
                        }
                        g.join_upstream_form.error = None;
                        drop(g);
                        cx.notify();
                    }),
                )
                .into_any_element()
            })
            .collect();

        let body = div()
            .w_full()
            .gap(px(13.0))
            .flex()
            .flex_col()
            .child(
                div()
                    .text_size(px(12.0))
                    .text_color(t.muted.to_hsla())
                    .child(tr.nodes_join_modal_sub),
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
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.text.to_hsla())
                            .child(tr.nodes_join_uri_label),
                    )
                    .child(self.join_uri_input.clone()),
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
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.text.to_hsla())
                            .child(tr.nodes_join_alias_label),
                    )
                    .child(self.join_alias_input.clone()),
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
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.text.to_hsla())
                            .child(tr.nodes_join_expose_label),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .flex_wrap()
                            .children(ws_chips),
                    ),
            )
            .when_some(err_opt, |col, err| {
                col.child(
                    div()
                        .text_size(px(12.0))
                        .text_color(t.danger.to_hsla())
                        .child(err),
                )
            })
            .child(
                div()
                    .w_full()
                    .pt(px(4.0))
                    .flex()
                    .justify_end()
                    .child(waldo_button(
                        "node-join-submit-btn",
                        t,
                        tr.nodes_join_submit_btn,
                        ButtonVariant::Primary,
                        ButtonSize::Normal,
                        Some(IconName::Link),
                        false,
                        false,
                        None,
                        cx.listener(|this, _, window, cx| {
                            let mut g = this.app.lock().expect("app lock");
                            match g.submit_join_upstream_form() {
                                Ok(_) => {
                                    let msg = g.language.tr().nodes_toast_upstream_added;
                                    g.show_toast(msg);
                                    g.close_dialog(ActiveDialog::NodeJoinUpstream);
                                    drop(g);
                                    window.focus(&this.root_focus);
                                }
                                Err(err) => {
                                    g.join_upstream_form.error = Some(err);
                                }
                            }
                            cx.notify();
                        }),
                    )),
            );

        render_modal_overlay(
            t,
            "modal-node-join-upstream",
            tr.nodes_join_modal_title,
            body,
            progress,
            interactive,
            scrim_corners,
            cx.listener(|this, _, window, cx| {
                this.app
                    .lock()
                    .expect("app lock")
                    .close_dialog(ActiveDialog::NodeJoinUpstream);
                window.focus(&this.root_focus);
                cx.notify();
            }),
        )
        .into_any_element()
    }

    // =========================================================================
    // Modal 3: 6-Digit SAS Node Pairing Airlock Modal
    // =========================================================================

    pub(crate) fn render_node_airlock_modal(
        &self,
        t: &Theme,
        _wide: bool,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut gpui::Context<Self>,
    ) -> AnyElement {
        let (lang, pending_opt, selected_ceiling) = {
            let g = self.app.lock().expect("app lock");
            let chosen = g
                .inspecting_airlock_id
                .as_ref()
                .and_then(|id| {
                    g.cluster_snapshot
                        .pending_airlocks
                        .iter()
                        .find(|p| &p.pairing_id == id)
                })
                .or_else(|| g.cluster_snapshot.pending_airlocks.first())
                .cloned();
            (g.language, chosen, g.airlock_ceiling)
        };
        let tr = lang.tr();

        let (pairing_id, sas_code, alias, meta_line, ws_summary) = match pending_opt {
            Some(p) => {
                let ws_names: Vec<String> =
                    p.candidate_workspaces.iter().map(|w| w.alias.clone()).collect();
                let alias_disp = if p.grant_management_requested {
                    format!("{} [{}]", p.alias, tr.nodes_manager_role_chip)
                } else {
                    p.alias
                };
                (
                    p.pairing_id,
                    p.sas_code,
                    alias_disp,
                    format!("{}/{} · {} · {}", p.os, p.arch, p.remote_addr, p.pubkey_fp),
                    if ws_names.is_empty() {
                        "-".to_string()
                    } else {
                        ws_names.join(", ")
                    },
                )
            }
            None => (
                String::new(),
                "--- · ---".to_string(),
                String::new(),
                String::new(),
                String::new(),
            ),
        };

        let pid_approve = pairing_id.clone();
        let pid_reject = pairing_id;

        let ceiling_buttons: Vec<AnyElement> = [
            SecurityMode::ReadOnly,
            SecurityMode::WorkspaceWrite,
            SecurityMode::Full,
        ]
        .into_iter()
        .enumerate()
        .map(|(idx, mode)| {
            let active = selected_ceiling == mode;
            let bg = if active { t.selection } else { t.background };
            let bd = if active { t.accent } else { t.border };
            let fg = if active { t.accent } else { t.text };
            div()
                .id(("airlock-ceiling-opt", idx))
                .flex_1()
                .py(px(8.0))
                .px(px(10.0))
                .rounded(px(9.0))
                .bg(bg)
                .border_1()
                .border_color(bd.to_hsla())
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.app.lock().expect("app lock").airlock_ceiling = mode;
                    cx.notify();
                }))
                .text_size(px(12.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(fg.to_hsla())
                .child(lang.mode_short(mode))
                .into_any_element()
        })
        .collect();

        let body = div()
            .w_full()
            .gap(px(14.0))
            .flex()
            .flex_col()
            .child(
                div()
                    .w_full()
                    .p(px(16.0))
                    .rounded(px(12.0))
                    .bg(t.background)
                    .border_1()
                    .border_color(t.border.to_hsla())
                    .gap(px(6.0))
                    .flex()
                    .flex_col()
                    .items_center()
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(t.muted.to_hsla())
                            .child(tr.nodes_airlock_sas_hint),
                    )
                    .child(
                        div()
                            .font_family("monospace")
                            .text_size(px(28.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.accent.to_hsla())
                            .child(sas_code),
                    )
                    .child(
                        div()
                            .font_family("monospace")
                            .text_size(px(10.5))
                            .text_color(t.subtle_text.to_hsla())
                            .child("HKDF-SHA256(Ed25519 || X25519 Transcript)"),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .p(px(12.0))
                    .rounded(px(10.0))
                    .bg(t.panel)
                    .gap(px(4.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.text.to_hsla())
                            .child(alias),
                    )
                    .child(
                        div()
                            .font_family("monospace")
                            .text_size(px(11.0))
                            .text_color(t.muted.to_hsla())
                            .child(meta_line),
                    )
                    .child(
                        div()
                            .font_family("monospace")
                            .text_size(px(11.0))
                            .text_color(t.accent.to_hsla())
                            .child(format!("{}: {ws_summary}", tr.nav_workspaces)),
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
                            .text_size(px(12.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.text.to_hsla())
                            .child(tr.nodes_airlock_ceiling_label),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .gap(px(8.0))
                            .children(ceiling_buttons),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .pt(px(4.0))
                    .flex()
                    .justify_end()
                    .gap(px(8.0))
                    .child(waldo_button(
                        "node-airlock-reject-btn",
                        t,
                        tr.nodes_btn_reject_pair,
                        ButtonVariant::Danger,
                        ButtonSize::Normal,
                        None,
                        false,
                        false,
                        None,
                        cx.listener(move |this, _, window, cx| {
                            let mut g = this.app.lock().expect("app lock");
                            g.reject_node_airlock(&pid_reject);
                            let msg = g.language.tr().nodes_toast_rejected;
                            g.show_toast(msg);
                            g.close_dialog(ActiveDialog::NodeAirlock);
                            drop(g);
                            window.focus(&this.root_focus);
                            cx.notify();
                        }),
                    ))
                    .child(waldo_button(
                        "node-airlock-approve-btn",
                        t,
                        tr.nodes_btn_verify_approve,
                        ButtonVariant::Primary,
                        ButtonSize::Normal,
                        Some(IconName::ShieldCheck),
                        false,
                        false,
                        None,
                        cx.listener(move |this, _, window, cx| {
                            let mut g = this.app.lock().expect("app lock");
                            match g.approve_node_airlock(&pid_approve) {
                                Ok(_) => {
                                    let msg = g.language.tr().nodes_toast_paired;
                                    g.show_toast(msg);
                                }
                                Err(err) => g.show_toast(err),
                            }
                            g.close_dialog(ActiveDialog::NodeAirlock);
                            drop(g);
                            window.focus(&this.root_focus);
                            cx.notify();
                        }),
                    )),
            );

        render_modal_overlay(
            t,
            "modal-node-airlock",
            tr.nodes_airlock_modal_title,
            body,
            progress,
            interactive,
            scrim_corners,
            cx.listener(|this, _, window, cx| {
                this.app
                    .lock()
                    .expect("app lock")
                    .close_dialog(ActiveDialog::NodeAirlock);
                window.focus(&this.root_focus);
                cx.notify();
            }),
        )
        .into_any_element()
    }

    // =========================================================================
    // Modal 4: Revoke Worker Node Confirmation Alert
    // =========================================================================

    pub(crate) fn render_node_revoke_alert(
        &self,
        t: &Theme,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut gpui::Context<Self>,
    ) -> AnyElement {
        let lang = self.app.lock().expect("app lock").language;
        let tr = lang.tr();
        render_alert_dialog_overlay(
            t,
            "alert-node-revoke",
            tr.nodes_revoke_alert_title,
            tr.nodes_revoke_alert_desc,
            tr.dialog_full_ctrl_cancel,
            tr.nodes_btn_revoke,
            true,
            progress,
            interactive,
            scrim_corners,
            cx.listener(|this, _, window, cx| {
                let mut g = this.app.lock().expect("app lock");
                g.pending_revoke_node_id = None;
                g.close_dialog(ActiveDialog::NodeRevokeConfirm);
                drop(g);
                window.focus(&this.root_focus);
                cx.notify();
            }),
            cx.listener(|this, _, window, cx| {
                let mut g = this.app.lock().expect("app lock");
                if let Some(nid) = g.pending_revoke_node_id.take() {
                    g.revoke_worker_node_and_persist(&nid);
                    let msg = g.language.tr().nodes_toast_revoked;
                    g.show_toast(msg);
                }
                g.close_dialog(ActiveDialog::NodeRevokeConfirm);
                drop(g);
                window.focus(&this.root_focus);
                cx.notify();
            }),
        )
        .into_any_element()
    }
}
