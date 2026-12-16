//! Tab 3 (Symmetric Peer Mesh & Node Capabilities), 6-digit SAS Node Pairing Airlock Modal,
//! Enrollment Invite Ticket Modal, Connect Peer Modal, and Peer Remove Alert Dialog.

use crate::cluster::{PeerConnectionPhase, protocol::RemoteAdminAction};
use crate::config::{SecurityMode, WorkspaceProfile};
use crate::gui::assets::{IconName, svg_icon};
use crate::gui::components::{
    ButtonSize, ButtonVariant, render_access_toggle_chip, render_alert_dialog_overlay,
    render_hero_surface_with_glow, render_modal_overlay, render_pill_item,
    render_sliding_pill_group, render_status_dot, surface_card, text_tooltip, waldo_button,
    waldo_button_with_spinner,
};
use crate::gui::views::WaldoGuiView;
use crate::gui::{
    ActiveDialog, JoinUpstreamForm, NodesSubTab, PendingRemoteWorkspaceRemoval, RemoteHubTarget,
    ServerStatus, Theme, shorten_home_path, theme_color,
};
use gpui::{AnyElement, ClipboardItem, Corners, FontWeight, Pixels, div, prelude::*, px};
use perch_ui::Color;
use std::path::Path;

#[derive(Clone)]
enum WorkspaceSubrowDeleteSpec {
    Local {
        can_delete: bool,
    },
    Remote {
        admin_route_id: String,
        node_alias: String,
        can_delete: bool,
    },
}

impl WaldoGuiView {
    pub(crate) fn render_nodes_view(
        &mut self,
        t: &Theme,
        pulse: Option<f32>,
        wide: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (
            lang,
            subtab,
            server_status,
            snap,
            local_workspaces,
            registered_clients,
            expanded_set,
            latest_version,
            peer_upgrades,
        ) = {
            let mut g = self.app.lock().expect("app lock");
            g.config.ensure_workspaces_populated();
            let clients = g.unified_registered_client_ids();
            let latest_ver = g.latest_known_release_version();
            (
                g.language,
                g.nodes_subtab,
                g.server_status.clone(),
                g.cluster_snapshot.clone(),
                g.config.workspaces.clone(),
                clients,
                g.expanded_worker_nodes.clone(),
                latest_ver,
                g.peer_upgrades.clone(),
            )
        };

        let tr = lang.tr();
        let radius = if wide { 15.0 } else { 18.0 };
        let tunnel_url = self
            .app
            .lock()
            .expect("app lock")
            .cluster
            .default_gateway_tunnel_url();
        let is_running = matches!(server_status, ServerStatus::Running { .. });
        let is_mesh_active = is_running || !snap.peers.is_empty();
        let glow_time = pulse.map(|_| self.pulse_origin.elapsed().as_secs_f32());

        // =====================================================================
        // 1. Priority Pending Approvals (Conditional, Zero Local OAuth Duplication)
        // =====================================================================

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
                    .py(px(13.0))
                    .gap(px(12.0))
                    .flex()
                    .flex_wrap()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(220.0))
                            .flex()
                            .items_center()
                            .gap(px(11.0))
                            .child(svg_icon(IconName::Shield, 19.0, t.warning))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.5))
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
                                                    .py(px(1.5))
                                                    .rounded(px(6.0))
                                                    .bg(t.surface)
                                                    .font_family("monospace")
                                                    .text_size(px(11.5))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(t.warning.to_hsla())
                                                    .child(sas),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .font_family("monospace")
                                            .text_size(px(11.5))
                                            .text_color(t.muted.to_hsla())
                                            .child(format!("{alias} · {addr} · {fp}")),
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
                    .py(px(13.0))
                    .gap(px(12.0))
                    .flex()
                    .flex_wrap()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(220.0))
                            .flex()
                            .items_center()
                            .gap(px(11.0))
                            .child(svg_icon(IconName::Link, 18.0, t.accent))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.5))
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
                                            .child(format!("{gw_alias} · {sender_ip} · {fp}")),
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
                                            g.nodes_subtab = NodesSubTab::Peers;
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

        let mut remote_approval_banners: Vec<AnyElement> = Vec::new();
        if snap.management_enabled {
            let warn_bg = theme_color(t, Color::hex(0xf8ecda), Color::hex(0x302418));
            let warn_bd = theme_color(t, Color::hex(0xe2c391), Color::hex(0x5a4329));

            for (h_idx, hub) in snap.managed_hubs.iter().enumerate() {
                for (po_idx, po) in hub.pending_oauth_consents.iter().enumerate() {
                    let up_ok = hub.upstream_id.clone();
                    let up_rej = hub.upstream_id.clone();
                    let nonce_ok = po.nonce.clone();
                    let nonce_rej = po.nonce.clone();
                    let client_disp = po
                        .client_name
                        .as_deref()
                        .unwrap_or(po.client_id.as_str())
                        .to_string();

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
                                        .min_w(px(220.0))
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.5))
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
                                                            "{} · {}",
                                                            tr.nodes_remote_oauth_banner_title,
                                                            hub.hub_alias
                                                        )),
                                                )
                                                .child(
                                                    div()
                                                        .px(px(8.0))
                                                        .py(px(1.5))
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
                                                    "{client_disp} · {}s",
                                                    po.remaining_secs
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
                                        .min_w(px(220.0))
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.5))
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
                                                            "{} · {}",
                                                            tr.nodes_remote_airlock_banner_title,
                                                            hub.hub_alias
                                                        )),
                                                )
                                                .child(
                                                    div()
                                                        .px(px(8.0))
                                                        .py(px(1.5))
                                                        .rounded(px(6.0))
                                                        .bg(t.surface)
                                                        .font_family("monospace")
                                                        .text_size(px(11.5))
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(t.warning.to_hsla())
                                                        .child(pa.sas_code.clone()),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(px(11.5))
                                                .text_color(t.muted.to_hsla())
                                                .child(format!(
                                                    "{} · {} · {}s",
                                                    pa.alias, pa.pubkey_fp, pa.remaining_secs
                                                )),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .justify_end()
                                        .gap(px(8.0))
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

        // =====================================================================
        // 2. Primary Visual Focal Point — Mesh Identity & Capability Hero Card
        // =====================================================================

        let online_peers = snap.peers.iter().filter(|p| p.online).count();
        let total_peers = snap.peers.len();
        let remote_mesh_ws: usize = snap
            .peers
            .iter()
            .filter(|p| p.online)
            .map(|p| p.workspaces.len())
            .sum();
        let local_ws_exposed = snap.expose_local_workspaces;
        let total_mesh_ws = if local_ws_exposed {
            local_workspaces.len() + remote_mesh_ws
        } else {
            remote_mesh_ws
        };

        let peers_kpi_val = if total_peers == 0 {
            "0".to_string()
        } else {
            format!("{online_peers} / {total_peers}")
        };
        let peers_kpi_color = if online_peers > 0 { t.success } else { t.text };

        let mesh_ws_kpi_val = format!("{total_mesh_ws}");
        let mesh_ws_kpi_color = if remote_mesh_ws > 0 {
            t.success
        } else {
            t.text
        };

        let (local_ws_kpi_val, local_ws_kpi_color) = if local_ws_exposed {
            (format!("{}", local_workspaces.len()), t.text)
        } else {
            (tr.nodes_kpi_hidden.to_string(), t.muted)
        };

        let metric_divider = theme_color(t, Color::hex(0xc9d8c6), Color::hex(0x273839));
        let fp_for_copy = snap.local_pubkey_fp.clone();

        let kpi_items: [(&'static str, String, &'static str, Color, NodesSubTab, bool); 3] = [
            (
                "nodes-kpi-workers",
                peers_kpi_val,
                tr.nodes_kpi_workers,
                peers_kpi_color,
                NodesSubTab::Peers,
                false,
            ),
            (
                "nodes-kpi-upstreams",
                mesh_ws_kpi_val,
                tr.nodes_kpi_upstreams,
                mesh_ws_kpi_color,
                NodesSubTab::Peers,
                false,
            ),
            (
                "nodes-kpi-local-ws",
                local_ws_kpi_val,
                tr.nodes_kpi_local_ws,
                local_ws_kpi_color,
                NodesSubTab::Peers,
                true,
            ),
        ];

        let hero_radius = if wide { 16.0 } else { 22.0 };
        let hero_px = if wide { 24.0 } else { 22.0 };
        let hero_py = if wide { 22.0 } else { 20.0 };

        let hero_card = render_hero_surface_with_glow(
            t,
            glow_time,
            is_mesh_active,
            hero_radius,
            div()
                .w_full()
                .px(px(hero_px))
                .py(px(hero_py))
                .gap(px(16.0))
                .flex()
                .flex_col()
                // Row 1: Local Host Identity + 2 Focused CTAs
                .child(
                    div()
                        .w_full()
                        .flex()
                        .when(!wide, |d| d.flex_wrap())
                        .justify_between()
                        .items_center()
                        .gap(px(16.0))
                        .child(
                            div()
                                .flex_1()
                                .when(wide, |d| d.min_w_0())
                                .when(!wide, |d| d.min_w(px(230.0)))
                                .flex()
                                .items_center()
                                .gap(px(13.0))
                                .child(
                                    div()
                                        .w(px(42.0))
                                        .h(px(42.0))
                                        .rounded(px(11.0))
                                        .bg(t.selection)
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .flex_none()
                                        .child(svg_icon(IconName::Cpu, 20.0, t.accent)),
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
                                                .gap(px(8.0))
                                                .flex_wrap()
                                                .child(
                                                    div()
                                                        .text_size(px(19.5))
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(t.text.to_hsla())
                                                        .child(snap.local_node_alias.clone()),
                                                )
                                                .child(waldo_button(
                                                    "nodes-hero-edit-local-alias",
                                                    t,
                                                    tr.nodes_tip_edit_alias,
                                                    ButtonVariant::Ghost,
                                                    ButtonSize::Small,
                                                    Some(IconName::Edit),
                                                    true,
                                                    false,
                                                    Some(tr.nodes_tip_edit_alias.into()),
                                                    cx.listener(move |this, _, window, cx| {
                                                        {
                                                            let mut g =
                                                                this.app.lock().expect("app lock");
                                                            g.open_local_node_alias_editor();
                                                        }
                                                        this.sync_inputs_from_app(wide, cx);
                                                        this.node_alias_input
                                                            .read(cx)
                                                            .focus(window);
                                                        cx.notify();
                                                    }),
                                                ))
                                                .child(
                                                    div()
                                                        .px(px(8.0))
                                                        .py(px(1.5))
                                                        .rounded(px(999.0))
                                                        .bg(t.selection)
                                                        .text_size(px(10.5))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(t.accent.to_hsla())
                                                        .child(tr.nodes_local_badge),
                                                )
                                                .child(render_status_dot(
                                                    if is_mesh_active {
                                                        t.success
                                                    } else {
                                                        t.muted
                                                    },
                                                    pulse,
                                                    is_mesh_active,
                                                )),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(10.0))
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
                                                        .px(px(7.0))
                                                        .py(px(1.5))
                                                        .rounded(px(6.0))
                                                        .bg(t.panel.alpha(0.65))
                                                        .cursor_pointer()
                                                        .tooltip(text_tooltip(tr.nodes_fp_copy_tip))
                                                        .hover(|s| s.opacity(0.88))
                                                        .flex()
                                                        .items_center()
                                                        .gap(px(5.0))
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                cx.write_to_clipboard(
                                                                    ClipboardItem::new_string(
                                                                        fp_for_copy.clone(),
                                                                    ),
                                                                );
                                                                let mut g = this
                                                                    .app
                                                                    .lock()
                                                                    .expect("app lock");
                                                                let msg = g
                                                                    .language
                                                                    .tr()
                                                                    .nodes_fp_copied_toast;
                                                                g.show_toast(msg);
                                                                drop(g);
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child(
                                                            div()
                                                                .font_family("monospace")
                                                                .text_size(px(11.0))
                                                                .text_color(t.accent.to_hsla())
                                                                .child(
                                                                    snap.local_pubkey_fp.clone(),
                                                                ),
                                                        )
                                                        .child(svg_icon(
                                                            IconName::Copy,
                                                            11.0,
                                                            t.accent,
                                                        )),
                                                ),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex_none()
                                .flex()
                                .items_center()
                                .justify_end()
                                .gap(px(10.0))
                                .child(waldo_button(
                                    "nodes-open-join-modal-btn",
                                    t,
                                    tr.nodes_btn_join_upstream,
                                    ButtonVariant::Outline,
                                    ButtonSize::Normal,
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
                                    "nodes-mint-invite-btn",
                                    t,
                                    tr.nodes_btn_invite,
                                    ButtonVariant::Primary,
                                    ButtonSize::Normal,
                                    Some(IconName::Plus),
                                    false,
                                    false,
                                    None,
                                    cx.listener(|this, _, _, cx| {
                                        this.app
                                            .lock()
                                            .expect("app lock")
                                            .mint_node_invite_and_open();
                                        cx.notify();
                                    }),
                                )),
                        ),
                )
                // Row 2: 3-Column Glanceable KPI Strip
                .child(div().w_full().pt(px(4.0)).flex().items_center().children(
                    kpi_items.into_iter().enumerate().flat_map(
                        |(idx, (kpi_id, val, label, num_color, target_tab, toggle_local))| {
                            let mut els: Vec<AnyElement> = Vec::with_capacity(2);
                            if idx > 0 {
                                els.push(
                                    div()
                                        .w(px(1.0))
                                        .h(px(38.0))
                                        .flex_none()
                                        .bg(metric_divider)
                                        .into_any_element(),
                                );
                            }
                            els.push(
                                div()
                                    .id(kpi_id)
                                    .flex_1()
                                    .pl(px(if idx == 0 { 2.0 } else { 20.0 }))
                                    .gap(px(4.0))
                                    .flex()
                                    .flex_col()
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let mut g = this.app.lock().expect("app lock");
                                        g.nodes_subtab = target_tab;
                                        if toggle_local && !g.expanded_worker_nodes.remove("local")
                                        {
                                            g.expanded_worker_nodes.insert("local".to_string());
                                        }
                                        drop(g);
                                        cx.notify();
                                    }))
                                    .child(
                                        div()
                                            .text_size(px(22.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(num_color.to_hsla())
                                            .child(val),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(t.muted.to_hsla())
                                            .child(label),
                                    )
                                    .into_any_element(),
                            );
                            els
                        },
                    ),
                ))
                // Row 3: Compact Inline Capability Toggle Bar (Tooltips replace manual prose)
                .child(
                    div()
                        .w_full()
                        .pt(px(13.0))
                        .border_t_1()
                        .border_color(metric_divider.to_hsla())
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .flex_wrap()
                        .child(
                            div()
                                .pr(px(4.0))
                                .text_size(px(11.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(t.muted.to_hsla())
                                .child(tr.nodes_cap_label),
                        )
                        .child(
                            div()
                                .id("nodes-cap-mcp-http-wrap")
                                .tooltip(text_tooltip(tr.nodes_cap_mcp_http_tip))
                                .child(render_access_toggle_chip(
                                    t,
                                    "nodes-mcp-http-feature-chip",
                                    tr.nodes_cap_mcp_http.to_string(),
                                    snap.mcp_http_enabled,
                                    cx.listener(|this, _, _, cx| {
                                        this.app
                                            .lock()
                                            .expect("app lock")
                                            .toggle_mcp_http_feature();
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(
                            div()
                                .id("nodes-cap-mcp-stdio-wrap")
                                .tooltip(text_tooltip(tr.nodes_cap_mcp_stdio_tip))
                                .child(render_access_toggle_chip(
                                    t,
                                    "nodes-mcp-stdio-feature-chip",
                                    tr.nodes_cap_mcp_stdio.to_string(),
                                    snap.mcp_stdio_enabled,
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
                            div()
                                .id("nodes-cap-local-ws-wrap")
                                .tooltip(text_tooltip(tr.nodes_feat_local_ws_tip))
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
                                )),
                        )
                        .child(
                            div()
                                .id("nodes-cap-mgmt-wrap")
                                .tooltip(text_tooltip(tr.nodes_cap_mgmt_tip))
                                .child(render_access_toggle_chip(
                                    t,
                                    "nodes-mgmt-feature-chip",
                                    tr.nodes_cap_mgmt.to_string(),
                                    snap.management_enabled,
                                    cx.listener(|this, _, _, cx| {
                                        this.app
                                            .lock()
                                            .expect("app lock")
                                            .toggle_management_feature();
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(
                            div()
                                .id("nodes-cap-lan-wrap")
                                .tooltip(text_tooltip(tr.nodes_cap_lan_tip))
                                .child(render_access_toggle_chip(
                                    t,
                                    "nodes-lan-feature-chip",
                                    tr.nodes_cap_lan.to_string(),
                                    snap.lan_discovery,
                                    cx.listener(|this, _, _, cx| {
                                        this.app.lock().expect("app lock").toggle_lan_discovery();
                                        cx.notify();
                                    }),
                                )),
                        ),
                ),
        );

        // =====================================================================
        // 3. Gliding 2-Tab Mesh Switcher (Peer Nodes | LAN Discovery)
        // =====================================================================

        let peers_badge = (!snap.peers.is_empty()).then_some(snap.peers.len());
        let lan_badge =
            (snap.lan_discovery && !snap.lan_peers.is_empty()).then_some(snap.lan_peers.len());

        let subtab_bar = render_sliding_pill_group(
            t,
            "nodes-topology-subtabs",
            subtab.index(),
            vec![
                render_pill_item(
                    t,
                    "nodes-subtab-peers",
                    tr.nodes_tab_workers,
                    subtab == NodesSubTab::Peers,
                    peers_badge,
                    14.0,
                    7.0,
                    12.5,
                    cx.listener(|this, _, _, cx| {
                        this.app.lock().expect("app lock").nodes_subtab = NodesSubTab::Peers;
                        cx.notify();
                    }),
                ),
                render_pill_item(
                    t,
                    "nodes-subtab-lan",
                    tr.nodes_tab_lan,
                    subtab == NodesSubTab::Lan,
                    lan_badge,
                    14.0,
                    7.0,
                    12.5,
                    cx.listener(|this, _, _, cx| {
                        let mut g = this.app.lock().expect("app lock");
                        g.nodes_subtab = NodesSubTab::Lan;
                        if g.config.cluster.lan_discovery {
                            g.cluster.probe_lan_peers();
                        }
                        drop(g);
                        cx.notify();
                    }),
                ),
            ],
        );

        let active_section: AnyElement = match subtab {
            NodesSubTab::Peers => self.render_nodes_peers_tab(
                t,
                lang,
                radius,
                wide,
                &snap,
                &local_workspaces,
                &registered_clients,
                &expanded_set,
                &latest_version,
                &peer_upgrades,
                cx,
            ),
            NodesSubTab::Lan => self.render_nodes_lan_tab(t, lang, radius, &snap, cx),
        };

        div()
            .w_full()
            .gap(px(14.0))
            .flex()
            .flex_col()
            .when_some(airlock_banner, |col, b| col.child(b))
            .when_some(lan_knock_banner, |col, b| col.child(b))
            .children(remote_approval_banners)
            .child(hero_card)
            .child(subtab_bar)
            .child(active_section)
    }

    #[allow(clippy::too_many_arguments)]
    fn render_nodes_peers_tab(
        &self,
        t: &Theme,
        lang: crate::i18n::Language,
        radius: f32,
        wide: bool,
        snap: &crate::cluster::ClusterSnapshot,
        local_workspaces: &[WorkspaceProfile],
        registered_clients: &[String],
        expanded_set: &std::collections::HashSet<String>,
        latest_version: &semver::Version,
        peer_upgrades: &std::collections::HashMap<String, crate::gui::PeerUpgradeTracker>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let tr = lang.tr();
        let local_expanded = expanded_set.contains("local");
        let local_ws_exposed = snap.expose_local_workspaces;
        let local_can_delete_ws = local_workspaces.len() > 1;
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
                    registered_clients,
                    Some(WorkspaceSubrowDeleteSpec::Local {
                        can_delete: local_can_delete_ws,
                    }),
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
                .py(px(14.0))
                .gap(px(11.0))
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
                                        .w(px(36.0))
                                        .h(px(36.0))
                                        .rounded(px(10.0))
                                        .bg(t.selection)
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .flex_none()
                                        .child(svg_icon(IconName::Cpu, 17.0, t.accent)),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.5))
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
                                                .child(waldo_button(
                                                    "nodes-card-edit-local-alias",
                                                    t,
                                                    tr.nodes_tip_edit_alias,
                                                    ButtonVariant::Ghost,
                                                    ButtonSize::Small,
                                                    Some(IconName::Edit),
                                                    true,
                                                    false,
                                                    Some(tr.nodes_tip_edit_alias.into()),
                                                    cx.listener(move |this, _, window, cx| {
                                                        {
                                                            let mut g =
                                                                this.app.lock().expect("app lock");
                                                            g.open_local_node_alias_editor();
                                                        }
                                                        this.sync_inputs_from_app(wide, cx);
                                                        this.node_alias_input
                                                            .read(cx)
                                                            .focus(window);
                                                        cx.notify();
                                                    }),
                                                ))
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
                                                .child(
                                                    div()
                                                        .px(px(6.5))
                                                        .py(px(1.5))
                                                        .rounded(px(6.0))
                                                        .bg(t.secondary)
                                                        .font_family("monospace")
                                                        .text_size(px(10.5))
                                                        .text_color(t.muted.to_hsla())
                                                        .child(format!(
                                                            "v{}",
                                                            env!("CARGO_PKG_VERSION")
                                                        )),
                                                )
                                                .child(render_status_dot(t.success, None, true)),
                                        )
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(px(11.0))
                                                .text_color(t.muted.to_hsla())
                                                .child(lang.fmt_node_host_meta(
                                                    std::env::consts::OS,
                                                    std::env::consts::ARCH,
                                                    local_workspaces.len(),
                                                    local_ws_exposed,
                                                )),
                                        ),
                                ),
                        )
                        .child(waldo_button(
                            "toggle-expand-local-node",
                            t,
                            lang.fmt_node_ws_toggle(local_workspaces.len(), local_expanded),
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
                .when(local_expanded && !local_ws_rows.is_empty(), |col| {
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

        let mut cards: Vec<AnyElement> = Vec::with_capacity(snap.peers.len() + 2);
        cards.push(local_card);

        for (p_idx, peer) in snap.peers.iter().enumerate() {
            let is_expanded = expanded_set.contains(&peer.node_id);
            let nid = peer.node_id.clone();
            let nid_expand = peer.node_id.clone();
            let revoke_key = peer
                .inbound_worker_id
                .clone()
                .or_else(|| peer.outbound_upstream_id.clone())
                .unwrap_or_else(|| peer.node_id.clone());
            let revoke_key_immediate = revoke_key.clone();

            let is_pending_handshake = matches!(
                peer.phase,
                PeerConnectionPhase::Connecting
                    | PeerConnectionPhase::WaitingSasApproval { .. }
                    | PeerConnectionPhase::Disconnected { .. }
                    | PeerConnectionPhase::Disabled
            ) && peer.inbound_worker_id.is_none()
                && peer.capabilities.is_none();

            let (status_color, status_text, dot_active) = match &peer.phase {
                PeerConnectionPhase::Online => (
                    t.success,
                    match peer.rtt_ms {
                        Some(rtt) => format!("{} · {}ms", tr.nodes_online_badge, rtt),
                        None => tr.nodes_online_badge.to_string(),
                    },
                    true,
                ),
                PeerConnectionPhase::WaitingSasApproval { sas_code } => {
                    (t.warning, lang.fmt_upstream_waiting_sas(sas_code), true)
                }
                PeerConnectionPhase::Connecting => {
                    (t.muted, tr.nodes_upstream_connecting.to_string(), true)
                }
                PeerConnectionPhase::Disconnected { error } => (t.danger, error.clone(), false),
                PeerConnectionPhase::Offline => {
                    (t.danger, tr.nodes_offline_badge.to_string(), false)
                }
                PeerConnectionPhase::Disabled => {
                    (t.muted, tr.nodes_upstream_disabled.to_string(), false)
                }
            };

            let mut meta_parts: Vec<String> = Vec::with_capacity(4);
            if !peer.node_id.is_empty() {
                meta_parts.push(peer.node_id.clone());
            }
            if !peer.os.is_empty() && peer.os != "unknown" {
                if !peer.arch.is_empty() && peer.arch != "unknown" {
                    meta_parts.push(format!("{}/{}", peer.os, peer.arch));
                } else {
                    meta_parts.push(peer.os.clone());
                }
            }
            if !peer.online
                && let Some(ref url) = peer.endpoint_url
                && !url.is_empty()
            {
                meta_parts.push(url.clone());
            }
            if !peer.pubkey_fp.is_empty() {
                meta_parts.push(peer.pubkey_fp.clone());
            }
            let meta_line = meta_parts.join(" · ");

            let ceiling_chips: Vec<AnyElement> = if is_pending_handshake {
                Vec::new()
            } else {
                [
                    SecurityMode::ReadOnly,
                    SecurityMode::WorkspaceWrite,
                    SecurityMode::Full,
                ]
                .into_iter()
                .enumerate()
                .map(|(m_idx, mode)| {
                    let active = peer.max_ceiling == mode;
                    let nid_c = nid.clone();
                    let bg = if active { t.selection } else { t.panel };
                    let bd = if active { t.accent } else { t.border };
                    let fg = if active { t.accent } else { t.muted };
                    div()
                        .id(("worker-ceiling-chip", p_idx * 10 + m_idx))
                        .px(px(7.5))
                        .py(px(3.0))
                        .rounded(px(6.0))
                        .bg(bg)
                        .border_1()
                        .border_color(bd.to_hsla())
                        .cursor_pointer()
                        .tooltip(text_tooltip(format!(
                            "{}: {}",
                            tr.nodes_ceiling_tip,
                            lang.mode_short(mode)
                        )))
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
                        .child(lang.mode_compact(mode))
                        .into_any_element()
                })
                .collect()
            };

            let remote_delete_spec = if snap.management_enabled {
                peer.admin_route_id
                    .as_ref()
                    .map(|route_id| WorkspaceSubrowDeleteSpec::Remote {
                        admin_route_id: route_id.clone(),
                        node_alias: peer.alias.clone(),
                        can_delete: peer.workspaces.len() > 1,
                    })
            } else {
                None
            };
            let ws_rows: Vec<AnyElement> = peer
                .workspaces
                .iter()
                .enumerate()
                .map(|(r_idx, rws)| {
                    let eff_mode = rws.mode.min(peer.max_ceiling);
                    let display_path = shorten_home_path(Path::new(&rws.path));
                    self.render_qualified_workspace_subrow(
                        t,
                        ("remote-node-ws", p_idx * 100 + r_idx),
                        &peer.node_id,
                        &rws.id,
                        &rws.alias,
                        &display_path,
                        eff_mode,
                        registered_clients,
                        remote_delete_spec.clone(),
                        cx,
                    )
                })
                .collect();

            let peer_caps_bar: Option<AnyElement> = peer.capabilities.as_ref().map(|caps| {
                if snap.management_enabled
                    && let Some(ref route_id) = peer.admin_route_id
                {
                    let up_mcp_http = route_id.clone();
                    let up_mcp_stdio = route_id.clone();
                    let up_share = route_id.clone();
                    let up_management = route_id.clone();
                    let up_lan = route_id.clone();
                    let up_workspace = route_id.clone();
                    let up_mint = route_id.clone();
                    let workspace_hub_alias = peer.alias.clone();
                    let supports_split = caps.supports_split_mcp;
                    let next_mcp_http = !caps.mcp_http_enabled;
                    let next_mcp_stdio = !caps.mcp_stdio_enabled;
                    let next_share = !caps.expose_local_workspaces;
                    let next_mgmt = !caps.management_enabled;
                    let next_lan = !caps.lan_discovery;

                    div()
                        .w_full()
                        .flex()
                        .flex_wrap()
                        .justify_between()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .flex_wrap()
                                .gap(px(6.0))
                                .child(render_access_toggle_chip(
                                    t,
                                    ("peer-cap-mcp-http", p_idx),
                                    if supports_split {
                                        tr.nodes_peer_cap_mcp_http.to_string()
                                    } else {
                                        "MCP".to_string()
                                    },
                                    caps.mcp_http_enabled,
                                    cx.listener(move |this, _, _, cx| {
                                        let action = if supports_split {
                                            RemoteAdminAction::SetMcpHttpEnabled {
                                                enabled: next_mcp_http,
                                            }
                                        } else {
                                            RemoteAdminAction::SetMcpEnabled {
                                                enabled: next_mcp_http,
                                            }
                                        };
                                        this.app
                                            .lock()
                                            .expect("app lock")
                                            .dispatch_remote_hub_action(
                                                up_mcp_http.clone(),
                                                action,
                                            );
                                        cx.notify();
                                    }),
                                ))
                                .when(supports_split, |row| {
                                    row.child(render_access_toggle_chip(
                                        t,
                                        ("peer-cap-mcp-stdio", p_idx),
                                        tr.nodes_peer_cap_mcp_stdio.to_string(),
                                        caps.mcp_stdio_enabled,
                                        cx.listener(move |this, _, _, cx| {
                                            this.app
                                                .lock()
                                                .expect("app lock")
                                                .dispatch_remote_hub_action(
                                                    up_mcp_stdio.clone(),
                                                    RemoteAdminAction::SetMcpStdioEnabled {
                                                        enabled: next_mcp_stdio,
                                                    },
                                                );
                                            cx.notify();
                                        }),
                                    ))
                                })
                                .child(render_access_toggle_chip(
                                    t,
                                    ("peer-cap-share", p_idx),
                                    tr.nodes_feat_local_ws_chip.to_string(),
                                    caps.expose_local_workspaces,
                                    cx.listener(move |this, _, _, cx| {
                                        this.app
                                            .lock()
                                            .expect("app lock")
                                            .dispatch_remote_hub_action(
                                                up_share.clone(),
                                                RemoteAdminAction::SetExposeLocalWorkspaces {
                                                    enabled: next_share,
                                                },
                                            );
                                        cx.notify();
                                    }),
                                ))
                                .child(render_access_toggle_chip(
                                    t,
                                    ("peer-cap-mgmt", p_idx),
                                    tr.nodes_cap_mgmt.to_string(),
                                    caps.management_enabled,
                                    cx.listener(move |this, _, _, cx| {
                                        this.app
                                            .lock()
                                            .expect("app lock")
                                            .dispatch_remote_hub_action(
                                                up_management.clone(),
                                                RemoteAdminAction::SetManagementEnabled {
                                                    enabled: next_mgmt,
                                                },
                                            );
                                        cx.notify();
                                    }),
                                ))
                                .child(render_access_toggle_chip(
                                    t,
                                    ("peer-cap-lan", p_idx),
                                    tr.nodes_cap_lan.to_string(),
                                    caps.lan_discovery,
                                    cx.listener(move |this, _, _, cx| {
                                        this.app
                                            .lock()
                                            .expect("app lock")
                                            .dispatch_remote_hub_action(
                                                up_lan.clone(),
                                                RemoteAdminAction::SetLanDiscovery {
                                                    enabled: next_lan,
                                                },
                                            );
                                        cx.notify();
                                    }),
                                )),
                        )
                        .child(
                            div()
                                .flex_none()
                                .flex()
                                .items_center()
                                .justify_end()
                                .gap(px(6.0))
                                .child(waldo_button(
                                    ("peer-new-workspace", p_idx),
                                    t,
                                    tr.btn_new_workspace,
                                    ButtonVariant::Outline,
                                    ButtonSize::Small,
                                    Some(IconName::FolderPlus),
                                    false,
                                    false,
                                    None,
                                    cx.listener(move |this, _, window, cx| {
                                        {
                                            let mut g = this.app.lock().expect("app lock");
                                            g.workspace_form = Default::default();
                                            g.workspace_remote_hub = Some(RemoteHubTarget {
                                                upstream_id: up_workspace.clone(),
                                                alias: workspace_hub_alias.clone(),
                                            });
                                            g.open_dialog(ActiveDialog::WorkspaceEditor);
                                        }
                                        this.sync_inputs_from_app(wide, cx);
                                        this.ws_path_input.read(cx).focus(window);
                                        cx.notify();
                                    }),
                                ))
                                .child(waldo_button(
                                    ("peer-mint-inv-btn", p_idx),
                                    t,
                                    tr.nodes_hub_btn_mint_invite,
                                    ButtonVariant::Outline,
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
                        .into_any_element()
                } else {
                    let mut badge_items: Vec<(&str, bool)> = Vec::with_capacity(5);
                    if caps.supports_split_mcp {
                        badge_items.push((tr.nodes_peer_cap_mcp_http, caps.mcp_http_enabled));
                        badge_items.push((tr.nodes_peer_cap_mcp_stdio, caps.mcp_stdio_enabled));
                    } else {
                        badge_items.push(("MCP", caps.mcp_http_enabled));
                    }
                    badge_items.push((tr.nodes_feat_local_ws_chip, caps.expose_local_workspaces));
                    badge_items.push((tr.nodes_cap_mgmt, caps.management_enabled));
                    badge_items.push((tr.nodes_cap_lan, caps.lan_discovery));
                    div()
                        .w_full()
                        .flex()
                        .items_center()
                        .flex_wrap()
                        .gap(px(6.0))
                        .children(badge_items.into_iter().map(|(label, on)| {
                            div()
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(px(6.0))
                                .bg(if on { t.selection } else { t.panel })
                                .border_1()
                                .border_color((if on { t.accent } else { t.border }).to_hsla())
                                .text_size(px(11.0))
                                .text_color((if on { t.accent } else { t.muted }).to_hsla())
                                .child(label)
                                .into_any_element()
                        }))
                        .into_any_element()
                }
            });

            let can_expand =
                !is_pending_handshake && (!peer.workspaces.is_empty() || peer_caps_bar.is_some());
            let has_direct_link =
                peer.inbound_worker_id.is_some() || peer.outbound_upstream_id.is_some();
            let peer_provides_http_mcp = peer
                .capabilities
                .as_ref()
                .is_some_and(|c| c.mcp_http_enabled);
            let peer_provides_stdio_mcp = peer
                .capabilities
                .as_ref()
                .is_some_and(|c| c.supports_split_mcp && c.mcp_stdio_enabled);
            let peer_split_mcp = peer
                .capabilities
                .as_ref()
                .is_some_and(|c| c.supports_split_mcp);
            let card_icon = if is_pending_handshake {
                IconName::Link
            } else {
                IconName::Flow
            };

            let can_edit_peer_alias =
                has_direct_link || (snap.management_enabled && peer.admin_route_id.is_some());
            let edit_target_key = revoke_key.clone();
            let edit_display_nid = peer.node_id.clone();
            let edit_admin_route = peer.admin_route_id.clone();
            let edit_current_alias = peer.alias.clone();
            let edit_pubkey_fp = peer.pubkey_fp.clone();

            let raw_peer_ver = peer.version.trim().trim_start_matches('v');
            let parsed_peer_ver = crate::gui::parse_peer_semver(&peer.version);
            let peer_is_outdated = parsed_peer_ver
                .as_ref()
                .is_some_and(|pv| pv < latest_version);
            let latest_ver_str = latest_version.to_string();
            let peer_ver_badge_el: Option<AnyElement> = if is_pending_handshake {
                None
            } else if let Some(ref pv) = parsed_peer_ver {
                if pv < latest_version {
                    let badge_bg = theme_color(t, Color::hex(0xf6ead3), Color::hex(0x312618));
                    let badge_bd = theme_color(t, Color::hex(0xe2c499), Color::hex(0x523b1e));
                    let badge_fg = theme_color(t, Color::hex(0x895313), Color::hex(0xebb057));
                    let tip = tr.nodes_tip_upgrade_available;
                    Some(
                        div()
                            .id(("peer-outdated-ver-badge", p_idx))
                            .px(px(7.0))
                            .py(px(1.5))
                            .rounded(px(6.0))
                            .bg(badge_bg)
                            .border_1()
                            .border_color(badge_bd.to_hsla())
                            .tooltip(text_tooltip(tip))
                            .font_family("monospace")
                            .text_size(px(10.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(badge_fg.to_hsla())
                            .child(lang.fmt_node_upgrade_badge(&pv.to_string(), &latest_ver_str))
                            .into_any_element(),
                    )
                } else {
                    Some(
                        div()
                            .px(px(6.5))
                            .py(px(1.5))
                            .rounded(px(6.0))
                            .bg(t.secondary)
                            .font_family("monospace")
                            .text_size(px(10.5))
                            .text_color(t.muted.to_hsla())
                            .child(format!("v{pv}"))
                            .into_any_element(),
                    )
                }
            } else if !raw_peer_ver.is_empty() && raw_peer_ver != "unknown" && raw_peer_ver != "-" {
                Some(
                    div()
                        .px(px(6.5))
                        .py(px(1.5))
                        .rounded(px(6.0))
                        .bg(t.secondary)
                        .font_family("monospace")
                        .text_size(px(10.5))
                        .text_color(t.muted.to_hsla())
                        .child(format!("v{raw_peer_ver}"))
                        .into_any_element(),
                )
            } else {
                None
            };

            let active_upgrade_phase = peer_upgrades
                .get(&peer.node_id.to_ascii_lowercase())
                .map(|tr_entry| tr_entry.phase.clone());
            let peer_upgrade_btn_el: Option<AnyElement> = if let Some(phase) = active_upgrade_phase
            {
                let label = match phase {
                    crate::gui::PeerUpgradePhase::Upgrading => tr.nodes_btn_upgrading,
                    crate::gui::PeerUpgradePhase::Restarting { .. } => tr.nodes_btn_restarting,
                };
                Some(
                    waldo_button_with_spinner(
                        ("peer-upgrading-btn", p_idx),
                        t,
                        label,
                        ButtonVariant::Outline,
                        ButtonSize::Small,
                        Some(IconName::Refresh),
                        true,
                        false,
                        true,
                        None,
                        |_, _, _| {},
                    )
                    .into_any_element(),
                )
            } else if peer_is_outdated
                && snap.management_enabled
                && peer.online
                && let Some(ref route_id) = peer.admin_route_id
            {
                let up_route = route_id.clone();
                let up_nid = peer.node_id.clone();
                let up_alias = peer.alias.clone();
                let up_from_ver = peer.version.clone();
                Some(
                    waldo_button(
                        ("peer-upgrade-btn", p_idx),
                        t,
                        tr.nodes_btn_upgrade,
                        ButtonVariant::Primary,
                        ButtonSize::Small,
                        Some(IconName::Download),
                        false,
                        false,
                        Some(tr.nodes_tip_upgrade_available.into()),
                        cx.listener(move |this, _, _, cx| {
                            this.app
                                .lock()
                                .expect("app lock")
                                .dispatch_peer_node_upgrade(
                                    up_route.clone(),
                                    up_nid.clone(),
                                    up_alias.clone(),
                                    up_from_ver.clone(),
                                );
                            cx.notify();
                        }),
                    )
                    .into_any_element(),
                )
            } else {
                None
            };

            cards.push(
                surface_card(
                    t,
                    radius,
                    t.border,
                    div()
                        .w_full()
                        .px(px(18.0))
                        .py(px(14.0))
                        .gap(px(11.0))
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
                                        .min_w(px(210.0))
                                        .flex()
                                        .items_center()
                                        .gap(px(11.0))
                                        .child(
                                            div()
                                                .w(px(36.0))
                                                .h(px(36.0))
                                                .rounded(px(10.0))
                                                .bg(t.secondary)
                                                .border_1()
                                                .border_color(t.border.to_hsla())
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .flex_none()
                                                .child(svg_icon(card_icon, 16.5, status_color)),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .flex_col()
                                                .gap(px(2.5))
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
                                                                .child(peer.alias.clone()),
                                                        )
                                                        .when(can_edit_peer_alias, |row| {
                                                            row.child(waldo_button(
                                                                ("peer-edit-alias-btn", p_idx),
                                                                t,
                                                                tr.nodes_tip_edit_alias,
                                                                ButtonVariant::Ghost,
                                                                ButtonSize::Small,
                                                                Some(IconName::Edit),
                                                                true,
                                                                false,
                                                                Some(tr.nodes_tip_edit_alias.into()),
                                                                cx.listener(
                                                                    move |this, _, window, cx| {
                                                                        {
                                                                            let mut g = this
                                                                                .app
                                                                                .lock()
                                                                                .expect("app lock");
                                                                            g.open_peer_node_alias_editor(
                                                                                edit_target_key
                                                                                    .clone(),
                                                                                edit_display_nid
                                                                                    .clone(),
                                                                                edit_admin_route
                                                                                    .clone(),
                                                                                edit_current_alias
                                                                                    .clone(),
                                                                                edit_pubkey_fp
                                                                                    .clone(),
                                                                            );
                                                                        }
                                                                        this.sync_inputs_from_app(
                                                                            wide, cx,
                                                                        );
                                                                        this.node_alias_input
                                                                            .read(cx)
                                                                            .focus(window);
                                                                        cx.notify();
                                                                    },
                                                                ),
                                                            ))
                                                        })
                                                        .when_some(peer_ver_badge_el, |row, el| {
                                                            row.child(el)
                                                        })
                                                        .when(peer.is_relayed, |row| {
                                                            row.child(
                                                                div()
                                                                    .px(px(6.5))
                                                                    .py(px(1.5))
                                                                    .rounded(px(6.0))
                                                                    .bg(t.secondary)
                                                                    .text_size(px(10.0))
                                                                    .font_weight(
                                                                        FontWeight::SEMIBOLD,
                                                                    )
                                                                    .text_color(t.muted.to_hsla())
                                                                    .child(
                                                                        tr.nodes_mesh_relay_badge,
                                                                    ),
                                                            )
                                                        })
                                                        .when(peer_provides_http_mcp, |row| {
                                                            row.child(
                                                                div()
                                                                    .px(px(6.5))
                                                                    .py(px(1.5))
                                                                    .rounded(px(6.0))
                                                                    .bg(t.selection)
                                                                    .text_size(px(10.0))
                                                                    .font_weight(
                                                                        FontWeight::SEMIBOLD,
                                                                    )
                                                                    .text_color(t.accent.to_hsla())
                                                                    .child(if peer_split_mcp {
                                                                        tr.overview_chip_mcp_http
                                                                    } else {
                                                                        "MCP"
                                                                    }),
                                                            )
                                                        })
                                                        .when(peer_provides_stdio_mcp, |row| {
                                                            row.child(
                                                                div()
                                                                    .px(px(6.5))
                                                                    .py(px(1.5))
                                                                    .rounded(px(6.0))
                                                                    .bg(t.selection)
                                                                    .text_size(px(10.0))
                                                                    .font_weight(
                                                                        FontWeight::SEMIBOLD,
                                                                    )
                                                                    .text_color(t.accent.to_hsla())
                                                                    .child(
                                                                        tr.overview_chip_mcp_stdio,
                                                                    ),
                                                            )
                                                        })
                                                        .child(render_status_dot(
                                                            status_color,
                                                            None,
                                                            dot_active,
                                                        ))
                                                        .child(
                                                            div()
                                                                .font_family("monospace")
                                                                .text_size(px(11.0))
                                                                .text_color(status_color.to_hsla())
                                                                .child(status_text),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .font_family("monospace")
                                                        .text_size(px(11.0))
                                                        .text_color(t.muted.to_hsla())
                                                        .child(meta_line),
                                                ),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .justify_end()
                                        .gap(px(6.0))
                                        .when_some(peer_upgrade_btn_el, |row, btn| row.child(btn))
                                        .children(ceiling_chips)
                                        .when(can_expand, |row| {
                                            row.child(waldo_button(
                                                ("worker-expand-btn", p_idx),
                                                t,
                                                lang.fmt_node_ws_toggle(
                                                    peer.workspaces.len(),
                                                    is_expanded,
                                                ),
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
                                        })
                                        .when(has_direct_link && is_pending_handshake, |row| {
                                            row.child(waldo_button(
                                                ("peer-disconnect-pending-btn", p_idx),
                                                t,
                                                tr.nodes_btn_disconnect_upstream,
                                                ButtonVariant::Outline,
                                                ButtonSize::Small,
                                                None,
                                                false,
                                                false,
                                                None,
                                                cx.listener(move |this, _, _, cx| {
                                                    let mut g = this.app.lock().expect("app lock");
                                                    g.revoke_worker_node_and_persist(
                                                        &revoke_key_immediate,
                                                    );
                                                    let msg = g
                                                        .language
                                                        .tr()
                                                        .nodes_toast_upstream_removed;
                                                    g.show_toast(msg);
                                                    drop(g);
                                                    cx.notify();
                                                }),
                                            ))
                                        })
                                        .when(has_direct_link && !is_pending_handshake, |row| {
                                            row.child(waldo_button(
                                                ("worker-revoke-btn", p_idx),
                                                t,
                                                tr.nodes_tip_revoke_worker,
                                                ButtonVariant::Ghost,
                                                ButtonSize::Small,
                                                Some(IconName::Trash),
                                                true,
                                                false,
                                                Some(tr.nodes_tip_revoke_worker.into()),
                                                cx.listener(move |this, _, _, cx| {
                                                    let mut g = this.app.lock().expect("app lock");
                                                    g.pending_revoke_node_id =
                                                        Some(revoke_key.clone());
                                                    g.open_dialog(ActiveDialog::NodeRevokeConfirm);
                                                    drop(g);
                                                    cx.notify();
                                                }),
                                            ))
                                        }),
                                ),
                        )
                        .when(
                            is_expanded && (peer_caps_bar.is_some() || !ws_rows.is_empty()),
                            |col| {
                                col.child(
                                    div()
                                        .w_full()
                                        .pt(px(10.0))
                                        .border_t_1()
                                        .border_color(t.border_subtle.to_hsla())
                                        .gap(px(9.0))
                                        .flex()
                                        .flex_col()
                                        .when_some(peer_caps_bar, |d, bar| d.child(bar))
                                        .children(ws_rows),
                                )
                            },
                        ),
                )
                .into_any_element(),
            );
        }

        // Focused Visual Empty State when no peer nodes exist in the mesh yet
        if snap.peers.is_empty() {
            cards.push(
                surface_card(
                    t,
                    radius,
                    t.border,
                    div()
                        .w_full()
                        .px(px(24.0))
                        .py(px(28.0))
                        .gap(px(12.0))
                        .flex()
                        .flex_col()
                        .items_center()
                        .child(
                            div()
                                .w(px(42.0))
                                .h(px(42.0))
                                .rounded(px(12.0))
                                .bg(t.selection)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(svg_icon(IconName::Flow, 19.0, t.accent)),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .items_center()
                                .gap(px(4.0))
                                .child(
                                    div()
                                        .text_size(px(14.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(t.text.to_hsla())
                                        .child(tr.nodes_empty_workers_title),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(t.muted.to_hsla())
                                        .child(tr.nodes_empty_workers_sub),
                                ),
                        )
                        .child(
                            div()
                                .pt(px(2.0))
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .flex_wrap()
                                .child(waldo_button(
                                    "nodes-empty-invite-btn",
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
                                            .mint_node_invite_and_open();
                                        cx.notify();
                                    }),
                                ))
                                .child(waldo_button(
                                    "nodes-empty-join-btn",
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
                                    "nodes-empty-scan-lan-btn",
                                    t,
                                    tr.nodes_lan_btn_scan,
                                    ButtonVariant::Outline,
                                    ButtonSize::Small,
                                    Some(IconName::Refresh),
                                    false,
                                    false,
                                    None,
                                    cx.listener(|this, _, _, cx| {
                                        let mut g = this.app.lock().expect("app lock");
                                        if !g.config.cluster.lan_discovery {
                                            g.toggle_lan_discovery();
                                        }
                                        g.cluster.probe_lan_peers();
                                        g.nodes_subtab = NodesSubTab::Lan;
                                        drop(g);
                                        cx.notify();
                                    }),
                                )),
                        ),
                )
                .into_any_element(),
            );
        }

        div()
            .w_full()
            .gap(px(12.0))
            .flex()
            .flex_col()
            .children(cards)
            .into_any_element()
    }

    fn render_nodes_lan_tab(
        &self,
        t: &Theme,
        lang: crate::i18n::Language,
        radius: f32,
        snap: &crate::cluster::ClusterSnapshot,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let tr = lang.tr();

        if !snap.lan_discovery {
            return surface_card(
                t,
                radius,
                t.border,
                div()
                    .w_full()
                    .px(px(24.0))
                    .py(px(30.0))
                    .gap(px(12.0))
                    .flex()
                    .flex_col()
                    .items_center()
                    .child(
                        div()
                            .w(px(42.0))
                            .h(px(42.0))
                            .rounded(px(12.0))
                            .bg(t.selection)
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(svg_icon(IconName::Globe, 19.0, t.accent)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .items_center()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text.to_hsla())
                                    .child(tr.nodes_lan_disabled_title),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.nodes_lan_desc),
                            ),
                    )
                    .child(waldo_button(
                        "nodes-lan-enable-cta-btn",
                        t,
                        tr.nodes_lan_btn_enable,
                        ButtonVariant::Primary,
                        ButtonSize::Small,
                        Some(IconName::Refresh),
                        false,
                        false,
                        None,
                        cx.listener(|this, _, _, cx| {
                            let mut g = this.app.lock().expect("app lock");
                            g.toggle_lan_discovery();
                            g.cluster.probe_lan_peers();
                            drop(g);
                            cx.notify();
                        }),
                    )),
            )
            .into_any_element();
        }

        let peer_rows: Vec<AnyElement> = if snap.lan_peers.is_empty() {
            vec![
                div()
                    .w_full()
                    .py(px(18.0))
                    .flex()
                    .flex_col()
                    .items_center()
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(t.muted.to_hsla())
                            .child(tr.nodes_lan_empty),
                    )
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
                        .px(px(14.0))
                        .py(px(11.0))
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
                                        .text_size(px(13.5))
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
                        .gap(px(10.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .child(render_status_dot(t.success, None, true))
                                .child(
                                    div()
                                        .text_size(px(12.5))
                                        .text_color(t.muted.to_hsla())
                                        .child(tr.nodes_lan_active_hint),
                                ),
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
                        )),
                )
                .children(peer_rows),
        )
        .into_any_element()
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
        delete_spec: Option<WorkspaceSubrowDeleteSpec>,
        cx: &mut gpui::Context<Self>,
    ) -> AnyElement {
        let lang = self.app.lock().expect("app lock").language;
        let tr = lang.tr();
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
                    (base_id.0, base_id.1 * 64 + c_idx),
                    cid.clone(),
                    allowed,
                    cx.listener(move |this, _, _, cx| {
                        let mut g = this.app.lock().expect("app lock");
                        match g.toggle_client_qualified_workspace_access(
                            &cid_click, &nid_click, &wid_click,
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

        let delete_btn: Option<AnyElement> = delete_spec.map(|spec| {
            let (can_delete, remote_target) = match spec {
                WorkspaceSubrowDeleteSpec::Local { can_delete } => (can_delete, None),
                WorkspaceSubrowDeleteSpec::Remote {
                    admin_route_id,
                    node_alias,
                    can_delete,
                } => (
                    can_delete,
                    Some((
                        admin_route_id,
                        node_id.to_string(),
                        node_alias,
                        ws_id.to_string(),
                        ws_alias.to_string(),
                    )),
                ),
            };
            let local_ws_id = ws_id.to_string();
            let tip = if can_delete {
                tr.tip_delete_workspace
            } else {
                tr.tip_keep_last_workspace
            };
            waldo_button(
                (base_id.0, base_id.1 * 64 + 63),
                t,
                tip,
                ButtonVariant::Ghost,
                ButtonSize::Small,
                Some(IconName::Trash),
                true,
                !can_delete,
                Some(tip.into()),
                cx.listener(move |this, _, _, cx| {
                    let mut g = this.app.lock().expect("app lock");
                    if let Some((route_id, nid, n_alias, wid, w_alias)) = remote_target.clone() {
                        g.pending_remove_workspace = None;
                        g.pending_remove_workspace_remote = Some(PendingRemoteWorkspaceRemoval {
                            admin_route_id: route_id,
                            node_id: nid,
                            node_alias: n_alias,
                            ws_id: wid,
                            ws_alias: w_alias,
                        });
                    } else {
                        g.pending_remove_workspace_remote = None;
                        g.pending_remove_workspace = Some(local_ws_id.clone());
                    }
                    g.open_dialog(ActiveDialog::WorkspaceRemoveConfirm);
                    drop(g);
                    cx.notify();
                }),
            )
            .into_any_element()
        });

        div()
            .w_full()
            .px(px(12.0))
            .py(px(9.0))
            .rounded(px(10.0))
            .bg(t.background)
            .border_1()
            .border_color(t.border_subtle.to_hsla())
            .flex()
            .justify_between()
            .items_center()
            .gap(px(10.0))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(7.0))
                            .min_w_0()
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.text.to_hsla())
                                    .child(ws_alias.to_string()),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .px(px(6.5))
                                    .py(px(1.0))
                                    .rounded(px(5.0))
                                    .bg(t.secondary)
                                    .font_family("monospace")
                                    .text_size(px(10.5))
                                    .text_color(mode_fg.to_hsla())
                                    .child(lang.mode_compact(mode)),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .truncate()
                            .font_family("monospace")
                            .text_size(px(11.0))
                            .text_color(t.muted.to_hsla())
                            .child(display_path.to_string()),
                    ),
            )
            .when(!client_chips.is_empty() || delete_btn.is_some(), |row| {
                row.child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .justify_end()
                        .gap(px(6.0))
                        .when(!client_chips.is_empty(), |actions| {
                            actions.child(
                                div()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .justify_end()
                                    .gap(px(5.0))
                                    .max_w(px(360.0))
                                    .flex_wrap()
                                    .children(client_chips),
                            )
                        })
                        .when_some(delete_btn, |actions, btn| {
                            actions.child(div().flex_none().child(btn))
                        }),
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
        let fp = invite_opt
            .as_ref()
            .map(|i| i.pubkey_fp.clone())
            .unwrap_or_default();
        let uri_for_copy = join_uri.clone();

        let body = div()
            .w_full()
            .gap(px(13.0))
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
    // Modal 2: Connect Peer Node Modal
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
        let (lang, err_opt) = {
            let g = self.app.lock().expect("app lock");
            (g.language, g.join_upstream_form.error.clone())
        };
        let tr = lang.tr();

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
                                    g.nodes_subtab = NodesSubTab::Peers;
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
                let ws_names: Vec<String> = p
                    .candidate_workspaces
                    .iter()
                    .map(|w| w.alias.clone())
                    .collect();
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
                    .py(px(18.0))
                    .px(px(16.0))
                    .rounded(px(12.0))
                    .bg(t.background)
                    .border_1()
                    .border_color(t.border.to_hsla())
                    .gap(px(7.0))
                    .flex()
                    .flex_col()
                    .items_center()
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(t.muted.to_hsla())
                            .child(tr.nodes_airlock_sas_hint),
                    )
                    .child(
                        div()
                            .font_family("monospace")
                            .text_size(px(30.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.accent.to_hsla())
                            .child(sas_code),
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
                    .child(div().w_full().flex().gap(px(8.0)).children(ceiling_buttons)),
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
                                    g.nodes_subtab = NodesSubTab::Peers;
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

    // =========================================================================
    // Modal 5: Node Display Name (Alias) Editor Modal
    // =========================================================================

    pub(crate) fn render_node_alias_modal(
        &self,
        t: &Theme,
        _wide: bool,
        progress: f32,
        interactive: bool,
        scrim_corners: Corners<Pixels>,
        cx: &mut gpui::Context<Self>,
    ) -> AnyElement {
        let (lang, is_local, display_node_id, pubkey_fp, err_opt) = {
            let g = self.app.lock().expect("app lock");
            (
                g.language,
                g.node_alias_form.target_node_id.is_none(),
                g.node_alias_form.display_node_id.clone(),
                g.node_alias_form.pubkey_fp.clone(),
                g.node_alias_form.error.clone(),
            )
        };
        let tr = lang.tr();
        let modal_title = if is_local {
            tr.nodes_alias_modal_local_title
        } else {
            tr.nodes_alias_modal_peer_title
        };
        let modal_sub = if is_local {
            tr.nodes_alias_modal_local_sub
        } else {
            tr.nodes_alias_modal_peer_sub
        };
        let mut id_parts = Vec::with_capacity(2);
        if !display_node_id.is_empty() {
            id_parts.push(display_node_id);
        }
        if !pubkey_fp.is_empty() {
            id_parts.push(pubkey_fp);
        }
        let id_meta = id_parts.join(" · ");

        let body = div()
            .w_full()
            .gap(px(13.0))
            .flex()
            .flex_col()
            .child(
                div()
                    .text_size(px(12.5))
                    .line_height(px(18.0))
                    .text_color(t.muted.to_hsla())
                    .child(modal_sub),
            )
            .when(!id_meta.is_empty(), |col| {
                col.child(
                    div()
                        .w_full()
                        .px(px(11.0))
                        .py(px(8.0))
                        .rounded(px(9.0))
                        .bg(t.background)
                        .border_1()
                        .border_color(t.border_subtle.to_hsla())
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(svg_icon(
                            if is_local {
                                IconName::Cpu
                            } else {
                                IconName::Flow
                            },
                            14.5,
                            t.accent,
                        ))
                        .child(
                            div()
                                .font_family("monospace")
                                .text_size(px(11.5))
                                .text_color(t.muted.to_hsla())
                                .child(id_meta),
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
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.text.to_hsla())
                            .child(tr.nodes_alias_input_label),
                    )
                    .child(self.node_alias_input.clone()),
            )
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
                        "modal-node-alias-cancel",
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
                                .close_dialog(ActiveDialog::NodeAliasEditor);
                            window.focus(&this.root_focus);
                            cx.notify();
                        }),
                    ))
                    .child(waldo_button(
                        "modal-node-alias-submit",
                        t,
                        tr.nodes_alias_save_btn,
                        ButtonVariant::Primary,
                        ButtonSize::Normal,
                        Some(IconName::Check),
                        false,
                        false,
                        None,
                        cx.listener(|this, _, window, cx| {
                            let mut saved = false;
                            {
                                let mut g = this.app.lock().expect("app lock");
                                match g.submit_node_alias_form() {
                                    Ok(updated) => {
                                        let msg = g.language.fmt_node_alias_updated_toast(&updated);
                                        g.show_toast(msg);
                                        g.close_dialog(ActiveDialog::NodeAliasEditor);
                                        saved = true;
                                    }
                                    Err(err) => {
                                        g.node_alias_form.error = Some(err);
                                    }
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
            "modal-node-alias-editor",
            modal_title,
            body,
            progress,
            interactive,
            scrim_corners,
            cx.listener(|this, _, window, cx| {
                this.app
                    .lock()
                    .expect("app lock")
                    .close_dialog(ActiveDialog::NodeAliasEditor);
                window.focus(&this.root_focus);
                cx.notify();
            }),
        )
        .into_any_element()
    }
}
