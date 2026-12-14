//! Main GPUI root view (`WaldoGuiView`), Focused OAuth 2.1 Pairing Airlock,
//! Chrome bars, Sidebar, Banners, and Wide/Compact Overview dashboards.

pub mod nodes;
pub mod tabs;

use crate::config::{
    MAX_WINDOW_HEIGHT, MAX_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH, SecurityMode,
    clean_canonicalize, default_workspace_alias,
};
use crate::gui::components::{
    ButtonSize, ButtonVariant, WindowChromeTone, apply_corners, inner_window_corner_radii,
    render_access_toggle_chip, render_custom_button, render_hero_surface_with_glow,
    render_inline_link, render_permission_radio_card, render_pill_item, render_sidebar_nav_item,
    render_sidebar_nav_track, render_sliding_pill_group, render_status_dot, render_toast_overlay,
    render_waldo_logo, render_window_controls, render_window_resize_handles, surface_card,
    surface_card_stretch, text_tooltip, waldo_button, window_corner_radii,
};
use crate::gui::assets::{IconName, svg_icon};
use crate::gui::{
    ActiveDialog, COMPACT_MAX_WIDTH, CONTENT_MAX_WIDTH, CommandPalette, FocusNext, FocusPrev,
    MACOS_TRAFFIC_LIGHT_CLEARANCE_X, NativeChromeSyncState, NavTab, SIDEBAR_WIDTH, ServerStatus,
    TabLogs, TabNodes, TabOAuth, TabSettings, TabStatus, TabWorkspaces, Theme, ToggleLanguage,
    ToggleTheme, UNIFIED_HEADER_HEIGHT, WIDE_LAYOUT_BREAKPOINT, WINDOW_CORNER_RADIUS, WaldoGuiApp,
    apply_frosted_blur_palette, client_brand_name, client_monogram_char, expand_tilde_path,
    format_enabled_tools_two_lines, handle_custom_titlebar_mouse_down,
    macos_traffic_light_inset_active, mod_shortcut_prefix, sync_native_window_chrome, theme_color,
    uses_custom_window_controls, waldo_dark_theme,
};
use crate::i18n::Language;
use crate::update::{UpdateBadgeState, UpdatePhase, open_releases_page, update_prompt_content};
use chrono::Utc;
use gpui::{
    AnyElement, App, ClipboardItem, Context, Corners, Entity, FocusHandle, Focusable, FontWeight,
    KeyDownEvent, MouseButton, MouseDownEvent, PathPromptOptions, Pixels, Subscription, Window,
    WindowControlArea, div, prelude::*, px,
};
use perch_ui::{
    Color, InputChanged, InputSubmitted, TextInput, ThemeId,
    motion::{
        COPY_FEEDBACK_HOLD, DURATION_ACCORDION, DURATION_AIRLOCK, DURATION_FAST, DURATION_STANDARD,
        KeyedEntrance, PaletteCrossfade, ambient_pulse_window, animated_bool, animated_transition,
        ease_out_cubic, is_reduced, lerp, spinning_icon, track_focus_visibility,
    },
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;

pub struct WaldoGuiView {
    pub(crate) app: std::rc::Rc<Mutex<WaldoGuiApp>>,
    pub(crate) root_focus: FocusHandle,
    pub(crate) explicit_quit: Arc<AtomicBool>,
    pub(crate) tray_available: bool,
    pub(crate) pulse_origin: Instant,
    pub(crate) theme_fade: PaletteCrossfade,
    pub(crate) theme_was_animating: bool,
    pub(crate) last_modal_dialog: Option<ActiveDialog>,
    pub(crate) last_modal_target_label: String,
    pub(crate) was_in_airlock: bool,
    pub(crate) console_return_entrance: KeyedEntrance,
    pub(crate) native_chrome_sync: Option<NativeChromeSyncState>,

    // Synchronized GPUI TextInput entities
    pub(crate) ws_path_input: Entity<TextInput>,
    pub(crate) ws_alias_input: Entity<TextInput>,
    pub(crate) log_search_input: Entity<TextInput>,
    pub(crate) enable_oauth_cid_input: Entity<TextInput>,
    pub(crate) enable_oauth_secret_input: Entity<TextInput>,
    pub(crate) new_client_cid_input: Entity<TextInput>,
    pub(crate) new_client_secret_input: Entity<TextInput>,
    pub(crate) settings_bind_input: Entity<TextInput>,
    pub(crate) settings_bearer_input: Entity<TextInput>,
    pub(crate) command_query_input: Entity<TextInput>,
    pub(crate) join_uri_input: Entity<TextInput>,
    pub(crate) join_alias_input: Entity<TextInput>,
    pub(crate) node_alias_input: Entity<TextInput>,

    _subscriptions: Vec<Subscription>,
    poller_task: Option<gpui::Task<()>>,
    picker_task: Option<gpui::Task<()>>,
    copy_feedback_task: Option<gpui::Task<()>>,
    syncing_inputs: bool,
}

impl Focusable for WaldoGuiView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.root_focus.clone()
    }
}

impl WaldoGuiView {
    pub fn new(
        app: std::rc::Rc<Mutex<WaldoGuiApp>>,
        explicit_quit: Arc<AtomicBool>,
        tray_available: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let (
            is_dark,
            lang,
            ws_path,
            ws_alias,
            log_search,
            en_cid,
            en_sec,
            nc_cid,
            nc_sec,
            st_bind,
            st_bearer,
            cmd_q,
            jn_uri,
            jn_alias,
            node_alias_val,
        ) = {
            let guard = app.lock().expect("app mutex poisoned");
            (
                guard.is_dark,
                guard.language,
                guard.workspace_form.path_input.clone(),
                guard.workspace_form.alias_input.clone(),
                guard.log_search.clone(),
                guard.enable_oauth_form.client_id.clone(),
                guard.enable_oauth_form.client_secret.clone(),
                guard.new_client_form.client_id.clone(),
                guard.new_client_form.client_secret.clone(),
                guard.settings_draft.bind.clone(),
                guard.settings_draft.auth_token.clone(),
                guard.command_query.clone(),
                guard.join_upstream_form.uri_input.clone(),
                guard.join_upstream_form.alias_input.clone(),
                guard.node_alias_form.alias_input.clone(),
            )
        };

        let initial_theme_id = if is_dark {
            ThemeId::WaldoDark
        } else {
            ThemeId::WaldoLight
        };
        if perch_ui::theme::active_theme_id(cx) != initial_theme_id {
            perch_ui::theme::set_theme(cx, initial_theme_id);
        }

        let tr = lang.tr();
        let ws_path_input = cx.new(|cx| TextInput::new(cx, ws_path, tr.modal_ws_path_placeholder));
        let ws_alias_input = cx
            .new(|cx| TextInput::new(cx, ws_alias, lang.fmt_alias_auto_placeholder("my-project")));
        let log_search_input = cx.new(|cx| {
            TextInput::new(cx, log_search, tr.logs_search_wide_placeholder)
                .with_leading_icon(IconName::Search)
                .with_clearable(true)
        });
        let enable_oauth_cid_input =
            cx.new(|cx| TextInput::new(cx, en_cid, tr.enable_oauth_cid_placeholder));
        let enable_oauth_secret_input =
            cx.new(|cx| TextInput::new(cx, en_sec, "").with_monospace(true));
        let new_client_cid_input =
            cx.new(|cx| TextInput::new(cx, nc_cid, tr.modal_new_client_placeholder));
        let new_client_secret_input =
            cx.new(|cx| TextInput::new(cx, nc_sec, "").with_monospace(true));
        let settings_bind_input = cx.new(|cx| {
            TextInput::new(cx, st_bind, tr.settings_bind_placeholder).with_monospace(true)
        });
        let settings_bearer_input = cx.new(|cx| {
            TextInput::new(cx, st_bearer, tr.settings_bearer_placeholder)
                .with_password(true, true)
                .with_monospace(true)
        });
        let command_query_input = cx.new(|cx| {
            TextInput::new(cx, cmd_q, tr.palette_placeholder)
                .with_leading_icon(IconName::Search)
                .with_clearable(true)
        });
        let join_uri_input = cx.new(|cx| {
            TextInput::new(cx, jn_uri, tr.nodes_join_uri_placeholder).with_monospace(true)
        });
        let join_alias_input =
            cx.new(|cx| TextInput::new(cx, jn_alias, tr.nodes_join_alias_placeholder));
        let node_alias_input =
            cx.new(|cx| TextInput::new(cx, node_alias_val, tr.nodes_alias_input_placeholder));

        let root_focus = cx.focus_handle();
        window.focus(&root_focus);

        let mut subs = Vec::new();
        subs.push(
            cx.subscribe(&ws_path_input, |this, input, _: &InputChanged, cx| {
                if this.syncing_inputs {
                    return;
                }
                let text = input.read(cx).text();
                let auto_alias = {
                    let raw = text.trim();
                    if raw.is_empty() {
                        "my-project".to_string()
                    } else {
                        default_workspace_alias(&expand_tilde_path(raw))
                    }
                };
                let placeholder = {
                    let mut g = this.app.lock().expect("app lock");
                    g.workspace_form.path_input = text;
                    g.language.fmt_alias_auto_placeholder(&auto_alias)
                };
                this.ws_alias_input
                    .update(cx, |inp, cx| inp.set_placeholder(placeholder, cx));
                cx.notify();
            }),
        );
        subs.push(
            cx.subscribe(&ws_alias_input, |this, input, _: &InputChanged, cx| {
                if !this.syncing_inputs {
                    this.app
                        .lock()
                        .expect("app lock")
                        .workspace_form
                        .alias_input = input.read(cx).text();
                    cx.notify();
                }
            }),
        );
        subs.push(
            cx.subscribe(&log_search_input, |this, input, _: &InputChanged, cx| {
                if !this.syncing_inputs {
                    this.app.lock().expect("app lock").log_search = input.read(cx).text();
                    cx.notify();
                }
            }),
        );
        subs.push(cx.subscribe(
            &enable_oauth_cid_input,
            |this, input, _: &InputChanged, cx| {
                if !this.syncing_inputs {
                    this.app
                        .lock()
                        .expect("app lock")
                        .enable_oauth_form
                        .client_id = input.read(cx).text();
                    cx.notify();
                }
            },
        ));
        subs.push(cx.subscribe(
            &enable_oauth_secret_input,
            |this, input, _: &InputChanged, cx| {
                if !this.syncing_inputs {
                    this.app
                        .lock()
                        .expect("app lock")
                        .enable_oauth_form
                        .client_secret = input.read(cx).text();
                    cx.notify();
                }
            },
        ));
        subs.push(cx.subscribe(
            &new_client_cid_input,
            |this, input, _: &InputChanged, cx| {
                if !this.syncing_inputs {
                    this.app.lock().expect("app lock").new_client_form.client_id =
                        input.read(cx).text();
                    cx.notify();
                }
            },
        ));
        subs.push(cx.subscribe(
            &new_client_secret_input,
            |this, input, _: &InputChanged, cx| {
                if !this.syncing_inputs {
                    this.app
                        .lock()
                        .expect("app lock")
                        .new_client_form
                        .client_secret = input.read(cx).text();
                    cx.notify();
                }
            },
        ));
        subs.push(
            cx.subscribe(&settings_bind_input, |this, input, _: &InputChanged, cx| {
                if !this.syncing_inputs {
                    this.app.lock().expect("app lock").settings_draft.bind = input.read(cx).text();
                    cx.notify();
                }
            }),
        );
        subs.push(cx.subscribe(
            &settings_bearer_input,
            |this, input, _: &InputChanged, cx| {
                if !this.syncing_inputs {
                    this.app.lock().expect("app lock").settings_draft.auth_token =
                        input.read(cx).text();
                    cx.notify();
                }
            },
        ));
        subs.push(
            cx.subscribe(&command_query_input, |this, input, _: &InputChanged, cx| {
                if !this.syncing_inputs {
                    this.app.lock().expect("app lock").command_query = input.read(cx).text();
                    cx.notify();
                }
            }),
        );
        subs.push(
            cx.subscribe(&join_uri_input, |this, input, _: &InputChanged, cx| {
                if !this.syncing_inputs {
                    let mut g = this.app.lock().expect("app lock");
                    g.join_upstream_form.uri_input = input.read(cx).text();
                    g.join_upstream_form.error = None;
                    drop(g);
                    cx.notify();
                }
            }),
        );
        subs.push(
            cx.subscribe(&join_alias_input, |this, input, _: &InputChanged, cx| {
                if !this.syncing_inputs {
                    this.app
                        .lock()
                        .expect("app lock")
                        .join_upstream_form
                        .alias_input = input.read(cx).text();
                    cx.notify();
                }
            }),
        );
        subs.push(
            cx.subscribe(&node_alias_input, |this, input, _: &InputChanged, cx| {
                if !this.syncing_inputs {
                    let mut g = this.app.lock().expect("app lock");
                    g.node_alias_form.alias_input = input.read(cx).text();
                    g.node_alias_form.error = None;
                    drop(g);
                    cx.notify();
                }
            }),
        );
        subs.push(
            cx.subscribe(&node_alias_input, |this, _, _: &InputSubmitted, cx| {
                let mut g = this.app.lock().expect("app lock");
                if g.active_dialog != Some(ActiveDialog::NodeAliasEditor) {
                    return;
                }
                match g.submit_node_alias_form() {
                    Ok(updated) => {
                        let msg = g.language.fmt_node_alias_updated_toast(&updated);
                        g.show_toast(msg);
                        g.close_dialog(ActiveDialog::NodeAliasEditor);
                    }
                    Err(err) => {
                        g.node_alias_form.error = Some(err);
                    }
                }
                drop(g);
                cx.notify();
            }),
        );
        subs.push(cx.subscribe(
            &command_query_input,
            |this, input, _: &InputSubmitted, cx| {
                let q = input.read(cx).text().trim().to_string();
                if !q.is_empty() {
                    {
                        let mut g = this.app.lock().expect("app lock");
                        g.log_search = q.clone();
                        g.active_tab = NavTab::Logs;
                        g.close_dialog(ActiveDialog::CommandPalette);
                    }
                    this.sync_inputs_from_app(true, cx);
                    cx.notify();
                }
            },
        ));

        // Intercept OS window close button so tray stay-alive works identically to the custom `✕` button.
        let view_weak = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            let Some(view) = view_weak.upgrade() else {
                return true;
            };
            let explicit = view.read(cx).explicit_quit.load(Ordering::SeqCst);
            if explicit {
                view.update(cx, |this, cx| this.cancel_window_tasks(window, cx));
                return true;
            }
            window.defer(cx, move |window, cx| {
                view.update(cx, |this, cx| this.handle_window_close_request(window, cx));
            });
            false
        });

        let mut view = Self {
            app,
            root_focus,
            explicit_quit,
            tray_available,
            pulse_origin: Instant::now(),
            theme_fade: PaletteCrossfade::new(initial_theme_id.palette()),
            theme_was_animating: false,
            last_modal_dialog: None,
            last_modal_target_label: String::new(),
            was_in_airlock: false,
            console_return_entrance: KeyedEntrance::default(),
            native_chrome_sync: None,
            ws_path_input,
            ws_alias_input,
            log_search_input,
            enable_oauth_cid_input,
            enable_oauth_secret_input,
            new_client_cid_input,
            new_client_secret_input,
            settings_bind_input,
            settings_bearer_input,
            command_query_input,
            join_uri_input,
            join_alias_input,
            node_alias_input,
            _subscriptions: subs,
            poller_task: None,
            picker_task: None,
            copy_feedback_task: None,
            syncing_inputs: false,
        };
        view.spawn_background_poller(window, cx);
        view
    }

    fn cancel_window_tasks(&mut self, window: &Window, cx: &App) {
        self.poller_task = None;
        self.picker_task = None;
        self.copy_feedback_task = None;
        perch_ui::motion::cancel_throttled_refreshes_for_window(window, cx);
        if let Ok(g) = self.app.lock() {
            g.wake_signal.wake();
        }
    }

    fn spawn_background_poller(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (wake_signal, mut last_wake_seq, mut next_wait) = {
            let g = self.app.lock().expect("app lock");
            (
                g.wake_signal.clone(),
                g.wake_signal.current_seq(),
                g.next_housekeeping_delay(),
            )
        };
        self.poller_task = Some(cx.spawn_in(window, async move |view, cx| {
            loop {
                let signal = wake_signal.clone();
                let seen = last_wake_seq;
                let wait_for = next_wait;
                let _ = cx
                    .background_executor()
                    .spawn(async move { signal.wait_timeout(seen, wait_for) })
                    .await;
                let keep_going = cx.update(|window, cx| {
                    view.update(cx, |this, cx| {
                        this.poll_background_tick(&mut last_wake_seq, window, cx)
                    })
                });
                match keep_going {
                    Ok(Ok(Some(delay))) => next_wait = delay,
                    _ => break,
                }
            }
        }));
    }

    fn poll_background_tick(
        &mut self,
        last_wake_seq: &mut u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Duration> {
        let mut should_activate = false;
        let mut should_quit = false;
        let pending_clip: Option<String>;
        let mut changed = false;
        let next_delay;

        {
            let mut g = self.app.lock().expect("app lock");
            let seq = g.wake_signal.current_seq();
            if seq != *last_wake_seq {
                *last_wake_seq = seq;
                changed = true;
            }
            if g.drain_events() {
                changed = true;
            }
            let (tray_show, tray_quit) = g.poll_tray_commands();
            if tray_show || g.take_pending_window_wakeup() {
                should_activate = true;
                changed = true;
            }
            pending_clip = g.pending_clipboard_text.take();
            if tray_quit || std::mem::take(&mut g.update_ui.quit_for_restart) {
                should_quit = true;
            }
            if let Some(toast_msg) = g.update_ui.pending_toast.take() {
                g.show_toast(toast_msg);
                changed = true;
            }
            if g.tick_housekeeping() {
                changed = true;
            }
            next_delay = g.next_housekeeping_delay();
        }

        if let Some(clip) = pending_clip {
            cx.write_to_clipboard(ClipboardItem::new_string(clip));
        }
        if should_quit {
            self.trigger_process_quit(window, cx);
            return None;
        }
        if should_activate {
            window.activate_window();
        }
        if changed {
            cx.notify();
        }
        Some(next_delay)
    }

    pub(crate) fn handle_window_close_request(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.cancel_window_tasks(window, cx);
        {
            let mut g = self.app.lock().expect("app lock");
            g.maybe_flush_debounced_secrets(true);
            if g.ui_state_dirty_at.is_some() {
                g.flush_ui_state();
            }
        }
        if self.tray_available {
            window.remove_window();
        } else {
            self.trigger_process_quit(window, cx);
        }
    }

    pub(crate) fn trigger_process_quit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.explicit_quit.store(true, Ordering::SeqCst);
        self.cancel_window_tasks(window, cx);
        {
            let mut g = self.app.lock().expect("app lock");
            g.shutdown_all();
        }
        window.remove_window();
        cx.quit();
    }

    pub(crate) fn sync_inputs_from_app(&mut self, wide: bool, cx: &mut Context<Self>) {
        let (
            lang,
            ws_path,
            ws_alias,
            log_search,
            en_cid,
            en_sec,
            nc_cid,
            nc_sec,
            st_bind,
            st_bearer,
            cmd_q,
            jn_uri,
            jn_alias,
            node_alias_val,
        ) = {
            let g = self.app.lock().expect("app lock");
            (
                g.language,
                g.workspace_form.path_input.clone(),
                g.workspace_form.alias_input.clone(),
                g.log_search.clone(),
                g.enable_oauth_form.client_id.clone(),
                g.enable_oauth_form.client_secret.clone(),
                g.new_client_form.client_id.clone(),
                g.new_client_form.client_secret.clone(),
                g.settings_draft.bind.clone(),
                g.settings_draft.auth_token.clone(),
                g.command_query.clone(),
                g.join_upstream_form.uri_input.clone(),
                g.join_upstream_form.alias_input.clone(),
                g.node_alias_form.alias_input.clone(),
            )
        };
        let tr = lang.tr();
        let auto_alias = if ws_path.trim().is_empty() {
            "my-project".to_string()
        } else {
            default_workspace_alias(&expand_tilde_path(&ws_path))
        };

        self.syncing_inputs = true;
        self.ws_path_input.update(cx, |inp, cx| {
            inp.set_text(&ws_path, cx);
            inp.set_placeholder(tr.modal_ws_path_placeholder, cx);
        });
        self.ws_alias_input.update(cx, |inp, cx| {
            inp.set_text(&ws_alias, cx);
            inp.set_placeholder(lang.fmt_alias_auto_placeholder(&auto_alias), cx);
        });
        self.log_search_input.update(cx, |inp, cx| {
            inp.set_text(&log_search, cx);
            inp.set_placeholder(
                if wide {
                    tr.logs_search_wide_placeholder
                } else {
                    tr.logs_search_compact_placeholder
                },
                cx,
            );
        });
        self.enable_oauth_cid_input.update(cx, |inp, cx| {
            inp.set_text(&en_cid, cx);
            inp.set_placeholder(tr.enable_oauth_cid_placeholder, cx);
        });
        self.enable_oauth_secret_input
            .update(cx, |inp, cx| inp.set_text(&en_sec, cx));
        self.new_client_cid_input.update(cx, |inp, cx| {
            inp.set_text(&nc_cid, cx);
            inp.set_placeholder(tr.modal_new_client_placeholder, cx);
        });
        self.new_client_secret_input
            .update(cx, |inp, cx| inp.set_text(&nc_sec, cx));
        self.settings_bind_input.update(cx, |inp, cx| {
            inp.set_text(&st_bind, cx);
            inp.set_placeholder(tr.settings_bind_placeholder, cx);
        });
        self.settings_bearer_input.update(cx, |inp, cx| {
            inp.set_text(&st_bearer, cx);
            inp.set_placeholder(tr.settings_bearer_placeholder, cx);
        });
        self.command_query_input.update(cx, |inp, cx| {
            inp.set_text(&cmd_q, cx);
            inp.set_placeholder(tr.palette_placeholder, cx);
        });
        self.join_uri_input.update(cx, |inp, cx| {
            inp.set_text(&jn_uri, cx);
            inp.set_placeholder(tr.nodes_join_uri_placeholder, cx);
        });
        self.join_alias_input.update(cx, |inp, cx| {
            inp.set_text(&jn_alias, cx);
            inp.set_placeholder(tr.nodes_join_alias_placeholder, cx);
        });
        self.node_alias_input.update(cx, |inp, cx| {
            inp.set_text(&node_alias_val, cx);
            inp.set_placeholder(tr.nodes_alias_input_placeholder, cx);
        });
        self.syncing_inputs = false;
    }

    pub(crate) fn prompt_workspace_directories(&mut self, for_modal: bool, cx: &mut Context<Self>) {
        let prompt_title = {
            let g = self.app.lock().expect("app lock");
            g.language.tr().dialog_pick_workspace_title.to_string()
        };
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: !for_modal,
            prompt: Some(prompt_title.into()),
        });
        self.picker_task = Some(cx.spawn(async move |view, cx| {
            let Ok(Ok(Some(paths))) = rx.await else {
                return;
            };
            let _ = view.update(cx, |this, cx| {
                this.handle_picked_workspace_paths(paths, for_modal, cx);
            });
        }));
    }

    fn handle_picked_workspace_paths(
        &mut self,
        paths: Vec<PathBuf>,
        for_modal: bool,
        cx: &mut Context<Self>,
    ) {
        if paths.is_empty() {
            return;
        }
        if for_modal {
            if let Some(first) = paths.into_iter().next() {
                let canon = clean_canonicalize(&first).unwrap_or(first);
                let display = canon.display().to_string();
                let auto_alias = default_workspace_alias(&canon);
                let placeholder = {
                    let mut g = self.app.lock().expect("app lock");
                    g.workspace_form.path_input = display.clone();
                    g.workspace_form.error = None;
                    g.language.fmt_alias_auto_placeholder(&auto_alias)
                };
                self.syncing_inputs = true;
                self.ws_path_input
                    .update(cx, |inp, cx| inp.set_text(&display, cx));
                self.ws_alias_input
                    .update(cx, |inp, cx| inp.set_placeholder(placeholder, cx));
                self.syncing_inputs = false;
                cx.notify();
            }
        } else {
            let mut g = self.app.lock().expect("app lock");
            if let Some(added_alias) = g.quick_add_workspace_folders(paths) {
                let msg = g.language.fmt_ws_added_toast(&added_alias);
                g.show_toast(msg);
            }
            drop(g);
            cx.notify();
        }
    }

    pub(crate) fn switch_language(&mut self, target: Language, wide: bool, cx: &mut Context<Self>) {
        {
            let mut g = self.app.lock().expect("app lock");
            g.set_language_internal(target);
        }
        self.sync_inputs_from_app(wide, cx);
        cx.notify();
    }

    pub(crate) fn toggle_language(&mut self, wide: bool, cx: &mut Context<Self>) {
        let next = self.app.lock().expect("app lock").language.toggle();
        self.switch_language(next, wide, cx);
    }

    pub(crate) fn toggle_appearance(&mut self, cx: &mut Context<Self>) {
        let is_dark = {
            let mut g = self.app.lock().expect("app lock");
            g.toggle_appearance_internal();
            g.is_dark
        };
        perch_ui::theme::set_theme(
            cx,
            if is_dark {
                ThemeId::WaldoDark
            } else {
                ThemeId::WaldoLight
            },
        );
        cx.notify();
    }

    pub(crate) fn trigger_copy_endpoint(&mut self, endpoint: String, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(endpoint));
        {
            let mut g = self.app.lock().expect("app lock");
            g.endpoint_copied_at = Some(Instant::now());
            let msg = g.language.tr().toast_endpoint_copied;
            g.show_toast(msg);
        }
        cx.notify();
        self.copy_feedback_task = Some(cx.spawn(async move |view, cx| {
            cx.background_executor()
                .timer(COPY_FEEDBACK_HOLD + Duration::from_millis(12))
                .await;
            let _ = view.update(cx, |this, cx| {
                let mut g = this.app.lock().expect("app lock");
                g.check_endpoint_copy_feedback();
                drop(g);
                cx.notify();
            });
        }));
    }

    pub(crate) fn open_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        {
            let mut g = self.app.lock().expect("app lock");
            g.command_query.clear();
            g.open_dialog(ActiveDialog::CommandPalette);
        }
        self.syncing_inputs = true;
        self.command_query_input.update(cx, |inp, cx| {
            inp.clear(cx);
            inp.focus(window);
        });
        self.syncing_inputs = false;
        cx.notify();
    }

    // =========================================================================
    // Focused OAuth 2.1 Pairing Airlock (100% Aligned to Design Sheet 02)
    // =========================================================================

    fn render_focused_consent(
        &mut self,
        wide: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let (
            pending,
            req_index,
            req_total,
            lang,
            security_mode,
            enabled_tools,
            blur_enabled,
            airlock_t,
            airlock_animating,
        ) = {
            let mut g = self.app.lock().expect("app lock");
            g.maybe_tick_pending_oauth_snapshot_internal();
            let Some((pending, req_index, req_total)) = g.should_show_focused_consent(wide) else {
                g.airlock_entrance
                    .step(None, DURATION_AIRLOCK, false, false);
                return None;
            };
            let animate_airlock = !is_reduced(cx);
            let (airlock_t, airlock_animating) = g.airlock_entrance.step(
                Some(&pending.nonce),
                DURATION_AIRLOCK,
                animate_airlock,
                true,
            );
            (
                pending,
                req_index,
                req_total,
                g.language,
                g.config.security.mode,
                g.enabled_tools.clone(),
                g.effective_window_blur_enabled(),
                airlock_t,
                airlock_animating,
            )
        };
        if airlock_animating {
            window.request_animation_frame();
        }

        // Dedicated Deep-Forest Security Airlock Palette
        let airlock_solid_bg = Color::hex(0x131c18);
        let airlock_bg = if blur_enabled {
            airlock_solid_bg.alpha(0.82)
        } else {
            airlock_solid_bg
        };
        let badge_bg = Color::hex(0x21332a);
        let badge_border = Color::hex(0x3a5547);
        let code_box_bg = Color::hex(0x1c2d24);
        let code_box_border = Color::hex(0x355042);
        let hairline = Color::hex(0x23332b);
        let text_primary = Color::hex(0xf2f7f4);
        let text_secondary = Color::hex(0x869a8e);
        let text_label = Color::hex(0x788d81);
        let eyebrow_green = Color::hex(0x88c59d);
        let countdown_amber = Color::hex(0xd9a75a);
        let reject_bg = Color::hex(0x16211c);
        let reject_hover = Color::hex(0x1e2d26);
        let reject_border = Color::hex(0x384e42);
        let approve_mint = Color::hex(0xd3ecce);
        let approve_hover = Color::hex(0xe1f4dd);
        let approve_fg = Color::hex(0x142c1d);
        let frame_border = Color::hex(0x283c31);
        let chrome_hairline = Color::hex(0x1d2c24);

        let tr = lang.tr();
        let host = Url::parse(&pending.redirect_uri)
            .ok()
            .and_then(|u| u.host_str().map(String::from))
            .unwrap_or_else(|| pending.redirect_uri.clone());
        let brand_name = client_brand_name(&pending.client_id, &pending.redirect_uri);
        let (headline_line1, headline_line2) = lang.fmt_airlock_headline(&brand_name);
        let nonce_later = pending.nonce.clone();
        let nonce_reject = pending.nonce.clone();
        let nonce_approve = pending.nonce.clone();
        let current_mode = lang.mode_short(security_mode);
        let (tools_line_1, tools_line_2) = format_enabled_tools_two_lines(&enabled_tools, lang);
        let code_chars: Vec<String> = pending
            .pairing_code
            .trim()
            .chars()
            .map(|c| c.to_string())
            .collect();
        let total_chars = code_chars.len();

        let maximized = window.is_maximized() || window.is_fullscreen();
        let client_decorated = matches!(
            window.window_decorations(),
            gpui::Decorations::Client { .. }
        );
        let show_custom_controls = uses_custom_window_controls(window);
        let macos_traffic_inset =
            macos_traffic_light_inset_active(cfg!(target_os = "macos"), window.is_fullscreen());
        let outer_corners = window_corner_radii(window, WINDOW_CORNER_RADIUS);
        let focused = window.is_window_active();
        let dark_t_theme = waldo_dark_theme();
        let rise_y = (1.0 - airlock_t) * 12.0;
        let body_alpha = lerp(0.32, 1.0, airlock_t);

        sync_native_window_chrome(
            window,
            &mut self.native_chrome_sync,
            true,
            blur_enabled,
            airlock_solid_bg,
            text_primary,
            frame_border,
        );

        let airlock_pl = if macos_traffic_inset {
            MACOS_TRAFFIC_LIGHT_CLEARANCE_X
        } else if show_custom_controls {
            14.0
        } else {
            18.0
        };
        let airlock_pr = if show_custom_controls { 9.0 } else { 18.0 };

        let root = apply_corners(
            div().size_full().flex().flex_col().bg(airlock_bg),
            outer_corners,
        )
        .overflow_hidden()
        .when(client_decorated && !maximized, |d| {
            d.border_1().border_color(frame_border.to_hsla())
        })
        // Sticky Airlock Titlebar
        .child(
            div()
                .w_full()
                .flex_none()
                .flex()
                .flex_col()
                .child(
                    div()
                        .id("airlock-titlebar")
                        .w_full()
                        .h(px(UNIFIED_HEADER_HEIGHT))
                        .pl(px(airlock_pl))
                        .pr(px(airlock_pr))
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .id("airlock-back-btn")
                                .flex_none()
                                .h(px(30.0))
                                .px(px(9.0))
                                .gap(px(5.0))
                                .rounded(px(8.0))
                                .flex()
                                .items_center()
                                .cursor_pointer()
                                .hover(|s| s.bg(Color::hex(0xffffff).alpha(0.06)))
                                .active(|s| s.bg(Color::hex(0xffffff).alpha(0.11)))
                                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                    cx.stop_propagation();
                                })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let mut g = this.app.lock().expect("app lock");
                                    g.inspecting_consent_nonce = None;
                                    g.dismissed_consent_nonce = Some(nonce_later.clone());
                                    drop(g);
                                    cx.notify();
                                }))
                                .child(svg_icon(IconName::ChevronLeft, 15.0, Color::hex(0xb9c9c0)))
                                .child(
                                    div()
                                        .text_size(px(13.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(Color::hex(0xc7d5cd).to_hsla())
                                        .child(tr.airlock_later),
                                ),
                        )
                        .child(
                            div()
                                .id("airlock-titlebar-drag")
                                .flex_1()
                                .h_full()
                                .window_control_area(WindowControlArea::Drag)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    |ev: &MouseDownEvent, window, _| {
                                        handle_custom_titlebar_mouse_down(ev, window);
                                    },
                                ),
                        )
                        .child(
                            div()
                                .flex_none()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                    cx.stop_propagation();
                                })
                                .child(
                                    div()
                                        .font_family("monospace")
                                        .text_size(px(10.5))
                                        .text_color(Color::hex(0x6d8275).to_hsla())
                                        .child(format!("REQUEST {req_index:02} / {req_total:02}")),
                                )
                                .child(
                                    div()
                                        .id("airlock-lang-btn")
                                        .min_w(px(28.0))
                                        .h(px(24.0))
                                        .px(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(Color::hex(0x1b2b23))
                                        .border_1()
                                        .border_color(Color::hex(0x314a3d).to_hsla())
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .cursor_pointer()
                                        .tooltip(text_tooltip(
                                            lang.fmt_language_tooltip(mod_shortcut_prefix()),
                                        ))
                                        .hover(|s| s.bg(Color::hex(0x25392f)))
                                        .active(|s| s.bg(Color::hex(0x2d463a)))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.toggle_language(wide, cx);
                                        }))
                                        .child(
                                            div()
                                                .font_family("monospace")
                                                .text_size(px(10.5))
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(Color::hex(0xcce2d5).to_hsla())
                                                .child(lang.topbar_badge()),
                                        ),
                                )
                                .when(show_custom_controls, |row| {
                                    row.child(div().w(px(1.0)).h(px(15.0)).bg(Color::hex(0x263a30)))
                                        .child(render_window_controls(
                                            &dark_t_theme,
                                            WindowChromeTone::Airlock,
                                            lang,
                                            focused,
                                            maximized,
                                            cx.listener(|this, _, window, cx| {
                                                this.handle_window_close_request(window, cx);
                                            }),
                                        ))
                                }),
                        ),
                )
                .child(div().w_full().h(px(1.0)).bg(chrome_hairline)),
        )
        // Scrollable Airlock Content
        .child(
            div()
                .id("airlock-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(
                    div()
                        .w_full()
                        .px(px(26.0))
                        .pt(px(18.0))
                        .pb(px(24.0))
                        .flex()
                        .justify_center()
                        .child(
                            div()
                                .relative()
                                .top(px(rise_y))
                                .opacity(body_alpha)
                                .w_full()
                                .max_w(px(472.0))
                                .flex()
                                .flex_col()
                                .gap(px(18.0))
                                // Key Squircle Emblem (52x52)
                                .child(
                                    div()
                                        .w(px(52.0))
                                        .h(px(52.0))
                                        .rounded(px(15.0))
                                        .bg(badge_bg)
                                        .border_1()
                                        .border_color(badge_border.to_hsla())
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .child(svg_icon(
                                            IconName::KeyDiagonal,
                                            23.0,
                                            Color::hex(0xa2d7b5),
                                        )),
                                )
                                // Eyebrow + 2-Line Bold Display Title + Calm Guidance
                                .child(
                                    div()
                                        .w_full()
                                        .flex()
                                        .flex_col()
                                        .gap(px(8.0))
                                        .child(
                                            div()
                                                .text_size(px(12.5))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(eyebrow_green.to_hsla())
                                                .child(tr.airlock_eyebrow),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .flex_col()
                                                .gap(px(2.0))
                                                .child(
                                                    div()
                                                        .text_size(px(27.0))
                                                        .line_height(px(35.0))
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(text_primary.to_hsla())
                                                        .child(headline_line1),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(27.0))
                                                        .line_height(px(35.0))
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(text_primary.to_hsla())
                                                        .child(headline_line2),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(13.0))
                                                .line_height(px(20.0))
                                                .text_color(text_secondary.to_hsla())
                                                .child(tr.airlock_guidance),
                                        ),
                                )
                                // Pairing Code Showcase Card
                                .child(
                                    div()
                                        .w_full()
                                        .px(px(20.0))
                                        .py(px(22.0))
                                        .gap(px(10.0))
                                        .rounded(px(18.0))
                                        .bg(code_box_bg)
                                        .border_1()
                                        .border_color(code_box_border.to_hsla())
                                        .flex()
                                        .flex_col()
                                        .items_center()
                                        .child(
                                            div()
                                                .text_size(px(12.0))
                                                .text_color(Color::hex(0x88a092).to_hsla())
                                                .child(tr.airlock_code_title),
                                        )
                                        .child(div().flex().items_center().gap(px(6.0)).children(
                                            code_chars.into_iter().enumerate().map(|(idx, ch)| {
                                                let char_t = KeyedEntrance::staggered(
                                                    airlock_t,
                                                    idx,
                                                    total_chars,
                                                );
                                                div()
                                                    .relative()
                                                    .top(px((1.0 - char_t) * 6.0))
                                                    .opacity(lerp(0.25, 1.0, char_t))
                                                    .font_family("monospace")
                                                    .text_size(px(31.0))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(text_primary.to_hsla())
                                                    .child(ch)
                                            }),
                                        ))
                                        .child(
                                            div()
                                                .text_size(px(11.5))
                                                .text_color(Color::hex(0x789082).to_hsla())
                                                .child(tr.airlock_code_warning),
                                        ),
                                )
                                // 4 Hairline-Divided Key-Value Metadata Rows
                                .child(
                                    div()
                                        .w_full()
                                        .pt(px(2.0))
                                        .flex()
                                        .flex_col()
                                        .child(div().w_full().h(px(1.0)).bg(hairline))
                                        .child(airlock_meta_row(
                                            tr.airlock_meta_client,
                                            &pending.client_id,
                                            true,
                                            text_label,
                                            text_primary,
                                        ))
                                        .child(div().w_full().h(px(1.0)).bg(hairline))
                                        .child(airlock_meta_row(
                                            tr.airlock_meta_callback,
                                            &host,
                                            false,
                                            text_label,
                                            text_primary,
                                        ))
                                        .child(div().w_full().h(px(1.0)).bg(hairline))
                                        .child(airlock_meta_row(
                                            tr.airlock_meta_permission,
                                            current_mode,
                                            false,
                                            text_label,
                                            text_primary,
                                        ))
                                        .child(div().w_full().h(px(1.0)).bg(hairline))
                                        .child(
                                            div()
                                                .w_full()
                                                .py(px(13.0))
                                                .gap(px(16.0))
                                                .flex()
                                                .justify_between()
                                                .items_start()
                                                .child(
                                                    div()
                                                        .text_size(px(12.5))
                                                        .text_color(text_label.to_hsla())
                                                        .child(tr.airlock_meta_tools),
                                                )
                                                .child(
                                                    div()
                                                        .flex()
                                                        .flex_col()
                                                        .gap(px(4.0))
                                                        .items_end()
                                                        .child(
                                                            div()
                                                                .font_family("monospace")
                                                                .text_size(px(12.5))
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .text_color(text_primary.to_hsla())
                                                                .child(tools_line_1),
                                                        )
                                                        .when_some(tools_line_2, |col, l2| {
                                                            col.child(
                                                                div()
                                                                    .font_family("monospace")
                                                                    .text_size(px(12.5))
                                                                    .font_weight(
                                                                        FontWeight::SEMIBOLD,
                                                                    )
                                                                    .text_color(
                                                                        text_primary.to_hsla(),
                                                                    )
                                                                    .child(l2),
                                                            )
                                                        }),
                                                ),
                                        )
                                        .child(div().w_full().h(px(1.0)).bg(hairline)),
                                )
                                // Countdown + Split Reject/Approve Action Row + Footer Notice
                                .child(
                                    div()
                                        .w_full()
                                        .pt(px(4.0))
                                        .gap(px(13.0))
                                        .flex()
                                        .flex_col()
                                        .items_center()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(7.0))
                                                .child(svg_icon(
                                                    IconName::Clock,
                                                    14.0,
                                                    countdown_amber,
                                                ))
                                                .child(
                                                    div()
                                                        .text_size(px(12.5))
                                                        .text_color(countdown_amber.to_hsla())
                                                        .child(lang.fmt_airlock_countdown(
                                                            pending.remaining_secs,
                                                        )),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .w_full()
                                                .flex()
                                                .gap(px(12.0))
                                                .child(
                                                    div()
                                                        .id("airlock-reject-btn")
                                                        .flex_1()
                                                        .h(px(48.0))
                                                        .rounded(px(14.0))
                                                        .bg(reject_bg)
                                                        .border_1()
                                                        .border_color(reject_border.to_hsla())
                                                        .flex()
                                                        .items_center()
                                                        .justify_center()
                                                        .cursor_pointer()
                                                        .hover(move |s| s.bg(reject_hover))
                                                        .active(|s| s.bg(Color::hex(0x25382f)))
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                let mut g = this
                                                                    .app
                                                                    .lock()
                                                                    .expect("app lock");
                                                                g.inspecting_consent_nonce = None;
                                                                if let Some(ref svc) = g.oauth {
                                                                    svc.reject_pending_consent(
                                                                        &nonce_reject,
                                                                    );
                                                                }
                                                                g.refresh_oauth_snapshot();
                                                                let msg = g
                                                                    .language
                                                                    .tr()
                                                                    .toast_oauth_rejected;
                                                                g.show_toast(msg);
                                                                drop(g);
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child(
                                                            div()
                                                                .text_size(px(14.0))
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .text_color(
                                                                    Color::hex(0xe6eee9).to_hsla(),
                                                                )
                                                                .child(tr.airlock_reject),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .id("airlock-approve-btn")
                                                        .flex_grow()
                                                        .flex_basis(px(72.0))
                                                        .h(px(48.0))
                                                        .rounded(px(14.0))
                                                        .bg(approve_mint)
                                                        .flex()
                                                        .items_center()
                                                        .justify_center()
                                                        .cursor_pointer()
                                                        .hover(move |s| s.bg(approve_hover))
                                                        .active(|s| s.bg(Color::hex(0xbfdfba)))
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                let mut g = this
                                                                    .app
                                                                    .lock()
                                                                    .expect("app lock");
                                                                g.inspecting_consent_nonce = None;
                                                                if let Some(ref svc) = g.oauth {
                                                                    svc.approve_pending_consent(
                                                                        &nonce_approve,
                                                                    );
                                                                }
                                                                g.refresh_oauth_snapshot();
                                                                let msg = g
                                                                    .language
                                                                    .tr()
                                                                    .toast_oauth_approved;
                                                                g.show_toast(msg);
                                                                drop(g);
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child(
                                                            div()
                                                                .text_size(px(14.0))
                                                                .font_weight(FontWeight::BOLD)
                                                                .text_color(approve_fg.to_hsla())
                                                                .child(tr.airlock_approve),
                                                        ),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.5))
                                                .text_color(
                                                    if security_mode == SecurityMode::Full {
                                                        countdown_amber.to_hsla()
                                                    } else {
                                                        Color::hex(0x687c70).to_hsla()
                                                    },
                                                )
                                                .child(if security_mode == SecurityMode::Full {
                                                    tr.airlock_full_mode_notice
                                                } else {
                                                    tr.airlock_safe_notice
                                                }),
                                        ),
                                ),
                        ),
                ),
        );

        Some(root.into_any_element())
    }

    // =========================================================================
    // Global Pending Consents & Software Update Banners
    // =========================================================================

    pub(crate) fn render_pending_consents_banner(
        &mut self,
        t: &Theme,
        wide: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let (snap, lang, mode_label, banner_t, banner_anim) = {
            let mut g = self.app.lock().expect("app lock");
            g.maybe_tick_pending_oauth_snapshot_internal();
            let Some(snap) = g.oauth_snapshot.clone() else {
                g.banner_entrance
                    .step(None, DURATION_STANDARD, false, false);
                return None;
            };
            if snap.pending_consents.is_empty() {
                g.banner_entrance
                    .step(None, DURATION_STANDARD, false, false);
                return None;
            }
            let first_nonce = snap.pending_consents[0].nonce.clone();
            let anim_on = !is_reduced(cx);
            let (bt, ba) =
                g.banner_entrance
                    .step(Some(&first_nonce), DURATION_STANDARD, anim_on, true);
            let lang = g.language;
            let mode_label = lang.mode_short(g.config.security.mode);
            (snap, lang, mode_label, bt, ba)
        };
        if banner_anim {
            window.request_animation_frame();
        }

        let tr = lang.tr();
        let banner_bg = theme_color(t, Color::hex(0xfbf1e0), Color::hex(0x2e251c));
        let banner_border = theme_color(t, Color::hex(0xe2c38e), Color::hex(0x5b452b));
        let key_box_bg = theme_color(t, Color::hex(0xf3dfbc), Color::hex(0x3f301e));
        let key_box_border = theme_color(t, Color::hex(0xdcba81), Color::hex(0x574229));
        let key_fg = theme_color(t, Color::hex(0x9e6218), Color::hex(0xebb055));
        let sub_fg = theme_color(t, Color::hex(0x786043), Color::hex(0xb9a68f));
        let reject_bg = theme_color(t, Color::hex(0xf5e7ce), Color::hex(0x282018));
        let reject_hover = reject_bg.mix(Color::hex(0xffffff), 0.06);
        let reject_border = theme_color(t, Color::hex(0xd6b57f), Color::hex(0x57442f));
        let reject_fg = theme_color(t, Color::hex(0x47341d), Color::hex(0xe6dcd0));
        let is_dark = t.is_dark();

        let cards: Vec<AnyElement> = snap
            .pending_consents
            .iter()
            .enumerate()
            .map(|(idx, pending)| {
                let brand = client_brand_name(&pending.client_id, &pending.redirect_uri);
                let nonce_rej = pending.nonce.clone();
                let nonce_app = pending.nonce.clone();

                let card = if wide {
                    div()
                        .w_full()
                        .px(px(18.0))
                        .py(px(14.0))
                        .rounded(px(14.0))
                        .bg(banner_bg)
                        .border_1()
                        .border_color(banner_border.to_hsla())
                        .flex()
                        .justify_between()
                        .items_center()
                        .gap(px(16.0))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .items_center()
                                .gap(px(14.0))
                                .child(
                                    div()
                                        .w(px(40.0))
                                        .h(px(40.0))
                                        .flex_none()
                                        .rounded(px(10.0))
                                        .bg(key_box_bg)
                                        .border_1()
                                        .border_color(key_box_border.to_hsla())
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .child(svg_icon(IconName::KeyDiagonal, 18.0, key_fg)),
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
                                                .child(
                                                    div()
                                                        .text_size(px(14.0))
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(t.text.to_hsla())
                                                        .child(
                                                            lang.fmt_pending_banner_title(&brand),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .w(px(7.0))
                                                        .h(px(7.0))
                                                        .rounded_full()
                                                        .bg(key_fg),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .flex_wrap()
                                                .child(
                                                    div()
                                                        .text_size(px(12.0))
                                                        .text_color(sub_fg.to_hsla())
                                                        .child(tr.banner_verify_code_prefix),
                                                )
                                                .child(
                                                    div()
                                                        .font_family("monospace")
                                                        .text_size(px(12.0))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(key_fg.to_hsla())
                                                        .child(pending.pairing_code.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(12.0))
                                                        .text_color(sub_fg.to_hsla())
                                                        .child(
                                                            lang.fmt_pending_banner_wide_suffix(
                                                                mode_label,
                                                                pending.remaining_secs,
                                                            ),
                                                        ),
                                                ),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(10.0))
                                .child(render_custom_button(
                                    ("banner-rej", idx),
                                    is_dark,
                                    tr.airlock_reject,
                                    None,
                                    None,
                                    36.0,
                                    16.0,
                                    9.0,
                                    reject_bg,
                                    reject_hover,
                                    Some(reject_border),
                                    reject_fg,
                                    12.5,
                                    false,
                                    false,
                                    cx.listener(move |this, _, _, cx| {
                                        let mut g = this.app.lock().expect("app lock");
                                        if let Some(ref svc) = g.oauth {
                                            svc.reject_pending_consent(&nonce_rej);
                                        }
                                        g.refresh_oauth_snapshot();
                                        let msg = g.language.tr().toast_oauth_rejected;
                                        g.show_toast(msg);
                                        drop(g);
                                        cx.notify();
                                    }),
                                ))
                                .child(render_custom_button(
                                    ("banner-app", idx),
                                    is_dark,
                                    tr.banner_verify_and_approve,
                                    None,
                                    Some(IconName::ArrowRight),
                                    36.0,
                                    16.0,
                                    9.0,
                                    t.accent,
                                    t.accent_hover,
                                    None,
                                    t.on_accent,
                                    12.5,
                                    true,
                                    false,
                                    cx.listener(move |this, _, _, cx| {
                                        let mut g = this.app.lock().expect("app lock");
                                        g.dismissed_consent_nonce = None;
                                        g.inspecting_consent_nonce = Some(nonce_app.clone());
                                        drop(g);
                                        cx.notify();
                                    }),
                                )),
                        )
                } else {
                    div()
                        .w_full()
                        .px(px(18.0))
                        .py(px(14.0))
                        .rounded(px(14.0))
                        .bg(banner_bg)
                        .border_1()
                        .border_color(banner_border.to_hsla())
                        .flex()
                        .flex_col()
                        .gap(px(10.0))
                        .child(
                            div()
                                .w_full()
                                .flex()
                                .items_center()
                                .gap(px(12.0))
                                .child(
                                    div()
                                        .w(px(36.0))
                                        .h(px(36.0))
                                        .flex_none()
                                        .rounded(px(10.0))
                                        .bg(key_box_bg)
                                        .border_1()
                                        .border_color(key_box_border.to_hsla())
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .child(svg_icon(IconName::KeyDiagonal, 16.0, key_fg)),
                                )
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
                                                .gap(px(6.0))
                                                .child(
                                                    div()
                                                        .text_size(px(13.5))
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(t.text.to_hsla())
                                                        .child(
                                                            lang.fmt_pending_banner_title(&brand),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .w(px(6.0))
                                                        .h(px(6.0))
                                                        .rounded_full()
                                                        .bg(key_fg),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(12.0))
                                                .text_color(sub_fg.to_hsla())
                                                .child(lang.fmt_pending_banner_compact_meta(
                                                    &pending.pairing_code,
                                                    pending.remaining_secs,
                                                )),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .w_full()
                                .flex()
                                .justify_end()
                                .gap(px(8.0))
                                .child(render_custom_button(
                                    ("cbanner-rej", idx),
                                    is_dark,
                                    tr.airlock_reject,
                                    None,
                                    None,
                                    34.0,
                                    14.0,
                                    9.0,
                                    reject_bg,
                                    reject_hover,
                                    Some(reject_border),
                                    reject_fg,
                                    12.0,
                                    false,
                                    false,
                                    cx.listener(move |this, _, _, cx| {
                                        let mut g = this.app.lock().expect("app lock");
                                        if let Some(ref svc) = g.oauth {
                                            svc.reject_pending_consent(&nonce_rej);
                                        }
                                        g.refresh_oauth_snapshot();
                                        let msg = g.language.tr().toast_oauth_rejected;
                                        g.show_toast(msg);
                                        drop(g);
                                        cx.notify();
                                    }),
                                ))
                                .child(render_custom_button(
                                    ("cbanner-app", idx),
                                    is_dark,
                                    tr.banner_verify_and_approve,
                                    None,
                                    Some(IconName::ArrowRight),
                                    34.0,
                                    14.0,
                                    9.0,
                                    t.accent,
                                    t.accent_hover,
                                    None,
                                    t.on_accent,
                                    12.0,
                                    true,
                                    false,
                                    cx.listener(move |this, _, _, cx| {
                                        let mut g = this.app.lock().expect("app lock");
                                        g.dismissed_consent_nonce = None;
                                        g.inspecting_consent_nonce = Some(nonce_app.clone());
                                        drop(g);
                                        cx.notify();
                                    }),
                                )),
                        )
                };
                card.into_any_element()
            })
            .collect();

        Some(
            div()
                .relative()
                .top(px(-(1.0 - banner_t) * 8.0))
                .opacity(lerp(0.35, 1.0, banner_t))
                .w_full()
                .flex()
                .flex_col()
                .gap(px(10.0))
                .children(cards)
                .into_any_element(),
        )
    }

    pub(crate) fn render_update_prompt_banner(
        &mut self,
        t: &Theme,
        wide: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let (prompt, lang, restarting, banner_t, banner_anim) = {
            let mut g = self.app.lock().expect("app lock");
            if g.active_tab == NavTab::Settings || !g.update_ui.prompt_open {
                g.update_banner_entrance
                    .step(None, DURATION_STANDARD, false, false);
                return None;
            }
            let Some(prompt) = update_prompt_content(
                g.update_ui.snapshot.as_ref(),
                g.ui_state.skipped_update_version.as_deref(),
            ) else {
                g.update_banner_entrance
                    .step(None, DURATION_STANDARD, false, false);
                return None;
            };
            let key = format!(
                "{}:{}",
                prompt.version,
                if prompt.ready_to_restart {
                    "ready"
                } else {
                    "avail"
                }
            );
            let anim_on = !is_reduced(cx);
            let (bt, ba) =
                g.update_banner_entrance
                    .step(Some(&key), DURATION_STANDARD, anim_on, true);
            (prompt, g.language, g.update_ui.restarting, bt, ba)
        };
        if banner_anim {
            window.request_animation_frame();
        }

        let tr = lang.tr();
        let banner_bg = theme_color(t, Color::hex(0xeaf3e9), Color::hex(0x182b25));
        let banner_border = theme_color(t, Color::hex(0xa8c8a9), Color::hex(0x2f584b));
        let icon_box_bg = theme_color(t, Color::hex(0xd6e8d4), Color::hex(0x203b32));
        let icon_box_border = theme_color(t, Color::hex(0x9bc09d), Color::hex(0x366556));
        let accent_fg = theme_color(t, Color::hex(0x235431), Color::hex(0x7be0b9));
        let sub_fg = theme_color(t, Color::hex(0x4c6150), Color::hex(0x9cb5ae));
        let sec_bg = theme_color(t, Color::hex(0xdfece0), Color::hex(0x152520));
        let sec_hover = sec_bg.mix(Color::hex(0xffffff), 0.06);
        let sec_border = theme_color(t, Color::hex(0xa6c5a7), Color::hex(0x2d5347));
        let sec_fg = theme_color(t, Color::hex(0x233b29), Color::hex(0xdbeee7));

        let title = lang.fmt_update_banner_title(&prompt.version, prompt.ready_to_restart);
        let detail = lang.fmt_update_banner_detail(
            &prompt.current_version,
            &prompt.version,
            prompt.ready_to_restart,
            prompt.can_install_in_app,
        );
        let skip_ver = prompt.version.clone();
        let is_dark = t.is_dark();
        let (btn_h, btn_px, btn_px_cta, btn_r, btn_fs) = if wide {
            (32.0, 12.0, 14.0, 8.5, 12.0)
        } else {
            (30.0, 11.0, 13.0, 8.0, 11.5)
        };

        let actions_row = div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .child(render_custom_button(
                "upd-banner-later",
                is_dark,
                tr.update_btn_later,
                None,
                None,
                btn_h,
                btn_px,
                btn_r,
                sec_bg,
                sec_hover,
                Some(sec_border),
                sec_fg,
                btn_fs,
                false,
                false,
                cx.listener(|this, _, _, cx| {
                    this.app.lock().expect("app lock").update_ui.prompt_open = false;
                    cx.notify();
                }),
            ))
            .when(!prompt.ready_to_restart, |row| {
                row.child(render_custom_button(
                    "upd-banner-skip",
                    is_dark,
                    tr.update_btn_skip_version,
                    None,
                    None,
                    btn_h,
                    btn_px,
                    btn_r,
                    sec_bg,
                    sec_hover,
                    Some(sec_border),
                    sec_fg,
                    btn_fs,
                    false,
                    false,
                    cx.listener(move |this, _, _, cx| {
                        let mut g = this.app.lock().expect("app lock");
                        g.ui_state.skipped_update_version = Some(skip_ver.clone());
                        g.update_ui.prompt_open = false;
                        g.flush_ui_state();
                        drop(g);
                        cx.notify();
                    }),
                ))
            })
            .child(if prompt.ready_to_restart {
                render_custom_button(
                    "upd-banner-restart",
                    is_dark,
                    if restarting {
                        tr.update_btn_restarting
                    } else {
                        tr.update_btn_restart_now
                    },
                    Some(IconName::Refresh),
                    None,
                    btn_h,
                    btn_px_cta,
                    btn_r,
                    t.accent,
                    t.accent_hover,
                    None,
                    t.on_accent,
                    btn_fs,
                    true,
                    restarting,
                    cx.listener(|this, _, _, cx| {
                        this.app.lock().expect("app lock").start_update_restart();
                        cx.notify();
                    }),
                )
                .into_any_element()
            } else if prompt.can_install_in_app {
                render_custom_button(
                    "upd-banner-install",
                    is_dark,
                    tr.update_btn_install,
                    None,
                    wide.then_some(IconName::ArrowRight),
                    btn_h,
                    btn_px_cta,
                    btn_r,
                    t.accent,
                    t.accent_hover,
                    None,
                    t.on_accent,
                    btn_fs,
                    true,
                    false,
                    cx.listener(move |this, _, _, cx| {
                        {
                            let mut g = this.app.lock().expect("app lock");
                            g.sync_settings_draft();
                            g.active_tab = NavTab::Settings;
                            g.start_update_install();
                        }
                        this.sync_inputs_from_app(wide, cx);
                        cx.notify();
                    }),
                )
                .into_any_element()
            } else {
                render_custom_button(
                    "upd-banner-releases",
                    is_dark,
                    tr.update_btn_open_releases,
                    None,
                    wide.then_some(IconName::ArrowRight),
                    btn_h,
                    btn_px_cta,
                    btn_r,
                    t.accent,
                    t.accent_hover,
                    None,
                    t.on_accent,
                    btn_fs,
                    true,
                    false,
                    cx.listener(|this, _, _, cx| {
                        this.app.lock().expect("app lock").update_ui.prompt_open = false;
                        let _ = open_releases_page();
                        cx.notify();
                    }),
                )
                .into_any_element()
            });

        let inner = if wide {
            div()
                .w_full()
                .flex()
                .justify_between()
                .items_center()
                .gap(px(16.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .gap(px(14.0))
                        .child(
                            div()
                                .w(px(38.0))
                                .h(px(38.0))
                                .flex_none()
                                .rounded(px(10.0))
                                .bg(icon_box_bg)
                                .border_1()
                                .border_color(icon_box_border.to_hsla())
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(svg_icon(IconName::Refresh, 17.0, accent_fg)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap(px(3.0))
                                .child(
                                    div()
                                        .text_size(px(13.5))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(t.text.to_hsla())
                                        .child(title),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(sub_fg.to_hsla())
                                        .child(detail),
                                ),
                        ),
                )
                .child(actions_row)
        } else {
            div()
                .w_full()
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(
                    div()
                        .w_full()
                        .flex()
                        .items_center()
                        .gap(px(11.0))
                        .child(
                            div()
                                .w(px(34.0))
                                .h(px(34.0))
                                .flex_none()
                                .rounded(px(9.0))
                                .bg(icon_box_bg)
                                .border_1()
                                .border_color(icon_box_border.to_hsla())
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(svg_icon(IconName::Refresh, 15.0, accent_fg)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .text_size(px(13.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(t.text.to_hsla())
                                        .child(title),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(sub_fg.to_hsla())
                                        .child(detail),
                                ),
                        ),
                )
                .child(div().w_full().flex().justify_end().child(actions_row))
        };

        Some(
            div()
                .relative()
                .top(px(-(1.0 - banner_t) * 8.0))
                .opacity(lerp(0.35, 1.0, banner_t))
                .w_full()
                .px(px(18.0))
                .py(px(14.0))
                .rounded(px(14.0))
                .bg(banner_bg)
                .border_1()
                .border_color(banner_border.to_hsla())
                .child(inner)
                .into_any_element(),
        )
    }

    fn render_top_update_pill(
        &self,
        t: &Theme,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let (badge, lang) = {
            let g = self.app.lock().expect("app lock");
            (g.header_update_badge()?, g.language)
        };
        let is_in_progress = matches!(badge, UpdateBadgeState::InProgress { .. });
        let (label, bg, hover_bg, border_c, fg) = match badge {
            UpdateBadgeState::ReadyToRestart { version } => (
                lang.fmt_update_top_badge_ready(&version),
                theme_color(t, Color::hex(0xd8ecd7), Color::hex(0x1b3b30)),
                theme_color(t, Color::hex(0xcbe4ca), Color::hex(0x22493b)),
                theme_color(t, Color::hex(0x95be96), Color::hex(0x366c58)),
                theme_color(t, Color::hex(0x1e502b), Color::hex(0x88e8c3)),
            ),
            UpdateBadgeState::InProgress { phase, percent } => (
                lang.fmt_update_top_badge_progress(
                    percent,
                    phase == UpdatePhase::Installing || phase == UpdatePhase::Verifying,
                ),
                theme_color(t, Color::hex(0xe4efe3), Color::hex(0x182f29)),
                theme_color(t, Color::hex(0xd9e8d8), Color::hex(0x1f3b34)),
                theme_color(t, Color::hex(0xaac7aa), Color::hex(0x315b4f)),
                theme_color(t, Color::hex(0x285634), Color::hex(0x7adbb5)),
            ),
            UpdateBadgeState::Available { version } => (
                lang.fmt_update_top_badge_available(&version),
                theme_color(t, Color::hex(0xf6ead3), Color::hex(0x312618)),
                theme_color(t, Color::hex(0xefe0c3), Color::hex(0x3c2e1d)),
                theme_color(t, Color::hex(0xd8b881), Color::hex(0x5c4629)),
                theme_color(t, Color::hex(0x895313), Color::hex(0xebb057)),
            ),
        };
        let radius = if compact { 15.0 } else { 8.0 };
        let press_bg = bg.mix(Color::hex(0x000000), 0.12);
        let wide = !compact;

        Some(
            div()
                .id("top-update-pill")
                .h(px(30.0))
                .px(px(10.0))
                .gap(px(6.0))
                .rounded(px(radius))
                .bg(bg)
                .border_1()
                .border_color(border_c.to_hsla())
                .flex()
                .items_center()
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .active(move |s| s.bg(press_bg))
                .on_click(cx.listener(move |this, _, _, cx| {
                    {
                        let mut g = this.app.lock().expect("app lock");
                        g.sync_settings_draft();
                        g.active_tab = NavTab::Settings;
                    }
                    this.sync_inputs_from_app(wide, cx);
                    cx.notify();
                }))
                .child(if is_in_progress {
                    spinning_icon(
                        "top-update-pill-spin",
                        true,
                        IconName::Refresh.path(),
                        12.5,
                        fg,
                    )
                    .into_any_element()
                } else {
                    svg_icon(IconName::Refresh, 12.5, fg).into_any_element()
                })
                .child(
                    div()
                        .text_size(px(11.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(fg.to_hsla())
                        .whitespace_nowrap()
                        .child(label),
                )
                .into_any_element(),
        )
    }

    // =========================================================================
    // Wide Left Sidebar & Top Chrome + Compact Top Chrome & Subnav
    // =========================================================================

    fn render_sidebar(
        &self,
        t: &Theme,
        blur_enabled: bool,
        pulse: Option<f32>,
        inner_corners: Corners<Pixels>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (
            lang,
            active_tab,
            pending_count,
            nodes_airlock_count,
            settings_badge,
            server_status,
            bind,
        ) = {
            let g = self.app.lock().expect("app lock");
            let pending = g
                .oauth_snapshot
                .as_ref()
                .map(|s| s.pending_consents.len())
                .unwrap_or(0);
            let node_airlocks = g.total_nodes_tab_pending_count();
            (
                g.language,
                g.active_tab,
                pending,
                node_airlocks,
                g.settings_update_nav_badge(),
                g.server_status.clone(),
                g.config.server.bind.clone(),
            )
        };
        let tr = lang.tr();
        let is_running = matches!(server_status, ServerStatus::Running { .. });
        let nav_solid_bg = theme_color(t, Color::hex(0xecefe7), Color::hex(0x14191f));
        let nav_bg = if blur_enabled {
            nav_solid_bg.alpha(if t.is_dark() { 0.72 } else { 0.76 })
        } else {
            nav_solid_bg
        };
        let nav_divider = theme_color(t, Color::hex(0xdce1d6), Color::hex(0x232b33))
            .alpha(if blur_enabled { 0.75 } else { 1.0 });
        let status_card_solid = theme_color(t, Color::hex(0xf7f8f4), Color::hex(0x171f26));
        let status_card_bg = if blur_enabled {
            status_card_solid.alpha(if t.is_dark() { 0.80 } else { 0.84 })
        } else {
            status_card_solid
        };
        let status_card_border = theme_color(t, Color::hex(0xd6ded0), Color::hex(0x25313a));

        let active_nav_idx = match active_tab {
            NavTab::Status => 0,
            NavTab::Workspaces => 1,
            NavTab::Nodes => 2,
            NavTab::Logs => 3,
            NavTab::OAuth => 4,
            NavTab::Settings => 5,
        };

        let nav_items = vec![
            render_sidebar_nav_item(
                t,
                "nav_status",
                tr.nav_overview,
                IconName::Home,
                active_tab == NavTab::Status,
                None,
                cx.listener(|this, _, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::Status;
                    cx.notify();
                }),
            ),
            render_sidebar_nav_item(
                t,
                "nav_workspaces",
                tr.nav_workspaces,
                IconName::Folders,
                active_tab == NavTab::Workspaces,
                None,
                cx.listener(|this, _, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::Workspaces;
                    cx.notify();
                }),
            ),
            render_sidebar_nav_item(
                t,
                "nav_nodes",
                tr.nav_nodes,
                IconName::Flow,
                active_tab == NavTab::Nodes,
                (nodes_airlock_count > 0).then_some(nodes_airlock_count),
                cx.listener(|this, _, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::Nodes;
                    cx.notify();
                }),
            ),
            render_sidebar_nav_item(
                t,
                "nav_logs",
                tr.nav_logs,
                IconName::Pulse,
                active_tab == NavTab::Logs,
                None,
                cx.listener(|this, _, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::Logs;
                    cx.notify();
                }),
            ),
            render_sidebar_nav_item(
                t,
                "nav_oauth",
                tr.nav_oauth,
                IconName::KeyDiagonal,
                active_tab == NavTab::OAuth,
                (pending_count > 0).then_some(pending_count),
                cx.listener(|this, _, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::OAuth;
                    cx.notify();
                }),
            ),
            render_sidebar_nav_item(
                t,
                "nav_settings",
                tr.nav_settings,
                IconName::Settings,
                active_tab == NavTab::Settings,
                settings_badge,
                cx.listener(|this, _, _, cx| {
                    {
                        let mut g = this.app.lock().expect("app lock");
                        g.sync_settings_draft();
                        g.active_tab = NavTab::Settings;
                    }
                    this.sync_inputs_from_app(true, cx);
                    cx.notify();
                }),
            ),
        ];

        let dot_color = match server_status {
            ServerStatus::Running { .. } => t.success,
            ServerStatus::Error(_) => t.warning,
            ServerStatus::Stopped => t.muted,
        };
        let status_label = match server_status {
            ServerStatus::Running { .. } => tr.sidebar_running,
            ServerStatus::Error(_) => tr.sidebar_needs_setup,
            ServerStatus::Stopped => tr.sidebar_paused,
        };

        let macos_traffic_inset =
            macos_traffic_light_inset_active(cfg!(target_os = "macos"), window.is_fullscreen());
        let sidebar_pt = if macos_traffic_inset { 2.0 } else { 12.0 };
        let brand_pb = if macos_traffic_inset { 10.0 } else { 14.0 };
        let brand_logo_side = if macos_traffic_inset { 34.0 } else { 36.0 };

        div()
            .h_full()
            .flex_none()
            .flex()
            .child(
                div()
                    .w(px(SIDEBAR_WIDTH as f32))
                    .h_full()
                    .rounded_tl(inner_corners.top_left)
                    .rounded_bl(inner_corners.bottom_left)
                    .bg(nav_bg)
                    .flex()
                    .flex_col()
                    // Dedicated 44px macOS Traffic-Light Header Zone (1:1 aligned with `wide-top-chrome`)
                    .when(macos_traffic_inset, |col| {
                        col.child(
                            div()
                                .id("sidebar-macos-traffic-drag")
                                .w_full()
                                .h(px(UNIFIED_HEADER_HEIGHT))
                                .flex_none()
                                .window_control_area(WindowControlArea::Drag)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    |ev: &MouseDownEvent, window, _| {
                                        handle_custom_titlebar_mouse_down(ev, window);
                                    },
                                ),
                        )
                    })
                    .child(
                        div()
                            .w_full()
                            .flex_1()
                            .min_h_0()
                            .px(px(14.0))
                            .pt(px(sidebar_pt))
                            .pb(px(18.0))
                            .gap(px(8.0))
                            .flex()
                            .flex_col()
                            // Draggable Brand Lockup
                            .child(
                                div()
                                    .id("sidebar-brand-drag")
                                    .w_full()
                                    .pl(px(6.0))
                                    .pr(px(2.0))
                                    .pt(px(4.0))
                                    .pb(px(brand_pb))
                                    .gap(px(11.0))
                                    .flex()
                                    .items_center()
                                    .window_control_area(WindowControlArea::Drag)
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        |ev: &MouseDownEvent, window, _| {
                                            handle_custom_titlebar_mouse_down(ev, window);
                                        },
                                    )
                                    .child(render_waldo_logo(brand_logo_side))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(px(2.0))
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .text_size(px(16.5))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(t.text.to_hsla())
                                                    .whitespace_nowrap()
                                                    .child("Waldo"),
                                            )
                                            .child(
                                                div()
                                                    .font_family("monospace")
                                                    .text_size(px(9.5))
                                                    .text_color(t.muted.to_hsla())
                                                    .whitespace_nowrap()
                                                    .child("LOCAL MCP GATEWAY"),
                                            ),
                                    ),
                            )
                            // Uppercase Group Eyebrow
                            .child(
                                div()
                                    .w_full()
                                    .px(px(8.0))
                                    .pb(px(4.0))
                                    .font_family("monospace")
                                    .text_size(px(10.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(
                                        theme_color(t, Color::hex(0x748175), Color::hex(0x63747d))
                                            .to_hsla(),
                                    )
                                    .child("WORKSPACE"),
                            )
                            // 6 Gliding Navigation Items
                            .child(render_sidebar_nav_track(t, active_nav_idx, nav_items))
                            .child(div().flex_1())
                            // Bottom Server Status Card
                            .child(
                                div()
                                    .w_full()
                                    .px(px(14.0))
                                    .py(px(12.0))
                                    .gap(px(6.0))
                                    .rounded(px(12.0))
                                    .bg(status_card_bg)
                                    .border_1()
                                    .border_color(status_card_border.to_hsla())
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .w_full()
                                            .gap(px(8.0))
                                            .flex()
                                            .items_center()
                                            .child(render_status_dot(dot_color, pulse, is_running))
                                            .child(
                                                div()
                                                    .text_size(px(12.5))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(t.text.to_hsla())
                                                    .truncate()
                                                    .child(status_label),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .pl(px(16.0))
                                            .font_family("monospace")
                                            .text_size(px(11.5))
                                            .text_color(t.muted.to_hsla())
                                            .truncate()
                                            .child(bind),
                                    ),
                            )
                            // Version Footer
                            .child(
                                div()
                                    .w_full()
                                    .px(px(6.0))
                                    .pt(px(6.0))
                                    .font_family("monospace")
                                    .text_size(px(9.5))
                                    .text_color(
                                        theme_color(t, Color::hex(0x7c887d), Color::hex(0x566670))
                                            .to_hsla(),
                                    )
                                    .child(format!("WALDO {}", env!("CARGO_PKG_VERSION"))),
                            ),
                    ),
            )
            // 1px Right Vertical Sidebar Divider
            .child(div().w(px(1.0)).h_full().bg(nav_divider))
    }

    fn render_wide_top_chrome(
        &self,
        t: &Theme,
        pulse: Option<f32>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (lang, is_dark, server_status, bind, security_mode) = {
            let g = self.app.lock().expect("app lock");
            (
                g.language,
                g.is_dark,
                g.server_status.clone(),
                g.config.server.bind.clone(),
                g.config.security.mode,
            )
        };
        let tr = lang.tr();
        let bind_label = match server_status {
            ServerStatus::Running { .. } => bind,
            ServerStatus::Error(_) => lang.fmt_top_bind_status(&bind, true),
            ServerStatus::Stopped => lang.fmt_top_bind_status(&bind, false),
        };
        let mode_label = lang.mode_short(security_mode);
        let is_running_top = matches!(server_status, ServerStatus::Running { .. });
        let dot_color = match server_status {
            ServerStatus::Running { .. } => t.success,
            ServerStatus::Error(_) => t.warning,
            ServerStatus::Stopped => t.muted,
        };
        let hairline = theme_color(t, Color::hex(0xe3e8de), Color::hex(0x202a32));
        let divider_c = theme_color(t, Color::hex(0xd4dcd0), Color::hex(0x28353e));
        let ctrl_bg = theme_color(t, Color::hex(0xeef1ea), Color::hex(0x192229));
        let ctrl_hover = theme_color(t, Color::hex(0xe4e9df), Color::hex(0x202b34));
        let ctrl_border = theme_color(t, Color::hex(0xd3dcd0), Color::hex(0x2a3740));
        let kbd_bg = theme_color(t, Color::hex(0xe1e6dc), Color::hex(0x222d36));
        let kbd_border = theme_color(t, Color::hex(0xc5cec0), Color::hex(0x33424d));
        let muted = t.secondary;
        let focused = window.is_window_active();
        let maximized = window.is_maximized() || window.is_fullscreen();
        let show_custom_controls = uses_custom_window_controls(window);
        let wide_pr = if show_custom_controls { 9.0 } else { 28.0 };

        div()
            .w_full()
            .flex_none()
            .flex()
            .flex_col()
            .child(
                div()
                    .id("wide-top-chrome")
                    .w_full()
                    .h(px(UNIFIED_HEADER_HEIGHT))
                    .pl(px(28.0))
                    .pr(px(wide_pr))
                    .gap(px(12.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .id("wide-top-chrome-drag")
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .window_control_area(WindowControlArea::Drag)
                            .on_mouse_down(MouseButton::Left, |ev: &MouseDownEvent, window, _| {
                                handle_custom_titlebar_mouse_down(ev, window);
                            })
                            .child(render_status_dot(dot_color, pulse, is_running_top))
                            .child(
                                div()
                                    .font_family("monospace")
                                    .text_size(px(11.5))
                                    .text_color(t.muted.to_hsla())
                                    .child(bind_label),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(t.muted.alpha(0.55).to_hsla())
                                    .child("·"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.text.alpha(0.82).to_hsla())
                                    .child(mode_label),
                            ),
                    )
                    .child(
                        div()
                            .flex_none()
                            .flex()
                            .items_center()
                            .gap(px(7.0))
                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                cx.stop_propagation();
                            })
                            .when_some(self.render_top_update_pill(t, false, cx), |row, pill| {
                                row.child(pill)
                            })
                            // Command Palette Search Trigger
                            .child(
                                div()
                                    .id("wide-palette-trigger")
                                    .w(px(204.0))
                                    .h(px(30.0))
                                    .px(px(10.0))
                                    .rounded(px(8.0))
                                    .bg(ctrl_bg)
                                    .border_1()
                                    .border_color(ctrl_border.to_hsla())
                                    .flex()
                                    .justify_between()
                                    .items_center()
                                    .cursor_pointer()
                                    .hover(move |s| s.bg(ctrl_hover))
                                    .active(move |s| s.bg(muted))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.open_command_palette(window, cx);
                                    }))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(7.0))
                                            .child(svg_icon(IconName::Search, 13.0, t.muted))
                                            .child(
                                                div()
                                                    .text_size(px(12.0))
                                                    .text_color(t.muted.to_hsla())
                                                    .child(tr.top_search_placeholder),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .px(px(5.0))
                                            .py(px(2.0))
                                            .gap(px(3.0))
                                            .rounded(px(4.0))
                                            .bg(kbd_bg)
                                            .border_1()
                                            .border_color(kbd_border.to_hsla())
                                            .flex()
                                            .items_center()
                                            .child(svg_icon(IconName::CmdClover, 9.0, t.muted))
                                            .child(
                                                div()
                                                    .font_family("monospace")
                                                    .text_size(px(9.5))
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(t.muted.to_hsla())
                                                    .child("K"),
                                            ),
                                    ),
                            )
                            // Language Toggle Button
                            .child(
                                div()
                                    .id("wide-lang-btn")
                                    .min_w(px(32.0))
                                    .h(px(30.0))
                                    .px(px(7.0))
                                    .rounded(px(8.0))
                                    .bg(ctrl_bg)
                                    .border_1()
                                    .border_color(ctrl_border.to_hsla())
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .tooltip(text_tooltip(
                                        lang.fmt_language_tooltip(mod_shortcut_prefix()),
                                    ))
                                    .hover(move |s| s.bg(ctrl_hover))
                                    .active(move |s| s.bg(muted))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_language(true, cx);
                                    }))
                                    .child(
                                        div()
                                            .font_family("monospace")
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.muted.to_hsla())
                                            .child(lang.topbar_badge()),
                                    ),
                            )
                            // Theme Toggle Button
                            .child(
                                div()
                                    .id("wide-theme-btn")
                                    .w(px(30.0))
                                    .h(px(30.0))
                                    .rounded(px(8.0))
                                    .bg(ctrl_bg)
                                    .border_1()
                                    .border_color(ctrl_border.to_hsla())
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .tooltip(text_tooltip(
                                        lang.fmt_theme_tooltip(mod_shortcut_prefix()),
                                    ))
                                    .hover(move |s| s.bg(ctrl_hover))
                                    .active(move |s| s.bg(muted))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_appearance(cx);
                                    }))
                                    .child(svg_icon(
                                        if is_dark {
                                            IconName::Sun
                                        } else {
                                            IconName::Moon
                                        },
                                        14.0,
                                        t.muted,
                                    )),
                            )
                            .when(show_custom_controls, |row| {
                                row.child(
                                    div()
                                        .px(px(3.0))
                                        .flex()
                                        .items_center()
                                        .child(div().w(px(1.0)).h(px(16.0)).bg(divider_c)),
                                )
                                .child(render_window_controls(
                                    t,
                                    WindowChromeTone::Standard,
                                    lang,
                                    focused,
                                    maximized,
                                    cx.listener(|this, _, window, cx| {
                                        this.handle_window_close_request(window, cx);
                                    }),
                                ))
                            }),
                    ),
            )
            .child(div().w_full().h(px(1.0)).bg(hairline))
    }

    fn render_wide_page_header(&self, t: &Theme) -> impl IntoElement + use<> {
        let (title, subtitle) = {
            let g = self.app.lock().expect("app lock");
            let lang = g.language;
            let tr = lang.tr();
            match g.active_tab {
                NavTab::Status => (
                    tr.nav_overview.to_string(),
                    tr.header_overview_sub.to_string(),
                ),
                NavTab::Workspaces => (
                    tr.nav_workspaces.to_string(),
                    lang.fmt_workspaces_page_subtitle(g.config.workspaces.len().max(1)),
                ),
                NavTab::Nodes => (tr.nav_nodes.to_string(), tr.header_nodes_sub.to_string()),
                NavTab::Logs => (
                    tr.nav_logs.to_string(),
                    lang.fmt_logs_page_subtitle(g.logs.len(), g.blocked_log_count),
                ),
                NavTab::OAuth => (tr.nav_oauth.to_string(), tr.header_oauth_sub.to_string()),
                NavTab::Settings => (
                    tr.nav_settings.to_string(),
                    tr.header_settings_sub.to_string(),
                ),
            }
        };

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(4.0))
            .child(
                div()
                    .text_size(px(22.0))
                    .font_weight(FontWeight::BOLD)
                    .text_color(t.text.to_hsla())
                    .child(title),
            )
            .child(
                div()
                    .text_size(px(12.5))
                    .text_color(t.muted.to_hsla())
                    .child(subtitle),
            )
    }

    fn render_compact_top_chrome(
        &self,
        t: &Theme,
        pulse: Option<f32>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (lang, is_dark, active_tab, server_status, bind, security_mode) = {
            let g = self.app.lock().expect("app lock");
            (
                g.language,
                g.is_dark,
                g.active_tab,
                g.server_status.clone(),
                g.config.server.bind.clone(),
                g.config.security.mode,
            )
        };
        let hairline = theme_color(t, Color::hex(0xe3e8de), Color::hex(0x202a32));
        let divider_c = theme_color(t, Color::hex(0xd4dcd0), Color::hex(0x28353e));
        let moon_bg = theme_color(t, Color::hex(0x25382e), Color::hex(0x1f3028));
        let moon_hover = theme_color(t, Color::hex(0x31493c), Color::hex(0x293f35));
        let lang_bg = theme_color(t, Color::hex(0xe8ece3), Color::hex(0x19232a));
        let lang_hover = theme_color(t, Color::hex(0xdfe5d8), Color::hex(0x223039));
        let lang_border = theme_color(t, Color::hex(0xcfd8ca), Color::hex(0x2b3b45));
        let muted = t.secondary;
        let focused = window.is_window_active();
        let maximized = window.is_maximized() || window.is_fullscreen();
        let show_custom_controls = uses_custom_window_controls(window);
        let macos_traffic_inset =
            macos_traffic_light_inset_active(cfg!(target_os = "macos"), window.is_fullscreen());
        let compact_h = if show_custom_controls {
            50.0
        } else {
            UNIFIED_HEADER_HEIGHT
        };
        let compact_pl = if macos_traffic_inset {
            MACOS_TRAFFIC_LIGHT_CLEARANCE_X + 2.0
        } else {
            18.0
        };
        let compact_pr = if show_custom_controls { 9.0 } else { 18.0 };
        let compact_logo_side = if cfg!(target_os = "macos") {
            28.0
        } else {
            32.0
        };
        let _ = (server_status, bind, security_mode, pulse);

        let brand_lockup = div()
            .id("compact-brand-home")
            .flex_none()
            .flex()
            .items_center()
            .gap(px(9.0))
            .when(active_tab != NavTab::Status, |d| {
                d.cursor_pointer()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.app.lock().expect("app lock").active_tab = NavTab::Status;
                        cx.notify();
                    }))
            })
            .when(active_tab == NavTab::Status, |d| {
                d.window_control_area(WindowControlArea::Drag)
                    .on_mouse_down(MouseButton::Left, |ev: &MouseDownEvent, window, _| {
                        handle_custom_titlebar_mouse_down(ev, window);
                    })
            })
            .child(render_waldo_logo(compact_logo_side))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(1.0))
                    .child(
                        div()
                            .text_size(px(if cfg!(target_os = "macos") {
                                14.5
                            } else {
                                15.5
                            }))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.text.to_hsla())
                            .child("Waldo"),
                    )
                    .child(
                        div()
                            .font_family("monospace")
                            .text_size(px(8.8))
                            .text_color(t.muted.to_hsla())
                            .child("LOCAL GATEWAY"),
                    ),
            );

        div()
            .w_full()
            .flex_none()
            .flex()
            .flex_col()
            .child(
                div()
                    .id("compact-top-chrome")
                    .w_full()
                    .h(px(compact_h))
                    .pl(px(compact_pl))
                    .pr(px(compact_pr))
                    .gap(px(10.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(brand_lockup)
                    .child(
                        div()
                            .id("compact-top-chrome-drag")
                            .flex_1()
                            .h_full()
                            .window_control_area(WindowControlArea::Drag)
                            .on_mouse_down(MouseButton::Left, |ev: &MouseDownEvent, window, _| {
                                handle_custom_titlebar_mouse_down(ev, window);
                            }),
                    )
                    .child(
                        div()
                            .flex_none()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                cx.stop_propagation();
                            })
                            .when_some(self.render_top_update_pill(t, true, cx), |row, pill| {
                                row.child(pill)
                            })
                            .child(
                                div()
                                    .id("compact-lang-btn")
                                    .min_w(px(30.0))
                                    .h(px(30.0))
                                    .px(px(7.0))
                                    .rounded(px(15.0))
                                    .bg(lang_bg)
                                    .border_1()
                                    .border_color(lang_border.to_hsla())
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .tooltip(text_tooltip(
                                        lang.fmt_language_tooltip(mod_shortcut_prefix()),
                                    ))
                                    .hover(move |s| s.bg(lang_hover))
                                    .active(move |s| s.bg(muted))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_language(false, cx);
                                    }))
                                    .child(
                                        div()
                                            .font_family("monospace")
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text.alpha(0.85).to_hsla())
                                            .child(lang.topbar_badge()),
                                    ),
                            )
                            .child(
                                div()
                                    .id("compact-theme-btn")
                                    .w(px(30.0))
                                    .h(px(30.0))
                                    .rounded(px(15.0))
                                    .bg(moon_bg)
                                    .when(t.is_dark(), |d| {
                                        d.border_1().border_color(Color::hex(0x334b3f).to_hsla())
                                    })
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .tooltip(text_tooltip(
                                        lang.fmt_theme_tooltip(mod_shortcut_prefix()),
                                    ))
                                    .hover(move |s| s.bg(moon_hover))
                                    .active(|s| s.bg(Color::hex(0x1b2b23)))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_appearance(cx);
                                    }))
                                    .child(svg_icon(
                                        if is_dark {
                                            IconName::Sun
                                        } else {
                                            IconName::Moon
                                        },
                                        14.0,
                                        Color::hex(0xebf3ed),
                                    )),
                            )
                            .when(show_custom_controls, |row| {
                                row.child(
                                    div()
                                        .px(px(3.0))
                                        .flex()
                                        .items_center()
                                        .child(div().w(px(1.0)).h(px(16.0)).bg(divider_c)),
                                )
                                .child(render_window_controls(
                                    t,
                                    WindowChromeTone::Standard,
                                    lang,
                                    focused,
                                    maximized,
                                    cx.listener(|this, _, window, cx| {
                                        this.handle_window_close_request(window, cx);
                                    }),
                                ))
                            }),
                    ),
            )
            .child(div().w_full().h(px(1.0)).bg(hairline))
    }

    fn render_compact_subnav(&self, t: &Theme, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let (lang, active_tab, nodes_badge, oauth_badge, settings_badge) = {
            let g = self.app.lock().expect("app lock");
            let pending = g
                .oauth_snapshot
                .as_ref()
                .map(|s| s.pending_consents.len())
                .unwrap_or(0);
            let node_airlocks = g.total_nodes_tab_pending_count();
            (
                g.language,
                g.active_tab,
                (node_airlocks > 0).then_some(node_airlocks),
                (pending > 0).then_some(pending),
                g.settings_update_nav_badge(),
            )
        };
        let tr = lang.tr();
        let active_idx = match active_tab {
            NavTab::Status => 0,
            NavTab::Workspaces => 1,
            NavTab::Nodes => 2,
            NavTab::Logs => 3,
            NavTab::OAuth => 4,
            NavTab::Settings => 5,
        };

        let items = vec![
            render_pill_item(
                t,
                "subnav_status",
                tr.nav_overview,
                active_tab == NavTab::Status,
                None,
                8.0,
                7.0,
                12.0,
                cx.listener(|this, _, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::Status;
                    cx.notify();
                }),
            ),
            render_pill_item(
                t,
                "subnav_workspaces",
                tr.nav_workspaces,
                active_tab == NavTab::Workspaces,
                None,
                8.0,
                7.0,
                12.0,
                cx.listener(|this, _, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::Workspaces;
                    cx.notify();
                }),
            ),
            render_pill_item(
                t,
                "subnav_nodes",
                tr.nav_nodes_short,
                active_tab == NavTab::Nodes,
                nodes_badge,
                8.0,
                7.0,
                12.0,
                cx.listener(|this, _, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::Nodes;
                    cx.notify();
                }),
            ),
            render_pill_item(
                t,
                "subnav_logs",
                tr.nav_logs_short,
                active_tab == NavTab::Logs,
                None,
                8.0,
                7.0,
                12.0,
                cx.listener(|this, _, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::Logs;
                    cx.notify();
                }),
            ),
            render_pill_item(
                t,
                "subnav_oauth",
                tr.nav_oauth_short,
                active_tab == NavTab::OAuth,
                oauth_badge,
                8.0,
                7.0,
                12.0,
                cx.listener(|this, _, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::OAuth;
                    cx.notify();
                }),
            ),
            render_pill_item(
                t,
                "subnav_settings",
                tr.nav_settings,
                active_tab == NavTab::Settings,
                settings_badge,
                8.0,
                7.0,
                12.0,
                cx.listener(|this, _, _, cx| {
                    {
                        let mut g = this.app.lock().expect("app lock");
                        g.sync_settings_draft();
                        g.active_tab = NavTab::Settings;
                    }
                    this.sync_inputs_from_app(false, cx);
                    cx.notify();
                }),
            ),
        ];

        render_sliding_pill_group(t, "compact_subnav_slot", active_idx, items)
    }

    // =========================================================================
    // View 1A: Wide Overview Dashboard
    // =========================================================================

    fn render_wide_status_view(
        &mut self,
        t: &Theme,
        pulse: Option<f32>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (
            lang,
            server_status,
            mcp_http_enabled,
            mcp_stdio_enabled,
            bind,
            endpoint,
            active_sessions,
            today_calls,
            token_count,
            blocked_count,
            oauth_missing,
            copied_active,
        ) = {
            let mut g = self.app.lock().expect("app lock");
            let copied = g.check_endpoint_copy_feedback();
            (
                g.language,
                g.server_status.clone(),
                g.config.server.mcp_http_enabled,
                g.config.server.mcp_stdio_enabled,
                g.config.server.bind.clone(),
                g.mcp_endpoint_url(),
                g.sessions.active_count(),
                g.today_tool_call_count(),
                g.oauth_snapshot
                    .as_ref()
                    .map(|s| s.access_tokens.len())
                    .unwrap_or(0),
                g.blocked_log_count,
                g.oauth.is_none(),
                copied,
            )
        };
        if copied_active {
            window.request_animation_frame();
        }

        let tr = lang.tr();
        let is_running = matches!(server_status, ServerStatus::Running { .. });
        let is_stdio_only_active = !mcp_http_enabled && mcp_stdio_enabled;
        let is_effective_ready = !matches!(server_status, ServerStatus::Error(_))
            && (is_running || is_stdio_only_active);
        let is_dark = t.is_dark();
        let glow_time = pulse.map(|_| self.pulse_origin.elapsed().as_secs_f32());

        let url_well_bg = theme_color(t, Color::hex(0xf5f9f3), Color::hex(0x111a1b));
        let url_well_border = theme_color(t, Color::hex(0xc7d7c4), Color::hex(0x243536));
        let pause_bg = theme_color(t, Color::hex(0xd6e5d4), Color::hex(0x1f2a31));
        let pause_hover = theme_color(t, Color::hex(0xcae0c8), Color::hex(0x27353e));
        let pause_border = theme_color(t, Color::hex(0xb5cab2), Color::hex(0x32424d));
        let metric_divider = theme_color(t, Color::hex(0xc9d8c6), Color::hex(0x273839));

        let (eyebrow, eyebrow_color) = match &server_status {
            ServerStatus::Error(_) => ("ATTENTION REQUIRED", t.warning),
            ServerStatus::Running { .. } => (
                "ALL SYSTEMS NORMAL",
                if is_dark {
                    Color::hex(0x57d6a6)
                } else {
                    Color::hex(0x356940)
                },
            ),
            ServerStatus::Stopped if is_stdio_only_active => (
                "STDIO MCP READY",
                if is_dark {
                    Color::hex(0x57d6a6)
                } else {
                    Color::hex(0x356940)
                },
            ),
            ServerStatus::Stopped => ("SERVICE PAUSED", t.muted),
        };
        let hero_title = match &server_status {
            ServerStatus::Error(_) => tr.hero_setup_title,
            ServerStatus::Running { .. } => tr.hero_ready_title,
            ServerStatus::Stopped if is_stdio_only_active => tr.hero_ready_title,
            ServerStatus::Stopped => tr.hero_paused_title,
        };
        let hero_sub = match &server_status {
            ServerStatus::Running { started_at } if mcp_http_enabled => {
                let secs = Utc::now()
                    .signed_duration_since(*started_at)
                    .num_seconds()
                    .max(0) as u64;
                lang.fmt_hero_uptime_scope(secs, &bind)
            }
            ServerStatus::Running { .. } if mcp_stdio_enabled => {
                tr.overview_stdio_only_sub.to_string()
            }
            ServerStatus::Running { .. } => tr.overview_mcp_disabled_hint.to_string(),
            ServerStatus::Stopped if is_stdio_only_active => tr.overview_stdio_only_sub.to_string(),
            ServerStatus::Stopped => tr.hero_paused_sub.to_string(),
            ServerStatus::Error(_) => tr.hero_setup_sub.to_string(),
        };
        let (pause_label, pause_icon) = if is_running {
            (tr.btn_pause_server, IconName::Pause)
        } else {
            (tr.btn_start_server, IconName::Play)
        };

        let (display_endpoint, can_copy_endpoint) = if mcp_http_enabled {
            (endpoint, true)
        } else if mcp_stdio_enabled {
            ("waldo stdio".to_string(), true)
        } else {
            (tr.overview_mcp_disabled_hint.to_string(), false)
        };
        let endpoint_for_copy = display_endpoint.clone();
        let copy_accent = t.accent;
        let copy_accent_hov = t.accent_hover;
        let copy_success = t.success;
        let copy_fg = t.on_accent;
        let copy_label = if copied_active {
            tr.btn_copied
        } else if mcp_http_enabled {
            tr.btn_copy_endpoint
        } else {
            tr.btn_copy_stdio_cmd
        };
        let copy_icon = if copied_active {
            IconName::Check
        } else {
            IconName::Copy
        };
        let on_copy = std::rc::Rc::new(cx.listener(move |this, _, _, cx| {
            this.trigger_copy_endpoint(endpoint_for_copy.clone(), cx);
        }));

        let metrics = [
            (active_sessions, tr.metric_active_sessions, false),
            (today_calls, tr.metric_today_calls, false),
            (token_count, tr.metric_active_tokens, false),
            (blocked_count, tr.metric_guardrail_blocks, blocked_count > 0),
        ];

        let hero_body = div()
            .w_full()
            .px(px(24.0))
            .py(px(22.0))
            .gap(px(16.0))
            .flex()
            .flex_col()
            // Top Row
            .child(
                div()
                    .w_full()
                    .flex()
                    .justify_between()
                    .items_start()
                    .gap(px(16.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(5.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(render_status_dot(
                                        eyebrow_color,
                                        pulse,
                                        is_effective_ready,
                                    ))
                                    .child(
                                        div()
                                            .font_family("monospace")
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(eyebrow_color.to_hsla())
                                            .child(eyebrow),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(22.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text.to_hsla())
                                    .child(hero_title),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(t.muted.to_hsla())
                                    .child(hero_sub),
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
                                    .id("overview-mcp-http-chip-wrap")
                                    .tooltip(text_tooltip(tr.nodes_cap_mcp_http_tip))
                                    .child(render_access_toggle_chip(
                                        t,
                                        "overview-mcp-http-chip",
                                        tr.overview_chip_mcp_http.to_string(),
                                        mcp_http_enabled,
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
                                    .id("overview-mcp-stdio-chip-wrap")
                                    .tooltip(text_tooltip(tr.nodes_cap_mcp_stdio_tip))
                                    .child(render_access_toggle_chip(
                                        t,
                                        "overview-mcp-stdio-chip",
                                        tr.overview_chip_mcp_stdio.to_string(),
                                        mcp_stdio_enabled,
                                        cx.listener(|this, _, _, cx| {
                                            this.app
                                                .lock()
                                                .expect("app lock")
                                                .toggle_mcp_stdio_feature();
                                            cx.notify();
                                        }),
                                    )),
                            )
                            .when(mcp_http_enabled || is_running, |row| {
                                row.child(render_custom_button(
                                    "wide-hero-pause-btn",
                                    is_dark,
                                    pause_label,
                                    Some(pause_icon),
                                    None,
                                    36.0,
                                    15.0,
                                    9.0,
                                    pause_bg,
                                    pause_hover,
                                    Some(pause_border),
                                    t.text,
                                    12.5,
                                    false,
                                    false,
                                    cx.listener(move |this, _, _, cx| {
                                        let mut g = this.app.lock().expect("app lock");
                                        let tr = g.language.tr();
                                        if is_running {
                                            g.stop_server();
                                            g.show_toast(tr.toast_server_paused);
                                        } else {
                                            g.start_server();
                                            if matches!(
                                                g.server_status,
                                                ServerStatus::Running { .. }
                                            ) {
                                                g.show_toast(tr.toast_server_started);
                                            }
                                        }
                                        drop(g);
                                        cx.notify();
                                    }),
                                ))
                            }),
                    ),
            )
            // Conditional Error Row
            .when_some(
                match server_status {
                    ServerStatus::Error(msg) => Some(msg),
                    _ => None,
                },
                |col, msg| {
                    col.child(
                        div()
                            .w_full()
                            .px(px(14.0))
                            .py(px(10.0))
                            .gap(px(12.0))
                            .rounded(px(10.0))
                            .bg(t.danger.alpha(0.12))
                            .border_1()
                            .border_color(t.danger.alpha(0.28).to_hsla())
                            .flex()
                            .justify_between()
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(12.5))
                                    .text_color(t.danger.to_hsla())
                                    .child(msg),
                            )
                            .when(oauth_missing, |row| {
                                row.child(waldo_button(
                                    "hero-enable-oauth-cta",
                                    t,
                                    tr.btn_enable_local_approval_cta,
                                    ButtonVariant::Outline,
                                    ButtonSize::Small,
                                    None,
                                    false,
                                    false,
                                    None,
                                    cx.listener(|this, _, _, cx| {
                                        this.app.lock().expect("app lock").active_tab =
                                            NavTab::OAuth;
                                        cx.notify();
                                    }),
                                ))
                            }),
                    )
                },
            )
            // Endpoint Input Well + Morphing Mint Copy Button
            .child(
                div()
                    .w_full()
                    .gap(px(10.0))
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h(px(42.0))
                            .px(px(15.0))
                            .rounded(px(10.0))
                            .bg(url_well_bg)
                            .border_1()
                            .border_color(url_well_border.to_hsla())
                            .flex()
                            .items_center()
                            .child(
                                div()
                                    .font_family("monospace")
                                    .text_size(px(13.0))
                                    .text_color(
                                        if !can_copy_endpoint {
                                            t.muted
                                        } else if is_dark {
                                            Color::hex(0xd6e4e1)
                                        } else {
                                            Color::hex(0x213226)
                                        }
                                        .to_hsla(),
                                    )
                                    .truncate()
                                    .child(display_endpoint),
                            ),
                    )
                    .when(can_copy_endpoint, |row| {
                        row.child(animated_bool(
                            "wide_copy_btn_morph",
                            copied_active,
                            DURATION_FAST,
                            ease_out_cubic,
                            move |copy_t| {
                                let c_bg = copy_accent.mix(copy_success, copy_t);
                                let c_hov = copy_accent_hov.mix(copy_success, copy_t);
                                let on_copy = std::rc::Rc::clone(&on_copy);
                                render_custom_button(
                                    "wide-copy-endpoint-btn",
                                    is_dark,
                                    copy_label,
                                    Some(copy_icon),
                                    None,
                                    42.0,
                                    18.0,
                                    10.0,
                                    c_bg,
                                    c_hov,
                                    None,
                                    copy_fg,
                                    13.0,
                                    true,
                                    false,
                                    move |ev, win, cx| on_copy(ev, win, cx),
                                )
                                .into_any_element()
                            },
                        ))
                    }),
            )
            // 4-Column Typographic Metrics Strip
            .child(
                div().w_full().pt(px(4.0)).flex().items_center().children(
                    metrics
                        .into_iter()
                        .enumerate()
                        .flat_map(|(idx, (val, label, warn_hi))| {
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
                            let num_color = if warn_hi { t.warning } else { t.text };
                            let muted_fg = t.muted;
                            els.push(
                                div()
                                    .flex_1()
                                    .pl(px(if idx == 0 { 2.0 } else { 20.0 }))
                                    .gap(px(4.0))
                                    .flex()
                                    .flex_col()
                                    .child(animated_transition(
                                        ("hero_metric", idx),
                                        val as f32,
                                        DURATION_STANDARD,
                                        ease_out_cubic,
                                        move |anim_v| {
                                            let shown = anim_v.round().max(0.0) as usize;
                                            div()
                                                .text_size(px(22.0))
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(num_color.to_hsla())
                                                .child(format!("{shown}"))
                                                .into_any_element()
                                        },
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(muted_fg.to_hsla())
                                            .child(label),
                                    )
                                    .into_any_element(),
                            );
                            els
                        }),
                ),
            );

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(16.0))
            .child(render_hero_surface_with_glow(
                t, glow_time, is_running, 16.0, hero_body,
            ))
            .child(
                div()
                    .w_full()
                    .gap(px(16.0))
                    .flex()
                    .child(
                        div()
                            .flex_grow()
                            .flex_basis(px(128.0))
                            .min_w_0()
                            .child(self.render_wide_permission_card(t, window, cx)),
                    )
                    .child(
                        div()
                            .flex_grow()
                            .flex_basis(px(100.0))
                            .min_w_0()
                            .child(self.render_wide_clients_card(t, cx)),
                    ),
            )
            .child(self.render_wide_activity_table_card(t, cx))
    }

    fn render_wide_permission_card(
        &mut self,
        t: &Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (lang, current_mode, scope_line, guardrail_line, mode_alpha, mode_dx, mode_anim) = {
            let mut g = self.app.lock().expect("app lock");
            let lang = g.language;
            let current_mode = g.config.security.mode;
            let mode_idx = match current_mode {
                SecurityMode::ReadOnly => 0,
                SecurityMode::WorkspaceWrite => 1,
                SecurityMode::Full => 2,
            };
            let (ma, mdx, manim) = g.mode_motion.step(mode_idx, !is_reduced(cx));
            let scope_line = if g.config.workspaces.len() > 1 {
                lang.fmt_overview_multi_workspace_scope(
                    g.config.workspaces.len(),
                    &g.multi_workspace_alias_summary(),
                )
            } else {
                lang.fmt_workspace_scope_guardrail(
                    &g.primary_workspace_label(),
                    current_mode,
                    g.config.security.require_git_repo_for_write,
                )
            };
            let guardrail_line = lang.mode_guardrail_line(current_mode);
            (
                lang,
                current_mode,
                scope_line,
                guardrail_line,
                ma,
                mdx,
                manim,
            )
        };
        if mode_anim {
            window.request_animation_frame();
        }

        let tr = lang.tr();
        let link_color = if t.is_dark() {
            Color::hex(0x6ed7b0)
        } else {
            Color::hex(0x315f3e)
        };
        let mode_idx = match current_mode {
            SecurityMode::ReadOnly => 0,
            SecurityMode::WorkspaceWrite => 1,
            SecurityMode::Full => 2,
        };

        let mode_items = [
            ("mode_ro", SecurityMode::ReadOnly),
            ("mode_rw", SecurityMode::WorkspaceWrite),
            ("mode_full", SecurityMode::Full),
        ]
        .into_iter()
        .map(|(id, target_mode)| {
            render_pill_item(
                t,
                id,
                lang.mode_short(target_mode),
                current_mode == target_mode,
                None,
                10.0,
                8.0,
                12.5,
                cx.listener(move |this, _, _, cx| {
                    let mut g = this.app.lock().expect("app lock");
                    if g.config.security.mode == target_mode {
                        return;
                    }
                    if target_mode == SecurityMode::Full {
                        g.open_dialog(ActiveDialog::ConfirmFullControl);
                    } else {
                        g.apply_security_mode(target_mode);
                        let msg = g.language.fmt_mode_switched_toast(target_mode);
                        g.show_toast(msg);
                    }
                    drop(g);
                    cx.notify();
                }),
            )
        })
        .collect();

        surface_card_stretch(
            t,
            15.0,
            t.border,
            div()
                .w_full()
                .h_full()
                .px(px(22.0))
                .py(px(18.0))
                .gap(px(13.0))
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
                                .text_size(px(15.0))
                                .font_weight(FontWeight::BOLD)
                                .text_color(t.text.to_hsla())
                                .child(tr.card_security_boundary),
                        )
                        .child(render_inline_link(
                            "link-manage-workspaces",
                            tr.link_manage_workspaces,
                            link_color,
                            cx.listener(|this, _, _, cx| {
                                this.app.lock().expect("app lock").active_tab = NavTab::Workspaces;
                                cx.notify();
                            }),
                        )),
                )
                .child(
                    div()
                        .text_size(px(12.5))
                        .text_color(t.muted.to_hsla())
                        .child(lang.mode_wide_subtitle(current_mode)),
                )
                .child(render_sliding_pill_group(
                    t,
                    "wide_security_mode_slot",
                    mode_idx,
                    mode_items,
                ))
                .child(
                    div()
                        .relative()
                        .left(px(mode_dx))
                        .opacity(mode_alpha)
                        .w_full()
                        .pt(px(2.0))
                        .gap(px(9.0))
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .w_full()
                                .gap(px(9.0))
                                .flex()
                                .items_center()
                                .child(svg_icon(IconName::Check, 14.0, t.success))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(px(12.5))
                                        .text_color(t.text.to_hsla())
                                        .truncate()
                                        .child(scope_line),
                                ),
                        )
                        .child(if current_mode == SecurityMode::Full {
                            div()
                                .w_full()
                                .gap(px(9.0))
                                .flex()
                                .items_center()
                                .child(svg_icon(IconName::Warning, 14.0, t.warning))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(px(12.5))
                                        .text_color(t.warning.to_hsla())
                                        .truncate()
                                        .child(guardrail_line),
                                )
                        } else {
                            div()
                                .w_full()
                                .gap(px(9.0))
                                .flex()
                                .items_center()
                                .child(svg_icon(IconName::Lock, 14.0, t.muted))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(px(12.5))
                                        .text_color(t.muted.to_hsla())
                                        .truncate()
                                        .child(guardrail_line),
                                )
                        }),
                ),
        )
    }

    fn render_wide_clients_card(&self, t: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let (lang, snapshot) = {
            let g = self.app.lock().expect("app lock");
            (g.language, g.oauth_snapshot.clone())
        };
        let tr = lang.tr();
        let link_color = theme_color(t, Color::hex(0x315f3e), Color::hex(0x6ed7b0));
        let avatar_bg = theme_color(t, Color::hex(0xecefe7), Color::hex(0x212b33));
        let avatar_border = theme_color(t, Color::hex(0xd6ded1), Color::hex(0x2e3b45));
        let total_clients = snapshot.as_ref().map(|s| s.clients.len()).unwrap_or(0);
        let link_label = lang.fmt_all_clients_link(total_clients);

        let body: AnyElement =
            match snapshot {
                None => div()
                    .w_full()
                    .py(px(18.0))
                    .gap(px(5.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_size(px(13.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.text.to_hsla())
                            .child(tr.oauth_not_enabled_title),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(t.muted.to_hsla())
                            .child(tr.oauth_not_enabled_desc),
                    )
                    .into_any_element(),
                Some(ref snap) if snap.clients.is_empty() => div()
                    .w_full()
                    .py(px(18.0))
                    .gap(px(5.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_size(px(13.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.text.to_hsla())
                            .child(tr.no_clients_title),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(t.muted.to_hsla())
                            .child(tr.no_clients_desc),
                    )
                    .into_any_element(),
                Some(ref snap) => {
                    let row_divider = theme_color(t, Color::hex(0xe9ece4), Color::hex(0x232d35));
                    div()
                        .w_full()
                        .gap(px(16.0))
                        .flex()
                        .flex_col()
                        .children(snap.clients.iter().take(2).enumerate().flat_map(
                            |(idx, client)| {
                                let mut els: Vec<AnyElement> = Vec::with_capacity(2);
                                if idx > 0 {
                                    els.push(
                                        div()
                                            .w_full()
                                            .h(px(1.0))
                                            .bg(row_divider)
                                            .into_any_element(),
                                    );
                                }
                                let client_access: Vec<_> = snap
                                    .access_tokens
                                    .iter()
                                    .filter(|tok| tok.client_id == client.client_id)
                                    .collect();
                                let active = client_access.len();
                                let refresh = snap
                                    .refresh_tokens
                                    .iter()
                                    .filter(|tok| tok.client_id == client.client_id)
                                    .count();
                                let monogram = client_monogram_char(&client.client_id);
                                let detail = lang.fmt_overview_client_token_line(
                                    active,
                                    refresh,
                                    client_access.first().map(|tok| tok.remaining_secs),
                                );
                                let (dot_c, label, text_c) = if active > 0 {
                                    (t.success, tr.status_connected, link_color)
                                } else {
                                    (t.muted, tr.status_idle, t.muted)
                                };

                                els.push(
                                    div()
                                        .w_full()
                                        .gap(px(12.0))
                                        .flex()
                                        .justify_between()
                                        .items_center()
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .items_center()
                                                .gap(px(12.0))
                                                .child(
                                                    div()
                                                        .w(px(36.0))
                                                        .h(px(36.0))
                                                        .flex_none()
                                                        .rounded(px(10.0))
                                                        .bg(avatar_bg)
                                                        .border_1()
                                                        .border_color(avatar_border.to_hsla())
                                                        .flex()
                                                        .items_center()
                                                        .justify_center()
                                                        .text_size(px(13.5))
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(t.text.to_hsla())
                                                        .child(monogram),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .flex()
                                                        .flex_col()
                                                        .gap(px(3.0))
                                                        .child(
                                                            div()
                                                                .text_size(px(13.5))
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .text_color(t.text.to_hsla())
                                                                .truncate()
                                                                .child(client.client_id.clone()),
                                                        )
                                                        .child(
                                                            div()
                                                                .text_size(px(11.5))
                                                                .text_color(t.muted.to_hsla())
                                                                .truncate()
                                                                .child(detail),
                                                        ),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex_none()
                                                .flex()
                                                .items_center()
                                                .gap(px(6.0))
                                                .child(
                                                    div()
                                                        .w(px(6.0))
                                                        .h(px(6.0))
                                                        .rounded_full()
                                                        .bg(dot_c),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(12.0))
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(text_c.to_hsla())
                                                        .child(label),
                                                ),
                                        )
                                        .into_any_element(),
                                );
                                els
                            },
                        ))
                        .into_any_element()
                }
            };

        surface_card_stretch(
            t,
            15.0,
            t.border,
            div()
                .w_full()
                .h_full()
                .px(px(22.0))
                .py(px(18.0))
                .gap(px(18.0))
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
                                .text_size(px(15.0))
                                .font_weight(FontWeight::BOLD)
                                .text_color(t.text.to_hsla())
                                .child(tr.card_connected_clients),
                        )
                        .child(render_inline_link(
                            "link-all-clients",
                            link_label,
                            link_color,
                            cx.listener(|this, _, _, cx| {
                                this.app.lock().expect("app lock").active_tab = NavTab::OAuth;
                                cx.notify();
                            }),
                        )),
                )
                .child(body),
        )
    }

    fn render_wide_activity_table_card(
        &self,
        t: &Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (lang, top_rows) = {
            let g = self.app.lock().expect("app lock");
            let rows: Vec<_> = g
                .logs
                .iter()
                .take(5)
                .cloned()
                .map(|item| {
                    let client = g.resolve_log_client_label(&item);
                    (item, client)
                })
                .collect();
            (g.language, rows)
        };
        let tr = lang.tr();
        let link_color = if t.is_dark() {
            Color::hex(0x6ed7b0)
        } else {
            Color::hex(0x315f3e)
        };

        surface_card(
            t,
            15.0,
            t.border,
            div()
                .w_full()
                .flex()
                .flex_col()
                .child(
                    div()
                        .w_full()
                        .px(px(22.0))
                        .pt(px(18.0))
                        .pb(px(12.0))
                        .flex()
                        .justify_between()
                        .items_center()
                        .child(
                            div()
                                .text_size(px(15.0))
                                .font_weight(FontWeight::BOLD)
                                .text_color(t.text.to_hsla())
                                .child(tr.card_realtime_activity),
                        )
                        .child(render_inline_link(
                            "link-view-full-audit",
                            tr.link_view_full_audit,
                            link_color,
                            cx.listener(|this, _, _, cx| {
                                this.app.lock().expect("app lock").active_tab = NavTab::Logs;
                                cx.notify();
                            }),
                        )),
                )
                .child(self.render_audit_table_header(t, lang))
                .child(if top_rows.is_empty() {
                    div()
                        .w_full()
                        .px(px(22.0))
                        .py(px(26.0))
                        .gap(px(4.0))
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(13.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(t.text.to_hsla())
                                .child(tr.empty_realtime_title),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(t.muted.to_hsla())
                                .child(tr.empty_realtime_desc),
                        )
                        .into_any_element()
                } else {
                    let row_count = top_rows.len();
                    div()
                        .w_full()
                        .flex()
                        .flex_col()
                        .children(top_rows.into_iter().enumerate().flat_map(
                            |(idx, (item, client_label))| {
                                let mut els: Vec<AnyElement> = Vec::with_capacity(2);
                                if idx > 0 {
                                    els.push(
                                        div()
                                            .w_full()
                                            .px(px(22.0))
                                            .child(div().w_full().h(px(1.0)).bg(t.border))
                                            .into_any_element(),
                                    );
                                }
                                let bottom_r = (idx + 1 == row_count).then_some(15.0);
                                els.push(self.render_audit_table_row(
                                    t,
                                    ("ov-log-row", idx),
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
                }),
        )
    }

    // =========================================================================
    // View 1B: Compact Vertical Overview
    // =========================================================================

    fn render_compact_status_view(
        &mut self,
        t: &Theme,
        pulse: Option<f32>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (
            lang,
            server_status,
            mcp_http_enabled,
            mcp_stdio_enabled,
            endpoint,
            connected,
            current_mode,
            top_logs,
            copied_active,
        ) = {
            let mut g = self.app.lock().expect("app lock");
            let copied = g.check_endpoint_copy_feedback();
            let top: Vec<_> = g.logs.iter().take(3).cloned().collect();
            (
                g.language,
                g.server_status.clone(),
                g.config.server.mcp_http_enabled,
                g.config.server.mcp_stdio_enabled,
                g.mcp_endpoint_url(),
                g.connected_client_count(),
                g.config.security.mode,
                top,
                copied,
            )
        };
        if copied_active {
            window.request_animation_frame();
        }

        let tr = lang.tr();
        let is_running = matches!(server_status, ServerStatus::Running { .. });
        let is_stdio_only_active = !mcp_http_enabled && mcp_stdio_enabled;
        let is_effective_ready = !matches!(server_status, ServerStatus::Error(_))
            && (is_running || is_stdio_only_active);
        let is_dark = t.is_dark();
        let now_utc = Utc::now();
        let glow_time = pulse.map(|_| self.pulse_origin.elapsed().as_secs_f32());

        let link_color = if is_dark {
            Color::hex(0x6ed7b0)
        } else {
            Color::hex(0x4b7254)
        };
        let status_green = if is_dark {
            Color::hex(0x6ed7b0)
        } else {
            Color::hex(0x3a6a44)
        };
        let (line1, line2) = if is_effective_ready {
            (tr.compact_headline_ready_1, tr.compact_headline_2)
        } else {
            (tr.compact_headline_paused_1, tr.compact_headline_2)
        };
        let status_text = match &server_status {
            ServerStatus::Running { started_at } if mcp_http_enabled => {
                let secs = Utc::now()
                    .signed_duration_since(*started_at)
                    .num_seconds()
                    .max(0) as u64;
                lang.fmt_compact_running_pill(secs)
            }
            ServerStatus::Running { .. } if mcp_stdio_enabled => "Stdio Ready".to_string(),
            ServerStatus::Running { .. } => tr.compact_pill_paused.to_string(),
            ServerStatus::Stopped if is_stdio_only_active => "Stdio Ready".to_string(),
            ServerStatus::Stopped => tr.compact_pill_paused.to_string(),
            ServerStatus::Error(_) => tr.compact_pill_setup.to_string(),
        };
        let dot_color = if is_effective_ready {
            status_green
        } else {
            t.warning
        };
        let (display_endpoint, can_copy_endpoint) = if mcp_http_enabled {
            (endpoint, true)
        } else if mcp_stdio_enabled {
            ("waldo stdio".to_string(), true)
        } else {
            (tr.overview_mcp_disabled_hint.to_string(), false)
        };
        let endpoint_for_copy = display_endpoint.clone();
        let copy_accent = t.accent;
        let copy_accent_hov = t.accent_hover;
        let copy_success = t.success;
        let copy_fg = t.on_accent;
        let copy_label = if copied_active {
            tr.btn_copied
        } else {
            tr.btn_copy_short
        };
        let copy_icon = if copied_active {
            IconName::Check
        } else {
            IconName::Copy
        };
        let on_copy = std::rc::Rc::new(cx.listener(move |this, _, _, cx| {
            this.trigger_copy_endpoint(endpoint_for_copy.clone(), cx);
        }));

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
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .id("compact-status-pill")
                            .gap(px(8.0))
                            .py(px(2.0))
                            .px(px(4.0))
                            .rounded(px(6.0))
                            .flex()
                            .items_center()
                            .cursor_pointer()
                            .tooltip(text_tooltip(if is_running {
                                tr.compact_tip_pause
                            } else {
                                tr.compact_tip_start
                            }))
                            .hover(move |s| s.bg(dot_color.alpha(0.08)))
                            .active(move |s| s.bg(dot_color.alpha(0.15)))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let mut g = this.app.lock().expect("app lock");
                                let tr = g.language.tr();
                                if is_running {
                                    g.stop_server();
                                    g.show_toast(tr.toast_server_paused);
                                } else {
                                    g.start_server();
                                    if matches!(g.server_status, ServerStatus::Running { .. }) {
                                        g.show_toast(tr.toast_server_started);
                                    }
                                }
                                drop(g);
                                cx.notify();
                            }))
                            .child(render_status_dot(dot_color, pulse, is_effective_ready))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(dot_color.to_hsla())
                                    .child(status_text),
                            ),
                    )
                    .child(
                        div()
                            .flex_none()
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap(px(6.0))
                            .child(render_access_toggle_chip(
                                t,
                                "compact-mcp-http-chip",
                                tr.overview_chip_mcp_http.to_string(),
                                mcp_http_enabled,
                                cx.listener(|this, _, _, cx| {
                                    this.app.lock().expect("app lock").toggle_mcp_http_feature();
                                    cx.notify();
                                }),
                            ))
                            .child(render_access_toggle_chip(
                                t,
                                "compact-mcp-stdio-chip",
                                tr.overview_chip_mcp_stdio.to_string(),
                                mcp_stdio_enabled,
                                cx.listener(|this, _, _, cx| {
                                    this.app
                                        .lock()
                                        .expect("app lock")
                                        .toggle_mcp_stdio_feature();
                                    cx.notify();
                                }),
                            )),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px(7.0))
                    .child(
                        div()
                            .text_size(px(20.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.text.to_hsla())
                            .child(if is_effective_ready {
                                tr.compact_hero_ready
                            } else {
                                tr.compact_hero_paused
                            }),
                    )
                    .child(
                        div()
                            .id("compact-clients-summary")
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.app.lock().expect("app lock").active_tab = NavTab::OAuth;
                                cx.notify();
                            }))
                            .text_size(px(13.0))
                            .line_height(px(20.0))
                            .text_color(
                                if is_dark {
                                    Color::hex(0x92a89d)
                                } else {
                                    Color::hex(0x5b6c5d)
                                }
                                .to_hsla(),
                            )
                            .child(lang.fmt_compact_clients_summary(connected)),
                    ),
            )
            .when_some(
                match server_status {
                    ServerStatus::Error(msg) => Some(msg),
                    _ => None,
                },
                |col, msg| {
                    col.child(
                        div()
                            .text_size(px(12.0))
                            .text_color(t.danger.to_hsla())
                            .child(msg),
                    )
                },
            )
            .child(
                div()
                    .w_full()
                    .pt(px(6.0))
                    .gap(px(12.0))
                    .flex()
                    .justify_between()
                    .items_end()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(5.0))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.compact_endpoint_label),
                            )
                            .child(
                                div()
                                    .font_family("monospace")
                                    .text_size(px(13.0))
                                    .text_color(
                                        (if can_copy_endpoint { t.text } else { t.muted })
                                            .to_hsla(),
                                    )
                                    .truncate()
                                    .child(display_endpoint),
                            ),
                    )
                    .when(can_copy_endpoint, |row| {
                        row.child(animated_bool(
                            "compact_copy_btn_morph",
                            copied_active,
                            DURATION_FAST,
                            ease_out_cubic,
                            move |copy_t| {
                                let c_bg = copy_accent.mix(copy_success, copy_t);
                                let c_hov = copy_accent_hov.mix(copy_success, copy_t);
                                let on_copy = std::rc::Rc::clone(&on_copy);
                                render_custom_button(
                                    "compact-copy-endpoint-btn",
                                    is_dark,
                                    copy_label,
                                    Some(copy_icon),
                                    None,
                                    42.0,
                                    18.0,
                                    13.0,
                                    c_bg,
                                    c_hov,
                                    None,
                                    copy_fg,
                                    13.5,
                                    true,
                                    false,
                                    move |ev, win, cx| on_copy(ev, win, cx),
                                )
                                .into_any_element()
                            },
                        ))
                    }),
            );

        let radio_cards = [
            (
                "radio_ro",
                SecurityMode::ReadOnly,
                lang.mode_short(SecurityMode::ReadOnly),
                tr.compact_mode_ro_desc,
            ),
            (
                "radio_rw",
                SecurityMode::WorkspaceWrite,
                lang.mode_short(SecurityMode::WorkspaceWrite),
                tr.compact_mode_rw_desc,
            ),
            (
                "radio_full",
                SecurityMode::Full,
                lang.mode_short(SecurityMode::Full),
                tr.compact_mode_full_desc,
            ),
        ]
        .into_iter()
        .map(|(id, target_mode, title, desc)| {
            render_permission_radio_card(
                t,
                id,
                title,
                desc,
                current_mode == target_mode,
                cx.listener(move |this, _, _, cx| {
                    let mut g = this.app.lock().expect("app lock");
                    if g.config.security.mode == target_mode {
                        return;
                    }
                    if target_mode == SecurityMode::Full {
                        g.open_dialog(ActiveDialog::ConfirmFullControl);
                    } else {
                        g.apply_security_mode(target_mode);
                        let msg = g.language.fmt_mode_switched_toast(target_mode);
                        g.show_toast(msg);
                    }
                    drop(g);
                    cx.notify();
                }),
            )
            .into_any_element()
        });

        let row_divider = if is_dark {
            Color::hex(0x232d35)
        } else {
            Color::hex(0xeef0e9)
        };

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(18.0))
            // Editorial Headline
            .child(
                div()
                    .w_full()
                    .pt(px(4.0))
                    .gap(px(6.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.muted.to_hsla())
                            .child(tr.compact_eyebrow),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(26.0))
                                    .line_height(px(34.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text.to_hsla())
                                    .child(line1),
                            )
                            .child(
                                div()
                                    .text_size(px(26.0))
                                    .line_height(px(34.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text.to_hsla())
                                    .child(line2),
                            ),
                    ),
            )
            // Hero Card
            .child(render_hero_surface_with_glow(
                t, glow_time, is_running, 22.0, hero_body,
            ))
            // Security Permissions Card
            .child(surface_card(
                t,
                22.0,
                t.border,
                div()
                    .w_full()
                    .p(px(20.0))
                    .gap(px(14.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .w_full()
                            .gap(px(4.0))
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
                                            .text_size(px(15.5))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text.to_hsla())
                                            .child(tr.compact_security_title),
                                    )
                                    .child(render_inline_link(
                                        "compact-view-sandbox-rules",
                                        tr.compact_view_sandbox_rules,
                                        link_color,
                                        cx.listener(|this, _, _, cx| {
                                            this.app.lock().expect("app lock").active_tab =
                                                NavTab::Workspaces;
                                            cx.notify();
                                        }),
                                    )),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.compact_security_sub),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .gap(px(10.0))
                            .flex()
                            .flex_col()
                            .children(radio_cards),
                    ),
            ))
            // Recent Activity Card
            .child(surface_card(
                t,
                22.0,
                t.border,
                div()
                    .w_full()
                    .p(px(20.0))
                    .gap(px(12.0))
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
                                    .text_size(px(15.5))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text.to_hsla())
                                    .child(tr.compact_recent_activity),
                            )
                            .child(render_inline_link(
                                "compact-all-logs",
                                tr.compact_all_logs,
                                link_color,
                                cx.listener(|this, _, _, cx| {
                                    this.app.lock().expect("app lock").active_tab = NavTab::Logs;
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(if top_logs.is_empty() {
                        div()
                            .w_full()
                            .py(px(14.0))
                            .gap(px(4.0))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.text.to_hsla())
                                    .child(tr.compact_empty_logs_title),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(t.muted.to_hsla())
                                    .child(tr.compact_empty_logs_desc),
                            )
                            .into_any_element()
                    } else {
                        div()
                            .w_full()
                            .gap(px(3.0))
                            .flex()
                            .flex_col()
                            .children(top_logs.into_iter().enumerate().flat_map(|(idx, item)| {
                                let mut els: Vec<AnyElement> = Vec::with_capacity(2);
                                if idx > 0 {
                                    els.push(
                                        div()
                                            .w_full()
                                            .h(px(1.0))
                                            .bg(row_divider)
                                            .into_any_element(),
                                    );
                                }
                                els.push(self.render_compact_activity_row(
                                    t,
                                    ("compact-ov-log", idx),
                                    &item,
                                    now_utc,
                                    lang,
                                    cx,
                                ));
                                els
                            }))
                            .into_any_element()
                    }),
            ))
    }

    fn render_wide_scroll(
        &mut self,
        t: &Theme,
        pulse: Option<f32>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (active_tab, page_alpha, page_dy, page_anim) = {
            let mut g = self.app.lock().expect("app lock");
            let tab_idx = match g.active_tab {
                NavTab::Status => 0,
                NavTab::Workspaces => 1,
                NavTab::Nodes => 2,
                NavTab::Logs => 3,
                NavTab::OAuth => 4,
                NavTab::Settings => 5,
            };
            let (pa, pdy, panim) = g.tab_motion.step(tab_idx, !is_reduced(cx));
            (g.active_tab, pa, pdy, panim)
        };
        if page_anim {
            window.request_animation_frame();
        }

        let header = self.render_wide_page_header(t);
        let pending_banner = self.render_pending_consents_banner(t, true, window, cx);
        let update_banner = self.render_update_prompt_banner(t, true, window, cx);
        let page_body: AnyElement = match active_tab {
            NavTab::Status => self
                .render_wide_status_view(t, pulse, window, cx)
                .into_any_element(),
            NavTab::Workspaces => self.render_workspaces_view(t, true, cx).into_any_element(),
            NavTab::Nodes => self
                .render_nodes_view(t, pulse, true, cx)
                .into_any_element(),
            NavTab::Logs => self.render_logs_view(t, true, cx).into_any_element(),
            NavTab::OAuth => self.render_oauth_view(t, true, cx).into_any_element(),
            NavTab::Settings => self.render_settings_view(t, true, cx).into_any_element(),
        };

        div()
            .id("wide-main-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(
                div()
                    .w_full()
                    .px(px(28.0))
                    .pt(px(18.0))
                    .pb(px(24.0))
                    .flex()
                    .justify_center()
                    .child(
                        div()
                            .relative()
                            .top(px(page_dy))
                            .opacity(page_alpha)
                            .w_full()
                            .max_w(px(CONTENT_MAX_WIDTH as f32))
                            .gap(px(16.0))
                            .flex()
                            .flex_col()
                            .child(header)
                            .when_some(pending_banner, |col, b| col.child(b))
                            .when_some(update_banner, |col, b| col.child(b))
                            .child(page_body),
                    ),
            )
    }

    fn render_compact_scroll(
        &mut self,
        t: &Theme,
        pulse: Option<f32>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (active_tab, page_alpha, page_dx, page_anim) = {
            let mut g = self.app.lock().expect("app lock");
            let tab_idx = match g.active_tab {
                NavTab::Status => 0,
                NavTab::Workspaces => 1,
                NavTab::Nodes => 2,
                NavTab::Logs => 3,
                NavTab::OAuth => 4,
                NavTab::Settings => 5,
            };
            let (pa, pdx, panim) = g.tab_motion.step(tab_idx, !is_reduced(cx));
            (g.active_tab, pa, pdx, panim)
        };
        if page_anim {
            window.request_animation_frame();
        }

        let subnav = self.render_compact_subnav(t, cx);
        let pending_banner = self.render_pending_consents_banner(t, false, window, cx);
        let update_banner = self.render_update_prompt_banner(t, false, window, cx);
        let page_body: AnyElement = match active_tab {
            NavTab::Status => self
                .render_compact_status_view(t, pulse, window, cx)
                .into_any_element(),
            NavTab::Workspaces => self.render_workspaces_view(t, false, cx).into_any_element(),
            NavTab::Nodes => self
                .render_nodes_view(t, pulse, false, cx)
                .into_any_element(),
            NavTab::Logs => self.render_logs_view(t, false, cx).into_any_element(),
            NavTab::OAuth => self.render_oauth_view(t, false, cx).into_any_element(),
            NavTab::Settings => self.render_settings_view(t, false, cx).into_any_element(),
        };

        div()
            .id("compact-main-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(
                div()
                    .w_full()
                    .px(px(22.0))
                    .pt(px(16.0))
                    .pb(px(20.0))
                    .flex()
                    .justify_center()
                    .child(
                        div()
                            .w_full()
                            .max_w(px(COMPACT_MAX_WIDTH as f32))
                            .gap(px(15.0))
                            .flex()
                            .flex_col()
                            .child(subnav)
                            .when_some(pending_banner, |col, b| col.child(b))
                            .when_some(update_banner, |col, b| col.child(b))
                            .child(
                                div()
                                    .relative()
                                    .left(px(page_dx * 1.2))
                                    .opacity(page_alpha)
                                    .w_full()
                                    .child(page_body),
                            ),
                    ),
            )
    }
}

impl Render for WaldoGuiView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let viewport = window.viewport_size();
        let raw_w = f32::from(viewport.width);
        let raw_h = f32::from(viewport.height);
        let wide = raw_w >= WIDE_LAYOUT_BREAKPOINT;
        let maximized = window.is_maximized() || window.is_fullscreen();

        let (is_dark, blur_enabled, is_server_running, active_toast) = {
            let mut g = self.app.lock().expect("app lock");
            g.observe_window_size(
                raw_w,
                raw_h,
                maximized,
                MIN_WINDOW_WIDTH,
                MAX_WINDOW_WIDTH,
                MIN_WINDOW_HEIGHT,
                MAX_WINDOW_HEIGHT,
            );
            (
                g.is_dark,
                g.effective_window_blur_enabled(),
                matches!(g.server_status, ServerStatus::Running { .. }),
                g.current_toast_state(),
            )
        };

        let target_theme_id = if is_dark {
            ThemeId::WaldoDark
        } else {
            ThemeId::WaldoLight
        };
        if perch_ui::theme::active_theme_id(cx) != target_theme_id {
            perch_ui::theme::set_theme(cx, target_theme_id);
        }
        let (raw_theme, theme_animating) = self
            .theme_fade
            .step(target_theme_id.palette(), !is_reduced(cx));
        let current_theme = if blur_enabled {
            apply_frosted_blur_palette(raw_theme)
        } else {
            raw_theme
        };
        if theme_animating || blur_enabled {
            self.theme_was_animating = true;
            perch_ui::theme::set_blended_palette(cx, Some(current_theme));
            if theme_animating {
                window.request_animation_frame();
            }
        } else if self.theme_was_animating {
            self.theme_was_animating = false;
            perch_ui::theme::set_blended_palette(cx, None);
        }

        if let Some((_, _, toast_animating)) = active_toast
            && toast_animating
        {
            window.request_animation_frame();
        }

        // Focused OAuth 2.1 Pairing Airlock takes full-window priority when active
        if let Some(airlock_el) = self.render_focused_consent(wide, window, cx) {
            self.was_in_airlock = true;
            self.console_return_entrance
                .step(None, DURATION_FAST, false, false);
            return track_focus_visibility(
                div()
                    .size_full()
                    .relative()
                    .track_focus(&self.root_focus)
                    .on_action(cx.listener(move |this, _: &ToggleLanguage, _, cx| {
                        this.toggle_language(wide, cx);
                    }))
                    .child(airlock_el)
                    .when_some(active_toast, |root, (msg, alpha, _)| {
                        root.child(render_toast_overlay(&current_theme, &msg, alpha))
                    })
                    .children(render_window_resize_handles(window)),
            );
        }

        let (console_t, console_returning) = if self.was_in_airlock {
            let (ct, ca) = self.console_return_entrance.step(
                Some("console-return"),
                DURATION_ACCORDION,
                !is_reduced(cx),
                true,
            );
            if !ca {
                self.was_in_airlock = false;
            }
            (ct, ca)
        } else {
            (1.0, false)
        };
        if console_returning {
            window.request_animation_frame();
        }

        let pulse = ambient_pulse_window(window, cx, self.pulse_origin, is_server_running);
        let canvas_bg = current_theme.background;
        let nav_solid_bg = theme_color(&raw_theme, Color::hex(0xecefe7), Color::hex(0x14191f));
        let nav_divider = theme_color(&raw_theme, Color::hex(0xdce1d6), Color::hex(0x232b33));
        let frame_border = theme_color(&raw_theme, Color::hex(0xd9dfd4), Color::hex(0x27333c));
        let _ = nav_divider;
        let client_decorated = matches!(
            window.window_decorations(),
            gpui::Decorations::Client { .. }
        );
        let outer_corners = window_corner_radii(window, WINDOW_CORNER_RADIUS);
        let inner_corners = inner_window_corner_radii(window, WINDOW_CORNER_RADIUS);

        sync_native_window_chrome(
            window,
            &mut self.native_chrome_sync,
            current_theme.is_dark(),
            blur_enabled,
            if wide {
                nav_solid_bg
            } else {
                raw_theme.background
            },
            current_theme.text,
            frame_border,
        );

        let main_layout = if wide {
            div()
                .size_full()
                .opacity(lerp(0.45, 1.0, console_t))
                .flex()
                .child(self.render_sidebar(
                    &current_theme,
                    blur_enabled,
                    pulse,
                    inner_corners,
                    window,
                    cx,
                ))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .min_h_0()
                        .h_full()
                        .rounded_tr(inner_corners.top_right)
                        .rounded_br(inner_corners.bottom_right)
                        .flex()
                        .flex_col()
                        .bg(canvas_bg)
                        .child(self.render_wide_top_chrome(&current_theme, pulse, window, cx))
                        .child(self.render_wide_scroll(&current_theme, pulse, window, cx)),
                )
                .into_any_element()
        } else {
            div()
                .size_full()
                .opacity(lerp(0.45, 1.0, console_t))
                .flex()
                .flex_col()
                .child(self.render_compact_top_chrome(&current_theme, pulse, window, cx))
                .child(self.render_compact_scroll(&current_theme, pulse, window, cx))
                .into_any_element()
        };

        let modal_layer = self.render_active_modal_layer(&current_theme, wide, inner_corners, cx);
        // Avoid double-painting `canvas_bg` behind `render_sidebar` + wide content pane when frosted blur is active.
        let shell_bg = if wide && blur_enabled {
            Color::TRANSPARENT
        } else {
            canvas_bg
        };

        let framed = apply_corners(
            div()
                .size_full()
                .relative()
                .flex()
                .flex_col()
                .bg(shell_bg)
                .text_color(current_theme.text.to_hsla()),
            outer_corners,
        )
        .overflow_hidden()
        .when(client_decorated && !maximized, |d| {
            d.border_1().border_color(frame_border.to_hsla())
        })
        .child(main_layout)
        .child(modal_layer)
        .when_some(active_toast, |d, (msg, alpha, _)| {
            d.child(render_toast_overlay(&current_theme, &msg, alpha))
        });

        track_focus_visibility(
            div()
                .size_full()
                .relative()
                .track_focus(&self.root_focus)
                .on_action(cx.listener(|this, _: &TabStatus, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::Status;
                    cx.notify();
                }))
                .on_action(cx.listener(|this, _: &TabWorkspaces, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::Workspaces;
                    cx.notify();
                }))
                .on_action(cx.listener(|this, _: &TabNodes, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::Nodes;
                    cx.notify();
                }))
                .on_action(cx.listener(|this, _: &TabLogs, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::Logs;
                    cx.notify();
                }))
                .on_action(cx.listener(|this, _: &TabOAuth, _, cx| {
                    this.app.lock().expect("app lock").active_tab = NavTab::OAuth;
                    cx.notify();
                }))
                .on_action(cx.listener(move |this, _: &TabSettings, _, cx| {
                    {
                        let mut g = this.app.lock().expect("app lock");
                        g.sync_settings_draft();
                        g.active_tab = NavTab::Settings;
                    }
                    this.sync_inputs_from_app(wide, cx);
                    cx.notify();
                }))
                .on_action(cx.listener(|this, _: &ToggleTheme, _, cx| {
                    this.toggle_appearance(cx);
                }))
                .on_action(cx.listener(move |this, _: &ToggleLanguage, _, cx| {
                    this.toggle_language(wide, cx);
                }))
                .on_action(cx.listener(|this, _: &CommandPalette, window, cx| {
                    this.open_command_palette(window, cx);
                }))
                .on_action(cx.listener(|_, _: &FocusNext, window, cx| {
                    window.focus_next();
                    cx.notify();
                }))
                .on_action(cx.listener(|_, _: &FocusPrev, window, cx| {
                    window.focus_prev();
                    cx.notify();
                }))
                .on_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                    if ev.keystroke.key.as_str() == "escape" {
                        let closed = {
                            let mut g = this.app.lock().expect("app lock");
                            if g.close_topmost_dialog() {
                                true
                            } else if g.update_ui.prompt_open {
                                g.update_ui.prompt_open = false;
                                true
                            } else {
                                false
                            }
                        };
                        if closed {
                            window.focus(&this.root_focus);
                            cx.stop_propagation();
                            cx.notify();
                        }
                    }
                }))
                .child(framed)
                .children(render_window_resize_handles(window)),
        )
    }
}

fn airlock_meta_row(
    label: &'static str,
    value: &str,
    mono: bool,
    label_c: Color,
    value_c: Color,
) -> impl IntoElement {
    div()
        .w_full()
        .py(px(13.0))
        .gap(px(16.0))
        .flex()
        .justify_between()
        .items_center()
        .child(
            div()
                .text_size(px(12.5))
                .text_color(label_c.to_hsla())
                .child(label),
        )
        .child(
            div()
                .when(mono, |d| {
                    d.font_family("monospace")
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                })
                .when(!mono, |d| {
                    d.text_size(px(13.5)).font_weight(FontWeight::SEMIBOLD)
                })
                .text_color(value_c.to_hsla())
                .child(value.to_string()),
        )
}
