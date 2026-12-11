//! Adapted from Zed's GPUI 0.2.2 `examples/input.rs` for Waldo's desktop form fields.
//! See `licenses/gpui-input-APACHE-2.0.txt`.

use crate::gui::icons::{IconName, svg_icon};
use crate::motion::{
    ActiveWaldoTheme, Color, DURATION_MICRO, active_theme, animated_bool, breathe, ease_out_cubic,
    motion_enabled_for_theme, theme_color,
};
use gpui::{
    App, Bounds, ClipboardItem, ContentMask, Context, CursorStyle, Element, ElementId,
    ElementInputHandler, Entity, EntityInputHandler, EventEmitter, FocusHandle, Focusable,
    GlobalElementId, Hsla, KeyBinding, LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent,
    MouseUpEvent, PaintQuad, Pixels, Point, ShapedLine, SharedString, Style, TextRun,
    UTF16Selection, UnderlineStyle, Window, actions, div, fill, point, prelude::*, px, relative,
    size,
};
use std::ops::Range;
use std::time::Instant;
use unicode_segmentation::UnicodeSegmentation;

actions!(
    waldo_text_input,
    [
        Backspace,
        Delete,
        Left,
        Right,
        SelectLeft,
        SelectRight,
        SelectAll,
        Home,
        End,
        ShowCharacterPalette,
        Paste,
        Cut,
        Copy,
        SubmitInput,
    ]
);

pub fn bind_text_input_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, Some("WaldoTextInput")),
        KeyBinding::new("delete", Delete, Some("WaldoTextInput")),
        KeyBinding::new("left", Left, Some("WaldoTextInput")),
        KeyBinding::new("right", Right, Some("WaldoTextInput")),
        KeyBinding::new("shift-left", SelectLeft, Some("WaldoTextInput")),
        KeyBinding::new("shift-right", SelectRight, Some("WaldoTextInput")),
        KeyBinding::new("secondary-a", SelectAll, Some("WaldoTextInput")),
        KeyBinding::new("secondary-v", Paste, Some("WaldoTextInput")),
        KeyBinding::new("secondary-c", Copy, Some("WaldoTextInput")),
        KeyBinding::new("secondary-x", Cut, Some("WaldoTextInput")),
        KeyBinding::new("home", Home, Some("WaldoTextInput")),
        KeyBinding::new("end", End, Some("WaldoTextInput")),
        KeyBinding::new("ctrl-space", ShowCharacterPalette, Some("WaldoTextInput")),
        KeyBinding::new("enter", SubmitInput, Some("WaldoTextInput")),
    ]);
}

pub struct InputChanged;
pub struct InputSubmitted;

const MASK_BULLET: char = '•';
const MASK_BULLET_BYTES: usize = MASK_BULLET.len_utf8();

pub struct TextInput {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<ShapedLine>,
    last_bounds: Option<Bounds<Pixels>>,
    is_selecting: bool,
    monospace: bool,
    leading_icon: Option<IconName>,
    clearable: bool,
    password: bool,
    revealable: bool,
    revealed: bool,
    scroll_offset: Pixels,
    last_cursor_activity: Instant,
}

impl TextInput {
    pub fn new(
        cx: &mut Context<Self>,
        content: impl Into<String>,
        placeholder: impl Into<SharedString>,
    ) -> Self {
        cx.observe_global::<ActiveWaldoTheme>(|_, cx| cx.notify())
            .detach();
        let content_str: String = content.into();
        let len = content_str.len();
        Self {
            focus_handle: cx.focus_handle().tab_index(0).tab_stop(true),
            content: content_str.into(),
            placeholder: placeholder.into(),
            selected_range: len..len,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            last_bounds: None,
            is_selecting: false,
            monospace: false,
            leading_icon: None,
            clearable: false,
            password: false,
            revealable: false,
            revealed: false,
            scroll_offset: px(0.0),
            last_cursor_activity: Instant::now(),
        }
    }

    pub fn with_leading_icon(mut self, icon: IconName) -> Self {
        self.leading_icon = Some(icon);
        self
    }

    pub fn with_clearable(mut self, clearable: bool) -> Self {
        self.clearable = clearable;
        self
    }

    pub fn with_password(mut self, password: bool, revealable: bool) -> Self {
        self.password = password;
        self.revealable = revealable;
        self
    }

    pub fn with_monospace(mut self, monospace: bool) -> Self {
        self.monospace = monospace;
        self
    }

    #[inline]
    pub fn is_masked(&self) -> bool {
        self.password && !self.revealed && self.marked_range.is_none()
    }

    pub fn text(&self) -> String {
        self.content.to_string()
    }

    pub fn set_placeholder(&mut self, placeholder: impl Into<SharedString>, cx: &mut Context<Self>) {
        let next: SharedString = placeholder.into();
        if self.placeholder != next {
            self.placeholder = next;
            cx.notify();
        }
    }

    pub fn clear(&mut self, cx: &mut Context<Self>) {
        self.set_text("", cx);
    }

    pub fn set_text(&mut self, text: &str, cx: &mut Context<Self>) {
        if self.content.as_ref() == text {
            return;
        }
        self.content = text.to_owned().into();
        self.selected_range = text.len()..text.len();
        self.selection_reversed = false;
        self.marked_range = None;
        self.last_cursor_activity = Instant::now();
        cx.emit(InputChanged);
        cx.notify();
    }

    pub fn focus(&self, window: &mut Window) {
        window.focus(&self.focus_handle);
    }

    fn content_byte_to_display_byte(&self, byte_idx: usize) -> usize {
        let clamped = byte_idx.min(self.content.len());
        if self.is_masked() {
            self.content[..clamped].chars().count() * MASK_BULLET_BYTES
        } else {
            clamped
        }
    }

    fn display_byte_to_content_byte(&self, display_byte_idx: usize) -> usize {
        if !self.is_masked() {
            return display_byte_idx.min(self.content.len());
        }
        let target_chars = display_byte_idx / MASK_BULLET_BYTES;
        if target_chars == 0 {
            return 0;
        }
        self.content
            .char_indices()
            .nth(target_chars)
            .map(|(byte_pos, _)| byte_pos)
            .unwrap_or(self.content.len())
    }

    fn left(&mut self, _: &Left, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), cx);
        } else {
            self.move_to(self.selected_range.start, cx);
        }
    }

    fn right(&mut self, _: &Right, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.cursor_offset()), cx);
        } else {
            self.move_to(self.selected_range.end, cx);
        }
    }

    fn select_left(&mut self, _: &SelectLeft, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), cx);
    }

    fn select_right(&mut self, _: &SelectRight, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), cx);
    }

    fn select_all(&mut self, _: &SelectAll, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, cx);
        self.select_to(self.content.len(), cx);
    }

    fn home(&mut self, _: &Home, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, cx);
    }

    fn end(&mut self, _: &End, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(self.content.len(), cx);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.previous_boundary(self.cursor_offset()), cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.next_boundary(self.cursor_offset()), cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn submit(&mut self, _: &SubmitInput, _: &mut Window, cx: &mut Context<Self>) {
        cx.emit(InputSubmitted);
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle);
        self.is_selecting = true;
        if event.click_count >= 2 {
            self.move_to(0, cx);
            self.select_to(self.content.len(), cx);
        } else if event.modifiers.shift {
            self.select_to(self.index_for_mouse_position(event.position), cx);
        } else {
            self.move_to(self.index_for_mouse_position(event.position), cx);
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _: &mut Window, _: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(&mut self, event: &MouseMoveEvent, _: &mut Window, cx: &mut Context<Self>) {
        if self.is_selecting {
            self.select_to(self.index_for_mouse_position(event.position), cx);
        }
    }

    fn show_character_palette(
        &mut self,
        _: &ShowCharacterPalette,
        window: &mut Window,
        _: &mut Context<Self>,
    ) {
        window.show_character_palette();
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            let single = text.replace(['\r', '\n'], "");
            self.replace_text_in_range(None, &single, window, cx);
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() && !self.is_masked() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() && !self.is_masked() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
            self.replace_text_in_range(None, "", window, cx);
        }
    }

    fn move_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        let clamped = offset.min(self.content.len());
        self.selected_range = clamped..clamped;
        self.last_cursor_activity = Instant::now();
        cx.notify();
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref())
        else {
            return 0;
        };
        if position.y < bounds.top() {
            return 0;
        }
        if position.y > bounds.bottom() {
            return self.content.len();
        }
        let display_idx = line.closest_index_for_x(position.x - bounds.left() + self.scroll_offset);
        self.display_byte_to_content_byte(display_idx)
    }

    fn select_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        let offset = offset.min(self.content.len());
        if self.selection_reversed {
            self.selected_range.start = offset;
        } else {
            self.selected_range.end = offset;
        }
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        cx.notify();
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;
        for ch in self.content.chars() {
            if utf16_count >= offset {
                break;
            }
            utf16_count += ch.len_utf16();
            utf8_offset += ch.len_utf8();
        }
        utf8_offset
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;
        for ch in self.content.chars() {
            if utf8_offset >= offset {
                break;
            }
            utf8_offset += ch.len_utf8();
            utf16_count += ch.len_utf16();
        }
        utf16_count
    }

    fn range_to_utf16(&self, range: Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(index, _)| (index < offset).then_some(index))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(index, _)| (index > offset).then_some(index))
            .unwrap_or(self.content.len())
    }
}

impl EntityInputHandler for TextInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(range_utf16);
        actual_range.replace(self.range_to_utf16(range.clone()));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(self.selected_range.clone()),
            reversed: self.selection_reversed,
        })
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_utf16(range.clone()))
    }

    fn unmark_text(&mut self, _: &mut Window, _: &mut Context<Self>) {
        self.marked_range = None;
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range| self.range_from_utf16(range.clone()))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        self.content =
            (self.content[0..range.start].to_owned() + new_text + &self.content[range.end..])
                .into();
        self.selected_range = range.start + new_text.len()..range.start + new_text.len();
        self.marked_range.take();
        self.last_cursor_activity = Instant::now();
        cx.emit(InputChanged);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range| self.range_from_utf16(range.clone()))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        self.content =
            (self.content[0..range.start].to_owned() + new_text + &self.content[range.end..])
                .into();
        if !new_text.is_empty() {
            self.marked_range = Some(range.start..range.start + new_text.len());
        } else {
            self.marked_range = None;
        }
        self.selected_range = new_selected_range_utf16
            .map(|selected| self.range_from_utf16(selected))
            .map(|selected| range.start + selected.start..range.start + selected.end)
            .unwrap_or_else(|| range.start + new_text.len()..range.start + new_text.len());
        self.last_cursor_activity = Instant::now();
        cx.emit(InputChanged);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let last_layout = self.last_layout.as_ref()?;
        let range = self.range_from_utf16(range_utf16);
        let disp_start = self.content_byte_to_display_byte(range.start);
        let disp_end = self.content_byte_to_display_byte(range.end);
        Some(Bounds::from_corners(
            point(
                (bounds.left() + last_layout.x_for_index(disp_start) - self.scroll_offset)
                    .clamp(bounds.left(), bounds.right()),
                bounds.top(),
            ),
            point(
                (bounds.left() + last_layout.x_for_index(disp_end) - self.scroll_offset)
                    .clamp(bounds.left(), bounds.right()),
                bounds.bottom(),
            ),
        ))
    }

    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        let bounds = self.last_bounds?;
        bounds.contains(&point).then_some(())?;
        let last_layout = self.last_layout.as_ref()?;
        let disp_index = last_layout.index_for_x(point.x - bounds.left() + self.scroll_offset)?;
        let utf8_index = self.display_byte_to_content_byte(disp_index);
        Some(self.offset_to_utf16(utf8_index))
    }
}

fn compute_horizontal_scroll(
    cursor_x: Pixels,
    text_width: Pixels,
    viewport_width: Pixels,
    prev_scroll: Pixels,
) -> Pixels {
    let caret_margin = px(2.0);
    if viewport_width <= caret_margin {
        return px(0.0);
    }
    let visible_right = viewport_width - caret_margin;
    let max_scroll = (text_width + caret_margin - viewport_width).max(px(0.0));
    let mut scroll = prev_scroll.clamp(px(0.0), max_scroll);
    if cursor_x - scroll > visible_right {
        scroll = (cursor_x - visible_right).min(max_scroll);
    } else if cursor_x < scroll {
        scroll = cursor_x.max(px(0.0));
    }
    scroll
}

struct TextElement {
    input: Entity<TextInput>,
}

struct PrepaintState {
    line: Option<ShapedLine>,
    cursor: Option<PaintQuad>,
    selection: Option<PaintQuad>,
    scroll_offset: Pixels,
}

impl IntoElement for TextElement {
    type Element = Self;

    fn into_element(self) -> Self::Element {
        self
    }
}

impl Element for TextElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.0).into();
        style.size.height = window.line_height().into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let t = active_theme(cx);
        let input = self.input.read(cx);
        let is_empty = input.content.is_empty();
        let selected_range = input.selected_range.clone();
        let cursor = input.cursor_offset();
        let style = window.text_style();

        let (display_text, text_color): (SharedString, Hsla) = if is_empty {
            (
                input.placeholder.clone(),
                t.muted_foreground.alpha(0.85).to_hsla(),
            )
        } else if input.is_masked() {
            let bullets: String = std::iter::repeat_n(MASK_BULLET, input.content.chars().count())
                .collect();
            (bullets.into(), style.color)
        } else {
            (input.content.clone(), style.color)
        };

        let disp_cursor = if is_empty {
            0
        } else {
            input.content_byte_to_display_byte(cursor)
        };
        let disp_sel = input.content_byte_to_display_byte(selected_range.start)
            ..input.content_byte_to_display_byte(selected_range.end);

        let run = TextRun {
            len: display_text.len(),
            font: style.font(),
            color: text_color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs = if let Some(marked_range) = input.marked_range.as_ref()
            && !input.is_masked()
        {
            vec![
                TextRun {
                    len: marked_range.start,
                    ..run.clone()
                },
                TextRun {
                    len: marked_range.end - marked_range.start,
                    underline: Some(UnderlineStyle {
                        color: Some(run.color),
                        thickness: px(1.0),
                        wavy: false,
                    }),
                    ..run.clone()
                },
                TextRun {
                    len: display_text.len().saturating_sub(marked_range.end),
                    ..run
                },
            ]
            .into_iter()
            .filter(|r| r.len > 0)
            .collect()
        } else {
            vec![run]
        };

        let font_size = style.font_size.to_pixels(window.rem_size());
        let focused = input.focus_handle.is_focused(window);
        let display_len = if is_empty { 0 } else { display_text.len() };
        let line = window
            .text_system()
            .shape_line(display_text, font_size, &runs, None);
        let cursor_pos = line.x_for_index(disp_cursor);
        let text_width = line.x_for_index(display_len);
        let viewport_width = (bounds.right() - bounds.left()).max(px(0.0));
        let scroll_offset = if focused {
            compute_horizontal_scroll(cursor_pos, text_width, viewport_width, input.scroll_offset)
        } else {
            px(0.0)
        };

        let (selection, cursor_quad) = if disp_sel.is_empty() {
            (
                None,
                Some(fill(
                    Bounds::new(
                        point(bounds.left() + cursor_pos - scroll_offset, bounds.top()),
                        size(px(1.5), bounds.bottom() - bounds.top()),
                    ),
                    t.accent.to_hsla(),
                )),
            )
        } else {
            (
                Some(fill(
                    Bounds::from_corners(
                        point(
                            bounds.left() + line.x_for_index(disp_sel.start) - scroll_offset,
                            bounds.top(),
                        ),
                        point(
                            bounds.left() + line.x_for_index(disp_sel.end) - scroll_offset,
                            bounds.bottom(),
                        ),
                    ),
                    t.selection.to_hsla(),
                )),
                None,
            )
        };

        PrepaintState {
            line: Some(line),
            cursor: cursor_quad,
            selection,
            scroll_offset,
        }
    }

    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let t = active_theme(cx);
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        let line = prepaint.line.take().unwrap();
        let scroll_offset = prepaint.scroll_offset;
        window.with_content_mask(Some(ContentMask { bounds }), |window| {
            if let Some(selection) = prepaint.selection.take() {
                window.paint_quad(selection);
            }
            let _ = line.paint(
                point(bounds.left() - scroll_offset, bounds.top()),
                window.line_height(),
                window,
                cx,
            );
            if focus_handle.is_focused(window)
                && let Some(mut cursor) = prepaint.cursor.take()
            {
                if motion_enabled_for_theme(&t) && window.is_window_active() {
                    let elapsed = self
                        .input
                        .read(cx)
                        .last_cursor_activity
                        .elapsed()
                        .as_secs_f32();
                    let opacity = if elapsed < 0.45 {
                        1.0
                    } else {
                        let cycle = ((elapsed - 0.45) / 1.05) % 1.0;
                        0.22 + 0.78 * (1.0 - breathe(cycle))
                    };
                    cursor.background = t.accent.alpha(opacity).into();
                    window.request_animation_frame();
                }
                window.paint_quad(cursor);
            }
        });
        self.input.update(cx, |input, _| {
            input.last_layout = Some(line);
            input.last_bounds = Some(bounds);
            input.scroll_offset = scroll_offset;
        });
    }
}

impl EventEmitter<InputChanged> for TextInput {}
impl EventEmitter<InputSubmitted> for TextInput {}

impl Render for TextInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = active_theme(cx);
        let is_focused = self.focus_handle.is_focused(window);
        let has_text = !self.content.is_empty();
        let leading_icon = self.leading_icon;
        let show_clear = self.clearable && has_text;
        let show_reveal = self.password && self.revealable && has_text;
        let revealed = self.revealed;
        let entity = cx.entity();
        let anim_id = ("waldo-input-focus", cx.entity_id());

        let bg_idle = theme_color(&t, Color::hex(0xf8f9f5), Color::hex(0x141c22));
        let bg_focus = theme_color(&t, Color::hex(0xffffff), Color::hex(0x12191f));
        let border_idle = t.border;
        let border_focus = t.accent;
        let muted_fg = t.muted_foreground;
        let hover_btn_bg = theme_color(
            &t,
            Color::hex(0x09090b).alpha(0.06),
            Color::hex(0xffffff).alpha(0.08),
        );

        let on_clear = std::rc::Rc::new(cx.listener(|this, _, window, cx| {
            this.clear(cx);
            window.focus(&this.focus_handle);
        }));
        let on_toggle_reveal = std::rc::Rc::new(cx.listener(|this, _, window, cx| {
            this.revealed = !this.revealed;
            window.focus(&this.focus_handle);
            cx.notify();
        }));

        div()
            .flex()
            .items_center()
            .key_context("WaldoTextInput")
            .track_focus(&self.focus_handle)
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::show_character_palette))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::submit))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .w_full()
            .min_w_0()
            .text_size(px(12.5))
            .line_height(px(18.0))
            .text_color(t.foreground.to_hsla())
            .when(self.monospace, |el| el.font_family("monospace"))
            .child(animated_bool(
                anim_id,
                is_focused,
                DURATION_MICRO,
                ease_out_cubic,
                move |focus_t| {
                    let bg = bg_idle.mix(bg_focus, focus_t);
                    let border = border_idle.mix(border_focus, focus_t);
                    let on_clear = std::rc::Rc::clone(&on_clear);
                    let on_toggle_reveal = std::rc::Rc::clone(&on_toggle_reveal);

                    div()
                        .w_full()
                        .min_w_0()
                        .h(px(36.0))
                        .px(px(11.0))
                        .gap(px(7.0))
                        .flex()
                        .items_center()
                        .rounded(px(9.0))
                        .bg(bg)
                        .border_1()
                        .border_color(border.to_hsla())
                        .overflow_hidden()
                        .when_some(leading_icon, |row, ic| {
                            row.child(svg_icon(ic, 14.0, muted_fg))
                        })
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .child(TextElement {
                                    input: entity.clone(),
                                }),
                        )
                        .when(show_reveal, |row| {
                            let eye_icon = if revealed {
                                IconName::EyeOff
                            } else {
                                IconName::Eye
                            };
                            row.child(
                                div()
                                    .id(("reveal-btn", entity.entity_id()))
                                    .w(px(22.0))
                                    .h(px(22.0))
                                    .flex_none()
                                    .rounded(px(5.0))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .hover(move |s| s.bg(hover_btn_bg))
                                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                        cx.stop_propagation();
                                    })
                                    .on_click(move |ev, win, cx| on_toggle_reveal(ev, win, cx))
                                    .child(svg_icon(eye_icon, 13.5, muted_fg)),
                            )
                        })
                        .when(show_clear, |row| {
                            row.child(
                                div()
                                    .id(("clear-btn", entity.entity_id()))
                                    .w(px(20.0))
                                    .h(px(20.0))
                                    .flex_none()
                                    .rounded(px(5.0))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .hover(move |s| s.bg(hover_btn_bg))
                                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                        cx.stop_propagation();
                                    })
                                    .on_click(move |ev, win, cx| on_clear(ev, win, cx))
                                    .child(svg_icon(IconName::X, 12.5, muted_fg)),
                            )
                        })
                        .into_any_element()
                },
            ))
    }
}

impl Focusable for TextInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn horizontal_scroll_tracks_cursor_inside_viewport() {
        assert_eq!(
            compute_horizontal_scroll(px(80.0), px(100.0), px(300.0), px(0.0)),
            px(0.0)
        );
        assert_eq!(
            compute_horizontal_scroll(px(500.0), px(500.0), px(300.0), px(0.0)),
            px(202.0)
        );
        assert_eq!(
            compute_horizontal_scroll(px(350.0), px(500.0), px(300.0), px(202.0)),
            px(202.0)
        );
        assert_eq!(
            compute_horizontal_scroll(px(120.0), px(500.0), px(300.0), px(202.0)),
            px(120.0)
        );
        assert_eq!(
            compute_horizontal_scroll(px(100.0), px(100.0), px(300.0), px(202.0)),
            px(0.0)
        );
    }
}
