//! The element that shapes and paints the line of a [`TextInput`], its selection and its cursor.

use std::ops::Range;
use std::panic::Location;

use gpui::{
    App, Bounds, ContentMask, Element, ElementId, ElementInputHandler, Entity, GlobalElementId,
    Hsla, InspectorElementId, LayoutId, PaintQuad, Pixels, ShapedLine, SharedString, Style,
    TextAlign, TextRun, TextStyle, UnderlineStyle, Window, fill, point, px, relative, rgb, rgba,
    size,
};

use super::TextInput;
use crate::theme;

pub(super) struct TextElement {
    pub(super) input: Entity<TextInput>,
}

pub(super) struct Prepaint {
    line: Option<ShapedLine>,
    cursor: Option<PaintQuad>,
    selection: Option<PaintQuad>,
    scroll: Pixels,
}

/// The runs of a line of `len` bytes: one style, and an underline under the composition.
fn runs(style: &TextStyle, len: usize, color: Hsla, marked: Option<Range<usize>>) -> Vec<TextRun> {
    let run = TextRun {
        len,
        font: style.font(),
        color,
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    let Some(marked) = marked else {
        return vec![run];
    };
    let underline = Some(UnderlineStyle {
        color: Some(color),
        thickness: px(1.0),
        wavy: false,
    });
    [
        TextRun {
            len: marked.start,
            ..run.clone()
        },
        TextRun {
            len: marked.end - marked.start,
            underline,
            ..run.clone()
        },
        TextRun {
            len: len - marked.end,
            ..run
        },
    ]
    .into_iter()
    .filter(|run| run.len > 0)
    .collect()
}

/// How far the line is shifted left so that the cursor at `cursor` stays inside `width`.
fn scroll_for(previous: Pixels, cursor: Pixels, width: Pixels) -> Pixels {
    if cursor < previous {
        cursor
    } else if cursor > previous + width {
        cursor - width
    } else {
        previous
    }
}

impl Element for TextElement {
    type RequestLayoutState = ();
    type PrepaintState = Prepaint;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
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
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let input = self.input.read(cx);
        let style = window.text_style();
        let empty = input.editor.text().is_empty();
        let (text, color): (SharedString, Hsla) = if empty {
            (input.placeholder.clone(), rgb(theme::TEXT_MUTED).into())
        } else {
            (input.editor.display(input.masked()).into(), style.color)
        };
        let shown = |offset| input.editor.display_offset(offset, input.masked());
        let marked = input
            .editor
            .marked()
            .filter(|_| !empty)
            .map(|marked| shown(marked.start)..shown(marked.end));
        let selected = input.editor.selected();
        let cursor = shown(input.editor.cursor());
        let previous_scroll = input.scroll;

        let runs = runs(&style, text.len(), color, marked);
        let font_size = style.font_size.to_pixels(window.rem_size());
        let line = window
            .text_system()
            .shape_line(text, font_size, &runs, None);

        let scroll = scroll_for(previous_scroll, line.x_for_index(cursor), bounds.size.width);
        let x = |offset| bounds.left() - scroll + line.x_for_index(offset);
        let (selection, cursor) = if selected.is_empty() {
            let quad = fill(
                Bounds::new(
                    point(x(cursor), bounds.top()),
                    size(px(1.5), bounds.size.height),
                ),
                rgb(theme::FOCUS),
            );
            (None, Some(quad))
        } else {
            let quad = fill(
                Bounds::from_corners(
                    point(x(shown(selected.start)), bounds.top()),
                    point(x(shown(selected.end)), bounds.bottom()),
                ),
                rgba(theme::TEXT_SELECTION),
            );
            (Some(quad), None)
        };
        Prepaint {
            line: Some(line),
            cursor,
            selection,
            scroll,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let Some(line) = prepaint.line.take() else {
            return;
        };
        let (focus_handle, shown) = {
            let input = self.input.read(cx);
            (input.focus_handle.clone(), input.read_only())
        };
        let focused = focus_handle.is_focused(window);
        // A shown text takes no typing: it has no input handler, and so no cursor either.
        if !shown {
            window.handle_input(
                &focus_handle,
                ElementInputHandler::new(bounds, self.input.clone()),
                cx,
            );
        }
        let origin = point(bounds.left() - prepaint.scroll, bounds.top());
        let line_height = window.line_height();
        window.with_content_mask(Some(ContentMask { bounds }), |window| {
            // The selection of a shown text goes with the focus: only one value reads as selected.
            if let Some(selection) = prepaint.selection.take()
                && (focused || !shown)
            {
                window.paint_quad(selection);
            }
            // A line that cannot be painted leaves the field blank for this frame, with no cursor
            // over nothing; there is nowhere to report it.
            if line
                .paint(origin, line_height, TextAlign::Left, None, window, cx)
                .is_err()
            {
                return;
            }
            if focused
                && !shown
                && let Some(cursor) = prepaint.cursor.take()
            {
                window.paint_quad(cursor);
            }
        });
        let scroll = prepaint.scroll;
        self.input.update(cx, |input, _| {
            input.last_layout = Some((input.editor.revision(), line));
            input.last_bounds = Some(bounds);
            input.scroll = scroll;
        });
    }
}
