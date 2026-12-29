//! The editing model of a single-line field: its text, selection and composition range, with no
//! window. Offsets are UTF-8 bytes and lie on character boundaries.

use std::ops::Range;

use unicode_segmentation::UnicodeSegmentation;
use zeroize::Zeroizing;

/// What a concealed field draws in place of each grapheme.
const MASK: &str = "•";

/// The text of a field and where the person is in it.
pub(super) struct Editor {
    // A field may hold a master password, so every edit builds a new buffer and wipes the old one:
    // growing a `String` in place leaves its old bytes behind in freed memory (`TM-MEM-12`).
    content: Zeroizing<String>,
    /// How many times the text changed.
    revision: u64,
    selected: Range<usize>,
    reversed: bool,
    marked: Option<Range<usize>>,
}

impl Editor {
    pub(super) fn new() -> Self {
        Self {
            content: Zeroizing::new(String::new()),
            revision: 0,
            selected: 0..0,
            reversed: false,
            marked: None,
        }
    }

    pub(super) fn text(&self) -> &str {
        &self.content
    }

    /// A number that changes with every change of the text, so that what was made from the text
    /// is told to be stale without keeping a copy of it.
    pub(super) const fn revision(&self) -> u64 {
        self.revision
    }

    pub(super) fn selected(&self) -> Range<usize> {
        self.selected.clone()
    }

    pub(super) fn selected_text(&self) -> &str {
        &self.content[self.selected.clone()]
    }

    pub(super) const fn reversed(&self) -> bool {
        self.reversed
    }

    /// The range an input method is composing, if any.
    pub(super) fn marked(&self) -> Option<Range<usize>> {
        self.marked.clone()
    }

    /// The end of the selection that moves.
    pub(super) const fn cursor(&self) -> usize {
        if self.reversed {
            self.selected.start
        } else {
            self.selected.end
        }
    }

    pub(super) const fn move_to(&mut self, offset: usize) {
        self.selected = offset..offset;
        self.reversed = false;
    }

    pub(super) const fn select_to(&mut self, offset: usize) {
        if self.reversed {
            self.selected.start = offset;
        } else {
            self.selected.end = offset;
        }
        if self.selected.end < self.selected.start {
            self.reversed = !self.reversed;
            self.selected = self.selected.end..self.selected.start;
        }
    }

    pub(super) fn select_all(&mut self) {
        self.selected = 0..self.content.len();
        self.reversed = false;
    }

    pub(super) const fn set_selected(&mut self, range: Range<usize>) {
        self.selected = range;
        self.reversed = false;
    }

    pub(super) const fn unmark(&mut self) {
        self.marked = None;
    }

    /// The start of the grapheme before `offset`.
    pub(super) fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find(|(index, _)| *index < offset)
            .map_or(0, |(index, _)| index)
    }

    /// The end of the grapheme at `offset`.
    pub(super) fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find(|(index, _)| *index > offset)
            .map_or(self.content.len(), |(index, _)| index)
    }

    /// Replaces `range`, or the composition, or the selection, in that order, and puts the cursor
    /// after the new text.
    pub(super) fn replace(&mut self, range: Option<Range<usize>>, text: &str) {
        let text = &one_line(text);
        let range = self.target(range);
        self.splice(range.clone(), text);
        self.move_to(range.start + text.len());
        self.marked = None;
    }

    /// As [`Self::replace`], and the new text becomes the composition. `selected_utf16` is the
    /// selection inside the new text, in UTF-16 units from its start.
    pub(super) fn replace_and_mark(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        selected_utf16: Option<Range<usize>>,
    ) {
        let text = &one_line(text);
        let range = self.target(range);
        self.splice(range.clone(), text);
        let end = range.start + text.len();
        self.marked = (!text.is_empty()).then_some(range.start..end);
        let selected = selected_utf16.map_or(end..end, |selected| {
            let length = text.encode_utf16().count();
            let start = self.offset_to_utf16(range.start);
            self.range_from_utf16(
                &(start + selected.start.min(length)..start + selected.end.min(length)),
            )
        });
        self.set_selected(selected);
    }

    /// Deletes the selection, or the grapheme before the cursor. False when there was nothing to
    /// delete.
    pub(super) fn delete_backward(&mut self) -> bool {
        if self.selected.is_empty() {
            let previous = self.previous_boundary(self.cursor());
            if previous == self.cursor() {
                return false;
            }
            self.select_to(previous);
        }
        self.replace(None, "");
        true
    }

    /// Deletes the selection, or the grapheme after the cursor. False when there was nothing to
    /// delete.
    pub(super) fn delete_forward(&mut self) -> bool {
        if self.selected.is_empty() {
            let next = self.next_boundary(self.cursor());
            if next == self.cursor() {
                return false;
            }
            self.select_to(next);
        }
        self.replace(None, "");
        true
    }

    pub(super) fn clear(&mut self) {
        self.revision += 1;
        self.content = Zeroizing::new(String::new());
        self.move_to(0);
        self.marked = None;
    }

    pub(super) fn len_utf16(&self) -> usize {
        self.content.encode_utf16().count()
    }

    pub(super) fn offset_to_utf16(&self, offset: usize) -> usize {
        self.content[..offset].encode_utf16().count()
    }

    /// The offset of the UTF-16 unit `offset`, or the end of the text when it is past it.
    pub(super) fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut units = 0;
        for (index, character) in self.content.char_indices() {
            if units >= offset {
                return index;
            }
            units += character.len_utf16();
        }
        self.content.len()
    }

    pub(super) fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    pub(super) fn range_from_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range.start)..self.offset_from_utf16(range.end)
    }

    /// What the field draws: the text, or one mask per grapheme, so that a concealed text never
    /// reaches the text system.
    pub(super) fn display(&self, concealed: bool) -> String {
        if concealed {
            MASK.repeat(self.content.graphemes(true).count())
        } else {
            self.content.as_str().to_owned()
        }
    }

    /// The offset in [`Self::display`] of the offset `offset` of the text.
    pub(super) fn display_offset(&self, offset: usize, concealed: bool) -> usize {
        if concealed {
            MASK.len() * self.content[..offset].graphemes(true).count()
        } else {
            offset
        }
    }

    /// The offset in the text of the offset `offset` of [`Self::display`].
    pub(super) fn text_offset(&self, offset: usize, concealed: bool) -> usize {
        if concealed {
            self.content
                .grapheme_indices(true)
                .nth(offset / MASK.len())
                .map_or(self.content.len(), |(index, _)| index)
        } else {
            offset
        }
    }

    fn target(&self, range: Option<Range<usize>>) -> Range<usize> {
        range
            .or_else(|| self.marked.clone())
            // An `Option`: no error is dropped.
            // arch-lint: allow(no-silent-result-drop)
            .unwrap_or_else(|| self.selected.clone())
    }

    fn splice(&mut self, range: Range<usize>, text: &str) {
        let mut next = Zeroizing::new(String::with_capacity(
            self.content.len() - range.len() + text.len(),
        ));
        next.push_str(&self.content[..range.start]);
        next.push_str(text);
        next.push_str(&self.content[range.end..]);
        self.content = next;
        self.revision += 1;
    }
}

/// `text` as the one line a field holds: a line break becomes a space, whoever brings it — the
/// keyboard, the clipboard, an input method or the program. A space is as long as the break it
/// replaces, so no offset into `text` moves.
fn one_line(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.replace(['\r', '\n'], " "))
}

#[cfg(test)]
mod tests {
    use super::*;

    // "e" with a combining acute accent: two characters, one grapheme.
    const ACCENTED: &str = "e\u{301}";
    // Three people joined by zero-width joiners: five characters, one grapheme.
    const FAMILY: &str = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";

    fn typed(text: &str) -> Editor {
        let mut editor = Editor::new();
        editor.replace(None, text);
        editor
    }

    #[test]
    fn typing_replaces_the_selection_and_leaves_the_cursor_after_it() {
        let mut editor = typed("alice@example.test");
        editor.set_selected(0..5);
        editor.replace(None, "bob");
        assert_eq!(editor.text(), "bob@example.test");
        assert_eq!(editor.selected(), 3..3);
    }

    #[test]
    fn a_line_break_becomes_a_space_whoever_brings_it_and_no_offset_moves() {
        let mut editor = typed("one\r\ntwo");
        assert_eq!(editor.text(), "one  two");
        assert_eq!(editor.selected(), 8..8);
        // An input method composes a text with a break in it, and selects what follows the break.
        editor.replace_and_mark(Some(0..3), "a\nb", Some(2..3));
        assert_eq!(editor.text(), "a b  two");
        assert_eq!(editor.marked(), Some(0..3));
        assert_eq!(editor.selected(), 2..3);
    }

    #[test]
    fn every_change_of_the_text_has_a_revision_of_its_own_and_a_move_has_none() {
        let mut editor = typed("ab");
        let typed = editor.revision();
        editor.move_to(0);
        editor.select_all();
        assert_eq!(editor.revision(), typed);
        editor.replace(None, "ab");
        let again = editor.revision();
        assert_ne!(again, typed);
        editor.clear();
        assert_ne!(editor.revision(), again);
    }

    #[test]
    fn backspace_deletes_one_grapheme_not_one_character() {
        let mut editor = typed(&format!("a{ACCENTED}{FAMILY}"));
        assert!(editor.delete_backward());
        assert_eq!(editor.text(), format!("a{ACCENTED}"));
        assert!(editor.delete_backward());
        assert_eq!(editor.text(), "a");
    }

    #[test]
    fn deleting_at_an_end_reports_that_nothing_changed() {
        let mut editor = typed("a");
        assert!(!editor.delete_forward());
        editor.move_to(0);
        assert!(!editor.delete_backward());
        assert_eq!(editor.text(), "a");
    }

    #[test]
    fn delete_removes_the_grapheme_after_the_cursor() {
        let mut editor = typed(&format!("{FAMILY}b"));
        editor.move_to(0);
        assert!(editor.delete_forward());
        assert_eq!(editor.text(), "b");
    }

    #[test]
    fn selecting_past_the_anchor_turns_the_selection_around() {
        let mut editor = typed("abcdef");
        editor.move_to(3);
        editor.select_to(5);
        assert_eq!((editor.selected(), editor.cursor()), (3..5, 5));
        editor.select_to(1);
        assert_eq!((editor.selected(), editor.cursor()), (1..3, 1));
        assert!(editor.reversed());
    }

    #[test]
    fn a_concealed_field_draws_one_mask_per_grapheme_and_nothing_of_the_text() {
        let secret = format!("pass{ACCENTED}{FAMILY}");
        let editor = typed(&secret);
        let shown = editor.display(true);
        assert_eq!(shown, MASK.repeat(6));
        assert!(secret.chars().all(|character| !shown.contains(character)));
        assert_eq!(editor.display(false), secret);
    }

    #[test]
    fn display_offsets_of_a_concealed_field_map_back_to_the_same_grapheme() {
        let editor = typed(&format!("a{ACCENTED}{FAMILY}z"));
        let boundaries: Vec<usize> = editor
            .text()
            .grapheme_indices(true)
            .map(|(index, _)| index)
            .chain([editor.text().len()])
            .collect();
        for (grapheme, &offset) in boundaries.iter().enumerate() {
            let shown = editor.display_offset(offset, true);
            assert_eq!(shown, grapheme * MASK.len());
            assert_eq!(editor.text_offset(shown, true), offset);
        }
    }

    #[test]
    fn utf16_offsets_count_a_character_outside_the_basic_plane_as_two() {
        let editor = typed("e\u{1F642}\u{6F22}");
        assert_eq!(editor.len_utf16(), 4);
        assert_eq!(editor.range_from_utf16(&(1..3)), 1..5);
        assert_eq!(editor.range_to_utf16(&(1..5)), 1..3);
        assert_eq!(editor.offset_from_utf16(99), editor.text().len());
    }

    #[test]
    fn a_composition_is_replaced_by_the_next_text_of_the_input_method() {
        let mut editor = typed("AZ");
        editor.move_to(1);
        editor.replace_and_mark(None, "\u{6F22}", Some(1..1));
        assert_eq!(editor.text(), "A\u{6F22}Z");
        assert_eq!(editor.marked(), Some(1..4));
        assert_eq!(editor.selected(), 4..4);
        editor.replace(None, "k");
        assert_eq!(editor.text(), "AkZ");
        assert_eq!(editor.marked(), None);
    }

    #[test]
    fn clearing_empties_the_field() {
        let mut editor = typed("secret");
        editor.clear();
        assert_eq!(editor.text(), "");
        assert_eq!(editor.selected(), 0..0);
    }
}
