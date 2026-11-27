//! Escaping of untrusted text for display.
//!
//! Usernames and process names are chosen by administrators or by processes
//! themselves. Every display layer (the probe, the desktop application) must pass them
//! through these functions so that control characters cannot manipulate a terminal and
//! invisible or direction-changing characters cannot make one name look like another.

use std::fmt::Write as _;

/// Escapes a column value: control characters, whitespace and backslashes are
/// replaced so the value cannot split columns or manipulate a terminal. An empty value
/// is rendered as `\u{0}` so that it still occupies a column.
pub fn escape_field(text: &str) -> String {
    let out = escape(text, true);
    if out.is_empty() {
        "\\u{0}".to_string()
    } else {
        out
    }
}

/// Escapes free text for a comment line: control characters, invisible formatting
/// characters and backslashes; spaces are kept.
pub fn escape_text(text: &str) -> String {
    escape(text, false)
}

fn escape(text: &str, escape_whitespace: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if c.is_control()
            || is_invisible_format(c)
            || (escape_whitespace && c.is_whitespace())
        {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// Characters that are invisible, reorder text or break lines, and could make a name
/// look like a different one: soft hyphen, combining grapheme joiner, Arabic letter
/// mark, Hangul fillers, Mongolian vowel separator, zero-width characters, directional
/// marks, line and paragraph separators, embeddings, overrides and isolates, word
/// joiner and invisible operators, byte order mark, interlinear annotations and tags.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{AD}'
            | '\u{34F}'
            | '\u{61C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_field_escapes_control_whitespace_and_backslash() {
        assert_eq!(escape_field("alice"), "alice");
        assert_eq!(escape_field("a b"), "a\\u{20}b");
        assert_eq!(escape_field("\u{1b}[31mred"), "\\u{1b}[31mred");
        assert_eq!(escape_field("tab\there"), "tab\\u{9}here");
        assert_eq!(escape_field("back\\slash"), "back\\\\slash");
        assert_eq!(escape_field("\u{85}"), "\\u{85}");
        assert_eq!(escape_field(""), "\\u{0}");
    }

    #[test]
    fn invisible_format_characters_are_escaped() {
        assert_eq!(escape_field("root\u{202E}xyz"), "root\\u{202e}xyz");
        assert_eq!(escape_field("a\u{200B}b"), "a\\u{200b}b");
        assert_eq!(escape_field("\u{FEFF}x"), "\\u{feff}x");
        assert_eq!(escape_text("x\u{2066}y"), "x\\u{2066}y");
        assert_eq!(escape_field("root\u{E0041}"), "root\\u{e0041}");
        assert_eq!(escape_text("a\u{2028}b"), "a\\u{2028}b");
        assert_eq!(escape_field("\u{3164}"), "\\u{3164}");
        assert_eq!(escape_field("café"), "café");
    }

    #[test]
    fn escape_text_keeps_spaces_but_escapes_controls() {
        assert_eq!(escape_text("read failed: x\ny"), "read failed: x\\u{a}y");
    }
}
