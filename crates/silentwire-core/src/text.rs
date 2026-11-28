//! Escaping of untrusted text for display.
//!
//! Usernames and process names are chosen by administrators or by processes
//! themselves. Every display layer (the probe, the desktop application) must pass them
//! through these functions so that control characters cannot manipulate a terminal and
//! invisible or direction-changing characters cannot make one name look like another.

use std::fmt::Write as _;

/// Longest path shown in an explanation; longer paths are shortened with "…".
pub const MAX_PATH_IN_EXPLANATION: usize = 256;

/// A value inside backticks for an explanation. The value must already be escaped;
/// backticks in it are escaped too, so it cannot end its quotation.
pub fn quoted(value: &str) -> String {
    format!("`{}`", value.replace('`', "\\u{60}"))
}

/// A path for an explanation: escaped and shortened to
/// [`MAX_PATH_IN_EXPLANATION`] characters with "…" if longer.
pub fn shown_path(path: &str) -> String {
    let escaped = escape_text(path);
    if escaped.chars().count() > MAX_PATH_IN_EXPLANATION {
        let mut short: String = escaped.chars().take(MAX_PATH_IN_EXPLANATION).collect();
        short.push('…');
        short
    } else {
        escaped
    }
}

/// A path for an explanation: escaped, shortened and quoted.
pub fn quoted_path(path: &str) -> String {
    quoted(&shown_path(path))
}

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
/// look like a different one. Covers Unicode's `Default_Ignorable_Code_Point` set
/// (soft hyphen, zero-width and joiner characters, variation selectors, Hangul fillers,
/// Khmer and Mongolian invisible marks, musical formatting, tags), all remaining format
/// characters (`Cf`: directional marks and overrides, prepended concatenation marks,
/// interlinear annotations, Egyptian hieroglyph format controls) and the line and
/// paragraph separators. Confusable visible letters (e.g. Cyrillic "о") are not
/// addressed; the displayed PID remains the reliable identifier.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{AD}'
            | '\u{34F}'
            | '\u{600}'..='\u{605}'
            | '\u{61C}'
            | '\u{6DD}'
            | '\u{70F}'
            | '\u{890}'..='\u{891}'
            | '\u{8E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// A name for display in the desktop application: control, invisible and
/// direction-changing characters and backslashes are escaped as by [`escape_text`];
/// commas are escaped too, so a name cannot fake an additional list entry; inner spaces
/// stay readable. Empty or whitespace-only names are shown explicitly, and leading or
/// trailing whitespace is escaped, so a name cannot look blank or like another name.
pub fn display_name(name: &str) -> String {
    if name.trim().is_empty() {
        return format!(
            "(empty name{})",
            if name.is_empty() { "" } else { ": whitespace" }
        );
    }
    let escaped = escape_text(name).replace(',', "\\u{2c}");
    let start = escaped.len() - escaped.trim_start().len();
    let end = escaped.trim_end().len();
    let escape_ws = |s: &str| -> String {
        s.chars()
            .map(|c| format!("\\u{{{:x}}}", u32::from(c)))
            .collect()
    };
    format!(
        "{}{}{}",
        escape_ws(escaped.get(..start).unwrap_or_default()),
        escaped.get(start..end).unwrap_or_default(),
        escape_ws(escaped.get(end..).unwrap_or_default())
    )
}

/// Removes control and invisible characters (the ones [`escape_text`] would escape,
/// except backslashes), so that searching for `curl` also finds a name that contains
/// zero-width characters between the letters.
pub fn strip_invisible(text: &str) -> String {
    text.chars()
        .filter(|&c| !c.is_control() && !is_invisible_format(c))
        .collect()
}

/// Case folding for search: lower-cases each character independently, so both sides of
/// a comparison fold identically (unlike `str::to_lowercase`, whose Greek final-sigma
/// rule depends on the surrounding text).
pub fn fold_case(text: &str) -> String {
    text.chars().flat_map(char::to_lowercase).collect()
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

    #[test]
    fn variation_selectors_and_other_ignorables_are_escaped() {
        for (input, expected) in [
            ("sshd\u{FE0F}", "sshd\\u{fe0f}"),
            ("a\u{E0101}", "a\\u{e0101}"),
            ("a\u{180B}", "a\\u{180b}"),
            ("a\u{17B4}", "a\\u{17b4}"),
            ("a\u{1D173}", "a\\u{1d173}"),
            ("a\u{600}", "a\\u{600}"),
            ("a\u{13430}", "a\\u{13430}"),
            ("a\u{1BCA0}", "a\\u{1bca0}"),
        ] {
            assert_eq!(escape_text(input), expected, "{input:?}");
        }
        // Ordinary non-ASCII text stays readable.
        assert_eq!(escape_text("Ελληνικά Кириллица"), "Ελληνικά Кириллица");
    }

    #[test]
    fn display_name_keeps_spaces_and_marks_problem_names() {
        assert_eq!(display_name("Isolated Web Co"), "Isolated Web Co");
        assert_eq!(display_name("x (1), sshd"), "x (1)\\u{2c} sshd");
        assert_eq!(display_name(""), "(empty name)");
        assert_eq!(display_name("   "), "(empty name: whitespace)");
        assert_eq!(display_name("sshd "), "sshd\\u{20}");
        assert_eq!(display_name("\u{3000}sshd"), "\\u{3000}sshd");
        assert_eq!(display_name("cur\u{200B}l"), "cur\\u{200b}l");
    }

    #[test]
    fn strip_invisible_removes_hidden_characters_only() {
        assert_eq!(strip_invisible("cur\u{200B}l\u{202E}"), "curl");
        assert_eq!(strip_invisible("a\nb"), "ab");
        assert_eq!(strip_invisible("a\\b c"), "a\\b c");
    }

    #[test]
    fn fold_case_is_independent_of_context() {
        // str::to_lowercase would turn a final Σ into ς at the end of "ΟΔΥΣ".
        assert_eq!(fold_case("ΟΔΥΣ"), "οδυσ");
        assert!(fold_case("ΟΔΥΣΣΕΑΣ").contains(&fold_case("ΟΔΥΣ")));
        assert_eq!(fold_case("CHROME"), "chrome");
    }
}
