use std::path::PathBuf;

use super::{Diagnostic, Location};

fn at(path: &str, line: usize, column: usize, message: &str) -> Diagnostic {
    Diagnostic {
        location: Some(Location {
            path: PathBuf::from(path),
            line,
            column,
        }),
        message: message.to_owned(),
    }
}

fn bare(message: &str) -> Diagnostic {
    Diagnostic {
        location: None,
        message: message.to_owned(),
    }
}

#[test]
fn display_prefixes_the_message_with_file_line_and_column() {
    let diagnostic = at("patches.toml", 3, 14, "unknown key `bogus`");

    assert_eq!(
        diagnostic.to_string(),
        "patches.toml:3:14: unknown key `bogus`"
    );
}

#[test]
fn display_keeps_a_directory_in_the_path() {
    let diagnostic = at("/tmp/work/patches.toml", 1, 2, "missing `data`");

    assert_eq!(
        diagnostic.to_string(),
        "/tmp/work/patches.toml:1:2: missing `data`"
    );
}

#[test]
fn display_prints_the_bare_message_without_a_location() {
    let diagnostic = bare("OUT_DIR is not set");

    assert_eq!(diagnostic.to_string(), "OUT_DIR is not set");
}

#[test]
fn display_does_not_alter_a_message_that_contains_colons() {
    let diagnostic = at(
        "p.toml",
        2,
        1,
        "syntax error: expecting BYTE or `(`, found `4`",
    );

    assert_eq!(
        diagnostic.to_string(),
        "p.toml:2:1: syntax error: expecting BYTE or `(`, found `4`"
    );
}

#[test]
fn display_prints_multi_digit_lines_and_columns_in_full() {
    let diagnostic = at("p.toml", 1203, 118, "m");

    assert_eq!(diagnostic.to_string(), "p.toml:1203:118: m");
}

#[test]
fn list_of_one_diagnostic_is_its_display() {
    let list = Diagnostic::list(&[at("p.toml", 4, 1, "unknown key `x`")]);

    assert_eq!(
        list.lines().collect::<Vec<_>>(),
        ["p.toml:4:1: unknown key `x`"]
    );
}

#[test]
fn list_puts_each_diagnostic_on_its_own_line_in_order() {
    let list = Diagnostic::list(&[
        at("p.toml", 4, 1, "first"),
        bare("second"),
        at("p.toml", 9, 3, "third"),
    ]);

    assert_eq!(
        list.lines().collect::<Vec<_>>(),
        ["p.toml:4:1: first", "second", "p.toml:9:3: third"]
    );
}

#[test]
fn list_joins_with_newlines_and_no_trailing_one() {
    let list = Diagnostic::list(&[bare("one"), bare("two")]);

    assert_eq!(list, "one\ntwo");
}

#[test]
fn list_of_nothing_is_empty() {
    assert_eq!(Diagnostic::list(&[]), "");
}

#[test]
fn list_lines_match_the_display_of_each_diagnostic() {
    let diagnostics = [
        at("a.toml", 1, 1, "one"),
        bare("two"),
        at("b.toml", 7, 5, "three"),
    ];

    let list = Diagnostic::list(&diagnostics);

    assert!(
        list.lines().eq(diagnostics
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>())
    );
}
