use std::{ops::Range, path::Path};

use super::files::Files;
use crate::diagnostic::Location;

// Span lookups in one TOML file of the tree (`file` is its index), plus the files it names.
#[derive(Clone, Copy)]
pub(super) struct Places<'a> {
    pub(super) file: usize,
    pub(super) path: &'a Path,
    pub(super) source: &'a str,
    pub(super) files: &'a Files,
}

impl Places<'_> {
    pub(super) fn value(&self, span: &Range<usize>) -> Location {
        locate(self.path, self.source, span.start)
    }

    pub(super) fn in_value(&self, span: &Range<usize>, text: &str, offset: usize) -> Location {
        let (line, column) = line_column(text, offset);
        self.in_string(span, line, column)
    }

    pub(super) fn in_string(&self, span: &Range<usize>, line: usize, column: usize) -> Location {
        locate_in_string(self.path, self.source, span, line, column)
    }

    pub(super) fn in_file(&self, index: usize, offset: usize) -> Location {
        let text = self.files.text(index).unwrap_or_default();
        locate(self.files.path(index), text, offset)
    }
}

fn locate_in_string(
    path: &Path,
    source: &str,
    value: &Range<usize>,
    line: usize,
    column: usize,
) -> Location {
    let raw = &source[value.clone()];
    let delimiter = if raw.starts_with("'''") || raw.starts_with("\"\"\"") {
        3
    } else {
        1
    };
    if raw.contains('\\') || raw.len() < delimiter * 2 {
        return locate(path, source, value.start);
    }
    let mut start = value.start + delimiter;
    if delimiter == 3 {
        let body = &source[start..];
        if body.starts_with('\n') {
            start += 1;
        } else if body.starts_with("\r\n") {
            start += 2;
        }
    }
    let end = value.end - delimiter;
    let mut line_start = start;
    for _ in 1..line {
        match source[line_start..end].find('\n') {
            Some(newline) => line_start += newline + 1,
            None => return locate(path, source, value.start),
        }
    }
    let mut location = locate(path, source, line_start);
    location.column += column.saturating_sub(1);
    location
}

pub(super) fn locate(path: &Path, source: &str, offset: usize) -> Location {
    let (line, column) = line_column(source, offset);
    Location {
        path: path.to_path_buf(),
        line,
        column,
    }
}

fn line_column(text: &str, offset: usize) -> (usize, usize) {
    let head = &text[..text.floor_char_boundary(offset)];
    let line_start = head.rfind('\n').map_or(0, |i| i + 1);
    (
        head.matches('\n').count() + 1,
        head[line_start..].chars().count() + 1,
    )
}
