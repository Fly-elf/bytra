use std::{fmt, path::PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Location {
    pub(crate) path: PathBuf,
    pub(crate) line: usize,
    pub(crate) column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Diagnostic {
    pub(crate) location: Option<Location>,
    pub(crate) message: String,
}

impl fmt::Display for Diagnostic {
    #[expect(unused_variables, reason = "skeleton")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!()
    }
}

impl Diagnostic {
    #[expect(unused_variables, reason = "skeleton")]
    pub(crate) fn list(diagnostics: &[Diagnostic]) -> String {
        todo!()
    }
}

#[cfg(test)]
#[path = "unit_tests/diagnostic.rs"]
mod tests;
