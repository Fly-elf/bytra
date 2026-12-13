use std::{fmt, path::PathBuf};

use crate::config::Arch;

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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.location {
            Some(location) => write!(
                f,
                "{}:{}:{}: {}",
                location.path.display(),
                location.line,
                location.column,
                self.message
            ),
            None => f.write_str(&self.message),
        }
    }
}

impl Diagnostic {
    pub(crate) fn at(location: Location, message: String) -> Self {
        Self {
            location: Some(location),
            message,
        }
    }

    pub(crate) fn unplaced(message: String) -> Self {
        Self {
            location: None,
            message,
        }
    }

    pub(crate) fn list(diagnostics: &[Diagnostic]) -> String {
        diagnostics
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

pub(crate) fn variant_suffix(arch: Option<Arch>) -> String {
    arch.map_or_else(String::new, |arch| format!(" (variant `{arch}`)"))
}

#[cfg(test)]
#[path = "unit_tests/diagnostic.rs"]
mod tests;
