use std::{fmt, io, path::PathBuf};

use crate::api::Matches;
use crate::macho::Arch;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
#[expect(missing_docs, reason = "skeleton")]
pub enum Error {
    #[error("{}: I/O error", path.display())]
    Io { path: PathBuf, source: io::Error },
    #[error("{}: not a supported Mach-O file: {reason}", path.display())]
    Format { path: PathBuf, reason: String },
    #[error("{}", PatchError::list(.0))]
    Patches(Vec<PatchError>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(missing_docs, reason = "skeleton")]
pub struct PatchError {
    pub patch: &'static str,
    pub arch: Option<Arch>,
    pub kind: PatchErrorKind,
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.patch)?;
        if let Some(arch) = self.arch {
            write!(f, " [{arch}]")?;
        }
        write!(f, ": {}", self.kind)
    }
}

impl PatchError {
    fn list(errors: &[PatchError]) -> String {
        errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

impl std::error::Error for PatchError {}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
#[expect(missing_docs, reason = "skeleton")]
pub enum PatchErrorKind {
    #[error("no slice of the target matches the patch's arch")]
    NotApplicable,
    #[error("`{scope}` has no file bytes in the slice")]
    ScopeMissing { scope: String },
    #[error("found {found} matches, expected {}", expected_count(expected))]
    MatchCount { expected: Matches, found: usize },
    #[error("write at {} falls outside the slice", signed_hex(*offset))]
    OutOfBounds { offset: i64 },
    #[error("overlaps `{other}` at {offset:#x}")]
    Overlap { other: &'static str, offset: u64 },
}

fn expected_count(expected: &Matches) -> String {
    match expected {
        Matches::All | Matches::First => "at least 1".to_owned(),
        Matches::Exactly(n) => n.to_string(),
    }
}

fn signed_hex(value: i64) -> String {
    let sign = if value < 0 { "-" } else { "" };
    format!("{sign}{:#x}", value.unsigned_abs())
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
pub(crate) struct Malformed(pub(crate) String);

#[cfg(test)]
#[path = "unit_tests/error.rs"]
mod tests;
