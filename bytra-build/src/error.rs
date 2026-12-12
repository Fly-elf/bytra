use std::{fmt, ops::Range, path::PathBuf};

use crate::diagnostic::Diagnostic;

#[derive(thiserror::Error)]
#[error("{}", Diagnostic::list(.diagnostics))]
/// Every problem [`compile`](crate::compile) found in the patch file, one per line.
///
/// Each line reads `file:line:column: message`, or just the message when the problem has no
/// place in a file. `Debug` prints the same text, so a build script that returns the error from
/// `main`, or unwraps it, shows the list as is.
///
/// # Examples
///
/// Reporting each problem as a cargo error, from `build.rs`:
///
/// ```no_run
/// if let Err(error) = bytra_build::compile("patches.toml") {
///     for line in error.to_string().lines() {
///         println!("cargo::error={line}");
///     }
/// }
/// ```
pub struct Error {
    pub(crate) diagnostics: Vec<Diagnostic>,
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind}")]
pub(crate) struct ConfigError {
    pub(crate) span: Range<usize>,
    pub(crate) kind: ConfigErrorKind,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[expect(dead_code, reason = "skeleton")]
pub(crate) enum ConfigErrorKind {
    #[error("{0}")]
    Syntax(String),
    #[error("`{0}` is not a patch table")]
    NotATable(String),
    #[error("unknown key `{0}`")]
    UnknownKey(String),
    #[error("`{key}` must be {expected}")]
    WrongType {
        key: &'static str,
        expected: &'static str,
    },
    #[error("missing `{0}`")]
    MissingKey(&'static str),
    #[error("missing `data` or `asm`")]
    MissingContent,
    #[error("`data` and `asm` exclude each other")]
    ContentConflict,
    #[error("`asm` needs `arch`")]
    AsmNeedsArch,
    #[error("`@path` values are not supported yet")]
    FileValueUnsupported,
    #[error("table values are not supported yet")]
    TableValueUnsupported,
    #[error("`data` must not be empty")]
    EmptyData,
    #[error("invalid hex in `{key}`: {reason}")]
    BadHex { key: &'static str, reason: String },
    #[error("`matches` must be at least 1")]
    ZeroMatches,
    #[error("`segment` and `section` exclude each other")]
    AreaConflict,
    #[error("unknown arch `{0}`")]
    UnknownArch(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub(crate) struct RuleError {
    pub(crate) rule: usize,
    pub(crate) message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind}")]
#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
pub(crate) struct AsmError {
    pub(crate) stub: Option<usize>,
    pub(crate) kind: AsmErrorKind,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
pub(crate) enum AsmErrorKind {
    #[error(
        "`llc` not found at `{}`: run `rustup component add llvm-tools`, or add \
         `components = [\"llvm-tools\"]` to `rust-toolchain.toml`",
        .0.display()
    )]
    LlcMissing(PathBuf),
    #[error("cannot locate `llc`: {0}")]
    Locate(String),
    #[error("cannot run `llc`: {0}")]
    Run(String),
    #[error("{message}")]
    Syntax {
        line: usize,
        column: usize,
        message: String,
    },
    #[error("`asm` assembles to no bytes")]
    Empty,
    #[error("`asm` calls or branches outside itself: only self-contained code is supported")]
    Relocation,
    #[error("`asm` leaves its section: write only the code to patch in")]
    LeavesSection,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind}")]
pub(crate) struct NameError {
    pub(crate) patch: usize,
    pub(crate) kind: NameErrorKind,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum NameErrorKind {
    #[error("patch name `{0}` must start with a letter or `_` and use only `A-Z a-z 0-9 _ -`")]
    Invalid(String),
    #[error("patch names `{name}` and `{other}` give the same constant")]
    Collision { name: String, other: String },
}
