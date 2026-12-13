use std::{fmt, ops::Range, path::PathBuf};

use crate::config::Arch;
use crate::diagnostic::{Diagnostic, variant_suffix};

#[derive(thiserror::Error)]
#[error("{}", Diagnostic::list(.diagnostics))]
/// Every problem [`compile`](crate::compile) found in the patch file and its files, one per line.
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
#[error("{kind}{}", variant_suffix(*.variant))]
pub(crate) struct ConfigError {
    pub(crate) span: Range<usize>,
    pub(crate) kind: ConfigErrorKind,
    pub(crate) variant: Option<Arch>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
    #[error("missing `data` or `asm`")]
    MissingContent,
    #[error("`data` and `asm` exclude each other")]
    ContentConflict,
    #[error("`asm` needs `arch`")]
    AsmNeedsArch,
    #[error("`{0}` must not be empty")]
    Empty(&'static str),
    #[error("invalid hex in `{key}`: {reason}")]
    BadHex { key: &'static str, reason: String },
    #[error("`matches` must be at least 1")]
    ZeroMatches,
    #[error("`segment` lists `{segment}` and its section `{segment},{section}`")]
    AreaOverlap { segment: String, section: String },
    #[error("`segment` lists `{0}` twice")]
    AreaDuplicate(String),
    #[error("unknown arch `{0}`")]
    UnknownArch(String),
    #[error("`{0}` is a setting, not a patch name")]
    ReservedName(String),
    #[cfg_attr(not(test), expect(dead_code, reason = "still named by tests"))]
    #[error("`include` is not supported yet")]
    IncludeUnsupported,
    #[error("`{key}` takes no `{kind}` table: use {expected}")]
    UnknownValueKind {
        key: &'static str,
        kind: String,
        expected: &'static str,
    },
    #[error("a `{0}` table must have exactly one key")]
    OneKeyTable(&'static str),
    #[error("`{kind}` must be an integer or a \"0x…\" string from 0 to {max:#x}")]
    Uint { kind: &'static str, max: u64 },
    #[error("`{0}` names no file")]
    EmptyPath(&'static str),
    #[error("`signature` and `address` exclude each other")]
    LocatorConflict,
    #[error("missing `signature` or `address`")]
    MissingLocator,
    #[error("`address` needs `arch`")]
    AddressNeedsArch,
    #[error("`address` excludes `{0}`")]
    AddressExcludes(&'static str),
    #[error(
        "`{0}` is not an arch variant: use `arm64`, `x86_64`, `arm64e`, `\"arm64e.x1\"` or `x86_64h`"
    )]
    UnknownVariant(String),
    #[error(
        "quote the subtype as in `[name.\"arm64e.x1\"]`: unquoted, `arm64e.x1` is two nested tables"
    )]
    SubtypeNeedsQuotes,
    #[error("`arch` and arch variants exclude each other")]
    ArchWithVariants,
    #[error("a variant takes its arch from its name: remove `arch`")]
    ArchInVariant,
    #[error("`description` belongs to the patch, not to a variant")]
    DescriptionInVariant,
    #[error("a composite holds only `description` and `patches`: remove `{0}`")]
    CompositeKey(String),
    #[error("`patches` lists `{0}` twice")]
    ChildTwice(String),
    #[cfg_attr(not(test), expect(dead_code, reason = "still named by tests"))]
    #[error("patches from other files (`file.toml::patch`) are not supported yet")]
    ChildPathUnsupported,
    #[error("a rename takes `file.toml::patch`, got `{0}`")]
    RenameTarget(String),
    #[error("`{0}` needs both a file and a patch name: `file.toml::patch`")]
    BadReference(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub(crate) struct RuleError {
    pub(crate) rule: usize,
    pub(crate) message: String,
    pub(crate) offset: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind}")]
pub(crate) struct CutError {
    pub(crate) span: Option<Range<usize>>,
    pub(crate) kind: CutErrorKind,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum CutErrorKind {
    #[error("{0}")]
    Syntax(String),
    #[error("`import` is not supported: no YARA modules are available")]
    Import,
    #[error("`include` is not supported in rule files")]
    Include,
    #[error("no rule found")]
    NoRules,
    #[error("no rule `{0}`")]
    NotFound(String),
    #[error("found {0} rules, expected one")]
    ManyRules(usize),
    #[error("a rule must have exactly one pattern, found {0}")]
    PatternCount(usize),
    #[error("`global` rules are not supported")]
    Global,
    #[error("`private` rules are not supported: they never report a match")]
    Private,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind}")]
pub(crate) struct AsmError {
    pub(crate) stub: Option<usize>,
    pub(crate) kind: AsmErrorKind,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
pub(crate) enum CompositeError {
    #[error("unknown patch `{0}`")]
    UnknownPatch(String),
    #[error("composites form a cycle: {}", .0.join(" → "))]
    Cycle(Vec<String>),
}

#[expect(dead_code, reason = "skeleton")]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum LinkError {
    #[error("cannot read `{}`: {reason}", .path.display())]
    Unreadable { path: PathBuf, reason: String },
    #[error("`{}` holds no `.toml` file", .0.display())]
    EmptyDir(PathBuf),
    #[error("includes form a cycle: {}", paths(.0))]
    Cycle(Vec<PathBuf>),
    #[error(
        "patch `{name}` is in `{}` and `{}`; import one under another name: \
         {{ new_name = \"{}::{name}\" }}",
        .first.display(),
        .second.display(),
        .rename.display()
    )]
    Clash {
        name: String,
        first: PathBuf,
        second: PathBuf,
        rename: PathBuf,
    },
    #[error("patch `{name}` of `{}` is renamed twice: `{first}` and `{second}`", .file.display())]
    RenamedTwice {
        file: PathBuf,
        name: String,
        first: String,
        second: String,
    },
    #[error("no patch `{name}` in `{}`", .file.display())]
    UnknownIn { file: PathBuf, name: String },
    #[error(
        "`{}` inherits `{setting}` from `{}` and from `{}`, with different directories; set \
         `{setting}` in it",
        .file.display(),
        .first.display(),
        .second.display()
    )]
    BaseConflict {
        file: PathBuf,
        setting: &'static str,
        first: PathBuf,
        second: PathBuf,
    },
}

#[expect(dead_code, reason = "skeleton")]
#[expect(unused_variables, reason = "skeleton")]
fn paths(list: &[PathBuf]) -> String {
    todo!()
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
