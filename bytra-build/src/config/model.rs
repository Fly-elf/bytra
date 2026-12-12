use std::{ops::Range, path::PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Config {
    pub(crate) settings: Settings,
    pub(crate) patches: Vec<PatchDef>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) rules: Option<Spanned<PathBuf>>,
    pub(crate) data: Option<Spanned<PathBuf>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PatchDef {
    pub(crate) name: Spanned<String>,
    pub(crate) description: Option<String>,
    pub(crate) arch: Option<Arch>,
    pub(crate) area: Option<Area>,
    pub(crate) signature: Signature,
    pub(crate) offset: i64,
    pub(crate) content: Content,
    pub(crate) matches: Matches,
    pub(crate) skip_unmatched: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(dead_code, reason = "skeleton")]
pub(crate) enum Signature {
    Pattern(Spanned<String>),
    Rule(Spanned<String>),
    File {
        path: Spanned<PathBuf>,
        rule: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Content {
    Data(Value<Vec<u8>>),
    Asm(Value<Spanned<String>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(dead_code, reason = "skeleton")]
pub(crate) enum Value<T> {
    Inline(T),
    File(Spanned<PathBuf>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arch {
    Arm64,
    X86_64,
    Arm64e,
    Arm64eX1,
    X86_64h,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Area {
    Segments(Vec<String>),
    Sections(Vec<(String, String)>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Matches {
    All,
    First,
    Exactly(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Spanned<T> {
    pub(crate) value: T,
    pub(crate) span: Range<usize>,
}
