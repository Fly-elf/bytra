use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Config {
    pub(crate) patches: Vec<PatchDef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PatchDef {
    pub(crate) name: Spanned<String>,
    pub(crate) description: Option<String>,
    pub(crate) arch: Option<Arch>,
    pub(crate) area: Option<Area>,
    pub(crate) signature: Spanned<String>,
    pub(crate) offset: i64,
    pub(crate) content: Content,
    pub(crate) matches: Matches,
    pub(crate) skip_unmatched: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(dead_code, reason = "skeleton")]
pub(crate) enum Content {
    Data(Vec<u8>),
    Asm(Spanned<String>),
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
