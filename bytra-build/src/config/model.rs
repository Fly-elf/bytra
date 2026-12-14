use std::{fmt, ops::Range, path::PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Config {
    pub(crate) settings: Settings,
    pub(crate) patches: Vec<PatchDef>,
    pub(crate) composites: Vec<CompositeDef>,
    pub(crate) includes: Vec<Include>,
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
    pub(crate) variants: Vec<VariantDef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompositeDef {
    pub(crate) name: Spanned<String>,
    pub(crate) description: Option<String>,
    pub(crate) children: Vec<Spanned<Reference>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Include {
    Path(Spanned<PathBuf>),
    Rename {
        name: Spanned<String>,
        target: Spanned<Qualified>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reference {
    Local(String),
    Qualified(Qualified),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Qualified {
    pub(crate) file: PathBuf,
    pub(crate) name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VariantDef {
    pub(crate) arch: Option<Arch>,
    pub(crate) locator: Locator,
    pub(crate) content: Content,
    pub(crate) expect: Option<Spanned<Value<Vec<u8>>>>,
}

impl VariantDef {
    pub(crate) fn rules_file(&self) -> Option<&Spanned<PathBuf>> {
        match &self.locator {
            Locator::Signature {
                signature: Signature::File { path, .. },
                ..
            } => Some(path),
            Locator::Signature { .. } | Locator::Address(_) => None,
        }
    }

    pub(crate) fn content_file(&self) -> Option<&Spanned<PathBuf>> {
        match &self.content {
            Content::Data(Value::File(path)) | Content::Asm(Value::File(path)) => Some(path),
            Content::Data(Value::Inline(_)) | Content::Asm(Value::Inline(_)) => None,
        }
    }

    pub(crate) fn expect_file(&self) -> Option<&Spanned<PathBuf>> {
        match &self.expect {
            Some(Spanned {
                value: Value::File(path),
                ..
            }) => Some(path),
            Some(_) | None => None,
        }
    }

    pub(crate) fn data_files(&self) -> impl Iterator<Item = &Spanned<PathBuf>> {
        self.content_file().into_iter().chain(self.expect_file())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Locator {
    Signature {
        signature: Signature,
        area: Vec<Place>,
        offset: i64,
        matches: Matches,
        skip_unmatched: bool,
    },
    Address(Spanned<u64>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

impl Arch {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Arch::Arm64 => "arm64",
            Arch::X86_64 => "x86_64",
            Arch::Arm64e => "arm64e",
            Arch::Arm64eX1 => "arm64e.x1",
            Arch::X86_64h => "x86_64h",
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Place {
    Segment(String),
    Section(String, String),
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
