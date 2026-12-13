pub(crate) struct Module {
    pub(crate) scopes: Vec<Scope>,
    pub(crate) patches: Vec<Patch>,
    #[expect(dead_code, reason = "skeleton")]
    pub(crate) composites: Vec<Composite>,
}

pub(crate) struct Scope {
    pub(crate) select: Select,
    pub(crate) area: Area,
    pub(crate) rules_file: String,
}

pub(crate) enum Select {
    Any,
    Family(Family),
    Subtype(Subtype),
}

pub(crate) enum Family {
    Arm64,
    X86_64,
}

pub(crate) enum Subtype {
    Arm64e,
    Arm64eX1,
    X86_64h,
}

pub(crate) enum Area {
    Whole,
    Places(Vec<Place>),
}

pub(crate) enum Place {
    Segment(String),
    Section(String, String),
}

pub(crate) struct Patch {
    pub(crate) name: String,
    pub(crate) description: Option<String>,
    pub(crate) variants: Vec<Variant>,
}

#[expect(dead_code, reason = "skeleton")]
pub(crate) struct Composite {
    pub(crate) name: String,
    pub(crate) description: Option<String>,
    pub(crate) leaves: Vec<usize>,
}

pub(crate) struct Variant {
    pub(crate) select: Select,
    pub(crate) locator: Locator,
    pub(crate) data: Vec<u8>,
    pub(crate) expect: Option<Vec<u8>>,
}

pub(crate) enum Locator {
    Signature {
        scope: usize,
        rule: String,
        offset: i64,
        matches: Matches,
        skip_unmatched: bool,
    },
    Address(u64),
}

pub(crate) enum Matches {
    All,
    First,
    Exactly(usize),
}
