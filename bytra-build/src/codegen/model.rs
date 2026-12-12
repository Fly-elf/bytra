pub(crate) struct Module {
    pub(crate) scopes: Vec<Scope>,
    pub(crate) patches: Vec<Patch>,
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

#[expect(dead_code, reason = "skeleton")]
pub(crate) enum Area {
    Whole,
    Places(Vec<Place>),
}

#[expect(dead_code, reason = "skeleton")]
pub(crate) enum Place {
    Segment(String),
    Section(String, String),
}

pub(crate) struct Patch {
    pub(crate) name: String,
    pub(crate) description: Option<String>,
    pub(crate) variants: Vec<Variant>,
}

pub(crate) struct Variant {
    pub(crate) scope: usize,
    pub(crate) rule: String,
    pub(crate) offset: i64,
    pub(crate) data: Vec<u8>,
    pub(crate) matches: Matches,
    pub(crate) skip_unmatched: bool,
}

pub(crate) enum Matches {
    All,
    First,
    Exactly(usize),
}
