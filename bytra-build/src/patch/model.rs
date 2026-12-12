use crate::config::{Arch, Matches, Place};
use crate::diagnostic::Location;

#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
pub(crate) struct Patch {
    pub(crate) name: String,
    pub(crate) location: Location,
    pub(crate) description: Option<String>,
    pub(crate) variants: Vec<Variant>,
}

#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
pub(crate) struct Variant {
    pub(crate) arch: Option<Arch>,
    pub(crate) locator: Locator,
    pub(crate) data: Vec<u8>,
    pub(crate) expect: Option<Vec<u8>>,
}

#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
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

pub(crate) struct Scope {
    pub(crate) arch: Option<Arch>,
    pub(crate) area: Vec<Place>,
    pub(crate) rules: Vec<u8>,
}
