use crate::config::{Arch, Area, Matches};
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
    pub(crate) scope: usize,
    pub(crate) rule: String,
    pub(crate) offset: i64,
    pub(crate) data: Vec<u8>,
    pub(crate) matches: Matches,
    pub(crate) skip_unmatched: bool,
}

#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
pub(crate) struct Scope {
    pub(crate) arch: Option<Arch>,
    pub(crate) area: Option<Area>,
    pub(crate) rules: Vec<u8>,
}
