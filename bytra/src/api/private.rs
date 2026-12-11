use std::fmt;

use super::{Matches, Patch};
use crate::macho::Arch;
pub use crate::macho::Family;

#[expect(unused_variables, reason = "skeleton")]
pub const fn check_version(version: &str) {
    todo!()
}

pub const fn leaf(name: &'static str, variants: &'static [Variant]) -> Patch {
    Patch { name, variants }
}

#[derive(PartialEq, Eq)]
pub struct Scope {
    pub select: Select,
    pub area: Area,
    pub rules: &'static [u8],
}

impl fmt::Debug for Scope {
    #[expect(unused_variables, reason = "skeleton")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Select {
    Any,
    Family(Family),
    Exact(Arch),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Area {
    Whole,
    Segments(&'static [&'static str]),
    Sections(&'static [(&'static str, &'static str)]),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Variant {
    pub scope: &'static Scope,
    pub rule: &'static str,
    pub offset: i64,
    pub data: &'static [u8],
    pub matches: Matches,
    pub skip_unmatched: bool,
}

#[cfg(test)]
#[path = "../unit_tests/api/private.rs"]
mod tests;
