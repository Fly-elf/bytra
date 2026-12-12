use std::fmt;

use super::{Matches, Patch};
use crate::macho::Arch;
pub use crate::macho::Family;

pub const fn check_version(version: &str) {
    let expected = env!("CARGO_PKG_VERSION").as_bytes();
    let found = version.as_bytes();
    let mut same = expected.len() == found.len();
    let mut index = 0;
    while same && index < expected.len() {
        same = expected[index] == found[index];
        index += 1;
    }
    assert!(
        same,
        concat!(
            "this is bytra ",
            env!("CARGO_PKG_VERSION"),
            ": use the same version of bytra and bytra-build"
        )
    );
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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scope")
            .field("select", &self.select)
            .field("area", &self.area)
            .field("rules", &format_args!("<{} bytes>", self.rules.len()))
            .finish()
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
    Places(&'static [Place]),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Place {
    Segment(&'static str),
    Section(&'static str, &'static str),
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
