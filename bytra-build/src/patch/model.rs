use crate::config::{Arch, Matches, Place};
use crate::diagnostic::{Location, variant_suffix};

pub(crate) struct Patch {
    pub(crate) name: String,
    pub(crate) location: Location,
    pub(crate) description: Option<String>,
    pub(crate) variants: Vec<Variant>,
}

impl Patch {
    pub(crate) fn variant_note(&self, arch: Option<Arch>) -> String {
        if self.variants.len() > 1 {
            variant_suffix(arch)
        } else {
            String::new()
        }
    }
}

#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
pub(crate) struct Composite {
    pub(crate) name: String,
    pub(crate) location: Location,
    pub(crate) description: Option<String>,
    pub(crate) leaves: Vec<usize>,
}

pub(crate) struct Variant {
    pub(crate) arch: Option<Arch>,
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

pub(crate) struct Scope {
    pub(crate) arch: Option<Arch>,
    pub(crate) area: Vec<Place>,
    pub(crate) rules: Vec<u8>,
}
