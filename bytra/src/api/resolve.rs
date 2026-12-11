use super::private::Scope;
use super::{Patch, Report};
use crate::PatchError;
use crate::macho::Slice;
use crate::scan::Hit;

#[expect(dead_code, reason = "skeleton")]
pub(super) enum Scan {
    Missing,
    Hits(Vec<Hit>),
}

#[expect(dead_code, reason = "skeleton")]
pub(super) struct Write {
    pub(super) offset: u64,
    pub(super) bytes: &'static [u8],
}

#[expect(dead_code, reason = "skeleton")]
pub(super) struct Resolved {
    pub(super) writes: Vec<Write>,
    pub(super) report: Report,
}

#[expect(dead_code, reason = "skeleton")]
#[expect(unused_variables, reason = "skeleton")]
pub(super) fn resolve(
    patches: &[&Patch],
    slices: &[Slice],
    skip_unmatched: bool,
    scan: impl FnMut(&Scope, &[usize]) -> Vec<Scan>,
) -> Result<Resolved, Vec<PatchError>> {
    todo!()
}

#[cfg(test)]
#[path = "../unit_tests/api/resolve.rs"]
mod tests;
