use super::Composite;
use super::Patch;
use super::failures::Failures;
use super::place::Places;
use crate::config::CompositeDef;

#[expect(dead_code, reason = "skeleton")]
#[expect(unused_variables, reason = "skeleton")]
pub(super) fn flatten(
    places: Places<'_>,
    defs: Vec<CompositeDef>,
    patches: &[Patch],
    failures: &mut Failures,
) -> Vec<Composite> {
    todo!()
}
