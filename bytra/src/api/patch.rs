use std::iter;

use super::private::Variant;

#[derive(Debug, PartialEq, Eq)]
#[expect(missing_docs, reason = "skeleton")]
pub struct Patch {
    pub(super) name: &'static str,
    pub(super) variants: &'static [Variant],
}

impl<'p> IntoIterator for &'p Patch {
    type Item = &'p Patch;
    type IntoIter = iter::Once<&'p Patch>;

    fn into_iter(self) -> Self::IntoIter {
        todo!()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(missing_docs, reason = "skeleton")]
pub enum Matches {
    All,
    First,
    Exactly(usize),
}
