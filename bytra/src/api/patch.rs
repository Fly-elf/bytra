use std::iter;

use super::private::Variant;

/// A named patch from the crate's patch file, ready for [`Patcher::apply`](crate::Patcher::apply).
///
/// Patches cannot be built by hand: [`include_patches!`](crate::include_patches) defines one
/// `&'static Patch` constant per patch. Two equal patches count as one, so a patch passed twice is
/// applied once.
///
/// A constant may also be a composite of other patches: passing it applies its children, each once
/// even if several composites, or the patch itself, name it. See
/// [`Patcher::apply`](crate::Patcher::apply) for how composites treat arches the target lacks.
///
/// `&Patch` iterates over itself, so `apply` takes a single patch as well as any collection of
/// them.
///
/// # Examples
///
/// ```no_run
/// # mod patches {
/// #   pub const DISABLE_UPDATE_CHECK: &bytra::Patch = &bytra::__private::leaf("a", &[]);
/// #   pub const HIDE_BANNER: &bytra::Patch = &bytra::__private::leaf("b", &[]);
/// # }
/// use bytra::{Patch, Patcher};
///
/// # fn main() -> Result<(), bytra::Error> {
/// Patcher::target("App").apply(patches::DISABLE_UPDATE_CHECK)?;
/// Patcher::target("App").apply([patches::DISABLE_UPDATE_CHECK, patches::HIDE_BANNER])?;
///
/// let mut chosen: Vec<&Patch> = vec![patches::DISABLE_UPDATE_CHECK];
/// # let quiet = true;
/// if quiet {
///     chosen.push(patches::HIDE_BANNER);
/// }
/// Patcher::target("App").apply(chosen)?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Patch {
    pub(super) name: &'static str,
    pub(super) body: Body,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Body {
    Leaf(&'static [Variant]),
    Group(&'static [&'static Patch]),
}

impl<'p> IntoIterator for &'p Patch {
    type Item = &'p Patch;
    type IntoIter = iter::Once<&'p Patch>;

    fn into_iter(self) -> Self::IntoIter {
        iter::once(self)
    }
}

/// How many signature matches a patch expects in each slice, and which of them it writes.
///
/// Matches are counted per slice, so a fat binary is checked once for every slice the patch
/// selects. Matches count by distinct offset: a rule with several patterns that hit one offset
/// counts it once, while overlapping matches at different offsets each count. A count the variant
/// does not allow, or no match at all unless unmatched slices are skipped, fails with
/// [`PatchErrorKind::MatchCount`](crate::PatchErrorKind::MatchCount).
///
/// The enum is `#[non_exhaustive]`: keep a catch-all arm when matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Matches {
    /// At least one match; every match is written.
    All,
    /// At least one match; only the one at the lowest file offset is written.
    First,
    /// Exactly this many matches, all written. The count is at least 1.
    Exactly(usize),
}
