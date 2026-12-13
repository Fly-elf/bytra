use crate::macho::Arch;

/// What [`Patcher::apply`](crate::Patcher::apply) did: one [`Entry`] per patch and selected slice.
///
/// With [`skip_unmatched`](crate::Patcher::skip_unmatched), a signature that no longer matches
/// shows up here only, as [`Status::Skipped`]. Applying a patch again shows
/// [`Status::AlreadyApplied`] when `expect` and the locator allow it.
///
/// A composite has no entries of its own: its children appear, each under its own name.
///
/// # Examples
///
/// ```no_run
/// # mod patches {
/// #   pub const DISABLE_UPDATE_CHECK: &bytra::Patch = &bytra::__private::leaf("a", &[]);
/// # }
/// use bytra::{Patcher, Status};
///
/// # fn main() -> Result<(), bytra::Error> {
/// let report = Patcher::target("App")
///     .skip_unmatched()
///     .apply(patches::DISABLE_UPDATE_CHECK)?;
/// for entry in report.entries() {
///     if entry.status == Status::Skipped {
///         eprintln!("{} not applied to the {} slice", entry.patch, entry.arch);
///     }
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub(super) entries: Vec<Entry>,
}

impl Report {
    /// The entries, by patch in the order first passed to `apply`, then by slice in file order.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }
}

/// The outcome of one patch on one slice of the target.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry {
    /// The patch's name, as written in the patch file.
    ///
    /// A patch that no constant names, only a composite through `"file.toml::patch"`, appears as
    /// `file.toml::patch`.
    pub patch: &'static str,
    /// The slice's architecture.
    pub arch: Arch,
    /// Whether the patch was written to the slice, skipped or found already applied.
    pub status: Status,
}

/// Whether a patch was written to a slice, skipped or found already applied.
///
/// The enum is `#[non_exhaustive]`: keep a catch-all arm when matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Status {
    /// The patch was written at every match it selects.
    ///
    /// With `expect`, a write already holding the content is not counted.
    Applied {
        /// How many matches were written: 1 for [`Matches::First`](crate::Matches::First).
        matches: usize,
    },
    /// The signature had no match and unmatched slices are skipped, by
    /// [`Patcher::skip_unmatched`](crate::Patcher::skip_unmatched) or by the patch itself; nothing
    /// was written.
    Skipped,
    /// Every write already holds the patch's content; nothing was written.
    ///
    /// Detected only for patches that set `expect` and whose locator finds the place again after
    /// the write: an `address`, or a signature that does not cover the written bytes (a `??` over
    /// them, or an `offset` past the match). A signature that covers them no longer matches on
    /// the second run, which fails with
    /// [`MatchCount`](crate::PatchErrorKind::MatchCount), or is [`Skipped`](Status::Skipped) when
    /// unmatched slices are skipped.
    AlreadyApplied,
}
