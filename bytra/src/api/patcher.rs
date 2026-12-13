//! The `apply` flow.
//!
//! `apply` maps the target and parses its Mach-O slices, then resolves every patch: each scope
//! is scanned once and a failing patch is collected, not raised. If any patch failed, `apply`
//! returns them all and writes nothing. Otherwise it writes the result: with `out` set, to a
//! staged file that is committed over `out` only after the write succeeds; without it, in place
//! on the target, after the map is released so the file is no longer borrowed.

use std::path::PathBuf;

use log::{debug, info, trace};

use super::private::{Area, Place, Scope};
use super::resolve::{Scan, resolve};
use super::{Patch, Report, Status};
use crate::scan::Rules;
use crate::{Error, fs, macho};

/// Applies patches to a Mach-O binary, in place or to a separate output file.
///
/// A builder: set the options, then call [`apply`](Patcher::apply). Nothing touches the
/// filesystem before `apply`.
///
/// # Examples
///
/// ```no_run
/// # mod patches {
/// #   pub const DISABLE_UPDATE_CHECK: &bytra::Patch = &bytra::__private::leaf("a", &[]);
/// # }
/// use bytra::Patcher;
///
/// # fn main() -> Result<(), bytra::Error> {
/// let report = Patcher::target("/Applications/App.app/Contents/MacOS/App")
///     .out("App-patched")
///     .apply(patches::DISABLE_UPDATE_CHECK)?;
/// println!("{report:?}");
/// # Ok(())
/// # }
/// ```
#[must_use]
#[derive(Debug, Clone)]
pub struct Patcher {
    target: PathBuf,
    out: Option<PathBuf>,
    skip_unmatched: bool,
}

impl Patcher {
    /// Starts a patcher for the binary at `path`, patched in place unless [`out`](Patcher::out) is set.
    ///
    /// The binary is a thin or fat 64-bit Mach-O file; slices of other kinds, such as 32-bit ones,
    /// are ignored.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # mod patches {
    /// #   pub const DISABLE_UPDATE_CHECK: &bytra::Patch = &bytra::__private::leaf("a", &[]);
    /// # }
    /// # fn main() -> Result<(), bytra::Error> {
    /// bytra::Patcher::target("App").apply(patches::DISABLE_UPDATE_CHECK)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn target(path: impl Into<PathBuf>) -> Self {
        Self {
            target: path.into(),
            out: None,
            skip_unmatched: false,
        }
    }

    /// Writes the patched binary to `path`, leaving the target untouched.
    ///
    /// An existing file at `path` is replaced. The result is built in a temporary file in `path`'s
    /// directory and renamed over it, so `path` never holds a partial result; it gets the target's
    /// permissions. On success `path` always exists, a plain copy of the target when no patch
    /// writes anything.
    pub fn out(mut self, path: impl Into<PathBuf>) -> Self {
        self.out = Some(path.into());
        self
    }

    /// Skips a slice where a patch's signature has no match, instead of failing.
    ///
    /// Applies to every patch; a patch can also ask for it alone in the patch file. Other failures
    /// stay errors, a match count that [`Matches`](crate::Matches) does not allow included. A
    /// skipped slice appears in the [`Report`] as [`Status::Skipped`](crate::Status::Skipped):
    /// check it, or a signature broken by a new build of the target goes unnoticed.
    pub fn skip_unmatched(mut self) -> Self {
        self.skip_unmatched = true;
        self
    }

    /// Resolves every patch against the target, then writes them all, or nothing if any fails.
    ///
    /// Takes one [`Patch`] or any collection of them; a patch passed twice is applied once. Each
    /// patch is applied to every slice its arch selects, and must match there as its
    /// [`Matches`](crate::Matches) says. An empty collection still reads the target and returns an
    /// empty [`Report`].
    ///
    /// A composite expands to its children, each applied once. Inside a composite, a child whose
    /// arch the target lacks is skipped; a composite with no applicable child fails with
    /// [`NotApplicable`](crate::PatchErrorKind::NotApplicable) under its own name. A child passed
    /// directly keeps failing when its arch is absent, even if a composite also names it.
    ///
    /// Applying patches to a file they already patched is safe for a patch that sets `expect`: it
    /// reports [`Status::AlreadyApplied`](crate::Status::AlreadyApplied) and writes nothing.
    ///
    /// Logs one `info` line per call, even when it then fails; see the [crate docs](crate#logging).
    ///
    /// <div class="warning">
    ///
    /// Patching a signed binary invalidates its code signature, and macOS kills an arm64 process
    /// whose signature is invalid. bytra does not sign: re-sign the result yourself, for instance
    /// ad hoc with `codesign --force --sign - <path>` or the [`signers`](https://docs.rs/signers)
    /// crate.
    ///
    /// </div>
    ///
    /// # Errors
    ///
    /// - [`Error::Io`] when a file cannot be read or written: the target when opening it or
    ///   writing it in place, the [`out`](Patcher::out) file when producing it.
    /// - [`Error::Format`] when the target is not a Mach-O file or is malformed.
    /// - [`Error::Patches`] with every patch failure; nothing has been written.
    ///
    /// Only an I/O error while writing in place can leave the target partly patched.
    ///
    /// # Panics
    ///
    /// Panics if the signatures compiled into the patches cannot be loaded, which means the
    /// generated files are corrupt or were produced by a different version of `bytra-build`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # mod patches {
    /// #   pub const DISABLE_UPDATE_CHECK: &bytra::Patch = &bytra::__private::leaf("a", &[]);
    /// # }
    /// # fn main() {
    /// use bytra::{Error, Patcher};
    ///
    /// match Patcher::target("App").apply(patches::DISABLE_UPDATE_CHECK) {
    ///     Ok(report) => println!("{} entries", report.entries().len()),
    ///     Err(Error::Patches(errors)) => {
    ///         for error in errors {
    ///             eprintln!("{error}");
    ///         }
    ///     }
    ///     Err(other) => eprintln!("{other}"),
    /// }
    /// # }
    /// ```
    pub fn apply<'p>(self, patches: impl IntoIterator<Item = &'p Patch>) -> Result<Report, Error> {
        let io = |path: &PathBuf| {
            let path = path.clone();
            move |source| Error::Io { path, source }
        };

        let mut unique: Vec<&Patch> = Vec::new();
        for patch in patches {
            if unique.contains(&patch) {
                debug!("dropping duplicate patch {}", patch.name);
            } else {
                unique.push(patch);
            }
        }

        let names = if unique.is_empty() {
            "no patches".to_owned()
        } else {
            unique
                .iter()
                .map(|patch| patch.name)
                .collect::<Vec<_>>()
                .join(", ")
        };
        match &self.out {
            Some(out) => info!(
                "patching {} into {}: {names}",
                self.target.display(),
                out.display()
            ),
            None => info!("patching {} in place: {names}", self.target.display()),
        }

        let map = fs::Map::open(&self.target).map_err(io(&self.target))?;
        let slices = macho::parse(&map).map_err(|macho_error| Error::Format {
            path: self.target.clone(),
            reason: macho_error.0,
        })?;

        let resolved = resolve(
            &unique,
            &slices,
            &map,
            self.skip_unmatched,
            |scope, indices| scan_scope(&map, &slices, scope, indices),
        )
        .inspect_err(|errors| debug!("apply failed: {} patch errors", errors.len()))
        .map_err(Error::Patches)?;
        let entries = resolved.report.entries();
        let skipped = entries
            .iter()
            .filter(|entry| entry.status == Status::Skipped)
            .count();
        debug!(
            "resolved {} entries ({} applied, {skipped} skipped), {} writes",
            entries.len(),
            entries.len() - skipped,
            resolved.writes.len()
        );

        let writes: Vec<(u64, &[u8])> = resolved
            .writes
            .iter()
            .map(|write| (write.offset, write.bytes))
            .collect();

        match &self.out {
            Some(out) => {
                let staged = fs::Staged::create(&self.target, out).map_err(io(out))?;
                fs::write(staged.path(), &writes).map_err(io(out))?;
                staged.commit().map_err(io(out))?;
            }
            None => {
                drop(map);
                if !writes.is_empty() {
                    debug!("writing {} patches in place", writes.len());
                    fs::write(&self.target, &writes).map_err(io(&self.target))?;
                }
            }
        }
        Ok(resolved.report)
    }
}

fn scan_scope(data: &[u8], slices: &[macho::Slice], scope: &Scope, indices: &[usize]) -> Vec<Scan> {
    let rules = Rules::load(scope.rules);
    trace!("scope scan over {} slices", indices.len());
    indices
        .iter()
        .map(|&index| {
            let slice = &slices[index];
            let ranges = area_ranges(slice, &scope.area);
            if ranges.is_empty() {
                debug!("{} slice: no listed segment or section present", slice.arch);
                return Scan::Missing;
            }
            Scan::Hits(
                ranges
                    .into_iter()
                    .flat_map(|range| {
                        let hits = rules.scan(data, range.clone());
                        trace!(
                            "scanned {} slice {:#x}..{:#x}: {} hits",
                            slice.arch,
                            range.start,
                            range.end,
                            hits.len()
                        );
                        hits
                    })
                    .collect(),
            )
        })
        .collect()
}

fn area_ranges(slice: &macho::Slice, area: &Area) -> Vec<std::ops::Range<usize>> {
    match area {
        Area::Whole => vec![slice.range.clone()],
        Area::Places(places) => places
            .iter()
            .filter_map(|place| match place {
                Place::Segment(name) => {
                    let range = slice.segment(name);
                    if range.is_none() {
                        debug!("{} slice: segment {name} absent", slice.arch);
                    }
                    range
                }
                Place::Section(segment, section) => {
                    let range = slice.section(segment, section);
                    if range.is_none() {
                        debug!("{} slice: section {segment},{section} absent", slice.arch);
                    }
                    range
                }
            })
            .collect(),
    }
}
