use std::{fmt, io, path::PathBuf};

use crate::api::Matches;
use crate::macho::Arch;

/// The error returned when patching a binary fails.
///
/// The enum is `#[non_exhaustive]`: keep a catch-all arm when matching. When
/// [`Patcher::apply`](crate::Patcher::apply) returns [`Patches`](Error::Patches), nothing was
/// written.
///
/// # Examples
///
/// ```
/// use bytra::Error;
///
/// fn explain(err: &Error) {
///     match err {
///         Error::Patches(errors) => {
///             for error in errors {
///                 eprintln!("{error}");
///             }
///         }
///         other => eprintln!("{other}"),
///     }
/// }
/// ```
///
/// The `Display` text of [`Io`](Error::Io) names the file only; the underlying
/// [`io::Error`] is its [`source`](std::error::Error::source):
///
/// ```
/// use std::{error::Error as _, io};
///
/// let err = bytra::Error::Io {
///     path: "/tmp/app".into(),
///     source: io::Error::from(io::ErrorKind::NotFound),
/// };
/// assert_eq!(err.to_string(), "/tmp/app: I/O error");
/// assert!(err.source().is_some());
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Reading, staging, writing or committing a file failed.
    ///
    /// `source()` returns the [`io::Error`]; its text is not part of the message.
    #[error("{}: I/O error", path.display())]
    Io {
        /// The file that failed: the target when opening, mapping it or writing it in place,
        /// the output file when staging, writing or committing it.
        path: PathBuf,
        /// The underlying I/O error.
        source: io::Error,
    },
    /// The target is not a Mach-O file this crate can read, or is malformed.
    #[error("{}: not a supported Mach-O file: {reason}", path.display())]
    Format {
        /// The target file.
        path: PathBuf,
        /// What is wrong with it, for example a bad magic number or a truncated header.
        reason: String,
    },
    /// One or more patches could not be applied.
    ///
    /// Every failure is collected, so one run reports them all: per-patch failures in patch order,
    /// then overlapping writes, then composites with no applicable child. `Display` prints one
    /// [`PatchError`] per line.
    #[error("{}", PatchError::list(.0))]
    Patches(Vec<PatchError>),
}

/// Why one patch could not be applied, and to which slice.
///
/// `Display` reads `<patch> [<arch>]: <kind>`; the `[<arch>]` part is left out when
/// [`arch`](PatchError::arch) is `None`:
///
/// ```text
/// disable-check [arm64e]: found 0 matches, expected at least 1
/// disable-check: no slice of the target matches the patch's arch
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PatchError {
    /// The patch's name, as written in the patch file.
    ///
    /// A patch that no constant names, only a composite through `"file.toml::patch"`, appears as
    /// `file.toml::patch`.
    pub patch: &'static str,
    /// The slice the failure concerns; `None` when no slice is involved
    /// ([`NotApplicable`](PatchErrorKind::NotApplicable)).
    pub arch: Option<Arch>,
    /// What went wrong.
    pub kind: PatchErrorKind,
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.patch)?;
        if let Some(arch) = self.arch {
            write!(f, " [{arch}]")?;
        }
        write!(f, ": {}", self.kind)
    }
}

impl PatchError {
    fn list(errors: &[PatchError]) -> String {
        errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

impl std::error::Error for PatchError {}

/// The reason a patch failed. `Display` is the sentence after the patch name in [`PatchError`].
///
/// The enum is `#[non_exhaustive]`: keep a catch-all arm when matching.
///
/// # Examples
///
/// ```
/// use bytra::{Matches, PatchErrorKind};
///
/// let kind = PatchErrorKind::MatchCount { expected: Matches::Exactly(2), found: 5 };
/// assert_eq!(kind.to_string(), "found 5 matches, expected 2");
///
/// let kind = PatchErrorKind::OutOfBounds { offset: -0x10 };
/// assert_eq!(kind.to_string(), "write at -0x10 falls outside the slice");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PatchErrorKind {
    /// No slice of the target is one the patch selects; its [`arch`](PatchError::arch) is `None`.
    ///
    /// Also the result when the target has no supported slice at all, such as a 32-bit binary.
    /// For a composite it means none of its children applies, and [`patch`](PatchError::patch)
    /// names the composite.
    #[error("no slice of the target matches the patch's arch")]
    NotApplicable,
    /// None of the segments or sections the patch is restricted to has file bytes in the slice.
    ///
    /// An error even when unmatched slices are skipped.
    #[error("`{scope}` has no file bytes in the slice")]
    ScopeMissing {
        /// The area as the patch names it; several are joined with ` | `, as in
        /// `__TEXT,__text | __TEXT,__const`.
        scope: String,
    },
    /// The signature matched a number of times its [`Matches`] does not allow.
    ///
    /// Counted per slice. Zero matches is an error unless the patch or
    /// [`Patcher::skip_unmatched`](crate::Patcher::skip_unmatched) skips unmatched slices.
    #[error("found {found} matches, expected {}", expected_count(expected))]
    MatchCount {
        /// What the patch asks for. [`All`](Matches::All) and [`First`](Matches::First) read as
        /// `at least 1` in the message.
        expected: Matches,
        /// How many distinct offsets the signature matched in the slice.
        found: usize,
    },
    /// A write would start or end outside its slice.
    ///
    /// For a signature the offset is relative to the match, so a negative one can reach before the
    /// slice. The bytes of an `expect` are bounded the same way.
    #[error("write at {} falls outside the slice", signed_hex(*offset))]
    OutOfBounds {
        /// Absolute file offset where the write would start: the match plus the patch's offset.
        /// Negative when it lies before the start of the file.
        offset: i64,
    },
    /// Two writes cover some of the same bytes and are not identical.
    ///
    /// Writes with the same range and bytes are merged silently. The error is reported on the
    /// write that starts later; if both start together, on the later patch.
    #[error("overlaps `{other}` at {offset:#x}")]
    Overlap {
        /// The patch owning the other write; the patch itself when two of its matches overlap.
        other: &'static str,
        /// File offset where the overlap starts.
        offset: u64,
    },
    /// The patch's `address` does not fall in the file bytes of any segment of the slice.
    ///
    /// Zero-fill areas and segments with no file bytes do not count.
    #[error("address {address:#x} is not in a segment's file bytes")]
    Unmapped {
        /// The virtual address as the patch names it.
        address: u64,
    },
    /// The bytes at a write differ from its `expect` and are not already the new content.
    ///
    /// Checked before every write of a patch that sets `expect`, so a changed binary is left
    /// untouched. The message shows at most 16 bytes of each side; the fields hold them all.
    #[error(
        "expected `{}` at {offset:#x}, found `{}`",
        byte_text(expected),
        byte_text(found)
    )]
    ExpectMismatch {
        /// File offset where the write would start.
        offset: u64,
        /// The bytes the patch expects there.
        expected: &'static [u8],
        /// The bytes found there: as many as `expected` holds.
        found: Vec<u8>,
    },
}

fn expected_count(expected: &Matches) -> String {
    match expected {
        Matches::All | Matches::First => "at least 1".to_owned(),
        Matches::Exactly(n) => n.to_string(),
    }
}

fn byte_text(bytes: &[u8]) -> String {
    const SHOWN: usize = 16;
    let mut text = bytes
        .iter()
        .take(SHOWN)
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    if bytes.len() > SHOWN {
        text.push_str(" …");
    }
    text
}

fn signed_hex(value: i64) -> String {
    let sign = if value < 0 { "-" } else { "" };
    format!("{sign}{:#x}", value.unsigned_abs())
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct Malformed(pub(crate) String);

#[cfg(test)]
#[path = "unit_tests/error.rs"]
mod tests;
