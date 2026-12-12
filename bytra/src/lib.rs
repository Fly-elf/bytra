//! Patches Mach-O binaries at byte signatures, from patches declared in TOML and compiled at build time.
//!
//! Each patch locates its bytes by a signature rather than a fixed address, so it keeps working when
//! a new build of the target moves code around. The patches live in a TOML file that
//! [`bytra-build`] compiles from your build script; [`include_patches!`] turns them into one
//! constant per patch, and a [`Patcher`] applies them to a thin or fat 64-bit Mach-O file, to every
//! arm64 and x86-64 slice the patch selects.
//!
//! Every patch is resolved before anything is written: when one fails, the target is left
//! untouched and the [`Error`] lists every failure, not just the first.
//!
//! # Examples
//!
//! `patches.toml`, next to `Cargo.toml`:
//!
//! ```toml
//! [disable-update-check]
//! description = "Skip the update check at launch."
//! arch = "arm64"
//! section = "__TEXT,__text"
//! signature = "FD 7B BF A9 FD 03 00 91 ?? ?? ?? 94"
//! offset = 8
//! data = "1F 20 03 D5"
//! ```
//!
//! `build.rs`, with `bytra-build` under `[build-dependencies]`:
//!
//! ```ignore
//! fn main() -> Result<(), bytra_build::Error> {
//!     bytra_build::compile("patches.toml")
//! }
//! ```
//!
//! `src/main.rs`:
//!
//! ```no_run
//! mod patches {
//! #   /*
//!     bytra::include_patches!();
//! #   */
//! #   pub const DISABLE_UPDATE_CHECK: &bytra::Patch =
//! #       &bytra::__private::leaf("disable-update-check", &[]);
//! }
//!
//! fn main() -> Result<(), bytra::Error> {
//!     let report = bytra::Patcher::target("/Applications/App.app/Contents/MacOS/App")
//!         .out("App-patched")
//!         .apply(patches::DISABLE_UPDATE_CHECK)?;
//!     for entry in report.entries() {
//!         println!("{} [{}]: {:?}", entry.patch, entry.arch, entry.status);
//!     }
//!     Ok(())
//! }
//! ```
//!
//! [`Patcher`] covers writing in place or to another file and tolerating missing matches;
//! [`Report`] what was written; [`Error`] what can fail. The patch file format is documented in
//! [`bytra-build`].
//!
#![doc = concat!("[`bytra-build`]: https://docs.rs/bytra-build/", env!("CARGO_PKG_VERSION"), "/bytra_build/")]
mod api {
    mod patch;
    mod patcher;
    #[doc(hidden)]
    pub mod private;
    mod report;
    mod resolve;

    pub use patch::{Matches, Patch};
    pub use patcher::Patcher;
    pub use report::{Entry, Report, Status};
}

mod error;

mod fs {
    mod map;
    mod stage;
    mod write;

    pub(crate) use map::Map;
    pub(crate) use stage::Staged;
    pub(crate) use write::write;
}

mod macho {
    mod arch;
    mod parse;

    pub use arch::{Arch, Family};
    pub(crate) use parse::{Slice, parse};
}

mod scan;

pub use api::{Entry, Matches, Patch, Patcher, Report, Status};
pub use error::{Error, PatchError, PatchErrorKind};
pub use macho::Arch;

#[doc(hidden)]
pub use api::private as __private;

/// Includes the patches `bytra-build` generated from the crate's patch file.
///
/// Call it inside a module of its own: it expands to the items [`bytra_build::compile`] writes
/// from the build script. Each patch becomes a `pub const` [`&Patch`](Patch), named after
/// the patch in upper case with `-` turned into `_` (`disable-update-check` becomes
/// `DISABLE_UPDATE_CHECK`), its `description` as the doc comment.
///
/// The expansion fails to compile when the build script did not run `compile`, or when
/// `bytra-build`'s version differs from this crate's: keep both on the same version.
///
/// # Examples
///
/// ```no_run
/// mod patches {
/// #   /*
///     bytra::include_patches!();
/// #   */
/// #   pub const DISABLE_UPDATE_CHECK: &bytra::Patch =
/// #       &bytra::__private::leaf("disable-update-check", &[]);
/// }
///
/// # fn main() -> Result<(), bytra::Error> {
/// bytra::Patcher::target("App").apply(patches::DISABLE_UPDATE_CHECK)?;
/// # Ok(())
/// # }
/// ```
///
#[doc = concat!(
    "[`bytra_build::compile`]: https://docs.rs/bytra-build/",
    env!("CARGO_PKG_VERSION"),
    "/bytra_build/fn.compile.html"
)]
#[macro_export]
macro_rules! include_patches {
    () => {
        include!(concat!(env!("OUT_DIR"), "/bytra/patches.rs"));
    };
}

#[cfg(test)]
mod layer_tests {
    mod fs;
    mod macho;
    mod scan;
}
