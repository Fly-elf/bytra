//! Patches Mach-O binaries at byte signatures, from patches declared in TOML and compiled at build time.
//!
//! A patch usually locates its bytes by a signature rather than a fixed address, so it keeps working
//! when a new build of the target moves code around; it can also name an address, and check the
//! bytes there before writing. The patches live in a TOML file that
//! [`bytra-build`] compiles from your build script; [`include_patches!`] turns them into one
//! constant per patch, and a [`Patcher`] applies them to a thin or fat 64-bit Mach-O file, to every
//! arm64 and x86-64 slice the patch selects.
//!
//! Every patch is resolved before anything is written: when one fails, the target is left
//! untouched and the [`Error`] lists every failure, not just the first.
//!
//! The patcher runs on macOS hosts; Windows is not supported.
//!
//! # Examples
//!
//! `patches.toml`, next to `Cargo.toml`:
//!
//! ```toml
//! [disable-update-check]
//! description = "Skip the update check at launch."
//! arch = "arm64"
//! segment = "__TEXT,__text"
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
//! [`Report`] what was written, or found already written; [`Error`] what can fail. The patch file format is documented in
//! [`bytra-build`].
//!
//! # Logging
//!
//! bytra reports what it does through the [`log`] facade and stays silent until the application
//! installs a logger. To see it, install one and filter on `bytra`:
//!
//! ```text
//! RUST_LOG=bytra=debug ./app
//! ```
//!
//! - With [`env_logger`], call `env_logger::init()` at the start of `main`.
//! - With [`tracing-subscriber`], call `tracing_subscriber::fmt::init()`: its default
//!   `tracing-log` feature forwards `log` records to the subscriber.
//!
//! Filter by crate (`bytra=debug`) rather than setting a global level: the YARA-X engine that
//! scans the target logs through `log` as well, and a bare `RUST_LOG=debug` buries bytra's lines
//! under its output.
//!
//! | Level   | What bytra logs |
//! |---------|-----------------|
//! | `info`  | One line per [`Patcher::apply`]: the target, the output file or `in place`, and the patches requested. |
//! | `debug` | The decisions behind a failure or a surprising result: slices found or dropped, segments and sections missing from a slice, hits found against hits expected, how the output was staged. |
//! | `trace` | The flow, step by step: each scan, each write. |
//!
//! For example:
//!
//! ```text
//! patching App into App-patched: disable-update-check
//! ```
//!
//! `warn` is used once: for a write at an `address` that runs past the end of its segment, which is
//! still made. There is no `error` level: every failure is returned as an [`Error`], never logged.
//! All log texts, `info` included, are meant for reading and may change in any release; do not parse
//! them. To compile the levels out, use the `max_level_*` and `release_max_level_*` features of
//! `log`.
//!
#![doc = concat!("[`bytra-build`]: https://docs.rs/bytra-build/", env!("CARGO_PKG_VERSION"), "/bytra_build/")]
//! [`log`]: https://docs.rs/log
//! [`env_logger`]: https://docs.rs/env_logger
//! [`tracing-subscriber`]: https://docs.rs/tracing-subscriber
#[cfg(not(unix))]
compile_error!("bytra supports Unix hosts only");

mod api {
    mod patch;
    mod patcher;
    #[doc(hidden)]
    pub mod private;
    mod report;
    mod resolve;
    mod search;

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
/// `DISABLE_UPDATE_CHECK`), its `description` as the doc comment. A constant you never use does
/// not trigger a `dead_code` warning. A patch of another file that only a composite names, as
/// `"file.toml::patch"`, gets no constant.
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
