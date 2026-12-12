//! Compiles a TOML patch file into Rust constants from a build script, for the [`bytra`] runtime.
//!
//! This is the build-time half of `bytra`: [`compile`] reads the patch file, checks every patch
//! and compiles its signature, then writes a generated module that [`include_patches!`] pulls
//! into your crate, one constant per patch. Mistakes in the patch file fail the build, with file,
//! line and column, instead of surfacing when the patches are applied. Keep `bytra` and
//! `bytra-build` on the same version: the generated code does not compile otherwise.
//!
//! Each top-level table of the patch file is a patch, its key the patch's name. The name starts
//! with a letter or `_` and holds only ASCII letters, digits, `_` and `-`; its constant is the name
//! in upper case with `-` turned into `_`, and two names giving the same constant are rejected.
//! The keys of a patch:
//!
//! - `signature` (required): the YARA pattern that locates the bytes. Hex bytes, with or without
//!   braces, take [hex pattern] syntax such as `??` wildcards; `"…"` is a [text pattern] (write it
//!   as a TOML literal string, `'"text"'`); `/…/` a [regular expression].
//! - `data` (required): the bytes written at each match, as hex digit pairs, optionally separated
//!   by whitespace.
//! - `offset`: where to write, relative to the start of the match; default 0. An integer or a
//!   string holding a decimal or `0x` hex number, either possibly negative (`"-0x10"`: TOML has no
//!   negative hex integers).
//! - `arch`: the slices to patch. `arm64` and `x86_64` select every slice of that family, `arm64e`,
//!   `arm64e.x1` and `x86_64h` only that subtype; without it every slice.
//! - `segment` or `section`, not both: where in the slice to search, one name or an array of them,
//!   a section written as `"__TEXT,__text"`. Every listed one present in the slice is searched;
//!   none present is an error when the patch is applied. Without either, the whole slice is
//!   searched.
//! - `matches`: how many matches a slice must have. `"all"` (the default) writes every match and
//!   needs at least one, `"first"` writes only the one at the lowest offset, an integer `n` needs
//!   exactly `n`.
//! - `skip_unmatched`: `true` skips a slice with no match instead of failing; default `false`.
//! - `description`: the constant's doc comment.
//!
//! Any other key is an error.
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
//!
//! [hide-beta-badge]
//! segment = "__TEXT"
//! signature = '"(Beta)"'
//! data = "00"
//! matches = "first"
//! ```
//!
//! `build.rs`, with `bytra-build` under `[build-dependencies]` and `bytra` under
//! `[dependencies]`:
//!
//! ```no_run
//! fn main() -> Result<(), bytra_build::Error> {
//!     bytra_build::compile("patches.toml")
//! }
//! ```
//!
//! The crate then names the patches as `DISABLE_UPDATE_CHECK` and `HIDE_BETA_BADGE` in the
//! module where it calls [`include_patches!`], and applies them with [`bytra::Patcher`].
//!
//! [hex pattern]: https://virustotal.github.io/yara-x/docs/writing_rules/hex-patterns/
//! [text pattern]: https://virustotal.github.io/yara-x/docs/writing_rules/text-patterns/
//! [regular expression]: https://virustotal.github.io/yara-x/docs/writing_rules/regular-expressions/
#![doc = concat!("[`bytra`]: https://docs.rs/bytra/", env!("CARGO_PKG_VERSION"), "/bytra/")]
#![doc = concat!(
    "[`bytra::Patcher`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/struct.Patcher.html"
)]
#![doc = concat!(
    "[`include_patches!`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/macro.include_patches.html"
)]
mod api {
    mod compile;

    pub use compile::compile;
}

mod diagnostic;
mod error;

mod codegen {
    mod generate;
    mod model;

    pub(crate) use generate::generate;
    pub(crate) use model::{Area, Family, Matches, Module, Patch, Scope, Select, Subtype, Variant};
}

mod config {
    mod model;
    mod parse;

    pub(crate) use model::{Arch, Area, Config, Matches, PatchDef, Spanned};
    pub(crate) use parse::parse;
}

mod patch {
    mod model;
    mod set;

    pub(crate) use model::{Patch, Scope, Variant};
    pub(crate) use set::PatchSet;
}

mod rules;

pub use api::compile;
pub use error::Error;

#[cfg(test)]
mod layer_tests {
    mod codegen;
    mod config;
    mod patch;
    mod rules;
}
