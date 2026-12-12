//! Compiles a TOML patch file into Rust constants from a build script, for the [`bytra`] runtime.
//!
//! [`compile`] checks every patch and fails the build, at file, line and column, on any mistake;
//! [`include_patches!`] then brings in one constant per patch. Keep `bytra` and `bytra-build` on
//! the same version: the generated code does not compile otherwise.
//!
//! `Cargo.toml`:
//!
//! ```toml
#![doc = concat!("[dependencies]\nbytra = \"", env!("CARGO_PKG_VERSION"), "\"\n")]
#![doc = concat!("[build-dependencies]\nbytra-build = \"", env!("CARGO_PKG_VERSION"), "\"")]
//! ```
//!
//! `build.rs`:
//!
//! ```no_run
//! fn main() -> Result<(), bytra_build::Error> {
//!     bytra_build::compile("patches.toml")
//! }
//! ```
//!
//! `src/main.rs`, then applying the patches with [`bytra::Patcher`]:
//!
//! ```ignore
//! mod patches {
//!     bytra::include_patches!(); // pub const DISABLE_UPDATE_CHECK: &bytra::Patch, …
//! }
//! ```
//!
//! # The patch file
//!
//! `patches.toml`, next to `Cargo.toml`. Each table is one patch:
//!
//! ```toml
//! [disable-update-check]                    # name: constant DISABLE_UPDATE_CHECK
//! description = "Skip the update check."    # doc comment of the constant
//! arch = "arm64"                            # slices to patch
//! section = "__TEXT,__text"                 # where in the slice to search
//! signature = "FD 7B BF A9 ?? ?? ?? 94"     # bytes to find
//! offset = 4                                # where to write, from the match start
//! data = "1F 20 03 D5"                      # bytes to write (or `asm`, below)
//! matches = 1                               # matches each slice must have
//! skip_unmatched = true                     # a slice with no match is skipped, not an error
//! ```
//!
//! Only `signature` and one of `data` or `asm` are required. The constant is the name in upper
//! case with `-` turned into `_`; a name starts with a letter or `_` and holds only letters,
//! digits, `_` and `-`.
//!
//! ## Signatures
//!
//! | Form | `signature` | Finds |
//! |---|---|---|
//! | [hex] | `"48 8B ?? 08"` | `48 8B`, any byte, `08` |
//! | [hex] | `"E8 [4] ( 74 \| 75 )"` | `E8`, any 4 bytes, then `74` or `75` |
//! | [text] | `'"(Beta)"'` | the text `(Beta)` |
//! | [regex] | `'/v[0-9]+\.[0-9]+/'` | `v1.2`, `v10.0`, … |
//!
//! Hex may also be written in braces, `"{ 48 8B ?? 08 }"`. Write text and regex in single quotes,
//! a TOML literal string, so their quotes and backslashes reach the pattern as written.
//!
//! ## Where the bytes go
//!
//! `data` is written `offset` bytes from the start of each match:
//!
//! ```text
//! signature = "E8 ?? ?? ?? ?? 84 C0"   offset = 5   data = "31 C0"
//!
//! before   E8 10 20 30 40 84 C0
//! after    E8 10 20 30 40 31 C0
//!          ^              ^
//!          match start    +5
//!
//! signature = "C3"   offset = -2   data = "90 90"
//!
//! before   41 5C C3
//! after    90 90 C3
//!          ^     ^
//!          -2    match start
//! ```
//!
//! For a hex offset, use a string: `offset = "0x10"` or `"-0x10"`. The written bytes may reach past
//! the match, but must stay inside the slice.
//!
//! ## Writing the bytes as assembly
//!
//! `asm` replaces `data`: the code is assembled when the build script runs, and its bytes are
//! written like `data`. It needs `arch`, to know the instruction set.
//!
//! ```toml
//! [trial-days-arm64]
//! arch = "arm64"
//! signature = "E0 00 80 52 C0 03 5F D6"    # mov w0, #7 ; ret
//! asm = '''
//! mov w0, #30
//! ret
//! '''
//!
//! [trial-days-x86_64]
//! arch = "x86_64"
//! signature = "B8 07 00 00 00 C3"          # mov eax, 7 ; ret
//! asm = '''
//! .att_syntax
//! movl $30, %eax
//! ret
//! '''
//! ```
//!
//! | | |
//! |---|---|
//! | `arch` | `"arm64"`, `"arm64e"`, `"arm64e.x1"` assemble as arm64; `"x86_64"`, `"x86_64h"` as x86-64 |
//! | x86-64 syntax | Intel without prefixes (`mov eax, 1`); `.att_syntax` on its first line switches that patch to AT&T |
//! | arm64 instructions | every instruction is accepted for every subtype, `pacibsppc` and `ldraa` included |
//! | self-contained | no `call`, `bl` or branch to anything outside the patch |
//! | labels | local to each patch: two patches may both define `.Lend:` |
//! | string | write it as a literal string (`'''…'''`), so `\` stays as written and errors point at their line |
//!
//! ### Requirement
//!
//! The assembler is `llc` from rustup's `llvm-tools` component, looked up in the toolchain that
//! runs the build. Without it the build fails; install it once with either of:
//!
//! ```sh
//! rustup component add llvm-tools
//! ```
//!
//! ```toml
//! # rust-toolchain.toml
//! [toolchain]
//! components = ["llvm-tools"]
//! ```
//!
//! ### Assembly errors
//!
//! Each line is reported where the `asm` string starts, except an assembly error, which points at
//! its line and column in the string (at the start of the string when it holds `\` escapes).
//!
//! ```text
//! patches.toml:6:3: invalid instruction mnemonic 'bogus'
//! patches.toml:9:7: `asm` assembles to no bytes
//! patches.toml:14:7: `asm` calls or branches outside itself: only self-contained code is supported
//! patches.toml:19:7: `asm` leaves its section: write only the code to patch in
//! patches.toml:3:1: `asm` needs `arch`
//! patches.toml:1:2: missing `data` or `asm`
//! patches.toml:5:1: `data` and `asm` exclude each other
//! patches.toml:4:7: `llc` not found at `…/bin/llc`: run `rustup component add llvm-tools`, or add `components = ["llvm-tools"]` to `rust-toolchain.toml`
//! ```
//!
//! ## Which slices
//!
//! ```toml
//! arch = "arm64"
//! ```
//!
//! | `arch` | Patches |
//! |---|---|
//! | none | every slice |
//! | `"arm64"` | every arm64 slice: arm64, arm64e, arm64e.x1 |
//! | `"x86_64"` | every x86-64 slice: x86_64, x86_64h |
//! | `"arm64e"`, `"arm64e.x1"`, `"x86_64h"` | only slices of that subtype |
//!
//! ## Where to search
//!
//! ```toml
//! segment = "__TEXT"                              # one segment
//! section = "__TEXT,__text"                       # one section, "SEGMENT,section"
//! section = ["__TEXT,__text", "__TEXT,__const"]   # several
//! ```
//!
//! Use `segment` or `section`, not both; without either the whole slice is searched. Of a list,
//! every one present in the slice is searched; none present fails when the patches are applied.
//!
//! ## How many matches
//!
//! ```toml
//! matches = "first"
//! skip_unmatched = true
//! ```
//!
//! | `matches` | Each slice needs | Written |
//! |---|---|---|
//! | `"all"` (default) | at least 1 match | every match |
//! | `"first"` | at least 1 match | the match at the lowest offset |
//! | `2` | exactly 2 matches | every match |
//!
//! With `skip_unmatched = true` a slice with no match is skipped instead of failing;
//! [`bytra::Patcher::skip_unmatched`] does the same for every patch.
//!
//! # Keys
//!
//! | Key | Required | Value | Default |
//! |---|---|---|---|
//! | `signature` | yes | hex, `'"text"'` or `'/regex/'` | |
//! | `data` | one of `data`, `asm` | hex bytes, `"90 90"` | |
//! | `asm` | one of `data`, `asm` | assembly source; needs `arch` | |
//! | `offset` | no | integer, or string `"0x10"`, `"-0x10"` | `0` |
//! | `arch` | no | `"arm64"`, `"arm64e"`, `"arm64e.x1"`, `"x86_64"`, `"x86_64h"` | every slice |
//! | `segment` | no | name or array of names | whole slice |
//! | `section` | no | `"SEGMENT,section"` or array of them | whole slice |
//! | `matches` | no | `"all"`, `"first"` or integer ≥ 1 | `"all"` |
//! | `skip_unmatched` | no | `true` or `false` | `false` |
//! | `description` | no | string | |
//!
//! Any other key is an error.
//!
//! # Errors
//!
//! ```toml
//! [disable-update-check]
//! arch = "arm65"
//! signature = "FD 7B BF A9"
//! data = "1F 20 03 D"
//! macthes = 1
//! ```
//!
//! fails the build with:
//!
//! ```text
//! patches.toml:2:8: unknown arch `arm65`
//! patches.toml:4:8: invalid hex in `data`: `D` has an odd number of hex digits
//! patches.toml:5:1: unknown key `macthes`
//! ```
//!
//! # Logging
//!
//! [`compile`] logs through the [`log`] facade and is silent until `build.rs` installs a logger.
//! With [`env_logger`], for instance:
//!
//! ```ignore
//! fn main() -> Result<(), bytra_build::Error> {
//!     env_logger::init();
//!     bytra_build::compile("patches.toml")
//! }
//! ```
//!
//! ```text
//! RUST_LOG=bytra_build=debug cargo build -vv
//! ```
//!
//! | Level | Shows |
//! |---|---|
//! | `info` | one line per call: `compiling patches.toml into <OUT_DIR>` |
//! | `debug` | what explains a failure: patches and scopes found, files written, diagnostics count |
//! | `trace` | the flow: each patch parsed, each generated rule |
//!
//! Filter by crate, as above: the YARA compiler behind `bytra-build` also logs through `log`, and an
//! unfiltered `debug` floods the output with its code generation. Cargo shows a build script's
//! output only with `-vv`, or when the script fails. All log texts, `info` included, are meant for
//! reading and may change in any release; do not parse them.
//!
//! [`env_logger`]: https://docs.rs/env_logger
//! [`log`]: https://docs.rs/log
//! [hex]: https://virustotal.github.io/yara-x/docs/writing_rules/hex-patterns/
//! [text]: https://virustotal.github.io/yara-x/docs/writing_rules/text-patterns/
//! [regex]: https://virustotal.github.io/yara-x/docs/writing_rules/regular-expressions/
#![doc = concat!("[`bytra`]: https://docs.rs/bytra/", env!("CARGO_PKG_VERSION"), "/bytra/")]
#![doc = concat!(
    "[`bytra::Patcher`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/struct.Patcher.html"
)]
#![doc = concat!(
    "[`bytra::Patcher::skip_unmatched`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/struct.Patcher.html#method.skip_unmatched"
)]
#![doc = concat!(
    "[`include_patches!`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/macro.include_patches.html"
)]
mod asm;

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

    pub(crate) use model::{
        Arch, Area, Config, Content, Matches, PatchDef, Settings, Signature, Spanned, Value,
    };
    pub(crate) use parse::parse;
}

mod patch {
    mod files;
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
    mod asm;
    mod codegen;
    mod config;
    mod patch;
    mod rules;
}
