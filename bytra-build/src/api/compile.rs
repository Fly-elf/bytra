//! The `compile` flow.
//!
//! `compile` loads the patch set: the patch file and the files it includes are parsed, names are
//! resolved per file, the files the patches name are read, then each scope's rules are compiled,
//! and every diagnostic is collected. Any diagnostic makes it
//! return an error before generating or writing anything. Otherwise it generates the module, which
//! validates the patch names (invalid or colliding) only now; a name error also returns before
//! anything is written. Otherwise it writes the module, with the compiled rules, under
//! `$OUT_DIR/bytra/`, and asks cargo to rerun the build script when a patch file, any file it
//! read or any folder it includes changes. On failure only the patch file is printed: cargo reruns a failed build script
//! anyway.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

use log::{debug, info};

use crate::codegen;
use crate::config;
use crate::diagnostic::{Diagnostic, Location};
use crate::error::Error;
use crate::patch::{self, PatchSet};

/// Compiles the patch file at `path`, and the files it includes, into the module `bytra`'s
/// [`include_patches!`] includes.
///
/// Call it from the build script: a relative `path` is resolved from the package root, where
/// cargo runs build scripts. The patch file may split its patches across more files with `include`
/// (see [Several patch files](crate#several-patch-files)); pass only the root. The files the
/// patches name are read now, relative to the patch file (see [Files](crate#files)). The generated
/// module and the compiled signatures go to `OUT_DIR`, and cargo is told to rerun the build script
/// when a patch file, any file it names, or an included folder (a file added or removed) changes.
/// On error nothing is written. The patch file format is described in the
/// [crate documentation](crate).
///
/// A patch whose `expect` is shorter than what it writes does not fail the build: `compile`
/// prints a `cargo::warning=` line for it, at the `expect` value, see
/// [Checking the bytes first](crate#checking-the-bytes-first).
///
/// Logs one `info` line per call, with the patch file and `OUT_DIR`; see [Logging](crate#logging)
/// to see it and the `debug` detail.
///
/// # Errors
///
/// Returns an [`Error`] listing every problem found, each at its file, line and column when it
/// has one:
///
/// - the patch file, or a file it includes, cannot be read, is not valid TOML, or has an unknown
///   key or an invalid value;
/// - an `include` names a missing file or a folder without a `.toml` file, the files include each
///   other in a circle, two patches seen by one file share a name, or a rename or a composite entry
///   `file.toml::patch` names no patch; see [Errors](crate#errors);
/// - a file a patch names cannot be read, is empty (`data`), or is not UTF-8 (`.yar`, `.s`);
/// - a signature is not a valid YARA pattern, or a rule breaks the [limits on rules](crate#rules):
///   a syntax error, `import` or `include`, no pattern that is not `private`, a `global` or
///   `private` rule, a reference to another rule, or a missing or ambiguous rule; errors inside a
///   `.yar` file or a `{ rule }` string are reported at their line and column there, see
///   [Errors](crate#errors);
/// - an `asm` patch cannot be assembled: `llc` is missing (run `rustup component add
///   llvm-tools`), the code has an assembly error, assembles to no bytes, calls or branches outside
///   itself, or leaves its section; assembly errors are reported at their line and column in the
///   string or the `.s` file, see
///   [Writing the bytes as assembly](crate#writing-the-bytes-as-assembly);
/// - a patch name is invalid, or two names give the same constant; names are checked only once
///   the rest of the file is valid;
/// - `OUT_DIR` is not set, because `compile` was not called from a build script;
/// - a generated file cannot be written.
///
/// # Examples
///
/// `build.rs`:
///
/// ```no_run
/// fn main() -> Result<(), bytra_build::Error> {
///     bytra_build::compile("patches.toml")
/// }
/// ```
#[doc = concat!(
    "[`include_patches!`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/macro.include_patches.html"
)]
pub fn compile(path: impl AsRef<Path>) -> Result<(), Error> {
    let path = path.as_ref();
    match env::var_os("OUT_DIR") {
        Some(out_dir) => info!(
            "compiling {} into {}",
            path.display(),
            Path::new(&out_dir).display()
        ),
        None => info!("compiling {} (OUT_DIR not set)", path.display()),
    }
    match build(path) {
        Ok((files, warnings)) => {
            for warning in warnings {
                println!("cargo::warning={warning}");
            }
            for file in files {
                debug!("rerun-if-changed {}", file.display());
                println!("cargo::rerun-if-changed={}", file.display());
            }
            Ok(())
        }
        Err(diagnostics) => {
            debug!("compile failed with {} diagnostics", diagnostics.len());
            debug!("rerun-if-changed {}", path.display());
            println!("cargo::rerun-if-changed={}", path.display());
            Err(Error { diagnostics })
        }
    }
}

fn build(path: &Path) -> Result<(Vec<PathBuf>, Vec<Diagnostic>), Vec<Diagnostic>> {
    let out_dir = env::var_os("OUT_DIR").map(PathBuf::from).ok_or_else(|| {
        vec![message(
            "OUT_DIR is not set: call bytra_build::compile from a build script".to_owned(),
        )]
    })?;
    let set = PatchSet::load(path)?;
    let module = module(&set);
    let source = codegen::generate(&module, env!("CARGO_PKG_VERSION")).map_err(|errors| {
        errors
            .iter()
            .map(|error| Diagnostic {
                location: Some(name_location(&set, error.patch)),
                message: error.to_string(),
            })
            .collect::<Vec<_>>()
    })?;

    let dir = out_dir.join("bytra");
    fs::create_dir_all(&dir).map_err(|error| io_diagnostic(&dir, &error))?;
    for (index, scope) in set.scopes().iter().enumerate() {
        write(&dir.join(format!("scope_{index}.yarac")), &scope.rules)?;
    }
    write(&dir.join("patches.rs"), source.as_bytes())?;
    Ok((set.files().to_vec(), set.warnings().to_vec()))
}

fn module(set: &PatchSet) -> codegen::Module {
    let scopes = set
        .scopes()
        .iter()
        .enumerate()
        .map(|(index, scope)| codegen::Scope {
            select: select(scope.arch),
            area: area(&scope.area),
            rules_file: format!("scope_{index}.yarac"),
        })
        .collect();
    let patches = set.patches().iter().map(patch).collect();
    let composites = set.composites().iter().map(composite).collect();
    codegen::Module {
        scopes,
        patches,
        composites,
    }
}

fn select(arch: Option<config::Arch>) -> codegen::Select {
    match arch {
        None => codegen::Select::Any,
        Some(config::Arch::Arm64) => codegen::Select::Family(codegen::Family::Arm64),
        Some(config::Arch::X86_64) => codegen::Select::Family(codegen::Family::X86_64),
        Some(config::Arch::Arm64e) => codegen::Select::Subtype(codegen::Subtype::Arm64e),
        Some(config::Arch::Arm64eX1) => codegen::Select::Subtype(codegen::Subtype::Arm64eX1),
        Some(config::Arch::X86_64h) => codegen::Select::Subtype(codegen::Subtype::X86_64h),
    }
}

fn area(places: &[config::Place]) -> codegen::Area {
    if places.is_empty() {
        return codegen::Area::Whole;
    }
    codegen::Area::Places(
        places
            .iter()
            .map(|place| match place {
                config::Place::Segment(name) => codegen::Place::Segment(name.clone()),
                config::Place::Section(segment, section) => {
                    codegen::Place::Section(segment.clone(), section.clone())
                }
            })
            .collect(),
    )
}

fn patch(patch: &patch::Patch) -> codegen::Patch {
    codegen::Patch {
        name: patch.name.clone(),
        description: patch.description.clone(),
        variants: patch
            .variants
            .iter()
            .map(|variant| codegen::Variant {
                select: select(variant.arch),
                locator: match &variant.locator {
                    patch::Locator::Signature {
                        scope,
                        rule,
                        offset,
                        matches,
                        skip_unmatched,
                    } => codegen::Locator::Signature {
                        scope: *scope,
                        rule: rule.clone(),
                        offset: *offset,
                        matches: match matches {
                            config::Matches::All => codegen::Matches::All,
                            config::Matches::First => codegen::Matches::First,
                            config::Matches::Exactly(n) => codegen::Matches::Exactly(*n),
                        },
                        skip_unmatched: *skip_unmatched,
                    },
                    patch::Locator::Address(address) => codegen::Locator::Address(*address),
                },
                data: variant.data.clone(),
                expect: variant.expect.clone(),
            })
            .collect(),
        public: patch.public,
    }
}

fn composite(composite: &patch::Composite) -> codegen::Composite {
    codegen::Composite {
        name: composite.name.clone(),
        description: composite.description.clone(),
        leaves: composite.leaves.clone(),
    }
}

fn name_location(set: &PatchSet, index: usize) -> Location {
    match set.patches().get(index) {
        Some(patch) => patch.location.clone(),
        None => set.composites()[index - set.patches().len()]
            .location
            .clone(),
    }
}

fn write(path: &Path, contents: &[u8]) -> Result<(), Vec<Diagnostic>> {
    fs::write(path, contents).map_err(|error| io_diagnostic(path, &error))?;
    debug!("wrote {} ({} bytes)", path.display(), contents.len());
    Ok(())
}

fn io_diagnostic(path: &Path, error: &io::Error) -> Vec<Diagnostic> {
    vec![message(format!("{}: {error}", path.display()))]
}

fn message(message: String) -> Diagnostic {
    Diagnostic {
        location: None,
        message,
    }
}
