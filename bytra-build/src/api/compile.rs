use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

use crate::codegen;
use crate::config;
use crate::diagnostic::Diagnostic;
use crate::error::Error;
use crate::patch::{self, PatchSet};

#[expect(clippy::missing_errors_doc, reason = "skeleton")]
#[expect(missing_docs, reason = "skeleton")]
pub fn compile(path: impl AsRef<Path>) -> Result<(), Error> {
    let path = path.as_ref();
    match build(path) {
        Ok(files) => {
            for file in files {
                println!("cargo::rerun-if-changed={}", file.display());
            }
            Ok(())
        }
        Err(diagnostics) => {
            println!("cargo::rerun-if-changed={}", path.display());
            Err(Error { diagnostics })
        }
    }
}

fn build(path: &Path) -> Result<Vec<PathBuf>, Vec<Diagnostic>> {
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
                location: Some(set.patches()[error.patch].location.clone()),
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
    Ok(set.files().to_vec())
}

fn module(set: &PatchSet) -> codegen::Module {
    let scopes = set
        .scopes()
        .iter()
        .enumerate()
        .map(|(index, scope)| codegen::Scope {
            select: match scope.arch {
                None => codegen::Select::Any,
                Some(config::Arch::Arm64) => codegen::Select::Family(codegen::Family::Arm64),
                Some(config::Arch::X86_64) => codegen::Select::Family(codegen::Family::X86_64),
                Some(config::Arch::Arm64e) => codegen::Select::Subtype(codegen::Subtype::Arm64e),
                Some(config::Arch::Arm64eX1) => {
                    codegen::Select::Subtype(codegen::Subtype::Arm64eX1)
                }
                Some(config::Arch::X86_64h) => codegen::Select::Subtype(codegen::Subtype::X86_64h),
            },
            area: match &scope.area {
                None => codegen::Area::Whole,
                Some(config::Area::Segments(segments)) => codegen::Area::Segments(segments.clone()),
                Some(config::Area::Sections(sections)) => codegen::Area::Sections(sections.clone()),
            },
            rules_file: format!("scope_{index}.yarac"),
        })
        .collect();
    let patches = set.patches().iter().map(patch).collect();
    codegen::Module { scopes, patches }
}

fn patch(patch: &patch::Patch) -> codegen::Patch {
    codegen::Patch {
        name: patch.name.clone(),
        description: patch.description.clone(),
        variants: patch
            .variants
            .iter()
            .map(|variant| codegen::Variant {
                scope: variant.scope,
                rule: variant.rule.clone(),
                offset: variant.offset,
                data: variant.data.clone(),
                matches: match variant.matches {
                    config::Matches::All => codegen::Matches::All,
                    config::Matches::First => codegen::Matches::First,
                    config::Matches::Exactly(n) => codegen::Matches::Exactly(n),
                },
                skip_unmatched: variant.skip_unmatched,
            })
            .collect(),
    }
}

fn write(path: &Path, contents: &[u8]) -> Result<(), Vec<Diagnostic>> {
    fs::write(path, contents).map_err(|error| io_diagnostic(path, &error))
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
