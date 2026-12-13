use std::{ops::Range, path::PathBuf};

use log::{debug, trace};

use super::Patch;
use super::failures::Failures;
use super::files::Files;
use super::place::Places;
use super::tree::Tree;
use crate::asm::{self, Isa};
use crate::config::{Arch, Spanned, Value};
use crate::diagnostic::{Diagnostic, Location};
use crate::error::{AsmError, AsmErrorKind};

pub(super) struct AsmStub {
    toml: usize,
    patch: usize,
    variant: usize,
    isa: Isa,
    text: String,
    span: Range<usize>,
    file: Option<usize>,
}

fn isa_of(arch: Arch) -> Isa {
    match arch {
        Arch::Arm64 | Arch::Arm64e | Arch::Arm64eX1 => Isa::Arm64,
        Arch::X86_64 | Arch::X86_64h => Isa::X86_64,
    }
}

pub(super) fn file_data(
    places: Places<'_>,
    failures: &mut Failures,
    index: usize,
    path: &Spanned<PathBuf>,
) -> Vec<u8> {
    match places.files.bytes(index) {
        Ok([]) => {
            let message = format!("`{}` is empty", places.files.path(index).display());
            failures.file(index, Diagnostic::at(places.value(&path.span), message));
            Vec::new()
        }
        Ok(bytes) => bytes.to_vec(),
        Err(message) => {
            failures.file(index, Diagnostic::at(places.value(&path.span), message));
            Vec::new()
        }
    }
}

pub(super) fn asm_stub(
    places: Places<'_>,
    failures: &mut Failures,
    patch: usize,
    variant: usize,
    arch: Arch,
    value: Value<Spanned<String>>,
    file: Option<usize>,
) -> Option<AsmStub> {
    let (text, span, file) = match value {
        Value::Inline(asm) => (asm.value, asm.span, None),
        Value::File(path) => {
            let index = file.expect("asm files are read before the patches");
            match places.files.text(index) {
                Ok(text) => (text.to_owned(), path.span, Some(index)),
                Err(message) => {
                    failures.file(index, Diagnostic::at(places.value(&path.span), message));
                    return None;
                }
            }
        }
    };
    Some(AsmStub {
        toml: places.file,
        patch,
        variant,
        isa: isa_of(arch),
        text,
        span,
        file,
    })
}

pub(super) fn assemble(
    tree: &Tree,
    files: &Files,
    stubs: &[AsmStub],
    patches: &mut [Patch],
    failures: &mut Failures,
) {
    if stubs.is_empty() {
        return;
    }
    let llc = match asm::llc_path() {
        Ok(llc) => llc,
        Err(error) => {
            failures.push(place_error(tree, files, &error, &stubs[0], patches));
            return;
        }
    };
    debug!("llc at {}", llc.display());
    for isa in [Isa::Arm64, Isa::X86_64] {
        let group: Vec<&AsmStub> = stubs.iter().filter(|stub| stub.isa == isa).collect();
        if group.is_empty() {
            continue;
        }
        let texts: Vec<&str> = group.iter().map(|stub| stub.text.as_str()).collect();
        match asm::assemble(&llc, isa, &texts) {
            Ok(assembled) => {
                debug!(
                    "{isa:?}: assembled {} stubs, {} bytes",
                    assembled.len(),
                    assembled.iter().map(Vec::len).sum::<usize>()
                );
                for (stub, bytes) in group.iter().zip(assembled) {
                    trace!(
                        "{isa:?} stub at patch {}: {} bytes",
                        stub.patch,
                        bytes.len()
                    );
                    patches[stub.patch].variants[stub.variant].data = bytes;
                }
            }
            Err(errors) => {
                for error in &errors {
                    match error.stub {
                        Some(index) => {
                            failures.push(place_error(tree, files, error, group[index], patches))
                        }
                        None => {
                            failures.push(place_error(tree, files, error, &stubs[0], patches));
                            return;
                        }
                    }
                }
            }
        }
    }
}

fn place_error(
    tree: &Tree,
    files: &Files,
    error: &AsmError,
    stub: &AsmStub,
    patches: &[Patch],
) -> Diagnostic {
    let places = tree.places(stub.toml, files);
    let location = match (&error.kind, stub.file) {
        (AsmErrorKind::Syntax { line, column, .. }, Some(index)) => Location {
            path: places.files.path(index).to_path_buf(),
            line: *line,
            column: *column,
        },
        (AsmErrorKind::Syntax { line, column, .. }, None) => {
            places.in_string(&stub.span, *line, *column)
        }
        _ => places.value(&stub.span),
    };
    let patch = &patches[stub.patch];
    let arch = patch.variants[stub.variant].arch;
    Diagnostic::at(location, format!("{error}{}", patch.variant_note(arch)))
}
