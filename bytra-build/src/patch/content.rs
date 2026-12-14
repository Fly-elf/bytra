use std::{ops::Range, path::PathBuf};

use log::{debug, trace};

use super::build::Build;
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

impl Build<'_> {
    pub(super) fn file_data(&mut self, index: usize, path: &Spanned<PathBuf>) -> Vec<u8> {
        let places = self.places();
        match places.files.bytes(index) {
            Ok([]) => {
                let message = format!("`{}` is empty", places.files.path(index).display());
                self.failures
                    .file(index, Diagnostic::at(places.value(&path.span), message));
                Vec::new()
            }
            Ok(bytes) => bytes.to_vec(),
            Err(message) => {
                self.failures
                    .file(index, Diagnostic::at(places.value(&path.span), message));
                Vec::new()
            }
        }
    }

    pub(super) fn asm_stub(
        &mut self,
        variant: usize,
        arch: Arch,
        value: Value<Spanned<String>>,
        file: Option<usize>,
    ) {
        let places = self.places();
        let (text, span, file) = match value {
            Value::Inline(asm) => (asm.value, asm.span, None),
            Value::File(path) => {
                let index = file.expect("asm files are read before the patches");
                match places.files.text(index) {
                    Ok(text) => (text.to_owned(), path.span, Some(index)),
                    Err(message) => {
                        self.failures
                            .file(index, Diagnostic::at(places.value(&path.span), message));
                        return;
                    }
                }
            }
        };
        self.stubs.push(AsmStub {
            toml: places.file,
            patch: self.patches.len(),
            variant,
            isa: isa_of(arch),
            text,
            span,
            file,
        });
    }

    pub(super) fn assemble(&mut self) {
        if self.stubs.is_empty() {
            return;
        }
        let llc = match asm::llc_path() {
            Ok(llc) => llc,
            Err(error) => {
                self.failures.push(self.place_error(&error, &self.stubs[0]));
                return;
            }
        };
        debug!("llc at {}", llc.display());
        for isa in [Isa::Arm64, Isa::X86_64] {
            let group: Vec<&AsmStub> = self.stubs.iter().filter(|stub| stub.isa == isa).collect();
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
                        self.patches[stub.patch].variants[stub.variant].data = bytes;
                    }
                }
                Err(errors) => {
                    for error in &errors {
                        match error.stub {
                            Some(index) => {
                                self.failures.push(self.place_error(error, group[index]))
                            }
                            None => {
                                self.failures.push(self.place_error(error, &self.stubs[0]));
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    fn place_error(&self, error: &AsmError, stub: &AsmStub) -> Diagnostic {
        let places = self.tree.places(stub.toml, self.files);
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
        let patch = &self.patches[stub.patch];
        let arch = patch.variants[stub.variant].arch;
        Diagnostic::at(location, format!("{error}{}", patch.variant_note(arch)))
    }
}
