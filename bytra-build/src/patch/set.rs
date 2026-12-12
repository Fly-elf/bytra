use std::{
    fs,
    ops::Range,
    path::{Path, PathBuf},
};

use log::{debug, trace};

use super::{Patch, Scope, Variant};
use crate::asm::{self, Isa};
use crate::config;
use crate::diagnostic::{Diagnostic, Location};
use crate::error::{AsmError, AsmErrorKind};
use crate::rules::{self, Body, Rule};

pub(crate) struct PatchSet {
    patches: Vec<Patch>,
    scopes: Vec<Scope>,
    files: Vec<PathBuf>,
}

struct RuleSource {
    ident: String,
    pattern: String,
    span: Range<usize>,
}

struct AsmStub {
    patch: usize,
    isa: Isa,
    text: String,
    span: Range<usize>,
}

impl PatchSet {
    pub(crate) fn load(root: &Path) -> Result<Self, Vec<Diagnostic>> {
        let source = fs::read_to_string(root).map_err(|error| {
            vec![Diagnostic {
                location: None,
                message: format!("{}: {error}", root.display()),
            }]
        })?;
        let located = |span: &Range<usize>, message: String| Diagnostic {
            location: Some(locate(root, &source, span.start)),
            message,
        };

        let config = config::parse(&source).map_err(|errors| {
            errors
                .iter()
                .map(|error| located(&error.span, error.to_string()))
                .collect::<Vec<_>>()
        })?;

        debug!("loaded {} patches", config.patches.len());
        let mut scopes: Vec<Scope> = Vec::new();
        let mut sources: Vec<Vec<RuleSource>> = Vec::new();
        let mut patches = Vec::with_capacity(config.patches.len());
        let mut stubs: Vec<AsmStub> = Vec::new();
        for def in config.patches {
            trace!(
                "patch {}: arch {:?}, area {:?}, locator signature",
                def.name.value, def.arch, def.area
            );
            let scope = match scopes
                .iter()
                .position(|s| s.arch == def.arch && s.area == def.area)
            {
                Some(index) => index,
                None => {
                    scopes.push(Scope {
                        arch: def.arch,
                        area: def.area,
                        rules: Vec::new(),
                    });
                    sources.push(Vec::new());
                    scopes.len() - 1
                }
            };
            let ident = format!("p{}", sources[scope].len());
            let signature = match def.signature {
                config::Signature::Pattern(signature) => signature,
                config::Signature::Rule(_) | config::Signature::File { .. } => todo!(),
            };
            sources[scope].push(RuleSource {
                ident: ident.clone(),
                pattern: signature.value,
                span: signature.span,
            });
            let data = match def.content {
                config::Content::Data(config::Value::Inline(data)) => data,
                config::Content::Data(config::Value::File(_))
                | config::Content::Asm(config::Value::File(_)) => todo!(),
                config::Content::Asm(config::Value::Inline(asm)) => {
                    let arch = def.arch.expect("the parser requires `arch` with `asm`");
                    stubs.push(AsmStub {
                        patch: patches.len(),
                        isa: isa_of(arch),
                        text: asm.value,
                        span: asm.span,
                    });
                    Vec::new()
                }
            };
            patches.push(Patch {
                location: locate(root, &source, def.name.span.start),
                name: def.name.value,
                description: def.description,
                variants: vec![Variant {
                    scope,
                    rule: ident,
                    offset: def.offset,
                    data,
                    matches: def.matches,
                    skip_unmatched: def.skip_unmatched,
                }],
            });
        }

        for (index, (scope, rule_sources)) in scopes.iter().zip(&sources).enumerate() {
            debug!(
                "scope {index}: select {:?}, area {:?}, {} patches",
                scope.arch,
                scope.area,
                rule_sources.len()
            );
        }
        let mut failures: Vec<Diagnostic> = Vec::new();
        for (index, (scope, rule_sources)) in scopes.iter_mut().zip(&sources).enumerate() {
            let rules: Vec<_> = rule_sources
                .iter()
                .map(|rule| Rule {
                    ident: &rule.ident,
                    body: Body::Pattern(&rule.pattern),
                })
                .collect();
            match rules::compile(&rules) {
                Ok(blob) => {
                    debug!("scope {index}: compiled rules, {} bytes", blob.len());
                    scope.rules = blob;
                }
                Err(errors) => failures.extend(
                    errors
                        .iter()
                        .map(|error| located(&rule_sources[error.rule].span, error.to_string())),
                ),
            }
        }

        if !stubs.is_empty() {
            let first = &stubs[0].span;
            let place = |error: &AsmError, span: &Range<usize>| Diagnostic {
                location: Some(match &error.kind {
                    AsmErrorKind::Syntax { line, column, .. } => {
                        locate_in_string(root, &source, span, *line, *column)
                    }
                    _ => locate(root, &source, span.start),
                }),
                message: error.to_string(),
            };
            match asm::llc_path() {
                Err(error) => failures.push(place(&error, first)),
                Ok(llc) => {
                    debug!("llc at {}", llc.display());
                    'isas: for isa in [Isa::Arm64, Isa::X86_64] {
                        let group: Vec<&AsmStub> =
                            stubs.iter().filter(|stub| stub.isa == isa).collect();
                        if group.is_empty() {
                            continue;
                        }
                        let texts: Vec<&str> =
                            group.iter().map(|stub| stub.text.as_str()).collect();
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
                                    patches[stub.patch].variants[0].data = bytes;
                                }
                            }
                            Err(errors) => {
                                for error in &errors {
                                    match error.stub {
                                        Some(index) => {
                                            failures.push(place(error, &group[index].span));
                                        }
                                        None => {
                                            failures.push(place(error, first));
                                            break 'isas;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if !failures.is_empty() {
            failures.sort_by_key(|d| d.location.as_ref().map(|l| (l.line, l.column)));
            return Err(failures);
        }

        Ok(Self {
            patches,
            scopes,
            files: vec![root.to_path_buf()],
        })
    }

    pub(crate) fn patches(&self) -> &[Patch] {
        &self.patches
    }

    pub(crate) fn scopes(&self) -> &[Scope] {
        &self.scopes
    }

    pub(crate) fn files(&self) -> &[PathBuf] {
        &self.files
    }
}

fn isa_of(arch: config::Arch) -> Isa {
    match arch {
        config::Arch::Arm64 | config::Arch::Arm64e | config::Arch::Arm64eX1 => Isa::Arm64,
        config::Arch::X86_64 | config::Arch::X86_64h => Isa::X86_64,
    }
}

fn locate_in_string(
    path: &Path,
    source: &str,
    value: &Range<usize>,
    line: usize,
    column: usize,
) -> Location {
    let raw = &source[value.clone()];
    let delimiter = if raw.starts_with("'''") || raw.starts_with("\"\"\"") {
        3
    } else {
        1
    };
    if raw.contains('\\') || raw.len() < delimiter * 2 {
        return locate(path, source, value.start);
    }
    let mut start = value.start + delimiter;
    if delimiter == 3 {
        let body = &source[start..];
        if body.starts_with('\n') {
            start += 1;
        } else if body.starts_with("\r\n") {
            start += 2;
        }
    }
    let end = value.end - delimiter;
    let mut line_start = start;
    for _ in 1..line {
        match source[line_start..end].find('\n') {
            Some(newline) => line_start += newline + 1,
            None => return locate(path, source, value.start),
        }
    }
    let mut location = locate(path, source, line_start);
    location.column += column.saturating_sub(1);
    location
}

fn locate(path: &Path, source: &str, offset: usize) -> Location {
    let head = &source[..source.floor_char_boundary(offset)];
    let line_start = head.rfind('\n').map_or(0, |i| i + 1);
    Location {
        path: path.to_path_buf(),
        line: head.matches('\n').count() + 1,
        column: head[line_start..].chars().count() + 1,
    }
}
