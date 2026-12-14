use std::{collections::HashMap, ops::Range, path::PathBuf};

use super::build::Build;
use super::failures::Failures;
use super::files::Files;
use super::place::{Places, locate};
use crate::config::{Signature, Spanned};
use crate::diagnostic::Diagnostic;
use crate::diagnostic::Location;
use crate::error::{CutError, RuleError};
use crate::rules::{self, Body, CutRule, Rule, YarFile};
use log::debug;

pub(super) type Yars<'a> = HashMap<usize, Option<YarFile<'a>>>;

pub(super) struct RuleSource {
    ident: String,
    toml: usize,
    span: Range<usize>,
    kind: RuleKind,
}

enum RuleKind {
    Pattern(String),
    Cut { rule: CutRule, origin: Origin },
}

enum Origin {
    Value(String),
    File(usize),
}

impl RuleSource {
    fn location(&self, places: Places<'_>, offset: Option<usize>) -> Location {
        match &self.kind {
            RuleKind::Pattern(_) => places.value(&self.span),
            RuleKind::Cut { rule, origin } => {
                let offset = rule.source_offset(offset.unwrap_or(0));
                match origin {
                    Origin::Value(text) => places.in_value(&self.span, text, offset),
                    Origin::File(index) => places.in_file(*index, offset),
                }
            }
        }
    }
}

pub(super) fn parse_yars<'a>(
    files: &'a Files,
    indices: impl Iterator<Item = usize>,
    failures: &mut Failures,
) -> Yars<'a> {
    let mut yars = Yars::new();
    for index in indices {
        yars.entry(index)
            .or_insert_with(|| parse_yar(files, index, failures));
    }
    yars
}

fn parse_yar<'a>(files: &'a Files, index: usize, failures: &mut Failures) -> Option<YarFile<'a>> {
    let text = files.text(index).ok()?;
    match YarFile::parse(text) {
        Ok(yar) => Some(yar),
        Err(errors) => {
            failures.extend(errors.iter().map(|error| {
                let offset = error.span.as_ref().map_or(0, |span| span.start);
                Diagnostic::at(locate(files.path(index), text, offset), error.to_string())
            }));
            None
        }
    }
}

fn cut_failure(
    error: &CutError,
    value: &Range<usize>,
    places: Places<'_>,
    inside: impl Fn(usize) -> Location,
) -> Diagnostic {
    let location = match &error.span {
        Some(span) => inside(span.start),
        None => places.value(value),
    };
    Diagnostic::at(location, error.to_string())
}

impl Build<'_> {
    pub(super) fn rule_source(
        &mut self,
        signature: Signature,
        file: Option<usize>,
        ident: &str,
    ) -> Option<RuleSource> {
        let ident = ident.to_owned();
        match signature {
            Signature::Pattern(pattern) => Some(RuleSource {
                ident,
                toml: self.places().file,
                span: pattern.span,
                kind: RuleKind::Pattern(pattern.value),
            }),
            Signature::Rule(text) => self.inline_rule(text, ident),
            Signature::File { path, rule } => {
                let index = file.expect("signature files are read before the patches");
                self.file_rule(path, rule, index, ident)
            }
        }
    }

    fn inline_rule(&mut self, text: Spanned<String>, ident: String) -> Option<RuleSource> {
        let places = self.places();
        let inside = |offset| places.in_value(&text.span, &text.value, offset);
        let cut = match YarFile::parse(&text.value) {
            Ok(yar) => yar.cut(None, &ident).map_err(|error| vec![error]),
            Err(errors) => Err(errors),
        };
        match cut {
            Ok(rule) => Some(RuleSource {
                ident,
                toml: places.file,
                span: text.span,
                kind: RuleKind::Cut {
                    rule,
                    origin: Origin::Value(text.value),
                },
            }),
            Err(errors) => {
                self.failures.extend(
                    errors
                        .iter()
                        .map(|error| cut_failure(error, &text.span, places, inside)),
                );
                None
            }
        }
    }

    fn file_rule(
        &mut self,
        path: Spanned<PathBuf>,
        rule: Option<String>,
        index: usize,
        ident: String,
    ) -> Option<RuleSource> {
        let places = self.places();
        if let Err(message) = places.files.text(index) {
            self.failures
                .file(index, Diagnostic::at(places.value(&path.span), message));
            return None;
        }
        let yar = self.yars.get(&index)?.as_ref()?;
        match yar.cut(rule.as_deref(), &ident) {
            Ok(cut) => Some(RuleSource {
                ident,
                toml: places.file,
                span: path.span,
                kind: RuleKind::Cut {
                    rule: cut,
                    origin: Origin::File(index),
                },
            }),
            Err(error) => {
                self.failures
                    .push(cut_failure(&error, &path.span, places, |offset| {
                        places.in_file(index, offset)
                    }));
                None
            }
        }
    }

    pub(super) fn compile_scopes(&mut self) {
        for (index, (scope, sources)) in self.scopes.iter().zip(&self.sources).enumerate() {
            debug!(
                "scope {index}: select {:?}, area {:?}, {} patches",
                scope.arch,
                scope.area,
                sources.len()
            );
        }
        for (index, (scope, sources)) in self.scopes.iter_mut().zip(&self.sources).enumerate() {
            let rules: Vec<_> = sources
                .iter()
                .map(|rule| Rule {
                    ident: &rule.ident,
                    body: match &rule.kind {
                        RuleKind::Pattern(pattern) => Body::Pattern(pattern),
                        RuleKind::Cut { rule, .. } => Body::Source(&rule.text),
                    },
                })
                .collect();
            let diagnostics = |errors: &[RuleError]| -> Vec<Diagnostic> {
                errors
                    .iter()
                    .map(|error| {
                        let source = &sources[error.rule];
                        let location = source
                            .location(self.tree.places(source.toml, self.files), error.offset);
                        Diagnostic::at(location, error.to_string())
                    })
                    .collect()
            };
            match rules::compile(&rules) {
                Ok(rules::Compiled { blob, warnings }) => {
                    debug!("scope {index}: compiled rules, {} bytes", blob.len());
                    scope.rules = blob;
                    self.warnings.extend(diagnostics(&warnings));
                }
                Err(errors) => self.failures.extend(diagnostics(&errors)),
            }
        }
    }
}
