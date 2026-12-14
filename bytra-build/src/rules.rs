use std::borrow::Cow;
use std::ops::Range;

use yara_x::Compiler;
use yara_x_parser::ast::{AST, Error as AstError, Item, RuleFlags, WithSpan};
use yara_x_parser::cst::{CSTStream, Event, SyntaxKind};
use yara_x_parser::{Parser, Span};

use crate::error::{CutError, CutErrorKind, RuleError};

pub(crate) struct Rule<'a> {
    pub(crate) ident: &'a str,
    pub(crate) body: Body<'a>,
}

pub(crate) enum Body<'a> {
    Pattern(&'a str),
    Source(&'a str),
}

pub(crate) struct YarFile<'s> {
    source: &'s str,
    rules: Vec<Decl<'s>>,
}

struct Decl<'s> {
    name: &'s str,
    ident: Range<usize>,
    text: Range<usize>,
    global: bool,
    private: bool,
    targets: usize,
}

pub(crate) struct CutRule {
    pub(crate) text: String,
    origin: usize,
    ident: Range<usize>,
    old_len: usize,
}

fn cut_error(span: &Span, kind: CutErrorKind) -> CutError {
    CutError {
        span: Some(span.range()),
        kind,
    }
}

fn syntax_error(error: &AstError) -> CutError {
    let (span, message) = match error {
        AstError::SyntaxError { message, span }
        | AstError::InvalidInteger { message, span }
        | AstError::InvalidFloat { message, span }
        | AstError::InvalidRegexpModifier { message, span }
        | AstError::InvalidEscapeSequence { message, span } => (span, message.clone()),
        AstError::InvalidUTF8(span) => (span, "invalid UTF-8".to_owned()),
        AstError::UnexpectedEscapeSequence(span) => (span, "unexpected escape sequence".to_owned()),
    };
    cut_error(span, CutErrorKind::Syntax(message))
}

impl<'s> YarFile<'s> {
    pub(crate) fn parse(source: &'s str) -> Result<Self, Vec<CutError>> {
        let ast = AST::from(source);
        let mut errors: Vec<_> = ast.errors().iter().map(syntax_error).collect();
        for item in ast.items() {
            match item {
                Item::Import(import) => {
                    errors.push(cut_error(&import.span(), CutErrorKind::Import));
                }
                Item::Include(include) => {
                    errors.push(cut_error(&include.span(), CutErrorKind::Include));
                }
                Item::Rule(_) => {}
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let mut depth = 0_usize;
        let mut decls = Vec::new();
        for event in CSTStream::from(Parser::new(source.as_bytes())) {
            match event {
                Event::Begin { kind, span } => {
                    if depth == 1 && kind == SyntaxKind::RULE_DECL {
                        decls.push(span.range());
                    }
                    depth += 1;
                }
                Event::End { .. } => depth -= 1,
                _ => {}
            }
        }
        let rules = ast
            .rules()
            .zip(decls)
            .map(|(rule, text)| Decl {
                name: rule.identifier.name,
                ident: rule.identifier.span().range(),
                text,
                global: rule.flags.contains(RuleFlags::Global),
                private: rule.flags.contains(RuleFlags::Private),
                targets: rule.patterns.as_ref().map_or(0, |patterns| {
                    patterns
                        .iter()
                        .filter(|pattern| pattern.modifiers().private().is_none())
                        .count()
                }),
            })
            .collect();
        Ok(Self { source, rules })
    }

    pub(crate) fn cut(&self, rule: Option<&str>, ident: &str) -> Result<CutRule, CutError> {
        let unplaced = |kind| CutError { span: None, kind };
        let decl = match rule {
            None => match self.rules.as_slice() {
                [only] => only,
                [] => return Err(unplaced(CutErrorKind::NoRules)),
                many => return Err(unplaced(CutErrorKind::ManyRules(many.len()))),
            },
            Some(name) => self
                .rules
                .iter()
                .find(|decl| decl.name == name)
                .ok_or_else(|| unplaced(CutErrorKind::NotFound(name.to_owned())))?,
        };
        let reject = |kind| CutError {
            span: Some(decl.ident.clone()),
            kind,
        };
        if decl.global {
            return Err(reject(CutErrorKind::Global));
        }
        if decl.private {
            return Err(reject(CutErrorKind::Private));
        }
        if decl.targets == 0 {
            return Err(reject(CutErrorKind::NoTargetPattern));
        }
        let before = &self.source[decl.text.start..decl.ident.start];
        let after = &self.source[decl.ident.end..decl.text.end];
        Ok(CutRule {
            text: format!("{before}{ident}{after}"),
            origin: decl.text.start,
            ident: before.len()..before.len() + ident.len(),
            old_len: decl.ident.len(),
        })
    }
}

impl CutRule {
    pub(crate) fn source_offset(&self, offset: usize) -> usize {
        if offset < self.ident.start {
            self.origin + offset
        } else if offset < self.ident.end {
            self.origin + self.ident.start
        } else {
            self.origin + offset - self.ident.len() + self.old_len
        }
    }
}

pub(crate) struct Compiled {
    pub(crate) blob: Vec<u8>,
    pub(crate) warnings: Vec<RuleError>,
}

fn report(rule: usize, body: &Body<'_>, title: &str, label: Option<(String, usize)>) -> RuleError {
    let (message, offset) = match label {
        Some((text, start)) => (
            format!("{title}: {text}"),
            matches!(body, Body::Source(_)).then_some(start),
        ),
        None => (title.to_owned(), None),
    };
    RuleError {
        rule,
        message,
        offset,
    }
}

pub(crate) fn compile(rules: &[Rule<'_>]) -> Result<Compiled, Vec<RuleError>> {
    let mut compiler = Compiler::new();
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    for (rule, Rule { ident, body }) in rules.iter().enumerate() {
        let source = match body {
            Body::Pattern(pattern) => Cow::Owned(format!(
                "rule {ident} {{ strings: $a = {pattern} condition: $a }}"
            )),
            Body::Source(source) => Cow::Borrowed(*source),
        };
        compiler.new_namespace(ident);
        let warned = compiler.warnings().len();
        if let Err(error) = compiler.add_source(&*source) {
            let label = error.labels().next();
            errors.push(report(
                rule,
                body,
                error.title(),
                label.map(|label| (label.text().to_owned(), label.span().start())),
            ));
        }
        for warning in &compiler.warnings()[warned..] {
            let label = warning.labels().next();
            warnings.push(report(
                rule,
                body,
                warning.title(),
                label.map(|label| (label.text().to_owned(), label.span().start())),
            ));
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(Compiled {
        blob: compiler
            .build()
            .serialize()
            .expect("serializing freshly compiled rules cannot fail"),
        warnings,
    })
}
