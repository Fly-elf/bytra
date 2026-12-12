use std::{
    collections::{HashMap, HashSet},
    fs,
    ops::Range,
    path::{Path, PathBuf},
};

use log::{debug, trace};

use super::files::Files;
use super::{Patch, Scope, Variant};
use crate::asm::{self, Isa};
use crate::config::{self, Content, Signature, Spanned, Value};
use crate::diagnostic::{Diagnostic, Location};
use crate::error::{AsmError, AsmErrorKind, CutError};
use crate::rules::{self, Body, CutRule, Rule, YarFile};

pub(crate) struct PatchSet {
    patches: Vec<Patch>,
    scopes: Vec<Scope>,
    files: Vec<PathBuf>,
}

struct RuleSource {
    ident: String,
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

struct AsmStub {
    patch: usize,
    isa: Isa,
    text: String,
    span: Range<usize>,
    file: Option<usize>,
}

#[derive(Default)]
struct Failures {
    list: Vec<Diagnostic>,
    files: HashSet<usize>,
}

impl Failures {
    fn file(&mut self, index: usize, failure: Diagnostic) {
        if self.files.insert(index) {
            self.list.push(failure);
        }
    }
}

#[derive(Clone, Copy)]
struct Places<'a> {
    root: &'a Path,
    source: &'a str,
    files: &'a Files,
}

impl Places<'_> {
    fn value(&self, span: &Range<usize>) -> Location {
        locate(self.root, self.source, span.start)
    }

    fn in_value(&self, span: &Range<usize>, text: &str, offset: usize) -> Location {
        let (line, column) = line_column(text, offset);
        locate_in_string(self.root, self.source, span, line, column)
    }

    fn in_file(&self, index: usize, offset: usize) -> Location {
        let text = self.files.text(index).unwrap_or_default();
        locate(self.files.path(index), text, offset)
    }

    fn in_origin(&self, span: &Range<usize>, origin: &Origin, offset: usize) -> Location {
        match origin {
            Origin::Value(text) => self.in_value(span, text, offset),
            Origin::File(index) => self.in_file(*index, offset),
        }
    }
}

impl PatchSet {
    pub(crate) fn load(root: &Path) -> Result<Self, Vec<Diagnostic>> {
        let source = fs::read_to_string(root).map_err(|error| {
            vec![Diagnostic {
                location: None,
                message: format!("{}: {error}", root.display()),
            }]
        })?;

        let config = config::parse(&source).map_err(|errors| {
            errors
                .iter()
                .map(|error| at(locate(root, &source, error.span.start), error.to_string()))
                .collect::<Vec<_>>()
        })?;

        let dir = root.parent().unwrap_or(Path::new(""));
        let base = |setting: Option<&Spanned<PathBuf>>| {
            setting.map_or_else(|| dir.to_path_buf(), |path| dir.join(&path.value))
        };
        let rules_dir = base(config.settings.rules.as_ref());
        let data_dir = base(config.settings.data.as_ref());

        let mut files = Files::default();
        let reads: Vec<(Option<usize>, Option<usize>)> = config
            .patches
            .iter()
            .map(|def| {
                let signature = match &def.signature {
                    Signature::File { path, .. } => Some(files.read(&rules_dir.join(&path.value))),
                    Signature::Pattern(_) | Signature::Rule(_) => None,
                };
                let content = match &def.content {
                    Content::Data(Value::File(path)) | Content::Asm(Value::File(path)) => {
                        Some(files.read(&data_dir.join(&path.value)))
                    }
                    Content::Data(Value::Inline(_)) | Content::Asm(Value::Inline(_)) => None,
                };
                (signature, content)
            })
            .collect();

        let places = Places {
            root,
            source: &source,
            files: &files,
        };
        let mut failures = Failures::default();
        let mut yars: HashMap<usize, Option<YarFile<'_>>> = HashMap::new();
        for index in reads.iter().filter_map(|(signature, _)| *signature) {
            yars.entry(index)
                .or_insert_with(|| parse_yar(places, index, &mut failures));
        }

        debug!("loaded {} patches", config.patches.len());
        let mut scopes: Vec<Scope> = Vec::new();
        let mut sources: Vec<Vec<RuleSource>> = Vec::new();
        let mut patches = Vec::with_capacity(config.patches.len());
        let mut stubs: Vec<AsmStub> = Vec::new();
        for (def, (signature_file, content_file)) in config.patches.into_iter().zip(reads) {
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
            sources[scope].extend(rule_source(
                places,
                &yars,
                def.signature,
                signature_file,
                &ident,
                &mut failures,
            ));
            let data = match def.content {
                Content::Data(Value::Inline(data)) => data,
                Content::Data(Value::File(path)) => {
                    let index = content_file.expect("data files are read before the patches");
                    match files.bytes(index) {
                        Ok([]) => {
                            let message = format!("`{}` is empty", files.path(index).display());
                            failures.file(index, at(places.value(&path.span), message));
                            Vec::new()
                        }
                        Ok(bytes) => bytes.to_vec(),
                        Err(message) => {
                            failures.file(index, at(places.value(&path.span), message));
                            Vec::new()
                        }
                    }
                }
                Content::Asm(value) => {
                    let arch = def.arch.expect("the parser requires `arch` with `asm`");
                    let stub = match value {
                        Value::Inline(asm) => Some((asm.value, asm.span, None)),
                        Value::File(path) => {
                            let index =
                                content_file.expect("asm files are read before the patches");
                            match files.text(index) {
                                Ok(text) => Some((text.to_owned(), path.span, Some(index))),
                                Err(message) => {
                                    failures.file(index, at(places.value(&path.span), message));
                                    None
                                }
                            }
                        }
                    };
                    if let Some((text, span, file)) = stub {
                        stubs.push(AsmStub {
                            patch: patches.len(),
                            isa: isa_of(arch),
                            text,
                            span,
                            file,
                        });
                    }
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
        for (index, (scope, rule_sources)) in scopes.iter_mut().zip(&sources).enumerate() {
            let rules: Vec<_> = rule_sources
                .iter()
                .map(|rule| Rule {
                    ident: &rule.ident,
                    body: match &rule.kind {
                        RuleKind::Pattern(pattern) => Body::Pattern(pattern),
                        RuleKind::Cut { rule, .. } => Body::Source(&rule.text),
                    },
                })
                .collect();
            match rules::compile(&rules) {
                Ok(blob) => {
                    debug!("scope {index}: compiled rules, {} bytes", blob.len());
                    scope.rules = blob;
                }
                Err(errors) => failures.list.extend(errors.iter().map(|error| {
                    let rule = &rule_sources[error.rule];
                    let location = match &rule.kind {
                        RuleKind::Pattern(_) => places.value(&rule.span),
                        RuleKind::Cut { rule: cut, origin } => places.in_origin(
                            &rule.span,
                            origin,
                            cut.source_offset(error.offset.unwrap_or(0)),
                        ),
                    };
                    at(location, error.to_string())
                })),
            }
        }

        if !stubs.is_empty() {
            let place = |error: &AsmError, stub: &AsmStub| {
                let location = match (&error.kind, stub.file) {
                    (AsmErrorKind::Syntax { line, column, .. }, Some(index)) => Location {
                        path: files.path(index).to_path_buf(),
                        line: *line,
                        column: *column,
                    },
                    (AsmErrorKind::Syntax { line, column, .. }, None) => {
                        locate_in_string(root, &source, &stub.span, *line, *column)
                    }
                    _ => places.value(&stub.span),
                };
                at(location, error.to_string())
            };
            match asm::llc_path() {
                Err(error) => failures.list.push(place(&error, &stubs[0])),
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
                                            failures.list.push(place(error, group[index]));
                                        }
                                        None => {
                                            failures.list.push(place(error, &stubs[0]));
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

        if !failures.list.is_empty() {
            let rank = |path: &Path| {
                if path == root {
                    0
                } else {
                    files
                        .paths()
                        .position(|file| file == path)
                        .map_or(0, |i| i + 1)
                }
            };
            let mut failures = failures.list;
            failures.sort_by_key(|d| {
                d.location
                    .as_ref()
                    .map_or((usize::MAX, 0, 0), |l| (rank(&l.path), l.line, l.column))
            });
            let mut unique: Vec<Diagnostic> = Vec::with_capacity(failures.len());
            for failure in failures {
                if !unique.contains(&failure) {
                    unique.push(failure);
                }
            }
            return Err(unique);
        }

        let files = std::iter::once(root)
            .chain(files.paths().filter(|path| *path != root))
            .map(Path::to_path_buf)
            .collect();
        Ok(Self {
            patches,
            scopes,
            files,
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
    let (line, column) = line_column(source, offset);
    Location {
        path: path.to_path_buf(),
        line,
        column,
    }
}

fn line_column(text: &str, offset: usize) -> (usize, usize) {
    let head = &text[..text.floor_char_boundary(offset)];
    let line_start = head.rfind('\n').map_or(0, |i| i + 1);
    (
        head.matches('\n').count() + 1,
        head[line_start..].chars().count() + 1,
    )
}

fn at(location: Location, message: String) -> Diagnostic {
    Diagnostic {
        location: Some(location),
        message,
    }
}

fn parse_yar<'a>(places: Places<'a>, index: usize, failures: &mut Failures) -> Option<YarFile<'a>> {
    let text = places.files.text(index).ok()?;
    match YarFile::parse(text) {
        Ok(yar) => Some(yar),
        Err(errors) => {
            failures.list.extend(errors.iter().map(|error| {
                let offset = error.span.as_ref().map_or(0, |span| span.start);
                at(places.in_file(index, offset), error.to_string())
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
    at(location, error.to_string())
}

fn rule_source(
    places: Places<'_>,
    yars: &HashMap<usize, Option<YarFile<'_>>>,
    signature: Signature,
    file: Option<usize>,
    ident: &str,
    failures: &mut Failures,
) -> Option<RuleSource> {
    let ident = ident.to_owned();
    match signature {
        Signature::Pattern(pattern) => Some(RuleSource {
            ident,
            span: pattern.span,
            kind: RuleKind::Pattern(pattern.value),
        }),
        Signature::Rule(text) => {
            let inside = |offset| places.in_value(&text.span, &text.value, offset);
            // The config keeps only the string; an unplaced error goes to its table's `{`.
            let table_start = places.source[..text.span.start]
                .rfind('{')
                .unwrap_or(text.span.start);
            let table = table_start..text.span.end;
            let cut = match YarFile::parse(&text.value) {
                Ok(yar) => yar.cut(None, &ident).map_err(|error| vec![error]),
                Err(errors) => Err(errors),
            };
            match cut {
                Ok(rule) => Some(RuleSource {
                    ident,
                    span: text.span,
                    kind: RuleKind::Cut {
                        rule,
                        origin: Origin::Value(text.value),
                    },
                }),
                Err(errors) => {
                    failures.list.extend(
                        errors
                            .iter()
                            .map(|error| cut_failure(error, &table, places, inside)),
                    );
                    None
                }
            }
        }
        Signature::File { path, rule } => {
            let index = file.expect("signature files are read before the patches");
            if let Err(message) = places.files.text(index) {
                failures.file(index, at(places.value(&path.span), message));
                return None;
            }
            let yar = yars.get(&index)?.as_ref()?;
            match yar.cut(rule.as_deref(), &ident) {
                Ok(cut) => Some(RuleSource {
                    ident,
                    span: path.span,
                    kind: RuleKind::Cut {
                        rule: cut,
                        origin: Origin::File(index),
                    },
                }),
                Err(error) => {
                    failures
                        .list
                        .push(cut_failure(&error, &path.span, places, |offset| {
                            places.in_file(index, offset)
                        }));
                    None
                }
            }
        }
    }
}
