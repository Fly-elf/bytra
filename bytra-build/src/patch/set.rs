use std::{
    fs,
    ops::Range,
    path::{Path, PathBuf},
};

use super::{Patch, Scope, Variant};
use crate::config;
use crate::diagnostic::{Diagnostic, Location};
use crate::rules::{self, Rule};

#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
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

impl PatchSet {
    #[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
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

        let mut scopes: Vec<Scope> = Vec::new();
        let mut sources: Vec<Vec<RuleSource>> = Vec::new();
        let mut patches = Vec::with_capacity(config.patches.len());
        for def in config.patches {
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
            sources[scope].push(RuleSource {
                ident: ident.clone(),
                pattern: def.signature.value,
                span: def.signature.span,
            });
            patches.push(Patch {
                location: locate(root, &source, def.name.span.start),
                name: def.name.value,
                description: def.description,
                variants: vec![Variant {
                    scope,
                    rule: ident,
                    offset: def.offset,
                    data: def.data,
                    matches: def.matches,
                    skip_unmatched: def.skip_unmatched,
                }],
            });
        }

        let mut failures: Vec<(usize, Diagnostic)> = Vec::new();
        for (scope, rule_sources) in scopes.iter_mut().zip(&sources) {
            let rules: Vec<_> = rule_sources
                .iter()
                .map(|rule| Rule {
                    ident: &rule.ident,
                    pattern: &rule.pattern,
                })
                .collect();
            match rules::compile(&rules) {
                Ok(blob) => scope.rules = blob,
                Err(errors) => failures.extend(errors.iter().map(|error| {
                    let span = &rule_sources[error.rule].span;
                    (span.start, located(span, error.to_string()))
                })),
            }
        }
        if !failures.is_empty() {
            failures.sort_by_key(|(start, _)| *start);
            return Err(failures.into_iter().map(|(_, d)| d).collect());
        }

        Ok(Self {
            patches,
            scopes,
            files: vec![root.to_path_buf()],
        })
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
    pub(crate) fn patches(&self) -> &[Patch] {
        &self.patches
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
    pub(crate) fn scopes(&self) -> &[Scope] {
        &self.scopes
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
    pub(crate) fn files(&self) -> &[PathBuf] {
        &self.files
    }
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
