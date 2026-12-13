use std::{
    fs,
    path::{Path, PathBuf},
};

use log::{debug, trace};

use super::composite;
use super::content::{self, AsmStub};
use super::failures::{Failures, at};
use super::files::Files;
use super::place::{Places, locate};
use super::signature::{self, RuleSource, Yars};
use super::{Composite, Locator, Patch, Scope, Variant};
use crate::config::{
    self, Arch, Config, Content, PatchDef, Place, Signature, Spanned, Value, VariantDef,
};
use crate::diagnostic::{Diagnostic, Location};

pub(crate) struct PatchSet {
    patches: Vec<Patch>,
    composites: Vec<Composite>,
    scopes: Vec<Scope>,
    files: Vec<PathBuf>,
    warnings: Vec<Diagnostic>,
}

// Indices into `Files` of a variant's signature, content and `expect` files.
type FileIndices = (Option<usize>, Option<usize>, Option<usize>);

struct Build<'a> {
    places: Places<'a>,
    failures: Failures,
    yars: Yars<'a>,
    scopes: Vec<Scope>,
    sources: Vec<Vec<RuleSource>>,
    patches: Vec<Patch>,
    stubs: Vec<AsmStub>,
    // (patch, variant, location of its `expect` value)
    expects: Vec<(usize, usize, Location)>,
    warnings: Vec<Diagnostic>,
}

impl PatchSet {
    pub(crate) fn load(root: &Path) -> Result<Self, Vec<Diagnostic>> {
        let source = read_root(root)?;
        let config = parse_config(root, &source)?;

        let (files, reads) = read_files(root, &config);
        let places = Places {
            root,
            source: &source,
            files: &files,
        };
        let mut build = Build::new(places, &reads);

        debug!("loaded {} patches", config.patches.len());
        for (def, indices) in config.patches.into_iter().zip(reads) {
            build.add(def, indices);
        }
        build.compile_scopes();
        content::assemble(
            build.places,
            &build.stubs,
            &mut build.patches,
            &mut build.failures,
        );
        build.warn_short_expects();
        let composites = composite::flatten(
            build.places,
            config.composites,
            &build.patches,
            &mut build.failures,
        );
        build.finish(&files, composites)
    }

    pub(crate) fn patches(&self) -> &[Patch] {
        &self.patches
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
    pub(crate) fn composites(&self) -> &[Composite] {
        &self.composites
    }

    pub(crate) fn scopes(&self) -> &[Scope] {
        &self.scopes
    }

    pub(crate) fn warnings(&self) -> &[Diagnostic] {
        &self.warnings
    }

    pub(crate) fn files(&self) -> &[PathBuf] {
        &self.files
    }
}

fn read_root(root: &Path) -> Result<String, Vec<Diagnostic>> {
    fs::read_to_string(root).map_err(|error| {
        vec![Diagnostic {
            location: None,
            message: format!("{}: {error}", root.display()),
        }]
    })
}

fn parse_config(root: &Path, source: &str) -> Result<Config, Vec<Diagnostic>> {
    config::parse(source).map_err(|errors| {
        errors
            .iter()
            .map(|error| at(locate(root, source, error.span.start), error.to_string()))
            .collect()
    })
}

fn read_files(root: &Path, config: &Config) -> (Files, Vec<Vec<FileIndices>>) {
    let dir = root.parent().unwrap_or(Path::new(""));
    let base = |setting: Option<&Spanned<PathBuf>>| {
        setting.map_or_else(|| dir.to_path_buf(), |path| dir.join(&path.value))
    };
    let rules_dir = base(config.settings.rules.as_ref());
    let data_dir = base(config.settings.data.as_ref());

    let mut files = Files::default();
    let mut read = |def: &VariantDef| {
        let signature = match &def.locator {
            config::Locator::Signature {
                signature: Signature::File { path, .. },
                ..
            } => Some(files.read(&rules_dir.join(&path.value))),
            config::Locator::Signature { .. } | config::Locator::Address(_) => None,
        };
        let content = match &def.content {
            Content::Data(Value::File(path)) | Content::Asm(Value::File(path)) => {
                Some(files.read(&data_dir.join(&path.value)))
            }
            Content::Data(Value::Inline(_)) | Content::Asm(Value::Inline(_)) => None,
        };
        let expect = match &def.expect {
            Some(Spanned {
                value: Value::File(path),
                ..
            }) => Some(files.read(&data_dir.join(&path.value))),
            Some(_) | None => None,
        };
        (signature, content, expect)
    };
    let reads = config
        .patches
        .iter()
        .map(|def| def.variants.iter().map(&mut read).collect())
        .collect();
    (files, reads)
}

impl<'a> Build<'a> {
    fn new(places: Places<'a>, reads: &[Vec<FileIndices>]) -> Self {
        let mut failures = Failures::default();
        let yars = signature::parse_yars(
            places,
            reads
                .iter()
                .flatten()
                .filter_map(|(signature, _, _)| *signature),
            &mut failures,
        );
        Self {
            places,
            failures,
            yars,
            scopes: Vec::new(),
            sources: Vec::new(),
            patches: Vec::new(),
            stubs: Vec::new(),
            expects: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn add(&mut self, def: PatchDef, reads: Vec<FileIndices>) {
        let location = locate(self.places.root, self.places.source, def.name.span.start);
        let mut variants = Vec::with_capacity(def.variants.len());
        for (variant, files) in def.variants.into_iter().zip(reads) {
            variants.push(self.variant(&def.name.value, variants.len(), variant, files));
        }
        self.patches.push(Patch {
            location,
            name: def.name.value,
            description: def.description,
            variants,
        });
    }

    fn variant(
        &mut self,
        patch: &str,
        index: usize,
        def: VariantDef,
        (signature_file, content_file, expect_file): FileIndices,
    ) -> Variant {
        let locator = match def.locator {
            config::Locator::Signature {
                signature,
                area,
                offset,
                matches,
                skip_unmatched,
            } => {
                trace!(
                    "patch {patch}: arch {:?}, area {:?}, locator signature",
                    def.arch, area
                );
                let scope = self.scope_of(def.arch, area);
                let ident = format!("p{}", self.sources[scope].len());
                let source = signature::rule_source(
                    self.places,
                    &self.yars,
                    signature,
                    signature_file,
                    &ident,
                    &mut self.failures,
                );
                self.sources[scope].extend(source);
                Locator::Signature {
                    scope,
                    rule: ident,
                    offset,
                    matches,
                    skip_unmatched,
                }
            }
            config::Locator::Address(address) => self.address(patch, address),
        };
        let data = self.content(def.content, def.arch, index, content_file);
        let expect = self.expect(def.expect, index, expect_file);
        Variant {
            arch: def.arch,
            locator,
            data,
            expect,
        }
    }

    fn address(&mut self, patch: &str, address: Spanned<u64>) -> Locator {
        debug!("patch {patch}: locator address {:#x}", address.value);
        Locator::Address(address.value)
    }

    fn expect(
        &mut self,
        value: Option<Spanned<Value<Vec<u8>>>>,
        variant: usize,
        file: Option<usize>,
    ) -> Option<Vec<u8>> {
        let Spanned { value, span } = value?;
        self.expects
            .push((self.patches.len(), variant, self.places.value(&span)));
        Some(match value {
            Value::Inline(bytes) => bytes,
            Value::File(path) => {
                let index = file.expect("expect files are read before the patches");
                content::file_data(self.places, &mut self.failures, index, &path)
            }
        })
    }

    fn warn_short_expects(&mut self) {
        for (patch, variant, location) in self.expects.drain(..) {
            let patch = &self.patches[patch];
            let variant = &patch.variants[variant];
            let expect = variant.expect.as_ref().map_or(0, Vec::len);
            if expect < variant.data.len() {
                self.warnings.push(at(
                    location,
                    format!(
                        "`expect` is {expect} bytes, shorter than the {} bytes written{}",
                        variant.data.len(),
                        patch.variant_note(variant.arch)
                    ),
                ));
            }
        }
    }

    fn scope_of(&mut self, arch: Option<Arch>, area: Vec<Place>) -> usize {
        if let Some(index) = self
            .scopes
            .iter()
            .position(|s| s.arch == arch && s.area == area)
        {
            return index;
        }
        self.scopes.push(Scope {
            arch,
            area,
            rules: Vec::new(),
        });
        self.sources.push(Vec::new());
        self.scopes.len() - 1
    }

    fn content(
        &mut self,
        content: Content,
        arch: Option<Arch>,
        variant: usize,
        file: Option<usize>,
    ) -> Vec<u8> {
        match content {
            Content::Data(Value::Inline(data)) => data,
            Content::Data(Value::File(path)) => {
                let index = file.expect("data files are read before the patches");
                content::file_data(self.places, &mut self.failures, index, &path)
            }
            Content::Asm(value) => {
                let arch = arch.expect("the parser requires `arch` with `asm`");
                let stub = content::asm_stub(
                    self.places,
                    &mut self.failures,
                    self.patches.len(),
                    variant,
                    arch,
                    value,
                    file,
                );
                self.stubs.extend(stub);
                Vec::new()
            }
        }
    }

    fn compile_scopes(&mut self) {
        for (index, (scope, sources)) in self.scopes.iter().zip(&self.sources).enumerate() {
            debug!(
                "scope {index}: select {:?}, area {:?}, {} patches",
                scope.arch,
                scope.area,
                sources.len()
            );
        }
        for (index, (scope, sources)) in self.scopes.iter_mut().zip(&self.sources).enumerate() {
            signature::compile_scope(index, scope, sources, self.places, &mut self.failures);
        }
    }

    fn finish(
        self,
        files: &Files,
        composites: Vec<Composite>,
    ) -> Result<PatchSet, Vec<Diagnostic>> {
        let root = self.places.root;
        if !self.failures.is_empty() {
            return Err(self.failures.finish(root, files));
        }
        let files = std::iter::once(root)
            .chain(files.paths().filter(|path| *path != root))
            .map(Path::to_path_buf)
            .collect();
        Ok(PatchSet {
            patches: self.patches,
            composites,
            scopes: self.scopes,
            files,
            warnings: self.warnings,
        })
    }
}
