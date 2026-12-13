use std::{mem, path::PathBuf};

use log::{debug, trace};

use super::content::{self, AsmStub};
use super::failures::Failures;
use super::files::Files;
use super::names::{self, Leaf};
use super::place::Places;
use super::signature::{self, RuleSource, Yars};
use super::tree::{self, Tree};
use super::{Composite, Locator, Patch, Scope, Variant};
use crate::config::{self, Arch, Content, PatchDef, Place, Signature, Spanned, Value, VariantDef};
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
    tree: &'a Tree,
    files: &'a Files,
    // TOML file of the patch being added
    file: usize,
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
    // Only the resolved leaves are built: the other patches of a file reached through a
    // `file.toml::patch` entry read no file, compile no rule and assemble nothing.
    pub(crate) fn load(root: &std::path::Path) -> Result<Self, Vec<Diagnostic>> {
        let mut tree = tree::load(root)?;
        let mut failures = Failures::default();
        let resolution = names::resolve(&tree, &mut failures);
        let mut defs: Vec<Vec<Option<PatchDef>>> = tree
            .files
            .iter_mut()
            .map(|file| {
                mem::take(&mut file.config.patches)
                    .into_iter()
                    .map(Some)
                    .collect()
            })
            .collect();
        let leaves: Vec<(Leaf, PatchDef)> = resolution
            .leaves
            .into_iter()
            .map(|leaf| {
                let def = defs[leaf.file][leaf.index]
                    .take()
                    .expect("a leaf resolves once");
                (leaf, def)
            })
            .collect();

        let (files, reads) = read_files(&tree, &leaves);
        let mut build = Build::new(&tree, &files, failures, &reads);
        debug!("loaded {} patches", leaves.len());
        for ((leaf, def), indices) in leaves.into_iter().zip(reads) {
            build.add(leaf, def, indices);
        }
        build.compile_scopes();
        content::assemble(
            &tree,
            &files,
            &build.stubs,
            &mut build.patches,
            &mut build.failures,
        );
        build.warn_short_expects();
        let composites = resolution
            .composites
            .into_iter()
            .map(|group| Composite {
                location: tree.locate(&group.at),
                name: group.name,
                description: tree.files[group.file].config.composites[group.index]
                    .description
                    .clone(),
                leaves: group.leaves,
            })
            .collect();
        build.finish(composites)
    }

    pub(crate) fn patches(&self) -> &[Patch] {
        &self.patches
    }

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

fn read_files(tree: &Tree, leaves: &[(Leaf, PatchDef)]) -> (Files, Vec<Vec<FileIndices>>) {
    let mut files = Files::default();
    let reads = leaves
        .iter()
        .map(|(leaf, def)| {
            let toml = &tree.files[leaf.file];
            def.variants
                .iter()
                .map(|variant| read_variant(&mut files, &toml.rules_dir, &toml.data_dir, variant))
                .collect()
        })
        .collect();
    (files, reads)
}

fn read_variant(
    files: &mut Files,
    rules_dir: &std::path::Path,
    data_dir: &std::path::Path,
    def: &VariantDef,
) -> FileIndices {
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
}

impl<'a> Build<'a> {
    fn new(
        tree: &'a Tree,
        files: &'a Files,
        mut failures: Failures,
        reads: &[Vec<FileIndices>],
    ) -> Self {
        let yars = signature::parse_yars(
            files,
            reads
                .iter()
                .flatten()
                .filter_map(|(signature, _, _)| *signature),
            &mut failures,
        );
        Self {
            tree,
            files,
            file: 0,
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

    fn places(&self) -> Places<'a> {
        self.tree.places(self.file, self.files)
    }

    fn add(&mut self, leaf: Leaf, def: PatchDef, reads: Vec<FileIndices>) {
        self.file = leaf.file;
        let location = self.tree.locate(&leaf.at);
        let mut variants = Vec::with_capacity(def.variants.len());
        for (variant, files) in def.variants.into_iter().zip(reads) {
            variants.push(self.variant(&leaf.name, variants.len(), variant, files));
        }
        self.patches.push(Patch {
            location,
            name: leaf.name,
            description: def.description,
            variants,
            public: leaf.public,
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
                    self.places(),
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
            .push((self.patches.len(), variant, self.places().value(&span)));
        Some(match value {
            Value::Inline(bytes) => bytes,
            Value::File(path) => {
                let index = file.expect("expect files are read before the patches");
                content::file_data(self.places(), &mut self.failures, index, &path)
            }
        })
    }

    fn warn_short_expects(&mut self) {
        for (patch, variant, location) in self.expects.drain(..) {
            let patch = &self.patches[patch];
            let variant = &patch.variants[variant];
            let expect = variant.expect.as_ref().map_or(0, Vec::len);
            if expect < variant.data.len() {
                self.warnings.push(Diagnostic::at(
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
                content::file_data(self.places(), &mut self.failures, index, &path)
            }
            Content::Asm(value) => {
                let arch = arch.expect("the parser requires `arch` with `asm`");
                let stub = content::asm_stub(
                    self.places(),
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
            signature::compile_scope(
                index,
                scope,
                sources,
                self.tree,
                self.files,
                &mut self.failures,
            );
        }
    }

    fn finish(self, composites: Vec<Composite>) -> Result<PatchSet, Vec<Diagnostic>> {
        if !self.failures.is_empty() {
            return Err(self.failures.finish(self.tree, self.files));
        }
        let mut files: Vec<PathBuf> = self
            .tree
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect();
        for path in self.files.paths() {
            if !files.iter().any(|file| file == path) {
                files.push(path.to_path_buf());
            }
        }
        files.extend(self.tree.dirs.iter().cloned());
        Ok(PatchSet {
            patches: self.patches,
            composites,
            scopes: self.scopes,
            files,
            warnings: self.warnings,
        })
    }
}
