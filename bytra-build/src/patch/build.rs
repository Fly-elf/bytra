use std::path::PathBuf;

use log::{debug, trace};

use super::content::AsmStub;
use super::failures::Failures;
use super::files::Files;
use super::names::Leaf;
use super::place::Places;
use super::set::PatchSet;
use super::signature::{self, RuleSource, Yars};
use super::tree::Tree;
use super::{Composite, Locator, Patch, Scope, Variant};
use crate::config::{self, Arch, Content, PatchDef, Place, Spanned, Value, VariantDef};
use crate::diagnostic::{Diagnostic, Location};

// Indices into `Files` of a variant's signature, content and `expect` files.
pub(super) type FileIndices = (Option<usize>, Option<usize>, Option<usize>);

pub(super) struct Build<'a> {
    pub(super) tree: &'a Tree,
    pub(super) files: &'a Files,
    // TOML file of the patch being added
    file: usize,
    pub(super) failures: Failures,
    pub(super) yars: Yars<'a>,
    pub(super) scopes: Vec<Scope>,
    pub(super) sources: Vec<Vec<RuleSource>>,
    pub(super) patches: Vec<Patch>,
    pub(super) stubs: Vec<AsmStub>,
    // (patch, variant, location of its `expect` value)
    expects: Vec<(usize, usize, Location)>,
    pub(super) warnings: Vec<Diagnostic>,
}

impl<'a> Build<'a> {
    pub(super) fn new(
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

    pub(super) fn places(&self) -> Places<'a> {
        self.tree.places(self.file, self.files)
    }

    pub(super) fn add(&mut self, leaf: Leaf, def: PatchDef, reads: Vec<FileIndices>) {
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
                let source = self.rule_source(signature, signature_file, &ident);
                self.sources[scope].extend(source);
                Locator::Signature {
                    scope,
                    rule: ident,
                    offset,
                    matches,
                    skip_unmatched,
                }
            }
            config::Locator::Address(address) => {
                debug!("patch {patch}: locator address {:#x}", address.value);
                Locator::Address(address.value)
            }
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
                self.file_data(index, &path)
            }
        })
    }

    pub(super) fn warn_short_expects(&mut self) {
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
                self.file_data(index, &path)
            }
            Content::Asm(value) => {
                let arch = arch.expect("the parser requires `arch` with `asm`");
                self.asm_stub(variant, arch, value, file);
                Vec::new()
            }
        }
    }

    pub(super) fn finish(self, composites: Vec<Composite>) -> Result<PatchSet, Vec<Diagnostic>> {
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
