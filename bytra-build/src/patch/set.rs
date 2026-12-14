use std::{mem, path::PathBuf};

use log::debug;

use super::build::{Build, FileIndices};
use super::failures::Failures;
use super::files::Files;
use super::names::{self, Leaf};
use super::tree::{self, Tree};
use super::{Composite, Patch, Scope};
use crate::config::{PatchDef, VariantDef};
use crate::diagnostic::Diagnostic;

pub(crate) struct PatchSet {
    pub(super) patches: Vec<Patch>,
    pub(super) composites: Vec<Composite>,
    pub(super) scopes: Vec<Scope>,
    pub(super) files: Vec<PathBuf>,
    pub(super) warnings: Vec<Diagnostic>,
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
        build.assemble();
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
    let signature = def
        .rules_file()
        .map(|path| files.read_value(rules_dir, path.value.as_ref()));
    let content = def
        .content_file()
        .map(|path| files.read_value(data_dir, path.value.as_ref()));
    let expect = def
        .expect_file()
        .map(|path| files.read_value(data_dir, path.value.as_ref()));
    (signature, content, expect)
}
