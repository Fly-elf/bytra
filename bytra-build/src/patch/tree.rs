use std::{
    ops::Range,
    path::{Path, PathBuf},
};

use super::files::Files;
use super::place::Places;
use crate::config::Config;
use crate::diagnostic::{Diagnostic, Location};

#[expect(dead_code, reason = "skeleton")]
pub(super) struct Tree {
    pub(super) files: Vec<TomlFile>,
    pub(super) dirs: Vec<PathBuf>,
}

#[expect(dead_code, reason = "skeleton")]
pub(super) struct TomlFile {
    pub(super) path: PathBuf,
    pub(super) source: String,
    pub(super) config: Config,
    pub(super) rules_dir: PathBuf,
    pub(super) data_dir: PathBuf,
    pub(super) includes: Vec<Vec<usize>>,
    pub(super) references: Vec<Vec<Option<usize>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(dead_code, reason = "skeleton")]
pub(super) struct At {
    pub(super) file: usize,
    pub(super) span: Range<usize>,
}

#[expect(dead_code, reason = "skeleton")]
#[expect(unused_variables, reason = "skeleton")]
pub(super) fn load(root: &Path) -> Result<Tree, Vec<Diagnostic>> {
    todo!()
}

#[expect(dead_code, reason = "skeleton")]
#[expect(unused_variables, reason = "skeleton")]
impl Tree {
    pub(super) fn places<'a>(&'a self, file: usize, files: &'a Files) -> Places<'a> {
        todo!()
    }

    pub(super) fn locate(&self, at: &At) -> Location {
        todo!()
    }

    pub(super) fn display_name(&self, file: usize) -> PathBuf {
        todo!()
    }
}
