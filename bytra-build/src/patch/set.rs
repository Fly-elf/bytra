use std::path::{Path, PathBuf};

use super::{Patch, Scope};
use crate::diagnostic::Diagnostic;

#[expect(dead_code, reason = "skeleton")]
pub(crate) struct PatchSet {
    patches: Vec<Patch>,
    scopes: Vec<Scope>,
    files: Vec<PathBuf>,
}

impl PatchSet {
    #[expect(dead_code, reason = "skeleton")]
    #[expect(unused_variables, reason = "skeleton")]
    pub(crate) fn load(root: &Path) -> Result<Self, Vec<Diagnostic>> {
        todo!()
    }

    #[expect(dead_code, reason = "skeleton")]
    pub(crate) fn patches(&self) -> &[Patch] {
        todo!()
    }

    #[expect(dead_code, reason = "skeleton")]
    pub(crate) fn scopes(&self) -> &[Scope] {
        todo!()
    }

    #[expect(dead_code, reason = "skeleton")]
    pub(crate) fn files(&self) -> &[PathBuf] {
        todo!()
    }
}
