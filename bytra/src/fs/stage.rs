use std::{
    io,
    path::{Path, PathBuf},
};

use tempfile::TempPath;

#[expect(dead_code, reason = "skeleton")]
pub(crate) struct Staged {
    temp: TempPath,
    out: PathBuf,
}

impl Staged {
    #[expect(dead_code, reason = "skeleton")]
    #[expect(unused_variables, reason = "skeleton")]
    pub(crate) fn create(src: &Path, out: &Path) -> io::Result<Self> {
        todo!()
    }

    #[expect(dead_code, reason = "skeleton")]
    pub(crate) fn path(&self) -> &Path {
        todo!()
    }

    #[expect(dead_code, reason = "skeleton")]
    pub(crate) fn commit(self) -> io::Result<()> {
        todo!()
    }
}
