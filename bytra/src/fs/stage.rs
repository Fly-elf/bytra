use std::{
    io,
    path::{Path, PathBuf},
};

use tempfile::TempPath;

#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
pub(crate) struct Staged {
    temp: TempPath,
    out: PathBuf,
}

impl Staged {
    #[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
    pub(crate) fn create(src: &Path, out: &Path) -> io::Result<Self> {
        let dir = match out.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let temp = tempfile::Builder::new()
            .make_in(dir, |path| {
                reflink_copy::reflink_or_copy(src, path).map(drop)
            })?
            .into_temp_path();
        Ok(Self {
            temp,
            out: out.to_path_buf(),
        })
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
    pub(crate) fn path(&self) -> &Path {
        &self.temp
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
    pub(crate) fn commit(self) -> io::Result<()> {
        self.temp.persist(&self.out).map_err(|error| error.error)
    }
}
