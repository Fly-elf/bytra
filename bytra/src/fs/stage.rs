use std::{
    fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use log::debug;
use tempfile::TempPath;

pub(crate) struct Staged {
    temp: TempPath,
    out: PathBuf,
    mode: fs::Permissions,
}

impl Staged {
    pub(crate) fn create(src: &Path, out: &Path) -> io::Result<Self> {
        let dir = match out.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let mode = fs::metadata(src)?.permissions();
        let temp = tempfile::Builder::new()
            .make_in(dir, |path| {
                reflink_copy::reflink_or_copy(src, path).map(|copied| match copied {
                    None => debug!("staged {} by reflink", path.display()),
                    Some(bytes) => debug!("staged {} by copy ({bytes} bytes)", path.display()),
                })
            })?
            .into_temp_path();
        // The copy keeps the source's mode: a read-only source would make the staged file unwritable.
        let writable = fs::Permissions::from_mode(mode.mode() | 0o200);
        fs::set_permissions(&temp, writable)?;
        Ok(Self {
            temp,
            out: out.to_path_buf(),
            mode,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.temp
    }

    pub(crate) fn commit(self) -> io::Result<()> {
        fs::set_permissions(&self.temp, self.mode)?;
        self.temp.persist(&self.out).map_err(|error| error.error)?;
        debug!("committed {}", self.out.display());
        Ok(())
    }
}
