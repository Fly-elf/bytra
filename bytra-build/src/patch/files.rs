use std::{
    fs,
    path::{Path, PathBuf},
};

use log::debug;

#[derive(Default)]
pub(super) struct Files {
    entries: Vec<Entry>,
}

struct Entry {
    path: PathBuf,
    content: Result<Vec<u8>, String>,
}

impl Files {
    pub(super) fn read(&mut self, path: &Path) -> usize {
        if let Some(index) = self.entries.iter().position(|entry| entry.path == path) {
            return index;
        }
        let content =
            fs::read(path).map_err(|error| format!("cannot read `{}`: {error}", path.display()));
        if let Ok(bytes) = &content {
            debug!("read {} ({} bytes)", path.display(), bytes.len());
        }
        self.entries.push(Entry {
            path: path.to_path_buf(),
            content,
        });
        self.entries.len() - 1
    }

    pub(super) fn read_value(&mut self, base: &Path, value: &Path) -> usize {
        let Ok(rest) = value.strip_prefix("OUT_DIR") else {
            return self.read(&base.join(value));
        };
        match std::env::var_os("OUT_DIR") {
            Some(out_dir) => self.read(&Path::new(&out_dir).join(rest)),
            None => {
                self.entries.push(Entry {
                    path: value.to_path_buf(),
                    content: Err(format!(
                        "cannot read `{}`: OUT_DIR is not set",
                        value.display()
                    )),
                });
                self.entries.len() - 1
            }
        }
    }

    pub(super) fn path(&self, index: usize) -> &Path {
        &self.entries[index].path
    }

    pub(super) fn paths(&self) -> impl Iterator<Item = &Path> {
        self.entries.iter().map(|entry| entry.path.as_path())
    }

    pub(super) fn bytes(&self, index: usize) -> Result<&[u8], String> {
        self.entries[index].content.as_deref().map_err(Clone::clone)
    }

    pub(super) fn text(&self, index: usize) -> Result<&str, String> {
        let bytes = self.bytes(index)?;
        str::from_utf8(bytes)
            .map_err(|_| format!("`{}` is not UTF-8", self.entries[index].path.display()))
    }
}
