use std::{fs::File, io, ops::Deref, path::Path};

use log::trace;

pub(crate) struct Map(memmap2::Mmap);

impl Map {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        // SAFETY: the mapping is read-only and the file must not change while it is mapped; bytra
        // only maps the target it is about to patch and writes after the last use of the map.
        let map = unsafe { memmap2::Mmap::map(&file) }?;
        trace!("mapped {} bytes of {}", map.len(), path.display());
        Ok(Self(map))
    }
}

impl Deref for Map {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}
