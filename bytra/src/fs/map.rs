use std::{fs::File, io, ops::Deref, path::Path};

#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
pub(crate) struct Map(memmap2::Mmap);

impl Map {
    #[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        // SAFETY: the mapping is read-only and the file must not change while it is mapped; bytra
        // only maps the target it is about to patch and writes after the last use of the map.
        unsafe { memmap2::Mmap::map(&file) }.map(Self)
    }
}

impl Deref for Map {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}
