use std::{io, ops::Deref, path::Path};

#[expect(dead_code, reason = "skeleton")]
pub(crate) struct Map(memmap2::Mmap);

impl Map {
    #[expect(dead_code, reason = "skeleton")]
    #[expect(unused_variables, reason = "skeleton")]
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        todo!()
    }
}

impl Deref for Map {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        todo!()
    }
}
